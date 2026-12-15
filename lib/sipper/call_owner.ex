defmodule Sipper.CallOwner do
  @moduledoc """
  A temporary supervised process for one outbound call.

  The process that calls `start_call/4` is the controller. It receives
  `{:sipper_call_owner, owner_pid, event}` messages and may request hangup.
  Use a long-lived session as the controller. If it exits, the owner stops
  and Sipper cleans up the call. A crash never automatically redials.

  The owner keeps the call handle and forwards `t:Sipper.Call.event/0`
  values unchanged. Keep SDP answers by leg until `{:connected, leg}`.
  Release media on `{:ending, cause}` and record cleanup on
  `{:ended, cause, cleanup}`. Monitor the owner for unexpected exits.

  Use `Sipper.call/3` directly when your process already owns the session
  and needs full call control, such as answering new offers.
  """
  use GenServer, restart: :temporary

  alias Sipper.{Attempt, Call, Error}

  @typedoc """
  The first report is `{:prepared, correlation}`. A rejected attempt is
  terminal. On unknown admission keep waiting for correlated events and
  never retry automatically. Account loss ends reporting with unconfirmed
  cleanup.
  """
  @type event ::
          {:prepared, reference()}
          | {:rejected, Error.t()}
          | {:admission_unknown, Error.t()}
          | :account_down
          | Call.event()
  @type message :: {:sipper_call_owner, pid(), event()}
  @typep args :: {pid(), pid(), binary(), binary()}
  @typep state :: %{
           controller: pid(),
           controller_monitor: reference(),
           account_monitor: reference(),
           handle: Attempt.t() | Call.t()
         }
  @typep result :: {:noreply, state()} | {:stop, :normal, state()}
  @typep command_result :: :ok | :withdrawn | {:error, Error.t()}

  @doc """
  Starts one temporary child under a local `DynamicSupervisor`.

  Pass the account PID, a SIP URI and your SDP bytes. A successful return
  confirms worker startup only. The worker submits the call asynchronously
  with a one-second admission and first-write budget. Supervisor errors
  such as `{:error, :max_children}` are returned directly.
  """
  @spec start_call(Supervisor.supervisor(), pid(), binary(), binary()) ::
          {:ok, pid()} | {:error, term()}
  def start_call(supervisor, account, target, offer_sdp) when is_pid(account) do
    DynamicSupervisor.start_child(supervisor, {__MODULE__, {self(), account, target, offer_sdp}})
  end

  @doc """
  Asks the owner to cancel a ringing call or hang up an established call.

  Only the original controller can issue this command. A hangup queued
  during submission waits for it to return. Keep listening for cleanup
  after `:ok`. A stale handle means the worker is gone. On uncertain
  delivery, wait for the outcome without repeating the command.
  """
  @spec hangup(pid()) :: :ok | :withdrawn | {:error, Error.t()}
  def hangup(owner) when is_pid(owner) do
    # Allow for submission followed by the account's five-second command wait.
    GenServer.call(owner, :hangup, 7000)
  catch
    :exit, {:noproc, _} -> {:error, Error.new(:stale_handle, :bye)}
    :exit, _ -> {:error, Error.new(:admission_unknown, :bye)}
  end

  @doc false
  @spec start_link(args()) :: GenServer.on_start()
  def start_link(args), do: GenServer.start_link(__MODULE__, args)

  @impl true
  @spec init(args()) :: {:ok, state(), {:continue, {binary(), binary()}}}
  def init({controller, account, target, offer}) do
    state = %{
      controller: controller,
      controller_monitor: Process.monitor(controller),
      account_monitor: Process.monitor(account),
      handle: Sipper.prepare_call(account)
    }

    {:ok, state, {:continue, {target, offer}}}
  end

  @impl true
  @spec handle_continue({binary(), binary()}, state()) :: result()
  def handle_continue({target, offer}, state) do
    report(state, {:prepared, Sipper.correlation(state.handle)})

    case Sipper.submit_call(state.handle, target, [offer: offer], 1000) do
      {:ok, call} ->
        {:noreply, %{state | handle: call}}

      {:error, %Error{kind: :admission_unknown} = error} ->
        report(state, {:admission_unknown, error})
        {:noreply, state}

      {:error, error} ->
        report(state, {:rejected, error})
        {:stop, :normal, state}
    end
  end

  @impl true
  @spec handle_call(:hangup, GenServer.from(), state()) :: {:reply, command_result(), state()}
  def handle_call(:hangup, {caller, _}, %{controller: controller} = state)
      when caller != controller,
      do: {:reply, {:error, Error.new(:not_owner, :admit)}, state}

  def handle_call(:hangup, _, %{handle: %Attempt{} = attempt} = state),
    do: {:reply, Sipper.withdraw(attempt), state}

  def handle_call(:hangup, _, state), do: {:reply, Sipper.hangup(state.handle), state}

  @impl true
  @spec handle_info(term(), state()) :: result()
  def handle_info({:DOWN, ref, :process, _, _}, %{controller_monitor: ref} = state),
    do: {:stop, :normal, state}

  def handle_info({:DOWN, ref, :process, _, _}, %{account_monitor: ref} = state) do
    report(state, :account_down)
    {:stop, :normal, state}
  end

  def handle_info({:sipper_call, call, event}, %{handle: call} = state)
      when is_struct(call, Call),
      do: forward(state, event)

  def handle_info({:sipper_call, %Call{} = call, event}, %{handle: %Attempt{} = attempt} = state) do
    if Sipper.correlation(call) == Sipper.correlation(attempt),
      do: forward(%{state | handle: call}, event),
      else: {:noreply, state}
  end

  def handle_info(_, state), do: {:noreply, state}

  @spec forward(state(), Call.event()) :: result()
  defp forward(state, event) do
    report(state, event)
    if match?({:ended, _, _}, event), do: {:stop, :normal, state}, else: {:noreply, state}
  end

  @spec report(state(), event()) :: :ok
  defp report(state, event) do
    send(state.controller, {:sipper_call_owner, self(), event})
    :ok
  end
end
