defmodule TrunkExample.Owner do
  @moduledoc """
  One temporary child per attempt. The application supplies all SDP and
  owns its resources. A restart must never place a second call.
  """
  use GenServer, restart: :temporary
  alias Sipper.{Attempt, Call, Error, Invitation}

  @type mode ::
          {:outbound, binary(), binary()} | {:incoming, Invitation.t(), Invitation.admission()}
  @type args :: {pid(), pid(), mode()}
  @type owners :: %{reference() => pid()}
  @typep reason ::
           Invitation.reason()
           | Call.cause()
           | :account_lost
           | :withdrawn
  @type outcome :: reason() | :timeout
  @type cleanup :: Call.cleanup() | Invitation.outcome()
  @type report ::
          {:prepared, pid()}
          | :uncertain
          | {:reserve, description()}
          | {:description, binary(), :preview | :final, description()}
          | :connected
          | {:connected, binary(), description() | nil}
          | {:release, outcome()}
          | {:settled, outcome(), cleanup()}
  @typep description :: Sipper.Exchange.description()
  @typep state :: %{
           app: pid(),
           app_monitor: reference(),
           account_monitor: reference(),
           ref: reference(),
           handle: Attempt.t() | Call.t() | Invitation.t(),
           previews: %{binary() => description()},
           connected: boolean(),
           released: boolean(),
           incoming: Invitation.admission() | nil
         }
  @typep result :: {:noreply, state()} | {:stop, :normal, state()}

  @doc """
  Starts one temporary outbound owner on behalf of the calling controller.

  A successful start only confirms the worker exists. Match its PID in the
  prepared report, then use that reference to follow admission and cleanup.
  """
  @spec start_call(Supervisor.supervisor(), pid(), binary(), binary()) ::
          {:ok, pid()} | {:error, term()}
  def start_call(supervisor, account, target, offer) when is_pid(account) do
    DynamicSupervisor.start_child(
      supervisor,
      {__MODULE__, {account, self(), {:outbound, target, offer}}}
    )
  end

  @spec start_link(args()) :: GenServer.on_start()
  def start_link(args), do: GenServer.start_link(__MODULE__, args)

  @doc "Keep the pending child until assignment or a dispatcher terminal event."
  @spec assign(owners(), Invitation.t(), pid()) :: {Invitation.result(), owners()}
  def assign(owners, invitation, child) do
    pending = Map.put(owners, Sipper.correlation(invitation), child)

    case Sipper.assign(invitation, child) do
      :ok ->
        {:ok, pending}

      {:error, %Error{kind: :admission_unknown}} = error ->
        {error, pending}

      {:error, _} = error ->
        GenServer.cast(child, :unassigned)
        {error, owners}
    end
  end

  @doc "Retire a pending child when the dispatcher receives the terminal event."
  @spec retire(owners(), Invitation.t()) :: owners()
  def retire(owners, invitation) do
    {child, remaining} = Map.pop(owners, Sipper.correlation(invitation))
    if child, do: GenServer.cast(child, :unassigned)
    remaining
  end

  @spec hangup(pid()) :: :ok | {:error, Error.t()} | :withdrawn
  def hangup(owner), do: command(owner, :hangup, :bye)

  @spec accept(pid(), binary()) :: Invitation.result()
  def accept(owner, answer), do: command(owner, {:accept, answer}, :invite)

  # Allow the account's five-second command wait to finish first.
  @spec command(pid(), :hangup | {:accept, binary()}, :bye | :invite) ::
          Invitation.result() | :withdrawn
  defp command(owner, action, stage) do
    GenServer.call(owner, action, 7000)
  catch
    :exit, {:noproc, _} -> {:error, Error.new(:stale_handle, stage)}
    :exit, _ -> {:error, Error.new(:admission_unknown, stage)}
  end

  @impl true
  @spec init(args()) :: {:ok, state(), {:continue, mode()}}
  def init({account, app, mode}) do
    monitor = Sipper.monitor(account)

    {handle, incoming} =
      case mode do
        {:outbound, _, _} -> {Sipper.prepare_call(account), nil}
        {:incoming, i, meta} -> {i, meta}
      end

    state = %{
      app: app,
      app_monitor: Process.monitor(app),
      account_monitor: monitor,
      ref: Sipper.correlation(handle),
      handle: handle,
      incoming: incoming,
      previews: %{},
      released: false,
      connected: false
    }

    {:ok, state, {:continue, mode}}
  end

  @impl true
  @spec handle_continue(mode(), state()) :: result()
  def handle_continue({:incoming, _, _}, state), do: {:noreply, state}

  def handle_continue({:outbound, target, offer}, state) do
    report(state, {:prepared, self()})

    case Sipper.submit_call(state.handle, target, [offer: offer], 1000) do
      {:ok, call} ->
        {:noreply, %{state | handle: call}}

      {:error, %Error{kind: :admission_unknown}} ->
        report(state, :uncertain)
        {:noreply, state}

      {:error, %Error{kind: :withdrawn}} ->
        settle(state, :withdrawn, :no_request)

      {:error, %Error{kind: :ua_down}} ->
        settle(state, :account_lost, :no_request)

      {:error, error} ->
        settle(state, {:failed, error}, :no_request)
    end
  end

  @impl true
  @spec handle_call(:hangup | {:accept, binary()}, GenServer.from(), state()) ::
          {:reply, :ok | :withdrawn | {:error, Error.t()}, state()}
  def handle_call(_, {caller, _}, %{app: app} = state) when caller != app,
    do: {:reply, {:error, Error.new(:not_owner, :admit)}, state}

  def handle_call({:accept, body}, _, %{handle: %Invitation{} = i} = state),
    do: {:reply, Sipper.accept(i, body), state}

  def handle_call({:accept, _}, _, state),
    do: {:reply, {:error, Error.new(:invalid_option, :invite)}, state}

  def handle_call(:hangup, _, %{handle: %Attempt{} = a} = state),
    do: {:reply, Sipper.withdraw(a), state}

  def handle_call(:hangup, _, state), do: {:reply, Sipper.hangup(state.handle), state}

  @impl true
  @spec handle_cast(:unassigned, state()) :: result()
  def handle_cast(:unassigned, %{incoming: nil} = state), do: {:noreply, state}
  def handle_cast(:unassigned, state), do: {:stop, :normal, state}

  @impl true
  @spec handle_info(term(), state()) :: result()
  def handle_info({:DOWN, m, :process, _, _}, %{account_monitor: m, incoming: meta} = state)
      when is_map(meta),
      do: {:stop, :normal, state}

  def handle_info({:DOWN, m, :process, _, _}, %{account_monitor: m} = state),
    do: settle(state, :account_lost, :unconfirmed)

  def handle_info({:DOWN, m, :process, _, _}, %{app_monitor: m} = state),
    do: {:stop, :normal, state}

  def handle_info({:sipper_call, call, event}, %{handle: %Attempt{}} = state) do
    if Sipper.correlation(call) == state.ref,
      do: event(%{state | handle: call}, event),
      else: {:noreply, state}
  end

  def handle_info({:sipper_call, call, event}, %{handle: call} = state), do: event(state, event)

  def handle_info({:sipper_invitation, i, :assigned}, %{handle: i, incoming: meta} = state)
      when is_map(meta) do
    report(state, {:reserve, meta.offer})
    {:noreply, %{state | incoming: nil}}
  end

  def handle_info({:sipper_invitation, i, event}, %{handle: i} = state), do: event(state, event)

  def handle_info(_, state), do: {:noreply, state}

  @spec event(state(), term()) :: result()
  defp event(state, {:ending, reason}), do: {:noreply, release(state, reason)}
  defp event(state, {:ended, reason, cleanup}), do: settle(state, reason, cleanup)
  defp event(%{released: true} = state, _), do: {:noreply, state}

  defp event(state, {:answer, leg, _, stage, description}) do
    report(state, {:description, leg, stage, description})
    {:noreply, put_in(state.previews[leg], description)}
  end

  # A final may confirm the provisional answer without sending its bytes again.
  defp event(state, {:connected, leg}) do
    report(state, {:connected, leg, state.previews[leg]})
    {:noreply, %{state | connected: true, previews: %{}}}
  end

  defp event(state, :connected) do
    report(state, :connected)
    {:noreply, %{state | connected: true}}
  end

  defp event(state, _), do: {:noreply, state}

  @spec release(state(), reason()) :: state()
  defp release(%{released: true} = state, _), do: state

  defp release(state, reason) do
    report(state, {:release, outcome(reason, state.connected)})
    %{state | released: true, previews: %{}}
  end

  @spec settle(state(), reason(), cleanup()) :: {:stop, :normal, state()}
  defp settle(state, reason, cleanup) do
    state = release(state, reason)
    report(state, {:settled, outcome(reason, state.connected), cleanup})
    {:stop, :normal, state}
  end

  @spec outcome(reason(), boolean()) :: outcome()
  defp outcome({:failed, %Error{status: 486}}, _), do: :busy
  defp outcome({:failed, %Error{status: 603}}, _), do: :declined
  defp outcome({:failed, %Error{status: 408}}, _), do: :timeout
  defp outcome({:failed, %Error{kind: :timer_b}}, _), do: :timeout

  defp outcome(reason, _) when reason in [:ring_timeout, :setup_timeout, :expired, :ack_timeout],
    do: :timeout

  defp outcome(:local, false), do: :cancelled
  defp outcome(reason, _), do: reason

  @spec report(state(), report()) :: :ok
  defp report(state, event) do
    send(state.app, {:trunk, state.ref, event})
    :ok
  end
end
