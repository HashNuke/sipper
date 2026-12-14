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
  @typep description :: {binary(), binary()}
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

  @spec start_link(args()) :: GenServer.on_start()
  def start_link(args), do: GenServer.start_link(__MODULE__, args)

  @spec hangup(pid()) :: :ok | {:error, Error.t()} | :withdrawn
  def hangup(owner), do: GenServer.call(owner, :hangup)

  @spec accept(pid(), binary()) :: Invitation.result()
  def accept(owner, answer), do: GenServer.call(owner, {:accept, answer})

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
  def handle_continue({:incoming, _, meta}, s) do
    Process.send_after(self(), :assignment_deadline, meta.deadline, abs: true)
    {:noreply, s}
  end

  def handle_continue({:outbound, target, offer}, s) do
    report(s, :prepared)

    case Sipper.submit_call(s.handle, target, [offer: offer], 1000) do
      {:ok, call} ->
        {:noreply, %{s | handle: call}}

      {:error, %Error{kind: :admission_unknown}} ->
        report(s, :uncertain)
        {:noreply, s}

      {:error, %Error{kind: :withdrawn}} ->
        settle(s, :withdrawn, :no_request)

      {:error, %Error{kind: :ua_down}} ->
        settle(s, :account_lost, :no_request)

      {:error, error} ->
        settle(s, {:failed, error}, :no_request)
    end
  end

  @impl true
  @spec handle_call(:hangup | {:accept, binary()}, GenServer.from(), state()) ::
          {:reply, :ok | :withdrawn | {:error, Error.t()}, state()}
  def handle_call(_, {caller, _}, %{app: app} = s) when caller != app,
    do: {:reply, {:error, Error.new(:not_owner, :admit)}, s}

  def handle_call({:accept, body}, _, %{handle: %Invitation{} = i} = s),
    do: {:reply, Sipper.accept(i, body), s}

  def handle_call({:accept, _}, _, s),
    do: {:reply, {:error, Error.new(:invalid_option, :invite)}, s}

  def handle_call(:hangup, _, %{handle: %Attempt{} = a} = s), do: {:reply, Sipper.withdraw(a), s}
  def handle_call(:hangup, _, s), do: {:reply, Sipper.hangup(s.handle), s}

  @impl true
  @spec handle_info(term(), state()) :: result()
  def handle_info({:DOWN, m, :process, _, _}, %{account_monitor: m} = s),
    do: settle(s, :account_lost, :unconfirmed)

  def handle_info({:DOWN, m, :process, _, _}, %{app_monitor: m} = s), do: {:stop, :normal, s}

  def handle_info({:sipper_call, call, event}, %{handle: %Attempt{}} = s) do
    if Sipper.correlation(call) == s.ref,
      do: event(%{s | handle: call}, event),
      else: {:noreply, s}
  end

  def handle_info({:sipper_call, call, event}, %{handle: call} = s), do: event(s, event)

  def handle_info({:sipper_invitation, i, :assigned}, %{handle: i, incoming: meta} = s)
      when is_map(meta) do
    report(s, {:reserve, meta.offer})
    {:noreply, %{s | incoming: nil}}
  end

  def handle_info({:sipper_invitation, i, event}, %{handle: i} = s), do: event(s, event)

  def handle_info(:assignment_deadline, %{incoming: meta} = s) when is_map(meta),
    do: settle(s, :timeout, :unconfirmed)

  def handle_info(_, s), do: {:noreply, s}

  @spec event(state(), term()) :: result()
  defp event(s, {:ending, reason}), do: {:noreply, release(s, reason)}
  defp event(s, {:ended, reason, cleanup}), do: settle(s, reason, cleanup)
  defp event(%{released: true} = s, _), do: {:noreply, s}

  defp event(s, {:answer, leg, _, stage, description}) do
    report(s, {:description, leg, stage, description})
    {:noreply, put_in(s.previews[leg], description)}
  end

  # A final may confirm the provisional answer without sending its bytes again.
  defp event(s, {:connected, leg}) do
    report(s, {:connected, leg, s.previews[leg]})
    {:noreply, %{s | connected: true, previews: %{}}}
  end

  defp event(s, :connected) do
    report(s, :connected)
    {:noreply, %{s | connected: true}}
  end

  defp event(s, _), do: {:noreply, s}

  @spec release(state(), term()) :: state()
  defp release(%{released: true} = s, _), do: s

  defp release(s, reason) do
    report(s, {:release, outcome(reason, s.connected)})
    %{s | released: true, previews: %{}}
  end

  @spec settle(state(), term(), term()) :: {:stop, :normal, state()}
  defp settle(s, reason, cleanup) do
    s = release(s, reason)
    report(s, {:settled, outcome(reason, s.connected), cleanup})
    {:stop, :normal, s}
  end

  @spec outcome(term(), boolean()) :: term()
  defp outcome({:failed, %Error{status: 486}}, _), do: :busy
  defp outcome({:failed, %Error{status: 603}}, _), do: :declined
  defp outcome({:failed, %Error{status: 408}}, _), do: :timeout
  defp outcome({:failed, %Error{kind: :timer_b}}, _), do: :timeout

  defp outcome(reason, _) when reason in [:ring_timeout, :setup_timeout, :expired, :ack_timeout],
    do: :timeout

  defp outcome(:local, false), do: :cancelled
  defp outcome(reason, _), do: reason

  @spec report(state(), term()) :: :ok
  defp report(s, event) do
    send(s.app, {:trunk, s.ref, event})
    :ok
  end
end
