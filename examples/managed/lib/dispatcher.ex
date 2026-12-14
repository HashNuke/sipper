defmodule TrunkExample.Dispatcher do
  @moduledoc """
  Incoming state held by the administrator. Pass only the returned reports
  to the application, since child and account messages can cross.
  """
  alias Sipper.Invitation
  alias TrunkExample.Owner

  @type t :: %{
          monitor: reference(),
          owners: Owner.owners(),
          active: MapSet.t(reference()),
          released: MapSet.t(reference())
        }
  @type report :: {:trunk, reference(), Owner.report()}
  @type result :: {[report()], t()}

  @spec new(pid()) :: t()
  def new(account) do
    %{monitor: Sipper.monitor(account), owners: %{}, active: MapSet.new(), released: MapSet.new()}
  end

  @spec assign(t(), Invitation.t(), pid()) :: {Invitation.result(), t()}
  def assign(state, invitation, child) do
    state = track(state, invitation)
    {result, owners} = Owner.assign(state.owners, invitation, child)
    {result, %{state | owners: owners}}
  end

  @spec decline(t(), Invitation.t()) :: {Invitation.result(), t()}
  def decline(state, invitation) do
    state = track(state, invitation)
    {Sipper.decline(invitation, :busy), state}
  end

  @spec track(t(), Invitation.t()) :: t()
  defp track(state, invitation) do
    %{state | active: MapSet.put(state.active, Sipper.correlation(invitation))}
  end

  @spec handle(t(), term()) :: result()
  def handle(%{monitor: monitor} = state, {:DOWN, monitor, :process, _, _}) do
    Enum.flat_map_reduce(state.active, state, fn ref, current ->
      settle(current, ref, :account_lost, :unconfirmed)
    end)
  end

  def handle(state, {:sipper_invitation, invitation, {:ending, reason}}) do
    handle(state, {:trunk, Sipper.correlation(invitation), {:release, reason}})
  end

  def handle(state, {:sipper_invitation, invitation, {:ended, reason, cleanup}}) do
    owners = Owner.retire(state.owners, invitation)

    handle(
      %{state | owners: owners},
      {:trunk, Sipper.correlation(invitation), {:settled, reason, cleanup}}
    )
  end

  def handle(state, {:trunk, ref, event} = report) do
    if MapSet.member?(state.active, ref) do
      case event do
        {:release, reason} -> release(state, ref, reason)
        {:settled, reason, cleanup} -> settle(state, ref, reason, cleanup)
        _ -> {[report], state}
      end
    else
      {[], state}
    end
  end

  def handle(state, _), do: {[], state}

  @spec release(t(), reference(), Owner.outcome()) :: result()
  defp release(state, ref, reason) do
    if MapSet.member?(state.released, ref) do
      {[], state}
    else
      {[{:trunk, ref, {:release, reason}}], %{state | released: MapSet.put(state.released, ref)}}
    end
  end

  @spec settle(t(), reference(), Owner.outcome(), Owner.cleanup()) :: result()
  defp settle(state, ref, reason, cleanup) do
    {reports, state} = release(state, ref, reason)

    next = %{
      state
      | active: MapSet.delete(state.active, ref),
        owners: Map.delete(state.owners, ref),
        released: MapSet.delete(state.released, ref)
    }

    {reports ++ [{:trunk, ref, {:settled, reason, cleanup}}], next}
  end
end
