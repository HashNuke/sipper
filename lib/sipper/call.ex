defmodule Sipper.Call do
  @moduledoc """
  Opaque managed call handle.

  The account pins the handle to one incarnation. A reused name or a restarted
  account cannot revive the handle.
  """

  @enforce_keys [:account, :incarnation, :ref]
  defstruct [:account, :incarnation, :ref, :flow, :account_aor]

  @opaque t :: %__MODULE__{
            account: pid(),
            incarnation: reference(),
            ref: reference(),
            flow: pid() | nil,
            account_aor: binary() | nil
          }

  @doc false
  @spec intent(term(), Sipper.CallCancellation.intent()) ::
          :keep | {:send, Sipper.CallCancellation.intent()}
  def intent(nil, cause), do: {:send, cause}
  def intent(_, _), do: :keep

  @doc false
  @spec authorize(t() | nil, t(), pid(), pid()) :: :ok | :stale_handle | :not_owner
  def authorize(current, submitted, caller, owner) do
    cond do
      current != submitted -> :stale_handle
      caller != owner -> :not_owner
      true -> :ok
    end
  end

  @doc false
  @spec new(pid(), reference(), reference()) :: t()
  def new(account, incarnation, ref),
    do: %__MODULE__{account: account, incarnation: incarnation, ref: ref}
end

defimpl Inspect, for: Sipper.Call do
  def inspect(call, _opts) do
    "#Sipper.Call<account=#{inspect(call.account)} ref=#{inspect(call.ref)}>"
  end
end
