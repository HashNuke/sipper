defmodule Sipper.Probe do
  @moduledoc """
  Opaque handle for one managed OPTIONS probe.
  """

  @enforce_keys [:account, :incarnation, :ref]
  defstruct [:account, :incarnation, :ref]

  @opaque t :: %__MODULE__{
            account: pid(),
            incarnation: reference(),
            ref: reference()
          }

  @doc false
  @spec new(pid(), reference(), reference()) :: t()
  def new(account, incarnation, ref) do
    %__MODULE__{account: account, incarnation: incarnation, ref: ref}
  end

  @doc "Returns the local correlation reference for this probe."
  @spec correlation(t()) :: reference()
  def correlation(%__MODULE__{ref: ref}), do: ref
end

defimpl Inspect, for: Sipper.Probe do
  def inspect(probe, _opts) do
    "#Sipper.Probe<account=#{inspect(probe.account)} ref=#{inspect(probe.ref)}>"
  end
end
