defmodule Sipper.Binding do
  @moduledoc """
  Opaque managed registration binding.
  """

  @enforce_keys [:account, :incarnation, :ref]
  defstruct [:account, :incarnation, :ref, :flow]

  @opaque t :: %__MODULE__{
            account: pid(),
            incarnation: reference(),
            ref: reference(),
            flow: pid() | nil
          }

  @doc "Identifies this admission, including events after an uncertain submission."
  @spec correlation(t()) :: reference()
  def correlation(%__MODULE__{ref: ref}), do: ref

  @doc false
  @spec new(pid(), reference(), reference(), pid() | nil) :: t()
  def new(account, incarnation, ref, flow) do
    %__MODULE__{account: account, incarnation: incarnation, ref: ref, flow: flow}
  end
end

defimpl Inspect, for: Sipper.Binding do
  @spec inspect(Sipper.Binding.t(), Inspect.Opts.t()) :: binary()
  def inspect(binding, _opts) do
    "#Sipper.Binding<account=#{inspect(binding.account)} ref=#{inspect(binding.ref)}>"
  end
end
