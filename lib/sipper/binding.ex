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

  @type event ::
          {:registered | :refreshed, Sipper.Binding.Info.t()}
          | {:refresh_failed, Sipper.Error.t(), Sipper.Binding.Info.t()}
          | {:flow, pos_integer(), reference(), :up | :removed | {:down, Sipper.Error.t()}}
          | {:lost, :expired | :binding_missing | Sipper.Error.t()}
          | {:ending, :remove}
          | {:ended,
             :removed | :expired | :cancelled | {:failed | :removal_unconfirmed, Sipper.Error.t()}}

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

defmodule Sipper.Binding.Info do
  @moduledoc "A registration snapshot with private address fields omitted from inspection."
  @derive {Inspect, only: [:expires, :expires_at_ms, :generation, :refresh]}
  @enforce_keys [:aor, :contact, :expires, :expires_at_ms, :generation, :refresh]
  defstruct @enforce_keys

  @type t :: %__MODULE__{
          aor: binary(),
          contact: binary(),
          expires: non_neg_integer(),
          expires_at_ms: integer(),
          generation: non_neg_integer(),
          refresh: :manual | :auto
        }
end
