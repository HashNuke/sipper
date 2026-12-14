defmodule Sipper.Target do
  @moduledoc "An inbound transfer destination for the designated application owner."
  @derive {Inspect, only: []}
  @enforce_keys [:uri]
  defstruct [:uri]
  @opaque t :: %__MODULE__{uri: binary()}

  @doc "Returns the validated destination for an explicit approval decision."
  @spec uri(t()) :: binary()
  def uri(%__MODULE__{uri: value}), do: value
end
