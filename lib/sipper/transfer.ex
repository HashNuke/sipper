defmodule Sipper.Transfer do
  @moduledoc "Opaque handle for a managed REFER operation independent of its original call."
  @derive {Inspect, only: [:ref]}
  @enforce_keys [:account, :ref, :incarnation]
  defstruct [:account, :ref, :incarnation]
  @opaque t :: %__MODULE__{account: pid(), ref: reference(), incarnation: reference()}
  @type result :: :succeeded | :declined | {:failed, Sipper.Error.t()}
  @type event :: :accepted | {:progress, 100..199} | {:ended, result()}
end
