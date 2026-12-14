defmodule Sipper.Exchange do
  @moduledoc "Identifies one offer and answer exchange within a managed call."
  @opaque t :: reference()
  @type body :: binary() | {binary(), binary()}

  @doc false
  @spec new() :: t()
  def new, do: make_ref()
end
