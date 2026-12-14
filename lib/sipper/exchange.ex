defmodule Sipper.Exchange do
  @moduledoc "Identifies one offer and answer exchange within a managed call."
  @opaque t :: reference()
  @typedoc "Content type and exact application bytes delivered in events."
  @type description :: {binary(), binary()}
  @typedoc "Bare bytes default to application/sdp."
  @type body :: binary() | description()
  @type answer :: body() | {:decline, body()}

  @doc false
  @spec new() :: t()
  def new, do: make_ref()
end
