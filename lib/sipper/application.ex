defmodule Sipper.Application do
  @moduledoc false
  use Application

  @impl true
  @spec start(term(), term()) :: term()
  def start(_type, _args) do
    Supervisor.start_link([], strategy: :one_for_one, name: Sipper.Supervisor)
  end
end
