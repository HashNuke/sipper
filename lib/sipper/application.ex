defmodule Sipper.Application do
  @moduledoc false
  use Application

  @impl true
  @spec start(Application.start_type(), term()) :: {:ok, pid()} | {:error, term()}
  def start(_type, _args) do
    Supervisor.start_link([], strategy: :one_for_one, name: Sipper.Supervisor)
  end
end
