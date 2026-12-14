defmodule TrunkExample.MixProject do
  use Mix.Project

  @spec project() :: keyword()
  def project do
    [app: :trunk_example, version: "0.1.0", elixir: "~> 1.19", deps: [{:sipper, path: "../.."}]]
  end
end
