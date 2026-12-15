defmodule SipperBench.MixProject do
  use Mix.Project

  @spec project() :: keyword()
  def project do
    [
      app: :sipper_bench,
      version: "0.1.0",
      elixir: "~> 1.19",
      deps: [{:sipper, path: ".."}]
    ]
  end
end
