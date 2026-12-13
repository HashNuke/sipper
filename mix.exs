defmodule Sipper.MixProject do
  use Mix.Project

  def project do
    [
      app: :sipper,
      version: "0.1.0",
      elixir: "~> 1.19",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      aliases: [
        check: [
          "format --check-formatted",
          "deps.unlock --check-unused",
          "compile --warnings-as-errors",
          "credo --strict",
          "test --warnings-as-errors"
        ]
      ]
    ]
  end

  def cli, do: [preferred_envs: [check: :test]]

  def application do
    [
      extra_applications: [:logger, :crypto],
      mod: {Sipper.Application, []}
    ]
  end

  defp deps do
    [
      {:lynx, "~> 0.3.0", only: [:dev, :test], runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false}
    ]
  end
end
