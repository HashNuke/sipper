defmodule Sipper.MixProject do
  use Mix.Project

  @version "0.8.0"
  @source_url "https://github.com/HashNuke/sipper"

  def project do
    [
      app: :sipper,
      version: @version,
      description: "Pure Elixir SIP signaling for registration, calling and dialog management.",
      source_url: @source_url,
      package: [
        licenses: ["Apache-2.0"],
        links: %{"GitHub" => @source_url},
        authors: ["Akash Manohar John"],
        files: ~w(lib docs mix.exs README.md CHANGELOG.md LICENSE NOTICE)
      ],
      docs: [
        main: "readme",
        assets: %{"docs/assets" => "docs/assets"},
        extras: [{"README.md", title: "Sipper"} | ~w(
          docs/managed-calls.md
          docs/peer-compatibility.md
          docs/incoming-calls.md
          docs/registration.md
          docs/asterisk.md
          docs/protocol-support.md
          docs/low-level.md
          docs/development.md
          CHANGELOG.md
        )],
        source_ref: "v#{@version}"
      ],
      elixir: "~> 1.19",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      aliases: [
        setup: ["deps.get --check-locked", &prepare_lynx/1],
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

  def cli, do: [preferred_envs: [setup: :test, check: :test]]

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  def application do
    [
      extra_applications: [:logger, :ssl, :public_key, :crypto],
      mod: {Sipper.Application, []}
    ]
  end

  # Lynx 0.3.0 reads stdin on another thread during worker shutdown.
  # Avoid the glibc exit deadlock after the result is flushed (glibc #31841).
  defp prepare_lynx(_) do
    if :os.type() == {:unix, :linux} do
      path = Path.join(Mix.Project.deps_paths()[:lynx], "Lean/Lynx/Runner/Command.lean")
      source = File.read!(path)
      original = "stdout.flush\n  IO.Process.exit 0"
      fixed = "stdout.flush\n  IO.Process.forceExit 0"

      cond do
        String.contains?(source, fixed) ->
          :ok

        String.contains?(source, original) ->
          Mix.shell().info("Applying Lynx 0.3.0 Linux worker shutdown fix")
          File.write!(path, String.replace(source, original, fixed, global: false))

        true ->
          Mix.raise("Unexpected Lynx worker source. Review the Linux shutdown fix.")
      end
    end
  end

  defp deps do
    [
      {:lynx, "0.3.0", only: :test},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false}
    ]
  end
end
