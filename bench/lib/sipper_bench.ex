defmodule SipperBench do
  @moduledoc false

  @type runtime :: %{
          schedulers: pos_integer(),
          dirty_cpu: pos_integer(),
          dirty_io: pos_integer(),
          otp: binary(),
          elixir: binary()
        }

  @spec runtime() :: runtime()
  def runtime do
    %{
      schedulers: System.schedulers_online(),
      dirty_cpu: :erlang.system_info(:dirty_cpu_schedulers_online),
      dirty_io: :erlang.system_info(:dirty_io_schedulers),
      otp: System.otp_release(),
      elixir: System.version()
    }
  end

  @spec run() :: :ok
  def run do
    %{schedulers: 2, dirty_cpu: 1, dirty_io: 1} = runtime()

    true =
      String.contains?(
        File.read!("/src/.tool-versions"),
        "elixir #{System.version()}-otp-#{System.otp_release()}"
      )

    IO.puts(JSON.encode!(runtime()))

    config = JSON.decode!(System.fetch_env!("BENCH_CONFIG"))

    case config["profile"] do
      "preflight" ->
        :ok

      profile when profile in ["smoke", "inbound", "delay", "noack", "stall"] ->
        SipperBench.Smoke.run(profile)

      "residency" ->
        SipperBench.Residency.run(config["accounts"], config["calls"])

      profile ->
        SipperBench.Trial.new(profile, config["rate"], config["duration"])
        |> SipperBench.Runner.run()
    end
  end
end
