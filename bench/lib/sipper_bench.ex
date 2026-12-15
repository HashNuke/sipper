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
  def run, do: guard_queues(&execute/0)

  @spec guard_queues((-> :ok)) :: :ok
  def guard_queues(work) do
    guard =
      spawn_link(fn ->
        receive do
          {:monitor, _, :long_message_queue, true} -> exit(:queue_cap)
          :stop -> :ok
        end
      end)

    previous = :erlang.system_monitor(guard, long_message_queue: {2048, 4096})

    try do
      work.()
    after
      :erlang.system_monitor(previous)
      send(guard, :stop)
    end
  end

  @spec execute() :: :ok
  defp execute do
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

      "fixtures" ->
        IO.puts(JSON.encode!(%{fixtures: SipperBench.Diagnostic.fixtures(10_000)}))

      "diagnostic" ->
        SipperBench.Diagnostic.run(config["mode"], config["rate"])

      "residency" ->
        SipperBench.Residency.run(config["accounts"], config["calls"])

      profile ->
        SipperBench.Trial.new(profile, config["rate"], config["duration"])
        |> SipperBench.Runner.run()
    end
  end
end
