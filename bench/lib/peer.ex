defmodule SipperBench.Peer do
  @moduledoc false
  @type counts :: %{
          first_invites: non_neg_integer(),
          success: non_neg_integer(),
          failed: non_neg_integer(),
          retransmissions: non_neg_integer()
        }

  @type direction :: :outbound | :inbound
  @type evidence :: %{
          first_invites: non_neg_integer(),
          success: non_neg_integer(),
          failed: non_neg_integer(),
          retransmissions: non_neg_integer(),
          repeated_200: non_neg_integer(),
          peer_timings: map()
        }
  @spec join([binary()], [binary()], direction()) :: :ok | :mismatch
  def join(rows, tokens, direction) do
    dialogs =
      for row <- rows,
          [token, id, _other_tag, token_tag] <- [tags(String.split(row), direction)],
          token == token_tag,
          do: {token, id}

    {matched, ids} = Enum.unzip(dialogs)

    if length(rows) == length(tokens) and Enum.sort(matched) == Enum.sort(tokens) and
         Enum.uniq(ids) == ids and Enum.uniq(tokens) == tokens, do: :ok, else: :mismatch
  end

  @spec tags([binary()], direction()) :: [binary()]
  defp tags([token, id, from, to, from, to, from, to], :outbound), do: [token, id, from, to]
  defp tags([_, _, _, _] = row, :inbound), do: row
  defp tags(_, _), do: []

  @spec pacing([integer()]) :: {:ok | :error, non_neg_integer()} | :error
  def pacing([first | _] = starts) do
    drift =
      starts
      |> Enum.with_index()
      |> Enum.map(fn {t, i} -> abs(t - first - i * 1000) end)
      |> Enum.max()

    if drift <= 100 and first in 0..1500, do: {:ok, drift}, else: {:error, drift}
  end

  def pacing(_), do: :error

  @type timing_result :: {:ok, [binary()], map()} | {:error, :bad_timing | map()}
  @spec timed([binary()], [binary()], direction()) :: timing_result()
  def timed(rows, _, :outbound), do: {:ok, rows, %{}}

  def timed(rows, tokens, :inbound) do
    {starts, dialogs} = Enum.split_with(rows, &String.starts_with?(&1, "start "))

    {attempts, ticks} =
      Enum.map(starts, fn row ->
        ["start", token, clock] = String.split(row)
        {token, String.to_integer(clock)}
      end)
      |> Enum.unzip()

    true = Enum.sort(attempts) == Enum.sort(tokens)

    case pacing(ticks) do
      {:ok, drift} ->
        timing_records(dialogs, Map.new(Enum.zip(attempts, ticks)), hd(ticks), drift)

      {:error, drift} ->
        {:error, %{first: hd(ticks), max_drift: drift}}

      :error ->
        {:error, :bad_timing}
    end
  rescue
    _ in [MatchError, ArgumentError, KeyError] -> {:error, :bad_timing}
  end

  @spec timing_records([binary()], %{binary() => integer()}, integer(), non_neg_integer()) ::
          timing_result()
  defp timing_records(dialogs, times, first, drift) do
    {records, h} =
      Enum.map_reduce(dialogs, %{}, fn row, acc ->
        [token, id, tag, local, finish] = String.split(row)
        duration = String.to_integer(finish) - Map.fetch!(times, token)
        true = duration >= 0

        {Enum.join([token, id, tag, local], " "),
         SipperBench.Metrics.record(acc, :setup, duration)}
      end)

    {:ok, records, %{max_drift: drift, first: first, setup: SipperBench.Metrics.summary(h).setup}}
  end

  @spec stats(binary()) :: counts()
  def stats(csv) do
    [header | data] = String.split(csv, "\n", trim: true)
    fields = Map.new(Enum.zip(String.split(header, ";"), String.split(List.last(data), ";")))

    %{
      first_invites:
        String.to_integer(Map.fetch!(fields, "IncomingCall(C)")) +
          String.to_integer(Map.fetch!(fields, "OutgoingCall(C)")),
      success: String.to_integer(Map.fetch!(fields, "SuccessfulCall(C)")),
      failed: String.to_integer(Map.fetch!(fields, "FailedCall(C)")),
      retransmissions: String.to_integer(Map.fetch!(fields, "Retransmissions(C)"))
    }
  end

  @type mode :: :smoke | :sweep | :soak
  @spec args(binary(), pos_integer(), [binary()], mode()) :: [binary()]
  def args(scenario, count, extra, mode) do
    log = if mode == :smoke, do: ["-trace_logs", "-log_file", "/tmp/dialogs"], else: []

    [
      "-sf",
      "/src/bench/scenarios/#{scenario}.xml",
      "-i",
      "127.0.0.1",
      "-p",
      "5068",
      "-nostdin",
      "-m",
      to_string(count),
      "-l",
      "256",
      "-trace_stat",
      "-stf",
      "/tmp/stats",
      "-fd",
      "1s",
      "-timer_resol",
      "1",
      "-timeout",
      Map.fetch!(%{smoke: "95s", sweep: "270s", soak: "2010s"}, mode),
      "-timeout_error"
    ] ++ log ++ extra
  end

  @spec start(binary(), pos_integer(), [binary()], mode()) :: port()
  def start(scenario, count, extra, mode \\ :smoke) do
    args = args(scenario, count, extra, mode)

    port =
      Port.open({:spawn_executable, "/bin/sipp"}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: args
      ])

    ready(port, 100, "")
    port
  end

  @spec ready(port(), non_neg_integer(), binary()) :: :ok
  defp ready(_, 0, output), do: raise("SIPp startup #{output}")

  defp ready(port, n, output) do
    if String.contains?(File.read!("/proc/net/udp"), "0100007F:13CC") do
      :ok
    else
      receive do
        {^port, {:data, line}} -> ready(port, n - 1, String.slice(output <> line, 0, 300))
        {^port, {:exit_status, status}} -> raise("SIPp quit #{status} #{output}")
      after
        20 -> ready(port, n - 1, output)
      end
    end
  end

  @spec records(binary()) :: {non_neg_integer(), [binary()]}
  def records(data) do
    {repeats, rows} =
      data |> String.split(["\r\n", "\n"], trim: true) |> Enum.split_with(&(&1 == "repeat"))

    {length(repeats), rows}
  end

  @spec finish(port(), [binary()], direction()) :: evidence()
  def finish(port, tokens, direction) do
    receive do
      {^port, {:data, _}} ->
        finish(port, tokens, direction)

      {^port, {:exit_status, 0}} ->
        counts = stats(File.read!("/tmp/stats"))
        IO.puts(JSON.encode!(%{peer_totals: counts}))
        {n, rows} = records(File.read!("/tmp/dialogs"))

        {rows, timings} =
          case timed(rows, tokens, direction) do
            {:ok, matched, times} ->
              {matched, times}

            {:error, evidence} ->
              IO.puts(JSON.encode!(%{invalid_peer_timing: evidence}))
              raise "invalid peer timing"
          end

        if join(rows, tokens, direction) != :ok,
          do:
            raise(
              "dialog mismatch rows=#{length(rows)} widths=#{inspect(Enum.map(Enum.take(rows, 3), &length(String.split(&1))))} repeats=#{n}"
            )

        Map.merge(counts, %{repeated_200: n, peer_timings: timings})

      {^port, {:exit_status, status}} ->
        IO.puts(JSON.encode!(%{peer_exit: status}))
        raise("SIPp failed #{status}")
    after
      6000 -> raise "peer timeout"
    end
  end

  @spec totals(port(), boolean()) :: counts()
  def totals(port, partial) do
    if partial do
      case Port.info(port, :os_pid) do
        {:os_pid, pid} ->
          {_, 0} = System.cmd("sh", ["-ec", "kill -USR1 $1", "peer", to_string(pid)])

        nil ->
          :ok
      end
    end

    await_exit(port)
  end

  @spec await_exit(port()) :: counts()
  defp await_exit(port) do
    receive do
      {^port, {:data, _}} ->
        await_exit(port)

      {^port, {:exit_status, status}} ->
        counters = stats(File.read!("/tmp/stats"))
        IO.puts(JSON.encode!(%{peer: counters, exit: status}))
        0 = status
        counters
    after
      6000 -> raise "peer timeout"
    end
  end
end
