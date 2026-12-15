defmodule SipperBench.Peer do
  @moduledoc false
  @type counts :: %{
          success: non_neg_integer(),
          failed: non_neg_integer(),
          retransmissions: non_neg_integer()
        }

  @spec join([binary()], [binary()]) :: :ok | :mismatch
  def join(rows, tokens) do
    dialogs =
      for row <- rows,
          [token, id, from, to] <- [tags(String.split(row))],
          token == to,
          do: {token, {id, from, to}}

    {matched, ids} = Enum.unzip(dialogs)

    if length(rows) == length(tokens) and Enum.sort(matched) == Enum.sort(tokens) and
         Enum.uniq(ids) == ids and Enum.uniq(tokens) == tokens, do: :ok, else: :mismatch
  end

  @spec tags([binary()]) :: [binary()]
  defp tags([token, id, from, to, from, to, from, to]), do: [token, id, from, to]
  defp tags(row), do: row

  @spec stats(binary()) :: counts()
  def stats(csv) do
    [header | data] = String.split(csv, "\n", trim: true)
    fields = Map.new(Enum.zip(String.split(header, ";"), String.split(List.last(data), ";")))

    %{
      success: String.to_integer(Map.fetch!(fields, "SuccessfulCall(C)")),
      failed: String.to_integer(Map.fetch!(fields, "FailedCall(C)")),
      retransmissions: String.to_integer(Map.fetch!(fields, "Retransmissions(C)"))
    }
  end

  @spec start(binary(), pos_integer(), [binary()]) :: port()
  def start(scenario, count, extra) do
    args =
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
        "-trace_logs",
        "-log_file",
        "/tmp/dialogs",
        "-trace_stat",
        "-stf",
        "/tmp/stats",
        "-fd",
        "1s",
        "-timer_resol",
        "1",
        "-timeout",
        "270s",
        "-timeout_error"
      ] ++ extra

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

  @spec finish(port(), [binary()]) :: map()
  def finish(port, tokens) do
    receive do
      {^port, {:data, _}} ->
        finish(port, tokens)

      {^port, {:exit_status, 0}} ->
        {n, rows} = records(File.read!("/tmp/dialogs"))

        if join(rows, tokens) != :ok,
          do:
            raise(
              "dialog mismatch rows=#{length(rows)} widths=#{inspect(Enum.map(Enum.take(rows, 3), &length(String.split(&1))))} repeats=#{n}"
            )

        Map.put(stats(File.read!("/tmp/stats")), :repeated_200, n)

      {^port, {:exit_status, status}} ->
        raise("SIPp failed #{status}")
    after
      6000 -> raise "peer timeout"
    end
  end
end
