defmodule SipperBench.Sample do
  @moduledoc false

  @type reading :: %{atom() => integer()}
  @type rollup :: %{
          atom() => %{
            first: integer(),
            last: integer(),
            min: integer(),
            max: integer(),
            sum: integer(),
            n: pos_integer()
          }
        }

  @spec combine(rollup(), reading()) :: rollup()
  def combine(acc, sample) do
    Enum.reduce(sample, acc, fn {name, v}, values ->
      Map.update(values, name, %{first: v, last: v, min: v, max: v, sum: v, n: 1}, fn a ->
        %{a | last: v, min: min(v, a.min), max: max(v, a.max), sum: a.sum + v, n: a.n + 1}
      end)
    end)
  end

  @spec valid?(non_neg_integer(), non_neg_integer()) :: boolean()
  def valid?(late, probe), do: late < 500 and probe < 500

  @spec udp() :: reading()
  def udp do
    [_, values] =
      File.read!("/proc/net/snmp")
      |> String.split("\n")
      |> Enum.filter(&String.starts_with?(&1, "Udp:"))

    [_, rx, no_port, errors, tx, rcvbuf, sndbuf | _] = String.split(values)

    Map.new(
      [
        rx: rx,
        tx: tx,
        no_port: no_port,
        udp_errors: errors,
        rcvbuf_errors: rcvbuf,
        sndbuf_errors: sndbuf
      ],
      fn {k, v} -> {k, String.to_integer(v)} end
    )
  end

  @spec charges(Path.t()) :: reading()
  def charges(path) do
    stats =
      for line <- File.stream!(path),
          [key, bytes] = String.split(line),
          key in ["anon", "file", "shmem"],
          into: %{},
          do: {key, String.to_integer(bytes)}

    %{
      container_anon: Map.fetch!(stats, "anon"),
      container_file: Map.fetch!(stats, "file"),
      container_shmem: Map.fetch!(stats, "shmem")
    }
  end

  @spec container(Path.t()) :: non_neg_integer()
  def container(path), do: path |> File.read!() |> String.trim() |> String.to_integer()

  @spec carriers() :: non_neg_integer()
  def carriers do
    :erlang.system_info(:alloc_util_allocators)
    |> Enum.map(fn name -> carrier_size(:erlang.system_info({:allocator_sizes, name})) end)
    |> Enum.sum()
  end

  @spec carrier_size(list()) :: non_neg_integer()
  def carrier_size(instances) do
    for {:instance, _, pools} <- instances,
        {kind, stats} <- pools,
        kind in [:mbcs, :sbcs],
        {:carriers_size, current, _, _} <- stats,
        reduce: 0 do
      acc -> acc + current
    end
  end

  @spec scheduler_totals([{pos_integer(), non_neg_integer(), non_neg_integer()}], pos_integer()) ::
          {non_neg_integer(), non_neg_integer()}
  def scheduler_totals(rows, count) do
    normal = Enum.filter(rows, fn {id, _, _} -> id <= count end)

    if Enum.sort(Enum.map(normal, &elem(&1, 0))) != Enum.to_list(1..count),
      do: raise(ArgumentError, "incomplete scheduler sample")

    Enum.reduce(normal, {0, 0}, fn {_, busy, total}, {b, t} -> {b + busy, t + total} end)
  end

  @spec runtime(port() | nil) :: reading()
  def runtime(peer) do
    {gc, words, _} = :erlang.statistics(:garbage_collection)
    {reductions, _} = :erlang.statistics(:reductions)

    {busy, total} =
      scheduler_totals(:erlang.statistics(:scheduler_wall_time), System.schedulers_online())

    {rss, cpu} = process("self")
    memory = :erlang.memory()

    metrics = %{
      rss: rss,
      cpu_ticks: cpu,
      reductions: reductions,
      scheduler_busy: busy,
      scheduler_total: total,
      gc: gc,
      gc_words: words,
      run_queue: :erlang.statistics(:run_queue),
      processes: :erlang.system_info(:process_count),
      binary: memory[:binary],
      ets: memory[:ets],
      process_bytes: memory[:processes],
      carriers: carriers(),
      beam: memory[:total]
    }

    case peer && Port.info(peer, :os_pid) do
      {:os_pid, pid} -> peer_metrics(metrics, pid)
      _ -> metrics
    end
  end

  @spec peer_metrics(reading(), pos_integer()) :: reading()
  defp peer_metrics(metrics, pid) do
    {rss, cpu} = process(to_string(pid))
    Map.merge(metrics, %{peer_cpu_ticks: cpu, peer_rss: rss})
  rescue
    File.Error -> metrics
  end

  @spec process(binary()) :: {non_neg_integer(), non_neg_integer()}
  defp process(pid) do
    status = File.read!("/proc/#{pid}/status")
    [_, rss] = Regex.run(~r/VmRSS:\s+(\d+)/, status)
    [_, tail] = :binary.split(File.read!("/proc/#{pid}/stat"), ") ")
    [u, s] = String.split(tail) |> Enum.slice(11, 2) |> Enum.map(&String.to_integer/1)
    {String.to_integer(rss) * 1024, u + s}
  end
end
