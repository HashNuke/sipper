defmodule SipperBench.Residency do
  @moduledoc false

  alias SipperBench.{Owner, Peer, Sample, Smoke, Snapshot, Trial}

  @type point :: {1 | 10 | 100, 1 | 10 | 50 | 100 | 200}

  @spec matrix() :: [point()]
  def matrix, do: [{1, 100}, {1, 1}, {1, 200}, {1, 10}, {1, 50}, {10, 100}, {100, 100}]

  @spec assignments([a], non_neg_integer()) :: [a] when a: var
  def assignments(accounts, total) do
    count = length(accounts)

    unless {count, total} in matrix() or (total == 0 and count in [1, 10, 100]) do
      raise ArgumentError, "unsupported residency point"
    end

    accounts |> Stream.cycle() |> Enum.take(total)
  end

  @spec ready?(Snapshot.counts(), non_neg_integer()) :: boolean()
  def ready?(counts, total) do
    counts.calls == total and counts.dialogs == total and counts.managed == total and
      counts.owner_monitors == total and
      Enum.all?(
        [:acks, :ack_groups, :by_ref, :transactions, :pending, :owed_answers, :udp_pins],
        &(counts[&1] == 0)
      )
  end

  @spec hold(pid(), non_neg_integer()) :: :ok
  def hold(coordinator, timeout) do
    send(coordinator, {:resident, self()})

    receive do
      :release -> :ok
    after
      timeout -> raise "release deadline"
    end
  end

  @spec run(pos_integer(), non_neg_integer()) :: :ok
  def run(count, total) do
    {:ok, _} = Application.ensure_all_started(:sipper)
    :erlang.system_flag(:scheduler_wall_time, true)
    targets = assignments(Enum.to_list(1..count), total)
    accounts = Map.new(1..count, &{&1, account(&1)})
    peer = if total > 0, do: Peer.start("rate", total, ["-key", "delay", "0"], :sweep)
    before = Sample.udp()
    start = now()
    tasks = establish(Enum.map(targets, &Map.fetch!(accounts, &1)), start)
    uas = Map.values(accounts)
    settle(uas, total, start + 60_000)
    discard_output(peer)
    plateau = now()
    IO.puts(JSON.encode!(%{plateau: total, accounts: count, setup_ms: plateau - start}))

    samples =
      Enum.reduce(0..59, %{}, fn i, stats ->
        sample(uas, peer, total, plateau + i * 1000 + 500, stats)
      end)

    wait(plateau + 60_000)
    teardown = now()
    deadlines = Trial.deadlines(teardown + total * 100)
    release(tasks, teardown, deadlines.terminal)
    ended = now()
    counters = if peer, do: verify_peer(peer, total, deadlines.peer)
    Enum.each(uas, &Smoke.drain(&1, deadlines.retirement))

    Enum.each(uas, fn ua ->
      left = min(5000, deadlines.close - now())
      if left <= 0, do: raise("close deadline")
      :ok = Sipper.close(ua, left)
    end)

    final = Sample.udp()

    for key <- [:udp_errors, :no_port, :rcvbuf_errors, :sndbuf_errors] do
      if final[key] != before[key], do: raise("UDP error #{key}")
    end

    IO.puts(
      JSON.encode!(%{
        profile: "residency",
        accounts: count,
        completed: total,
        peer: counters,
        plateau_ms: teardown - plateau,
        teardown_ms: ended - teardown,
        drain_ms: now() - ended,
        samples: samples,
        retired: true,
        udp_before: before,
        udp_after: final
      })
    )
  end

  @spec account(pos_integer()) :: pid()
  defp account(id) do
    {:ok, pid} =
      Sipper.start_link(
        account: [aor: "sip:res#{id}@127.0.0.1", next_hop: {{127, 0, 0, 1}, 5068}]
      )

    pid
  end

  @spec establish([pid()], integer()) :: [Task.t()]
  defp establish(accounts, start) do
    prefix = Trial.prefix()
    parent = self()
    hold = fn -> hold(parent, 150_000) end

    tasks =
      Enum.with_index(accounts, fn ua, i ->
        due = start + i * 100
        wait(due)

        Task.async(fn ->
          Owner.call(ua, Trial.token(prefix, i), due, due + 100, hold)
        end)
      end)

    limit = start + length(tasks) * 100 + 6000

    Enum.each(tasks, fn %{pid: pid, ref: ref} ->
      receive do
        {:resident, ^pid} -> :ok
        {^ref, error} -> raise "setup failed #{inspect(error)}"
      after
        max(0, limit - now()) -> raise "setup deadline"
      end
    end)

    tasks
  end

  @spec settle([pid()], non_neg_integer(), integer()) :: :ok
  defp settle(accounts, total, deadline) do
    counts = Snapshot.accounts(accounts)

    cond do
      now() >= deadline ->
        raise "setup retention #{inspect(counts)}"

      ready?(counts, total) ->
        :ok

      true ->
        Process.sleep(250)
        settle(accounts, total, deadline)
    end
  end

  @spec discard_output(port() | pid() | nil) :: :ok
  def discard_output(nil), do: :ok

  def discard_output(peer) do
    receive do
      {^peer, {:data, _}} -> discard_output(peer)
    after
      0 -> :ok
    end
  end

  @spec sample([pid()], port() | nil, non_neg_integer(), integer(), Sample.rollup()) ::
          Sample.rollup()
  defp sample(accounts, peer, total, due, stats) do
    wait(due)
    start = now()
    discard_output(peer)
    counts = Snapshot.accounts(accounts)
    unless ready?(counts, total), do: raise("plateau changed #{inspect(counts)}")

    if Enum.any?([:account_queue, :worker_queue, :endpoint_queue], &(counts[&1] >= 4096)),
      do: raise("queue cap")

    reading =
      Sample.runtime(peer)
      |> Map.merge(counts)
      |> Map.merge(Sample.charges("/sys/fs/cgroup/memory.stat"))
      |> Map.put(:container, Sample.container("/sys/fs/cgroup/memory.current"))

    elapsed = now() - start
    unless Sample.valid?(start - due, elapsed), do: raise("late plateau sample")
    Sample.combine(stats, Map.merge(reading, %{late: start - due, probe_ms: elapsed}))
  end

  @spec release([Task.t()], integer(), integer()) :: :ok
  defp release(tasks, start, deadline) do
    tasks
    |> Enum.with_index()
    |> Enum.each(fn {task, i} ->
      due = start + i * 100
      wait(due)
      if now() >= due + 100, do: raise("release missed")
      send(task.pid, :release)
    end)

    Enum.each(tasks, fn task ->
      {:ok, _} = Task.await(task, max(0, deadline - now()))
    end)
  end

  @spec verify_peer(port(), pos_integer(), integer()) :: Peer.service_counts()
  defp verify_peer(peer, total, deadline) do
    %{
      success: ^total,
      first_invites: ^total,
      failed: 0,
      retransmissions: 0,
      status: 0,
      service: %{count: ^total}
    } = Peer.totals(peer, false, deadline)
  end

  @spec wait(integer()) :: :ok
  defp wait(due), do: Process.sleep(max(0, due - now()))
  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
