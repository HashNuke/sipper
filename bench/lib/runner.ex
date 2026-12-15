defmodule SipperBench.Runner do
  @moduledoc false
  alias SipperBench.{Control, Metrics, Owner, Peer, Sample, Smoke, Snapshot, Trial}
  @type result :: Owner.result() | {:crash, atom()}
  @type state :: %{
          trial: Trial.t(),
          account: pid() | nil,
          peer: port() | nil,
          peer_exit: integer() | nil,
          start: integer(),
          prefix: binary(),
          active: %{reference() => {reference(), non_neg_integer()}},
          slot: non_neg_integer(),
          missed: non_neg_integer(),
          rejected: non_neg_integer(),
          completed: non_neg_integer(),
          admitted: non_neg_integer(),
          connected: non_neg_integer(),
          censored: non_neg_integer(),
          measured_lost: non_neg_integer(),
          failed_terminal: non_neg_integer(),
          probe: reference() | nil,
          failures: %{atom() => pos_integer()},
          cohorts: %{Trial.window() => Metrics.t()},
          cohort_lost: %{Trial.window() => non_neg_integer()},
          measured: Metrics.t(),
          all: Metrics.t(),
          peak: non_neg_integer(),
          sample_at: non_neg_integer(),
          windows: %{Trial.window() => Sample.rollup()}
        }

  @spec initial(Trial.t(), pid() | nil, port() | nil, integer()) :: state()
  def initial(t, account, peer, start) do
    %{
      trial: t,
      account: account,
      peer: peer,
      peer_exit: nil,
      start: start,
      prefix: Trial.prefix(),
      active: %{},
      slot: 0,
      missed: 0,
      rejected: 0,
      completed: 0,
      admitted: 0,
      connected: 0,
      censored: 0,
      measured_lost: 0,
      failed_terminal: 0,
      probe: nil,
      failures: %{},
      cohorts: %{},
      cohort_lost: %{},
      measured: %{},
      all: %{},
      peak: 0,
      sample_at: 500,
      windows: %{}
    }
  end

  @spec exercise(Trial.t(), pid() | nil, port() | nil) :: state()
  def exercise(t, account, peer) do
    :erlang.system_flag(:scheduler_wall_time, true)
    state = initial(t, account, peer, now() + 50)
    drive(state)
  end

  @spec record(state(), non_neg_integer(), result()) :: state()
  def record(s, due, {:ok, times}) do
    measured = if due >= 60_000, do: observe(s.measured, times), else: s.measured

    %{
      s
      | completed: s.completed + 1,
        admitted: s.admitted + 1,
        connected: s.connected + 1,
        cohorts: cohort(s, due, times),
        measured: measured,
        all: observe(s.all, times)
    }
  end

  def record(s, due, {:error, :expired_slot}), do: lost(%{s | missed: s.missed + 1}, due)

  def record(s, due, {:error, :admission_unknown}),
    do: record(s, due, {:censored, :submitted, :admission_unknown})

  def record(s, due, {:error, kind}), do: record(s, due, {:failed, :submitted, kind})
  def record(s, due, {:crash, _}), do: record(s, due, {:censored, :submitted, :owner_crash})

  def record(s, due, {status, stage, kind}) do
    next = %{
      s
      | admitted: s.admitted + if(stage == :submitted, do: 0, else: 1),
        connected: s.connected + if(stage == :connected, do: 1, else: 0),
        censored: s.censored + if(status == :censored, do: 1, else: 0),
        failed_terminal:
          s.failed_terminal + if(status == :failed and stage != :submitted, do: 1, else: 0),
        failures: Map.update(s.failures, kind, 1, &(&1 + 1))
    }

    if not is_map_key(s.failures, kind) do
      IO.puts(JSON.encode!(%{failure: kind, stage: stage, status: status, due: due}))
    end

    lost(next, due)
  end

  @spec cohort(state(), non_neg_integer(), Sample.reading()) :: %{Trial.window() => Metrics.t()}
  defp cohort(%{trial: %{duration: 1800}, cohorts: cohorts}, due, times) do
    key = Trial.window(due, 1800)
    Map.put(cohorts, key, observe(Map.get(cohorts, key, %{}), times))
  end

  defp cohort(s, _, _), do: s.cohorts

  @spec lost(state(), integer()) :: state()
  defp lost(s, due) do
    next = if due >= 60_000, do: %{s | measured_lost: s.measured_lost + 1}, else: s

    if s.trial.duration == 1800 do
      key = Trial.window(due, 1800)
      %{next | cohort_lost: Map.update(s.cohort_lost, key, 1, &(&1 + 1))}
    else
      next
    end
  end

  @spec observe(Metrics.t(), Sample.reading()) :: Metrics.t()
  defp observe(metrics, times) do
    Enum.reduce(times, metrics, fn {name, ms}, acc -> Metrics.record(acc, name, ms) end)
  end

  @spec drive(state()) :: state()
  defp drive(s) do
    elapsed = now() - s.start

    cond do
      elapsed > Trial.deadlines(s.trial.duration * 1000).terminal ->
        abort(s, "terminal deadline")

      elapsed >= s.sample_at ->
        sample(s, elapsed) |> drive()

      s.trial.profile == "rate_stall" and elapsed >= 70_000 and elapsed < 72_100 ->
        receive_result(s, 72_100 - elapsed)

      true ->
        step(s, Trial.plan(elapsed, s.slot, map_size(s.active), s.trial))
    end
  end

  @spec sample(state(), integer()) :: state()
  defp sample(s, elapsed) do
    if s.probe, do: abort(s, "sampler stalled")

    info = %{
      visible: map_size(s.active),
      late: elapsed - s.sample_at,
      started: s.slot - s.missed - s.rejected,
      completed: s.completed,
      missed: s.missed,
      rejected: s.rejected
    }

    window = Trial.window(s.sample_at, s.trial.duration)
    %{account: account, peer: peer} = s
    {_, ref} = spawn_monitor(fn -> exit({:sample, window, probe(account, peer, info)}) end)
    %{s | probe: ref, sample_at: s.sample_at + 1000}
  end

  @spec probe(pid() | nil, port() | nil, Sample.reading()) :: Sample.reading()
  defp probe(account, peer, info) do
    start = now()
    accounts = if account, do: Snapshot.accounts([account]), else: %{}

    snapshot =
      Sample.runtime(peer) |> Map.merge(accounts) |> Map.merge(Sample.udp()) |> Map.merge(info)

    Map.put(snapshot, :probe_ms, now() - start)
  end

  @spec sampled(state(), Trial.window(), Sample.reading()) :: state()
  defp sampled(s, window, reading) do
    if not Sample.valid?(reading.late, reading.probe_ms), do: abort(s, "sample interference")

    if Enum.any?([:transactions, :by_ref], &(Map.get(reading, &1, 0) > 16_384)),
      do: abort(s, "retention cap")

    if Enum.any?(
         [:worker_queue, :account_queue, :endpoint_queue],
         &(Map.get(reading, &1, 0) >= 4096)
       ),
       do: abort(s, "queue cap")

    stats = Sample.combine(Map.get(s.windows, window, %{}), reading)
    if rem(stats.visible.n, 30) == 0, do: IO.puts(JSON.encode!(%{partial: reading}))
    drive(%{s | probe: nil, windows: Map.put(s.windows, window, stats)})
  end

  @spec abort(state(), binary()) :: no_return()
  defp abort(s, reason) do
    IO.puts(
      JSON.encode!(%{abort: reason, remaining: map_size(s.active), partial: summary(s, nil, 0)})
    )

    raise reason
  end

  @spec step(state(), Trial.action()) :: state()
  defp step(s, {:wait, ms}), do: receive_result(s, ms)

  defp step(%{trial: %{duration: 1800}} = s, {:skip, n}) do
    updated =
      Enum.reduce(s.slot..(s.slot + n - 1)//1, s, fn slot, acc ->
        lost(acc, div(slot * 1000, s.trial.rate))
      end)

    drive(%{updated | slot: s.slot + n, missed: s.missed + n})
  end

  defp step(s, {:skip, n}) do
    measured = min(n, max(0, s.slot + n - 60 * s.trial.rate))

    drive(%{
      s
      | slot: s.slot + n,
        missed: s.missed + n,
        measured_lost: s.measured_lost + measured
    })
  end

  defp step(s, {:reject, 1}),
    do:
      drive(
        lost(%{s | slot: s.slot + 1, rejected: s.rejected + 1}, div(s.slot * 1000, s.trial.rate))
      )

  defp step(s, {:send, due}) do
    %{account: account, start: start, trial: t} = s
    token = Trial.token(s.prefix, s.slot)
    expires = start + div((s.slot + 1) * 1000, t.rate)

    parent = self()
    job = make_ref()

    {_, ref} =
      spawn_monitor(fn ->
        result = attempt(t.profile, account, token, start + due, expires)
        send(parent, {:outcome, job, result})
      end)

    active = Map.put(s.active, job, {ref, due})
    drive(%{s | slot: s.slot + 1, active: active, peak: max(s.peak, map_size(active))})
  end

  defp step(s, :drain) when map_size(s.active) == 0 and is_nil(s.probe) do
    remaining = s.start + s.trial.duration * 1000 - now()
    if remaining > 0, do: receive_result(s, remaining), else: s
  end

  defp step(s, :drain), do: receive_result(s, 100)

  @spec receive_result(state(), non_neg_integer()) :: state()
  defp receive_result(s, ms) do
    wait = min(ms, max(0, s.start + s.sample_at - now()))

    receive do
      {:DOWN, ref, :process, _, {:sample, window, reading}} when ref == s.probe ->
        sampled(s, window, reading)

      {:DOWN, ref, :process, _, _} when ref == s.probe ->
        abort(s, "probe failure")

      {:outcome, job, result} when is_map_key(s.active, job) ->
        {{monitor, due}, active} = Map.pop!(s.active, job)
        Process.demonitor(monitor, [:flush])
        record(%{s | active: active}, due, result) |> drive()

      {:DOWN, ref, :process, _, _} ->
        {job, {_, due}} = Enum.find(s.active, fn {_, {monitor, _}} -> monitor == ref end)
        record(%{s | active: Map.delete(s.active, job)}, due, {:crash, :owner}) |> drive()

      {port, {:data, _}} when port == s.peer ->
        drive(s)

      {port, {:exit_status, status}} when port == s.peer ->
        if s.slot < s.trial.total,
          do: abort(s, "early peer exit #{status}"),
          else: drive(%{s | peer_exit: status})

      _ ->
        abort(s, "unknown driver message")
    after
      wait -> drive(s)
    end
  end

  @spec attempt(binary(), pid() | nil, binary(), integer(), integer()) :: result()
  def attempt(profile, account, token, due, expires) do
    cond do
      now() >= expires ->
        {:error, :expired_slot}

      profile == "driver" ->
        {:ok, %{lag: now() - due}}

      profile == "peer" ->
        lag = now() - due
        times = Control.call(token, 2000, due)
        {:ok, Map.put(times, :lag, lag)}

      true ->
        Owner.call(account, token, due, expires)
    end
  end

  @spec run(Trial.t()) :: :ok
  def run(t) do
    {:ok, _} = Application.ensure_all_started(:sipper)
    {account, peer} = start_participants(t)
    before = Sample.udp()

    IO.puts(
      JSON.encode!(%{
        settings: t,
        deadline: Trial.timeout(t),
        drain_budget: Trial.deadlines(0),
        hold_ms: 2000,
        setup_ms: 5000
      })
    )

    s = exercise(t, account, peer)

    IO.puts(
      JSON.encode!(%{
        terminal: s.completed,
        missed: s.missed,
        rejected: s.rejected,
        failures: s.failures
      })
    )

    deadlines = Trial.deadlines(s.start + t.duration * 1000)

    if s.peer_exit, do: send(self(), {peer, {:exit_status, s.peer_exit}})

    counters =
      if peer, do: Peer.totals(peer, s.completed < t.total, min(deadlines.peer, now() + 6000))

    if account do
      Smoke.drain(account, deadlines.retirement)

      if t.duration == 1800 do
        IO.puts(
          JSON.encode!(%{retirement: Snapshot.accounts([account]), carriers: Sample.carriers()})
        )
      end

      remaining = min(5000, deadlines.close - now())
      if remaining <= 0, do: abort(s, "close deadline")
      :ok = Sipper.close(account, remaining)
    end

    final = Sample.udp()

    udp =
      for key <- [:udp_errors, :no_port, :rcvbuf_errors, :sndbuf_errors],
          into: %{},
          do: {key, final[key] - before[key]}

    result = summary(s, counters, now() - s.start - t.duration * 1000)
    IO.puts(JSON.encode!(Map.merge(result, %{udp: udp, retired: true})))
  end

  @spec start_participants(Trial.t()) :: {pid() | nil, port() | nil}
  defp start_participants(t) do
    mode = if t.duration == 1800, do: :soak, else: :sweep

    peer =
      if t.profile not in ["driver", "idle"] do
        delay = if t.profile == "rate_delay", do: "550", else: "0"

        Peer.start(
          if(t.profile == "rate_delay", do: "rate_delay", else: "rate"),
          t.total,
          ["-key", "delay", delay],
          mode
        )
      end

    account =
      if t.profile not in ["driver", "peer"] do
        {:ok, ua} =
          Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, 5068}])

        ua
      end

    {account, peer}
  end

  @spec summary(state(), Peer.service_counts() | nil, integer()) :: map()
  def summary(s, counters, drain) do
    %{
      profile: s.trial.profile,
      rate: s.trial.rate,
      duration: s.trial.duration,
      scheduled: s.trial.total,
      admitted: s.admitted,
      connected: s.connected,
      censored: s.censored,
      measured_lost: s.measured_lost,
      failed_terminal: s.failed_terminal,
      started: s.slot - s.missed - s.rejected,
      completed: s.completed,
      missed: s.missed,
      rejected: s.rejected,
      peak: s.peak,
      failures: s.failures,
      windows: s.windows,
      cohort_lost: s.cohort_lost,
      cohorts: Map.new(s.cohorts, fn {name, metrics} -> {name, Metrics.summary(metrics)} end),
      measured: Metrics.summary(s.measured),
      all: Metrics.summary(s.all),
      peer: counters,
      drain_ms: drain
    }
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
