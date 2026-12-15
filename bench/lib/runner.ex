defmodule SipperBench.Runner do
  @moduledoc false
  alias SipperBench.{Control, Metrics, Peer, Sample, Smoke, Snapshot, Trial}
  @type result :: {:ok, Sample.reading()} | {:error, atom()}
  @type state :: %{
          trial: Trial.t(),
          account: pid() | nil,
          peer: port() | nil,
          start: integer(),
          prefix: binary(),
          active: %{reference() => non_neg_integer()},
          slot: non_neg_integer(),
          missed: non_neg_integer(),
          rejected: non_neg_integer(),
          completed: non_neg_integer(),
          failures: %{atom() => pos_integer()},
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
      start: start,
      prefix: "b" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower),
      active: %{},
      slot: 0,
      missed: 0,
      rejected: 0,
      completed: 0,
      failures: %{},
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
    %{s | completed: s.completed + 1, all: observe(s.all, times), measured: measured}
  end

  def record(s, _, {:error, :expired_slot}), do: %{s | missed: s.missed + 1}

  def record(s, _, {:error, kind}),
    do: %{s | failures: Map.update(s.failures, kind, 1, &(&1 + 1))}

  @spec observe(Metrics.t(), Sample.reading()) :: Metrics.t()
  defp observe(metrics, times) do
    Enum.reduce(times, metrics, fn {name, ms}, acc -> Metrics.record(acc, name, ms) end)
  end

  @spec drive(state()) :: state()
  defp drive(s) do
    elapsed = now() - s.start

    cond do
      elapsed > s.trial.duration * 1000 + 40_000 -> raise "terminal deadline"
      elapsed >= s.sample_at -> sample(s, elapsed) |> drive()
      true -> step(s, Trial.plan(elapsed, s.slot, map_size(s.active), s.trial))
    end
  end

  @spec sample(state(), integer()) :: state()
  defp sample(s, elapsed) do
    true = elapsed - s.sample_at < 500
    accounts = if s.account, do: Snapshot.accounts([s.account]), else: %{}

    true =
      Map.get(accounts, :by_ref, 0) <= 16_384 and Map.get(accounts, :transactions, 0) <= 16_384

    true =
      Enum.all?(
        [:worker_queue, :account_queue, :endpoint_queue],
        &(Map.get(accounts, &1, 0) < 4096)
      )

    snapshot =
      Sample.runtime(s.peer)
      |> Map.merge(accounts)
      |> Map.merge(Sample.udp())
      |> Map.merge(%{
        visible: map_size(s.active),
        late: elapsed - s.sample_at,
        started: s.slot - s.missed - s.rejected,
        completed: s.completed,
        missed: s.missed,
        rejected: s.rejected
      })

    window = Trial.window(s.sample_at, s.trial.duration)
    stats = Sample.combine(Map.get(s.windows, window, %{}), snapshot)
    %{s | windows: Map.put(s.windows, window, stats), sample_at: s.sample_at + 1000}
  end

  @spec step(state(), Trial.action()) :: state()
  defp step(s, {:wait, ms}), do: receive_result(s, ms)
  defp step(s, {:skip, n}), do: drive(%{s | slot: s.slot + n, missed: s.missed + n})
  defp step(s, {:reject, n}), do: drive(%{s | slot: s.slot + n, rejected: s.rejected + n})

  defp step(s, {:send, due}) do
    %{account: account, start: start, trial: t} = s
    token = "#{s.prefix}-#{s.slot}"
    expires = start + div((s.slot + 1) * 1000, t.rate)

    {_, ref} =
      spawn_monitor(fn -> exit(attempt(t.profile, account, token, start + due, expires)) end)

    active = Map.put(s.active, ref, due)
    drive(%{s | slot: s.slot + 1, active: active, peak: max(s.peak, map_size(active))})
  end

  defp step(s, :drain) when map_size(s.active) == 0 do
    remaining = s.start + s.trial.duration * 1000 - now()
    if remaining > 0, do: receive_result(s, remaining), else: s
  end

  defp step(s, :drain), do: receive_result(s, 100)

  @spec receive_result(state(), non_neg_integer()) :: state()
  defp receive_result(s, ms) do
    wait = min(ms, max(0, s.start + s.sample_at - now()))

    receive do
      {:DOWN, ref, :process, _, result} when is_map_key(s.active, ref) ->
        {due, active} = Map.pop!(s.active, ref)
        record(%{s | active: active}, due, result) |> drive()
    after
      wait -> drive(s)
    end
  end

  @spec attempt(binary(), pid() | nil, binary(), integer(), integer()) :: result()
  def attempt(profile, account, token, due, expires) do
    if now() >= expires, do: {:error, :expired_slot}, else: attempt(profile, account, token, due)
  end

  @spec attempt(binary(), pid() | nil, binary(), integer()) :: result()
  defp attempt("driver", _, _, due), do: {:ok, %{lag: now() - due}}

  defp attempt("peer", _, token, due) do
    lag = now() - due
    times = Control.call(token, 2000)
    {:ok, Map.merge(times, %{lag: lag, scheduled: lag + times.setup})}
  end

  defp attempt("outbound", account, token, due) do
    {^token, _, times} = Smoke.outbound(account, token, due)
    {:ok, times}
  rescue
    e in MatchError ->
      case e.term do
        {:error, %Sipper.Error{kind: kind}} -> {:error, kind}
        _ -> reraise e, __STACKTRACE__
      end
  end

  @spec run(Trial.t()) :: :ok
  def run(t) do
    {:ok, _} = Application.ensure_all_started(:sipper)
    mode = if t.duration == 1800, do: :soak, else: :sweep

    peer =
      if t.profile in ["peer", "outbound"],
        do: Peer.start("outbound", t.total, ["-key", "delay", "0"], mode)

    account =
      if t.profile in ["outbound", "idle"] do
        {:ok, ua} =
          Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, 5068}])

        ua
      end

    before = Sample.udp()

    IO.puts(
      JSON.encode!(%{settings: t, deadline: Trial.timeout(t), hold_ms: 2000, setup_ms: 5000})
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

    counters = if peer, do: Peer.totals(peer, s.completed < t.total)

    if account do
      Smoke.drain(account, now() + 38_000)
      :ok = Sipper.close(account, 5000)
    end

    udp =
      for key <- [:udp_errors, :no_port, :rcvbuf_errors, :sndbuf_errors],
          into: %{},
          do: {key, Sample.udp()[key] - before[key]}

    result = summary(s, counters, now() - s.start - t.duration * 1000)
    IO.puts(JSON.encode!(Map.merge(result, %{udp: udp, retired: true})))
  end

  @spec summary(state(), Peer.counts() | nil, integer()) :: map()
  def summary(s, counters, drain) do
    %{
      profile: s.trial.profile,
      rate: s.trial.rate,
      duration: s.trial.duration,
      scheduled: s.trial.total,
      started: s.slot - s.missed - s.rejected,
      completed: s.completed,
      missed: s.missed,
      rejected: s.rejected,
      peak: s.peak,
      failures: s.failures,
      windows: s.windows,
      measured: Metrics.summary(s.measured),
      all: Metrics.summary(s.all),
      peer: counters,
      drain_ms: drain
    }
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
