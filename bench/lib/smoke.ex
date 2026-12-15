defmodule SipperBench.Smoke do
  @moduledoc false
  alias SipperBench.{Metrics, Peer, Schedule, Snapshot}

  @typep result :: {binary(), reference(), %{atom() => non_neg_integer()}}
  @typep state :: %{
           account: pid(),
           profile: binary(),
           started: non_neg_integer(),
           admitted: non_neg_integer(),
           connected: non_neg_integer(),
           total: pos_integer(),
           start: integer(),
           prefix: binary(),
           slot: non_neg_integer(),
           active: MapSet.t(reference()),
           results: [result()],
           missed: non_neg_integer()
         }

  @spec clean?(
          pos_integer(),
          non_neg_integer(),
          Peer.counts() | Peer.evidence(),
          non_neg_integer()
        ) :: boolean()
  def clean?(total, completed, peer, missed) do
    total == completed and peer.success == total and peer.failed == 0 and missed == 0
  end

  @spec detected?(binary(), pos_integer(), non_neg_integer(), non_neg_integer(), map()) ::
          boolean()
  def detected?("delay", 3, 3, 0, %{setup: %{p50: ms}}), do: ms >= 195 and ms < 500
  def detected?("noack", 1, 0, 0, %{ack_timeout: %{count: 1}}), do: true
  def detected?("stall", 6, 4, 2, %{lag: %{max: ms}}), do: ms < 500
  def detected?(_, _, _, _, _), do: false

  @spec run(binary()) :: :ok
  def run(profile) do
    {:ok, _} = Application.ensure_all_started(:sipper)

    {:ok, account} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, 5068}])

    prefix = "b" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)

    total = Map.get(%{"delay" => 3, "stall" => 6, "noack" => 1}, profile, 30)
    expected = if profile == "stall", do: 4, else: total

    initial = %{
      profile: profile,
      started: 0,
      admitted: 0,
      connected: 0,
      total: total,
      account: account,
      start: now(),
      prefix: prefix,
      slot: 0,
      active: MapSet.new(),
      results: [],
      missed: 0
    }

    {peer, state} = launch(initial, expected)

    drained = now()
    direction = if profile in ["inbound", "noack"], do: :inbound, else: :outbound

    IO.puts(
      JSON.encode!(%{
        owners: Map.take(state, [:started, :admitted, :connected, :missed]),
        completed: length(state.results)
      })
    )

    counts = Peer.finish(peer, Enum.map(state.results, &elem(&1, 0)), direction)
    unique = state.results |> Enum.map(&elem(&1, 1)) |> Enum.uniq() |> length()

    metrics =
      Enum.reduce(state.results, %{}, fn {_, _, times}, acc ->
        Enum.reduce(times, acc, fn {name, ms}, h -> Metrics.record(h, name, ms) end)
      end)

    summary = Metrics.summary(metrics)
    missed = if direction == :inbound, do: total - counts.first_invites, else: state.missed
    clean = clean?(total, state.connected, counts, missed)
    detected = detected?(profile, total, state.connected, missed, summary)

    evidence = %{
      peer: counts,
      scheduled: total,
      started: state.started,
      admitted: state.admitted,
      connected: state.connected,
      completed: length(state.results),
      unique: unique,
      missed: missed,
      clean: clean,
      fault_detected: detected,
      timings: summary
    }

    report(evidence, valid?(profile, evidence, expected))

    drain(account, drained + 45_000)
    :ok = Sipper.close(account, 5000)
    IO.puts(JSON.encode!(%{retirement_and_close_ms: now() - drained, retired: true}))
  end

  @spec report(map(), boolean()) :: :ok
  def report(evidence, valid) do
    IO.puts(JSON.encode!(evidence))
    unless valid, do: raise("incomplete smoke evidence")
    :ok
  end

  @spec valid?(binary(), map(), pos_integer()) :: boolean()
  defp valid?(profile, e, n) do
    totals = [e.peer.first_invites, e.peer.success, e.started, e.admitted, e.completed, e.unique]
    Enum.all?(totals, &(&1 == n)) and e.peer.failed == 0 and outcome?(profile, e)
  end

  @spec outcome?(binary(), map()) :: boolean()
  defp outcome?("noack", e), do: e.fault_detected and e.peer.repeated_200 > 0
  defp outcome?(p, e) when p in ["delay", "stall"], do: e.fault_detected
  defp outcome?(_, e), do: e.clean

  @spec stage(state(), :started | :admitted | :connected) :: state()
  defp stage(s, k) do
    next = Map.update!(s, k, &(&1 + 1))
    IO.puts(JSON.encode!(%{progress: Map.take(next, [:started, :admitted, :connected])}))
    next
  end

  @spec launch(state(), pos_integer()) :: {port(), state()}
  defp launch(initial, expected) do
    %{account: account, profile: profile, prefix: prefix, total: total} = initial

    case profile do
      outbound when outbound in ["smoke", "delay", "stall"] ->
        delay = if profile == "delay", do: "200", else: "0"
        peer = Peer.start("outbound", expected, ["-key", "delay", delay])
        {peer, drive(%{initial | start: now()})}

      inbound when inbound in ["inbound", "noack"] ->
        {:ok, target} =
          Sipper.listen(account, self(), {{127, 0, 0, 1}, 5068}, decision_timeout: 1200)

        peer =
          Peer.start(
            profile,
            total,
            if(profile == "noack", do: ["-nr"], else: []) ++
              [
                "-key",
                "trial",
                prefix,
                "-r",
                "1",
                "-rp",
                "1000",
                "127.0.0.1:#{target}"
              ]
          )

        {peer, drive(%{initial | slot: total, start: now()}, :inbound)}
    end
  end

  @spec incoming(binary(), binary(), binary()) :: {:ok, binary()} | :error
  def incoming(prefix, body, from) do
    with ["v=0", "s=" <> token, ""] <- String.split(body, "\r\n"),
         [^prefix, number] <- String.split(token, "-"),
         {n, ""} when n > 0 <- Integer.parse(number),
         true <- String.ends_with?(from, ";tag=" <> token) do
      {:ok, token}
    else
      _ -> :error
    end
  end

  @spec drive(state(), :inbound | :outbound) :: state()
  defp drive(s, direction \\ :outbound) do
    cond do
      now() - s.start > 70_000 ->
        raise "owner timeout"

      direction == :inbound and length(s.results) < s.total ->
        collect(s, 100, direction)

      s.slot == s.total and MapSet.size(s.active) == 0 ->
        s

      s.slot == s.total ->
        collect(s, 100)

      true ->
        schedule(s)
    end
  end

  @spec schedule(state()) :: state()
  defp schedule(s) do
    case Schedule.due(now() - s.start, s.slot, 1, s.total) do
      {:wait, delay} ->
        collect(s, delay)

      {:skip, n} ->
        drive(%{s | slot: s.slot + n, missed: s.missed + n})

      {:send, target} ->
        true = MapSet.size(s.active) < 8
        token = "#{s.prefix}-#{s.slot}"
        account = s.account
        due = s.start + target
        parent = self()
        {_, ref} = spawn_monitor(fn -> exit({:result, outbound(account, token, due, parent)}) end)
        if s.profile == "stall" and s.slot == 0, do: Process.sleep(3100)
        drive(%{s | slot: s.slot + 1, active: MapSet.put(s.active, ref)})
    end
  end

  @spec collect(state(), pos_integer(), :outbound | :inbound) :: state()
  defp collect(s, delay, direction \\ :outbound) do
    receive do
      {:stage, k} ->
        drive(stage(s, k), direction)

      {:sipper_incoming, i, %{offer: {"application/sdp", body}, reported_from: from}}
      when direction == :inbound ->
        delivered = now()
        true = MapSet.size(s.active) < 8
        {:ok, token} = incoming(s.prefix, body, from)
        :ok = Sipper.ring(i)
        profile = s.profile
        parent = self()
        s = stage(s, :started)

        {owner, ref} =
          spawn_monitor(fn -> exit({:result, inbound(i, token, delivered, profile, parent)}) end)

        :ok = Sipper.assign(i, owner)
        drive(%{s | active: MapSet.put(s.active, ref)}, direction)

      {:DOWN, ref, :process, _, {:result, result}} ->
        true = MapSet.member?(s.active, ref)
        IO.puts(JSON.encode!(%{completed_so_far: length(s.results) + 1}))

        drive(
          %{s | active: MapSet.delete(s.active, ref), results: [result | s.results]},
          direction
        )

      {:DOWN, _, :process, _, reason} ->
        raise "owner failed #{inspect(reason, limit: 5)}"
    after
      delay -> drive(s, direction)
    end
  end

  @spec inbound(Sipper.Invitation.t(), binary(), integer(), binary(), pid()) :: result()
  defp inbound(i, token, delivered, profile, parent) do
    receive do
      {:sipper_invitation, ^i, :assigned} -> :ok
    after
      1500 -> raise "assignment timeout"
    end

    :ok = Sipper.accept(i, "v=0\r\ns=accepted\r\n")

    receive do
      {:sipper_invitation, ^i, :accepted} -> :ok
    after
      1500 -> raise "acceptance timeout"
    end

    send(parent, {:stage, :admitted})
    settle(i, token, delivered, profile, parent)
  end

  @spec settle(Sipper.Invitation.t(), binary(), integer(), binary(), pid()) :: result()
  defp settle(i, token, delivered, "noack", _parent) do
    receive do
      {:sipper_invitation, ^i, {:ending, :ack_timeout}} -> :ok
      {:sipper_invitation, ^i, _} -> raise "unexpected connection"
    after
      35_000 -> raise "missing timeout"
    end

    receive do
      {:sipper_invitation, ^i, {:ended, :ack_timeout, :bye_confirmed}} -> :ok
      {:sipper_invitation, ^i, _} -> raise "unexpected terminal"
    after
      5000 -> raise "missing terminal"
    end

    {token, Sipper.correlation(i), %{ack_timeout: now() - delivered}}
  end

  defp settle(i, token, delivered, "inbound", parent) do
    receive do
      {:sipper_invitation, ^i, :connected} -> :ok
    after
      5000 -> raise "ACK timeout"
    end

    connected = now()
    send(parent, {:stage, :connected})

    receive do
      {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}} -> :ok
    after
      5000 -> raise "remote BYE timeout"
    end

    {token, Sipper.correlation(i), %{delivery_to_connected: connected - delivered}}
  end

  @spec outbound(pid(), binary(), integer(), pid() | nil) :: result()
  def outbound(account, token, due, parent \\ nil) do
    start = now()
    if start >= due + 1000, do: raise("expired submission")
    if parent, do: send(parent, {:stage, :started})

    {:ok, call} =
      Sipper.call(account, "sip:#{token}@127.0.0.1:5068",
        offer: "v=0\r\ns=offer\r\n",
        setup_timeout: 5000
      )

    admitted = now()
    if parent, do: send(parent, {:stage, :admitted})
    answer = "v=0\r\ns=#{token}\r\n"

    receive do
      {:sipper_call, ^call, {:answer, ^token, _, :final, {"application/sdp", ^answer}}} -> :ok
      {:sipper_call, ^call, event} -> raise "unexpected answer #{inspect(event, limit: 6)}"
    after
      5500 -> raise "no answer"
    end

    receive do
      {:sipper_call, ^call, {:connected, ^token}} -> :ok
    after
      1000 -> raise "no connection"
    end

    connected = now()
    if parent, do: send(parent, {:stage, :connected})
    Process.sleep(2000)
    hangup = now()
    :ok = Sipper.hangup(call)

    receive do
      {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}} -> :ok
    after
      33_000 -> raise "no cleanup"
    end

    {token, Sipper.correlation(call),
     %{
       lag: start - due,
       admission: admitted - start,
       setup: connected - start,
       scheduled: connected - due,
       teardown: now() - hangup
     }}
  end

  @spec drain(pid(), integer()) :: :ok
  def drain(account, limit) do
    counts = Snapshot.accounts([account])

    cond do
      now() > limit ->
        raise "retained state #{inspect(counts)}"

      counts.transactions > 16_384 ->
        raise "retention cap"

      Enum.all?(
        [
          :by_ref,
          :transactions,
          :calls,
          :entries,
          :invitations,
          :bindings,
          :dialogs,
          :managed,
          :acks
        ],
        &(counts[&1] == 0)
      ) ->
        :ok

      true ->
        Process.sleep(500)
        drain(account, limit)
    end
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
