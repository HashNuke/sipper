defmodule SipperBench.RateTest do
  use ExUnit.Case, async: true

  alias SipperBench.{Control, Sample, Trial}

  test "independent peer correlation includes all dialog keys" do
    response =
      "SIP/2.0 200 OK\r\nFrom: <sip:600@127.0.0.1>;tag=localb1-0\r\nTo: <sip:b1-0@127.0.0.1:5068>;tag=b1-0\r\nCall-ID: b1-0@bench\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: 13\r\n\r\nv=0\r\ns=b1-0\r\n"

    assert Control.matches?(response, "b1-0", "1 INVITE")
    refute Control.matches?(response, "b1-0", "2 BYE")
    refute Control.matches?(String.replace(response, ";tag=b1-0", ";tag=x"), "b1-0", "1 INVITE")
    refute Control.matches?(String.replace(response, "0@bench", "1@bench"), "b1-0", "1 INVITE")
  end

  test "aggregate samples without retaining per-attempt state" do
    a = Sample.combine(%{}, %{count: 2, cpu: 13})
    b = Sample.combine(a, %{count: 3, cpu: 18})
    assert b.count == %{first: 2, last: 3, min: 2, max: 3, sum: 5, n: 2}
  end

  test "scheduled cohort stays stable through drain" do
    assert Trial.window(59_999, 180) == :warm
    assert Trial.window(60_000, 180) == :first
    assert Trial.window(90_000, 180) == :middle
    assert Trial.window(150_000, 180) == :last
    assert Trial.window(180_000, 180) == :drain
  end

  test "sampler captures reductions, CPU, RSS and UDP drops" do
    assert %{rx: _, tx: _, rcvbuf_errors: _, sndbuf_errors: _} = Sample.udp()
    :erlang.system_flag(:scheduler_wall_time, true)

    assert %{rss: rss, reductions: _, cpu_ticks: _, binary: _, ets: _, gc: _, scheduler_total: _} =
             Sample.runtime(nil)

    assert rss > 0
  end

  test "sweep peer arguments disable per-dialog logging" do
    args = SipperBench.Peer.args("outbound", 18_000, [], :sweep)
    refute "-trace_logs" in args
    assert "-trace_stat" in args
    assert "-nostdin" in args
  end

  test "account probe includes retention, worker and datagram buffers" do
    account = start_supervised!({Sipper, admin: self(), account: [aor: "sip:600@127.0.0.1"]})

    assert %{worker_queue: 0, by_ref: 0, rcvbuf: _, sndbuf: _} =
             SipperBench.Snapshot.accounts([account])

    :ok = Sipper.close(account)
  end

  test "cap rejects a slot and terminal timings stay with its start cohort" do
    trial = Trial.new("outbound", 51, 180)
    assert Trial.plan(60_000, 3060, 256, trial) == {:reject, 1}
    assert Trial.plan(60_000, 3060, 255, trial) == {:send, 60_000}
    assert Trial.plan(60_041, 3060, 255, trial) == {:skip, 2}
    assert Trial.plan(60_001, 3061, 255, trial) == {:wait, 18}
    assert Trial.plan(180_000, 9180, 0, trial) == :drain
    assert_raise ArgumentError, fn -> Trial.new("outbound", 101, 180) end
  end

  test "terminal results carry a warm or measured cohort and loss stays explicit" do
    alias SipperBench.Runner
    t = Trial.new("outbound", 20, 180)
    s = Runner.initial(t, nil, nil, 100)
    s = Runner.record(s, 59_999, {:ok, %{lag: 2, scheduled: 502}})
    s = Runner.record(s, 60_000, {:ok, %{lag: 1, scheduled: 11}})
    s = Runner.record(s, 61_000, {:error, :admission_unknown})
    assert s.completed == 2
    assert s.failures == %{admission_unknown: 1}
    assert %{scheduled: %{count: 1, max: 11}} = SipperBench.Metrics.summary(s.measured)
    assert %{scheduled: %{count: 2, over500: 1}} = SipperBench.Metrics.summary(s.all)
  end

  test "bounded no-SIP driver schedules owners and drains" do
    t = Trial.new("driver", 10, 10)
    data = SipperBench.Runner.exercise(%{t | total: 2, duration: 1}, nil, nil)
    assert %{completed: 2, missed: 0, rejected: 0, failures: %{}} = data
    assert map_size(data.active) == 0
  end

  test "end-to-end control output is explicit about missing calls" do
    alias SipperBench.Runner
    t = Trial.new("outbound", 20, 180)
    s = Runner.initial(t, nil, nil, 0)

    stats = %{
      first_invites: 3599,
      success: 3599,
      failed: 0,
      retransmissions: 0,
      unexpected_messages: 0,
      receive_timeouts: 0,
      send_timeouts: 0,
      status: 0,
      service: %{count: 3599}
    }

    report = Runner.summary(%{s | completed: 3599, missed: 1, slot: 3600}, stats, 4)

    assert %{scheduled: 3600, started: 3599, completed: 3599, missed: 1, peak: 0, drain_ms: 4} =
             report
  end

  test "reserve a complete final second for measured backlog and bound the deadline" do
    assert Trial.timeout(Trial.new("outbound", 1, 180)) == 300
    assert Trial.timeout(Trial.new("outbound", 1, 1800)) == 2100
    assert "270s" in SipperBench.Peer.args("outbound", 180, [], :sweep)
    assert "2010s" in SipperBench.Peer.args("outbound", 1800, [], :soak)
  end

  test "check owner deadline at the actual submission rate" do
    alias SipperBench.Runner
    due = System.monotonic_time(:millisecond) - 11
    assert {:error, :expired_slot} = Runner.attempt("outbound", self(), "b-1", due, due + 10)
    s = Runner.initial(Trial.new("outbound", 100, 180), nil, nil, 0)
    assert %{missed: 1, failures: %{}} = Runner.record(s, 0, {:error, :expired_slot})
  end

  test "idle starts no owners" do
    s = SipperBench.Runner.initial(Trial.new("idle", 1, 10), nil, nil, 100)
    assert s.trial.total == 0
  end

  test "driver preserves stage and timeouts on failed owner exits" do
    alias SipperBench.Runner
    s = Runner.initial(Trial.new("outbound", 20, 180), nil, nil, 0)
    s = Runner.record(s, 61_000, {:censored, :connected, :terminal_timeout})
    assert s.admitted == 1
    assert s.connected == 1
    assert s.censored == 1
    assert s.measured_lost == 1
    assert s.failures == %{terminal_timeout: 1}
  end

  test "deadline includes sequential peer exit, retirement and close" do
    assert Trial.deadlines(100) == %{
             terminal: 41_100,
             peer: 47_100,
             retirement: 81_100,
             close: 86_100,
             limit: 90_100
           }
  end

  test "peer timing counts only local receive to success intervals" do
    assert %{count: 2, max: 5} =
             SipperBench.Peer.intervals(["1002 1007\r\n", "\r\n", "1008 1011\r\n"])

    assert_raise ArgumentError, fn -> SipperBench.Peer.intervals(["1007 1002"]) end
  end

  test "a crashed actor is censored without discarding other owners" do
    alias SipperBench.Runner
    s = Runner.initial(Trial.new("outbound", 20, 180), nil, nil, 0)
    s = Runner.record(s, 61_000, {:crash, :owner})
    assert s.censored == 1
    assert s.failures == %{owner_crash: 1}
  end

  test "a confirmed timeout is distinct from uncertain admission" do
    alias SipperBench.Runner
    s = Runner.initial(Trial.new("outbound", 20, 180), nil, nil, 0)
    s = Runner.record(s, 63_000, {:error, :admission_unknown})
    assert s.censored == 1
    assert s.admitted == 0
    assert s.measured_lost == 1
    assert Runner.record(s, 64_000, {:failed, :admitted, :setup_timeout}).admitted == 1
  end

  test "control injection is restricted to fixed one-call-per-second runs" do
    assert Trial.new("rate_stall", 1, 180).total == 180
    assert_raise ArgumentError, fn -> Trial.new("rate_stall", 51, 180) end
  end

  test "late probes report interference" do
    assert SipperBench.Sample.valid?(10, 400)
    refute SipperBench.Sample.valid?(500, 0)
    refute SipperBench.Sample.valid?(1, 1000)
  end

  test "include both normal schedulers and exclude dirty schedulers" do
    assert Sample.scheduler_totals([{3, 500, 700}, {2, 20, 100}, {1, 80, 110}], 2) == {100, 210}
    assert_raise ArgumentError, fn -> Sample.scheduler_totals([{1, 30, 50}], 2) end
  end

  test "failure volume cannot exhaust the output budget" do
    alias SipperBench.Runner
    state = Runner.initial(Trial.new("outbound", 100, 180), nil, nil, 0)

    output =
      ExUnit.CaptureIO.capture_io(fn ->
        result =
          Enum.reduce(1..100, state, fn _, s -> Runner.record(s, 61_000, {:error, :busy}) end)

        assert result.failures == %{busy: 100}
      end)

    assert length(String.split(output, "\n", trim: true)) <= 10
  end

  for {status, disposition} <- [{180, :censored}, {486, :failed}] do
    @tag status: status, disposition: disposition
    test "unexpected #{status} is distinct from a setup timeout", %{
      status: status,
      disposition: disposition
    } do
      ip = {127, 0, 0, 1}
      {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: ip])
      {:ok, port} = :inet.port(socket)

      account =
        start_supervised!(
          {Sipper, admin: self(), account: [aor: "sip:600@127.0.0.1", next_hop: {ip, port}]}
        )

      task =
        Task.async(fn ->
          due = System.monotonic_time(:millisecond)
          SipperBench.Owner.call(account, "b1-0", due, due + 2000)
        end)

      assert {:ok, {^ip, src, bytes}} = :gen_udp.recv(socket, 0, 2000)
      request = Sipper.Message.parse!(bytes, framing: :datagram)
      response = Sipper.Message.response(request, status, Sipper.Message.reason_phrase(status))
      :ok = :gen_udp.send(socket, ip, src, Sipper.Message.encode(response))
      expected = if status == 180, do: :unexpected_provisional, else: :unexpected_setup_response
      assert {^disposition, :admitted, ^expected} = Task.await(task, 2000)
    end
  end

  test "a non-success BYE result retains the unexpected response category" do
    call = %Sipper.Call{account: self(), incarnation: make_ref(), ref: make_ref()}
    send(self(), {:sipper_call, call, {:ended, :local, {:bye, :gone, :unchallenged}}})

    assert {:failed, :connected, :unexpected_teardown_response} =
             SipperBench.Owner.terminal(call, %{}, System.monotonic_time(:millisecond))
  end

  test "failed BYE separates received SIP errors from transport loss" do
    call = %Sipper.Call{account: self(), incarnation: make_ref(), ref: make_ref()}

    for {cleanup, expected} <- [
          {{:failed, Sipper.Error.new(:sip_final, :bye, status: 500)},
           :unexpected_teardown_response},
          {{:unconfirmed, Sipper.Error.new(:transport, :bye)}, :teardown_failed}
        ] do
      send(self(), {:sipper_call, call, {:ended, :local, cleanup}})

      assert {:failed, :connected, ^expected} =
               SipperBench.Owner.terminal(call, %{}, System.monotonic_time(:millisecond))
    end
  end

  test "a terminal already in the mailbox after a slow hangup is censored" do
    alias SipperBench.Owner
    call = %Sipper.Call{account: self(), incarnation: make_ref(), ref: make_ref()}
    send(self(), {:sipper_call, call, {:ended, :local, {:bye, :confirmed, :unchallenged}}})

    assert {:censored, :connected, :terminal_timeout} =
             Owner.terminal(call, %{}, System.monotonic_time(:millisecond) - 33_001)
  end

  test "a prompt terminal includes synchronous hangup latency" do
    call = %Sipper.Call{account: self(), incarnation: make_ref(), ref: make_ref()}
    send(self(), {:sipper_call, call, {:ended, :local, {:bye, :confirmed, :unchallenged}}})

    assert {:ok, %{teardown: elapsed}} =
             SipperBench.Owner.terminal(call, %{}, System.monotonic_time(:millisecond) - 120)

    assert elapsed >= 120
  end
end
