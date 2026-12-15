defmodule SipperBench.SmokeTest do
  use ExUnit.Case, async: true

  alias SipperBench.Peer

  @stats_header "IncomingCall(C);OutgoingCall(C);SuccessfulCall(C);FailedCall(C);Retransmissions(C);" <>
                  "FailedUnexpectedMessage(C);FailedTimeoutOnRecv(C);FailedTimeoutOnSend(C);"

  test "reconciles opaque tokens with one dialog each in either order" do
    rows = ["ba-1 call1 from1 ba-1\n", "ba-0 call2 from2 ba-0\n"]
    assert Peer.join(rows, ["ba-0", "ba-1"], :inbound) == :ok

    for invalid <- [
          [],
          tl(rows),
          rows ++ rows,
          [hd(rows), hd(rows)],
          [hd(rows), "ba-0 call1 from1 ba-1"],
          [hd(rows), "bb-0 call2 from2 bb-0"]
        ] do
      assert Peer.join(invalid, ["ba-0", "ba-1"], :inbound) == :mismatch
    end
  end

  test "reports cumulative peer counts at shutdown" do
    csv =
      "#{@stats_header}\n0;1;0;1;2;0;0;0;\n0;4;3;1;4;0;0;0;\n"

    assert Peer.stats(csv) == %{
             first_invites: 4,
             success: 3,
             failed: 1,
             retransmissions: 4,
             unexpected_messages: 0,
             receive_timeouts: 0,
             send_timeouts: 0
           }
  end

  test "SIPp unexpected messages and timeouts use cumulative failure counters" do
    csv = """
    FailedUnexpectedMessage(P);#{@stats_header}
    0;9;0;1;8;0;3;2;1;
    """

    assert %{unexpected_messages: 3, receive_timeouts: 2, send_timeouts: 1} = Peer.stats(csv)

    assert_raise KeyError, fn ->
      Peer.stats(String.replace(csv, "FailedUnexpectedMessage(C)", "other"))
    end
  end

  test "reject stalled or incomplete smoke even with a successful peer exit" do
    counts = %{
      first_invites: 30,
      success: 30,
      failed: 0,
      retransmissions: 0,
      unexpected_messages: 0,
      receive_timeouts: 0,
      send_timeouts: 0
    }

    assert SipperBench.Smoke.clean?(30, 30, counts, 0)
    refute SipperBench.Smoke.clean?(30, 28, counts, 2)
    refute SipperBench.Smoke.clean?(30, 30, %{counts | failed: 1}, 0)
  end

  test "inbound offer and From tag must share the same trial token" do
    assert {:ok, "ba-1"} =
             SipperBench.Smoke.incoming("ba", "v=0\r\ns=ba-1\r\n", "<sip:601@127.0.0.1>;tag=ba-1")

    assert :error =
             SipperBench.Smoke.incoming("ba", "v=0\r\ns=bb-1\r\n", "<sip:601@127.0.0.1>;tag=bb-1")

    assert :error =
             SipperBench.Smoke.incoming("ba", "v=0\r\ns=ba-2\r\n", "<sip:601@127.0.0.1>;tag=ba-1")
  end

  test "fault controls require observable faults and exact terminal counts" do
    alias SipperBench.Smoke
    assert Smoke.detected?("stall", 6, 4, 2, %{lag: %{max: 10}})
    refute Smoke.detected?("stall", 6, 6, 0, %{lag: %{max: 10}})
    assert Smoke.detected?("delay", 3, 3, 0, %{setup: %{p50: 202}})
    refute Smoke.detected?("delay", 3, 3, 0, %{setup: %{p50: 20}})
    assert Smoke.detected?("noack", 1, 0, 0, %{ack_timeout: %{count: 1}})
    refute Smoke.detected?("noack", 1, 1, 0, %{ack_timeout: %{count: 1}})
  end

  test "separate SIPp CRLF retransmission records from completed dialogs" do
    assert {2, ["ba-1 call1 from1 ba-1"]} =
             Peer.records("repeat\r\nrepeat\r\nba-1 call1 from1 ba-1\r\n")
  end

  test "outbound ACK and BYE must carry both original tags" do
    assert :ok = Peer.join(["b1-0 id caller b1-0 caller b1-0 caller b1-0"], ["b1-0"], :outbound)

    assert :mismatch =
             Peer.join(["b1-0 id caller b1-0 caller b1-0 caller wrong"], ["b1-0"], :outbound)
  end

  test "reject truncated outbound evidence" do
    assert :mismatch = Peer.join(["b1-0 id caller b1-0"], ["b1-0"], :outbound)
  end

  test "reject a late or bunched SIPp schedule from the peer's clock" do
    assert {:ok, _} = Peer.pacing([1000, 2002, 3000])
    assert {:error, 1005} = Peer.pacing([1000, 3005, 3006])
    assert {:error, 999} = Peer.pacing([1000, 2000, 2001])
    assert {:error, _} = Peer.pacing([2200, 3200, 4200])
  end

  test "an owner must check expiry after spawn before calling" do
    assert_raise RuntimeError, "expired submission", fn ->
      SipperBench.Smoke.outbound(self(), "b1-0", System.monotonic_time(:millisecond) - 1001)
    end
  end

  test "a retransmitted Call-ID cannot become a second successful dialog" do
    assert :mismatch =
             Peer.join(["b-1 same tx1 b-1", "b-2 same tx2 b-2"], ["b-1", "b-2"], :inbound)
  end

  test "first INVITE counts come from independent cumulative counters" do
    assert %{first_invites: 3} =
             Peer.stats("#{@stats_header}\n3;0;2;1;2;0;0;0;\n")
  end

  test "emit measured evidence before rejecting an incomplete control" do
    out =
      ExUnit.CaptureIO.capture_io(fn ->
        assert_raise RuntimeError, fn -> SipperBench.Smoke.report(%{completed: 2}, false) end
      end)

    assert JSON.decode!(out) == %{"completed" => 2}
  end

  test "expired owners do not emit a start" do
    assert_raise RuntimeError, "expired submission", fn ->
      SipperBench.Smoke.outbound(
        self(),
        "b1-0",
        System.monotonic_time(:millisecond) - 1001,
        self()
      )
    end

    refute_received {:stage, :started}
  end

  test "preserve peer status on a failed exit" do
    port = Port.open({:spawn_executable, "/bin/false"}, [:exit_status])

    output =
      ExUnit.CaptureIO.capture_io(fn ->
        assert_raise RuntimeError, fn -> Peer.finish(port, [], :outbound) end
      end)

    assert JSON.decode!(output) == %{"peer_exit" => 1}
  end

  test "malformed timing records give structured evidence" do
    assert {:error, :bad_timing} = Peer.timed(["start b-1 1000", "bad"], ["b-1"], :inbound)

    assert {:error, %{max_drift: 1100}} =
             Peer.timed(["start b-1 1000", "start b-2 3100"], ["b-1", "b-2"], :inbound)
  end

  test "missing target cannot obscure a timed-out probe" do
    {pid, ref} = spawn_monitor(fn -> :ok end)
    assert_receive {:DOWN, ^ref, :process, ^pid, :normal}

    assert_raise RuntimeError, "missing sample", fn ->
      SipperBench.Snapshot.timeout(pid, make_ref())
    end
  end
end
