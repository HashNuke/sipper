defmodule SipperBench.SmokeTest do
  use ExUnit.Case, async: true

  alias SipperBench.Peer

  test "reconciles opaque tokens with one dialog each in either order" do
    rows = ["ba-1 call1 from1 ba-1\n", "ba-0 call2 from2 ba-0\n"]
    assert Peer.join(rows, ["ba-0", "ba-1"]) == :ok

    for invalid <- [
          [],
          tl(rows),
          rows ++ rows,
          [hd(rows), hd(rows)],
          [hd(rows), "ba-0 call1 from1 ba-1"],
          [hd(rows), "bb-0 call2 from2 bb-0"]
        ] do
      assert Peer.join(invalid, ["ba-0", "ba-1"]) == :mismatch
    end
  end

  test "reports cumulative peer counts at shutdown" do
    csv = "SuccessfulCall(C);FailedCall(C);Retransmissions(C);\n0;1;2;\n3;1;4;\n"
    assert Peer.stats(csv) == %{success: 3, failed: 1, retransmissions: 4}
  end

  test "reject stalled or incomplete smoke even with a successful peer exit" do
    counts = %{success: 30, failed: 0, retransmissions: 0}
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
    assert :ok = Peer.join(["b1-0 id caller b1-0 caller b1-0 caller b1-0"], ["b1-0"])
    assert :mismatch = Peer.join(["b1-0 id caller b1-0 caller b1-0 caller wrong"], ["b1-0"])
  end
end
