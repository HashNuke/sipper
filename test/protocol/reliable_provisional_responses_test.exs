defmodule Sipper.Protocol.ReliableProvisionalResponsesTest do
  use ExUnit.Case, async: true
  alias Sipper.Message
  @ip {127, 0, 0, 1}

  setup context do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, p} = :inet.port(s)
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:caller@127.0.0.1", next_hop: {@ip, p}])
    target = "sip:callee@127.0.0.1:#{p}"
    {:ok, call} = Sipper.call(ua, target, offer: "local", reliable: context[:policy] || :disabled)
    {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 1000)
    inv = Message.parse!(raw)

    msg =
      Message.response(inv, 183, "Progress", [{"Contact", "<#{target}>"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

    rel = msg |> Message.add("Require", "100rel") |> Message.add("RSeq", "7")
    %{s: s, p: p, src: src, ua: ua, call: call, inv: inv, msg: msg, rel: rel}
  end

  test "unsolicited reliable progress is acknowledged once before cancellation", ctx do
    for _ <- 1..2, do: wire(ctx, ctx.rel)
    assert %{method: "PRACK", body: ""} = prack = packet(ctx)
    assert Message.get_all(prack, "RAck") == ["7 1 INVITE"]
    assert %{method: "CANCEL"} = cancel = packet(ctx)
    wire(ctx, Message.response(prack, 200, "OK"))
    wire(ctx, Message.response(cancel, 200, "OK"))
    assert_receive {:sipper_call, _, {:ending, {:failed, %{kind: :reliable_required}}}}, 500

    wire(
      ctx,
      Message.response(ctx.inv, 487, "Request Terminated")
      |> Message.put_first("To", Message.get(ctx.rel, "To"))
    )

    assert %{method: "ACK"} = packet(ctx)
    refute_receive {:sipper_call, _, {:reliable, _, _}}, 50
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
  end

  test "malformed unsolicited RSeq cannot trigger cancellation or a fabricated RAck", ctx do
    for value <- ["0", "-1", "1 2", "2147483648"] do
      wire(ctx, Message.put_first(ctx.rel, "RSeq", value))
    end

    wire(ctx, Message.add(ctx.rel, "RSeq", "7"))
    refute_receive {:sipper_call, _, _}, 100
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
  end

  @tag policy: :supported
  test "bodyless reliable progress preserves a preview and unmatched incoming PRACK gets 481",
       ctx do
    wire(ctx, Message.set_body(ctx.msg, "preview", "application/sdp"))
    assert_receive {:sipper_call, _, {:answer, "a", x, :preview, _}}, 500
    wire(ctx, ctx.rel)
    assert %{method: "PRACK"} = prack = packet(ctx)
    wire(ctx, Message.response(prack, 200, "OK"))
    refute_receive {:sipper_call, _, {:answer_confirmed, _, _, _}}, 100

    wire(
      ctx,
      Message.set_body(%{ctx.msg | status: 200, reason: "OK"}, "preview", "application/sdp")
    )

    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:answer_confirmed, "a", ^x, :final}}, 500
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500

    incoming =
      Message.request("PRACK", "sip:caller@127.0.0.1:#{ctx.src}")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{ctx.p};branch=z9hG4bKpeer;rport")
      |> Message.add("To", Message.get(ctx.inv, "From"))
      |> Message.add("From", Message.get(ctx.rel, "To"))
      |> Message.add("Call-ID", Message.call_id(ctx.inv))
      |> Message.add("CSeq", "1 PRACK")
      |> Message.add("RAck", "7 1 INVITE")
      |> Message.add("Max-Forwards", "70")

    for value <- ["+7 1 INVITE", "7 -0 INVITE", "7 1 INVITE:", "7 1 INVITE EXTRA"] do
      assert nil == Sipper.Responder.receipt(Message.put_first(incoming, "RAck", value))
    end

    assert {_, {7, 1, "INVITE"}} =
             Sipper.Responder.receipt(Message.put_first(incoming, "RAck", "0007 0001 INVITE"))

    wire(ctx, incoming)
    assert %{status: 481} = packet(ctx)
  end

  test "only an exact RAck and dialog match can release reliable progress", ctx do
    leg = {Message.call_id(ctx.inv), "a", Message.from_tag(ctx.inv)}
    pending = {leg, {7, 1, "INVITE"}}
    assert Sipper.Responder.prack_status(pending, pending) == 200

    for other <- [
          {put_elem(leg, 1, "b"), {7, 1, "INVITE"}},
          {leg, {8, 1, "INVITE"}},
          {leg, {7, 2, "INVITE"}},
          {leg, {7, 1, "invite"}}
        ] do
      assert Sipper.Responder.prack_status(pending, other) == 481
    end
  end

  @tag policy: :supported, review: true
  test "an invalid RSeq cannot authorize a dialog request", ctx do
    wire(ctx, Message.put_first(ctx.rel, "RSeq", "0"))
    wire(ctx, peer_request(ctx, "OPTIONS", 2))
    assert %{status: 481} = packet(ctx)
    wire(ctx, ctx.rel)
    assert %{method: "PRACK"} = packet(ctx)
    wire(ctx, peer_request(ctx, "OPTIONS", 1))
    assert %{status: 200} = packet(ctx)
  end

  @tag policy: :supported, review: true
  test "unsupported PRACK requirements take precedence over a missing match", ctx do
    wire(ctx, ctx.rel)
    assert %{method: "PRACK"} = packet(ctx)
    wire(ctx, peer_request(ctx, "PRACK", 1) |> Message.add("Require", "unknown"))
    assert %{status: 420} = response = packet(ctx)
    assert Message.get(response, "Unsupported") == "unknown"
  end

  @tag policy: :supported, review: true
  test "a second To address cannot create or settle a PRACK transaction", ctx do
    ambiguous = "sip:b@example.test;tag=b, " <> Message.get(ctx.rel, "To")
    wire(ctx, Message.put_first(ctx.rel, "To", ambiguous))
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    wire(ctx, ctx.rel)
    assert %{method: "PRACK"} = prack = packet(ctx)
    wire(ctx, Message.response(prack, 481, "Gone") |> Message.put_first("To", ambiguous))
    refute_receive {:sipper_call, _, {:ending, _}}, 100
    wire(ctx, Message.response(prack, 200, "OK"))
  end

  @tag policy: :supported, review: true
  test "a non-success INVITE final cannot abandon PRACK before Timer F", ctx do
    wire(ctx, ctx.rel)
    assert %{method: "PRACK"} = prack = packet(ctx)
    wire(ctx, %{ctx.msg | status: 486, reason: "Busy Here"})
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:ended, _, :final_acked}}, 500
    ep = :sys.get_state(ctx.ua).endpoint
    monitor = Process.monitor(ctx.call.flow)
    refute_receive {:DOWN, ^monitor, :process, _, _}, 100
    send(ep, {:timer, {Message.top_via_branch(prack), "PRACK"}, :f})
    ref = ctx.call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ctx.ua, 1500)
    refute_received {:sipper_call, _, {:ended, _, _}}
  end

  @tag policy: :supported, ordered: true
  test "loss of the PRACK endpoint after 486 leaves drain incomplete", ctx do
    wire(ctx, ctx.rel)
    assert %{method: "PRACK"} = packet(ctx)
    wire(ctx, %{ctx.msg | status: 486, reason: "Busy Here"})
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:ended, _, :final_acked}}, 500
    ep = :sys.get_state(ctx.ua).endpoint

    task =
      Task.async(fn ->
        Process.sleep(50)
        GenServer.stop(ep)
      end)

    ref = ctx.call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ctx.ua, 1500)
    assert :ok = Task.await(task)
    refute_received {:sipper_call, _, {:ended, _, _}}
  end

  @spec peer_request(map(), binary(), pos_integer()) :: Message.t()
  defp peer_request(ctx, method, n) do
    Message.request(method, "sip:caller@127.0.0.1:#{ctx.src}")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{ctx.p};branch=z9hG4bKpeer#{n};rport")
    |> Message.add("To", Message.get(ctx.inv, "From"))
    |> Message.add("From", Message.get(ctx.rel, "To"))
    |> Message.add("Call-ID", Message.call_id(ctx.inv))
    |> Message.add("CSeq", "#{n} #{method}")
    |> Message.add("Max-Forwards", "70")
  end

  @spec wire(map(), Message.t()) :: :ok
  defp wire(ctx, msg), do: :ok = :gen_udp.send(ctx.s, @ip, ctx.src, Message.encode(msg))

  @spec packet(map()) :: Message.t()
  defp packet(ctx) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    Message.parse!(raw)
  end
end
