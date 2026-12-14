defmodule Sipper.Protocol.EarlySessionUpdatesTest do
  use ExUnit.Case, async: true
  alias Sipper.{Error, Message}
  @ip {127, 0, 0, 1}
  @mime "application/sdp;profile=opaque"
  @bytes <<0, 255, 1, 13, 10>>

  setup context do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, port} = :inet.port(s)
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:caller@127.0.0.1", next_hop: {@ip, port}])
    target = "sip:callee@127.0.0.1:#{port}"
    opts = if context[:disabled], do: [], else: [update: true]
    assert {:ok, call} = Sipper.call(ua, target, [offer: "initial"] ++ opts)
    {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 1000)
    inv = Message.parse!(raw)
    ctx = %{ua: ua, call: call, inv: inv, s: s, src: src, target: target}

    headers =
      for allow <- Map.get(context, :allow, ["INVITE, BYE", "UPDATE"]), do: {"Allow", allow}

    final =
      Message.response(inv, 200, "OK", [{"Contact", "<#{target}>"} | headers])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")
      |> Message.set_body("answer", "application/sdp")

    wire(ctx, final)
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500
    ctx
  end

  @tag :disabled
  test "UPDATE is opt-in even if the peer advertises it", ctx do
    refute Enum.any?(Message.get_all(ctx.inv, "Allow"), &String.contains?(&1, "UPDATE"))

    assert {:error, %Error{kind: :update_disallowed}} =
             Sipper.update(ctx.ua, ctx.call, "a", offer: :none)
  end

  for allow <- [[], ["XUPDATE, update"], ["UPDATE2"]] do
    @tag allow: allow
    test "requires an exact UPDATE method token in #{inspect(allow)}", ctx do
      assert {:error, %Error{kind: :update_disallowed}} =
               Sipper.update(ctx.ua, ctx.call, "a", offer: :none)
    end
  end

  test "require an exact leg and one valid offer option", ctx do
    for leg <- [nil, "b"] do
      assert {:error, %Error{kind: :update_disallowed}} =
               Sipper.update(ctx.ua, ctx.call, leg, offer: :none)
    end

    for opts <- [[], [offer: ""], [offer: :none, offer: "x"], [other: "x"], [offer: {"bad", "x"}]] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.update(ctx.call, "a", opts)
    end

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 80)
  end

  test "offer UPDATE preserves opaque bytes, consumes CSeq and commits after the answer",
       %{call: call} = ctx do
    assert {:ok, x} = Sipper.update(call, "a", offer: {@mime, @bytes})
    assert %{method: "UPDATE", body: @bytes} = req = packet(ctx)
    assert Message.get(req, "Content-Type") == @mime
    assert Message.get(req, "Contact") == Message.get(ctx.inv, "Contact")
    assert Message.cseq(req) == {2, "UPDATE"}
    assert {:error, %Error{kind: :busy}} = Sipper.reoffer(call, "blocked")
    wire(ctx, Message.response(req, 100, "Trying"))
    wire(ctx, Message.response(req, 200, "OK") |> Message.set_body(@bytes, @mime))
    assert_receive {:sipper_call, ^call, {:answer, "a", ^x, :final, {@mime, @bytes}}}, 500
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
    assert {:ok, y} = Sipper.update(ctx.ua, call, "a", offer: :none)
    assert %{method: "UPDATE", body: ""} = refresh = packet(ctx)
    assert Message.cseq(refresh) == {3, "UPDATE"}
    assert Message.get(refresh, "Contact") == Message.get(ctx.inv, "Contact")
    wire(ctx, Message.response(refresh, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:change, "a", ^y, :committed}}, 500
    refute_received {:sipper_call, ^call, {:answer, _, ^y, _, _}}
    :ok = Sipper.hangup(call)
    assert %{method: "BYE"} = bye = packet(ctx)
    assert Message.cseq(bye) == {4, "BYE"}
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  test "a refusal cannot replace the target or consume another exchange", %{call: call} = ctx do
    {:ok, x} = Sipper.update(call, "a", offer: "new")
    req = packet(ctx)
    wire(ctx, Message.response(req, 488, "Rejected", [{"Contact", "<sip:wrong@127.0.0.1:1>"}]))

    assert_receive {:sipper_call, ^call,
                    {:change, "a", ^x, {:failed, %Error{kind: :change_rejected, status: 488}}}},
                   500

    assert :sys.get_state(call.flow).committed == {"application/sdp", "initial"}
    {:ok, y} = Sipper.update(call, "a", offer: :none)
    refresh = packet(ctx)
    assert refresh.request_uri == ctx.target
    assert Message.cseq(refresh) == {3, "UPDATE"}
    wire(ctx, Message.response(refresh, 491, "Pending"))
    assert_receive {:sipper_call, ^call, {:change, "a", ^y, {:failed, %Error{kind: :glare}}}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.update(call, "a", offer: :none)
  end

  test "an unanswered accepted change ends on the refreshed target", %{call: call} = ctx do
    {:ok, x} = Sipper.update(call, "a", offer: "new")
    req = packet(ctx)
    target = String.replace(ctx.target, "callee", "changed")
    wire(ctx, Message.response(req, 200, "OK", [{"Contact", "<#{target}>"}]))

    assert_receive {:sipper_call, ^call,
                    {:change, "a", ^x, {:failed, %Error{kind: :missing_answer}}}},
                   500

    assert %{method: "BYE", request_uri: ^target} = bye = packet(ctx)
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  test "a different leg cannot resolve an UPDATE and a 481 ends the dialog",
       %{call: call} = ctx do
    {:ok, x} = Sipper.update(call, "a", offer: :none)
    req = packet(ctx)

    wire(
      ctx,
      Message.response(req, 200, "OK") |> Message.put_first("To", "<#{ctx.target}>;tag=b")
    )

    refute_receive {:sipper_call, ^call, {:change, _, ^x, _}}, 80
    wire(ctx, Message.response(req, 481, "Gone"))
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, {:failed, %Error{status: 481}}}}, 500
    assert_receive {:sipper_call, ^call, {:ended, {:failed, %Error{status: 481}}, _}}, 500
  end

  @spec packet(map()) :: Message.t()
  defp packet(ctx) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    Message.parse!(raw)
  end

  @spec wire(map(), Message.t()) :: :ok
  defp wire(ctx, msg), do: :ok = :gen_udp.send(ctx.s, @ip, ctx.src, Message.encode(msg))
end
