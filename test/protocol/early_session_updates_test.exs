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

    opts =
      if context[:disabled],
        do: [],
        else: [update: true, answer_timeout: context[:timeout_ms] || 5000]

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

  @tag disabled: true, inbound: true
  test "OPTIONS advertises only the enabled methods and untagged UPDATE lacks a dialog", ctx do
    req = incoming(ctx, 1, :none) |> Message.put_first("CSeq", "1 OPTIONS")
    wire(ctx, %{req | method: "OPTIONS"})
    assert %{status: 200} = allowed = packet(ctx)
    refute Message.get(allowed, "Allow") =~ "UPDATE"
    untagged = incoming(ctx, 2, :none) |> Message.put_first("To", "<sip:caller@127.0.0.1>")
    wire(ctx, untagged)
    assert %{status: 481} = packet(ctx)
  end

  @tag disabled: true, inbound: true
  test "disabled dialog replies 405 and excludes UPDATE from Allow", ctx do
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 405} = response = packet(ctx)
    assert Message.get(response, "Allow") == Message.get(ctx.inv, "Allow")
  end

  @tag :inbound
  test "bodyless UPDATE refreshes target without changing media and replays success", ctx do
    req = incoming(ctx, 1, :none)
    wire(ctx, req)
    assert %{status: 200, body: ""} = accepted = packet(ctx)
    assert Message.get(accepted, "Contact") == Message.get(ctx.inv, "Contact")
    wire(ctx, req)
    assert ^accepted = packet(ctx)
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    refute_received {:sipper_call, _, {:offer, _, _, _, _, _}}
    :ok = Sipper.hangup(ctx.call)
    bye = packet(ctx)
    assert bye.request_uri == String.replace(ctx.target, "callee", "changed1")
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  @tag :inbound
  test "incoming offers serialize, preserve bytes and release the lock on the final",
       %{call: call} = ctx do
    wire(ctx, incoming(ctx, 1, @bytes))

    assert_receive {:sipper_call, ^call,
                    {:offer, "a", x, :update_response, {@mime, @bytes}, deadline}},
                   500

    assert deadline > System.monotonic_time(:millisecond)
    assert {:error, %Error{kind: :busy}} = Sipper.update(call, "a", offer: :none)
    wire(ctx, incoming(ctx, 2, :none))
    assert %{status: 500} = conflict = packet(ctx)
    assert [retry] = Message.get_all(conflict, "Retry-After")
    assert String.to_integer(retry) in 0..10
    assert {:ok, :answered} = Sipper.answer(call, x, {@mime, @bytes})
    assert %{status: 200, body: @bytes} = answer = packet(ctx)
    assert Message.get(answer, "Content-Type") == @mime
    assert Message.get(answer, "Contact") == Message.get(ctx.inv, "Contact")
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
    wire(ctx, incoming(ctx, 3, "second"))
    assert_receive {:sipper_call, ^call, {:offer, "a", y, :update_response, _, _}}, 500
    :ok = Sipper.reject(call, y, :unacceptable)
    assert %{status: 488} = packet(ctx)

    assert_receive {:sipper_call, ^call,
                    {:change, "a", ^y, {:failed, %Error{stage: :update, status: 488}}}},
                   500

    assert :sys.get_state(call.flow).committed == {@mime, @bytes}
    :ok = Sipper.hangup(call)
    bye = packet(ctx)
    assert bye.request_uri == String.replace(ctx.target, "callee", "changed1")
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  @tag inbound: true, timeout_ms: 150
  test "a suspended responder cannot extend UPDATE beyond 504", ctx do
    wire(ctx, incoming(ctx, 1, "new"))
    assert_receive {:sipper_call, _, {:offer, _, x, :update_response, _, _}}, 500
    :sys.suspend(ctx.call.flow)

    try do
      assert %{status: 504} = packet(ctx)
    after
      :sys.resume(ctx.call.flow)
    end

    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, %Error{status: 504}}}}, 500
    assert {:error, %Error{kind: :expired_exchange}} = Sipper.answer(ctx.call, x, "late")
  end

  @tag :inbound
  test "crossing a bodyless client UPDATE gets 491 and no Retry-After", ctx do
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 491} = conflict = packet(ctx)
    assert Message.get_all(conflict, "Retry-After") == []
    wire(ctx, Message.response(req, 200, "OK"))
    wire(ctx, incoming(ctx, 2, :none))
    assert %{status: 200} = packet(ctx)
  end

  @tag :inbound
  test "only an offered UPDATE collides with an outgoing re-INVITE", ctx do
    {:ok, _} = Sipper.reoffer(ctx.call, "outgoing")
    inv = packet(ctx)
    wire(ctx, incoming(ctx, 1, "crossed"))
    assert %{status: 491} = packet(ctx)
    wire(ctx, incoming(ctx, 2, :none))
    assert %{status: 200} = packet(ctx)
    wire(ctx, Message.response(inv, 488, "Refused"))
    assert %{method: "ACK"} = packet(ctx)
    :ok = Sipper.hangup(ctx.call)
    bye = packet(ctx)
    assert bye.request_uri == String.replace(ctx.target, "callee", "changed2")
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  @tag :inbound
  test "an UPDATE awaiting its decision excludes a peer re-INVITE", ctx do
    wire(ctx, incoming(ctx, 1, "first"))
    assert_receive {:sipper_call, _, {:offer, _, x, :update_response, _, _}}, 500
    req = incoming(ctx, 2, "second") |> Message.put_first("CSeq", "2 INVITE")
    wire(ctx, %{req | method: "INVITE"})
    assert %{status: 100} = packet(ctx)
    assert %{status: 500} = failure = packet(ctx)
    assert [_] = Message.get_all(failure, "Retry-After")
    :ok = Sipper.reject(ctx.call, x, :unacceptable)
    assert %{status: 488} = packet(ctx)
  end

  for failure <- [408, 481, :timeout] do
    @tag fix_update: true, failure: failure
    test "UPDATE #{failure} removes the dialog independently of INVITE replay",
         %{call: call} = ctx do
      {:ok, x} = Sipper.update(call, "a", offer: :none)
      req = packet(ctx)
      ep = :sys.get_state(ctx.ua).endpoint

      if ctx.failure == :timeout do
        send(ep, {:timer, {Message.top_via_branch(req), "UPDATE"}, :f})
      else
        wire(ctx, Message.response(req, ctx.failure, "Gone"))
      end

      assert_receive {:sipper_call, ^call, {:change, "a", ^x, {:failed, _}}}, 500
      assert_receive {:sipper_call, ^call, {:ended, _, cleanup}}, 500
      bye = incoming(ctx, 1, :none) |> Message.put_first("CSeq", "1 BYE")
      wire(ctx, %{bye | method: "BYE"})
      assert %{status: 481} = packet(ctx)
      assert cleanup != :no_request
      assert %{} == :sys.get_state(ep).managed_dialogs
      assert %{} == :sys.get_state(ep).dialogs
    end
  end

  @tag :fix_update
  test "a bodyless UPDATE blocks even an offerless re-INVITE", ctx do
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    crossed = incoming(ctx, 1, :none) |> Message.put_first("CSeq", "1 INVITE")
    wire(ctx, %{crossed | method: "INVITE"})
    assert %{status: 100} = packet(ctx)
    assert %{status: 491} = packet(ctx)
    wire(ctx, Message.response(req, 200, "OK"))
  end

  @tag :fix_update
  test "a queued UPDATE loses to an already received re-INVITE", ctx do
    :sys.suspend(ctx.call.flow)

    cmd =
      :gen_server.send_request(ctx.call.flow, {:command, ctx.call, {:update, "a", [offer: "x"]}})

    try do
      crossed = incoming(ctx, 1, "peer") |> Message.put_first("CSeq", "1 INVITE")
      wire(ctx, %{crossed | method: "INVITE"})
      assert %{status: 100} = packet(ctx)
      _ = :sys.get_state(:sys.get_state(ctx.ua).endpoint)
    after
      :sys.resume(ctx.call.flow)
    end

    assert {:reply, {:error, %Error{kind: :busy}}} = :gen_server.receive_response(cmd, 1000)
    assert_receive {:sipper_call, _, {:offer, "a", x, :invite_response, _, _}}, 500
    :ok = Sipper.reject(ctx.call, x, :unacceptable)
    assert %{status: 488} = packet(ctx)
  end

  @tag :fix_update
  test "a queued UPDATE cannot write after owner termination", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    :sys.suspend(ep)

    cmd =
      :gen_server.send_request(
        ctx.call.flow,
        {:command, ctx.call, {:update, "a", [offer: :none]}}
      )

    try do
      Process.sleep(40)
      assert {:messages, [_ | _]} = Process.info(ep, :messages)
      :ok = Sipper.hangup(ctx.call)
      assert_receive {:sipper_call, _, {:ending, :local}}, 500
    after
      :sys.resume(ep)
    end

    assert {:reply, {:error, _}} = :gen_server.receive_response(cmd, 1000)
    assert %{method: "BYE"} = bye = packet(ctx)
    assert Message.cseq(bye) == {2, "BYE"}
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  for {header, value, accept} <- [
        {"Content-Type", "application/x-unhandled", "Accept"},
        {"Content-Encoding", "x-unhandled", "Accept-Encoding"}
      ] do
    @tag required_content: {header, value, accept}, confirmed_fix: true
    test "unsupported required #{header} gets 415 without a target change", ctx do
      {name, value, accept} = ctx.required_content

      req =
        incoming(ctx, 1, "opaque")
        |> Message.put_first(name, value)
        |> Message.add("Content-Disposition", "session;handling=required")

      wire(ctx, req)
      assert %{status: 415} = failure = packet(ctx)
      assert [allowed] = Message.get_all(failure, accept)
      assert allowed in ["application/sdp", "identity"]
      refute_received {:sipper_call, _, {:offer, _, _, _, _, _}}
      :ok = Sipper.hangup(ctx.call)
      assert packet(ctx).request_uri == ctx.target
    end
  end

  @tag :confirmed_fix
  test "an unsupported optional body can be ignored without decoding it", ctx do
    req =
      incoming(ctx, 1, "opaque")
      |> Message.add("Content-Encoding", "x-optional")
      |> Message.add("Content-Disposition", "session;handling=optional")

    wire(ctx, req)
    assert %{status: 200, body: ""} = packet(ctx)
    refute_received {:sipper_call, _, {:offer, _, _, _, _, _}}
  end

  @tag :confirmed_fix
  test "an older incoming change cannot restore the first Contact", ctx do
    req = incoming(ctx, 1, "offer") |> Message.put_first("CSeq", "1 INVITE")
    wire(ctx, %{req | method: "INVITE"})
    assert %{status: 100} = packet(ctx)
    assert_receive {:sipper_call, _, {:offer, "a", x, :invite_response, _, _}}, 500
    refresh(ctx, 2)
    assert {:ok, :answered} = Sipper.answer(ctx.call, x, "answer")
    assert %{status: 200} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    :ok = Sipper.hangup(ctx.call)
    assert packet(ctx).request_uri == String.replace(ctx.target, "callee", "changed2")
  end

  @tag :confirmed_fix
  test "a re-INVITE response without Contact uses the latest target for ACK and BYE", ctx do
    {:ok, x} = Sipper.reoffer(ctx.call, "outgoing")
    inv = packet(ctx)
    refresh(ctx, 1)
    wire(ctx, Message.response(inv, 200, "OK") |> Message.set_body("answer", "application/sdp"))
    target = String.replace(ctx.target, "callee", "changed1")
    assert %{method: "ACK", request_uri: ^target} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    :ok = Sipper.hangup(ctx.call)
    assert packet(ctx).request_uri == target
  end

  for action <- [:hangup, :update] do
    @tag action: action, confirmed_fix: true
    test "a queued #{action} honors an already accepted bodyless UPDATE", ctx do
      :sys.suspend(ctx.call.flow)

      cmd =
        try do
          cmd =
            case ctx.action do
              :hangup ->
                :ok = Sipper.hangup(ctx.call)

              :update ->
                :gen_server.send_request(
                  ctx.call.flow,
                  {:command, ctx.call, {:update, "a", [offer: :none]}}
                )
            end

          refresh(ctx, 1)
          cmd
        after
          :sys.resume(ctx.call.flow)
        end

      if ctx.action == :update,
        do: assert({:reply, {:ok, _}} = :gen_server.receive_response(cmd, 1000))

      req = packet(ctx)
      assert req.request_uri == String.replace(ctx.target, "callee", "changed1")
      wire(ctx, Message.response(req, 200, "OK"))
    end
  end

  @tag :confirmed_fix
  test "a failed bodyless 200 write releases the transaction and preserves target", ctx do
    req = incoming(ctx, 1, :none)
    wire(ctx, Message.put_first(req, "Via", Message.get(req, "Via") <> ";maddr=224.0.0.1"))
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    ep = :sys.get_state(ctx.ua).endpoint
    assert :sys.get_state(ep).servers == %{}

    assert_receive {:sipper_call, _,
                    {:change, "a", _, {:failed, %Error{stage: :update, kind: :transport}}}},
                   500

    :ok = Sipper.hangup(ctx.call)
    assert packet(ctx).request_uri == ctx.target
  end

  @spec refresh(map(), pos_integer()) :: :ok
  defp refresh(ctx, n) do
    wire(ctx, incoming(ctx, n, :none))
    assert %{status: 200} = packet(ctx)
    :ok
  end

  @spec incoming(map(), pos_integer(), :none | binary()) :: Message.t()
  defp incoming(ctx, n, body) do
    target = String.replace(ctx.target, "callee", "changed#{n}")

    req =
      Message.request("UPDATE", "sip:caller@127.0.0.1:#{ctx.src}")
      |> Message.add(
        "Via",
        "SIP/2.0/UDP 127.0.0.1:#{elem(:inet.port(ctx.s), 1)};branch=z9hG4bKpeer#{n};rport"
      )
      |> Message.add("To", Message.get(ctx.inv, "From"))
      |> Message.add("From", Message.get(ctx.inv, "To") <> ";tag=a")
      |> Message.add("Call-ID", Message.call_id(ctx.inv))
      |> Message.add("CSeq", "#{n} UPDATE")
      |> Message.add("Contact", "<#{target}>")
      |> Message.add("Max-Forwards", "70")

    if body == :none, do: req, else: Message.set_body(req, body, @mime)
  end

  @spec packet(map()) :: Message.t()
  defp packet(ctx) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    Message.parse!(raw)
  end

  @spec wire(map(), Message.t()) :: :ok
  defp wire(ctx, msg), do: :ok = :gen_udp.send(ctx.s, @ip, ctx.src, Message.encode(msg))
end
