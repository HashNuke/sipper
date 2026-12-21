defmodule Sipper.Protocol.ReinviteAndTargetRefreshTest do
  use ExUnit.Case, async: true

  alias Sipper.{Error, Message}

  @ip {127, 0, 0, 1}
  @mime "application/sdp; x-mode=opaque"
  @bytes <<0, 255, 1, 13, 10>>

  setup context do
    {peer, port} = listener()
    target = "sip:600@127.0.0.1:#{port}"
    {:ok, ua} = start_account(context, aor: "sip:601@127.0.0.1", next_hop: {@ip, port})

    parent = self()

    extra =
      if context[:delegate] do
        responder =
          spawn_link(fn ->
            receive do
              {:sipper_call, c, {:offer, _, x, _, _, _}} ->
                send(parent, {:offered, self()})

                receive do
                  :answer -> send(parent, {:decision, Sipper.answer(c, x, "queued")})
                end
            end
          end)

        [responder: responder]
      else
        []
      end

    {:ok, call} =
      Sipper.call(
        ua,
        target,
        extra ++ [offer: "initial", answer_timeout: context[:decision] || 5000]
      )

    {inv, ua_port, raw_invite} = recv(peer, "INVITE")

    initial =
      success(inv, target) |> Message.put_first("To", Message.get(inv, "To") <> ";tag=winner")

    reply(peer, ua_port, initial)
    deadline = System.monotonic_time(:millisecond) + 1000
    ack = initial_ack(peer, ua_port, raw_invite, deadline)
    assert Message.call_id(ack) == Message.call_id(inv)
    assert Message.cseq(ack) == {1, "ACK"}
    assert_receive {:sipper_call, ^call, {:answer, "winner", _, :final, _}}, 1000
    assert_receive {:sipper_call, ^call, {:connected, "winner"}}, 1000
    %{inv: inv, peer: peer, port: ua_port, target: target, call: call, ua: ua}
  end

  test "the reoffer answer precedes commit and duplicate finals replay one ACK each",
       %{call: call} = ctx do
    assert {:ok, x} = Sipper.reoffer(ctx.ua, call, "second")
    {change, _, _} = recv(ctx.peer, "INVITE")
    assert {:error, %Error{kind: :busy}} = Sipper.reoffer(ctx.ua, call, "third")
    {new, new_port} = listener()
    target = "sip:600@127.0.0.1:#{new_port}"
    final = success(change, target)
    reply(ctx.peer, ctx.port, final)
    {ack, _, encoded} = recv(new, "ACK")
    assert ack.request_uri == target
    assert_receive {:sipper_call, ^call, event}, 1000
    assert event == {:answer, "winner", x, :final, {@mime, @bytes}}
    assert_receive {:sipper_call, ^call, {:change, "winner", ^x, :committed}}, 1000
    assert_receive {:sipper_call, ^call, {:target_changed, "winner", 1}}, 1000
    reply(ctx.peer, ctx.port, final)
    assert {_, _, ^encoded} = recv(new, "ACK")
    refute_receive {:sipper_call, ^call, _}, 50
    finish(ctx, new, 3)
  end

  test "a MIME pair survives a preview and rejection consumes CSeq", %{call: call} = ctx do
    assert {:ok, x} = Sipper.reoffer(call, {@mime, @bytes})
    {inv, _, _} = recv(ctx.peer, "INVITE")
    assert inv.body == @bytes
    assert Message.get(inv, "Content-Type") == @mime

    preview =
      Message.response(inv, 183, "Progress", [{"Contact", "<sip:wrong@127.0.0.1:9>"}])
      |> Message.set_body(@bytes, @mime)

    reply(ctx.peer, ctx.port, preview)
    assert_receive {:sipper_call, ^call, {:answer, "winner", ^x, :preview, {@mime, @bytes}}}, 1000
    refute_receive {:sipper_call, ^call, {:change, _, _, _}}, 50
    reply(ctx.peer, ctx.port, Message.response(inv, 488, "Not Acceptable Here"))
    recv(ctx.peer, "ACK")

    assert_receive {:sipper_call, ^call, {:change, "winner", ^x, {:failed, %Error{status: 488}}}},
                   1000

    refute_received {:sipper_call, ^call, {:target_changed, _, _}}
    finish(ctx, ctx.peer, 3)
  end

  test "an unreliable answer is staged exactly once before final confirmation",
       %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(ctx.ua, call, "second")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    preview = Message.response(inv, 183, "Progress") |> Message.set_body(@bytes, @mime)
    for _ <- 1..2, do: reply(ctx.peer, ctx.port, preview)
    assert_receive {:sipper_call, ^call, {:answer, "winner", ^x, :preview, {@mime, @bytes}}}, 1000
    reply(ctx.peer, ctx.port, success(inv, ctx.target))
    recv(ctx.peer, "ACK")
    assert_receive {:sipper_call, ^call, {:answer_confirmed, "winner", ^x, :final}}, 1000
    assert_receive {:sipper_call, ^call, {:change, "winner", ^x, :committed}}, 1000
    refute_received {:sipper_call, ^call, {:answer, _, ^x, _, _}}
    finish(ctx, ctx.peer, 3)
  end

  test "a missing answer requires ACK then cleanup at the new target", %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(ctx.ua, call, "second")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    {new, new_port} = listener()
    target = "sip:600@127.0.0.1:#{new_port}"
    reply(ctx.peer, ctx.port, Message.response(inv, 200, "OK", [{"Contact", "<#{target}>"}]))
    recv(new, "ACK")
    assert_receive {:sipper_call, ^call, {:target_changed, "winner", 1}}, 500

    assert_receive {:sipper_call, ^call,
                    {:change, "winner", ^x, {:failed, %Error{kind: :missing_answer}}}},
                   500

    {bye, port, _} = recv(new, "BYE")
    reply(new, port, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, _, {:bye, :confirmed, _}}}, 1000
    refute_received {:sipper_call, ^call, {:change, _, ^x, :committed}}
  end

  for status <- [408, 481] do
    @tag status: status
    test "a #{status} loses the dialog after transaction ACK",
         %{call: call, status: status} = ctx do
      {:ok, x} = Sipper.reoffer(ctx.ua, call, "second")
      {inv, _, _} = recv(ctx.peer, "INVITE")
      reply(ctx.peer, ctx.port, Message.response(inv, status, "Gone"))
      recv(ctx.peer, "ACK")

      assert_receive {:sipper_call, ^call,
                      {:change, "winner", ^x, {:failed, %Error{status: ^status}}}},
                     500

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %Error{status: ^status}}, :final_acked}},
                     500

      assert {:error, :timeout} = :gen_udp.recv(ctx.peer, 0, 50)
    end
  end

  test "an abandoned change keeps the current target and consumes CSeq", %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(ctx.ua, call, "second")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    reply(ctx.peer, ctx.port, Message.response(inv, 488, "Rejected"))
    recv(ctx.peer, "ACK")
    assert_receive {:sipper_call, ^call, {:change, _, ^x, {:failed, _}}}, 500
    finish(ctx, ctx.peer, 3)
  end

  test "a suspended owner flow cannot delay either ACK", %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(call, "second")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    :ok = :sys.suspend(call.flow)

    try do
      final = success(inv, ctx.target)
      for _ <- 1..2, do: reply(ctx.peer, ctx.port, final)
      {_, _, raw} = recv(ctx.peer, "ACK")
      assert {_, _, ^raw} = recv(ctx.peer, "ACK")
    after
      :ok = :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:change, _, ^x, :committed}}, 1000
    finish(ctx, ctx.peer, 3)
  end

  test "a wrong dialog and a new Record-Route cannot redirect a re-INVITE ACK",
       %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(call, "second")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    {other, port} = listener()

    wrong =
      success(inv, "sip:wrong@127.0.0.1:#{port}")
      |> Message.put_first("To", "<#{ctx.target}>;tag=wrong")

    reply(ctx.peer, ctx.port, wrong)
    assert {:error, :timeout} = :gen_udp.recv(other, 0, 100)

    reply(
      ctx.peer,
      ctx.port,
      success(inv, ctx.target) |> Message.add("Record-Route", "<sip:127.0.0.1:#{port};lr>")
    )

    recv(ctx.peer, "ACK")
    assert_receive {:sipper_call, ^call, {:change, _, ^x, :committed}}, 1000
    finish(ctx, ctx.peer, 3)
  end

  test "491 holds off a new request and never replays old intent", %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(call, "old")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    reply(ctx.peer, ctx.port, Message.response(inv, 491, "Request Pending"))
    recv(ctx.peer, "ACK")

    assert_receive {:sipper_call, ^call,
                    {:change, "winner", ^x, {:failed, %Error{kind: :glare, status: 491}}}},
                   500

    assert {:error, %Error{kind: :busy}} = Sipper.reoffer(call, "premature")
    assert {:error, :timeout} = :gen_udp.recv(ctx.peer, 0, 4100)
    assert {:ok, new} = Sipper.reoffer(call, "new")
    {retry, _, _} = recv(ctx.peer, "INVITE")
    assert retry.body == "new"
    assert Message.cseq(retry) == {3, "INVITE"}
    reply(ctx.peer, ctx.port, success(retry, ctx.target))
    recv(ctx.peer, "ACK")
    assert_receive {:sipper_call, ^call, {:change, "winner", ^new, :committed}}, 500
    finish(ctx, ctx.peer, 4)
  end

  test "Timer B reports failure of the exchange before ending the dialog", %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(call, "new")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    endpoint = :sys.get_state(ctx.ua).endpoint
    send(endpoint, {:timer, {Message.top_via_branch(inv), "INVITE"}, :b})

    assert_receive {:sipper_call, ^call,
                    {:change, "winner", ^x, {:failed, %Error{kind: :timer_b}}}},
                   500

    assert_receive {:sipper_call, ^call, {:ended, {:failed, %Error{kind: :timer_b}}, _}}, 500
  end

  test "invalid and oversized changes cannot consume CSeq", %{call: call} = ctx do
    for offer <- ["", {"text/plain\r\nX: bad", "x"}, {"application/sdp", ""}] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.reoffer(call, offer)
    end

    assert {:error, %Error{kind: :limit}} = Sipper.reoffer(call, String.duplicate("x", 1301))
    finish(ctx, ctx.peer, 2)
  end

  test "returning to the original service restores its original socket", %{call: call} = ctx do
    {other, port} = listener()

    for {source, destination, target} <- [
          {ctx.peer, other, "sip:600@127.0.0.1:#{port}"},
          {other, ctx.peer, ctx.target}
        ] do
      {:ok, x} = Sipper.reoffer(call, "another")
      {inv, _, _} = recv(source, "INVITE")
      final = success(inv, target)

      for _ <- 1..2 do
        reply(source, ctx.port, final)
        {ack, _, _} = recv(destination, "ACK")
        assert ack.request_uri == target
      end

      assert_receive {:sipper_call, ^call, {:change, _, ^x, :committed}}, 500
    end

    finish(ctx, ctx.peer, 4)
  end

  for status <- [200, 481] do
    @tag status: status
    test "late #{status} cannot replace pending BYE", %{call: call, status: status} = ctx do
      {:ok, _} = Sipper.reoffer(call, "another")
      {inv, _, _} = recv(ctx.peer, "INVITE")
      :ok = Sipper.hangup(call)
      {bye, port, _} = recv(ctx.peer, "BYE")
      assert_receive {:sipper_call, ^call, {:ending, :local}}, 500

      reply(
        ctx.peer,
        ctx.port,
        Message.response(inv, status, "Final", [{"Contact", "<#{ctx.target}>"}])
      )

      recv(ctx.peer, "ACK")
      assert {:error, :timeout} = :gen_udp.recv(ctx.peer, 0, 100)
      refute_receive {:sipper_call, ^call, _}, 50
      reply(ctx.peer, port, Message.response(bye, 200, "OK"))
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
    end
  end

  @tag :copy_correction
  test "invalid escape cannot redirect a refresh", %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(call, "another")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    {other, port} = listener()
    reply(ctx.peer, ctx.port, success(inv, "sip:bad%ZZ@127.0.0.1:#{port}"))
    assert {:error, :timeout} = :gen_udp.recv(other, 0, 100)
    recv(ctx.peer, "ACK")
    assert_receive {:sipper_call, ^call, {:change, _, ^x, :committed}}, 500
    finish(ctx, ctx.peer, 3)
  end

  for contacts <- [[], ["<sip:a@127.0.0.1:9>", "<sip:b@127.0.0.1:10>"]] do
    @tag contacts: contacts
    test "retain target with #{length(contacts)} Contacts",
         %{call: call, contacts: contacts} = ctx do
      {:ok, x} = Sipper.reoffer(call, "another")
      {inv, _, _} = recv(ctx.peer, "INVITE")

      final =
        Message.response(inv, 200, "OK", Enum.map(contacts, &{"Contact", &1}))
        |> Message.set_body(@bytes, @mime)

      reply(ctx.peer, ctx.port, final)
      {ack, _, _} = recv(ctx.peer, "ACK")
      assert ack.request_uri == ctx.target
      assert_receive {:sipper_call, ^call, {:change, _, ^x, :committed}}, 500
      refute_received {:sipper_call, ^call, {:target_changed, _, _}}
      finish(ctx, ctx.peer, 3)
    end
  end

  test "progress precedes preview and changed copies leave an exchange diagnostic",
       %{call: call} = ctx do
    {:ok, x} = Sipper.reoffer(call, "another")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    ringing = Message.response(inv, 180, "Ringing")
    progress = Message.response(inv, 183, "Progress") |> Message.set_body("original", @mime)
    for msg <- [ringing, ringing, progress, progress, ringing], do: reply(ctx.peer, ctx.port, msg)
    reply(ctx.peer, ctx.port, success(inv, ctx.target))
    recv(ctx.peer, "ACK")

    for expected <- [
          {:progress, "winner", 180},
          {:progress, "winner", 183},
          {:answer, "winner", x, :preview, {@mime, "original"}},
          {:answer_confirmed, "winner", x, :final},
          {:change, "winner", x, :committed}
        ] do
      assert_receive {:sipper_call, ^call, event}, 500
      assert event == expected
    end

    assert :sys.get_state(call.flow).early["winner"].last_mismatch == x
    finish(ctx, ctx.peer, 3)
  end

  @tag :incoming
  test "an offerless incoming change is refused without disturbing the call", ctx do
    req = incoming(ctx, 1, "INVITE")
    reply(ctx.peer, ctx.port, req)
    response(ctx.peer, 100)
    response(ctx.peer, 488)
    finish(ctx, ctx.peer, 2)
  end

  @tag :incoming
  test "crossing an outgoing change takes precedence over offerless refusal", ctx do
    {:ok, _} = Sipper.reoffer(ctx.call, "out")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    reply(ctx.peer, ctx.port, incoming(ctx, 1, "INVITE"))
    response(ctx.peer, 100)
    {collision, _} = response(ctx.peer, 491)
    assert [] == Message.get_all(collision, "Retry-After")
    reply(ctx.peer, ctx.port, Message.response(inv, 488, "Rejected"))
    recv(ctx.peer, "ACK")
    assert_receive {:sipper_call, _, {:change, _, _, {:failed, _}}}, 500
    finish(ctx, ctx.peer, 3)
  end

  @tag :incoming
  test "higher CSeq while deciding gets one cached 500 and rejection preserves target",
       %{call: call} = ctx do
    {_, port} = listener()
    target = "sip:600@127.0.0.1:#{port}"
    x = incoming_offer(ctx, target)
    assert {:error, %Error{kind: :busy}} = Sipper.reoffer(call, "out")
    req = incoming(ctx, 2, "INVITE")
    reply(ctx.peer, ctx.port, req)
    response(ctx.peer, 100)
    {collision, bytes} = response(ctx.peer, 500)
    assert [delay] = Message.get_all(collision, "Retry-After")
    assert String.to_integer(delay) in 0..10
    reply(ctx.peer, ctx.port, req)
    assert {_, ^bytes} = response(ctx.peer, 500)
    assert :ok = Sipper.reject(call, x, :unacceptable)
    response(ctx.peer, 488)

    assert_receive {:sipper_call, ^call, {:change, "winner", ^x, {:failed, %Error{status: 488}}}},
                   500

    assert {:error, %Error{kind: :expired_exchange}} = Sipper.answer(call, x, "late")
    finish(ctx, ctx.peer, 2)
  end

  @tag :incoming
  test "incoming answer commits opaque bytes and target, replay stops on matching ACK",
       %{call: call} = ctx do
    {other, port} = listener()
    target = "sip:600@127.0.0.1:#{port}"
    x = incoming_offer(ctx, target)
    assert {:ok, :answered} = Sipper.answer(call, x, {@mime, @bytes})
    {final, bytes} = response(ctx.peer, 200)
    assert final.body == @bytes
    assert Message.get(final, "Content-Type") == @mime
    assert Message.get(final, "Contact")
    assert_receive {:sipper_call, ^call, {:change, "winner", ^x, :committed}}, 500
    assert_receive {:sipper_call, ^call, {:target_changed, "winner", 1}}, 500
    reply(ctx.peer, ctx.port, incoming(ctx, 2, "ACK"))
    assert {_, ^bytes} = response(ctx.peer, 200)
    reply(ctx.peer, ctx.port, incoming(ctx, 1, "ACK"))
    assert {:error, :timeout} = :gen_udp.recv(ctx.peer, 0, 1100)
    finish(ctx, other, 2)
  end

  @tag incoming: true, decision: 200
  test "a missed decision refuses the exchange only", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    response(ctx.peer, 488)
    assert_receive {:sipper_call, ^call, {:change, _, ^x, {:failed, _}}}, 500
    assert {:error, %Error{kind: :expired_exchange}} = Sipper.answer(call, x, "late")
    finish(ctx, ctx.peer, 2)
  end

  @tag incoming: true, t1: 20
  test "missing ACK retransmits and then ends with BYE", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    assert {:ok, :answered} = Sipper.answer(call, x, "accepted")
    {_, raw} = response(ctx.peer, 200)
    assert {_, ^raw} = response(ctx.peer, 200)
    assert_receive {:sipper_call, ^call, {:ending, {:failed, %Error{kind: :ack_failed}}}}, 2200
    {bye, port} = after_replays(ctx.peer, raw)
    reply(ctx.peer, port, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, _, {:bye, :confirmed, _}}}, 500
  end

  @tag incoming: true, t1: 20
  test "ACK loss after a committed change ends at the new target", %{call: call} = ctx do
    {other, port} = listener()
    target = "sip:600@127.0.0.1:#{port}"
    x = incoming_offer(ctx, target)
    assert {:ok, :answered} = Sipper.answer(call, x, {@mime, @bytes})
    {final, raw} = response(ctx.peer, 200)
    assert final.body == @bytes
    assert_receive {:sipper_call, ^call, {:change, "winner", ^x, :committed}}, 500
    assert_receive {:sipper_call, ^call, {:target_changed, "winner", 1}}, 500
    assert {_, ^raw} = response(ctx.peer, 200)
    assert_receive {:sipper_call, ^call, {:ending, {:failed, %Error{kind: :ack_failed}}}}, 2200
    {bye, source, _} = recv(other, "BYE")
    assert bye.request_uri == target
    reply(other, source, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, _, {:bye, :confirmed, _}}}, 1000
    refute_received {:sipper_call, ^call, {:change, _, ^x, {:failed, _}}}
  end

  @tag :incoming_race
  test "a matched CANCEL wins before the application decision", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    req = incoming(ctx, 1, "INVITE")
    cancel = Message.put_first(%{req | method: "CANCEL"}, "CSeq", "1 CANCEL")
    :sys.suspend(call.flow)

    try do
      reply(ctx.peer, ctx.port, cancel)
      response(ctx.peer, 200)
      response(ctx.peer, 487)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:change, _, ^x, {:failed, %Error{status: 487}}}}, 500
    assert {:error, %Error{kind: :expired_exchange}} = Sipper.answer(call, x, "late")
    finish(ctx, ctx.peer, 2)
  end

  @tag :incoming_race
  test "accepted response replay and matching ACK survive flow suspension", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    assert {:ok, :answered} = Sipper.answer(call, x, "answer")
    {_, raw} = response(ctx.peer, 200)
    :sys.suspend(call.flow)

    try do
      assert {_, ^raw} = response(ctx.peer, 200)
      reply(ctx.peer, ctx.port, incoming(ctx, 1, "ACK"))
      assert {:error, :timeout} = :gen_udp.recv(ctx.peer, 0, 1100)
    after
      :sys.resume(call.flow)
    end

    finish(ctx, ctx.peer, 2)
  end

  @tag :hold
  test "invalid responder cannot admit an eventual crashing decision", ctx do
    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.call(ctx.ua, ctx.target, offer: "test", responder: :invalid)

    finish(ctx, ctx.peer, 2)
  end

  for status <- [200, 488] do
    @tag hold: true, status: status
    test "wait for ACK of #{status} before originating another INVITE",
         %{call: call, status: status} = ctx do
      x = incoming_offer(ctx, ctx.target)

      if status == 200 do
        assert {:ok, :answered} = Sipper.answer(call, x, "yes")
      else
        assert :ok = Sipper.reject(call, x, :unacceptable)
      end

      response(ctx.peer, status)
      assert {:error, %Error{kind: :busy}} = Sipper.reoffer(call, "premature")
      ack = incoming(ctx, 1, "ACK")

      ack =
        if status == 488,
          do: Message.put_first(ack, "Via", Message.get(incoming(ctx, 1, "INVITE"), "Via")),
          else: ack

      acknowledge(ctx, ack)
      assert {:ok, _} = Sipper.reoffer(call, "later")
      {inv, _, _} = recv(ctx.peer, "INVITE")
      reply(ctx.peer, ctx.port, Message.response(inv, 488, "Rejected"))
      recv(ctx.peer, "ACK")
      finish(ctx, ctx.peer, 3)
    end
  end

  @tag hold: true, decision: 250
  test "decision expiry survives a paused call flow", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    :sys.suspend(call.flow)

    try do
      response(ctx.peer, 488)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:change, _, ^x, {:failed, %Error{status: 488}}}}, 500
    finish(ctx, ctx.peer, 2)
  end

  @tag :hold
  test "an unroutable UDP Via cannot commit a change", %{call: call} = ctx do
    req = incoming(ctx, 1, "INVITE")

    req =
      Message.put_first(req, "Via", Message.get(req, "Via") <> ";maddr=invalid.example.test")
      |> Message.set_body(@bytes, @mime)

    reply(ctx.peer, ctx.port, req)
    assert_receive {:sipper_call, ^call, {:offer, _, x, :invite_response, _, _}}, 500
    assert {:error, %Error{kind: :transport}} = Sipper.answer(call, x, "new")
    refute_receive {:sipper_call, ^call, {:change, _, _, :committed}}, 100
  end

  @tag :hold
  test "a later incoming INVITE supersedes the older missing ACK for termination",
       %{call: call} = ctx do
    {_, port} = listener()
    x = incoming_offer(ctx, "sip:changed@127.0.0.1:#{port}")
    assert {:ok, :answered} = Sipper.answer(call, x, "first")
    response(ctx.peer, 200)
    req = incoming(ctx, 2, "INVITE") |> Message.set_body(@bytes, @mime)
    reply(ctx.peer, ctx.port, req)
    response(ctx.peer, 100)
    assert_receive {:sipper_call, ^call, {:offer, _, y, :invite_response, _, _}}, 500
    assert {:ok, :answered} = Sipper.answer(call, y, "second")
    response(ctx.peer, 200)
    reply(ctx.peer, ctx.port, incoming(ctx, 2, "ACK"))
    endpoint = :sys.get_state(ctx.ua).endpoint
    {:ok, peer_port} = :inet.port(ctx.peer)

    {key, _} =
      Enum.find(:sys.get_state(endpoint).servers, fn {{branch, _, ^peer_port, _}, _} ->
        branch == "z9hG4bKINVITE1"
      end)

    send(endpoint, {:server_timer, key, :l})
    refute_receive {:sipper_call, ^call, {:ending, _}}, 100
    finish(ctx, ctx.peer, 2)
  end

  for direction <- [:incoming, :outgoing] do
    @tag hold: true, direction: direction
    test "drain retains #{direction} re-INVITE beyond original Timer M",
         %{call: call, direction: direction} = ctx do
      endpoint = :sys.get_state(ctx.ua).endpoint
      send(endpoint, {:timer, {Message.top_via_branch(ctx.inv), "INVITE"}, :m})

      seq =
        if direction == :incoming do
          x = incoming_offer(ctx, ctx.target)
          assert {:ok, :answered} = Sipper.answer(call, x, "yes")
          response(ctx.peer, 200)
          2
        else
          {:ok, x} = Sipper.reoffer(call, "new")
          {inv, _, _} = recv(ctx.peer, "INVITE")
          reply(ctx.peer, ctx.port, success(inv, ctx.target))
          recv(ctx.peer, "ACK")
          assert_receive {:sipper_call, ^call, {:change, _, ^x, :committed}}, 500
          3
        end

      finish(ctx, ctx.peer, seq)
      ref = call.ref

      assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} =
               Sipper.close(ctx.ua, 100)
    end
  end

  @tag delegate: true
  test "a queued decision loses to termination intent", %{call: call} = ctx do
    req = incoming(ctx, 1, "INVITE") |> Message.set_body(@bytes, @mime)
    reply(ctx.peer, ctx.port, req)
    response(ctx.peer, 100)
    assert_receive {:offered, responder}, 500
    ep = :sys.get_state(ctx.ua).endpoint
    :sys.suspend(ep)

    try do
      send(responder, :answer)
      assert eventually_queued(ep, 100)
      :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ending, :local}}, 500
    after
      :sys.resume(ep)
    end

    assert_receive {:decision, {:error, _}}, 1000
    response(ctx.peer, 487)
    {bye, port, _} = recv(ctx.peer, "BYE")
    reply(ctx.peer, port, Message.response(bye, 200, "OK"))
  end

  @spec eventually_queued(pid(), non_neg_integer()) :: boolean()
  defp eventually_queued(_, 0), do: false

  defp eventually_queued(ep, n) do
    {:messages, messages} = Process.info(ep, :messages)

    if Enum.any?(messages, fn
         {:"$gen_call", _, command} -> elem(command, 0) == :answer_change
         _ -> false
       end) do
      true
    else
      Process.sleep(5)
      eventually_queued(ep, n - 1)
    end
  end

  @tag :lost_transport
  test "a pending inbound decision cannot crash retirement when the endpoint exits",
       %{call: call} = ctx do
    incoming_offer(ctx, ctx.target)
    monitor = Process.monitor(call.flow)
    ep = :sys.get_state(ctx.ua).endpoint
    Process.unlink(ctx.ua)
    GenServer.stop(ep, :normal)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 1000
  end

  @tag lost_transport: true, decision: 200
  test "a CANCEL after expiry cannot override the 488", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    req = incoming(ctx, 1, "INVITE")
    cancel = Message.put_first(%{req | method: "CANCEL"}, "CSeq", "1 CANCEL")
    :sys.suspend(call.flow)

    try do
      # RFC 3261 §9.2 depends on whether the INVITE final has been sent.
      {final, raw} = response(ctx.peer, 488)
      assert Message.cseq(final) == {1, "INVITE"}

      reply(ctx.peer, ctx.port, cancel)
      {ok, _} = response(ctx.peer, 200)
      assert Message.cseq(ok) == {1, "CANCEL"}

      reply(ctx.peer, ctx.port, Message.set_body(req, @bytes, @mime))
      assert {_, ^raw} = response(ctx.peer, 488)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:change, _, ^x, {:failed, %Error{status: 488}}}}, 500
    finish(ctx, ctx.peer, 2)
  end

  for offered <- [true, false] do
    @tag queued: true, offered: offered
    test "a queued change waits for the server transaction with offer #{offered}",
         %{call: call} = ctx do
      inv = incoming(ctx, 1, "INVITE")
      :sys.suspend(call.flow)
      command = :gen_server.send_request(call.flow, {:command, call, {:reoffer, "local"}})

      try do
        req = if ctx.offered, do: Message.set_body(inv, @bytes, @mime), else: inv
        reply(ctx.peer, ctx.port, req)
        response(ctx.peer, 100)
        _ = :sys.get_state(:sys.get_state(ctx.ua).endpoint)
        unless ctx.offered, do: response(ctx.peer, 488)
      after
        :sys.resume(call.flow)
      end

      assert {:reply, {:error, %Error{kind: :busy}}} = :gen_server.receive_response(command, 1000)

      if ctx.offered do
        assert_receive {:sipper_call, ^call, {:offer, _, x, :invite_response, _, _}}, 500
        :ok = Sipper.reject(call, x, :unacceptable)
        response(ctx.peer, 488)
      end

      ack = Message.put_first(incoming(ctx, 1, "ACK"), "Via", Message.get(inv, "Via"))
      acknowledge(ctx, ack)
      assert {:ok, _} = Sipper.reoffer(call, "next")
      {sent, _, _} = recv(ctx.peer, "INVITE")
      assert Message.cseq(sent) == {2, "INVITE"}
      reply(ctx.peer, ctx.port, Message.response(sent, 488, "Rejected"))
      recv(ctx.peer, "ACK")
      finish(ctx, ctx.peer, 3)
    end
  end

  @tag race_hold: true, decision: 200
  test "crossing an outgoing change keeps 491 during a paused decision", %{call: call} = ctx do
    {:ok, _} = Sipper.reoffer(call, "out")
    {inv, _, _} = recv(ctx.peer, "INVITE")
    :sys.suspend(call.flow)

    try do
      reply(ctx.peer, ctx.port, incoming(ctx, 1, "INVITE"))
      response(ctx.peer, 100)
      response(ctx.peer, 491)
    after
      :sys.resume(call.flow)
    end

    reply(ctx.peer, ctx.port, Message.response(inv, 488, "Rejected"))
    recv(ctx.peer, "ACK")
    finish(ctx, ctx.peer, 3)
  end

  @tag race_hold: true, decision: 300
  test "a second incoming change gets 500 before a paused first decision expires",
       %{call: call} = ctx do
    incoming_offer(ctx, ctx.target)
    :sys.suspend(call.flow)

    try do
      reply(ctx.peer, ctx.port, incoming(ctx, 2, "INVITE"))
      response(ctx.peer, 100)
      {second, _} = response(ctx.peer, 500)
      assert [_] = Message.get_all(second, "Retry-After")
      response(ctx.peer, 488)
    after
      :sys.resume(call.flow)
    end

    finish(ctx, ctx.peer, 2)
  end

  @tag race_hold: true, decision: 200
  test "expiry survives ACK and Timer I before the worker resumes", %{call: call} = ctx do
    x = incoming_offer(ctx, ctx.target)
    :sys.suspend(call.flow)

    try do
      response(ctx.peer, 488)
      inv = incoming(ctx, 1, "INVITE")
      ack = Message.put_first(incoming(ctx, 1, "ACK"), "Via", Message.get(inv, "Via"))
      reply(ctx.peer, ctx.port, ack)
      ep = :sys.get_state(ctx.ua).endpoint
      Process.sleep(40)
      [key] = Map.keys(:sys.get_state(ep).servers)
      send(ep, {:server_timer, key, :i})
      assert %{} == :sys.get_state(ep).servers
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:change, _, ^x, {:failed, %Error{status: 488}}}}, 500
    finish(ctx, ctx.peer, 2)
  end

  @tag :race_hold
  test "intent already delivered by the account suppresses a queued offer", %{call: call} = ctx do
    :sys.suspend(call.flow)

    try do
      req = incoming(ctx, 1, "INVITE") |> Message.set_body(@bytes, @mime)
      reply(ctx.peer, ctx.port, req)
      response(ctx.peer, 100)
      _ = :sys.get_state(:sys.get_state(ctx.ua).endpoint)
      :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ending, :local}}, 500
    after
      :sys.resume(call.flow)
    end

    response(ctx.peer, 487)
    refute_receive {:sipper_call, ^call, {:offer, _, _, _, _, _}}, 100
    {bye, port, _} = recv(ctx.peer, "BYE")
    reply(ctx.peer, port, Message.response(bye, 200, "OK"))
  end

  @tag :race_hold
  test "automatic offerless refusal tolerates endpoint loss", %{call: call} = ctx do
    monitor = Process.monitor(call.flow)
    ep = :sys.get_state(ctx.ua).endpoint
    Process.unlink(ctx.ua)
    :sys.suspend(call.flow)

    try do
      reply(ctx.peer, ctx.port, incoming(ctx, 1, "INVITE"))
      response(ctx.peer, 100)
      GenServer.stop(ep, :normal)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 1000
  end

  @spec after_replays(:gen_udp.socket(), binary()) :: {Message.t(), :inet.port_number()}
  defp after_replays(peer, raw) do
    case :gen_udp.recv(peer, 0, 500) do
      {:ok, {_, _, ^raw}} -> after_replays(peer, raw)
      {:ok, {_, port, bytes}} -> {%Message{method: "BYE"} = Message.parse!(bytes), port}
    end
  end

  @spec incoming_offer(map(), binary()) :: reference()
  defp incoming_offer(%{call: call} = ctx, target) do
    req =
      incoming(ctx, 1, "INVITE")
      |> Message.put_first("Contact", "<#{target}>")
      |> Message.set_body(@bytes, @mime)

    reply(ctx.peer, ctx.port, req)
    response(ctx.peer, 100)

    assert_receive {:sipper_call, ^call,
                    {:offer, "winner", x, :invite_response, {@mime, @bytes}, deadline}},
                   500

    assert deadline > System.monotonic_time(:millisecond)
    reply(ctx.peer, ctx.port, req)
    response(ctx.peer, 100)
    refute_received {:sipper_call, ^call, {:offer, _, _, _, _, _}}
    x
  end

  @spec incoming(map(), pos_integer(), binary()) :: Message.t()
  defp incoming(ctx, n, method) do
    {:ok, port} = :inet.port(ctx.peer)

    Message.request(method, "sip:601@127.0.0.1:#{ctx.port}")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{port};branch=z9hG4bK#{method}#{n};rport")
    |> Message.add("From", Message.get(ctx.inv, "To") <> ";tag=winner")
    |> Message.add("To", Message.get(ctx.inv, "From"))
    |> Message.add("Call-ID", Message.call_id(ctx.inv))
    |> Message.add("CSeq", "#{n} #{method}")
    |> Message.add("Contact", "<#{ctx.target}>")
    |> Message.add("Max-Forwards", "70")
  end

  @spec response(:gen_udp.socket(), integer()) :: {Message.t(), binary()}
  defp response(socket, status) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(socket, 0, 1500)
    msg = Message.parse!(raw)
    assert msg.status == status
    {msg, raw}
  end

  @spec start_account(map(), keyword()) :: GenServer.on_start()
  defp start_account(%{t1: t1}, account),
    do:
      Sipper.Account.start_link([account: Keyword.put(account, :t1, t1)], fn _, _ ->
        {:error, :nodata}
      end)

  defp start_account(_, account), do: Sipper.start_link(account: account)

  @spec listener() :: {:gen_udp.socket(), :inet.port_number()}
  defp listener do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {socket, port}
  end

  # RFC 3261 §17.1.1.2. Timer A can fire before the endpoint processes
  # the setup 200, especially in the two ACK-loss tests with T1 = 20 ms.
  @spec initial_ack(:gen_udp.socket(), :inet.port_number(), binary(), integer()) :: Message.t()
  defp initial_ack(peer, port, invite, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)
    assert remaining > 0
    assert {:ok, {@ip, ^port, raw}} = :gen_udp.recv(peer, 0, remaining)

    if raw == invite do
      initial_ack(peer, port, invite, deadline)
    else
      assert %Message{method: "ACK"} = Message.parse!(raw)
    end
  end

  @spec recv(:gen_udp.socket(), binary()) :: {Message.t(), :inet.port_number(), binary()}
  defp recv(peer, method) do
    assert {:ok, {@ip, port, raw}} = :gen_udp.recv(peer, 0, 1000)
    assert %Message{method: ^method} = message = Message.parse!(raw)
    {message, port, raw}
  end

  @spec acknowledge(map(), Message.t()) :: :ok
  defp acknowledge(ctx, ack) do
    flow = ctx.call.flow
    [key] = Map.keys(:sys.get_state(flow).deadlines.server_windows)
    session = :trace.session_create(:reinvite_ack, self(), [])

    try do
      assert 1 = :trace.process(session, flow, true, [:receive])
      reply(ctx.peer, ctx.port, ack)
      assert_receive {:trace, ^flow, :receive, {:server_complete, ^key, false}}, 1_000
      :ok
    after
      :trace.session_destroy(session)
    end
  end

  @spec reply(:gen_udp.socket(), :inet.port_number(), Message.t()) :: :ok
  defp reply(peer, port, msg), do: :ok = :gen_udp.send(peer, @ip, port, Message.encode(msg))

  @spec success(Message.t(), binary()) :: Message.t()
  defp success(inv, target) do
    Message.response(inv, 200, "OK", [{"Contact", "<#{target}>"}])
    |> Message.set_body(@bytes, @mime)
  end

  @spec finish(map(), :gen_udp.socket(), pos_integer()) :: true
  defp finish(%{call: call}, peer, seq) do
    :ok = Sipper.hangup(call)
    {bye, port, _} = recv(peer, "BYE")
    assert Message.cseq(bye) == {seq, "BYE"}
    reply(peer, port, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
    true
  end
end
