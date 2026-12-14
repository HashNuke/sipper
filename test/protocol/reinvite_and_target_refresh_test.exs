defmodule Sipper.Protocol.ReinviteAndTargetRefreshTest do
  use ExUnit.Case, async: true

  alias Sipper.{Error, Message}

  @ip {127, 0, 0, 1}
  @mime "application/sdp; x-mode=opaque"
  @bytes <<0, 255, 1, 13, 10>>

  setup do
    {peer, port} = listener()
    target = "sip:600@127.0.0.1:#{port}"
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {@ip, port}])
    {:ok, call} = Sipper.call(ua, target, offer: "initial")
    {inv, ua_port, _} = recv(peer, "INVITE")

    initial =
      success(inv, target) |> Message.put_first("To", Message.get(inv, "To") <> ";tag=winner")

    reply(peer, ua_port, initial)
    recv(peer, "ACK")
    assert_receive {:sipper_call, ^call, {:answer, "winner", _, :final, _}}, 1000
    assert_receive {:sipper_call, ^call, {:connected, "winner"}}, 1000
    %{peer: peer, port: ua_port, target: target, call: call, ua: ua}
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

  @spec listener() :: {:gen_udp.socket(), :inet.port_number()}
  defp listener do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {socket, port}
  end

  @spec recv(:gen_udp.socket(), binary()) :: {Message.t(), :inet.port_number(), binary()}
  defp recv(peer, method) do
    assert {:ok, {@ip, port, raw}} = :gen_udp.recv(peer, 0, 1000)
    assert %Message{method: ^method} = message = Message.parse!(raw)
    {message, port, raw}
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
