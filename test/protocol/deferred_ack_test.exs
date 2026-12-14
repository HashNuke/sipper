defmodule Sipper.Protocol.DeferredAckTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message}

  @ip {127, 0, 0, 1}
  @type peer :: {:gen_udp.socket(), :inet.port_number(), :inet.port_number()}

  setup ctx do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {:ok, client} = Client.start_link(ip: @ip)

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{port}",
        from_uri: "sip:caller@127.0.0.1",
        managed_invite: !ctx[:raw],
        defer_ack: true
      )

    {:ok, {@ip, source, bytes}} = :gen_udp.recv(socket, 0, 1_000)
    invite = Message.parse!(bytes, framing: :datagram)
    assert {invite.method, invite.body} == {"INVITE", ""}
    %{peer: {socket, port, source}, client: client, ref: ref, invite: invite}
  end

  test "pending replies count per leg without replacing either offer", ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    for tag <- ~w(a b a a b), do: success(peer, invite, tag)
    assert_receive {:sipper, ^ref, {:invite_ack, a, :deferred}}, 500
    assert_receive {:sipper, ^ref, {:invite_ack, b, :deferred}}, 500
    assert {Message.to_tag(a), Message.to_tag(b)} == {"a", "b"}
    refute_receive {:sipper, ^ref, _}, 60
    quiet(peer)

    assert {:ok, _} = Client.ack(client, ref, b, body: "answer-b")
    second = ack(peer, invite, "b")
    assert ack(peer, invite, "b") == second
    quiet(peer)
    assert {:ok, _} = Client.ack(client, ref, a, body: "answer-a")
    first = ack(peer, invite, "a")
    assert ack(peer, invite, "a") == first
    assert ack(peer, invite, "a") == first
    quiet(peer)
  end

  test "a retransmission after the answer replays the ACK without consulting the flow", ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    success(peer, invite, "a")
    assert_receive {:sipper, ^ref, {:invite_ack, response, :deferred}}, 500
    assert {:ok, _} = Client.ack(client, ref, response, body: "answer-a")
    bytes = ack(peer, invite, "a")
    success(peer, invite, "a")
    assert ack(peer, invite, "a") == bytes
    refute_receive {:sipper, ^ref, _}, 60
    quiet(peer)
  end

  test "a failed first write leaves all pending receipts available for retry", ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    success(peer, invite, "a")
    success(peer, invite, "a")
    assert_receive {:sipper, ^ref, {:invite_ack, response, :deferred}}, 500

    assert {:error, {:transport_error, _}} =
             Client.ack(client, ref, response, body: String.duplicate("x", 66_000))

    quiet(peer)
    assert {:ok, _} = Client.ack(client, ref, response, body: "answer-a")
    bytes = ack(peer, invite, "a")
    assert ack(peer, invite, "a") == bytes
    refute_receive {:sipper, ^ref, _}, 60
    quiet(peer)
  end

  test "manual ACK does not register the caller as a managed call worker", ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    success(peer, invite, "a")
    assert_receive {:sipper, ^ref, {:invite_ack, response, :deferred}}, 500
    assert {:ok, _} = Client.ack(client, ref, response, body: "answer-a")
    ack(peer, invite, "a")
    {socket, port, source} = peer

    bye =
      Message.request("BYE", "sip:caller@127.0.0.1:#{source}")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{port};branch=z9hG4bKbye")
      |> Message.add("From", Message.get(response, "To"))
      |> Message.add("To", Message.get(response, "From"))
      |> Message.add("Call-ID", Message.call_id(response))
      |> Message.add("CSeq", "1 BYE")

    :ok = :gen_udp.send(socket, @ip, source, Message.encode(bye))
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(socket, 0, 500)
    assert Message.parse!(bytes, framing: :datagram).status == 200
    refute_receive {:remote_bye, _}, 100
  end

  @tag capture_log: true
  test "a fabricated response cannot consume another leg's pending answer", ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    success(peer, invite, "a")
    assert_receive {:sipper, ^ref, {:invite_ack, response, :deferred}}, 500
    other = Message.put_first(response, "To", Message.get(invite, "To") <> ";tag=x")
    assert {:error, :unknown_dialog} = Client.ack(client, ref, other, body: "wrong")
    quiet(peer)
    assert {:ok, _} = Client.ack(client, ref, response, body: "answer-a")
    ack(peer, invite, "a")
  end

  @tag :raw
  test "an unmanaged INVITE retains regular delivery and manual ACK", ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    success(peer, invite, "a")
    assert_receive {:sipper, ^ref, {:response, response}}, 500
    quiet(peer)
    assert {:ok, _} = Client.ack(client, ref, response, body: "answer-a")
    ack(peer, invite, "a")
    refute_receive {:sipper, ^ref, _}, 60
  end

  @tag :raw
  test "an unmanaged UPDATE reports the final response first even with request notifications",
       ctx do
    %{peer: peer, invite: invite, client: client, ref: ref} = ctx
    success(peer, invite, "a")
    assert {:ok, {:response, response}} = Client.await_event(ref, 500)
    assert {:ok, %{dialog: dialog}} = Client.ack(client, ref, response, body: "answer-a")
    ack(peer, invite, "a")
    {socket, _, source} = peer
    update = Sipper.Dialog.request(dialog, "UPDATE")
    {:ok, change} = Client.request_message(client, update, notify_request: true)
    assert {:ok, {@ip, ^source, bytes}} = :gen_udp.recv(socket, 0, 500)
    request = Message.parse!(bytes, framing: :datagram)
    :ok = :gen_udp.send(socket, @ip, source, Message.encode(Message.response(request, 200, "OK")))
    assert {:ok, {:response, %{status: 200}}} = Client.await_event(change, 500)
    refute_receive {:sipper, ^change, _}, 60
  end

  @spec success(peer(), Message.t(), binary()) :: :ok
  defp success({socket, port, source}, invite, tag) do
    response =
      Message.response(invite, 200, "OK", [{"Contact", "<sip:#{tag}@127.0.0.1:#{port}>"}])
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=" <> tag)
      |> Message.set_body("offer-" <> tag, "application/sdp")

    :ok = :gen_udp.send(socket, @ip, source, Message.encode(response))
  end

  @spec ack(peer(), Message.t(), binary()) :: binary()
  defp ack({socket, port, source}, invite, tag) do
    assert {:ok, {@ip, ^source, bytes}} = :gen_udp.recv(socket, 0, 500)
    message = Message.parse!(bytes, framing: :datagram)
    assert {message.method, Message.to_tag(message)} == {"ACK", tag}
    assert message.request_uri == "sip:#{tag}@127.0.0.1:#{port}"
    assert Message.cseq(message) == {elem(Message.cseq(invite), 0), "ACK"}
    assert "z9hG4bK" <> _ = Message.top_via_branch(message)
    assert Message.top_via_branch(message) != Message.top_via_branch(invite)
    assert Message.get(message, "Content-Type") == "application/sdp"
    assert message.body == "answer-" <> tag
    bytes
  end

  @spec quiet(peer()) :: :ok
  defp quiet({socket, _, _}) do
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 40)
    :ok
  end
end
