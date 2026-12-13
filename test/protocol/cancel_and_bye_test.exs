defmodule Sipper.Protocol.CancelAndByeTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message, TestLoopbackPeer}

  test "CANCEL before a provisional response is refused" do
    peer = TestLoopbackPeer.start(fn _request -> nil end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:error, :provisional_required} = Client.cancel(client, ref)
  end

  test "a duplicate CANCEL is refused after the first one" do
    peer =
      TestLoopbackPeer.start(fn request ->
        case request.method do
          "INVITE" ->
            Message.response(request, 180, "Ringing", [])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

          "CANCEL" ->
            Message.response(request, 200, "OK", [])

          _ ->
            nil
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, %{status: 180}} = Client.await(ref, 1_000)

    assert {:ok, cancel_ref} = Client.cancel(client, ref)
    assert {:ok, %{status: 200}} = Client.await(cancel_ref, 1_000)
    assert {:error, :cancel_already_sent} = Client.cancel(client, ref)
  end

  test "CANCEL after a racing final is refused" do
    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [{"Contact", "<sip:600@127.0.0.1>"}])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 1_000)
    assert response.status == 200
    assert {:error, :final_response_received} = Client.cancel(client, ref)
  end

  test "an unrelated BYE gets 481 and the dialog BYE gets 200" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        case request.method do
          "INVITE" ->
            Message.response(request, 200, "OK", [
              {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"},
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(sdp(), "application/sdp")

          "BYE" ->
            Message.response(request, 200, "OK", [])

          _ ->
            nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, call} =
      Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:sipper@127.0.0.1",
        body: sdp(),
        content_type: "application/sdp"
      )

    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, local_port} = :inet.port(socket)

    unrelated =
      bye(call.dialog, local_port, "other-call", "other-tag", call.dialog.local_tag, "1")

    :ok =
      :gen_udp.send(socket, {127, 0, 0, 1}, Client.local_port(client), Message.encode(unrelated))

    assert {:ok, {_ip, _port, data}} = :gen_udp.recv(socket, 0, 1_000)
    assert Message.parse!(data, framing: :datagram).status == 481

    related =
      bye(
        call.dialog,
        local_port,
        call.dialog.call_id,
        call.dialog.remote_tag,
        call.dialog.local_tag,
        "2"
      )

    :ok =
      :gen_udp.send(socket, {127, 0, 0, 1}, Client.local_port(client), Message.encode(related))

    assert {:ok, {_ip, _port, data}} = :gen_udp.recv(socket, 0, 1_000)
    assert Message.parse!(data, framing: :datagram).status == 200
  end

  @spec sdp() :: binary()
  defp sdp do
    "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=-\r\nm=audio 40000 RTP/AVP 0\r\n"
  end

  @spec bye(Sipper.Dialog.t(), :inet.port_number(), binary(), binary(), binary(), binary()) ::
          Sipper.Message.t()
  defp bye(_dialog, local_port, call_id, from_tag, to_tag, cseq) do
    Message.request("BYE", "sip:sipper@127.0.0.1")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{local_port};rport;branch=z9hG4bK-bye-#{cseq}")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<sip:600@127.0.0.1>;tag=#{from_tag}")
    |> Message.add("To", "<sip:sipper@127.0.0.1>;tag=#{to_tag}")
    |> Message.add("Call-ID", call_id)
    |> Message.add("CSeq", "#{cseq} BYE")
    |> Message.set_body("")
  end
end
