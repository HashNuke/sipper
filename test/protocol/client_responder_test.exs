defmodule Sipper.Protocol.ClientResponderTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message}

  test "default INVITE responder sends 100 then one 405 and replays only the final" do
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    port = Client.local_port(client)
    {:ok, socket, local_port} = udp_socket()

    invite = incoming("INVITE", port, local_port, "z9hG4bK-responder-invite", 1)
    :ok = :gen_udp.send(socket, {127, 0, 0, 1}, port, Message.encode(invite))

    assert {:ok, first} = recv_response(socket, 1_000)
    assert first.status == 100
    assert {:ok, second} = recv_response(socket, 1_000)
    assert second.status == 405
    assert Message.get(second, "Allow") == "OPTIONS, BYE"
    assert Message.to_tag(second) != nil

    :ok = :gen_udp.send(socket, {127, 0, 0, 1}, port, Message.encode(invite))
    assert {:ok, replay} = recv_response(socket, 1_000)
    assert replay.status == 405
    assert Message.to_tag(replay) == Message.to_tag(second)
    assert :timeout = recv_response(socket, 100)
  end

  test "a pending non-INVITE gets 100 at the RFC 4320 boundary and no 408" do
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, handler: self(), t1: 100, t2: 400)
    port = Client.local_port(client)
    {:ok, socket, local_port} = udp_socket()

    options = incoming("OPTIONS", port, local_port, "z9hG4bK-responder-options", 2)
    :ok = :gen_udp.send(socket, {127, 0, 0, 1}, port, Message.encode(options))

    assert_receive {:sipper_server, {:request, request, key}}, 1_000

    assert {:error, :trying_too_early} =
             Client.respond(client, key, Message.response(request, 100, "Trying", []))

    assert {:ok, trying} = recv_response(socket, 1_000)
    assert trying.status == 100
    assert :timeout = recv_response(socket, 100)

    assert {:error, :status_408_not_allowed} =
             Client.respond(client, key, Message.response(request, 408, "Request Timeout", []))

    {:ok, _response} = Client.respond(client, key, Message.response(request, 200, "OK", []))
    assert {:ok, final} = recv_response(socket, 1_000)
    assert final.status == 200
  end

  defp incoming(method, client_port, local_port, branch, cseq) do
    Message.request(method, "sip:client@127.0.0.1:#{client_port}")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{local_port};rport;branch=#{branch}")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<sip:peer@127.0.0.1>;tag=peer-#{cseq}")
    |> Message.add("To", "<sip:client@127.0.0.1>")
    |> Message.add("Call-ID", "incoming-#{cseq}")
    |> Message.add("CSeq", "#{cseq} #{method}")
    |> Message.set_body("")
  end

  defp udp_socket do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)
    {:ok, socket, port}
  end

  defp recv_response(socket, timeout) do
    case :gen_udp.recv(socket, 0, timeout) do
      {:ok, {_ip, _port, data}} -> {:ok, Message.parse!(data, framing: :datagram)}
      {:error, :timeout} -> :timeout
    end
  end
end
