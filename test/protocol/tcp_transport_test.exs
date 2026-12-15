defmodule Sipper.Protocol.TCPTransportTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message, Transaction}

  test "OPTIONS over TCP handles a fragmented response and requires Content-Length" do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        packet: :raw,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listener)
    parent = self()

    server =
      spawn_link(fn ->
        {:ok, socket} = :gen_tcp.accept(listener, 2_000)
        {:ok, request_raw} = :gen_tcp.recv(socket, 0, 2_000)
        request = Message.parse!(request_raw, framing: :stream)
        send(parent, {:request, request})

        bad =
          "SIP/2.0 200 OK\r\nFrom: <sip:a@127.0.0.1>\r\nTo: <sip:b@127.0.0.1>\r\nCall-ID: bad\r\nCSeq: 1 OPTIONS\r\n\r\n"

        :ok = :gen_tcp.send(socket, bad)
        Process.sleep(20)

        response = Message.response(request, 200, "OK", [])
        encoded = IO.iodata_to_binary(Message.encode(response))
        midpoint = div(byte_size(encoded), 2)
        :ok = :gen_tcp.send(socket, binary_part(encoded, 0, midpoint))
        Process.sleep(30)
        :ok = :gen_tcp.send(socket, binary_part(encoded, midpoint, byte_size(encoded) - midpoint))
        Process.sleep(50)

        unrelated =
          "SIP/2.0 200 OK\r\n" <>
            "Via: SIP/2.0/TCP 127.0.0.1:1;branch=z9hG4bK-unrelated\r\n" <>
            "From: <sip:a@127.0.0.1>;tag=x\r\nTo: <sip:b@127.0.0.1>;tag=y\r\n" <>
            "Call-ID: unrelated\r\nCSeq: 9 OPTIONS\r\nContent-Length: 0\r\n\r\n"

        :ok = :gen_tcp.send(socket, encoded <> unrelated <> encoded)
        Process.sleep(100)
        :gen_tcp.close(socket)
      end)

    monitor = Process.monitor(server)
    {:ok, client} = Client.start_link(transport: :tcp, ip: {127, 0, 0, 1})
    {:ok, ref} = Client.options(client, "sip:600@127.0.0.1:#{port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
    assert_receive {:request, request}, 1_000
    assert request.method == "OPTIONS"
    assert Message.get(request, "Content-Length") == "0"
    assert Message.top_via_sent_by(request).port > 0
    assert Message.top_via_sent_by(request).transport == "TCP"
    refute Message.get(request, "Via") =~ "rport"

    assert Transaction.matching_client?(
             Message.top_via_branch(request),
             "OPTIONS",
             Message.top_via_branch(request),
             "OPTIONS"
           )

    assert_receive {:DOWN, ^monitor, :process, ^server, :normal}, 2_000
    :gen_tcp.close(listener)
  end

  test "an oversized UDP message switches to TCP for one request" do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        packet: :raw,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listener)
    parent = self()

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listener, 2_000)
      {:ok, request, _buffer} = recv_stream(socket, "", 2_000)
      send(parent, {:oversized_request, request})

      response = Message.response(request, 200, "OK", [])
      :ok = :gen_tcp.send(socket, Message.encode(response))
      Process.sleep(100)
      :gen_tcp.close(socket)
    end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, t1: 40, tcp_switch: true)
    body = String.duplicate("x", 1_400)

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{port}",
        from_uri: "sip:a@127.0.0.1",
        body: body,
        content_type: "text/plain"
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
    assert_receive {:oversized_request, request}, 2_000
    assert Message.top_via_sent_by(request).transport == "TCP"
    assert Message.body(request) == body
    assert Message.get(request, "Content-Length") == "1400"
    :gen_tcp.close(listener)
  end

  test "the TCP listener accepts fragmented and coalesced OPTIONS requests" do
    {:ok, client} = Client.start_link(transport: :tcp, ip: {127, 0, 0, 1})
    port = Client.local_port(client)

    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw], 2_000)

    {:ok, {_ip, client_port}} = :inet.sockname(socket)

    first = tcp_options(port, client_port, "z9hG4bK-tcp-first", 1)
    binary = IO.iodata_to_binary(Message.encode(first))
    midpoint = div(byte_size(binary), 2)
    :ok = :gen_tcp.send(socket, binary_part(binary, 0, midpoint))
    Process.sleep(20)
    :ok = :gen_tcp.send(socket, binary_part(binary, midpoint, byte_size(binary) - midpoint))

    assert {:ok, response, buffer} = recv_stream(socket, "", 1_000)
    assert response.status == 200
    assert Message.to_tag(response) != nil
    assert Message.top_via_sent_by(response).transport == "TCP"

    second = tcp_options(port, client_port, "z9hG4bK-tcp-second", 2)
    third = tcp_options(port, client_port, "z9hG4bK-tcp-third", 3)
    :ok = :gen_tcp.send(socket, Message.encode(second))
    :ok = :gen_tcp.send(socket, Message.encode(third))

    assert {:ok, second_response, buffer} = recv_stream(socket, buffer, 1_000)
    assert second_response.status == 200
    assert {:ok, third_response, _buffer} = recv_stream(socket, buffer, 1_000)
    assert third_response.status == 200

    malformed =
      "OPTIONS sip:client@127.0.0.1 SIP/2.0\r\n" <>
        "Via: SIP/2.0/TCP 127.0.0.1:#{client_port};branch=z9hG4bK-bad\r\n" <>
        "From: <sip:a@127.0.0.1>;tag=a\r\nTo: <sip:b@127.0.0.1>\r\n" <>
        "Call-ID: bad\r\nCSeq: 4 OPTIONS\r\n\r\n"

    :ok = :gen_tcp.send(socket, malformed)
    assert :timeout = recv_tcp(socket, 100)

    fourth = tcp_options(port, client_port, "z9hG4bK-tcp-fourth", 5)
    :ok = :gen_tcp.send(socket, Message.encode(fourth))
    assert {:ok, fourth_response} = recv_tcp(socket, 1_000)
    assert fourth_response.status == 200

    :gen_tcp.close(socket)
  end

  test "inbound TCP responses use the receiving socket despite a wrong sent-by port" do
    {:ok, client} = Client.start_link(transport: :tcp, ip: {127, 0, 0, 1})
    port = Client.local_port(client)

    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw], 2_000)

    request =
      Message.request("OPTIONS", "sip:client@127.0.0.1:#{port}")
      |> Message.add("Via", "SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-wrong-sent-by")
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", "<sip:peer@127.0.0.1>;tag=peer")
      |> Message.add("To", "<sip:client@127.0.0.1>")
      |> Message.add("Call-ID", "tcp-wrong-sent-by")
      |> Message.add("CSeq", "1 OPTIONS")
      |> Message.set_body("")

    :ok = :gen_tcp.send(socket, Message.encode(request))
    assert {:ok, response} = recv_tcp(socket, 1_000)
    assert response.status == 200

    :gen_tcp.close(socket)
    wait_for_inbound_cleanup(client, 40)
    assert :sys.get_state(client).inbound == %{}
  end

  test "a challenged TCP INVITE retries without UDP and ACKs over TCP" do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        packet: :raw,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listener)
    parent = self()

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listener, 2_000)
      {:ok, invite, buffer} = recv_stream(socket, "", 2_000)
      send(parent, {:tcp_invite, invite})

      challenge =
        Message.response(invite, 401, "Unauthorized", [
          {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"n\", algorithm=MD5, qop=\"auth\""}
        ])

      :ok = :gen_tcp.send(socket, Message.encode(challenge))
      {:ok, transaction_ack, buffer} = recv_stream(socket, buffer, 2_000)
      send(parent, {:tcp_ack, transaction_ack})

      {:ok, retry, buffer} = recv_stream(socket, buffer, 2_000)
      send(parent, {:tcp_retry, retry})

      ok =
        Message.response(retry, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:#{port}>"}])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

      :ok = :gen_tcp.send(socket, Message.encode(ok))
      {:ok, final_ack, _buffer} = recv_stream(socket, buffer, 2_000)
      send(parent, {:tcp_final_ack, final_ack})
      Process.sleep(100)
      :gen_tcp.close(socket)
    end)

    {:ok, client} = Client.start_link(transport: :tcp, ip: {127, 0, 0, 1}, t1: 40)

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{port}",
        from_uri: "sip:a@127.0.0.1",
        credentials: [username: "a", password: "b", realm: "lab"]
      )

    assert_receive {:tcp_invite, invite}, 2_000
    assert Message.top_via_sent_by(invite).transport == "TCP"
    assert_receive {:tcp_ack, transaction_ack}, 2_000
    assert transaction_ack.method == "ACK"
    assert Message.top_via_sent_by(transaction_ack).transport == "TCP"
    assert_receive {:tcp_retry, retry}, 2_000
    assert Message.top_via_sent_by(retry).transport == "TCP"
    assert {:ok, %{status: 200} = response} = Client.await(ref, 2_000)

    {:ok, %{ack: ack}} = Client.ack(client, ref, response)
    assert Message.top_via_sent_by(ack).transport == "TCP"
    assert_receive {:tcp_final_ack, final_ack}, 2_000
    assert final_ack.method == "ACK"
    assert Message.top_via_sent_by(final_ack).transport == "TCP"

    :gen_tcp.close(listener)
  end

  test "a TCP close fails the pending transaction with a transport error" do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        packet: :raw,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listener)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listener, 2_000)
      {:ok, _request} = :gen_tcp.recv(socket, 0, 2_000)
      :gen_tcp.close(socket)
    end)

    {:ok, client} = Client.start_link(transport: :tcp, ip: {127, 0, 0, 1}, t1: 100)
    {:ok, ref} = Client.options(client, "sip:600@127.0.0.1:#{port}", from_uri: "sip:a@127.0.0.1")

    assert {:error, {:transport_error, _reason}} = Client.await(ref, 2_000)
    :gen_tcp.close(listener)
  end

  @spec recv_stream(port(), binary(), timeout()) ::
          {:ok, Sipper.Message.t(), binary()} | {:error, term()}
  defp recv_stream(socket, buffer, timeout) do
    case Message.parse(buffer, framing: :stream) do
      {:ok, message, rest} ->
        {:ok, message, rest}

      {:incomplete, _} ->
        case :gen_tcp.recv(socket, 0, timeout) do
          {:ok, data} -> recv_stream(socket, buffer <> data, timeout)
          error -> error
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec wait_for_inbound_cleanup(pid(), non_neg_integer()) :: true
  defp wait_for_inbound_cleanup(_client, 0), do: true

  defp wait_for_inbound_cleanup(client, attempts) do
    if :sys.get_state(client).inbound == %{} do
      true
    else
      Process.sleep(25)
      wait_for_inbound_cleanup(client, attempts - 1)
    end
  end

  @spec tcp_options(:inet.port_number(), :inet.port_number(), binary(), integer()) ::
          Sipper.Message.t()
  defp tcp_options(port, client_port, branch, cseq) do
    Message.request("OPTIONS", "sip:client@127.0.0.1:#{port}")
    |> Message.add("Via", "SIP/2.0/TCP 127.0.0.1:#{client_port};branch=#{branch}")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<sip:peer@127.0.0.1>;tag=peer-#{cseq}")
    |> Message.add("To", "<sip:client@127.0.0.1>")
    |> Message.add("Call-ID", "tcp-#{cseq}")
    |> Message.add("CSeq", "#{cseq} OPTIONS")
    |> Message.set_body("")
  end

  @spec recv_tcp(port(), timeout()) :: {:ok, Sipper.Message.t()} | :timeout | {:error, term()}
  defp recv_tcp(socket, timeout) do
    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, data} -> {:ok, Message.parse!(data, framing: :stream)}
      {:error, :timeout} -> :timeout
      {:error, reason} -> {:error, reason}
    end
  end
end
