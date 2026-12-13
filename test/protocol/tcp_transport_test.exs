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

    {:ok, client} = Client.start_link(transport: :tcp, ip: {127, 0, 0, 1})
    {:ok, ref} = Client.options(client, "sip:600@127.0.0.1:#{port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
    assert_receive {:request, request}, 1_000
    assert request.method == "OPTIONS"
    assert Message.get(request, "Content-Length") == "0"
    assert Message.top_via_sent_by(request).port == Client.local_port(client)
    assert Message.top_via_sent_by(request).transport == "TCP"
    refute Message.get(request, "Via") =~ "rport"

    assert Transaction.matching_client?(
             Message.top_via_branch(request),
             "OPTIONS",
             Message.top_via_branch(request),
             "OPTIONS"
           )

    Process.sleep(500)
    refute Process.alive?(server)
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
end
