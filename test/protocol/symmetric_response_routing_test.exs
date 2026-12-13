defmodule Sipper.Protocol.SymmetricResponseRoutingTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message}
  alias Sipper.Transport.UDP, as: UDPTransport

  test "an empty rport records the observed source and keeps lower Via rows" do
    request =
      Message.request("OPTIONS", "sip:client@127.0.0.1")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.2:5066;rport;branch=z9hG4bK-top")
      |> Message.add("Via", "SIP/2.0/UDP 10.0.0.9:5099;branch=z9hG4bK-lower")

    response = Message.response(request, 200, "OK", [])
    rewritten = UDPTransport.add_received_rport(response, request, {127, 0, 0, 1}, 12_345)

    assert Message.get_all(rewritten, "Via") == [
             "SIP/2.0/UDP 127.0.0.2:5066;branch=z9hG4bK-top;received=127.0.0.1;rport=12345",
             "SIP/2.0/UDP 10.0.0.9:5099;branch=z9hG4bK-lower"
           ]

    assert UDPTransport.response_destination(rewritten, {{127, 0, 0, 1}, 12_345}) ==
             {:ok, {{127, 0, 0, 1}, 12_345}}
  end

  test "comma-separated Via rows retain the lower value and quoted parameters" do
    request =
      Message.request("OPTIONS", "sip:client@127.0.0.1")
      |> Message.add(
        "Via",
        "SIP/2.0/UDP 127.0.0.2:5066;rport;x=\"a;b\";branch=z9hG4bK-top, SIP/2.0/UDP 10.0.0.9:5099;branch=z9hG4bK-lower"
      )

    response = Message.response(request, 200, "OK", [])
    rewritten = UDPTransport.add_received_rport(response, request, {127, 0, 0, 1}, 12_345)

    assert Message.get(rewritten, "Via") ==
             "SIP/2.0/UDP 127.0.0.2:5066;x=\"a;b\";branch=z9hG4bK-top;received=127.0.0.1;rport=12345, SIP/2.0/UDP 10.0.0.9:5099;branch=z9hG4bK-lower"
  end

  test "without rport a differing sent-by host still receives at the source address" do
    request =
      Message.request("OPTIONS", "sip:client@127.0.0.1")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.2:5066;branch=z9hG4bK-no-rport")

    response = Message.response(request, 200, "OK", [])
    rewritten = UDPTransport.add_received_rport(response, request, {127, 0, 0, 1}, 12_345)

    assert Message.get(rewritten, "Via") ==
             "SIP/2.0/UDP 127.0.0.2:5066;branch=z9hG4bK-no-rport;received=127.0.0.1"

    assert UDPTransport.response_destination(rewritten, {{127, 0, 0, 1}, 12_345}) ==
             {:ok, {{127, 0, 0, 1}, 5066}}
  end

  test "prefilled received and rport do not override the observed source" do
    request =
      Message.request("OPTIONS", "sip:client@127.0.0.1")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.2:5066;rport;branch=z9hG4bK-prefilled")

    response = Message.response(request, 200, "OK", [])

    response =
      Message.put(
        response,
        "Via",
        "SIP/2.0/UDP 127.0.0.2:5066;branch=z9hG4bK-prefilled;received=192.0.2.9;rport=9"
      )

    rewritten = UDPTransport.add_received_rport(response, request, {127, 0, 0, 1}, 12_345)

    assert Message.get(rewritten, "Via") =~
             "received=127.0.0.1;rport=12345"

    assert UDPTransport.response_destination(rewritten, {{127, 0, 0, 1}, 12_345}) ==
             {:ok, {{127, 0, 0, 1}, 12_345}}
  end

  test "UDP responses follow the rport and sent-by rules on the wire" do
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    client_port = Client.local_port(client)

    {:ok, sent_by_socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, sent_by_port} = :inet.port(sent_by_socket)

    {:ok, sender} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, sender_port} = :inet.port(sender)

    with_rport =
      incoming("z9hG4bK-wire-rport", sent_by_port, client_port, "rport")

    :ok = :gen_udp.send(sender, {127, 0, 0, 1}, client_port, Message.encode(with_rport))
    assert {:ok, response} = :gen_udp.recv(sender, 0, 1_000)

    assert response |> elem(2) |> Message.parse!(framing: :datagram) |> Message.get("Via") =~
             "rport=#{sender_port}"

    without_rport = incoming("z9hG4bK-wire-no-rport", sent_by_port, client_port, nil)
    :ok = :gen_udp.send(sender, {127, 0, 0, 1}, client_port, Message.encode(without_rport))

    assert {:ok, {_ip, _port, data}} = :gen_udp.recv(sent_by_socket, 0, 1_000)
    response = Message.parse!(data, framing: :datagram)
    assert response.status == 200
    assert Message.to_tag(response) != nil
    refute Message.get(response, "Via") =~ "received="

    assert {:error, :timeout} = :gen_udp.recv(sender, 0, 100)
  end

  @spec incoming(binary(), :inet.port_number(), :inet.port_number(), binary() | nil) ::
          Sipper.Message.t()
  defp incoming(branch, sent_by_port, client_port, rport) do
    via = "SIP/2.0/UDP 127.0.0.1:#{sent_by_port};branch=#{branch}"
    via = if rport, do: via <> ";rport", else: via

    Message.request("OPTIONS", "sip:client@127.0.0.1:#{client_port}")
    |> Message.add("Via", via)
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<sip:peer@127.0.0.1>;tag=peer")
    |> Message.add("To", "<sip:client@127.0.0.1>")
    |> Message.add("Call-ID", "rport-#{branch}")
    |> Message.add("CSeq", "1 OPTIONS")
    |> Message.set_body("")
  end
end
