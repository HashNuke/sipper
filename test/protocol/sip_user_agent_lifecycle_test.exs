defmodule Sipper.Protocol.SIPUserAgentLifecycleTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message, TestLoopbackPeer}

  test "OPTIONS to a loopback UAS returns its 200 response" do
    peer =
      TestLoopbackPeer.start(fn request ->
        assert request.method == "OPTIONS"
        assert request.request_uri == "sip:sipper@127.0.0.1:#{request_port(request)}"

        Message.response(request, 200, "OK", [
          {"Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"},
          {"Content-Length", "0"}
        ])
      end)

    {:ok, client} =
      Client.start_link(transport: :udp, ip: {127, 0, 0, 1}, user_agent: "Sipper test")

    {:ok, ref} =
      Client.options(client, "sip:sipper@127.0.0.1:#{peer.port}",
        from_uri: "sip:sipper@127.0.0.1"
      )

    assert {:ok, response} = Client.await(ref, 2_000)
    assert response.status == 200
    assert Message.get(response, "Allow") == "INVITE, ACK, CANCEL, BYE, OPTIONS"

    [request] = TestLoopbackPeer.requests(peer)
    assert Message.get(request, "CSeq") == "1 OPTIONS"
    assert String.starts_with?(Message.get(request, "Via"), "SIP/2.0/UDP 127.0.0.1:")
  end

  @spec request_port(Sipper.Message.t()) :: :inet.port_number() | nil
  defp request_port(request) do
    uri = Sipper.URI.parse(request.request_uri)
    uri.port
  end
end
