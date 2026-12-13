defmodule Sipper.Protocol.EndpointResponseTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message, TestLoopbackPeer}

  test "a 200 with a different top Via sent-by port is ignored" do
    peer =
      TestLoopbackPeer.start(fn request ->
        bad =
          request
          |> Message.response(486, "Busy Here", [])
          |> Message.put(
            "Via",
            "SIP/2.0/UDP 127.0.0.1:1;rport;branch=#{Message.top_via_branch(request)}"
          )

        good = Message.response(request, 200, "OK", [])

        {:replies, [bad, good], fn _ -> nil end}
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 2_000)
    assert response.status == 200
  end

  test "a matching 486 without To is dropped without crashing or sending ACK" do
    peer =
      TestLoopbackPeer.start(fn request ->
        bad =
          request
          |> Message.response(486, "Busy Here", [])
          |> Message.delete("To")

        good =
          Message.response(request, 200, "OK", [
            {"Contact", "<sip:600@127.0.0.1:#{request |> Message.get("Via") |> via_port()}>"}
          ])

        {:replies, [bad, good], fn _ -> nil end}
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 2_000)
    assert response.status == 200

    [invite] = TestLoopbackPeer.requests(peer)
    assert invite.method == "INVITE"
  end

  test "an unrelated reply cannot complete OPTIONS and Timer F expires locally" do
    peer =
      TestLoopbackPeer.start(fn request ->
        unrelated =
          request
          |> Message.response(200, "OK", [])
          |> Message.put(
            "Via",
            "SIP/2.0/UDP 127.0.0.1:#{via_port(Message.get(request, "Via"))};rport;branch=z9hG4bK-unrelated"
          )

        {:reply, unrelated, fn _ -> nil end}
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:a@127.0.0.1",
        t1: 10
      )

    assert {:ok, {:timeout, :timer_f}} = Client.await(ref, 2_000)
  end

  defp via_port(via) do
    via |> Message.parse_via() |> Map.fetch!(:port)
  end
end
