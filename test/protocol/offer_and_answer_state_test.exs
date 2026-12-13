defmodule Sipper.Protocol.OfferAndAnswerStateTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Message, OfferAnswer, TestLoopbackPeer}

  @offer "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=-\r\nm=audio 40000 RTP/AVP 0\r\n"
  @answer "v=0\r\no=peer 2 2 IN IP4 127.0.0.1\r\ns=-\r\nm=audio 50000 RTP/AVP 0\r\n"

  test "keeps one outstanding offer and preserves opaque bytes" do
    state = OfferAnswer.new(:dialog)

    assert {:ok, state} = OfferAnswer.offer(state, :exchange, @offer, "application/sdp")
    assert OfferAnswer.pending?(state)
    assert state.pending.body == @offer

    assert {:error, {:offer_pending, :exchange}} =
             OfferAnswer.offer(state, :other, @offer, "application/sdp")
  end

  test "an answer applies once and duplicate suppression keeps the agreed bytes" do
    {:ok, state} = OfferAnswer.offer(OfferAnswer.new(:dialog), :exchange, @offer)
    {:ok, state, answer, :applied} = OfferAnswer.accept_answer(state, :exchange, @answer)

    assert answer == @answer
    assert state.agreed == @answer
    refute OfferAnswer.pending?(state)

    assert {:ok, ^state, @answer, :duplicate} =
             OfferAnswer.accept_answer(state, :exchange, @answer)
  end

  test "an unrelated answer cannot clear another pending offer" do
    {:ok, state} = OfferAnswer.offer(OfferAnswer.new(:dialog), :exchange_one, @offer)

    assert {:error, {:unrelated_answer, :exchange_one}} =
             OfferAnswer.accept_answer(state, :exchange_two, @answer)

    assert OfferAnswer.pending?(state)
    assert state.pending.body == @offer
  end

  test "rejection rolls back to the previously agreed body" do
    {:ok, state} = OfferAnswer.offer(OfferAnswer.new(:dialog), :first, @offer)
    {:ok, state, @answer, :applied} = OfferAnswer.accept_answer(state, :first, @answer)

    {:ok, state} = OfferAnswer.offer(state, :second, String.replace(@offer, "40000", "40002"))
    assert {:ok, state} = OfferAnswer.reject(state, :second)
    assert state.agreed == @answer
    refute OfferAnswer.pending?(state)
  end

  test "a delayed offer is answered with the application's exact bytes" do
    state = OfferAnswer.new(:dialog)
    {:ok, state} = OfferAnswer.remote_offer(state, :delayed, @answer)

    {:ok, state, answer} = OfferAnswer.answer(state, :delayed, @offer)
    assert answer == @offer
    assert state.agreed == @offer
  end

  test "INVITE and 200 exchange opaque SDP without interpretation" do
    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", "<sip:600@127.0.0.1:#{peer_port(request)}>"},
          {"Content-Type", "application/sdp"}
        ])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
        |> Message.set_body(@answer, "application/sdp")
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:ok, call} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp"
             )

    assert call.answer == @answer
    assert Message.body(call.response) == @answer
    assert Message.body(call.ack) == ""
    [invite] = TestLoopbackPeer.requests(peer)
    assert Message.body(invite) == @offer
  end

  test "a delayed offer in 200 is answered byte-for-byte in ACK" do
    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          Message.response(request, 200, "OK", [
            {"Contact", "<sip:600@127.0.0.1:#{peer_port(request)}>"},
            {"Content-Type", "application/sdp"}
          ])
          |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
          |> Message.set_body(@answer, "application/sdp")
        else
          nil
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:ok, call} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               answer: @offer,
               answer_content_type: "application/sdp"
             )

    assert Message.body(call.ack) == @offer
    assert Message.get(call.ack, "Content-Type") == "application/sdp"
    [invite | _] = TestLoopbackPeer.requests(peer)
    assert Message.body(invite) == ""
  end

  test "a delayed offer can hand the answer back after the 2xx" do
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
            |> Message.set_body(@answer, "application/sdp")

          "BYE" ->
            Message.response(request, 200, "OK", [])

          _ ->
            nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:needs_answer, context} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1"
             )

    assert Message.body(context.response) == @answer
    assert {:ok, call} = Client.answer(client, context.ref, context.response, @offer)

    Process.sleep(300)
    acks = TestLoopbackPeer.requests(peer) |> Enum.filter(&(&1.method == "ACK"))
    assert [ack] = acks
    assert Message.body(ack) == @offer
    assert Message.get(ack, "Content-Type") == "application/sdp"

    assert {:ok, bye_ref} = Client.bye(client, call.dialog)
    assert {:ok, %{status: 200}} = Client.await(bye_ref, 1_000)
  end

  test "the first session description in 183 is kept over a later 200 body" do
    early = String.replace(@answer, "50000", "51000")

    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          ringing =
            Message.response(request, 183, "Session Progress", [
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(early, "application/sdp")

          ok =
            Message.response(request, 200, "OK", [
              {"Contact", "<sip:600@127.0.0.1:15060>"},
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(@answer, "application/sdp")

          {:replies, [ringing, ok], fn _ -> nil end}
        else
          nil
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:ok, call} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp"
             )

    assert call.answer == early
    assert Message.body(call.ack) == ""
  end

  test "a 183 from another To tag does not answer the 200 leg" do
    early = String.replace(@answer, "50000", "51000")

    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          ringing =
            Message.response(request, 183, "Session Progress", [
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=other-leg")
            |> Message.set_body(early, "application/sdp")

          ok =
            Message.response(request, 200, "OK", [
              {"Contact", "<sip:600@127.0.0.1:15060>"},
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(@answer, "application/sdp")

          {:replies, [ringing, ok], fn _ -> nil end}
        else
          nil
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:ok, call} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp"
             )

    assert call.answer == @answer
  end

  test "a 200 without an answer is acknowledged and the rejected leg is ended" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        case request.method do
          "INVITE" ->
            Message.response(request, 200, "OK", [
              {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

          "BYE" ->
            Message.response(request, 200, "OK", [])

          _ ->
            nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:error, {:missing_answer, context}} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp"
             )

    assert context.ref != nil
    Process.sleep(100)
    methods = TestLoopbackPeer.requests(peer) |> Enum.map(& &1.method)
    assert "ACK" in methods
    assert "BYE" in methods
  end

  test "a rejected change leaves the prior negotiation intact" do
    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 488, "Not Acceptable Here", [])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:error, {:response, response}} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp"
             )

    assert response.status == 488
  end

  defp peer_port(request) do
    request |> Message.get("Via") |> Message.parse_via() |> Map.fetch!(:port)
  end
end
