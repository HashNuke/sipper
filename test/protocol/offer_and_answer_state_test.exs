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
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"},
          {"Content-Type", "application/sdp"}
        ])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
        |> Message.set_body(@answer, "application/sdp")
      end)

    Agent.update(agent, fn _ -> peer.port end)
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
    invite = Enum.find(TestLoopbackPeer.requests(peer), &(&1.method == "INVITE"))
    assert Message.body(invite) == @offer
  end

  test "a delayed offer in 200 is answered byte-for-byte in ACK" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          Message.response(request, 200, "OK", [
            {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"},
            {"Content-Type", "application/sdp"}
          ])
          |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
          |> Message.set_body(@answer, "application/sdp")
        else
          nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:ok, call} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               answer: @offer,
               answer_content_type: "application/sdp"
             )

    assert call.answer == @answer
    assert call.offer_answer.agreed == @offer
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

    assert context.offer == @answer
    assert Message.body(context.response) == @answer
    assert {:ok, call} = Client.answer(client, context.ref, context.response, @offer)
    assert call.answer == @offer
    assert call.invite_ref == context.ref
    refute Map.has_key?(call, :offer_answer)

    Process.sleep(1000)
    acks = TestLoopbackPeer.requests(peer) |> Enum.filter(&(&1.method == "ACK"))
    assert [ack] = acks
    assert Message.body(ack) == @offer
    assert Message.get(ack, "Content-Type") == "application/sdp"

    assert {:ok, bye_ref} = Client.bye(client, call.dialog)
    assert {:ok, %{status: 200}} = Client.await(bye_ref, 1_000)
  end

  test "the first session description in 183 is kept over a later 200 body" do
    early = String.replace(@answer, "50000", "51000")
    {:ok, agent} = Agent.start_link(fn -> 0 end)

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
              {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"},
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(@answer, "application/sdp")

          {:replies, [ringing, ok], fn _ -> nil end}
        else
          nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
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
    {:ok, agent} = Agent.start_link(fn -> 0 end)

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
              {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"},
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(@answer, "application/sdp")

          {:replies, [ringing, ok], fn _ -> nil end}
        else
          nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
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

    wait_until(
      fn ->
        methods = TestLoopbackPeer.requests(peer) |> Enum.map(& &1.method)
        "ACK" in methods and "BYE" in methods
      end,
      40
    )

    :ok
  end

  test "early SDP bytes and type stay paired even when the 200 body is text" do
    early = String.replace(@answer, "50000", "51500")
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          ringing =
            Message.response(request, 180, "Ringing", [
              {"Content-Type", "application/sdp; charset=UTF-8"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(early, "application/sdp; charset=UTF-8")

          later =
            Message.response(request, 183, "Session Progress", [
              {"Content-Type", "application/sdp"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body(String.replace(early, "51500", "51600"), "application/sdp")

          ok =
            Message.response(request, 200, "OK", [
              {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"},
              {"Content-Type", "text/plain"}
            ])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
            |> Message.set_body("not a session description", "text/plain")

          {:replies, [ringing, later, ok], fn _ -> nil end}
        else
          nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:ok, call} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp"
             )

    assert call.answer == early
    assert call.offer_answer.agreed_content_type =~ "application/sdp"
  end

  test "rollback clears early answers before the next offer with the same tag" do
    state = OfferAnswer.new(:dialog)
    {:ok, state} = OfferAnswer.offer(state, :exchange, @offer)
    state = OfferAnswer.note_early(state, "peer", @answer, "application/sdp")
    assert OfferAnswer.early_answer(state, "peer") == {@answer, "application/sdp"}

    {:ok, state} = OfferAnswer.reject(state, :exchange)
    assert OfferAnswer.early_answer(state, "peer") == nil
    {:ok, state} = OfferAnswer.offer(state, :exchange, @offer)
    assert OfferAnswer.early_answer(state, "peer") == nil
  end

  # Client.dial/3 at 266bac1:475-476 accepts any matching mailbox event.
  # Inject locally after 180. No SIP response has this shape.
  test "an unexpected dial event leaves the raw caller responsible for a late success" do
    owner = self()

    peer =
      TestLoopbackPeer.start(fn req ->
        send(owner, {:wire, req})

        case req.method do
          "INVITE" ->
            Message.response(req, 180, "Ringing", [])
            |> Message.put_first("To", Message.get(req, "To") <> ";tag=early")

          "ACK" ->
            nil

          "BYE" ->
            Message.response(req, 200, "OK")
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    inject = fn _, ref ->
      send(self(), {:raw_ref, ref})
      send(self(), {:sipper, ref, :injected})
    end

    assert {:error, {:unexpected, :injected}} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               body: @offer,
               on_provisional: inject,
               from_uri: "sip:caller@127.0.0.1"
             )

    assert_receive {:raw_ref, ref}
    assert_receive {:wire, %{method: "INVITE"} = inv}
    refute_receive {:wire, _}, 100

    final =
      Message.response(inv, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:#{peer.port}>"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")
      |> Message.set_body(@answer, "application/sdp")

    :ok = TestLoopbackPeer.send_message(peer, final)
    assert {:ok, %{status: 200} = late} = await_final(ref)
    assert {:ok, %{dialog: dialog}} = Client.ack(client, ref, late)
    assert_receive {:wire, %{method: "ACK"} = ack}, 1000
    :ok = TestLoopbackPeer.send_message(peer, final)
    assert_receive {:wire, %{method: "ACK"} = replay}, 1000
    assert Message.encode(ack) == Message.encode(replay)
    assert {:ok, bye} = Client.bye(client, dialog)
    assert_receive {:wire, %{method: "BYE"}}, 1000
    assert {:ok, %{status: 200}} = await_final(bye)
    refute_receive {:wire, _}, 100
  end

  test "a dial timeout after 180 keeps the ref and can ACK and end a late 200" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)
    {:ok, invite_agent} = Agent.start_link(fn -> nil end)

    peer =
      TestLoopbackPeer.start(fn request ->
        case request.method do
          "INVITE" ->
            Agent.update(invite_agent, fn _ -> request end)

            Message.response(request, 180, "Ringing", [])
            |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

          "BYE" ->
            Message.response(request, 200, "OK", [])

          _ ->
            nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, t1: 20)

    assert {:error, {:timeout, %{ref: ref, cancel: {:ok, _cancel_ref}}}} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1",
               body: @offer,
               content_type: "application/sdp",
               timeout: 1_000
             )

    invite = Agent.get(invite_agent, & &1)

    response =
      Message.response(invite, 200, "OK", [
        {"Contact", "<sip:600@127.0.0.1:#{peer.port}>"},
        {"Content-Type", "application/sdp"}
      ])
      |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
      |> Message.set_body(@answer, "application/sdp")

    :ok = TestLoopbackPeer.send_message(peer, response)
    assert {:ok, %{status: 200} = late} = await_final(ref)
    assert {:ok, %{dialog: dialog}} = Client.ack(client, ref, late)
    {:ok, bye_ref} = Client.bye(client, dialog)
    assert {:ok, %{status: 200}} = await_final(bye_ref)
  end

  test "an offerless INVITE with a non-SDP 200 is ACKed and its leg ended" do
    rejected_leg_case("not a session description", "text/plain", :invalid_offer)
  end

  test "an offerless INVITE with an empty 200 is ACKed and its leg ended" do
    rejected_leg_case("", nil, :missing_offer)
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

  @spec rejected_leg_case(binary(), binary() | nil, atom()) :: :ok
  defp rejected_leg_case(body, content_type, reason) do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        case request.method do
          "INVITE" ->
            rejected_leg_response(request, body, content_type, Agent.get(agent, & &1))

          "BYE" ->
            Message.response(request, 200, "OK", [])

          _ ->
            nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:error, {^reason, context}} =
             Client.dial(client, "sip:600@127.0.0.1:#{peer.port}",
               from_uri: "sip:sipper@127.0.0.1"
             )

    assert context.ref != nil

    wait_until(
      fn ->
        methods = TestLoopbackPeer.requests(peer) |> Enum.map(& &1.method)
        "ACK" in methods and "BYE" in methods
      end,
      40
    )

    :ok
  end

  @spec rejected_leg_response(Sipper.Message.t(), binary(), binary() | nil, :inet.port_number()) ::
          Sipper.Message.t()
  defp rejected_leg_response(request, body, content_type, port) do
    extra =
      if content_type do
        [{"Contact", "<sip:600@127.0.0.1:#{port}>"}, {"Content-Type", content_type}]
      else
        [{"Contact", "<sip:600@127.0.0.1:#{port}>"}]
      end

    response =
      Message.response(request, 200, "OK", extra)
      |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

    if body == "", do: response, else: Message.set_body(response, body, content_type)
  end

  @spec wait_until((-> boolean()), non_neg_integer()) :: true
  defp wait_until(fun, 0), do: assert(fun.())

  @spec wait_until((-> boolean()), non_neg_integer()) :: true
  defp wait_until(fun, attempts) do
    if fun.() do
      true
    else
      Process.sleep(50)
      wait_until(fun, attempts - 1)
    end
  end

  @spec await_final(reference(), non_neg_integer()) ::
          {:ok, Sipper.Message.t()} | {:error, term()}
  defp await_final(ref, attempts \\ 40)

  @spec await_final(reference(), non_neg_integer()) ::
          {:ok, Sipper.Message.t()} | {:error, term()}
  defp await_final(_ref, 0), do: {:error, :timeout}

  @spec await_final(reference(), non_neg_integer()) ::
          {:ok, Sipper.Message.t()} | {:error, term()}
  defp await_final(ref, attempts) do
    case Client.await_event(ref, 1_000) do
      {:ok, {:response, %{status: status} = response}} when status >= 200 -> {:ok, response}
      {:ok, {:response, _provisional}} -> await_final(ref, attempts - 1)
      other -> other
    end
  end
end
