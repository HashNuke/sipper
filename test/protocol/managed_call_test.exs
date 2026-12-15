defmodule Sipper.Protocol.ManagedCallTest do
  use ExUnit.Case, async: false

  alias Sipper.{Call, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  @offer "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"
  @changed "v=0\r\no=sipper 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n"

  test "a paired INVITE offer preserves its media parameters and opaque bytes" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    target = "sip:600@127.0.0.1"
    type = ~s(application/sdp; x-label="a b")
    bytes = <<0, 255, 1, 13, 10>>
    assert {:ok, call} = Sipper.call(ua, target, offer: {type, bytes})
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2000
    [invite | _] = Peer.requests(peer)
    assert Message.get(invite, "Content-Type") == type
    assert invite.body == bytes
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
  end

  test "a paired offer cannot supply its type twice or inject a field" do
    peer = Peer.start(fn _ -> nil end)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    for opts <- [
          [offer: {"application/sdp", @offer}, content_type: "application/sdp"],
          [offer: {"application/sdp\n", @offer}]
        ] do
      assert {:error, %{kind: :invalid_option, stage: :admit}} =
               Sipper.call(ua, "sip:600@127.0.0.1", opts)
    end

    assert Peer.requests(peer) == []
  end

  test "a call establishes, reoffers and ends with a BYE" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, %Call{} = call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)

    assert_receive {:sipper_call, ^call,
                    {:answer, _leg, _exchange, :final, {"application/sdp", _}}},
                   2_000

    assert_receive {:sipper_call, ^call, {:connected, _leg}}, 2_000

    assert {:ok, exchange} = Sipper.reoffer(ua, call, @changed)
    assert_receive {:sipper_call, ^call, {:change, _leg, ^exchange, :committed}}, 2_000

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2_000
  end

  test "a rejected reoffer preserves the committed offer" do
    peer =
      Peer.start(fn request ->
        case {request.method, Message.cseq(request)} do
          {"INVITE", {1, _}} -> success(request, contact(), @offer)
          {"INVITE", {2, _}} -> Message.response(request, 488, "Not Acceptable Here")
          {"ACK", _} -> nil
          {"BYE", _} -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    assert {:ok, exchange} = Sipper.reoffer(ua, call, @changed)
    assert_receive {:sipper_call, ^call, {:change, _leg, ^exchange, {:failed, _error}}}, 2_000
    refute_receive {:sipper_call, ^call, {:change, _leg, ^exchange, :committed}}, 100

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, _cleanup}}, 2_000
  end

  test "a target refresh changes the destination of the next BYE" do
    new_peer =
      Peer.start(fn request ->
        if request.method == "BYE", do: Message.response(request, 200, "OK"), else: nil
      end)

    new_contact = "sip:600@127.0.0.1:#{new_peer.port}"

    peer =
      Peer.start(fn request ->
        case {request.method, Message.cseq(request)} do
          {"INVITE", {1, _}} -> success(request, contact(), @offer)
          {"INVITE", {2, _}} -> success(request, new_contact, @changed)
          {"ACK", _} -> nil
          {"BYE", _} -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    assert {:ok, exchange} = Sipper.reoffer(ua, call, @changed)
    assert_receive {:sipper_call, ^call, {:change, _leg, ^exchange, :committed}}, 2_000
    assert_receive {:sipper_call, ^call, {:target_changed, _leg, 1}}, 2_000

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2_000
    requests = Peer.requests(new_peer)
    assert Enum.any?(requests, &(&1.method == "ACK"))
    assert Enum.any?(requests, &(&1.method == "BYE"))
  end

  test "the setup deadline ends a silent call once" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer, setup_timeout: 50)

    assert_receive {:sipper_call, ^call, {:ending, :setup_timeout}}, 2_000
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
    # Deliver the real transaction timer event without waiting 64 * T1.
    %{endpoint: endpoint, invite: invite} = :sys.get_state(call.flow)
    key = {Message.top_via_branch(invite), "INVITE"}
    send(endpoint, {:timer, key, :b})

    assert_receive {:sipper_call, ^call,
                    {:ended, :setup_timeout, {:unconfirmed, %Sipper.Error{kind: :timer_b}}}},
                   2_000

    refute Enum.any?(Peer.requests(peer), &(&1.method == "CANCEL"))
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100
    assert :ok = Sipper.close(ua)
  end

  test "the ring deadline starts at the first 180 and ends once" do
    peer =
      Peer.start(fn request ->
        if request.method == "INVITE" do
          to = Message.get(request, "To")
          to = if String.contains?(to, "tag="), do: to, else: to <> ";tag=peer"
          request |> Message.response(180, "Ringing") |> Message.put_first("To", to)
        end
      end)

    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: @offer,
               setup_timeout: 1_000,
               ring_timeout: 50
             )

    assert_receive {:sipper_call, ^call, {:progress, _leg, 180}}, 2_000
    assert_receive {:sipper_call, ^call, {:ending, :ring_timeout}}, 2_000
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 100
    invite = :sys.get_state(call.flow).invite
    final = Message.response(invite, 487, "Request Terminated")

    :ok =
      Peer.send_message(
        peer,
        Message.put_first(final, "To", Message.get(invite, "To") <> ";tag=peer")
      )

    assert_receive {:sipper_call, ^call, {:ended, :ring_timeout, :cancelled}}, 2_000
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100
    assert :ok = Sipper.close(ua)
  end

  test "call admission rejects command-level overrides before sending" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    for override <- [
          [destination: {127, 0, 0, 1}],
          [credentials: []],
          [headers: [{"X-Test", "1"}]],
          [from_uri: "sip:other@127.0.0.1"],
          [user: "other"],
          [contact: "sip:other@127.0.0.1"]
        ] do
      assert {:error, %Sipper.Error{kind: :invalid_option, stage: :admit}} =
               Sipper.call(ua, "sip:600@127.0.0.1", [offer: @offer] ++ override)
    end

    assert Peer.requests(peer) == []
    assert :ok = Sipper.close(ua)
  end

  test "delayed offer requires live responder and fallback" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:error, %Sipper.Error{kind: :invalid_option, stage: :admit}} =
             Sipper.call(ua, "sip:600@127.0.0.1", offer: :delayed)

    assert :ok = Sipper.close(ua)
  end

  test "a delayed offer is answered in the ACK" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> answer_responder(parent) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:offer, ^responder, ^call, {:offer, _leg, exchange, :ack, _offer, _deadline}},
                   2_000

    send(responder, {:answer, ua, call, exchange, "app-answer"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    Process.sleep(50)
    ack = Enum.find(Peer.requests(peer), &(&1.method == "ACK"))
    assert ack.body == "app-answer"
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  defp answer_responder(parent) do
    receive do
      {:sipper_call, call, {:offer, _leg, _exchange, :ack, _offer, _deadline} = event} ->
        send(parent, {:offer, self(), call, event})
        answer_responder(parent)

      {:sipper_fallback, call, {:decline_needed, leg, exchange, _offer, _deadline}} ->
        send(parent, {:fallback_offer, self(), call, leg, exchange})
        answer_responder(parent)

      {:answer, ua, call, exchange, body} ->
        result =
          try do
            Sipper.answer(ua, call, exchange, body)
          catch
            kind, reason -> {:error, {kind, reason, __STACKTRACE__}}
          end

        send(parent, {:answer_result, result})
        answer_responder(parent)
    end
  end

  test "the fallback may decline a delayed offer in the ACK" do
    parent = self()
    responder = spawn(fn -> Process.sleep(:infinity) end)
    fallback = spawn(fn -> answer_responder(parent) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:fallback_offer, ^fallback, ^call, _leg, exchange}, 2_000
    send(fallback, {:answer, ua, call, exchange, {:decline, "decline-body"}})
    assert_receive {:answer_result, {:ok, :reserved}}, 1_000
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100

    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}, 6_000
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, _}}, 2_000

    Process.sleep(200)
    requests = Peer.requests(peer)
    ack = Enum.find(requests, &(&1.method == "ACK"))
    assert ack.body == "decline-body"
    assert Enum.any?(requests, &(&1.method == "BYE"))
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "a duplicate delayed answer is rejected" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> Process.sleep(:infinity) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:offer, ^responder, ^call, {:offer, _leg, exchange, :ack, _o, _d}}, 2_000
    send(responder, {:answer, ua, call, exchange, "answer-one"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    send(responder, {:answer, ua, call, exchange, "answer-two"})
    assert_receive {:answer_result, {:error, %Sipper.Error{kind: :expired_exchange}}}, 1_000

    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "an empty delayed answer is rejected without connecting" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> Process.sleep(:infinity) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:offer, ^responder, ^call, {:offer, _l, exchange, :ack, _o, _d}}, 2_000

    send(responder, {:answer, ua, call, exchange, ""})
    assert_receive {:answer_result, {:error, %Sipper.Error{kind: :invalid_option}}}, 1_000

    refute_receive {:sipper_call, ^call, {:connected, _}}, 100

    send(responder, {:answer, ua, call, exchange, "valid-answer"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "hangup during a pending delayed answer ends the call once" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> Process.sleep(:infinity) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               answer_timeout: 1000,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:offer, ^responder, ^call, {:offer, _l, exchange, :ack, _o, _d}}, 2_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 2_000
    send(responder, {:answer, ua, call, exchange, "too late"})
    assert_receive {:answer_result, {:error, %Sipper.Error{}}}, 1_000
    send(call.flow, {:answer_timeout, exchange})
    assert :sys.get_state(call.flow).phase == :ended
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100
    assert Enum.count(Peer.requests(peer), &(&1.method == "ACK")) == 1
    ref = call.ref
    assert {:unconfirmed, %{kind: :answer_unavailable}} = :sys.get_state(ua).calls[ref].cleanup

    closer =
      Task.async(fn ->
        Process.sleep(100)
        Sipper.TestInviteTimers.expire_accepted(ua)
      end)

    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua, 1000)
    assert :ok = Task.await(closer)
  end

  test "a second delayed fork cannot displace the first pending answer" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> answer_responder(parent) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" ->
            send(parent, {:invite, request})
            nil

          "BYE" ->
            Message.response(request, 200, "OK")

          _other ->
            nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:invite, invite}, 1_000
    :ok = Peer.send_message(peer, fork_success(invite, peer, "a", "offer-a"))

    assert_receive {:offer, ^responder, ^call, {:offer, "a", exchange_a, :ack, _o, _d}}, 2_000

    :ok = Peer.send_message(peer, fork_success(invite, peer, "b", "offer-b"))

    assert_receive {:offer, ^responder, ^call, {:offer, "b", exchange_b, :ack, _o, _d}}, 2_000
    refute exchange_a == exchange_b

    send(responder, {:answer, ua, call, exchange_a, "answer-a"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    send(responder, {:answer, ua, call, exchange_b, "answer-b"})
    assert_receive {:answer_result, {:error, %Sipper.Error{kind: :expired_exchange}}}, 2_000
    send(fallback, {:answer, ua, call, exchange_b, {:decline, "decline-b"}})
    assert_receive {:answer_result, {:ok, :declined}}, 2_000
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100

    Process.sleep(200)
    requests = Peer.requests(peer)

    assert [%{body: "decline-b"}] =
             Enum.filter(requests, &(&1.method == "ACK" and Message.to_tag(&1) == "b"))

    assert Enum.any?(requests, &(&1.method == "BYE" and Message.to_tag(&1) == "b"))
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "a post-connect fork uses the fallback decline and ends only that leg" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> answer_responder(parent) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" ->
            send(parent, {:invite, request})
            nil

          "BYE" ->
            Message.response(request, 200, "OK")

          _other ->
            nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:invite, invite}, 1_000
    :ok = Peer.send_message(peer, fork_success(invite, peer, "a", "offer-a"))

    assert_receive {:offer, ^responder, ^call, {:offer, "a", exchange_a, :ack, _o, _d}}, 2_000
    send(responder, {:answer, ua, call, exchange_a, "answer-a"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 2_000

    :ok = Peer.send_message(peer, fork_success(invite, peer, "b", "offer-b"))

    assert_receive {:fallback_offer, ^fallback, ^call, "b", exchange_b}, 2_000
    send(fallback, {:answer, ua, call, exchange_b, {:decline, "decline-b"}})
    assert_receive {:answer_result, {:ok, :declined}}, 2_000
    refute_receive {:sipper_call, ^call, {:connected, "b"}}, 100

    Process.sleep(200)
    requests = Peer.requests(peer)
    declines = Enum.filter(requests, &(&1.method == "ACK" and Message.to_tag(&1) == "b"))
    assert Enum.any?(declines, &(&1.body == "decline-b"))
    assert Enum.any?(requests, &(&1.method == "BYE" and Message.to_tag(&1) == "b"))

    :ok = Peer.send_message(peer, fork_success(invite, peer, "b", "offer-b"))
    Process.sleep(200)

    replays =
      Enum.filter(Peer.requests(peer), &(&1.method == "ACK" and Message.to_tag(&1) == "b"))

    assert [first, replayed] = replays
    assert Message.encode(first) == Message.encode(replayed)
    assert first.body == "decline-b"

    assert Enum.count(Peer.requests(peer), &(&1.method == "BYE" and Message.to_tag(&1) == "b")) ==
             1

    refute_receive {:sipper_call, ^call, {:connected, _}}, 100
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "a second fallback decline cannot replace the first reserve" do
    parent = self()
    responder = spawn(fn -> Process.sleep(:infinity) end)
    fallback = spawn(fn -> answer_responder(parent) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:fallback_offer, ^fallback, ^call, _leg, exchange}, 2_000
    send(fallback, {:answer, ua, call, exchange, {:decline, "first"}})
    assert_receive {:answer_result, {:ok, :reserved}}, 1_000
    send(fallback, {:answer, ua, call, exchange, {:decline, "second"}})
    assert_receive {:answer_result, {:error, %Sipper.Error{kind: :expired_exchange}}}, 1_000

    send(call.flow, {:answer_timeout, exchange})
    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}, 2_000
    Process.sleep(200)
    requests = Peer.requests(peer)
    ack = Enum.find(requests, &(&1.method == "ACK"))
    assert ack.body == "first"
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "an invalid answer MIME is refused and the exchange stays live" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> Process.sleep(:infinity) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:offer, ^responder, ^call, {:offer, _l, exchange, :ack, _o, _d}}, 2_000
    send(responder, {:answer, ua, call, exchange, {"not-a-type", "bytes"}})
    assert_receive {:answer_result, {:error, %Sipper.Error{kind: :invalid_option}}}, 1_000
    refute Enum.any?(Peer.requests(peer), &(&1.method == "ACK"))

    send(responder, {:answer, ua, call, exchange, "valid-answer"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "a stale call incarnation cannot answer a delayed offer" do
    parent = self()
    responder = spawn(fn -> answer_responder(parent) end)
    fallback = spawn(fn -> Process.sleep(:infinity) end)

    peer =
      Peer.start(fn request ->
        case request.method do
          "INVITE" -> success(request, contact(), "remote-offer")
          "BYE" -> Message.response(request, 200, "OK")
          _other -> nil
        end
      end)

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: :delayed,
               responder: responder,
               fallback: fallback
             )

    assert_receive {:offer, ^responder, ^call, {:offer, _l, exchange, :ack, _o, _d}}, 2_000
    stale = %{call | incarnation: make_ref()}

    assert {:error, %Sipper.Error{kind: :stale_handle}} =
             Sipper.answer(ua, stale, exchange, "stale-answer")

    refute Enum.any?(Peer.requests(peer), &(&1.method == "ACK"))

    send(responder, {:answer, ua, call, exchange, "valid-answer"})
    assert_receive {:answer_result, {:ok, :connected}}, 2_000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "close after a BYE reports the open Timer M window" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 2_000

    assert {:error, %Sipper.Error{kind: :drain_incomplete, stage: :drain, incomplete: refs}} =
             Sipper.close(ua, 100)

    assert call.ref in refs
  end

  defp fork_success(invite, peer, tag, sdp) do
    fork_contact = "sip:600@127.0.0.1:#{peer.port}"

    invite
    |> Message.response(200, "OK", [{"Contact", "<#{fork_contact}>"}])
    |> Message.put_first("To", Message.get(invite, "To") <> ";tag=" <> tag)
    |> Message.set_body(sdp, "application/sdp")
  end

  test "a normal call retires after its Timer M window" do
    parent = self()
    t1 = 10

    peer =
      Peer.start(fn request ->
        if request.method == "INVITE",
          do: send(parent, {:invite_at, System.monotonic_time()})

        handle(request, @offer, :accept)
      end)

    remember_contact(peer)

    {:ok, ua} =
      Sipper.Account.start_link(
        [account: Keyword.put(account(peer), :t1, t1)],
        fn _name, _type -> {:error, :nodata} end
      )

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    flow = call.flow
    monitor = Process.monitor(flow)
    session = :trace.session_create(:retirement, self(), [])
    on_exit(fn -> :trace.session_destroy(session) end)
    1 = :trace.process(session, flow, true, [:procs, :monotonic_timestamp])
    assert_receive {:invite_at, invite_at}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 2_000
    # Timer M cannot start before the peer sees the INVITE.
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 2_000
    assert_receive {:trace_ts, ^flow, :exit, :normal, exited_at}, 500
    assert System.convert_time_unit(exited_at - invite_at, :native, :millisecond) >= 64 * t1
  end

  test "close reports drain_incomplete when an INVITE final never arrives" do
    peer =
      Peer.start(fn request ->
        if request.method == "INVITE" do
          to = Message.get(request, "To")
          to = if String.contains?(to, "tag="), do: to, else: to <> ";tag=peer"
          request |> Message.response(180, "Ringing") |> Message.put_first("To", to)
        end
      end)

    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 2_000

    assert {:error, %Sipper.Error{kind: :drain_incomplete, stage: :drain}} =
             Sipper.close(ua, 50)

    assert_receive {:sipper_call, ^call, {:ending, :closing}}, 1_000
    refute_receive {:sipper_call, ^call, {:ended, :closing, _}}, 100
  end

  test "only the call owner may command the handle" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    parent = self()

    spawn(fn ->
      send(parent, {:foreign_hangup, Sipper.hangup(ua, call)})
      send(parent, {:foreign_reoffer, Sipper.reoffer(ua, call, @changed)})
    end)

    assert_receive {:foreign_hangup, {:error, %Sipper.Error{kind: :not_owner}}}, 1_000
    assert_receive {:foreign_reoffer, {:error, %Sipper.Error{kind: :not_owner}}}, 1_000
    assert :ok = Sipper.hangup(ua, call)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "commands require the live account and exact call handle before any SIP write" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer), name: :ownership_test_ua)
    {:ok, other} = Sipper.start_link(account: account(peer))
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    for {account, handle} <- [
          {other, call},
          {ua, %{call | ref: make_ref()}},
          {ua, %{call | incarnation: make_ref()}},
          {ua, %{call | account: other}}
        ] do
      assert {:error, %Sipper.Error{kind: :stale_handle, stage: :bye}} =
               Sipper.hangup(account, handle)

      assert {:error, %Sipper.Error{kind: :stale_handle, stage: :negotiate}} =
               Sipper.reoffer(account, handle, @changed)

      assert {:error, %Sipper.Error{kind: :stale_handle, stage: :update}} =
               Sipper.update(account, handle, :confirmed)

      assert {:error, %Sipper.Error{kind: :stale_handle, stage: :refer}} =
               Sipper.refer(account, handle, "sip:601@127.0.0.1")
    end

    assert :ok = Sipper.hangup(:ownership_test_ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2_000
    assert {:error, %Sipper.Error{kind: :stale_handle}} = Sipper.hangup(ua, call)
    assert Enum.map(Peer.requests(peer), & &1.method) == ["INVITE", "ACK", "BYE"]
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
    assert :ok = Sipper.close(other)
  end

  test "a retired call process returns a typed error" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 2_000
    ref = Process.monitor(call.flow)
    Process.exit(call.flow, :kill)
    assert_receive {:DOWN, ^ref, :process, _, _}
    assert {:error, %Sipper.Error{kind: :stale_handle}} = Sipper.hangup(ua, call)
    assert :ok = Sipper.close(ua)
  end

  test "call crash status omits media and credentials" do
    peer = Peer.start(fn request -> handle(request, @offer, :accept) end)
    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 2_000

    status = :sys.get_status(call.flow) |> :erlang.term_to_binary()
    assert :binary.match(status, "redacted") != :nomatch
    assert :binary.match(status, "v=0") == :nomatch
    assert :binary.match(status, "sip:600@127.0.0.1") == :nomatch
    assert :ok = Sipper.hangup(ua, call)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "failed INVITE startup keeps the handle and never logs the offer" do
    peer = Peer.start(fn _ -> nil end)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    canary = "PRIVATE_START_OFFER"

    {{call, event}, logs} =
      ExUnit.CaptureLog.with_log(fn ->
        {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: String.duplicate(canary, 80))
        ref = Process.monitor(call.flow)
        assert_receive {:sipper_call, _, {:ended, _, _}} = event, 2_000
        assert_receive {:DOWN, ^ref, :process, _, _}, 2_000
        {call, event}
      end)

    leaked? = String.contains?(logs, canary)
    refute leaked?

    assert {:sipper_call, ^call,
            {:ended, {:failed, %Sipper.Error{kind: :limit, stage: :invite}}, :no_request}} = event

    assert_receive {:sipper_call, ^call, {:ending, {:failed, %Sipper.Error{kind: :limit}}}}
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
    assert Peer.requests(peer) == []
    assert :ok = Sipper.close(ua)
  end

  test "an endpoint lost before INVITE returns the exact handle and a typed stage" do
    {dead, ref} = spawn_monitor(fn -> :ok end)
    assert_receive {:DOWN, ^ref, :process, ^dead, :normal}
    call = Call.new(self(), make_ref(), make_ref())

    {:ok, flow} =
      Sipper.CallFlow.start(%{
        account: self(),
        owner: self(),
        endpoint: dead,
        call: call,
        uri: "sip:600@127.0.0.1",
        offer: {"application/sdp", @offer}
      })

    expected = %{call | flow: flow}

    assert_receive {:sipper_call, ^expected,
                    {:ended, {:failed, %Sipper.Error{kind: :ua_down, stage: :invite}},
                     :no_request}},
                   500
  end

  test "account loss retires an active call without flow terminal events" do
    previous = Process.flag(:trap_exit, true)
    on_exit(fn -> Process.flag(:trap_exit, previous) end)
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    ref = Process.monitor(ua)
    Process.exit(ua, :kill)

    assert_receive {:DOWN, ^ref, :process, ^ua, _reason}, 1_000
    refute_receive {:sipper_call, _event_call, {:ending, _}}, 100
    Process.sleep(50)
    refute Process.alive?(call.flow)
  end

  test "owner death after ringing cancels the INVITE" do
    parent = self()

    peer =
      Peer.start(fn request ->
        if request.method == "CANCEL", do: send(parent, :cancel_received)

        if request.method == "INVITE" do
          to = Message.get(request, "To")
          to = if String.contains?(to, "tag="), do: to, else: to <> ";tag=peer"
          request |> Message.response(180, "Ringing") |> Message.put_first("To", to)
        end
      end)

    {:ok, ua} = Sipper.start_link(account: account(peer))

    owner =
      spawn(fn ->
        {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)

        receive do
          {:sipper_call, ^call, {:progress, _, 180}} -> send(parent, {:ringing, call})
        end

        Process.sleep(:infinity)
      end)

    on_exit(fn -> Process.exit(owner, :kill) end)
    assert_receive {:ringing, call}, 1_000
    Process.exit(owner, :kill)
    assert_receive :cancel_received, 2_000
    assert Enum.any?(Peer.requests(peer), &(&1.method == "CANCEL"))
    ref = call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua, 150)
  end

  test "close before any response reports the outstanding INVITE at the bound" do
    parent = self()

    peer =
      Peer.start(fn request ->
        send(parent, {:wire, request.method})
        nil
      end)

    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:wire, "INVITE"}, 1000
    ref = call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua, 100)
    assert_receive {:sipper_call, ^call, {:ending, :closing}}, 500
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 80
    assert Enum.map(Peer.requests(peer), & &1.method) == ["INVITE"]
  end

  defp account(peer), do: [aor: "sip:600@127.0.0.1", next_hop: {peer.ip, peer.port}]

  defp remember_contact(peer) do
    :persistent_term.put({:sipper_contact, peer.pid}, "sip:600@127.0.0.1:#{peer.port}")
  end

  defp contact do
    :persistent_term.get({:sipper_contact, self()})
  rescue
    _ -> "sip:600@127.0.0.1:5060"
  end

  defp handle(request, sdp, :accept) do
    case {request.method, Message.cseq(request)} do
      {"INVITE", _cseq} -> success(request, contact(), sdp)
      {"ACK", _} -> nil
      {"BYE", _} -> Message.response(request, 200, "OK")
      _other -> nil
    end
  end

  defp success(request, contact, sdp) do
    to = Message.get(request, "To")
    to = if String.contains?(to, "tag="), do: to, else: to <> ";tag=peer"

    request
    |> Message.response(200, "OK", [{"Contact", "<#{contact}>"}])
    |> Message.put_first("To", to)
    |> Message.set_body(sdp, "application/sdp")
  end
end
