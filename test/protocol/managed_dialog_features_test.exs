defmodule Sipper.Protocol.ManagedDialogFeaturesTest do
  use ExUnit.Case, async: false

  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer

  @offer "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n"
  @changed "v=0\r\no=sipper 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n"

  test "a reliable provisional response is acknowledged with PRACK" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler, %{mode: :prack, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer, reliable: :supported)
    assert_receive {:sipper_call, ^call, {:progress, _leg, 183}}, 2_000
    assert_receive {:sipper_call, ^call, {:reliable, _leg, 1}}, 2_000
    assert_receive {:sipper_call, ^call, {:answer, _leg, _exchange, :reliable, _body}}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, _leg}}, 2_000

    refute_received {:sipper_call, ^call, {:answer, _, _, _, _}}
    prack = Enum.find(Peer.requests(peer), &(&1.method == "PRACK"))
    assert Message.get(prack, "RAck") == "1 1 INVITE"

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, _cause, _cleanup}}, 2_000
  end

  test "UPDATE reports each committed change and delivers only the offered exchange answer" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler, %{mode: :update, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer, update: true)
    assert_receive {:sipper_call, ^call, {:connected, leg}}, 2_000

    assert {:ok, exchange} = Sipper.update(ua, call, leg, offer: @changed)
    assert_receive {:sipper_call, ^call, {:change, _leg, ^exchange, :committed}}, 2_000

    assert {:ok, refresh} = Sipper.update(ua, call, leg, offer: :none)
    assert_receive {:sipper_call, ^call, {:change, ^leg, ^refresh, :committed}}, 1000
    refute_received {:sipper_call, ^call, {:answer, _, ^refresh, _, _}}

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, _cause, _cleanup}}, 2_000
  end

  test "a session timer refresh renews the local grant" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler, %{mode: :timer, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: @offer,
               update: true,
               session_timer: [mode: :supported, interval: 90, min_se: 90, refresher: :local]
             )

    assert_receive {:sipper_call, ^call, {:session, :local, 90, _expires}}, 2_000
    :ok = Sipper.TestSessionClock.advance(call, 45_000)
    assert_receive {:sipper_call, ^call, {:session, :local, 90, _expires}}, 3_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, _cause, _cleanup}}, 2_000
  end

  test "an accepted REFER reports the final sipfrag result" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler, %{mode: :refer, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _leg}}, 2_000

    assert {:ok, legacy_ref} = Sipper.refer(ua, call, "sip:601@127.0.0.1")
    assert is_reference(legacy_ref)
    assert_receive {:sipper_call, ^call, {:transfer, :accepted}}, 2_000
    assert_receive {:sipper_call, ^call, {:transfer, {:ended, :succeeded}}}, 2_000

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, _cause, _cleanup}}, 2_000
  end

  test "a duplicate reliable provisional response sends one PRACK" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler,
         %{mode: :prack_duplicate, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer, reliable: :supported)
    assert_receive {:sipper_call, ^call, {:reliable, _leg, 1}}, 2_000
    assert_receive {:sipper_call, ^call, {:connected, _leg}}, 2_000

    assert Enum.count(Peer.requests(peer), &(&1.method == "PRACK")) == 1
    assert :ok = Sipper.hangup(ua, call)
  end

  test "a crossed UPDATE is reported as glare" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler, %{mode: :glare, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer, update: true)
    assert_receive {:sipper_call, ^call, {:connected, leg}}, 2_000

    assert {:ok, exchange} = Sipper.update(ua, call, leg, offer: @changed)

    assert_receive {:sipper_call, ^call, {:change, _leg, ^exchange, {:failed, %{kind: :glare}}}},
                   2_000

    assert :ok = Sipper.hangup(ua, call)
  end

  test "a failed referred action ends the transfer with the sipfrag status" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler,
         %{mode: :refer_fail, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @offer)
    assert_receive {:sipper_call, ^call, {:connected, _leg}}, 2_000

    assert {:ok, legacy_ref} = Sipper.refer(ua, call, "sip:601@127.0.0.1")
    assert is_reference(legacy_ref)
    assert_receive {:sipper_call, ^call, {:transfer, :accepted}}, 2_000

    assert_receive {:sipper_call, ^call,
                    {:transfer, {:ended, {:failed, %{kind: :sip_final, status: 503}}}}},
                   2_000

    assert :ok = Sipper.hangup(ua, call)
  end

  test "a remote refresher that never refreshes expires the dialog" do
    peer =
      Peer.start(
        {Sipper.Protocol.ManagedDialogFeaturesTest.PeerHandler,
         %{mode: :timer_remote, offer: @offer}}
      )

    remember_contact(peer)
    {:ok, ua} = Sipper.start_link(account: account(peer))

    assert {:ok, call} =
             Sipper.call(ua, "sip:600@127.0.0.1",
               offer: @offer,
               session_timer: [mode: :supported, interval: 90, min_se: 90, refresher: :negotiate]
             )

    assert_receive {:sipper_call, ^call, {:session, :remote, 90, _expires}}, 2_000
    :ok = Sipper.TestSessionClock.advance(call, 60_000)
    assert_receive {:sipper_call, ^call, {:ended, :session_expired, {:bye, :confirmed, _}}}, 3_000
  end

  defmodule PeerHandler do
    alias Sipper.Message

    def handle_request(request, state) do
      case request.method do
        "INVITE" -> handle_invite(request, state)
        "PRACK" -> handle_prack(request, state)
        "UPDATE" -> handle_update(request, state)
        "REFER" -> handle_refer(request, state)
        "ACK" -> {nil, state}
        "BYE" -> {Message.response(request, 200, "OK"), state}
        _other -> {nil, state}
      end
    end

    defp handle_invite(request, %{mode: :prack} = state) do
      state = Map.put(state, :invite, request)
      with_state({:replies, [provisional(request, 183, "Session Progress", state.offer)]}, state)
    end

    defp handle_invite(request, %{mode: :timer} = state) do
      response = success(request, contact(), state.offer)
      {Message.add(response, "Session-Expires", "90;refresher=uac"), state}
    end

    defp handle_invite(request, %{mode: :refer} = state) do
      state = Map.put(state, :invite, request)
      {success(request, contact(), state.offer), state}
    end

    defp handle_invite(request, %{mode: :prack_duplicate} = state) do
      state = Map.put(state, :invite, request)
      provisional = provisional(request, 183, "Session Progress", state.offer)
      with_state({:replies, [provisional, provisional]}, state)
    end

    defp handle_invite(request, %{mode: :glare} = state) do
      {success(request, contact(), state.offer), state}
    end

    defp handle_invite(request, %{mode: :refer_fail} = state) do
      state = Map.put(state, :invite, request)
      {success(request, contact(), state.offer), state}
    end

    defp handle_invite(request, %{mode: :timer_remote} = state) do
      response = success(request, contact(), state.offer)
      {Message.add(response, "Session-Expires", "90;refresher=uas"), state}
    end

    defp handle_invite(request, state) do
      {success(request, contact(), state.offer), state}
    end

    defp handle_prack(request, %{mode: :prack} = state) do
      invite = state.invite

      with_state(
        {:replies,
         [Message.response(request, 200, "OK"), success(invite, contact(), state.offer)]},
        state
      )
    end

    defp handle_prack(request, %{mode: :prack_duplicate} = state) do
      invite = state.invite

      with_state(
        {:replies,
         [Message.response(request, 200, "OK"), success(invite, contact(), state.offer)]},
        state
      )
    end

    defp handle_prack(_request, state), do: {nil, state}

    defp handle_update(request, %{mode: :timer} = state) do
      response = Message.response(request, 200, "OK")
      {Message.put_first(response, "Session-Expires", "90;refresher=uac"), state}
    end

    defp handle_update(request, %{mode: :update} = state) do
      {success(request, contact(), state.offer), state}
    end

    defp handle_update(request, %{mode: :glare} = state) do
      {Message.response(request, 491, "Request Pending"), state}
    end

    defp handle_update(_request, state), do: {nil, state}

    defp handle_refer(request, %{mode: :refer} = state) do
      notify = notify(request, state)
      with_state({:replies, [Message.response(request, 200, "OK"), notify]}, state)
    end

    defp handle_refer(request, %{mode: :refer_fail} = state) do
      notify = notify(request, state, 503, "Service Unavailable")
      with_state({:replies, [Message.response(request, 200, "OK"), notify]}, state)
    end

    defp handle_refer(_request, state), do: {nil, state}

    defp with_state({:replies, replies}, state), do: {{:replies, replies}, state}

    defp contact do
      :persistent_term.get({:sipper_contact, self()})
    rescue
      _ -> "sip:600@127.0.0.1:5060"
    end

    defp success(request, contact, sdp) do
      to = tagged_to(request)

      request
      |> Message.response(200, "OK", [
        {"Contact", "<#{contact}>"},
        {"Allow", "UPDATE, PRACK, REFER"}
      ])
      |> Message.put_first("To", to)
      |> Message.set_body(sdp, "application/sdp")
    end

    defp provisional(request, status, reason, sdp) do
      to = tagged_to(request)

      request
      |> Message.response(status, reason, [
        {"Contact", "<#{contact()}>"},
        {"RSeq", "1"},
        {"Require", "100rel"},
        {"Allow", "UPDATE, PRACK"}
      ])
      |> Message.put_first("To", to)
      |> Message.set_body(sdp, "application/sdp")
    end

    defp tagged_to(request) do
      to = Message.get(request, "To")
      if String.contains?(to, "tag="), do: to, else: to <> ";tag=peer"
    end

    defp notify(refer, state, status \\ 200, reason \\ "OK") do
      invite = state.invite
      client_contact = Message.get(invite, "Contact") |> strip_angles()
      from = tagged_to(invite)
      to = Message.get(invite, "From")
      via = "SIP/2.0/UDP 127.0.0.1:#{state[:port] || 5060};branch=z9hG4bKnotify"

      Message.request("NOTIFY", client_contact)
      |> Message.add("Via", via)
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", from)
      |> Message.add("To", to)
      |> Message.add("Call-ID", Message.call_id(refer))
      |> Message.add("CSeq", "2 NOTIFY")
      |> Message.add("Event", "refer")
      |> Message.add("Subscription-State", "terminated;reason=noresource")
      |> Message.set_body("SIP/2.0 #{status} #{reason}", "message/sipfrag")
    end

    defp strip_angles(value) do
      value |> String.trim() |> String.trim_leading("<") |> String.trim_trailing(">")
    end
  end

  defp account(peer), do: [aor: "sip:600@127.0.0.1", next_hop: {peer.ip, peer.port}]

  defp remember_contact(peer) do
    :persistent_term.put({:sipper_contact, peer.pid}, "sip:600@127.0.0.1:#{peer.port}")
  end
end
