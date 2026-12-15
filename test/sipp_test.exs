defmodule Sipper.SIPp.RaceTest do
  @moduledoc """
  Scripted SIPp races. Run explicitly with `mix test --only sipp`.
  """

  use ExUnit.Case, async: false

  alias Sipper.{Client, Message}

  @moduletag :sipp
  @cancel_offer "v=0\r\no=ua 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"

  @accepted_offer @cancel_offer
                  |> String.replace("1 1 IN", "1 2 IN")
                  |> String.replace("40000", "40008")
  @rejected_offer @cancel_offer
                  |> String.replace("1 1 IN", "1 3 IN")
                  |> String.replace("40000", "40010")

  @tag :trunk_submit
  test "withdrawal racing SIPp success privately ACKs and ends the call" do
    port = free_port()
    peer = start_sipp("uas_cancel_race.xml", port, ["-key", "relay", Integer.to_string(port)])
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
    uri = "sip:600@127.0.0.1:#{port}"
    opts = [offer: @cancel_offer]
    attempt = Sipper.prepare_call(ua)
    {:ok, call} = Sipper.submit_call(attempt, uri, opts, 3000)
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 5000
    result = Sipper.withdraw(attempt)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 1000
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    assert {0, _} = wait_sipp(peer, 2000)
    ref = Sipper.correlation(attempt)
    assert ref == Sipper.correlation(call)
    assert {:error, %Sipper.Error{kind: :admission_unknown, correlation: ^ref}} = result
    refute_received {:sipper_call, ^call, {:connected, _}}
    refute_received {:sipper_call, ^call, {:ended, _, _}}
  end

  @tag :trunk_answer
  test "SIPp sends CANCEL after acceptance, then ACK and remote BYE" do
    port = free_port()
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
    {:ok, target} = Sipper.listen(ua, self(), {{127, 0, 0, 1}, port}, decision_timeout: 1200)
    peer = start_sipp("uac_trunk_answer.xml", port, ["127.0.0.1:#{target}"])
    assert_receive {:sipper_incoming, i, _}, 1500
    assert :ok = Sipper.ring(i)
    assert :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    assert :ok = Sipper.accept(i, @accepted_offer)
    assert_receive {:sipper_invitation, ^i, :accepted}, 2000
    assert_receive {:sipper_invitation, ^i, :connected}, 2000
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}, 2000
    assert {0, _} = wait_sipp(peer, 2500)
    refute_received {:sipper_incoming, _, _}
    :ok = Sipper.close(ua)
  end

  for scenario <- ["uac_trunk_proxy.xml", "uac_trunk_double_proxy.xml"] do
    @tag :trunk_answer
    test "SIPp routes CANCEL, ACK and BYE with #{scenario}" do
      port = free_port()
      {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])

      {:ok, target} =
        Sipper.listen(ua, self(),
          peers: [{{127, 0, 0, 1}, port}],
          routing: :loose_proxy,
          decision_timeout: 1200
        )

      peer = start_sipp(unquote(scenario), port, ["127.0.0.1:#{target}"])
      assert_receive {:sipper_incoming, i, _}, 1500
      assert :ok = Sipper.ring(i)
      assert :ok = Sipper.assign(i, self())
      assert_receive {:sipper_invitation, ^i, :assigned}
      assert :ok = Sipper.accept(i, @accepted_offer)
      assert_receive {:sipper_invitation, ^i, :accepted}, 2000
      assert_receive {:sipper_invitation, ^i, :connected}, 2000
      assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}, 2000
      assert {0, _} = wait_sipp(peer, 2500)
      refute_received {:sipper_incoming, _, _}
      :ok = Sipper.close(ua)
    end
  end

  @tag :trunk_cancel
  test "SIPp probes, originates and cancels one ringing invitation" do
    port = free_port()
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
    target = Sipper.Endpoint.local_port(:sys.get_state(ua).endpoint)
    assert {:ok, ^target} = Sipper.listen(ua, self(), {{127, 0, 0, 1}, port}, [])
    peer = start_sipp("uac_trunk_cancel.xml", port, ["127.0.0.1:#{target}"])
    assert_receive {:sipper_incoming, i, _}, 1500
    assert :ok = Sipper.ring(i)
    assert_receive {:sipper_invitation, ^i, {:ended, :cancelled, :final_sent}}, 2000
    assert {0, _} = wait_sipp(peer, 2500)
    refute_received {:sipper_incoming, _, _}
    :ok = Sipper.close(ua)
  end

  @tag :trunk_identity
  test "a fixed trunk identity survives INVITE, ACK and BYE at the peer" do
    port = free_port()
    peer = start_sipp("uas_trunk_identity.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1:#{port}", offer: @cancel_offer)
    assert_receive {:sipper_call, ^call, {:connected, "trunk"}}, 1500
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  @tag :timer_retry
  test "SIPp sees ACK before initial and in-dialog 422 retries and switches refresher" do
    port = free_port()
    peer = start_sipp("uas_timer_422.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} =
      Sipper.call(ua, "sip:600@127.0.0.1:#{port}",
        offer: @cancel_offer,
        update: true,
        session_timer: [interval: 90]
      )

    assert_receive {:sipper_call, ^call, {:connected, "peer"}}, 1500
    assert_receive {:sipper_call, ^call, {:session, :remote, 120, _}}, 1000
    {:ok, x} = Sipper.reoffer(call, @accepted_offer)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^x, :committed}}, 1500
    assert_receive {:sipper_call, ^call, {:session, :local, 150, _}}, 1000
    assert_receive {:sipper_call, ^call, {:session, :remote, 180, _}}, 1500
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    # Both rejected INVITEs retain non-success ACK replay through Timer D.
    endpoint = :sys.get_state(ua).endpoint

    rejected =
      for {key, %{tx: %{state: :completed, last_response: %{status: 422}}, timer_refs: %{d: _}}} <-
            :sys.get_state(endpoint).transactions,
          do: key

    assert length(rejected) == 2
    for key <- rejected, do: send(endpoint, {:timer, key, :d})
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  test "SIPp changes the target then sees a refused change preserve that target" do
    port = free_port()
    peer = start_sipp("uas_incoming_change.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1:#{port}", offer: @cancel_offer)
    assert_receive {:sipper_call, ^call, {:connected, "peer"}}, 1500

    assert_receive {:sipper_call, ^call,
                    {:offer, "peer", x, :invite_response, {"application/sdp", body}, _}},
                   1500

    assert body =~ "40002"
    assert {:ok, :answered} = Sipper.answer(call, x, @cancel_offer)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^x, :committed}}, 1000
    assert_receive {:sipper_call, ^call, {:target_changed, "peer", 1}}, 1000
    assert_receive {:sipper_call, ^call, {:offer, "peer", y, :invite_response, _, _}}, 1500
    assert :ok = Sipper.reject(call, y, :unacceptable)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^y, {:failed, _}}}, 1000
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    :ok = Sipper.close(ua)
  end

  @tag :update
  test "SIPp UPDATE changes the target then sees a refused change preserve that target" do
    port = free_port()
    peer = start_sipp("uas_incoming_update.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1:#{port}", offer: @cancel_offer, update: true)
    assert_receive {:sipper_call, ^call, {:connected, "peer"}}, 1500

    assert_receive {:sipper_call, ^call,
                    {:offer, "peer", x, :update_response, {"application/sdp", body}, _}},
                   1500

    assert body =~ "40002"
    assert {:ok, :answered} = Sipper.answer(call, x, @accepted_offer)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^x, :committed}}, 1000
    assert_receive {:sipper_call, ^call, {:target_changed, "peer", 1}}, 1000
    assert_receive {:sipper_call, ^call, {:offer, "peer", y, :update_response, _, _}}, 1500
    assert :ok = Sipper.reject(call, y, :unacceptable)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^y, {:failed, _}}}, 1000
    assert :sys.get_state(call.flow).committed == {"application/sdp", @accepted_offer}
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  @tag :early_in
  test "SIPp sees 500 during an inbound offer and checks rollback after refusal" do
    port = free_port()
    peer = start_sipp("uas_early_incoming_update.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} =
      Sipper.call(ua, "sip:600@127.0.0.1:#{port}",
        offer: @cancel_offer,
        update: true,
        reliable: :supported
      )

    assert_receive {:sipper_call, ^call,
                    {:offer, "peer", x, :update_response, {"application/sdp", body}, _}},
                   1500

    assert body =~ "40002"
    await_collision(:sys.get_state(ua).endpoint, 200)
    assert {:ok, :answered} = Sipper.answer(call, x, @accepted_offer)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^x, :committed}}, 1000
    assert_receive {:sipper_call, ^call, {:target_changed, "peer", 1}}, 1000
    assert_receive {:sipper_call, ^call, {:offer, "peer", y, :update_response, _, _}}, 1500
    assert :ok = Sipper.reject(call, y, :unacceptable)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^y, {:failed, _}}}, 1000
    assert {:ok, z} = Sipper.update(call, "peer", offer: :none)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^z, :committed}}, 1000
    assert_receive {:sipper_call, ^call, {:connected, "peer"}}, 1500
    assert :sys.get_state(call.flow).committed == {"application/sdp", @accepted_offer}
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  test "managed cancellation waits for 1xx and distinguishes CANCEL 200 from INVITE 487" do
    {socket, port, client, peer, ua, call, invite} = cancel_before_progress("uas_cancel_487.xml")
    ip = {127, 0, 0, 1}
    assert "SIP/2.0 487 " <> _ = final = forward_packet(socket, port, client)
    assert "ACK " <> _ = ack = forward_packet(socket, client, port)
    assert raw_via(ack) == raw_via(invite)
    assert target(ack) == target(invite)
    assert_receive {:sipper_call, ^call, {:ended, :local, :cancelled}}, 500
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 100)
    :ok = :gen_udp.send(socket, ip, client, final)
    assert ^ack = forward_packet(socket, client, port)
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 100)
    assert {0, _} = wait_sipp(peer, 2000)
    refute_received {:sipper_call, ^call, {:ending, _}}
    refute_received {:sipper_call, ^call, {:ended, _, _}}
    refute_received {:sipper_call, ^call, {:connected, _}}
    assert :ok = Sipper.close(ua)
  end

  test "a crossing success after managed CANCEL replays ACK after the single BYE" do
    {socket, port, client, peer, ua, call, invite} = cancel_before_progress("uas_cancel_race.xml")
    ip = {127, 0, 0, 1}
    assert "SIP/2.0 200 " <> _ = final = forward_packet(socket, port, client)
    assert final =~ "CSeq: 1 INVITE\r\n"
    assert "ACK " <> _ = ack = forward_packet(socket, client, port)
    response = Message.parse!(final, framing: :datagram)
    assert Message.get(response, "Content-Type") == "application/sdp"
    assert response.body =~ "m=audio 40002 RTP/AVP 0"
    assert Message.get(response, "Contact") == "<#{target(ack)}>"
    refute raw_via(ack) == raw_via(invite)
    invite_branch = Message.top_via_branch(Message.parse!(invite, framing: :datagram))
    ack_branch = Message.top_via_branch(Message.parse!(ack, framing: :datagram))
    assert "z9hG4bK" <> _ = ack_branch
    refute ack_branch == invite_branch
    assert "BYE " <> _ = bye = forward_packet(socket, client, port)
    assert target(bye) == target(ack)
    assert "SIP/2.0 200 " <> _ = forward_packet(socket, port, client)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
    assert {0, _} = wait_sipp(peer, 2000)
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 100)
    :ok = :gen_udp.send(socket, ip, client, final)
    assert {:ok, {^ip, ^client, ^ack}} = :gen_udp.recv(socket, 0, 1000)
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 100)
    refute_received {:sipper_call, ^call, {:connected, _}}
    refute_received {:sipper_call, ^call, {:ending, _}}
    refute_received {:sipper_call, ^call, {:ended, _, _}}
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  @spec cancel_before_progress(binary()) ::
          {:gen_udp.socket(), :inet.port_number(), :inet.port_number(), port(), pid(),
           Sipper.Call.t(), binary()}
  defp cancel_before_progress(scenario) do
    ip = {127, 0, 0, 1}
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: ip])
    {:ok, proxy} = :inet.port(socket)
    port = free_port()
    peer = start_sipp(scenario, port, ["-nr", "-key", "relay", Integer.to_string(proxy)])
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {ip, proxy}])
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @cancel_offer)
    assert {:ok, {^ip, client, "INVITE " <> _ = invite}} = :gen_udp.recv(socket, 0, 1000)
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 80)
    :ok = :gen_udp.send(socket, ip, port, invite)
    assert "SIP/2.0 180 " <> _ = forward_packet(socket, port, client)
    assert "CANCEL " <> _ = cancel = forward_packet(socket, client, port)
    assert raw_via(cancel) == raw_via(invite)
    assert target(cancel) == target(invite)
    assert "SIP/2.0 200 " <> _ = accepted = forward_packet(socket, port, client)
    assert accepted =~ "CSeq: 1 CANCEL\r\n"
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 80
    {socket, port, client, peer, ua, call, invite}
  end

  @spec target(binary()) :: binary()
  defp target(bytes), do: Message.parse!(bytes, framing: :datagram).request_uri

  @spec raw_via(binary()) :: binary()
  defp raw_via(bytes) do
    [via] = Enum.filter(:binary.split(bytes, "\r\n", [:global]), &String.starts_with?(&1, "Via:"))
    via
  end

  @spec forward_packet(:gen_udp.socket(), :inet.port_number(), :inet.port_number()) :: binary()
  defp forward_packet(socket, from, to) do
    ip = {127, 0, 0, 1}
    assert {:ok, {^ip, ^from, bytes}} = :gen_udp.recv(socket, 0, 1000)
    :ok = :gen_udp.send(socket, ip, to, bytes)
    bytes
  end

  for final_port <- ["40000", "40002"] do
    @tag final_port: final_port
    test "SIPp reliable answer survives a lost PRACK, gap and final port #{final_port}", %{
      final_port: final_port
    } do
      {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, proxy} = :inet.port(socket)
      port = free_port()

      sipp =
        start_sipp("uas_prack_gap.xml", port, [
          "-nr",
          "-key",
          "final_port",
          final_port,
          "-key",
          "relay",
          Integer.to_string(proxy)
        ])

      owner = self()
      relay = spawn_link(fn -> relay_packets(socket, port, owner, nil, false) end)
      on_exit(fn -> Process.exit(relay, :kill) end)

      {:ok, ua} =
        Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, proxy}])

      {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: "local", reliable: :supported)
      assert_receive {:prack, first}, 1500
      assert_receive {:prack, ^first}, 1500

      for {leg, seq} <- [{"a", 7}, {"b", 7}, {"a", 8}, {"a", 9}] do
        assert_receive {:sipper_call, ^call, {:reliable, ^leg, ^seq}}, 2000
        bytes = if {leg, seq} == {"a", 7}, do: first, else: next_prack()
        packet = Message.parse!(bytes, framing: :datagram)
        assert Message.get_all(packet, "RAck") == ["#{seq} 1 INVITE"]
        assert Message.to_tag(packet) == leg
      end

      assert_receive {:sipper_call, ^call,
                      {:answer, "a", _, :reliable, {"application/sdp", answer}}},
                     1000

      assert answer =~ "m=audio 40000 RTP/AVP 0"
      assert_receive {:sipper_call, ^call, {:connected, "a"}}, 2000
      refute_received {:sipper_call, ^call, {:answer, _, _, _, _}}
      assert :sys.get_state(call.flow).early["a"].mismatch? == (final_port != "40000")
      assert_receive {:ack, bytes}, 1500
      assert_receive {:ack, ^bytes}, 1500
      refute_received {:sipper_call, _, {:reliable, _, _}}
      :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
      assert {0, _} = wait_sipp(sipp, 4000)
      :ok = Sipper.TestInviteTimers.expire_accepted(ua)
      assert :ok = Sipper.close(ua)
    end
  end

  test "SIPp receives ACK and BYE when the final answer is missing after preview" do
    port = free_port()
    peer = start_sipp("uas_missing_answer.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: @cancel_offer)
    assert_receive {:sipper_call, ^call, {:answer, "fork-a", _, :preview, _}}, 1000
    assert {0, _} = wait_sipp(peer, 3000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{kind: :missing_answer}}, {:bye, :confirmed, _}}},
                   1000

    refute_received {:sipper_call, ^call, {:connected, _}}
    :ok = Sipper.close(ua)
  end

  @spec next_prack() :: binary()
  defp next_prack do
    assert_receive {:prack, bytes}, 1500
    bytes
  end

  @spec relay_packets(
          :gen_udp.socket(),
          :inet.port_number(),
          pid(),
          :inet.port_number() | nil,
          boolean()
        ) :: :ok
  defp relay_packets(socket, peer, owner, client, dropped) do
    ip = {127, 0, 0, 1}

    case :gen_udp.recv(socket, 0, 10_000) do
      {:ok, {^ip, ^peer, bytes}} ->
        :gen_udp.send(socket, ip, client, bytes)
        relay_packets(socket, peer, owner, client, dropped)

      {:ok, {^ip, port, bytes}} ->
        prack = String.starts_with?(bytes, "PRACK ")
        if prack, do: send(owner, {:prack, bytes})
        if String.starts_with?(bytes, "ACK "), do: send(owner, {:ack, bytes})
        if dropped or not prack, do: :gen_udp.send(socket, ip, peer, bytes)
        relay_packets(socket, peer, owner, port, dropped or prack)

      {:error, _} ->
        :ok
    end
  end

  test "an application answers a reliable SIPp offer before the INVITE final crosses PRACK" do
    port = free_port()
    sipp = start_sipp("uas_prack_offer.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    owner = self()

    responder =
      spawn_link(fn ->
        receive do
          {:sipper_call, call, {:offer, "early", exchange, :prack, {"application/sdp", offer}, _}} ->
            answer =
              "v=0\r\no=app 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40002 RTP/AVP 0\r\n"

            send(owner, {:decision, offer, Sipper.answer(call, exchange, answer)})
        end
      end)

    fallback = spawn_link(fn -> Process.sleep(:infinity) end)

    on_exit(fn ->
      Process.exit(fallback, :kill)
      Process.exit(responder, :kill)
    end)

    {:ok, call} =
      Sipper.call(ua, "sip:600@127.0.0.1",
        offer: :delayed,
        reliable: :required,
        responder: responder,
        fallback: fallback
      )

    assert_receive {:decision, offer, {:ok, :answered}}, 3000
    assert offer =~ "m=audio 40000 RTP/AVP 0"
    assert_receive {:sipper_call, ^call, {:connected, "early"}}, 1500
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(sipp, 4000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "CANCEL races a final 200 and the dialog is still acknowledged and ended" do
    port = free_port()
    sipp = start_sipp("uas_cancel_race.xml", port, ["-key", "relay", Integer.to_string(port)])

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{port}",
        from_uri: "sip:sipper@127.0.0.1",
        body: @cancel_offer,
        content_type: "application/sdp"
      )

    assert {:ok, %{status: 180}} = await_response(ref, 180, 5_000)

    {:ok, cancel_ref} = Client.cancel(client, ref)
    assert {:ok, %{status: 200}} = await_final(cancel_ref, 5_000)
    assert {:ok, %{status: 200} = response} = await_final(ref, 5_000)

    assert {:ok, %{dialog: dialog, ack: ack}} = Client.ack(client, ref, response)
    assert Message.get(ack, "Via") =~ "branch=z9hG4bK"
    assert Message.get(ack, "To") =~ "tag=sipp"

    {:ok, bye_ref} = Client.bye(client, dialog)
    assert {:ok, %{status: 200}} = await_final(bye_ref, 5_000)

    assert {0, _output} = wait_sipp(sipp, 10_000)
  end

  test "managed INVITE acknowledges both forks and tears down the unselected dialog" do
    port = free_port()
    sipp = start_sipp("uas_managed_fork.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: "local-offer")
    assert_receive {:sipper_call, ^call, {:progress, "fork-a", 180}}, 1000
    assert_receive {:sipper_call, ^call, {:answer, "fork-a", first, :preview, {_, a}}}
    assert_receive {:sipper_call, ^call, {:answer, "fork-b", second, :preview, {_, b}}}
    refute first == second
    refute a == b
    assert_receive {:sipper_call, ^call, {:answer_confirmed, "fork-a", ^first, :final}}, 7000
    assert_receive {:sipper_call, ^call, {:connected, "fork-a"}}
    refute_receive {:sipper_call, ^call, {:answer, _, _, _, _}}, 100
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100
    refute_receive {:sipper_call, ^call, {:ending, _}}, 100
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _output} = wait_sipp(sipp, 4_000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "forked 2xx responses are each acknowledged and each dialog can be ended" do
    port = free_port()
    sipp = start_sipp("uas_fork_2xx.xml", port)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{port}", from_uri: "sip:sipper@127.0.0.1")

    responses = collect_successes(ref, 2, [])
    assert length(responses) == 2
    assert responses |> Enum.map(&Message.to_tag/1) |> Enum.sort() == ["fork-a", "fork-b"]

    calls =
      Enum.map(responses, fn response ->
        assert {:ok, %{dialog: dialog, ack: ack}} = Client.ack(client, ref, response)
        assert Message.get(ack, "To") =~ "tag=#{dialog.remote_tag}"
        assert ack.request_uri == dialog.remote_target
        dialog
      end)

    for dialog <- calls do
      {:ok, bye_ref} = Client.bye(client, dialog)
      assert {:ok, %{status: 200}} = await_final(bye_ref, 5_000)
    end

    assert {0, _output} = wait_sipp(sipp, 10_000)
  end

  @spec collect_successes(reference(), non_neg_integer(), [Sipper.Message.t()]) :: [
          Sipper.Message.t()
        ]
  defp collect_successes(_ref, 0, acc), do: Enum.reverse(acc)

  @spec collect_successes(reference(), non_neg_integer(), [Sipper.Message.t()]) :: [
          Sipper.Message.t()
        ]
  defp collect_successes(ref, remaining, acc) do
    case await_final(ref, 5_000) do
      {:ok, %{status: 200} = response} -> collect_successes(ref, remaining - 1, [response | acc])
      other -> flunk("expected 2xx, got #{inspect(other)}")
    end
  end

  @spec await_final(reference(), timeout()) :: {:ok, Sipper.Message.t()} | term()
  defp await_final(ref, timeout) do
    case Client.await_event(ref, timeout) do
      {:ok, {:response, %{status: status} = response}} when status >= 200 -> {:ok, response}
      {:ok, {:response, _provisional}} -> await_final(ref, timeout)
      other -> other
    end
  end

  @spec await_response(reference(), integer(), timeout()) :: {:ok, Sipper.Message.t()} | term()
  defp await_response(ref, status, timeout) do
    case Client.await_event(ref, timeout) do
      {:ok, {:response, %{status: ^status} = response}} -> {:ok, response}
      {:ok, {:response, _other}} -> await_response(ref, status, timeout)
      other -> other
    end
  end

  @tag :update
  test "SIPp answers UPDATE, rejects another offer and checks the next BYE target" do
    port = free_port()
    peer = start_sipp("uas_update.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1:#{port}", offer: @cancel_offer, update: true)
    assert_receive {:sipper_call, ^call, {:connected, "peer"}}, 1500
    {:ok, x} = Sipper.update(call, "peer", offer: @accepted_offer)

    assert_receive {:sipper_call, ^call,
                    {:answer, "peer", ^x, :final, {"application/sdp", body}}},
                   1500

    assert body =~ "40002"
    assert_receive {:sipper_call, ^call, {:change, "peer", ^x, :committed}}, 1000
    {:ok, y} = Sipper.update(call, "peer", offer: @rejected_offer)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^y, {:failed, %{status: 488}}}}, 1500
    assert :sys.get_state(call.flow).committed == {"application/sdp", @accepted_offer}
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  @spec await_collision(pid(), non_neg_integer()) :: :ok
  defp await_collision(_, 0), do: flunk("missing collision response")

  defp await_collision(endpoint, attempts) do
    if Enum.any?(:sys.get_state(endpoint).servers, fn
         {{"z9hG4bKchange3", _, _, "UPDATE"}, %{tx: %{last_response: %{status: 500}}}} -> true
         _ -> false
       end) do
      :ok
    else
      Process.sleep(5)
      await_collision(endpoint, attempts - 1)
    end
  end

  @tag :early_update
  test "SIPp sees 491 during an outbound offer and checks rollback after refusal" do
    port = free_port()
    peer = start_sipp("uas_early_update.xml", port)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:601@127.0.0.1", next_hop: {{127, 0, 0, 1}, port}])

    {:ok, call} =
      Sipper.call(ua, "sip:600@127.0.0.1:#{port}",
        offer: @cancel_offer,
        update: true,
        session_timer: [interval: 180, min_se: 100],
        reliable: :supported
      )

    assert_receive {:sipper_call, ^call, {:progress, "peer", 180}}, 1500

    {:ok, x} = Sipper.update(call, "peer", offer: @accepted_offer)

    assert_receive {:sipper_call, ^call,
                    {:answer, "peer", ^x, :final, {"application/sdp", body}}},
                   1500

    assert body =~ "40002"
    assert_receive {:sipper_call, ^call, {:change, "peer", ^x, :committed}}, 1000
    {:ok, y} = Sipper.update(call, "peer", offer: @rejected_offer)
    assert_receive {:sipper_call, ^call, {:change, "peer", ^y, {:failed, %{status: 488}}}}, 1500
    assert_receive {:sipper_call, ^call, {:connected, "peer"}}, 1500
    assert :sys.get_state(call.flow).deadlines.inbound == %{}
    assert :sys.get_state(call.flow).committed == {"application/sdp", @accepted_offer}
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    assert {0, _} = wait_sipp(peer, 2000)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  @spec start_sipp(binary(), :inet.port_number(), [binary()]) :: port()
  defp start_sipp(scenario, port, extra \\ []) do
    sipp = System.find_executable("sipp") || flunk("sipp is not installed")
    path = Path.expand("sipp/#{scenario}", __DIR__)

    args = [
      "-sf",
      path,
      "-i",
      "127.0.0.1",
      "-bind_local",
      "-ci",
      "127.0.0.1",
      "-cp",
      "0",
      "-p",
      Integer.to_string(port),
      "-m",
      "1",
      "-nostdin",
      "-timeout",
      "20s",
      "-timeout_error"
    ]

    port_ref =
      Port.open({:spawn_executable, sipp}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: args ++ extra
      ])

    Process.sleep(300)
    port_ref
  end

  @spec wait_sipp(port(), timeout()) :: {integer() | :timeout, binary()}
  defp wait_sipp(port, timeout) do
    wait_sipp(port, timeout, "")
  end

  @spec wait_sipp(port(), timeout(), binary()) :: {integer() | :timeout, binary()}
  defp wait_sipp(port, timeout, output) do
    receive do
      {^port, {:data, data}} -> wait_sipp(port, timeout, output <> data)
      {^port, {:exit_status, status}} -> {status, output}
    after
      timeout ->
        Port.close(port)
        {:timeout, output}
    end
  end

  @spec free_port() :: :inet.port_number()
  defp free_port do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)
    :gen_udp.close(socket)
    port
  end
end
