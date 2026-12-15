defmodule Sipper.Protocol.DialogTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Dialog, Message, TestLoopbackPeer}

  test "a comma inside a Record-Route URI stays in that entry" do
    first = ~s("Edge, A" <sip:user,day@voice.example.test;lr>;ext="a,b")
    second = "<sip:voice.example.test;lr>"
    response = success_response(invite_request(), [{"Record-Route", first <> ", " <> second}])
    assert Dialog.uac_route_set(response) == [second, first]
  end

  test "secure routes require a complete name-addr and valid generic parameters" do
    route = "<sip:user,day@voice.example.test;lr>"
    uri = Sipper.URI.parse("sips:voice.example.test")
    policy = %{origin: uri, proxy: nil, socket: nil}

    plan = fn entry ->
      dialog = %Dialog{remote_target: "sips:a@voice.example.test", route_set: [entry]}
      Sipper.SecureRoute.plan(dialog, policy, false)
    end

    for entry <- [
          route <> " wrong",
          route <> ";x=",
          route <> ";=bad",
          route <> ";x=bad word",
          route <> ";x=1;X=2",
          "sip:voice.example.test;lr",
          "bad@name " <> route
        ] do
      assert {:error, :secure_route_required} == plan.(entry), entry
    end

    assert {:ok, dialog, _} = plan.(~s("Edge, A" ) <> route <> ~s(;x="a;b";flag;v=[::1]))
    assert dialog.route_set == ["<sips:user,day@voice.example.test;lr>"]
  end

  for entry <- [
        "Edge<sip:voice.example.test;lr>",
        "<sip:voice.example.test;lr>\u00A0;flag",
        "<sip:voice.example.test;lr>\u00A0",
        "<sip:voice.example.test;lr>;v=[fe80::1%test]",
        "<sip:voice.example.test;lr >",
        "<sip:voice.example.test;lr;;x>",
        "<sip:user%zz@voice.example.test>"
      ] do
    @tag entry: entry
    test "validate raw route before normalization #{inspect(entry)}", %{entry: entry} do
      inv = invite_request()

      response =
        success_response(inv, [{"Record-Route", entry <> ", <sip:voice.example.test;lr>"}])

      dialog = Dialog.from_response(inv, response)
      dialog = %{dialog | remote_target: "sips:a@voice.example.test"}
      policy = %{origin: Sipper.URI.parse("sips:voice.example.test"), proxy: nil, socket: nil}
      assert {:error, :secure_route_required} = Sipper.SecureRoute.plan(dialog, policy, false)
    end
  end

  test "UAC route set is the reversed list of individual Record-Route URIs" do
    invite = invite_request()

    response =
      success_response(invite, [
        {"Record-Route", "<sip:127.0.0.1:7001;lr>, <sip:127.0.0.1:7002;lr>"}
      ])

    dialog = Dialog.from_response(invite, response)

    assert dialog.route_set == ["<sip:127.0.0.1:7002;lr>", "<sip:127.0.0.1:7001;lr>"]
    assert Dialog.routing(dialog).request_uri == "sip:600@127.0.0.1:15060"
    assert Dialog.routing(dialog).destination == "sip:127.0.0.1:7002;lr"

    assert Dialog.routing(dialog).route_set == [
             "<sip:127.0.0.1:7002;lr>",
             "<sip:127.0.0.1:7001;lr>"
           ]
  end

  test "a strict route changes the Request-URI and appends the remote target" do
    invite = invite_request()
    response = success_response(invite, [{"Record-Route", "<sip:127.0.0.1:7001>"}])
    dialog = Dialog.from_response(invite, response)
    routing = Dialog.routing(dialog)

    assert routing.request_uri == "sip:127.0.0.1:7001"
    assert routing.destination == "sip:127.0.0.1:7001"
    assert routing.route_set == ["<sip:600@127.0.0.1:15060>"]
  end

  test "BYE uses the route set and advances the local CSeq" do
    invite = invite_request()
    response = success_response(invite, [{"Record-Route", "<sip:127.0.0.1:7001;lr>"}])
    dialog = Dialog.from_response(invite, response)
    bye = Dialog.request(dialog, "BYE")

    assert bye.request_uri == "sip:600@127.0.0.1:15060"
    assert Message.get(bye, "CSeq") == "2 BYE"
    assert Message.get(bye, "Route") == "<sip:127.0.0.1:7001;lr>"
  end

  test "ACK guard rejects unrelated responses and copies INVITE credentials" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          port = Agent.get(agent, & &1)

          Message.response(request, 200, "OK", [
            {"Contact", "<sip:600@127.0.0.1:#{port}>"}
          ])
          |> Message.put("To", "<sip:600@127.0.0.1>;tag=fork-b")
        else
          {:reply, nil, fn _ -> nil end}
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    authorization = "Digest username=\"sipper\", response=\"deadbeef\""

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:sipper@127.0.0.1",
        headers: [{"Authorization", authorization}]
      )

    assert {:ok, response} = Client.await(ref, 2_000)
    assert response.status == 200

    assert {:error, :not_a_success_response} ==
             Client.ack(client, ref, Message.response(response, 486, "Busy"))

    assert {:error, :wrong_cseq} ==
             Client.ack(client, ref, Message.put(response, "CSeq", "99 INVITE"))

    assert {:error, :wrong_from_tag} ==
             Client.ack(client, ref, Message.put(response, "From", "<sip:x@127.0.0.1>;tag=other"))

    assert {:ok, %{ack: ack}} = Client.ack(client, ref, response)
    assert Message.get(ack, "Authorization") == authorization
    assert Message.get(ack, "CSeq") == "1 ACK"

    wait_for_method(peer, "ACK")
  end

  test "2xx ACK uses a fresh z9hG4bK branch and replays the same bytes" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        if request.method == "INVITE" do
          port = Agent.get(agent, & &1)

          Message.response(request, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:#{port}>"}])
          |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
        else
          nil
        end
      end)

    Agent.update(agent, fn _ -> peer.port end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 2_000)
    assert {:ok, %{ack: ack}} = Client.ack(client, ref, response)

    assert {:ok, %{ack: replayed}} = Client.ack(client, ref, response)
    assert Message.encode(replayed) == Message.encode(ack)

    branch = Message.top_via_branch(ack)
    assert String.starts_with?(branch, "z9hG4bK")
    assert branch != Message.top_via_branch(TestLoopbackPeer.requests(peer) |> hd())
    assert length(Message.get_all(ack, "Via")) == 1

    :ok = TestLoopbackPeer.send_message(peer, response)
    Process.sleep(300)

    acks =
      TestLoopbackPeer.requests(peer)
      |> Enum.filter(&(&1.method == "ACK"))

    assert length(acks) == 3
    assert Enum.all?(acks, &(Message.top_via_branch(&1) == branch))
    assert Enum.all?(acks, &(Message.encode(&1) == Message.encode(ack)))
  end

  test "ACK to a SIPS Contact is rejected without a datagram" do
    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [{"Contact", "<sips:600@127.0.0.1:5061>"}])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 1_000)
    assert {:error, :sips_not_supported} = Client.ack(client, ref, response)

    Process.sleep(100)
    refute Enum.any?(TestLoopbackPeer.requests(peer), &(&1.method == "ACK"))
  end

  test "Timer M expiry purges cached fork ACKs" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"}
        ])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
      end)

    Agent.update(agent, fn _ -> peer.port end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, t1: 10)

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 1_000)
    assert {:ok, _} = Client.ack(client, ref, response)
    assert map_size(:sys.get_state(client).acks) == 1

    Process.sleep(1500)
    assert :sys.get_state(client).acks == %{}

    before = TestLoopbackPeer.requests(peer) |> Enum.count(&(&1.method == "ACK"))
    TestLoopbackPeer.send_message(peer, response)
    Process.sleep(100)
    after_count = TestLoopbackPeer.requests(peer) |> Enum.count(&(&1.method == "ACK"))
    assert after_count == before
  end

  test "an oversized ACK send error installs neither dialog nor cache" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", "<sip:600@127.0.0.1:#{Agent.get(agent, & &1)}>"}
        ])
        |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")
      end)

    Agent.update(agent, fn _ -> peer.port end)
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{peer.port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, response} = Client.await(ref, 1_000)

    assert {:error, {:transport_error, _reason}} =
             Client.ack(client, ref, response, body: String.duplicate("a", 66_000))

    state = :sys.get_state(client)
    assert state.routing.ack_keys == %{}
    assert state.acks == %{}
    assert state.dialogs == %{}

    assert {:ok, %{ack: ack}} = Client.ack(client, ref, response)
    assert Message.get(ack, "CSeq") == "1 ACK"
  end

  @spec invite_request() :: Sipper.Message.t()
  test "constant id source still yields a fresh raw-wire ACK Via" do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, id_source: fn -> "constant" end)
    {:ok, ref} = Client.invite(client, "sip:600@127.0.0.1:#{port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, {_ip, _client_port, invite_raw}} = :gen_udp.recv(socket, 0, 1_000)
    invite = Message.parse!(invite_raw, framing: :datagram)
    invite_branch = Message.top_via_branch(invite)

    response =
      Message.response(invite, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:#{port}>"}])
      |> Message.put("To", "<sip:600@127.0.0.1>;tag=fork-b")

    :ok =
      :gen_udp.send(
        socket,
        {127, 0, 0, 1},
        client |> Client.local_port(),
        Message.encode(response)
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 1_000)
    assert {:ok, _} = Client.ack(client, ref, response)

    assert {:ok, {_ip, _port, ack_raw}} = :gen_udp.recv(socket, 0, 1_000)
    assert ack_raw =~ "\r\nVia:"
    ack = Message.parse!(ack_raw, framing: :datagram)
    assert Message.top_via_branch(ack) != invite_branch
    assert String.starts_with?(Message.top_via_branch(ack), "z9hG4bK")
    assert Message.to_tag(ack) == "fork-b"

    second =
      Message.response(invite, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:#{port}>"}])
      |> Message.put("To", "<sip:600@127.0.0.1>;tag=forkb")

    :ok = :gen_udp.send(socket, {127, 0, 0, 1}, Client.local_port(client), Message.encode(second))
    assert {:ok, %{status: 200}} = Client.await(ref, 1_000)
    assert {:ok, _} = Client.ack(client, ref, second)

    assert {:ok, {_ip, _port, second_raw}} = :gen_udp.recv(socket, 0, 1_000)
    second_ack = Message.parse!(second_raw, framing: :datagram)
    assert second_raw =~ "\r\nVia:"
    assert Message.top_via_branch(second_ack) != Message.top_via_branch(ack)
    assert Message.to_tag(second_ack) == "forkb"

    :ok =
      :gen_udp.send(socket, {127, 0, 0, 1}, Client.local_port(client), Message.encode(response))

    assert {:ok, {_ip, _port, replay_raw}} = :gen_udp.recv(socket, 0, 1_000)
    assert replay_raw == ack_raw
  end

  test "a 486 ACK keeps the original INVITE Via on the raw wire" do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    {:ok, ref} = Client.invite(client, "sip:600@127.0.0.1:#{port}", from_uri: "sip:a@127.0.0.1")

    assert {:ok, {_ip, _client_port, invite_raw}} = :gen_udp.recv(socket, 0, 1_000)
    invite = Message.parse!(invite_raw, framing: :datagram)
    branch = Message.top_via_branch(invite)

    busy =
      Message.response(invite, 486, "Busy Here", [])
      |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

    :ok = :gen_udp.send(socket, {127, 0, 0, 1}, Client.local_port(client), Message.encode(busy))
    assert {:ok, %{status: 486}} = Client.await(ref, 1_000)

    assert {:ok, {_ip, _port, ack_raw}} = :gen_udp.recv(socket, 0, 1_000)
    assert ack_raw =~ "\r\nVia:"
    ack = Message.parse!(ack_raw, framing: :datagram)
    assert Message.top_via_branch(ack) == branch
    assert Message.get(ack, "CSeq") == "1 ACK"
  end

  defp wait_for_method(peer, method, attempts \\ 40)

  @spec wait_for_method(Sipper.TestLoopbackPeer.t(), binary(), non_neg_integer()) :: true
  defp wait_for_method(peer, method, attempts) do
    if Enum.any?(TestLoopbackPeer.requests(peer), &(&1.method == method)) do
      true
    else
      if attempts == 0 do
        flunk("timed out waiting for #{method}")
      else
        Process.sleep(25)
        wait_for_method(peer, method, attempts - 1)
      end
    end
  end

  defp invite_request do
    Message.request("INVITE", "sip:600@127.0.0.1:15060")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:5060;rport;branch=z9hG4bK-dialog")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<sip:sipper@127.0.0.1>;tag=local")
    |> Message.add("To", "<sip:600@127.0.0.1:15060>")
    |> Message.add("Call-ID", "dialog-call")
    |> Message.add("CSeq", "1 INVITE")
    |> Message.set_body("")
  end

  @spec success_response(Sipper.Message.t(), [{binary(), binary()}]) :: Sipper.Message.t()
  defp success_response(invite, extra) do
    Message.response(invite, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:15060>"} | extra])
    |> Message.put("To", "<sip:600@127.0.0.1:15060>;tag=remote")
  end
end
