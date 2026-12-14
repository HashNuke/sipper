defmodule Sipper.Protocol.SecureSipRoutingTest do
  use ExUnit.Case, async: false

  alias Sipper.{Error, Message}
  alias Sipper.Test.TLSPeer

  @service "voice.example.test"
  @advertised {"ua.example.test", 5091}

  setup_all do
    dir = Path.join(System.tmp_dir!(), "sipper_route_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    {cert, key, ca} = TLSPeer.generate_cert(dir, @service, @service)
    %{cert: cert, key: key, ca: ca}
  end

  setup ctx do
    owner = self()

    handler = fn req ->
      send(owner, {:wire, req})

      case req.method do
        "INVITE" ->
          response = invite_response(req, ctx[:contact])
          if ctx[:route], do: Message.add(response, "Record-Route", ctx.route), else: response

        "BYE" ->
          Message.response(req, 200, "OK")

        "ACK" ->
          nil
      end
    end

    peer = TLSPeer.start(handler, ctx.cert, ctx.key)
    on_exit(fn -> TLSPeer.stop(peer) end)

    account = [
      aor: "sip:600@voice.example.test",
      transport: :tls,
      next_hop: {{127, 0, 0, 1}, peer.port},
      tls: [trust: {:cacertfile, ctx.ca}]
    ]

    %{peer: peer, account: account}
  end

  @spec invite_response(Message.t(), binary() | :absent | nil) :: Message.t()
  defp invite_response(req, nil) do
    Message.response(req, 486, "Busy Here")
    |> Message.put_first("To", Message.get(req, "To") <> ";tag=busy")
  end

  defp invite_response(req, contact) do
    headers = if contact == :absent, do: [], else: [{"Contact", "<#{contact}>"}]

    Message.response(req, 200, "OK", headers)
    |> Message.put_first("To", Message.get(req, "To") <> ";tag=answered")
    |> Message.set_body("answer", "application/sdp")
  end

  @tag contact: "sips:callee@voice.example.test"
  test "a secure dialog uses TLS Via, the remote Contact and one verified connection", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    assert {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert_receive {:wire, %{method: "ACK"} = ack}, 1500
    assert ack.request_uri == ctx.contact
    assert "SIP/2.0/TLS ua.example.test:5091;branch=" <> _ = Message.get(ack, "Via")
    refute Message.top_via_branch(inv) == Message.top_via_branch(ack)
    assert_receive {:sipper_call, ^call, {:connected, "answered"}}
    assert :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE"} = bye}, 1500
    assert bye.request_uri == ctx.contact
    assert "SIP/2.0/TLS " <> _ = Message.get(bye, "Via")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1500
    assert TLSPeer.connections(ctx.peer) == 1
    assert :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  for {route, loose} <- [
        {"<sip:voice.example.test;lr>", true},
        {"<sip:voice.example.test>", false}
      ] do
    @tag contact: "sips:callee@voice.example.test", route: route, loose: loose
    test "TLS ACK and BYE preserve secure routing through #{route}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      assert {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
      assert_receive {:wire, %{method: "INVITE"}}, 1500
      assert_receive {:wire, %{method: "ACK"} = ack}, 1500
      assert_receive {:sipper_call, ^call, {:connected, "answered"}}
      assert :ok = Sipper.hangup(call)
      assert_receive {:wire, %{method: "BYE"} = bye}, 1500

      for message <- [ack, bye] do
        if ctx.loose do
          assert message.request_uri == ctx.contact
          assert Message.get_all(message, "Route") == ["<sips:voice.example.test;lr>"]
        else
          assert message.request_uri == "sips:voice.example.test"
          assert Message.get_all(message, "Route") == ["<#{ctx.contact}>"]
        end
      end

      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1500
      :ok = Sipper.TestInviteTimers.expire_accepted(ua)
      assert :ok = Sipper.close(ua)
    end
  end

  for contact <- [
        "sip:callee@voice.example.test",
        "sips:callee@voice.example.test;transport=udp",
        :absent
      ] do
    @tag contact: contact
    test "a secure INVITE cannot commit the forbidden Contact #{contact}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      assert {:ok, call} = Sipper.call(ua, "SIPS:601@voice.example.test", offer: "local")
      assert_receive {:wire, %{method: "INVITE"}}, 1500

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %Error{kind: :secure_route_required}},
                       {:unconfirmed, %Error{kind: :secure_route_required}}}},
                     1500

      refute_received {:sipper_call, ^call, {:connected, _}}
      refute_receive {:wire, _}, 100
      assert :ok = Sipper.TestInviteTimers.expire_accepted(ua)
      assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua, 500)
    end
  end

  for scheme <- ["sip", "sips"] do
    @tag scheme: scheme
    test "#{scheme} over TLS preserves Contact policy and transaction ACK", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      uri = "#{ctx.scheme}:601@voice.example.test"
      assert {:ok, call} = Sipper.call(ua, uri, offer: "local")
      assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
      assert inv.request_uri == uri
      assert Message.get(inv, "Contact") == "<#{ctx.scheme}:600@ua.example.test:5091>"
      assert "SIP/2.0/TLS ua.example.test:5091;" <> _ = via = Message.get(inv, "Via")
      assert_receive {:wire, %{method: "ACK"} = ack}, 1500
      assert Message.get(ack, "Via") == via
      assert ack.request_uri == uri
      assert_receive {:sipper_call, ^call, {:ended, {:failed, %{status: 486}}, :final_acked}}
      assert TLSPeer.sni(ctx.peer) == @service
      assert TLSPeer.connections(ctx.peer) == 1
      assert :ok = Sipper.close(ua)
    end
  end

  test "hangup during the initial dial stops setup before INVITE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    true = :erlang.suspend_process(ctx.peer.pid)

    try do
      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 1500)

      Process.sleep(100)
      assert :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ended, :local, :no_request}}, 350
    after
      :erlang.resume_process(ctx.peer.pid)
    end

    refute_receive {:wire, _}, 200
    assert :ok = Sipper.close(ua)
  end

  test "a second setup timeout is independent of a stalled TLS dial", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    true = :erlang.suspend_process(ctx.peer.pid)

    try do
      {:ok, first} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 1200)

      Process.sleep(100)

      {:ok, second} =
        Sipper.call(ua, "sips:602@voice.example.test", offer: "local", setup_timeout: 70)

      assert_receive {:sipper_call, ^second, {:ended, :setup_timeout, :no_request}}, 350
      assert_receive {:sipper_call, ^first, {:ended, :setup_timeout, :no_request}}, 1500
    after
      :erlang.resume_process(ctx.peer.pid)
    end

    refute_receive {:wire, _}, 200
    assert :ok = Sipper.close(ua)
  end

  test "the setup deadline bounds the TLS handshake before INVITE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    true = :erlang.suspend_process(ctx.peer.pid)

    try do
      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 70)

      Process.sleep(250)
      assert_received {:sipper_call, ^call, {:ended, :setup_timeout, :no_request}}
    after
      :erlang.resume_process(ctx.peer.pid)
    end

    refute_receive {:wire, _}, 200
    assert :ok = Sipper.close(ua)
  end

  for {param, kind} <- [
        {"transport=udp", :secure_route_required},
        {"transport=tcp;Transport=udp", :invalid_target},
        {"maddr=voice.example.test", :invalid_target}
      ] do
    @tag param: param, kind: kind
    test "validate the TLS proxy before applying the socket pin for #{param}", ctx do
      account = Keyword.put(ctx.account, :outbound_proxy, "sips:voice.example.test;#{ctx.param}")
      {:ok, ua} = Sipper.start_link(account: account, advertised: @advertised)

      assert {:error, %Error{kind: kind, stage: :admit}} =
               Sipper.call(ua, "sips:601@voice.example.test", offer: "local")

      assert kind == ctx.kind
      assert :ok = Sipper.close(ua)
      assert TLSPeer.connections(ctx.peer) == 0
    end
  end

  for param <- ["transport=tcp;Transport=udp", "maddr=voice.example.test", "x=1;X=2"] do
    @tag param: param
    test "reject ambiguous direct TLS call destination #{param}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

      assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
               Sipper.call(ua, "sips:601@voice.example.test;#{ctx.param}", offer: "local")

      assert :ok = Sipper.close(ua)
      assert TLSPeer.connections(ctx.peer) == 0
    end
  end

  test "TLS call admission requires an advertised Contact", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account)

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.call(ua, "sips:601@voice.example.test", offer: "local")

    assert :ok = Sipper.close(ua)
    assert TLSPeer.connections(ctx.peer) == 0
  end

  test "TLS call admission refuses invalid secure targets before a pinned hop", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

    for {target, kind} <- [
          {"sips:601@voice.example.test;transport=udp", :secure_route_required},
          {"sips:601@127.0.0.1", :secure_route_required},
          {"sips:601@voice.example.test;transport=tls", :invalid_target},
          {"sips:601@voice.example.test?x=y", :invalid_target}
        ] do
      assert {:error, %Error{kind: ^kind, stage: :admit}} =
               Sipper.call(ua, target, offer: "local")
    end

    assert :ok = Sipper.close(ua)
    assert TLSPeer.connections(ctx.peer) == 0
  end

  test "a TLS call reports the identity failure before INVITE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    assert {:ok, call} = Sipper.call(ua, "sips:601@other.example.test", offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{kind: :tls_identity, stage: :route}}, :no_request}},
                   2000

    assert TLSPeer.bytes_received(ctx.peer) == 0
    assert :ok = Sipper.close(ua)
  end
end
