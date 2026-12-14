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
          Message.response(req, 486, "Busy Here")
          |> Message.put_first("To", Message.get(req, "To") <> ";tag=busy")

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
