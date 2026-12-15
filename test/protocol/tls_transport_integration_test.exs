defmodule Sipper.Protocol.TLSTransportIntegrationTest do
  use ExUnit.Case, async: false

  alias Sipper.{Account, Endpoint, Error, Message}
  alias Sipper.Test.TLSPeer

  setup_all do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_peer_#{System.unique_integer([:positive])}")
    {cert, key, ca} = TLSPeer.generate_cert(dir, "voice.example.test", "voice.example.test")
    ca_key = Path.join(dir, "ca.key")

    {bad_cert, bad_key, _bad_ca} =
      TLSPeer.generate_cert(Path.join(dir, "bad"), "other.example.test", "other.example.test",
        ca_cert: ca,
        ca_key: ca_key
      )

    {good_cert, good_key, _good_ca} =
      TLSPeer.generate_cert(Path.join(dir, "good"), "good.example.test", "good.example.test",
        ca_cert: ca,
        ca_key: ca_key
      )

    {slow_cert, slow_key, _slow_ca} =
      TLSPeer.generate_cert(Path.join(dir, "slow"), "slow.example.test", "slow.example.test",
        ca_cert: ca,
        ca_key: ca_key
      )

    {fast_cert, fast_key, _fast_ca} =
      TLSPeer.generate_cert(Path.join(dir, "fast"), "fast.example.test", "fast.example.test",
        ca_cert: ca,
        ca_key: ca_key
      )

    {client_a_cert, client_a_key, client_a_ca} =
      TLSPeer.generate_cert(
        Path.join(dir, "client_a"),
        "client-a.example.test",
        "client-a.example.test",
        extended_key_usage: "clientAuth"
      )

    {client_b_cert, client_b_key, _client_b_ca} =
      TLSPeer.generate_cert(
        Path.join(dir, "client_b"),
        "client-b.example.test",
        "client-b.example.test",
        extended_key_usage: "clientAuth"
      )

    wrong_dir = Path.join(dir, "wrong")

    {wrong_cert, wrong_key, wrong_ca} =
      TLSPeer.generate_cert(wrong_dir, "wrong.example.test", "wrong.example.test")

    other_dir = Path.join(dir, "other")

    {_other_cert, _other_key, other_ca} =
      TLSPeer.generate_cert(other_dir, "other.example.test", "other.example.test")

    on_exit(fn -> File.rm_rf!(dir) end)

    %{
      cert: cert,
      key: key,
      ca: ca,
      wrong_cert: wrong_cert,
      wrong_key: wrong_key,
      wrong_ca: wrong_ca,
      other_ca: other_ca,
      bad_cert: bad_cert,
      bad_key: bad_key,
      good_cert: good_cert,
      good_key: good_key,
      slow_cert: slow_cert,
      slow_key: slow_key,
      fast_cert: fast_cert,
      fast_key: fast_key,
      client_a_cert: client_a_cert,
      client_a_key: client_a_key,
      client_a_ca: client_a_ca,
      client_b_cert: client_b_cert,
      client_b_key: client_b_key
    }
  end

  test "two OPTIONS exchanges run over one verified TLS session", %{cert: cert, key: key, ca: ca} do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe1} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe1, {:ok, 200}}, 3_000

    assert {:ok, probe2} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe2, {:ok, 200}}, 3_000

    assert [%Message{method: "OPTIONS"}, %Message{method: "OPTIONS"}] = TLSPeer.requests(peer)
    assert TLSPeer.bytes_received(peer) > 0
    assert TLSPeer.protocol(peer) == :"tlsv1.3"
    assert TLSPeer.sni(peer) == "voice.example.test"
  end

  for mode <- ["cancel", "call"] do
    @tag openssl_dialog: mode
    test "independent TLS peer validates managed #{mode} signaling", ctx do
      {peer, port} =
        start_python_peer(ctx.cert, ctx.key, ["1", "3", "prime256v1", ctx.openssl_dialog])

      {:ok, ua} =
        Sipper.start_link(
          account: tls_account(%{port: port}, ctx.ca),
          advertised: {"ua.example.test", 5091}
        )

      {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")

      methods =
        if ctx.openssl_dialog == "cancel" do
          assert_receive {:sipper_call, ^call, {:progress, "py-peer", 180}}, 2000
          assert :ok = Sipper.hangup(call)
          assert_receive {:sipper_call, ^call, {:ended, :local, :cancelled}}, 2000
          ["INVITE", "CANCEL", "ACK"]
        else
          assert_receive {:sipper_call, ^call,
                          {:answer, "py-peer", _, :final, {"application/sdp", "answer"}}},
                         2000

          assert_receive {:sipper_call, ^call, {:connected, "py-peer"}}
          assert :ok = Sipper.hangup(call)
          assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
          :ok = Sipper.TestInviteTimers.expire_accepted(ua)
          ["INVITE", "ACK", "BYE"]
        end

      output = collect_peer_output(peer, "")
      assert output =~ "SNI voice.example.test"
      assert output =~ "PROTOCOL TLSv1.3"
      assert output =~ "CONNECTIONS 1"

      assert for(
               ["METHOD", method] <-
                 Regex.scan(~r/^(METHOD) (\w+)$/m, output, capture: :all_but_first),
               do: method
             ) == methods

      assert :ok = Sipper.close(ua)
    end
  end

  test "an independent Python/OpenSSL TLS peer negotiates TLS 1.3", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    {python, port} = start_python_peer(cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(%{port: port}, ca))

    assert {:ok, probe1} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe1, {:ok, 200}}, 3_000

    assert {:ok, probe2} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe2, {:ok, 200}}, 3_000

    output = collect_peer_output(python, "")
    assert output =~ "PROTOCOL TLSv1.3"
    assert output =~ "EARLY 0"
    assert output =~ "REQUESTS 2"
  end

  test "a verified TLS connection is bound to the service name" do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_bind_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)

    {cert, key, ca} =
      TLSPeer.generate_cert(dir, "voice.example.test", [
        "voice.example.test",
        "other.example.test"
      ])

    {python, port} = start_python_peer(cert, key, ["2", "1", "prime256v1"])
    account = tls_account(%{port: port}, ca)
    {:ok, ua} = Sipper.start_link(account: account)

    for service <- ["voice.example.test", "other.example.test"] do
      {:ok, ref} = Sipper.options(ua, "sips:600@" <> service)
      assert_receive {:sipper_options, ^ref, {:ok, 200}}, 3_000
    end

    output = collect_peer_output(python, "")
    assert output =~ "CONNECTIONS 2"

    assert Regex.scan(~r/SNI (\S+)/, output, capture: :all_but_first) ==
             [["voice.example.test"], ["other.example.test"]]

    assert length(Regex.scan(~r/PROTOCOL TLSv1\.3/, output)) == 2
    assert :ok = Sipper.close(ua)
  end

  test "a caller cannot replace the TLS service with an override or a numeric name", %{
    ca: ca
  } do
    account = tls_account(%{port: 5061}, ca)
    override = Keyword.put(account, :tls_reference, "other.example.test")
    assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(account: override)
    {:ok, ua} = Sipper.start_link(account: account)

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.options(ua, "sips:600@voice.example.test",
               tls_reference: "other.example.test"
             )

    for host <- ["127.0.0.1", "[::1]", "127.0.0.1.", "bad..example.test", "*.example.test"] do
      assert {:error, %Error{kind: :secure_route_required}} =
               Sipper.options(ua, "sips:600@" <> host)
    end

    assert :ok = Sipper.close(ua)
  end

  test "a proxy supplies the reference identity for a fixed TLS hop", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    account = tls_account(peer, ca)

    {:ok, ua} =
      Sipper.start_link(account: Keyword.put(account, :outbound_proxy, "sips:voice.example.test"))

    {:ok, probe} = Sipper.options(ua, "sips:600@other.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert TLSPeer.sni(peer) == "voice.example.test"
    assert [%Message{request_uri: "sips:600@other.example.test"}] = TLSPeer.requests(peer)
    assert :ok = Sipper.close(ua)
  end

  test "raw endpoint separates two explicit references at one TLS socket address" do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_bind_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(dir) end)

    {cert, key, ca} =
      TLSPeer.generate_cert(dir, "voice.example.test", [
        "voice.example.test",
        "other.example.test"
      ])

    {python, port} = start_python_peer(cert, key, ["2", "1"])
    {:ok, endpoint} = Sipper.Endpoint.start_link(transport: :tls, tls: [cacertfile: ca])

    {:ok, ref1} =
      Sipper.Endpoint.request(endpoint, "OPTIONS", "sips:600@voice.example.test",
        destination: {{127, 0, 0, 1}, port},
        tls_reference: "voice.example.test"
      )

    assert_receive {:sipper, ^ref1, {:response, %{status: 200}}}, 3_000

    {:ok, ref2} =
      Sipper.Endpoint.request(endpoint, "OPTIONS", "sips:600@other.example.test",
        destination: {{127, 0, 0, 1}, port},
        tls_reference: "other.example.test"
      )

    assert_receive {:sipper, ^ref2, {:response, %{status: 200}}}, 3_000

    output = collect_peer_output(python, "")
    assert output =~ "CONNECTIONS 2"
    assert length(Regex.scan(~r/PROTOCOL TLSv1\.3/, output)) == 2
  end

  test "a TLS 1.2-only peer is refused before any SIP bytes", %{cert: cert, key: key, ca: ca} do
    peer =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key,
        versions: [:"tlsv1.2"]
      )

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3_000

    Process.sleep(100)
    assert TLSPeer.handshake_failures(peer) == 1
    assert TLSPeer.bytes_received(peer) == 0
  end

  test "a failed handshake leaves the account alive for a later good probe", %{
    bad_cert: bad_cert,
    bad_key: bad_key,
    cert: good_cert,
    key: good_key,
    ca: ca
  } do
    {:ok, mode} = Agent.start_link(fn -> :bad end)
    bad = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, bad_cert, bad_key)

    good =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, good_cert, good_key)

    resolver =
      target_resolver(mode, %{
        bad: {"bad.edge.test", bad.port},
        good: {"good.edge.test", good.port}
      })

    account = [
      aor: "sips:600@voice.example.test",
      routing: :rfc3263,
      tls: [trust: {:cacertfile, ca}]
    ]

    {:ok, ua} = Account.start_link([account: account, observer: self()], resolver)

    assert {:ok, bad_probe} = Sipper.options(ua, "sips:600@voice.example.test", timeout_ms: 2_000)
    correlation = Sipper.Probe.correlation(bad_probe)
    assert_receive {:route, ^correlation, :tls, 1}, 3_000
    refute_receive {:route, ^correlation, :tls, 2}, 200
    assert_receive {:sipper_options, ^bad_probe, {:error, %Error{kind: :tls_identity}}}, 3_000
    assert Process.alive?(ua)

    Agent.update(mode, fn _ -> :good end)

    assert {:ok, good_probe} =
             Sipper.options(ua, "sips:600@voice.example.test", timeout_ms: 2_000)

    assert_receive {:sipper_options, ^good_probe, {:ok, 200}}, 3_000
    assert TLSPeer.sni(good) == "voice.example.test"
    assert :ok = Sipper.close(ua)
    Agent.stop(mode)
  end

  @tag :proxy_policy
  test "TLS discovers a SIP proxy through secure SRV while preserving the logical target", ctx do
    parent = self()

    peer =
      TLSPeer.start(
        fn request ->
          send(parent, {:proxied, request})
          Message.response(request, 486, "Busy Here")
        end,
        ctx.cert,
        ctx.key
      )

    on_exit(fn -> TLSPeer.stop(peer) end)

    resolver =
      sips_resolver(%{
        {"_sips._tcp.voice.example.test", :srv} => [srv(0, peer.port, "edge.test")],
        {"edge.test", :a} => [a_record()]
      })

    account =
      Keyword.put(discovery_tls_account(ctx.ca), :outbound_proxy, "sip:voice.example.test")

    {:ok, ua} =
      Account.start_link([account: account, advertised: {"ua.example.test", 5091}], resolver)

    target = "sips:601@good.example.test"
    assert {:ok, call} = Sipper.call(ua, target, offer: "local")
    assert_receive {:proxied, %{method: "INVITE", request_uri: ^target}}, 1500
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 1000
    assert TLSPeer.sni(peer) == "voice.example.test"
    :ok = Sipper.close(ua)
  end

  test "a handshake refusal stops after target one and later recovers", %{
    cert: cert,
    key: key,
    good_cert: good_cert,
    good_key: good_key,
    ca: ca
  } do
    bad =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key,
        versions: [:"tlsv1.2"]
      )

    good =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, good_cert, good_key)

    resolver =
      sips_resolver(%{
        {"_sips._tcp.voice.example.test", :srv} => [
          srv(0, bad.port, "bad.edge.test"),
          srv(10, good.port, "verified.edge.test")
        ],
        {"bad.edge.test", :a} => [a_record()],
        {"verified.edge.test", :a} => [a_record()],
        {"_sips._tcp.good.example.test", :srv} => [srv(0, good.port, "good.edge.test")],
        {"good.edge.test", :a} => [a_record()]
      })

    {:ok, ua} =
      Account.start_link([account: discovery_tls_account(ca), observer: self()], resolver)

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    correlation = Sipper.Probe.correlation(probe)
    assert_receive {:route, ^correlation, :tls, 1}, 3_000
    refute_receive {:route, ^correlation, :tls, 2}, 200
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3_000
    assert TLSPeer.bytes_received(bad) == 0
    assert TLSPeer.connections(good) == 0

    assert {:ok, good_probe} = Sipper.options(ua, "sips:600@good.example.test")
    assert_receive {:sipper_options, ^good_probe, {:ok, 200}}, 3_000
    assert :ok = Sipper.close(ua)
  end

  test "a redirect to a plaintext Contact is not followed", %{cert: cert, key: key, ca: ca} do
    plaintext =
      Sipper.TestLoopbackPeer.start(fn request -> Message.response(request, 200, "OK") end)

    peer =
      TLSPeer.start(
        fn request ->
          Message.response(request, 302, "Moved Temporarily", [
            {"Contact", "<sip:600@127.0.0.1:#{plaintext.port}>"}
          ])
        end,
        cert,
        key
      )

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))
    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")

    correlation = Sipper.Probe.correlation(probe)

    assert_receive {:sipper_options, ^probe,
                    {:error,
                     %Error{
                       kind: :secure_route_required,
                       stage: :route,
                       status: 302,
                       correlation: ^correlation
                     }}},
                   3_000

    refute_receive {:sipper_options, ^probe, _duplicate}, 50
    assert Sipper.TestLoopbackPeer.requests(plaintext) == []
    assert [%Message{method: "OPTIONS"}] = TLSPeer.requests(peer)
    assert :ok = Sipper.close(ua)
  end

  test "redirects classify the original scheme and all Contacts without replay", fixture do
    secure = "<sips:callee@voice.example.test;transport=tcp>"
    plain = ~s("Desk, A" <sip:one,two@voice.example.test>)
    forced_udp = "<sips:callee@voice.example.test;transport=udp>"

    for {scheme, headers, kind, stage} <- [
          {"sips", [{"Contact", secure}], :sip_final, :options},
          {"sips", [{"Contact", plain <> ", " <> secure}], :sip_final, :options},
          {"sips", [{"Contact", "<sip:a@voice.example.test>"}, {"m", secure}], :sip_final,
           :options},
          {"sips", [], :sip_final, :options},
          {"sip", [{"Contact", plain}], :sip_final, :options},
          {"SIPS", [{"Contact", plain <> ", " <> forced_udp}], :secure_route_required, :route}
        ] do
      peer =
        TLSPeer.start(
          fn request -> Message.response(request, 301, "Moved", headers) end,
          fixture.cert,
          fixture.key
        )

      {:ok, ua} = Sipper.start_link(account: tls_account(peer, fixture.ca))
      assert {:ok, probe} = Sipper.options(ua, scheme <> ":600@voice.example.test")

      assert_receive {:sipper_options, ^probe,
                      {:error, %Error{kind: ^kind, stage: ^stage, status: 301}}},
                     3_000

      assert [%Message{method: "OPTIONS"}] = TLSPeer.requests(peer)
      assert :ok = Sipper.close(ua)
      TLSPeer.stop(peer)
    end
  end

  test "a handshake failure error is redacted", %{
    wrong_cert: wrong_cert,
    wrong_key: wrong_key,
    wrong_ca: wrong_ca
  } do
    peer =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, wrong_cert, wrong_key)

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, wrong_ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, error}}, 3_000
    text = inspect(error, limit: :infinity, printable_limit: :infinity)
    refute text =~ "BEGIN"
    refute text =~ "PRIVATE KEY"
    refute text =~ "password"
  end

  test "an identity mismatch fails the handshake with zero SIP bytes", %{
    wrong_cert: wrong_cert,
    wrong_key: wrong_key,
    wrong_ca: wrong_ca
  } do
    peer =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, wrong_cert, wrong_key)

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, wrong_ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_identity}}}, 3_000

    Process.sleep(100)
    assert TLSPeer.handshake_failures(peer) == 1
    assert TLSPeer.bytes_received(peer) == 0
  end

  test "an untrusted chain fails before any SIP bytes", %{
    cert: cert,
    key: key,
    other_ca: other_ca
  } do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, other_ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3_000

    Process.sleep(100)
    assert TLSPeer.handshake_failures(peer) == 1
    assert TLSPeer.bytes_received(peer) == 0
  end

  test "a public TLS profile rejects passthrough options" do
    for tls <- [
          [trust: {:cacerts, []}],
          [min_version: :tlsv1_2],
          [verify: :verify_none],
          [trust: :system, unknown: true]
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(
                 account: [
                   aor: "sips:600@voice.example.test",
                   transport: :tls,
                   tls: tls
                 ]
               )
    end
  end

  test "SIPS with explicit TCP uses TLS over TCP", %{cert: cert, key: key, ca: ca} do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe} =
             Sipper.options(ua, "sips:600@voice.example.test;transport=tcp")

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert TLSPeer.protocol(peer) == :"tlsv1.3"
    assert :ok = Sipper.close(ua)
  end

  test "a TLS TCP connect failure is transport at options", %{ca: ca} do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)
    :gen_tcp.close(listener)

    {:ok, ua} = Sipper.start_link(account: tls_account(%{port: port}, ca))
    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :transport, stage: :options}}},
                   3_000

    assert :ok = Sipper.close(ua)
  end

  test "TLS never repeats OPTIONS on Timer E while the verified peer is silent", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    peer = TLSPeer.start(fn _request -> nil end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))
    {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test", timeout_ms: 1100)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :options_deadline}}}, 2_500
    assert length(TLSPeer.requests(peer)) == 1
    assert :ok = Sipper.close(ua)
  end

  test "a close after ClientHello is a terminal handshake failure", %{ca: ca} do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)
    {:ok, ua} = Sipper.start_link(account: tls_account(%{port: port}, ca))
    {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    {:ok, socket} = :gen_tcp.accept(listener, 1500)
    assert {:ok, <<22, _rest::binary>>} = :gen_tcp.recv(socket, 0, 1500)
    :gen_tcp.close(socket)
    :gen_tcp.close(listener)

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :tls_handshake, stage: :route}}},
                   1500

    assert :ok = Sipper.close(ua)
  end

  test "a closed TLS socket is removed from both connection indexes", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))
    {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2000
    endpoint = :sys.get_state(ua).endpoint
    TLSPeer.stop(peer)

    assert Enum.any?(1..100, fn _ ->
             Process.sleep(10)
             state = :sys.get_state(endpoint)
             state.conns == %{} and MapSet.size(state.tls_sockets) == 0
           end)

    assert :ok = Sipper.close(ua)
  end

  test "a dead probe owner cannot send after a paused TLS handshake", fixture do
    {ua, listener} = paused_handshake(fixture)
    test = self()

    {owner, monitor} =
      spawn_monitor(fn ->
        {:ok, _probe} = Sipper.options(ua, "sips:600@voice.example.test")
        send(test, :admitted)

        receive do
          :finish -> :ok
        end
      end)

    assert_receive :admitted, 1_000
    {:ok, incoming} = :ssl.transport_accept(listener, 1500)
    send(owner, :finish)
    assert_receive {:DOWN, ^monitor, :process, ^owner, :normal}, 1000

    case :ssl.handshake(incoming, 1500) do
      {:ok, socket} ->
        wrote? = match?({:ok, _}, :ssl.recv(socket, 0, 300))
        :ssl.close(socket)
        refute wrote?

      {:error, reason} ->
        assert reason in [:closed, :econnreset] or
                 match?({:tls_alert, {:user_canceled, _}}, reason) or
                 match?({:tls_alert, {:close_notify, _}}, reason)
    end

    assert :ok = Sipper.close(ua)
    :ssl.close(listener)
  end

  test "close completes while a TLS handshake is paused", fixture do
    {ua, listener} = paused_handshake(fixture)
    {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    {:ok, incoming} = :ssl.transport_accept(listener, 1500)
    assert :ok = Sipper.close(ua, 500)
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :closing}}}
    refute_received {:sipper_options, ^probe, _}
    :ssl.close(incoming)
    :ssl.close(listener)
  end

  test "a paused handshake does not outlive the operation deadline", fixture do
    {ua, listener} = paused_handshake(fixture)
    {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test", timeout_ms: 200)
    {:ok, incoming} = :ssl.transport_accept(listener, 1500)
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :options_deadline}}}, 1000
    assert :ok = Sipper.close(ua, 500)
    :ssl.close(incoming)
    :ssl.close(listener)
  end

  test "two accounts at one SNI and socket have independent handshakes", %{
    cert: cert,
    key: key,
    ca: ca,
    other_ca: other_ca,
    client_a_cert: client_a_cert,
    client_a_key: client_a_key,
    client_b_cert: client_b_cert,
    client_b_key: client_b_key
  } do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)

    base = [
      aor: "sips:600@voice.example.test",
      transport: :tls,
      next_hop: {{127, 0, 0, 1}, peer.port}
    ]

    account_a =
      base ++
        [
          tls: [
            trust: {:cacertfile, ca},
            client_identity: {:pem_files, client_a_cert, client_a_key}
          ]
        ]

    account_b =
      base ++
        [
          tls: [
            trust: {:cacertfile, ca},
            client_identity: {:pem_files, client_b_cert, client_b_key}
          ]
        ]

    account_c = [
      aor: "sips:600@voice.example.test",
      transport: :tls,
      tls: [trust: {:cacertfile, other_ca}],
      next_hop: {{127, 0, 0, 1}, peer.port}
    ]

    {:ok, ua_a} = Sipper.start_link(account: account_a)
    {:ok, ua_b} = Sipper.start_link(account: account_b)

    assert {:ok, probe_a} = Sipper.options(ua_a, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe_a, {:ok, 200}}, 3_000
    assert :ok = Sipper.close(ua_a)

    assert {:ok, probe_b} = Sipper.options(ua_b, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe_b, {:ok, 200}}, 3_000
    pool_b = :sys.get_state(:sys.get_state(ua_b).endpoint).tls_pool_id
    assert :ok = Sipper.close(ua_b)

    {:ok, ua_c} = Sipper.start_link(account: account_c)

    assert {:ok, probe_c} = Sipper.options(ua_c, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe_c, {:error, %Error{kind: kind}}}, 7_000
    assert kind in [:tls_handshake, :tls_identity]

    assert TLSPeer.connections(peer) == 2
    assert TLSPeer.handshake_failures(peer) == 1
    assert length(TLSPeer.requests(peer)) == 2
    assert pool_b != :sys.get_state(:sys.get_state(ua_c).endpoint).tls_pool_id
    assert :ok = Sipper.close(ua_c)
  end

  test "a stale ssl_closed preserves a replacement connection", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    owner = self()

    peer =
      TLSPeer.start(
        fn request ->
          send(owner, {:received, self()})

          receive do
            :reply -> Message.response(request, 200, "OK")
          after
            3000 -> nil
          end
        end,
        cert,
        key,
        close_after: true
      )

    {:ok, endpoint} = Endpoint.start_link(transport: :tls, tls: [cacertfile: ca])
    opts = [destination: {{127, 0, 0, 1}, peer.port}, tls_reference: "voice.example.test"]

    {:ok, ref1} = Endpoint.request(endpoint, "OPTIONS", "sips:600@voice.example.test", opts)
    assert_receive {:received, peer_pid}, 3000
    {key, old_socket} = endpoint_connection(endpoint)
    send(peer_pid, :reply)
    assert_receive {:sipper, ^ref1, {:response, %{status: 200}}}, 3_000
    wait_until(fn -> map_size(:sys.get_state(endpoint).conns) == 0 end)

    {:ok, ref2} = Endpoint.request(endpoint, "OPTIONS", "sips:600@voice.example.test", opts)
    assert_receive {:received, ^peer_pid}, 3000
    send(peer_pid, :reply)
    assert_receive {:sipper, ^ref2, {:response, %{status: 200}}}, 3_000
    new_socket = Map.fetch!(:sys.get_state(endpoint).conns, key)

    send(endpoint, {:ssl_closed, old_socket})
    assert Map.fetch!(:sys.get_state(endpoint).conns, key) == new_socket
    assert :ok = GenServer.stop(endpoint)
  end

  test "concurrent service responses stay on the transaction connection", ctx do
    owner = self()

    slow =
      TLSPeer.start(
        fn request ->
          send(owner, {:waiting, self(), request})

          receive do
            :finish -> Message.response(request, 200, "OK")
          after
            4000 -> nil
          end
        end,
        ctx.slow_cert,
        ctx.slow_key
      )

    on_exit(fn -> TLSPeer.stop(slow) end)

    fast =
      TLSPeer.start(
        fn req ->
          send(owner, {:ready, self()})

          receive do
            {:first, other} -> Message.response(other, 486, "Busy Here")
            :control -> Message.response(req, 200, "OK")
          after
            4000 -> nil
          end
        end,
        ctx.fast_cert,
        ctx.fast_key
      )

    on_exit(fn -> TLSPeer.stop(fast) end)

    resolver =
      sips_resolver(%{
        {"_sips._tcp.slow.example.test", :srv} => [srv(0, slow.port, "slow.edge.test")],
        {"slow.edge.test", :a} => [a_record()],
        {"_sips._tcp.fast.example.test", :srv} => [srv(0, fast.port, "fast.edge.test")],
        {"fast.edge.test", :a} => [a_record()]
      })

    {:ok, ua} = Account.start_link([account: discovery_tls_account(ctx.ca)], resolver)
    assert {:ok, first} = Sipper.options(ua, "sips:600@slow.example.test")
    assert_receive {:waiting, slow_pid, request}, 2000
    assert {:ok, _second} = Sipper.options(ua, "sips:600@fast.example.test")
    assert_receive {:ready, fast_pid}, 2000
    send(fast_pid, {:first, request})
    assert {:ok, control} = Sipper.options(ua, "sips:601@fast.example.test")
    assert_receive {:ready, ^fast_pid}, 2000
    send(fast_pid, :control)
    assert_receive {:sipper_options, ^control, {:ok, 200}}, 2000
    send(slow_pid, :finish)
    assert_receive {:sipper_options, ^first, result}, 2000
    assert result == {:ok, 200}
    assert :ok = Sipper.close(ua)
  end

  test "cancelling one owner leaves another probe running", %{
    slow_cert: slow_cert,
    slow_key: slow_key,
    fast_cert: fast_cert,
    fast_key: fast_key,
    ca: ca
  } do
    slow = TLSPeer.start(fn _request -> nil end, slow_cert, slow_key)

    fast =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, fast_cert, fast_key)

    resolver =
      sips_resolver(%{
        {"_sips._tcp.slow.example.test", :srv} => [srv(0, slow.port, "slow.edge.test")],
        {"slow.edge.test", :a} => [a_record()],
        {"_sips._tcp.fast.example.test", :srv} => [srv(0, fast.port, "fast.edge.test")],
        {"fast.edge.test", :a} => [a_record()]
      })

    {:ok, ua} =
      Account.start_link([account: discovery_tls_account(ca), observer: self()], resolver)

    parent = self()

    slow_owner =
      spawn(fn ->
        {:ok, probe} = Sipper.options(ua, "sips:600@slow.example.test")
        send(parent, {:slow_probe, probe})

        receive do
          {:sipper_options, ^probe, result} -> send(parent, {:slow_result, result})
        after
          10_000 -> :ok
        end
      end)

    assert_receive {:slow_probe, slow_probe}, 3_000
    slow_correlation = Sipper.Probe.correlation(slow_probe)
    assert_receive {:route, ^slow_correlation, :tls, 1}, 3_000

    fast_owner =
      spawn(fn ->
        {:ok, probe} = Sipper.options(ua, "sips:600@fast.example.test")
        send(parent, {:fast_probe, probe})

        receive do
          {:sipper_options, ^probe, result} -> send(parent, {:fast_result, result})
        after
          10_000 -> :ok
        end
      end)

    assert_receive {:fast_probe, _fast_probe}, 3_000
    Process.exit(slow_owner, :kill)
    assert_receive {:fast_result, {:ok, 200}}, 3_000
    refute_receive {:slow_result, _}, 100
    assert Process.alive?(ua)
    assert :ok = Sipper.close(ua)
    assert is_pid(fast_owner)
  end

  @spec paused_handshake(%{cert: binary(), key: binary(), ca: binary()}) ::
          {pid(), :ssl.sslsocket()}
  defp paused_handshake(%{cert: cert, key: key, ca: ca}) do
    {:ok, listener} =
      :ssl.listen(0, [
        :binary,
        active: false,
        ip: {127, 0, 0, 1},
        certfile: cert,
        keyfile: key,
        versions: [:"tlsv1.3"]
      ])

    {:ok, {_, port}} = :ssl.sockname(listener)
    {:ok, ua} = Sipper.start_link(account: tls_account(%{port: port}, ca))
    {ua, listener}
  end

  @tag :invite_dial
  test "TLS loss before the queued INVITE write advances before the close notification", ctx do
    owner = self()

    first =
      TLSPeer.start(
        fn req ->
          send(owner, {:primary, req})
          nil
        end,
        ctx.cert,
        ctx.key
      )

    backup =
      TLSPeer.start(
        fn req ->
          send(owner, {:backup, req})

          if req.method == "INVITE",
            do:
              Message.response(req, 486, "Busy")
              |> Message.put_first("To", Message.get(req, "To") <> ";tag=busy")
        end,
        ctx.cert,
        ctx.key
      )

    on_exit(fn ->
      TLSPeer.stop(first)
      TLSPeer.stop(backup)
    end)

    resolver =
      sips_resolver(%{
        {"_sips._tcp.voice.example.test", :srv} => [
          srv(0, first.port, "first.test"),
          srv(1, backup.port, "second.test")
        ],
        {"first.test", :a} => [a_record()],
        {"second.test", :a} => [a_record()]
      })

    {:ok, ua} =
      Account.start_link(
        [account: discovery_tls_account(ctx.ca), advertised: {"ua.example.test", 5091}],
        resolver
      )

    endpoint = :sys.get_state(ua).endpoint
    :sys.suspend(endpoint)

    {:ok, call} =
      Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 5000)

    wait_until(fn ->
      {:messages, msgs} = Process.info(endpoint, :messages)
      Enum.any?(msgs, &match?({:"$gen_cast", {:prepare_invite, _, _, _, _}}, &1))
    end)

    :erlang.suspend_process(call.flow)
    :sys.resume(endpoint)
    wait_until(fn -> map_size(:sys.get_state(endpoint).conns) == 1 end)
    {_, socket} = endpoint_connection(endpoint)
    :sys.suspend(endpoint)
    :erlang.resume_process(call.flow)

    try do
      wait_until(fn ->
        {:messages, msgs} = Process.info(endpoint, :messages)
        Enum.any?(msgs, &match?({:"$gen_cast", {:queue_invite, _, _, _, _}}, &1))
      end)

      :ok = :ssl.close(socket)
      assert {:error, _} = :ssl.sockname(socket)
      send(endpoint, {:ssl_closed, socket})
    after
      :sys.resume(endpoint)
    end

    assert_receive {:backup, %{method: "INVITE"}}, 1500
    assert_receive {:backup, %{method: "ACK"}}, 500
    assert_receive {:sipper_call, ^call, {:ended, _, :final_acked}}, 500
    refute_received {:primary, _}
    :ok = Sipper.close(ua)
  end

  @tag :invite_dial
  test "a refused TLS dial advances the INVITE to the next verified SRV address", ctx do
    {:ok, closed} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(closed)
    parent = self()

    peer =
      TLSPeer.start(
        fn request ->
          send(parent, {:backup, request})

          if request.method == "INVITE" do
            Message.response(request, 486, "Busy")
            |> Message.put_first("To", Message.get(request, "To") <> ";tag=busy")
          end
        end,
        ctx.cert,
        ctx.key
      )

    on_exit(fn -> TLSPeer.stop(peer) end)
    :gen_tcp.close(closed)

    resolver =
      sips_resolver(%{
        {"_sips._tcp.voice.example.test", :srv} => [
          srv(0, port, "first.test"),
          srv(1, peer.port, "second.test")
        ],
        {"first.test", :a} => [a_record()],
        {"second.test", :a} => [a_record()]
      })

    {:ok, ua} =
      Account.start_link(
        [account: discovery_tls_account(ctx.ca), advertised: {"ua.example.test", 5091}],
        resolver
      )

    target = "sips:601@voice.example.test"
    {:ok, call} = Sipper.call(ua, target, offer: "local", setup_timeout: 2000)
    assert_receive {:backup, %{method: "INVITE", request_uri: ^target, body: "local"} = inv}, 1500
    assert_receive {:backup, %{method: "ACK"} = ack}, 500
    assert Message.top_via_branch(inv) == Message.top_via_branch(ack)
    assert_receive {:sipper_call, ^call, {:ended, _, :final_acked}}, 500
    assert TLSPeer.sni(peer) == "voice.example.test"
    :ok = Sipper.close(ua)
  end

  test "a refused TLS target fails over to the next secure destination", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    {:ok, closed} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, closed_port} = :inet.port(closed)
    :gen_tcp.close(closed)

    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)

    resolver = fn
      "voice.example.test", :naptr ->
        {:ok,
         [
           %{
             type: :naptr,
             order: 10,
             preference: 10,
             flags: "s",
             services: "SIPS+D2T",
             regexp: "",
             replacement: "_sips._tcp.voice.example.test",
             ttl: 60
           }
         ]}

      "_sips._tcp.voice.example.test", :srv ->
        {:ok,
         [
           %{type: :srv, priority: 0, weight: 1, port: closed_port, target: "first", ttl: 60},
           %{type: :srv, priority: 10, weight: 1, port: peer.port, target: "second", ttl: 60}
         ]}

      _name, :a ->
        {:ok, [%{type: :a, address: {127, 0, 0, 1}, ttl: 60}]}

      _name, :aaaa ->
        {:error, :nodata}
    end

    account = [
      aor: "sips:600@voice.example.test",
      transport: :tls,
      tls: [trust: {:cacertfile, ca}],
      routing: :rfc3263
    ]

    {:ok, ua} = Sipper.Account.start_link([account: account, observer: self()], resolver)

    started = System.monotonic_time(:millisecond)
    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test", timeout_ms: 2_000)
    correlation = Sipper.Probe.correlation(probe)
    assert_receive {:route, ^correlation, :tls, 1}, 3_000
    assert_receive {:route, ^correlation, :tls, 2}, 3_000
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert TLSPeer.sni(peer) == "voice.example.test"
    assert System.monotonic_time(:millisecond) - started < 2_000
    assert [%Message{method: "OPTIONS"}] = TLSPeer.requests(peer)
    assert :ok = Sipper.close(ua)
  end

  # The resolver's SRV target is deliberately distinct from the service.
  for {profile, options, expected} <- [
        {:service, [], :ok},
        {:service_port_and_params,
         [uri_names: ["VOICE.example.test:5061;transport=tcp?x=test"], dns_names: []], :ok},
        {:user, [uri_names: ["alice@voice.example.test"], dns_names: []], :tls_identity},
        {:user_dns_fallback, [uri_names: ["alice@other.example.test"]], :ok},
        {:other_uri, [uri_names: ["other.example.test"]], :tls_identity},
        {:dns_only, [uri_names: []], :ok},
        {:cn_only, [uri_names: [], dns_names: []], :tls_identity},
        {:wildcard, [uri_names: [], dns_names: ["*.example.test"]], :tls_identity},
        {:srv_only, [uri_names: ["edge.example.test"], dns_names: ["edge.example.test"]],
         :tls_identity},
        {:bad_port, [uri_names: ["voice.example.test:invalid"], dns_names: []], :tls_identity},
        {:extra_dot, [uri_names: [], dns_names: ["voice.example.test.."]], :tls_identity},
        {:critical, [extra_extension: "1.3.6.1.4.1.32473.1=critical,DER:05:00"], :tls_handshake},
        {:noncritical, [extra_extension: "1.3.6.1.4.1.32473.1=DER:05:00"], :ok}
      ] do
    @tag cert_options: options, outcome: expected
    test "independent TLS service verification through SRV for #{profile}", ctx do
      dir = Path.join(System.tmp_dir!(), "sipper_identity_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(dir) end)

      {cert, key, ca} =
        TLSPeer.generate_cert(dir, "voice.example.test", "voice.example.test", ctx.cert_options)

      {python, port} = start_python_peer(cert, key, ["1", "1"])

      resolver =
        sips_resolver(%{
          {"_sips._tcp.voice.example.test", :srv} => [srv(0, port, "edge.example.test")],
          {"edge.example.test", :a} => [a_record()]
        })

      {:ok, ua} =
        Account.start_link([account: discovery_tls_account(ca), observer: self()], resolver)

      {result, correlation} = observe_tls_writes(ua, ctx.outcome)
      output = collect_peer_output(python, "")
      assert output =~ "SNI voice.example.test\n"

      case ctx.outcome do
        :ok ->
          assert result == {:ok, 200}
          assert output =~ "REQUESTS 1\n"

        kind ->
          assert {:error, %Error{kind: ^kind, stage: :route}} = result
          assert output =~ "REJECTED\n"
          assert output =~ "BYTES 0\n"
          assert output =~ "REQUESTS 0\n"
      end

      refute_received {:route, ^correlation, _, _}
      assert :ok = Sipper.close(ua)
    end
  end

  # Observe the client boundary before encryption. Trace arity only,
  # without copying application or certificate data to the test process.
  @spec observe_tls_writes(pid(), :ok | :tls_handshake | :tls_identity) ::
          {{:ok, integer()} | {:error, Error.t()}, reference()}
  defp observe_tls_writes(ua, expected) do
    endpoint = :sys.get_state(ua).endpoints.tls
    session = :trace.session_create(__MODULE__, self(), [])

    try do
      assert 1 = :trace.function(session, {Endpoint, :transport_send, 3}, true, [:local])
      assert 1 = :trace.process(session, endpoint, true, [:call, :arity])
      assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
      correlation = Sipper.Probe.correlation(probe)
      assert_receive {:route, ^correlation, :tls, 1}, 3000
      assert_receive {:sipper_options, ^probe, result}, 3000
      barrier = :trace.delivered(session, endpoint)
      assert_receive {:trace_delivered, ^endpoint, ^barrier}, 1000

      if expected == :ok do
        assert_received {:trace, ^endpoint, :call, {Endpoint, :transport_send, 3}}
      end

      refute_received {:trace, ^endpoint, :call, {Endpoint, :transport_send, 3}}
      {result, correlation}
    after
      :trace.session_destroy(session)
    end
  end

  test "an expired certificate fails the handshake with zero SIP bytes" do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_expired_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)

    {cert, key, ca} =
      TLSPeer.generate_cert(dir, "voice.example.test", "voice.example.test",
        not_before: "20200101000000Z",
        not_after: "20200102000000Z"
      )

    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :tls_handshake, stage: :route}}},
                   3_000

    Process.sleep(100)
    assert TLSPeer.bytes_received(peer) == 0
    assert :ok = Sipper.close(ua)
  end

  test "a conflicting SIP SAN overrides a matching DNS SAN" do
    dir =
      Path.join(System.tmp_dir!(), "sipper_tls_conflict_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(dir) end)

    {cert, key, ca} =
      TLSPeer.generate_cert(dir, "voice.example.test", "voice.example.test",
        uri_names: ["other.example.test"],
        dns_names: ["voice.example.test"]
      )

    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :tls_identity, stage: :route}}},
                   3_000

    Process.sleep(100)
    assert TLSPeer.bytes_received(peer) == 0
    assert :ok = Sipper.close(ua)
  end

  test "a SIPS target without TLS is refused at admission" do
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@voice.example.test"])

    assert {:error, %Error{kind: :secure_route_required}} =
             Sipper.options(ua, "sips:600@voice.example.test")
  end

  @spec target_resolver(pid(), map()) :: (binary(), atom() -> term())
  defp target_resolver(mode, targets) do
    fn name, type ->
      {target, port} = Map.fetch!(targets, Agent.get(mode, & &1))

      case {name, type} do
        {"_sips._tcp.voice.example.test", :srv} ->
          {:ok, [srv(0, port, target)]}

        {^target, :a} ->
          {:ok, [a_record()]}

        {_other, _type} ->
          {:error, :nodata}
      end
    end
  end

  describe "early SIPS service" do
    setup ctx do
      owner = self()

      origin =
        TLSPeer.start(
          fn req ->
            send(owner, {:origin, req})

            case req.method do
              nil ->
                nil

              "INVITE" ->
                Process.put(:invite, req)

                Message.response(
                  req,
                  if(ctx[:limit] == :ring_timeout, do: 180, else: 183),
                  "Progress",
                  [
                    {"Contact", "<sips:callee@voice.example.test>"},
                    {"Record-Route", "<sip:fast.example.test;lr>"},
                    {"Require", "100rel"},
                    {"RSeq", "17"}
                  ]
                )
                |> Message.put_first("To", Message.get(req, "To") <> ";tag=early")
                |> Message.set_body("remote", "application/sdp")

              "CANCEL" ->
                inv = Process.get(:invite)

                terminated =
                  Message.response(inv, 487, "Terminated")
                  |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

                if ctx[:gap],
                  do: Message.response(req, 200, "OK"),
                  else: [Message.response(req, 200, "OK"), terminated]

              "ACK" ->
                nil

              "PRACK" ->
                Message.response(req, 200, "OK")

              "BYE" ->
                Message.response(req, 200, "OK")
            end
          end,
          ctx.cert,
          ctx.key
        )

      {cert, key} =
        case ctx[:failure] do
          :tls_identity -> {ctx.bad_cert, ctx.bad_key}
          :tls_handshake -> {ctx.wrong_cert, ctx.wrong_key}
          _ -> {ctx.fast_cert, ctx.fast_key}
        end

      early =
        TLSPeer.start(
          fn req ->
            send(owner, {:early, req})
            if req.method, do: Message.response(req, 200, "OK")
          end,
          cert,
          key
        )

      on_exit(fn ->
        TLSPeer.stop(origin)
        TLSPeer.stop(early)
      end)

      resolver =
        sips_resolver(%{
          {"_sips._tcp.voice.example.test", :srv} => [srv(0, origin.port, "origin.test")],
          {"origin.test", :a} => [a_record()],
          {"_sips._tcp.fast.example.test", :srv} => [srv(0, early.port, "edge.test")],
          {"edge.test", :a} => [a_record()]
        })

      resolver = fn
        "fast.example.test", _ when ctx.failure == :no_route -> {:error, :nxdomain}
        name, type -> resolver.(name, type)
      end

      config = discovery_tls_account(ctx.ca)

      config =
        if ctx[:unsigned_cleanup] do
          credential =
            Sipper.Credential.new!(
              scope: :origin,
              realm: "lab",
              username: "600",
              service: "sips:voice.example.test",
              source: {:env, "SIPPER_TEST_ABSENT_OTHER_REALM"}
            )

          Keyword.put(config, :credentials, [credential])
        else
          config
        end

      {:ok, ua} =
        Account.start_link(
          [account: config, advertised: {"ua.example.test", 5091}],
          resolver
        )

      %{ua: ua, origin: origin, early: early}
    end

    @tag :command_shutdown
    @tag unsigned_cleanup: true
    test "a TLS challenge following 183 retires before the next buffered frame", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:origin, %{method: "INVITE"} = inv}, 1000
      assert_receive {:early, %{method: "PRACK"}}, 1000
      endpoint = :sys.get_state(ctx.ua).endpoint

      {_, socket} =
        Enum.find(:sys.get_state(endpoint).conns, fn {{_, {host, _}}, _} ->
          host == "voice.example.test"
        end)

      challenge =
        Message.response(inv, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
        ])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")
        |> Message.encode()

      send(endpoint, {:ssl, socket, [challenge, challenge] |> IO.iodata_to_binary()})
      assert_receive {:origin, %{method: "ACK"}}, 1000
      refute_receive {:origin, %{method: "ACK"}}, 150

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %{kind: :auth_unavailable}}, :final_acked}},
                     1000

      :ok = Sipper.close(ctx.ua)
    end

    for action <- [:retire, :disconnect] do
      @tag :challenge_lifetime
      @tag unsigned_cleanup: true, limit: :ring_timeout, action: action
      test "a paused ringing decision permits TLS #{action} after challenge ACK", ctx do
        {:ok, call} =
          Sipper.call(ctx.ua, "sips:601@voice.example.test",
            offer: "local",
            reliable: :supported,
            ring_timeout: 4000
          )

        assert_receive {:origin, %{method: "INVITE"} = inv}, 1000
        assert_receive {:early, %{method: "PRACK"}}, 1000
        endpoint = :sys.get_state(ctx.ua).endpoint
        :sys.suspend(call.flow)

        try do
          challenge =
            Message.response(inv, 401, "Unauthorized", [
              {"WWW-Authenticate",
               ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
            ])
            |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

          TLSPeer.respond(ctx.origin, challenge)
          assert_receive {:origin, %{method: "ACK"}}, 1000

          case ctx.action do
            :retire ->
              Process.sleep(60)

              refute Map.has_key?(
                       :sys.get_state(endpoint).transactions,
                       {Message.top_via_branch(inv), "INVITE"}
                     )

              TLSPeer.respond(ctx.origin, challenge)
              refute_receive {:origin, %{method: "ACK"}}, 100

            :disconnect ->
              {key, socket} =
                Enum.find(:sys.get_state(endpoint).conns, fn {{_, {host, _}}, _} ->
                  host == "voice.example.test"
                end)

              :ssl.close(socket)
              send(endpoint, {:ssl_closed, socket})
              wait_until(fn -> not Map.has_key?(:sys.get_state(endpoint).conns, key) end)
          end
        after
          :sys.resume(call.flow)
        end

        expected = if ctx.action == :retire, do: :auth_unavailable, else: :transport

        assert_receive {:sipper_call, ^call,
                        {:ended, {:failed, %{kind: ^expected}}, :final_acked}},
                       1000

        :ok = Sipper.close(ctx.ua)
      end
    end

    @tag :unsigned_cleanup
    test "unsigned cleanup reaches both verified off-service dialogs", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:origin, %{method: "INVITE"} = inv}, 1000
      assert_receive {:early, %{method: "PRACK"}}, 1000

      for leg <- ["early", "private"] do
        final =
          Message.response(inv, 200, "OK", [{"Contact", "<sips:callee@fast.example.test>"}])
          |> Message.put_first("To", Message.get(inv, "To") <> ";tag=" <> leg)
          |> Message.set_body("remote", "application/sdp")

        TLSPeer.respond(ctx.origin, final)
        assert_receive {:early, %{method: "ACK"}}, 1000
        if leg == "early", do: assert_receive({:sipper_call, ^call, {:connected, "early"}}, 1000)
      end

      assert_receive {:early, %{method: "BYE"} = private}, 1000
      assert Message.to_tag(private) == "private"
      refute Message.get(private, "Authorization")
      :ok = Sipper.hangup(call)
      assert_receive {:early, %{method: "BYE"} = selected}, 1000
      assert Message.to_tag(selected) == "early"
      refute Message.get(selected, "Authorization")
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
      endpoint = :sys.get_state(ctx.ua).endpoint
      state = :sys.get_state(endpoint)
      id = Message.call_id(inv)
      local = Message.from_tag(inv)
      {number, _} = Message.cseq(inv)
      forks = for tag <- ["early", "private"], into: %{}, do: {{id, local, tag, number}, true}
      assert state.routing.ack_keys == %{{id, number} => forks}
      assert Map.new(state.acks, fn {key, _} -> {key, true} end) == forks

      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      expired = :sys.get_state(endpoint)
      assert expired.acks == %{}
      assert expired.routing.ack_keys == %{}
      :ok = Sipper.close(ctx.ua)
    end

    test "setup bounds a stalled automatic PRACK without late answer delivery", ctx do
      :erlang.suspend_process(ctx.early.pid)

      {:ok, call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test",
          offer: "local",
          reliable: :supported,
          setup_timeout: 350
        )

      assert_receive {:sipper_call, ^call, {:reliable, "early", 17}}, 1000
      Process.sleep(550)
      :erlang.resume_process(ctx.early.pid)
      assert_receive {:sipper_call, ^call, {:ending, :setup_timeout}}, 1000
      assert_receive {:origin, %{method: "CANCEL"}}
      assert_receive {:origin, %{method: "ACK"}}
      assert_receive {:sipper_call, ^call, {:ended, :setup_timeout, :cancelled}}
      refute_received {:sipper_call, ^call, {:answer, _, _, _, _}}
      refute_received {:early, _}
      :ok = Sipper.close(ctx.ua)
    end

    @tag failure: :tls_identity, gap: true
    test "an unsuccessful PRACK still admits RSeq 17 and blocks 19", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:origin, %{method: "INVITE"} = inv}, 1000
      assert_receive {:origin, %{method: "CANCEL"}}, 1000
      assert get_in(:sys.get_state(call.flow).early, ["early", :rseq]) == 17

      gap =
        Message.response(inv, 183, "Progress", [
          {"Contact", "<sips:callee@voice.example.test>"},
          {"Require", "100rel"},
          {"RSeq", "19"}
        ])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

      TLSPeer.respond(ctx.origin, gap)

      TLSPeer.respond(
        ctx.origin,
        Message.response(inv, 487, "Terminated")
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")
      )

      assert_receive {:origin, %{method: "ACK"}}, 1000
      refute_received {:origin, %{method: "PRACK"}}
      assert_receive {:sipper_call, ^call, {:ended, _, :cancelled}}
      :ok = Sipper.close(ctx.ua)
    end

    for limit <- [:setup_timeout, :ring_timeout] do
      @tag limit: limit
      test "reserved PRACK keeps #{limit} on a stalled handshake", ctx do
        owner = self()
        responder = spawn(fn -> Process.sleep(:infinity) end)

        fallback =
          spawn(fn ->
            receive do
              {:sipper_fallback, call, {:decline_needed, _, exchange, _, _}} ->
                send(owner, {:reserve, Sipper.answer(call, exchange, {:decline, "reserve"})})
            end

            Process.sleep(:infinity)
          end)

        on_exit(fn -> for pid <- [responder, fallback], do: Process.exit(pid, :kill) end)
        limit = ctx.limit
        :erlang.suspend_process(ctx.early.pid)
        opts = [offer: :delayed, reliable: :supported, responder: responder, fallback: fallback]

        {:ok, call} =
          Sipper.call(ctx.ua, "sips:601@voice.example.test", Keyword.put(opts, limit, 1300))

        assert_receive {:reserve, {:ok, :reserved}}, 1000
        assert_receive {:sipper_call, ^call, {:ending, ^limit}}, 2000

        assert_receive {:sipper_call, ^call,
                        {:ended, ^limit,
                         {:unconfirmed, %Error{kind: :tls_handshake, stage: :prack}}}},
                       1000

        :erlang.resume_process(ctx.early.pid)
        assert_receive {:origin, %{method: "ACK"}}, 1000
        refute_received {:early, _}
        :ok = Sipper.close(ctx.ua)
      end
    end

    for kind <- [:tls_identity, :tls_handshake, :no_route] do
      @tag failure: kind
      test "fallback retains #{kind} from the PRACK attempt", ctx do
        owner = self()

        responder =
          spawn(fn ->
            receive do
              {:sipper_call, call, {:offer, _, exchange, :prack, _, _}} ->
                send(owner, {:primary, Sipper.answer(call, exchange, "local")})
            end

            Process.sleep(:infinity)
          end)

        fallback = spawn(fn -> Process.sleep(:infinity) end)
        on_exit(fn -> for pid <- [responder, fallback], do: Process.exit(pid, :kill) end)

        {:ok, call} =
          Sipper.call(ctx.ua, "sips:601@voice.example.test",
            offer: :delayed,
            reliable: :supported,
            responder: responder,
            fallback: fallback,
            answer_timeout: 1300
          )

        kind = ctx.failure
        assert_receive {:primary, {:error, %Error{kind: ^kind}}}, 1000

        assert_receive {:sipper_call, ^call,
                        {:ending, {:failed, %Error{kind: ^kind, stage: :prack}}}},
                       2000

        assert_receive {:origin, %{method: "ACK"}}, 1000
        assert_receive {:sipper_call, ^call, {:ended, _, {:unconfirmed, %Error{kind: ^kind}}}}

        # Closing during retirement would include this unconfirmed cleanup in the drain.
        ref = Sipper.correlation(call)
        wait_until(fn -> not Map.has_key?(:sys.get_state(ctx.ua).calls, ref) end)
        :ok = Sipper.close(ctx.ua)
      end
    end

    for scenario <- [
          :early_route,
          :scheme,
          :unknown,
          :replacement,
          :old_prack,
          :address_list,
          :two_rows,
          :untagged_notify,
          :duplicate_tag,
          :invalid_tag
        ] do
      @tag dialog_binding: scenario
      test "managed dialog checks #{scenario} before delivery", ctx do
        {:ok, call} =
          Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

        assert_receive {:origin, %{method: "INVITE"} = inv}, 1500
        assert_receive {:early, %{method: "PRACK"} = prack}, 1000

        req =
          Message.request("OPTIONS", "sips:600@ua.example.test:5091")
          |> Message.add("Via", "SIP/2.0/TLS fast.example.test;branch=z9hG4bKcheck")
          |> Message.add("From", Message.get(prack, "To"))
          |> Message.add("To", Message.get(inv, "From"))
          |> Message.add("Call-ID", Message.call_id(inv))
          |> Message.add("CSeq", "200 OPTIONS")
          |> Message.add("Max-Forwards", "70")

        case ctx.dialog_binding do
          :old_prack ->
            # Inject the delayed cleanup write at the same Endpoint boundary used by CallFlow.
            endpoint = :sys.get_state(ctx.ua).endpoint

            old =
              prack
              |> Message.put_first("Via", "SIP/2.0/TLS ua.example.test;branch=z9hG4bKcleanup")
              |> Message.put_first("RAck", "15 0 INVITE")
              |> Message.set_body("decline", "application/sdp")

            assert {:ok, _} =
                     Endpoint.request_message(endpoint, old,
                       destination: {{127, 0, 0, 1}, ctx.origin.port},
                       tls_reference: "voice.example.test",
                       notify_request: true,
                       invite_generation: 0
                     )

            assert_receive {:origin, %{method: "PRACK", body: "decline"}}, 1000
            TLSPeer.respond(ctx.early, req)
            assert_receive {:early, %{status: 200}}, 1000

          :untagged_notify ->
            no_tag = Message.put_first(req, "To", ~s("Agent, Bob" <sips:a,b@ua.example.test>))
            TLSPeer.respond(ctx.origin, no_tag)
            assert_receive {:origin, %{status: 200} = initial}, 1000
            assert Message.to_tag(initial)

            notify =
              %{no_tag | method: "NOTIFY"}
              |> Message.put_first("CSeq", "201 NOTIFY")
              |> Message.add("Event", "refer")
              |> Message.add("Subscription-State", "terminated;reason=noresource")
              |> Message.set_body("SIP/2.0 200 OK", "message/sipfrag")

            TLSPeer.respond(ctx.origin, notify)
            assert_receive {:origin, %{status: 481}}, 1000

          :two_rows ->
            rows =
              req
              |> Message.put_first("To", "<sips:600@ua.example.test>")
              |> Message.add("t", Message.get(req, "To"))

            TLSPeer.respond(ctx.origin, rows)
            assert_receive {:origin, %{status: 400} = rejected}, 1000
            assert Message.get_all(rejected, "To") == Message.get_all(rows, "To")

          :address_list ->
            for header <- ["To", "From"] do
              value = "sip:a@example.test;tag=a, <sip:b@example.test>"

              bad =
                req
                |> Message.put_first(header, value)
                |> Message.put_first(
                  "Via",
                  "SIP/2.0/TLS voice.example.test;branch=z9hG4bKlist" <> header
                )

              TLSPeer.respond(ctx.origin, bad)
              assert_receive {:origin, %{status: 400} = rejected}, 1000
              assert Message.get(rejected, header) == value
            end

          invalid when invalid in [:duplicate_tag, :invalid_tag] ->
            tag = if invalid == :duplicate_tag, do: ";tag=a;tag=b", else: ";tag="
            invalid_req = Message.put_first(req, "To", "<sips:600@ua.example.test>" <> tag)
            TLSPeer.respond(ctx.origin, invalid_req)
            assert_receive {:origin, %{status: 400} = rejection}, 1000
            assert Message.get(rejection, "To") == Message.get(invalid_req, "To")
            notify = %{invalid_req | method: "NOTIFY"} |> Message.put_first("CSeq", "201 NOTIFY")
            TLSPeer.respond(ctx.origin, notify)
            assert_receive {:origin, %{status: 400}}, 1000

          :early_route ->
            TLSPeer.respond(ctx.early, req)
            assert_receive {:early, %{status: 200}}, 1000

            TLSPeer.respond(
              ctx.origin,
              Message.put_first(req, "Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKold")
            )

            assert_receive {:origin, %{status: 481}}, 1000

          :scheme ->
            # A second tagged provisional creates a separate early dialog on the INVITE connection.
            provisional =
              Message.response(inv, 183, "Progress", [
                {"Contact", "<sips:callee@voice.example.test>"}
              ])
              |> Message.put_first("To", Message.get(inv, "To") <> ";tag=second")

            TLSPeer.respond(ctx.origin, provisional)
            second = Message.put_first(req, "From", Message.get(provisional, "To"))
            TLSPeer.respond(ctx.origin, %{second | request_uri: "sip:600@ua.example.test:5091"})
            assert_receive {:origin, %{status: 480} = blocked}, 1000
            assert "381 " <> _ = Message.get(blocked, "Warning")

            valid =
              second
              |> Message.put_first("CSeq", "1 OPTIONS")
              |> Message.put_first("Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKvalid")

            TLSPeer.respond(ctx.origin, valid)
            assert_receive {:origin, %{status: 200}}, 1000

          :unknown ->
            other = Message.put_first(req, "From", "<sips:callee@voice.example.test>;tag=unknown")
            TLSPeer.respond(ctx.origin, other)
            assert_receive {:origin, %{status: 481}}, 1000
            notify = %{other | method: "NOTIFY"} |> Message.put_first("CSeq", "201 NOTIFY")
            TLSPeer.respond(ctx.origin, notify)
            assert_receive {:origin, %{status: 481}}, 1000

          :replacement ->
            final =
              Message.response(inv, 200, "OK", [{"Contact", "<sips:callee@fast.example.test>"}])
              |> Message.put_first("To", Message.get(prack, "To"))

            TLSPeer.respond(ctx.origin, final)
            assert_receive {:early, %{method: "ACK"} = ack}, 1000
            assert_receive {:sipper_call, ^call, {:connected, "early"}}
            endpoint = :sys.get_state(ctx.ua).endpoint

            {key, socket} =
              Enum.find(:sys.get_state(endpoint).conns, fn {{_, {host, _}}, _} ->
                host == "fast.example.test"
              end)

            :ssl.close(socket)
            send(endpoint, {:ssl_closed, socket})
            wait_until(fn -> not Map.has_key?(:sys.get_state(endpoint).conns, key) end)
            {:ok, probe} = Sipper.options(ctx.ua, "sips:callee@fast.example.test")
            assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1500
            TLSPeer.respond(ctx.origin, final)
            assert_receive {:early, ^ack}, 1000
            TLSPeer.respond(ctx.early, req)
            assert_receive {:early, %{status: 200}}, 1000
            :ok = Sipper.hangup(call)
            assert_receive {:early, %{method: "BYE"}}, 1000
            assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 1000
            TLSPeer.respond(ctx.origin, final)
            assert_receive {:early, ^ack}, 1000

            retired =
              Message.put_first(req, "Via", "SIP/2.0/TLS fast.example.test;branch=z9hG4bKretired")

            TLSPeer.respond(ctx.early, retired)
            assert_receive {:early, %{status: 481}}, 1000
            :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
        end

        :ok = Sipper.close(ctx.ua)
      end
    end

    test "an initial SIPS INVITE with a SIP Contact is inconsistent on TLS", ctx do
      {:ok, _call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:early, %{method: "PRACK"}}, 1500

      incoming =
        Message.request("INVITE", "sips:600@ua.example.test:5091")
        |> Message.add("Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKinconsistent")
        |> Message.add("From", "<sips:caller@voice.example.test>;tag=foreign")
        |> Message.add("To", "<sips:600@ua.example.test>")
        |> Message.add("Call-ID", "other@voice.example.test")
        |> Message.add("Contact", "<sip:caller@voice.example.test>")
        |> Message.add("CSeq", "1 INVITE")
        |> Message.add("Max-Forwards", "70")

      TLSPeer.respond(ctx.origin, incoming)
      assert_receive {:origin, %{status: 400}}, 1000
      refute_received {:origin, %{status: 405}}
      :ok = Sipper.close(ctx.ua)
    end

    test "remote BYE is bound to the verified final dialog connection", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:origin, %{method: "INVITE"} = inv}, 1500
      assert_receive {:early, %{method: "PRACK"}}, 1000

      final =
        Message.response(inv, 200, "OK", [{"Contact", "<sips:callee@voice.example.test>"}])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

      TLSPeer.respond(ctx.origin, final)
      assert_receive {:origin, %{method: "ACK"}}, 1000
      assert_receive {:sipper_call, ^call, {:connected, "early"}}

      incoming =
        Message.request("INVITE", "sips:600@ua.example.test:5091")
        |> Message.add("Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKreplay")
        |> Message.add("From", "<sips:caller@voice.example.test>;tag=foreign")
        |> Message.add("To", "<sips:600@ua.example.test>")
        |> Message.add("Call-ID", "other@voice.example.test")
        |> Message.add("Contact", "<sips:caller@voice.example.test>")
        |> Message.add("CSeq", "1 INVITE")
        |> Message.add("Max-Forwards", "70")

      TLSPeer.respond(ctx.origin, incoming)
      assert_receive {:origin, %{status: 405} = refusal}, 1000
      TLSPeer.respond(ctx.early, incoming)
      refute_receive {:early, %{status: _}}, 160
      refute_received {:origin, %{status: 405}}
      TLSPeer.respond(ctx.origin, incoming)
      assert_receive {:origin, ^refusal}, 1000

      bye =
        Message.request("BYE", "sips:600@ua.example.test:5091")
        |> Message.add("Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKwrong")
        |> Message.add("From", Message.get(final, "To"))
        |> Message.add("To", Message.get(inv, "From"))
        |> Message.add("Call-ID", Message.call_id(inv))
        |> Message.add("CSeq", "1 BYE")
        |> Message.add("Max-Forwards", "70")

      downgrade =
        %{bye | request_uri: "sip:600@ua.example.test:5091"}
        |> Message.put_first("Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKscheme")
        |> Message.put_first("CSeq", "200 BYE")

      TLSPeer.respond(ctx.origin, downgrade)
      assert_receive {:origin, %{status: 480} = blocked}, 1000
      assert "381 " <> _ = Message.get(blocked, "Warning")
      refute_received {:sipper_call, ^call, {:ending, _}}

      TLSPeer.respond(ctx.early, bye)
      assert_receive {:early, %{status: 481}}, 1000
      refute_received {:sipper_call, ^call, {:ending, _}}
      req = Message.put_first(bye, "Via", "SIP/2.0/TLS voice.example.test;branch=z9hG4bKright")
      TLSPeer.respond(ctx.origin, req)
      assert_receive {:origin, %{status: 200}}, 1000
      assert_receive {:sipper_call, ^call, {:ended, :remote, :remote_bye}}, 1000
      refute_received {:early, %{status: 200}}
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      :ok = Sipper.close(ctx.ua)
    end

    test "PRACK discovers the first Route and final ACK and BYE rediscover Contact", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:origin, %{method: "INVITE"} = inv}, 1500
      assert_receive {:early, %{method: "PRACK"} = req}, 1000
      assert Message.get(req, "RAck") == "17 1 INVITE"
      assert TLSPeer.sni(ctx.early) == "fast.example.test"

      final =
        Message.response(inv, 200, "OK", [{"Contact", "<sips:callee@voice.example.test>"}])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

      TLSPeer.respond(ctx.origin, final)
      assert_receive {:origin, %{method: "ACK"}}, 1000
      assert_receive {:sipper_call, ^call, {:connected, "early"}}
      :ok = Sipper.hangup(call)
      assert_receive {:origin, %{method: "BYE"}}, 1000
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      :ok = Sipper.close(ctx.ua)
    end
  end

  @spec sips_resolver(map()) :: (binary(), atom() -> term())
  defp sips_resolver(entries) do
    fn name, type ->
      case Map.fetch(entries, {name, type}) do
        {:ok, records} -> {:ok, records}
        :error -> {:error, :nodata}
      end
    end
  end

  @spec srv(non_neg_integer(), :inet.port_number(), binary()) :: map()
  defp srv(priority, port, target) do
    %{type: :srv, priority: priority, weight: 0, port: port, target: target, ttl: 60}
  end

  @spec a_record() :: map()
  defp a_record, do: %{type: :a, address: {127, 0, 0, 1}, ttl: 60}

  @spec discovery_tls_account(binary()) :: keyword()
  defp discovery_tls_account(ca_file) do
    [
      aor: "sips:600@voice.example.test",
      routing: :rfc3263,
      tls: [trust: {:cacertfile, ca_file}]
    ]
  end

  @spec endpoint_connection(GenServer.server()) :: {term(), :ssl.sslsocket()}
  defp endpoint_connection(endpoint) do
    [{key, socket}] = :sys.get_state(endpoint).conns |> Enum.take(1)
    {key, socket}
  end

  @spec wait_until((-> boolean())) :: :ok
  defp wait_until(fun, tries \\ 100) do
    cond do
      fun.() -> :ok
      tries == 0 -> flunk("condition was not met")
      true -> Process.sleep(10) && wait_until(fun, tries - 1)
    end
  end

  @spec start_python_peer(binary(), binary(), [binary()]) :: {port(), :inet.port_number()}
  defp start_python_peer(cert, key, extra \\ []) do
    script = Path.expand("../support/tls_sip_peer.py", __DIR__)
    python = System.find_executable("python3")

    peer =
      Port.open({:spawn_executable, python}, [
        :binary,
        :exit_status,
        {:line, 512},
        args: [script, cert, key, "0" | extra]
      ])

    assert_receive {^peer, {:data, {:eol, "PORT " <> port}}}, 5_000
    assert_receive {^peer, {:data, {:eol, "READY"}}}, 5_000
    {peer, String.to_integer(port)}
  end

  @spec collect_peer_output(port(), binary()) :: binary()
  defp collect_peer_output(peer, acc) do
    receive do
      {^peer, {:data, {:eol, line}}} -> collect_peer_output(peer, acc <> line <> "\n")
      {^peer, {:exit_status, 0}} -> acc
      {^peer, {:exit_status, status}} -> flunk("TLS peer exited with status #{status}")
    after
      5_000 -> flunk("TLS peer did not exit")
    end
  end

  @spec tls_account(TLSPeer.t() | %{port: :inet.port_number()}, binary()) :: keyword()
  defp tls_account(peer, ca_file) do
    [
      aor: "sips:600@voice.example.test",
      transport: :tls,
      tls: [trust: {:cacertfile, ca_file}],
      next_hop: {{127, 0, 0, 1}, peer.port}
    ]
  end
end
