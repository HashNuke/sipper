defmodule Sipper.Protocol.BindingTLSTest do
  use ExUnit.Case, async: false
  alias Sipper.{BindingGrant, Credential, Error, Message}
  alias Sipper.Test.TLSPeer
  @host "voice.example.test"
  @challenge ~s(Digest realm="lab",nonce="n",algorithm=MD5)
  @advertised {"ua.example.test", 5091}

  setup_all do
    dir = Path.join(System.tmp_dir!(), "sipper_binding_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    {cert, key, ca} = TLSPeer.generate_cert(dir, @host, @host)
    %{cert: cert, key: key, ca: ca}
  end

  setup ctx do
    owner = self()

    peer =
      TLSPeer.start(
        fn req ->
          send(owner, {:wire, req})
          respond(req, ctx)
        end,
        ctx.cert,
        ctx.key,
        close_after: ctx[:reconnect] || false
      )

    on_exit(fn -> TLSPeer.stop(peer) end)

    config = [
      aor: "sip:600@voice.example.test",
      transport: :tls,
      next_hop: {{127, 0, 0, 1}, peer.port},
      tls: [trust: {:cacertfile, ctx.ca}]
    ]

    %{peer: peer, config: config}
  end

  test "reject malformed CRLF timing before opening a stream", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.config, advertised: @advertised)

    for invalid <- [
          nil,
          180,
          {:stun, 180},
          {:crlf, 0},
          {:crlf, -1},
          {:crlf, 1.5},
          {:crlf, 4_294_967_296}
        ] do
      assert {:error, %Error{stage: :admit, kind: :invalid_option}} =
               Sipper.register(ua, keepalive: invalid)
    end

    assert TLSPeer.connections(ctx.peer) == 0
    :ok = Sipper.close(ua)
  end

  for {name, extra, advertised, kind} <- [
        {:unsafe_registrar, [registrar: "sips:voice.example.test;transport=udp"], nil,
         :secure_route_required},
        {:unsafe_proxy, [outbound_proxy: "sips:voice.example.test;transport=udp"], nil,
         :secure_route_required},
        {:unsafe_proxy_and_bad_transport,
         [
           registrar: "sip:voice.example.test;transport=udp",
           outbound_proxy: "sips:voice.example.test;transport=udp"
         ], @advertised, :secure_route_required},
        {:no_contact, [], nil, :invalid_option},
        {:literal, [registrar: "sips:127.0.0.1"], @advertised, :secure_route_required},
        {:downgrade, [aor: "sips:600@voice.example.test", registrar: "sip:voice.example.test"],
         @advertised, :secure_route_required}
      ] do
    @tag extra: extra, advertised: advertised, kind: kind
    test "refuse #{name} before any connection", ctx do
      {:ok, ua} =
        Sipper.start_link(
          account: Keyword.merge(ctx.config, ctx.extra),
          advertised: ctx.advertised
        )

      assert {:error, %Error{stage: :admit, kind: kind}} = Sipper.register(ua)
      assert kind == ctx.kind
      assert TLSPeer.connections(ctx.peer) == 0
      :ok = Sipper.close(ua)
    end
  end

  for registrar <- ["sips:registrar.example.test", "sips:127.0.0.1"] do
    @tag edge_hold: true, registrar: registrar
    test "a pinned named TLS edge uses its own certificate identity for #{registrar}", ctx do
      policy = [
        instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
        mode: :required,
        flows: [{1, "sips:voice.example.test:#{ctx.peer.port}"}]
      ]

      config = Keyword.merge(ctx.config, registrar: ctx.registrar, outbound: policy)
      {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
      assert {:ok, b} = Sipper.register(ua)

      assert_receive {:wire, %{method: "REGISTER", request_uri: target}},
                     1500

      assert target == ctx.registrar
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      assert :ok = Sipper.unregister(b)
      assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      :ok = Sipper.close(ua)
    end
  end

  for issue <- [:missing, :transport] do
    @tag edge3: true, issue: issue
    test "escaped UDP on a secure edge outranks #{issue}", ctx do
      policy = [
        instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
        mode: :required,
        flows: [{1, "sips:voice.example.test:#{ctx.peer.port};%74ransport=%75dp"}]
      ]

      {registrar, contact} =
        if ctx.issue == :missing,
          do: {"sips:voice.example.test", nil},
          else: {"sip:voice.example.test;transport=udp", @advertised}

      config = Keyword.merge(ctx.config, registrar: registrar, outbound: policy)
      {:ok, ua} = Sipper.start_link(account: config, advertised: contact)
      assert {:error, %Error{stage: :admit, kind: :secure_route_required}} = Sipper.register(ua)
      assert TLSPeer.connections(ctx.peer) == 0
      :ok = Sipper.close(ua)
    end
  end

  @tag :edge2
  test "raw TLS edge bytes are rejected before reference parsing", ctx do
    policy = [
      instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
      mode: :required,
      flows: [{1, "sips:[" <> <<255>> <> "]"}]
    ]

    config = Keyword.put(ctx.config, :registrar, "sips:voice.example.test")

    opts = [
      account: Keyword.put(config, :outbound, policy),
      advertised: @advertised,
      admin: self()
    ]

    assert {:error, %Error{stage: :admit, kind: :invalid_option}} = Sipper.start_link(opts)

    assert_raise ArgumentError, "invalid managed account configuration", fn ->
      Sipper.child_spec(opts)
    end

    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)

    assert {:error, %Error{stage: :admit, kind: :invalid_option}} =
             Sipper.register(ua, outbound: policy)

    assert Process.alive?(ua)
    assert TLSPeer.handshake_failures(ctx.peer) == 0
    assert TLSPeer.connections(ctx.peer) == 0
    :ok = Sipper.close(ua)
  end

  @tag :edge_hold
  test "a numeric edge cannot borrow the registrar TLS name", ctx do
    policy = [
      instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
      mode: :required,
      flows: [{1, "sips:127.0.0.1:#{ctx.peer.port}"}]
    ]

    config = Keyword.merge(ctx.config, registrar: "sips:voice.example.test", outbound: policy)
    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    assert {:error, %Error{stage: :admit, kind: :secure_route_required}} = Sipper.register(ua)
    assert TLSPeer.connections(ctx.peer) == 0
    :ok = Sipper.close(ua)
  end

  test "a mismatched logical registrar fails TLS before any REGISTER", ctx do
    config = Keyword.put(ctx.config, :registrar, "sips:wrong.example.test")
    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, error}}}, 1500
    assert %Error{kind: :tls_identity} = error
    assert TLSPeer.bytes_received(ctx.peer) == 0
    :ok = Sipper.close(ua)
  end

  for route <- [:missing, :incompatible, :udp] do
    @tag route: route
    test "secure refusal precedes #{route} routing", ctx do
      config =
        Keyword.merge(ctx.config,
          aor: "sips:600@voice.example.test",
          registrar: "sip:voice.example.test"
        )

      config =
        case ctx.route do
          :missing ->
            Keyword.delete(config, :next_hop)

          :incompatible ->
            Keyword.put(config, :next_hop, {{0, 0, 0, 0, 0, 0, 0, 1}, ctx.peer.port})

          :udp ->
            Keyword.put(config, :registrar, "sip:voice.example.test;transport=udp")
        end

      {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
      assert {:error, %Error{stage: :admit, kind: :secure_route_required}} = Sipper.register(ua)
      assert TLSPeer.connections(ctx.peer) == 0
      :ok = Sipper.close(ua)
    end
  end

  test "a pending registrar handshake cannot stall a call on an established connection", ctx do
    config = Keyword.put(ctx.config, :registrar, "sips:pending.example.test")
    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    # The single-session peer can only accept another handshake after
    # the current service disconnects. The registrar has a distinct SNI.
    {:ok, b} = Sipper.register(ua)
    Process.sleep(100)

    answer =
      Message.response(inv, 200, "OK", [{"Contact", "<sips:601@voice.example.test>"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=callee")
      |> Message.set_body("answer", "application/sdp")

    TLSPeer.respond(ctx.peer, answer)
    assert_receive {:wire, %{method: "ACK"}}, 750
    assert_receive {:sipper_call, ^call, {:connected, _}}, 500
    ep = :sys.get_state(ua).endpoint
    assert map_size(:sys.get_state(ep).stream_dials) == 1
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :cancelled}}, 500
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 750
    assert :sys.get_state(ep).stream_dials == %{}
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  @tag reconnect: true
  test "SIPS registration renews and removes after a verified reconnect", ctx do
    config = Keyword.put(ctx.config, :aor, "sips:600@voice.example.test:5098")
    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, info}}, 1500
    assert info.contact == "sips:600@ua.example.test:5091"
    assert TLSPeer.connections(ctx.peer) == 1
    Process.sleep(100)
    :ok = Sipper.refresh(b)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 1500
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1500
    assert TLSPeer.snis(ctx.peer) == [@host, @host]
    requests = TLSPeer.requests(ctx.peer)
    assert Enum.map(requests, &Message.cseq/1) == for(n <- 1..3, do: {n, "REGISTER"})

    for req <- requests do
      assert req.request_uri == "sips:voice.example.test:5098"
      assert Message.get_all(req, "Contact") == ["<#{info.contact}>"]
      assert Message.get(req, "To") == "<sips:600@voice.example.test>"
      assert Message.get(req, "From") =~ "<sips:600@voice.example.test>;tag="
      assert is_nil(Message.get(req, "Route"))
    end

    assert :ok = Sipper.close(ua)
  end

  for profile <- [:standard, :digest_md5_tls, :tls_legacy_digest],
      contact <- [nil, :explicit_tls_transport, :legacy_tls] do
    @tag legacy_digest: true, digest_profile: profile, marker: contact
    test "TLS Digest #{profile} and Contact #{inspect(contact)} work independently", ctx do
      config = Keyword.put(tls_digest_account(ctx), :profile, ctx.digest_profile)
      assert {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
      opts = if ctx.marker, do: [contact_profile: ctx.marker], else: []
      assert {:ok, binding} = Sipper.register(ua, opts)

      if ctx.digest_profile == :standard do
        assert_receive {:sipper_registration, ^binding, {:ended, {:failed, %Error{status: 401}}}},
                       1500

        assert [_] = TLSPeer.requests(ctx.peer)
      else
        assert_receive {:sipper_registration, ^binding, {:registered, _}}, 1500
        [_, signed] = TLSPeer.requests(ctx.peer)
        assert Message.get(signed, "Authorization") =~ "algorithm=MD5"
      end

      for request <- TLSPeer.requests(ctx.peer) do
        assert String.contains?(Message.get(request, "Contact"), ";transport=tls") ==
                 (ctx.marker != nil)
      end

      assert :ok = Sipper.close(ua)
    end
  end

  test "cleartext MD5 requires an explicit direct UDP or TCP transport and fixed peer" do
    base = [aor: "sip:600@voice.example.test", profile: :digest_md5_unencrypted]
    fixed = Keyword.put(base, :next_hop, {{127, 0, 0, 1}, 5060})

    for invalid <- [
          fixed,
          Keyword.put(base, :transport, :udp),
          Keyword.put(fixed, :transport, :tls),
          Keyword.merge(fixed, transport: :tcp, routing: :rfc3263)
        ] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(account: invalid)
    end

    for transport <- [:udp, :tcp] do
      assert {:ok, ua} = Sipper.start_link(account: Keyword.put(fixed, :transport, transport))

      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.register(ua, contact_profile: :explicit_tls_transport)

      assert :ok = Sipper.close(ua)
    end
  end

  # European credential registrar, 2026-12-15. RFC 8760 §2.6 defaults omitted qop to auth.
  @tag legacy_digest: true
  test "an explicitly configured TLS account accepts the peer's legacy Digest challenge", ctx do
    config = tls_digest_account(ctx)

    assert {:ok, ua} =
             Sipper.start_link(
               account: Keyword.put(config, :profile, :tls_legacy_digest),
               advertised: @advertised
             )

    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500
    :ok = Sipper.refresh(b)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 1500
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1500
    [_, first, _, renewed, _, removed] = TLSPeer.requests(ctx.peer)

    for {signed, n} <- Enum.with_index([first, renewed, removed], 1) do
      header = Message.get(signed, "Authorization")
      assert header =~ ~r/algorithm=MD5(,|$)/
      assert header =~ ~r/qop=auth(,|$)/
      assert header =~ "nc=0000000#{n}"
      assert header =~ "cnonce="
      # The fixture reuses one nonce throughout the binding.
      assert %Sipper.Digest{qop: []} = challenge = Sipper.Digest.parse_challenge(@challenge)

      assert true ==
               Sipper.Digest.verify(
                 header,
                 %{username: "600", password: "fixture", realm: "lab"},
                 "REGISTER",
                 signed.request_uri,
                 challenge: challenge
               )
    end

    assert :ok = Sipper.close(ua)
  end

  @tag legacy_digest: true
  test "the standard account refuses the same legacy challenge over TLS", ctx do
    {:ok, ua} = Sipper.start_link(account: tls_digest_account(ctx), advertised: @advertised)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, %Error{status: 401}}}}, 1500
    assert [_] = TLSPeer.requests(ctx.peer)
    assert :ok = Sipper.close(ua)
  end

  test "legacy TLS Digest cannot be enabled on an account with a clear transport", ctx do
    for {transport, routing} <- [udp: :direct, tcp: :direct, tls: :rfc3263] do
      config = [
        aor: "sip:600@voice.example.test",
        profile: :tls_legacy_digest,
        routing: routing,
        transport: transport
      ]

      assert {:error, %Error{kind: :invalid_option, summary: "legacy Digest requires direct TLS"}} =
               Sipper.start_link(account: config)
    end

    assert TLSPeer.connections(ctx.peer) == 0
  end

  @spec tls_digest_account(map()) :: keyword()
  defp tls_digest_account(ctx) do
    var = "SIPPER_TEST_DIGEST_#{System.unique_integer([:positive])}"
    System.put_env(var, "fixture")
    on_exit(fn -> System.delete_env(var) end)
    service = "sip:voice.example.test"

    credential =
      Credential.new!(
        scope: :origin,
        service: service,
        username: "600",
        realm: "lab",
        source: {:env, var}
      )

    Keyword.merge(ctx.config, registrar: service, credentials: [credential])
  end

  @tag authenticate: true
  test "a SIPS registrar promotes the identity across 423 and Digest", ctx do
    var = "SIPPER_TEST_BIND_TLS_#{System.unique_integer([:positive])}"
    System.put_env(var, "fixture")
    on_exit(fn -> System.delete_env(var) end)
    service = "sips:voice.example.test"

    credential =
      Credential.new!(
        scope: :origin,
        service: service,
        username: "600",
        realm: "lab",
        source: {:env, var}
      )

    config = Keyword.merge(ctx.config, registrar: service, credentials: [credential])
    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, %{expires: 180}}}, 1500
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1500
    reqs = TLSPeer.requests(ctx.peer)
    assert Enum.map(reqs, &Message.get(&1, "Expires")) == ["60", "90", "180", "180", "0", "0"]

    for req <- reqs do
      assert req.request_uri == service
      assert Message.get(req, "To") == "<sips:600@voice.example.test>"
      assert Message.get(req, "From") =~ "<sips:600@voice.example.test>;tag="
      assert Message.get_all(req, "Contact") == ["<sips:600@ua.example.test:5091>"]
    end

    :ok = Sipper.close(ua)
  end

  test "TLS proxy keeps ordinary SIP registration and supplies the reference name", ctx do
    config =
      Keyword.merge(ctx.config,
        registrar: "sip:registrar.example.test",
        outbound_proxy: "sip:voice.example.test"
      )

    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500
    assert_receive {:wire, req}
    assert req.request_uri == "sip:registrar.example.test"
    assert Message.get(req, "To") == "<sip:600@voice.example.test>"
    assert Message.get(req, "Contact") == "<sip:600@ua.example.test:5091>"
    assert TLSPeer.sni(ctx.peer) == @host
    assert :ok = Sipper.close(ua)
  end

  test "a positive SIP counterpart prevents confirmed SIPS removal" do
    ours = "sips:600@ua.example.test:5091"
    aor = "sips:600@voice.example.test"

    for matching <- [[], [{"Contact", "<#{ours}>;expires=0"}]] do
      res = %Message{
        status: 200,
        headers: [
          {"To", "<#{aor}>"},
          {"Contact", "<sip:600@ua.example.test:5091>;expires=60"} | matching
        ]
      }

      assert BindingGrant.resolve(res, aor, ours, 0, nil) == :unconfirmed
    end
  end

  # Sanitized 2026-12-15 European carrier response. The UDP address
  # belongs to the provider's far interface, never the TLS client.
  test "an authenticated proxy dialog returns both routes over the pinned TLS hop", ctx do
    config = tls_digest_account(ctx)
    [origin] = config[:credentials]

    config =
      Keyword.merge(config,
        credentials: [origin, %{origin | scope: :proxy}],
        outbound_proxy: "sip:voice.example.test",
        dialog_routing: :pinned_proxy
      )

    {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sip:601@voice.example.test", offer: "local", auth: :account)
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500

    challenge =
      Message.response(inv, 407, "Proxy Authentication Required", [
        {"Proxy-Authenticate", ~s(Digest realm="lab",nonce="n",algorithm=SHA-256,qop="auth")}
      ])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=proxy")

    :ok = TLSPeer.respond(ctx.peer, challenge)
    assert_receive {:wire, %{method: "ACK"}}, 750
    assert_receive {:wire, %{method: "INVITE"} = signed}, 750
    assert Message.get(signed, "Proxy-Authorization")
    refute Message.get(signed, "Authorization")
    tag = Message.from_tag(signed)
    first = "<sip:127.0.0.1:#{ctx.peer.port};transport=tls;r2=on;lr;ftag=#{tag}>"
    second = "<sip:192.0.2.1;r2=on;lr;ftag=#{tag}>"
    {:ok, sink} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}, active: true])
    {:ok, port} = :inet.port(sink)
    target = "sip:callee@127.0.0.1:#{port};transport=udp"

    answer =
      Message.response(signed, 200, "OK", [
        {"Contact", "<#{target}>"},
        {"Record-Route", second},
        {"Record-Route", first}
      ])
      |> Message.put_first("To", Message.get(signed, "To") <> ";tag=remote")
      |> Message.set_body("answer", "application/sdp")

    :ok = TLSPeer.respond(ctx.peer, answer)
    assert_receive {:wire, %{method: "ACK", request_uri: ^target} = ack}, 750
    assert Message.get_all(ack, "Route") == [first, second]
    assert Message.get(ack, "Proxy-Authorization") == Message.get(signed, "Proxy-Authorization")
    assert_receive {:sipper_call, ^call, {:connected, _}}, 750
    assert :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE", request_uri: ^target} = bye}, 750
    assert Message.get_all(bye, "Route") == [first, second]
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 750
    refute_receive {:udp, ^sink, _, _, _}
    :gen_udp.close(sink)
    assert TLSPeer.connections(ctx.peer) == 1
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "double routing requires the exact TLS socket, tag, origin and an explicit policy" do
    uri = Sipper.URI.parse("sip:voice.example.test")

    policy = %{
      origin: uri,
      proxy: uri,
      socket: {{127, 0, 0, 1}, 5061},
      dialog_routing: :pinned_proxy
    }

    first = "<sip:127.0.0.1:5061;transport=tls;r2=on;lr;ftag=client>"
    inner = "<sip:192.0.2.1;r2=on;lr;ftag=client>"

    dialog = %Sipper.Dialog{
      local_tag: "client",
      route_set: [first, inner],
      remote_target: "sip:callee@192.0.2.2:5080;transport=udp"
    }

    assert {:ok, ^dialog, opts} = Sipper.SecureRoute.plan(dialog, policy, true)
    assert opts[:tls_reference] == @host
    assert opts[:destination] == policy.socket

    for other <- [
          Map.delete(policy, :dialog_routing),
          %{policy | socket: nil},
          %{policy | socket: {{127, 0, 0, 2}, 5061}},
          %{policy | proxy: nil},
          %{policy | origin: Sipper.URI.parse("sip:other.test")}
        ] do
      assert {:error, :secure_route_required} = Sipper.SecureRoute.plan(dialog, other, true)
    end

    for other <- [
          %{dialog | local_tag: "other"},
          %{dialog | secure: true},
          %{dialog | route_set: [first, String.replace(inner, "client", "other")]},
          %{dialog | route_set: [String.replace(first, "tls", "udp"), inner]},
          %{dialog | remote_target: "sip:user:password@192.0.2.1:5080;transport=udp"},
          %{dialog | remote_target: "sip:192.0.2.1:5080;transport=udp;maddr=192.0.2.2"}
        ] do
      assert {:error, :secure_route_required} = Sipper.SecureRoute.plan(other, policy, true)
    end
  end

  test "UDP proxy routes require the original socket, transport, service and both tags" do
    uri = Sipper.URI.parse("sip:voice.example.test")

    policy = %{
      origin: uri,
      proxy: uri,
      socket: {{127, 0, 0, 1}, 5060},
      transport: :udp,
      dialog_routing: :pinned_proxy
    }

    first = "<sip:127.0.0.1;r2=on;lr;ftag=client>"
    inner = "<sip:192.0.2.1;r2=on;lr;ftag=client>"

    dialog = %Sipper.Dialog{
      local_tag: "client",
      route_set: [first, inner],
      remote_target: "sip:callee@192.0.2.2:5080;transport=udp"
    }

    assert {:ok, ^dialog, opts} = Sipper.SecureRoute.plan(dialog, policy, true)
    assert opts[:destination] == policy.socket
    refute opts[:tls_reference]

    for other <- [
          %{policy | socket: {{127, 0, 0, 2}, 5060}},
          %{policy | socket: {{127, 0, 0, 1}, 5061}},
          %{policy | origin: Sipper.URI.parse("sip:other.test")}
        ] do
      assert {:error, :secure_route_required} = Sipper.SecureRoute.plan(dialog, other, true)
    end

    for other <- [
          %{dialog | local_tag: "other"},
          %{dialog | route_set: [first, String.replace(inner, "client", "other")]},
          %{dialog | route_set: [String.replace(first, ";lr", ";lr;transport=tls"), inner]},
          %{dialog | route_set: [first, inner, inner]},
          %{dialog | remote_target: "sip:192.0.2.1:5080;transport=udp;maddr=192.0.2.2"}
        ] do
      assert {:error, :secure_route_required} = Sipper.SecureRoute.plan(other, policy, true)
    end
  end

  test "pinned proxy routing requires a named service and fixed direct TLS or explicit UDP",
       ctx do
    proxy = [outbound_proxy: "sip:voice.example.test", dialog_routing: :pinned_proxy]
    config = Keyword.merge(ctx.config, proxy)

    for invalid <- [
          Keyword.delete(config, :next_hop),
          Keyword.delete(config, :outbound_proxy),
          Keyword.put(config, :outbound_proxy, "sip:127.0.0.1"),
          Keyword.merge(
            [aor: "sip:600@voice.example.test", next_hop: {{127, 0, 0, 1}, 5060}],
            proxy
          )
        ] do
      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.start_link(account: invalid, advertised: @advertised)
    end
  end

  test "a legacy REGISTER marker cannot be used with SIPS or Outbound", ctx do
    policy = [
      instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
      mode: :required,
      flows: [{1, "sips:voice.example.test:#{ctx.peer.port}"}]
    ]

    for extra <- [[registrar: "sips:voice.example.test"], [outbound: policy]] do
      {:ok, ua} =
        Sipper.start_link(account: Keyword.merge(ctx.config, extra), advertised: @advertised)

      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.register(ua, contact_profile: :legacy_tls)

      :ok = Sipper.close(ua)
    end
  end

  test "legacy TLS Contact is explicit and scoped to direct SIP registrations", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.config, advertised: @advertised)
    assert {:error, %Error{kind: :invalid_option}} = Sipper.register(ua, contact_profile: nil)
    assert {:ok, b} = Sipper.register(ua, contact_profile: :legacy_tls)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500
    assert :ok = Sipper.refresh(b)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 1000
    assert :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1000

    for request <- TLSPeer.requests(ctx.peer) do
      assert Message.get(request, "Contact") =~ "<sip:600@ua.example.test:5091;transport=tls>"
    end

    :ok = Sipper.close(ua)
    {:ok, clear} = Sipper.start_link(account: [aor: "sip:600@voice.example.test"])

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.register(clear, contact_profile: :legacy_tls)

    :ok = Sipper.close(clear)
  end

  test "a TLS trunk uses its assigned calling number only for INVITE From", ctx do
    config = Keyword.put(ctx.config, :calling_number, "+15550001000")
    assert {:ok, ua} = Sipper.start_link(account: config, advertised: @advertised)
    assert {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500
    assert_receive {:wire, %{method: "REGISTER"} = register}
    assert Message.get(register, "From") =~ "<sip:600@voice.example.test>"
    refute Message.get(register, "Contact") =~ "transport=tls"

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.call(ua, "sip:601@voice.example.test",
               offer: "local",
               from_uri: "sip:other@voice.example.test"
             )

    assert {:ok, call} = Sipper.call(ua, "sip:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert Message.get(inv, "From") =~ "<sip:+15550001000@voice.example.test>"
    assert Message.get(inv, "Contact") =~ "<sip:600@ua.example.test:5091>"

    busy =
      Message.response(inv, 486, "Busy Here")
      |> Message.put("To", Message.get(inv, "To") <> ";tag=busy")

    :ok = TLSPeer.respond(ctx.peer, busy)
    assert_receive {:wire, %{method: "ACK"} = ack}, 750
    assert Message.get(ack, "From") == Message.get(inv, "From")
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 750
    :ok = Sipper.close(ua)
  end

  test "a calling number cannot supply an arbitrary URI or a cleartext identity", ctx do
    for value <- [nil, "", "+0", "+123@another.test", "+123\r\nX: bad", "+1234567890123456"] do
      config = Keyword.put(ctx.config, :calling_number, value)

      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.start_link(account: config, advertised: @advertised)
    end

    for opts <- [[transport: :udp], [transport: :tcp], [routing: :rfc3263]] do
      config = ctx.config |> Keyword.merge(opts) |> Keyword.put(:calling_number, "+15550001000")

      assert {:error,
              %Error{
                kind: :invalid_option,
                summary: "calling_number requires direct TLS and an E.164 number"
              }} =
               Sipper.start_link(account: config, advertised: @advertised)
    end

    assert TLSPeer.connections(ctx.peer) == 0
  end

  for origin <- [:local, :remote], profile <- [:standard, :legacy_tls] do
    @tag origin: origin, contact_profile: profile
    test "an active #{profile} binding admits calls with #{origin} release on its authenticated TLS connection",
         ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.config, advertised: @advertised)
      peer = {{127, 0, 0, 1}, ctx.peer.port}
      assert {:error, %Error{}} = Sipper.listen(ua, self(), peers: [peer])
      opts = if ctx.contact_profile == :legacy_tls, do: [contact_profile: :legacy_tls], else: []
      {:ok, b} = Sipper.register(ua, opts)
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500

      assert {:error, %Error{}} =
               Sipper.listen(ua, self(), peers: [peer], binding: %{b | ref: make_ref()})

      assert {:error, %Error{}} =
               Sipper.listen(ua, self(), peers: [{{127, 0, 0, 2}, 5061}], binding: b)

      assert {:ok, port} =
               Sipper.listen(ua, self(), peers: [peer], binding: b, routing: :loose_proxy)

      assert port in 1..65_535
      assert :ok = Sipper.refresh(b)
      assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 1000

      routes =
        if ctx.contact_profile == :legacy_tls do
          [
            "<sip:127.0.0.1:#{ctx.peer.port};transport=tls;r2=on;lr;ftag=caller>",
            "<sip:192.0.2.1;r2=on;lr;ftag=caller>",
            "<sip:192.0.2.2:5080;lr;opaque=value>"
          ]
        else
          []
        end

      invite =
        Enum.reduce(routes, inbound(ctx.peer, "first"), &Message.add(&2, "Record-Route", &1))

      :ok = TLSPeer.respond(ctx.peer, invite)

      assert_receive {:sipper_incoming, i,
                      %{
                        transport: :tls,
                        peer: ^peer,
                        verified_identity: @host,
                        reported_to: "<sip:1234@voice.example.test>"
                      }},
                     1000

      assert :ok = Sipper.assign(i, self())
      assert :ok = Sipper.accept(i, "answer")
      assert_receive {:wire, %{status: 200} = final}, 1000
      assert Message.get(final, "Contact") == "<sip:ua.example.test:5091>"

      ack =
        %{invite | method: "ACK"}
        |> Message.put("CSeq", "1 ACK")
        |> Message.put("Via", "SIP/2.0/TLS 127.0.0.1:#{ctx.peer.port};branch=z9hG4bKack")
        |> Message.put("To", Message.get(final, "To"))
        |> Message.set_body("")

      :ok = TLSPeer.respond(ctx.peer, ack)
      assert_receive {:sipper_invitation, ^i, :connected}, 1000
      assert :ok = Sipper.unregister(b)
      assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1000
      :ok = TLSPeer.respond(ctx.peer, inbound(ctx.peer, "late"))

      if ctx.origin == :local do
        assert :ok = Sipper.hangup(i)
        assert_receive {:wire, %{method: "BYE"} = local_bye}, 1000
        assert Message.get_all(local_bye, "Route") == routes
        assert_receive {:sipper_invitation, ^i, {:ended, :local, :bye_confirmed}}, 1000
      else
        bye =
          %{ack | method: "BYE"}
          |> Message.put("CSeq", "2 BYE")
          |> Message.put("Via", "SIP/2.0/TLS 127.0.0.1:#{ctx.peer.port};branch=z9hG4bKbye")

        :ok = TLSPeer.respond(ctx.peer, bye)
        assert_receive {:wire, %{status: 200} = reply}, 1000
        assert Message.cseq(reply) == {2, "BYE"}
        assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}, 1000
      end

      refute_receive {:sipper_incoming, _, _}
      assert TLSPeer.connections(ctx.peer) == 1
      :ok = Sipper.close(ua)
    end
  end

  test "a registered proxy must record its authenticated TLS hop first", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.config, advertised: @advertised)
    peer = {{127, 0, 0, 1}, ctx.peer.port}
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500
    assert {:ok, _} = Sipper.listen(ua, self(), peers: [peer], binding: b, routing: :loose_proxy)
    first = "<sip:127.0.0.1:#{ctx.peer.port};transport=tls;lr;r2=on;ftag=caller>"
    second = "<sip:192.0.2.1;lr;r2=on;ftag=caller>"

    for {outer, id} <- [
          {String.replace(first, "tls", "udp"), "clear"},
          {second, "unlisted"},
          {first, "valid"}
        ] do
      invite =
        inbound(ctx.peer, id)
        |> Message.put("Contact", "<sip:caller@192.0.2.1>")
        |> Message.add("Record-Route", outer)
        |> Message.add("Record-Route", second)

      :ok = TLSPeer.respond(ctx.peer, invite)

      if id == "valid" do
        assert_receive {:sipper_incoming, i, _}, 750
        assert :ok = Sipper.ring(i)
        assert_receive {:wire, %{status: 180} = ringing}, 750
        assert Message.get_all(ringing, "Record-Route") == [first, second]
        assert :ok = Sipper.decline(i, :busy)
      else
        assert_receive {:wire, %{status: 403}}, 750
      end
    end

    :ok = Sipper.close(ua)
  end

  # Sanitized European carrier route set, 2026-12-15. Opaque routing
  # parameters are returned to the pinned proxy and never dialled.
  test "a TLS proxy pair may be followed by one loose internal IPv4 route", ctx do
    peer = {{127, 0, 0, 1}, ctx.peer.port}
    first = "<sip:127.0.0.1:#{ctx.peer.port};transport=tls;r2=on;lr;ftag=caller>"
    inner = "<sip:192.0.2.1;r2=on;lr;ftag=caller>"
    last = "<sip:192.0.2.2:5080;lr;opaque=value>"

    base =
      inbound(ctx.peer, "pair")
      |> Message.put("Contact", "<sip:callee@192.0.2.3:5080>")
      |> Message.add("Record-Route", first)
      |> Message.add("Record-Route", inner)

    valid = Message.add(base, "Record-Route", last)
    assert is_nil(Sipper.TrunkRoute.refusal(valid, peer, :loose_proxy, :tls))

    bad = Message.put(valid, "From", "<sip:caller@example.test>;tag=other")
    assert Sipper.TrunkRoute.refusal(bad, peer, :loose_proxy, :tls) == 403
    reordered = Message.add(base, "Record-Route", "<sip:192.0.2.2:5080;opaque=value;lr>")
    assert is_nil(Sipper.TrunkRoute.refusal(reordered, peer, :loose_proxy, :tls))

    assert 403 == Sipper.TrunkRoute.refusal(valid, peer, :direct, :tls)
    assert 403 == Sipper.TrunkRoute.refusal(valid, peer, :loose_proxy, :udp)

    for extra <- [
          last <> ";x=y",
          "<sip:user@192.0.2.2:5080;lr;opaque=value>",
          "<sip:192.0.2.2:5080;lr;lr>",
          "<sip:192.0.2.2:5080;lr;r2=on>",
          "<sip:192.0.2.2:5080;lr;ftag=caller>",
          "<sip:192.0.2.2:5080;lr;opaque=bad%>",
          "<sip:192.0.2.2:5080>",
          "<sip:192.0.2.2;lr;opaque=value>",
          "<sip:other.test:5080;lr;opaque=value>",
          "<sip:[::1]:5080;lr;opaque=value>",
          "<sips:192.0.2.2:5080;lr;opaque=value>",
          "<sip:192.0.2.2:5080;opaque=value>",
          "<sip:192.0.2.2:5080;lr;opaque=value;extra=1>",
          "<sip:192.0.2.2:5080;lr;TRANSPORT=udp>",
          "<sip:192.0.2.2:5080;lr;maddr=192.0.2.5>",
          "<sip:192.0.2.2:5080;lr;transport=udp>",
          "<sip:user@192.0.2.2;lr>",
          last <> "," <> last
        ] do
      assert 403 ==
               Sipper.TrunkRoute.refusal(
                 Message.add(base, "Record-Route", extra),
                 peer,
                 :loose_proxy,
                 :tls
               )
    end
  end

  test "TLS direct contacts default to 5061 and cannot select UDP", ctx do
    peer = {{127, 0, 0, 1}, 5061}
    invite = inbound(ctx.peer, "direct") |> Message.put("Contact", "<sip:caller@127.0.0.1>")
    assert is_nil(Sipper.TrunkRoute.refusal(invite, peer, :direct, :tls))
    assert 400 == Sipper.TrunkRoute.refusal(invite, {elem(peer, 0), 5060}, :direct, :tls)
    clear = Message.put(invite, "Contact", "<sip:caller@127.0.0.1:5061;transport=udp>")
    assert 400 == Sipper.TrunkRoute.refusal(clear, peer, :direct, :tls)
  end

  @tag hold_removal: true
  test "new INVITEs stop before the registrar confirms removal", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.config, advertised: @advertised)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1500
    assert_receive {:wire, %{method: "REGISTER"}}

    assert {:ok, _} =
             Sipper.listen(ua, self(), peers: [{{127, 0, 0, 1}, ctx.peer.port}], binding: b)

    assert :ok = Sipper.unregister(b)
    assert_receive {:wire, %{method: "REGISTER"} = removal}, 1000
    :ok = TLSPeer.respond(ctx.peer, inbound(ctx.peer, "during"))
    :ok = TLSPeer.respond(ctx.peer, respond(removal, %{}))
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1000
    refute_receive {:sipper_incoming, _, _}
    refute_receive {:wire, _}
    :ok = Sipper.close(ua)
  end

  @spec inbound(TLSPeer.t(), binary()) :: Message.t()
  defp inbound(peer, id) do
    Message.request("INVITE", "sip:600@ua.example.test:5091;transport=tls")
    |> Message.add("Via", "SIP/2.0/TLS 127.0.0.1:#{peer.port};branch=z9hG4bK#{id}")
    |> Message.add("From", "<sip:caller@example.test>;tag=caller")
    |> Message.add("To", "<sip:1234@voice.example.test>")
    |> Message.add("Call-ID", id)
    |> Message.add("Max-Forwards", "70")
    |> Message.add("CSeq", "1 INVITE")
    |> Message.add("Contact", "<sip:caller@127.0.0.1:#{peer.port};transport=tls>")
    |> Message.set_body("offer", "application/sdp")
  end

  @spec respond(Message.t(), map()) :: Message.t() | nil
  defp respond(%{status: status}, _) when is_integer(status), do: nil
  defp respond(%{method: method}, _) when method in ["INVITE", "ACK"], do: nil
  defp respond(%{method: "BYE"} = req, _), do: Message.response(req, 200, "OK")

  defp respond(req, %{legacy_digest: true} = ctx) do
    if is_nil(Message.get(req, "Authorization")) do
      Message.response(req, 401, "Unauthorized", [
        {"WWW-Authenticate", @challenge}
      ])
    else
      respond(req, Map.delete(ctx, :legacy_digest))
    end
  end

  defp respond(req, %{hold_removal: true} = ctx) do
    if Message.get(req, "Expires") != "0", do: respond(req, Map.delete(ctx, :hold_removal))
  end

  defp respond(req, ctx) do
    expires = Message.get(req, "Expires")

    cond do
      ctx[:authenticate] && expires in ["60", "90"] ->
        min = if expires == "60", do: "90", else: "180"
        Message.response(req, 423, "Interval Too Brief", [{"Min-Expires", min}])

      ctx[:authenticate] && is_nil(Message.get(req, "Authorization")) ->
        Message.response(req, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab",nonce="n",algorithm=SHA-256,qop="auth")}
        ])

      true ->
        fields = if ctx[:edge_hold], do: [{"Require", "outbound"}], else: []

        Message.response(
          req,
          200,
          "OK",
          fields ++
            [
              {"Contact", Message.get(req, "Contact")},
              {"Expires", expires},
              {"Record-Route", "<sip:ignore.example.test;lr>"}
            ]
        )
    end
  end
end
