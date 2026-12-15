defmodule Sipper.Protocol.BindingTLSTest do
  use ExUnit.Case, async: false
  alias Sipper.{BindingGrant, Credential, Error, Message}
  alias Sipper.Test.TLSPeer
  @host "voice.example.test"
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
      challenge = %Sipper.Digest{realm: "lab", nonce: "n", algorithm: "MD5", qop: ["auth"]}

      assert Sipper.Digest.verify(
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

  @spec respond(Message.t(), map()) :: Message.t() | nil
  defp respond(%{method: method}, _) when method in ["INVITE", "ACK"], do: nil
  defp respond(%{method: "BYE"} = req, _), do: Message.response(req, 200, "OK")

  defp respond(req, %{legacy_digest: true} = ctx) do
    if is_nil(Message.get(req, "Authorization")) do
      Message.response(req, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab",nonce="n",algorithm=MD5)}
      ])
    else
      respond(req, Map.delete(ctx, :legacy_digest))
    end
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
