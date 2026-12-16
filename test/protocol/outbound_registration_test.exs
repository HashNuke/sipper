defmodule Sipper.Protocol.OutboundRegistrationTest do
  use ExUnit.Case, async: false

  alias Sipper.{Binding, Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  # A snapshot is returned before the peer drains its passive socket.
  @spec assert_idle(Peer.t()) :: true
  defp assert_idle(peer) do
    _ = Peer.requests(peer)
    assert Peer.requests(peer) == []
  end

  test "direct timer overrides cannot replace negotiated Outbound policy" do
    peer = Peer.start(fn _ -> nil end)

    config =
      approved(Keyword.delete(account(peer), :next_hop), [{1, "sip:127.0.0.1:#{peer.port}"}])

    {:ok, ua} = Sipper.start_link(account: config)

    for options <- [[refresh: {:percent, 90}], [keepalive: {:crlf, 180}]] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} = Sipper.register(ua, options)
    end

    assert_idle(peer)
    :ok = Sipper.close(ua)
  end

  @tag :edge_identity
  test "duplicate reg-ids cannot redirect one flow to the other edge" do
    first = Peer.start(fn _ -> nil end)
    second = Peer.start(fn _ -> nil end)
    flows = for peer <- [first, second], do: {1, "sip:127.0.0.1:#{peer.port}"}

    {:ok, ua} =
      Sipper.start_link(account: approved(Keyword.delete(account(first), :next_hop), flows))

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.register(ua,
               refresh: :auto,
               outbound: [instance: @instance, mode: :required, flows: flows]
             )

    assert_idle(first)
    assert_idle(second)
    :ok = Sipper.close(ua)
  end

  @tag :edge_identity
  test "obsolete registrar transport retains the invalid target result" do
    peer = Peer.start(fn _ -> nil end)
    config = Keyword.update!(account(peer), :registrar, &(&1 <> ";transport=tls"))
    {:ok, ua} = Sipper.start_link(account: config)
    assert {:error, %Error{kind: :invalid_target, stage: :admit}} = Sipper.register(ua, [])
    assert_idle(peer)
    :ok = Sipper.close(ua)
  end

  for via <- [:proxy, :edge], scheme <- ["sip", "sips"] do
    @tag :edge_identity
    @tag via: via, scheme: scheme
    test "a TCP registrar through a #{scheme} #{via} fails before publication", %{
      via: via,
      scheme: scheme
    } do
      peer = Peer.start(fn _ -> nil end)
      uri = "#{scheme}:127.0.0.1:#{peer.port}"

      config = [
        aor: "sip:600@127.0.0.1",
        registrar: "sip:127.0.0.1:#{peer.port};transport=tcp",
        routing: :rfc3263
      ]

      {config, opts} =
        case via do
          :proxy ->
            {Keyword.put(config, :outbound_proxy, uri), []}

          :edge ->
            {approved(config, [{1, uri}]),
             [refresh: :auto, outbound: [instance: @instance, mode: :required, flows: [{1, uri}]]]}
        end

      {:ok, ua} = Sipper.start_link(account: config)
      expected = if scheme == "sips", do: :secure_route_required, else: :invalid_option
      assert {:error, %Error{kind: ^expected, stage: :admit}} = Sipper.register(ua, opts)
      assert_idle(peer)
      :ok = Sipper.close(ua)
    end
  end

  for option <- [:outbound_proxy, :next_hop] do
    @tag :registration_hop
    @tag option: option
    test "#{option} chooses the socket without replacing the registrar URI", ctx do
      peer = Peer.start(fn request -> register_response(request, 200, 60) end)
      registrar = "sip:[::1]:5099"

      hop =
        if ctx.option == :next_hop, do: {peer.ip, peer.port}, else: "sip:127.0.0.1:#{peer.port}"

      config = Keyword.put([aor: "sip:600@127.0.0.1", registrar: registrar], ctx.option, hop)
      {:ok, ua} = Sipper.start_link(account: config)
      assert {:ok, binding} = Sipper.register(ua, expires: 60)
      assert_receive {:sipper_registration, ^binding, {:registered, _}}, 1000
      [request] = Peer.requests(peer)
      assert request.request_uri == registrar
      assert :ok = Sipper.unregister(ua, binding)
      assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 1000
      assert List.last(Peer.requests(peer)).request_uri == registrar
    end

    @tag :registration_hop
    @tag option: option
    test "#{option} incompatible with the bind cannot fall through to the registrar", ctx do
      peer = Peer.start(fn _ -> nil end)

      hop =
        if ctx.option == :next_hop, do: {{0, 0, 0, 0, 0, 0, 0, 1}, 5099}, else: "sip:[::1]:5099"

      config = account(peer) |> Keyword.delete(:next_hop) |> Keyword.put(ctx.option, hop)
      {:ok, ua} = Sipper.start_link(account: config)

      assert {:error, %Error{kind: :unreachable_bind, stage: :admit}} =
               Sipper.register(ua, expires: 60)

      assert_idle(peer)
      :ok = Sipper.close(ua)
    end
  end

  @tag :registration_hop
  test "an explicit TCP flow cannot use the default UDP binding endpoint" do
    peer = Peer.start(fn _ -> nil end)
    config = account(peer) |> Keyword.delete(:next_hop) |> Keyword.put(:routing, :rfc3263)

    {:ok, ua} =
      Sipper.start_link(
        account: approved(config, [{1, "sip:127.0.0.1:#{peer.port};transport=tcp"}])
      )

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.register(ua,
               refresh: :auto,
               outbound: [
                 instance: @instance,
                 mode: :required,
                 flows: [{1, "sip:127.0.0.1:#{peer.port};transport=tcp"}]
               ]
             )

    assert_idle(peer)
    :ok = Sipper.close(ua)
  end

  @tag :registration_hop
  test "an explicit registration flow cannot replace a different fixed hop" do
    pinned = Peer.start(fn _ -> nil end)
    edge = Peer.start(fn _ -> nil end)

    {:ok, ua} =
      Sipper.start_link(account: approved(account(pinned), [{1, "sip:127.0.0.1:#{edge.port}"}]))

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.register(ua,
               refresh: :auto,
               outbound: [
                 instance: @instance,
                 mode: :required,
                 flows: [{1, "sip:127.0.0.1:#{edge.port}"}]
               ]
             )

    assert_idle(edge)
    :ok = Sipper.close(ua)
  end

  test "REGISTER carries outbound identity and reports the grant" do
    peer = Peer.start(fn request -> register_response(request, 200, 60) end)

    {:ok, ua} =
      Sipper.start_link(account: approved(account(peer), [{1, "sip:127.0.0.1:#{peer.port}"}]))

    assert {:ok, %Binding{} = binding} =
             Sipper.register(ua,
               expires: 60,
               outbound: [
                 instance: @instance,
                 flows: [{1, "sip:127.0.0.1:#{peer.port}"}],
                 mode: :required
               ]
             )

    assert_receive {:sipper_registration, ^binding, {:registered, info}}, 2_000
    assert info.expires == 60

    [request] = Peer.requests(peer)
    assert Message.get(request, "Supported") == "path, outbound"
    contact = Message.get(request, "Contact")
    assert contact =~ "+sip.instance=\"<#{@instance}>\""
    assert contact =~ "reg-id=1"
    assert contact =~ ";ob>;+sip.instance="
  end

  test "another Outbound flow cannot confirm this registration" do
    peer =
      Peer.start(fn req ->
        wrong = String.replace(Message.get(req, "Contact"), "reg-id=1", "reg-id=2")
        Message.response(req, 200, "OK", [{"Contact", wrong}, {"Expires", "60"}])
      end)

    {:ok, ua} =
      Sipper.start_link(account: approved(account(peer), [{1, "sip:127.0.0.1:#{peer.port}"}]))

    {:ok, b} =
      Sipper.register(ua,
        outbound: [
          instance: @instance,
          flows: [{1, "sip:127.0.0.1:#{peer.port}"}],
          mode: :required
        ]
      )

    assert_receive {:sipper_registration, ^b,
                    {:flow, 1, _, {:down, %Error{kind: :binding_missing}}}},
                   500

    assert_receive {:sipper_registration, ^b, event}, 500
    assert {:ended, {:failed, %Error{kind: :binding_missing}}} = event
  end

  test "unregister sends zero expiry and ends the binding" do
    peer = Peer.start(fn request -> register_response(request, 200, 60) end)

    {:ok, ua} =
      Sipper.start_link(account: approved(account(peer), [{1, "sip:127.0.0.1:#{peer.port}"}]))

    assert {:ok, binding} =
             Sipper.register(ua,
               expires: 60,
               outbound: [
                 instance: @instance,
                 flows: [{1, "sip:127.0.0.1:#{peer.port}"}],
                 mode: :required
               ]
             )

    assert_receive {:sipper_registration, ^binding, {:registered, _info}}, 2_000
    assert :ok = Sipper.unregister(ua, binding)
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 2_000

    last = Peer.requests(peer) |> List.last()
    assert Message.get(last, "Expires") == "0"
    assert Message.get(last, "Contact") == Message.get(hd(Peer.requests(peer)), "Contact")
  end

  test "required outbound fails with outbound_required on 439" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 439, "First Hop Lacks Outbound Support")
      end)

    {:ok, ua} =
      Sipper.start_link(account: approved(account(peer), [{1, "sip:127.0.0.1:#{peer.port}"}]))

    assert {:ok, binding} =
             Sipper.register(ua,
               expires: 60,
               outbound: [
                 instance: @instance,
                 flows: [{1, "sip:127.0.0.1:#{peer.port}"}],
                 mode: :required
               ]
             )

    assert_receive {:sipper_registration, ^binding,
                    {:ended, {:failed, %Error{kind: :outbound_required}}}},
                   2_000
  end

  test "one failed flow does not lose a live sibling" do
    silent = Peer.start(fn _request -> nil end)
    accepting = Peer.start(fn request -> register_response(request, 200, 60) end)

    {:ok, ua} =
      Sipper.Account.start_link(
        [
          account: [
            aor: "sip:600@127.0.0.1",
            registrar: "sip:127.0.0.1:5060",
            outbound: [
              instance: @instance,
              flows: [{1, "sip:127.0.0.1:#{silent.port}"}, {2, "sip:127.0.0.1:#{accepting.port}"}],
              mode: :required
            ],
            t1: 10
          ]
        ],
        fn _name, _type -> {:error, :nodata} end
      )

    assert {:ok, binding} =
             Sipper.register(ua,
               expires: 60,
               outbound: [
                 instance: @instance,
                 flows: [
                   {1, "sip:127.0.0.1:#{silent.port}"},
                   {2, "sip:127.0.0.1:#{accepting.port}"}
                 ],
                 mode: :required
               ]
             )

    assert_receive {:sipper_registration, ^binding, {:registered, _info}}, 2_000

    assert_receive {:sipper_registration, ^binding,
                    {:flow, 1, _, {:down, %Error{kind: :timer_f}}}},
                   2_000

    refute_receive {:sipper_registration, ^binding, {:refresh_failed, _, _}}
    assert Peer.requests(accepting) != []
  end

  test "an invalid outbound instance is rejected before sending" do
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.register(ua,
               outbound: [instance: "not-a-urn", flows: [{1, "sip:127.0.0.1"}], mode: :required]
             )
  end

  @spec approved(keyword(), [{pos_integer(), binary()}]) :: keyword()
  defp approved(config, flows),
    do: Keyword.put(config, :outbound, instance: @instance, flows: flows, mode: :required)

  defp account(peer) do
    [
      aor: "sip:600@127.0.0.1",
      registrar: "sip:127.0.0.1:#{peer.port}",
      next_hop: {peer.ip, peer.port}
    ]
  end

  defp register_response(request, status, expires) do
    expires = if Message.get(request, "Expires") == "0", do: 0, else: expires
    contact = Message.get(request, "Contact") || ""

    fields =
      if Message.get(request, "Supported") == "path, outbound",
        do: [{"Require", "outbound"}],
        else: []

    Message.response(
      request,
      status,
      "",
      fields ++
        [
          {"Contact", contact},
          {"Expires", Integer.to_string(expires)}
        ]
    )
  end
end
