defmodule Sipper.Protocol.RegistrationServiceRoutesTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  @ip {127, 0, 0, 1}
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  setup do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    service = "sip:127.0.0.1:#{port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]
    config = [aor: "sip:600@127.0.0.1", registrar: service, outbound: policy]
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, b} = Sipper.register(ua)
    %{ua: ua, b: b, s: s, target: "sip:peer@127.0.0.1:#{port}"}
  end

  @spec receive_request(map(), binary()) :: {:inet.port_number(), Message.t()}
  defp receive_request(ctx, method) do
    assert {:ok, {@ip, src, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    assert %{method: ^method} = req = Message.parse!(raw)
    {src, req}
  end

  @spec grant(map(), [binary()]) :: :inet.port_number()
  defp grant(ctx, routes) do
    {port, req} = receive_request(ctx, "REGISTER")
    assert Message.get_all(req, "Route") == []

    headers =
      [
        {"Contact", Message.get(req, "Contact")},
        {"Expires", "120"},
        {"Require", "outbound"},
        {"Path", "<sip:access.example.test;lr>, <sip:other.example.test;lr>"}
      ] ++ Enum.map(routes, &{"Service-Route", &1})

    :ok =
      :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(req, 200, "OK", headers)))

    b = ctx.b

    assert_receive {:sipper_registration, ^b, {event, _}} when event in [:registered, :refreshed],
                   500

    port
  end

  @spec probe(map(), [binary()]) :: :inet.port_number()
  defp probe(ctx, routes) do
    assert {:ok, p} = Sipper.options(ctx.ua, ctx.target)
    {port, req} = receive_request(ctx, "OPTIONS")
    assert req.request_uri == ctx.target
    assert Message.get_all(req, "Route") == routes
    refute Message.get(req, "Path")
    assert "outbound" in Message.get_all(req, "Supported")
    assert "path" in Message.get_all(req, "Supported")
    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(req, 200, "OK")))
    assert_receive {:sipper_options, ^p, {:ok, 200}}, 500
    port
  end

  @spec renew(map()) :: term()
  defp renew(ctx) do
    [f] = :sys.get_state(ctx.b.flow).flows
    send(ctx.b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
  end

  test "OPTIONS reuses the matched Outbound socket even without Service-Route", ctx do
    port = grant(ctx, [])
    assert ^port = probe(ctx, [])
  end

  test "preload changes and clears on renewal, never using Path", ctx do
    routes = [
      "<sip:one.example.test;lr>, <sip:two.example.test;lr>",
      "<sip:three.example.test;lr>"
    ]

    port = grant(ctx, routes)
    assert ^port = probe(ctx, routes)
    renew(ctx)
    assert ^port = grant(ctx, tl(routes))
    assert ^port = probe(ctx, tl(routes))
    renew(ctx)
    assert ^port = grant(ctx, [])
    assert ^port = probe(ctx, [])
    b = ctx.b
    :ok = Sipper.unregister(b)
    {^port, zero} = receive_request(ctx, "REGISTER")
    assert Message.get_all(zero, "Route") == []
    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(zero, 200, "OK")))
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    refute probe(ctx, []) == port
  end

  test "a queued initial request cannot preload a retired grant", ctx do
    port = grant(ctx, ["<sip:access.example.test;lr>"])
    [flow] = :sys.get_state(ctx.b.flow).flows
    :sys.suspend(flow.endpoint)

    try do
      assert {:ok, _} = Sipper.options(ctx.ua, ctx.target)
      :ok = Sipper.unregister(ctx.b)
    after
      :sys.resume(flow.endpoint)
    end

    {^port, zero} = receive_request(ctx, "REGISTER")
    assert Message.get(zero, "Expires") == "0"
    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(zero, 200, "OK")))
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
  end

  for invalid <- [
        "<sip:one.test;lr;method=INVITE>",
        "<sip:one.test>",
        "<sips:one.test;lr>",
        "<sip:one.test;lr;transport=tcp>",
        "<sip:one.test;lr;maddr=elsewhere.test>"
      ] do
    @tag invalid: invalid
    test "do not partially preload an incompatible route #{invalid}", ctx do
      port = grant(ctx, ["<sip:allowed.test;lr>", ctx.invalid])
      assert ^port = probe(ctx, [])
    end
  end

  @tag :registered_invite
  test "an initial INVITE uses a live edge and keeps its dialog after route changes", ctx do
    routes = ["<sip:initial.example.test;lr>"]
    port = grant(ctx, routes)
    assert {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    {^port, invite} = receive_request(ctx, "INVITE")
    assert Message.get_all(invite, "Route") == routes
    assert Message.get(invite, "Contact") =~ ":#{port};ob>"
    assert Enum.any?(Message.get_all(invite, "Supported"), &String.contains?(&1, "outbound"))

    response =
      Message.response(invite, 200, "OK", [{"Contact", "<#{ctx.target}>"}])
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=leg")
      |> Message.set_body("answer", "application/sdp")

    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(response))
    {^port, ack} = receive_request(ctx, "ACK")
    assert Message.get_all(ack, "Route") == []
    assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
    renew(ctx)
    assert ^port = grant(ctx, ["<sip:changed.example.test;lr>"])
    b = ctx.b
    :ok = Sipper.unregister(b)
    {^port, zero} = receive_request(ctx, "REGISTER")
    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(zero, 200, "OK")))
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    :ok = Sipper.hangup(call)
    {^port, bye} = receive_request(ctx, "BYE")
    assert Message.get_all(bye, "Route") == []
    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(bye, 200, "OK")))
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 500
  end

  test "CANCEL and transaction ACK retain initial routes after renewal", ctx do
    routes = ["<sip:initial.example.test;lr>", "<sip:last.example.test;lr>"]
    port = grant(ctx, routes)
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    {^port, invite} = receive_request(ctx, "INVITE")

    tagged = fn status ->
      response =
        Message.response(invite, status, "Response", [{"Contact", "<#{ctx.target}>"}])
        |> Message.put_first("To", Message.get(invite, "To") <> ";tag=leg")

      :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(response))
    end

    tagged.(180)
    assert_receive {:sipper_call, ^call, {:progress, "leg", 180}}, 500
    renew(ctx)
    assert ^port = grant(ctx, [])
    :ok = Sipper.hangup(call)
    {^port, cancel} = receive_request(ctx, "CANCEL")
    assert Message.get_all(cancel, "Route") == routes
    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(cancel, 200, "OK")))
    tagged.(487)
    {^port, ack} = receive_request(ctx, "ACK")
    assert Message.get_all(ack, "Route") == routes
  end

  test "an in-flight INVITE retransmits unchanged after renewal", ctx do
    port = grant(ctx, ["<sip:initial.example.test;lr>"])
    {:ok, _} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    {^port, invite} = receive_request(ctx, "INVITE")
    renew(ctx)
    assert ^port = grant(ctx, [])
    assert {^port, ^invite} = receive_request(ctx, "INVITE")
  end

  test "OPTIONS Timer E keeps committed bytes when renewal clears the route set", ctx do
    port = grant(ctx, ["<sip:initial.example.test;lr>"])
    {:ok, _} = Sipper.options(ctx.ua, ctx.target)
    {^port, req} = receive_request(ctx, "OPTIONS")
    renew(ctx)
    assert ^port = grant(ctx, [])
    assert {^port, ^req} = receive_request(ctx, "OPTIONS")
  end
end
