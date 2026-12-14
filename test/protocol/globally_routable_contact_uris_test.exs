defmodule Sipper.Protocol.GloballyRoutableContactUrisTest do
  use ExUnit.Case, async: false
  alias Sipper.{Gruu, Message}
  @ip {127, 0, 0, 1}
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"
  @public "sip:600@EXAMPLE.test;gr=unique%3Bvalue;opaque=V"
  @temporary "sips:temporary@example.test;gr"

  setup do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    service = "sip:127.0.0.1:#{port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", registrar: service, outbound: policy])

    {:ok, b} = Sipper.register(ua)
    %{s: s, ua: ua, b: b, target: "sip:peer@127.0.0.1:#{port}"}
  end

  @spec request(map()) :: {:inet.port_number(), Message.t()}
  defp request(ctx) do
    assert {:ok, {@ip, src, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    {src, Message.parse!(raw)}
  end

  @spec grant(map(), binary()) :: map()
  defp grant(%{b: b} = ctx, params) do
    {port, reg} = request(ctx)
    assert reg.method == "REGISTER"
    contact = Message.get(reg, "Contact")
    refute contact =~ "gruu"

    other =
      String.replace(contact, "reg-id=1", "reg-id=2") <> ~s(;pub-gruu="sip:wrong@example.test;gr")

    headers = [
      {"Contact", other <> ", " <> contact <> params},
      {"Expires", "120"},
      {"Require", "outbound"}
    ]

    :ok =
      :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(reg, 200, "OK", headers)))

    assert_receive {:sipper_registration, ^b, {event, _}} when event in [:registered, :refreshed],
                   500

    [route] = :sys.get_state(ctx.ua).bindings[b.ref].routes
    route
  end

  @spec renew(map()) :: term()
  defp renew(ctx) do
    [f] = :sys.get_state(ctx.b.flow).flows
    send(ctx.b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
  end

  test "advertise gruu with the registered instance", ctx do
    {_, reg} = request(ctx)
    assert Message.get(reg, "Contact") =~ @instance
    assert "gruu" in Message.get_all(reg, "Supported")
  end

  test "only the matching reg-id supplies opaque public and temporary contacts", ctx do
    route = grant(ctx, ~s(;Pub-GRUU="#{@public}";temp-gruu="#{@temporary}"))
    assert Gruu.select(route.gruu, false) == @public
    assert Gruu.select(route.gruu, true) == @temporary
    refute inspect(route.gruu) =~ "unique"
    refute inspect(route.gruu) =~ "temporary"
    renew(ctx)
    changed = grant(ctx, ~S(;temp-gruu="sip:another@example.test\;gr"))
    assert Gruu.select(changed.gruu, false) == "sip:another@example.test;gr"
    renew(ctx)
    cleared = grant(ctx, "")
    refute Gruu.select(cleared.gruu, false)
  end

  for params <- ["foo%26bar=one;foo&bar=two", "transport=%75dp", "%74ransport=%75dp"] do
    @tag extension: params
    test "preserve valid GRUU with #{params}", ctx do
      raw = @public <> ";" <> ctx.extension
      route = grant(ctx, ~s(;pub-gruu="#{raw}"))
      assert Gruu.select(route.gruu, false) == raw
    end
  end

  test "preserve escaped extension parameter names verbatim", ctx do
    raw = @public <> ";foo%2Cbar=value"
    route = grant(ctx, ~s(;pub-gruu="#{raw}"))
    assert Gruu.select(route.gruu, false) == raw
  end

  test "withdrawal clears account and worker identities before the registrar replies", ctx do
    grant(ctx, ~s(;pub-gruu="#{@public}";temp-gruu="#{@temporary}"))
    assert :ok = Sipper.unregister(ctx.b)
    {_, remove} = request(ctx)
    assert Message.get(remove, "Expires") == "0"
    routes = :sys.get_state(ctx.ua).bindings[ctx.b.ref].routes
    flows = :sys.get_state(ctx.b.flow).flows
    assert Enum.all?(routes ++ flows, &is_nil(&1.gruu))
  end

  for invalid <- [
        "sip:a@host;gr;%6Daddr=elsewhere",
        "sip:a@host;gr;%74ransport=tls",
        "sip:a@host;gr;me%74hod=BYE",
        "sip:a@host;gr;%74tl=1",
        "sip:a@host",
        "sip:a@host;gr;GR=2",
        "sip:a@host;gr;method=BYE",
        "sip:a@host;gr?X=Y",
        "sip:a:b@host;gr",
        "sip:a@host;gr=",
        "sip:a@host;gr;g%72=1",
        "sip:a@host:99999;gr",
        "sips:a@host;gr;transport=udp",
        "sip:a@host;gr;transport=tls",
        "sip:a@host;gr;transport",
        "sip:a@host;gr;transport=invalid",
        "sip:a@host;gr;maddr=proxy.test"
      ] do
    @tag invalid: invalid
    test "do not authorize malformed or incompatible GRUU #{invalid}", ctx do
      route = grant(ctx, ~s(;pub-gruu="#{ctx.invalid}"))
      refute Gruu.select(route.gruu, false)
    end
  end
end
