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

  @tag :dialog_gruu
  test "opt-in INVITE and re-INVITE use an unchanged registered GRUU", ctx do
    grant(ctx, ~s(;pub-gruu="#{@public}"))
    assert {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "first", transfer: true)
    {port, invite} = request(ctx)
    assert Message.get(invite, "Contact") == "<#{@public}>"
    assert "tdialog" in Message.get_all(invite, "Supported")
    assert "gruu" in Message.get_all(invite, "Supported")
    answer(ctx, port, invite, ctx.target <> ";gr")
    {^port, %{method: "ACK"}} = request(ctx)
    assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
    assert {:ok, _} = Sipper.reoffer(call, "next")
    {^port, refresh} = request(ctx)
    assert Message.get(refresh, "Contact") == "<#{@public}>"
  end

  @tag :dialog_gruu
  test "legacy in-dialog REFER is prohibited when the peer Contact is a GRUU", ctx do
    grant(ctx, "")
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "first")
    {port, invite} = request(ctx)
    answer(ctx, port, invite, ctx.target <> ";gr")
    {^port, %{method: "ACK"}} = request(ctx)
    assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
    assert {:error, %{kind: :refer_denied}} = Sipper.refer(ctx.ua, call, ctx.target)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 80)
  end

  @tag :dialog_gruu
  test "a shared registrar targets one of two instances and rotates its temporary GRUU", ctx do
    [_, service] = String.split(ctx.target, "@")
    alice = "sip:a@#{service};gr"
    bob = "sip:b@#{service};gr"
    first = grant(ctx, ~s(;temp-gruu="#{alice}"))

    policy = [
      instance: "urn:uuid:bb7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
      flows: [{1, "sip:#{service}"}],
      mode: :required
    ]

    {:ok, other} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:#{service}", outbound: policy]
      )

    {:ok, b} = Sipper.register(other)
    second = grant(%{ctx | b: b, ua: other}, ~s(;temp-gruu="#{bob}"))
    {a, local_a} = advertised(ctx)
    {b_port, local_b} = advertised(%{ctx | ua: other})
    assert {local_a, local_b} == {alice, bob}
    refute a == b_port
    locations = %{alice => a, bob => b_port}
    target_instance(ctx, locations, local_b, b_port)
    next = "sip:new@#{service};gr"
    renew(ctx)
    third = grant(ctx, ~s(;temp-gruu="#{next}"))
    refute Sipper.RegistrationRoute.live?(first)
    assert Sipper.RegistrationRoute.live?(second)
    assert Sipper.RegistrationRoute.live?(third)
    assert {^a, ^next} = advertised(ctx)
    locations = Map.put(locations, next, a)
    target_instance(ctx, locations, next, a)
    target_instance(ctx, locations, local_a, a)
    target_instance(ctx, locations, local_b, b_port)
  end

  for operation <- [:rotate, :withdraw] do
    @tag refresh_gruu: operation
    test "target refresh selects live identity after #{operation}", ctx do
      grant(ctx, ~s(;pub-gruu="#{@public}"))
      {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local", transfer: true, update: true)
      {port, invite} = request(ctx)
      answer(ctx, port, invite, ctx.target <> ";gr")
      {^port, %{method: "ACK"}} = request(ctx)
      assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
      next = "sip:new@example.test;gr"

      case ctx.refresh_gruu do
        :rotate ->
          renew(ctx)
          grant(ctx, ~s(;temp-gruu="#{next}"))

        :withdraw ->
          :ok = Sipper.unregister(ctx.b)
          {^port, %{method: "REGISTER"}} = request(ctx)
      end

      assert {:ok, _} = Sipper.update(call, "leg", offer: :none)
      {^port, %{method: "UPDATE"} = update} = request(ctx)
      contact = Message.get(update, "Contact")
      refute contact == "<#{@public}>"

      if ctx.refresh_gruu == :rotate,
        do: assert(contact == "<#{next}>"),
        else: assert(contact =~ ";ob>")
    end
  end

  for offered <- [true, false] do
    @tag incoming_gruu: offered
    test "an UPDATE response uses the renewed identity with offer #{offered}", ctx do
      grant(ctx, ~s(;pub-gruu="#{@public}"))
      {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local", transfer: true, update: true)
      {port, invite} = request(ctx)
      answer(ctx, port, invite, ctx.target <> ";gr")
      {^port, %{method: "ACK"}} = request(ctx)
      assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
      next = "sip:new@example.test;gr"
      renew(ctx)
      grant(ctx, ~s(;temp-gruu="#{next}"))
      update = incoming_update(ctx, invite)

      update =
        if ctx.incoming_gruu,
          do: Message.set_body(update, "offer", "application/sdp"),
          else: update

      :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(update))

      if ctx.incoming_gruu do
        assert_receive {:sipper_call, ^call, {:offer, "leg", x, :update_response, _, _}}, 500
        assert {:ok, :answered} = Sipper.answer(call, x, "answer")
      end

      {^port, %{status: 200} = reply} = request(ctx)
      assert Message.get(reply, "Contact") == "<#{next}>"
    end
  end

  @spec incoming_update(map(), Message.t()) :: Message.t()
  defp incoming_update(ctx, invite) do
    {:ok, src} = :inet.port(ctx.s)

    Message.request("UPDATE", @public)
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{src};branch=z9hG4bK-remote;rport")
    |> Message.add("From", Message.get(invite, "To") <> ";tag=leg")
    |> Message.add("To", Message.get(invite, "From"))
    |> Message.add("Call-ID", Message.call_id(invite))
    |> Message.add("CSeq", "1 UPDATE")
    |> Message.add("Contact", "<#{ctx.target};gr>")
    |> Message.add("Max-Forwards", "70")
  end

  for phase <- [:pending, :rejected] do
    @tag incoming_history: phase
    test "an incoming GRUU forbids legacy REFER while #{phase}", ctx do
      grant(ctx, "")
      {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local", update: true)
      {port, invite} = request(ctx)
      answer(ctx, port, invite, ctx.target)
      {^port, %{method: "ACK"}} = request(ctx)
      assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
      update = Message.set_body(incoming_update(ctx, invite), "offer", "application/sdp")
      :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(update))
      assert_receive {:sipper_call, ^call, {:offer, "leg", x, :update_response, _, _}}, 500

      if ctx.incoming_history == :rejected do
        Sipper.reject(call, x, :unacceptable)
        {^port, %{status: 488}} = request(ctx)
      end

      assert {:error, %{kind: :refer_denied}} = Sipper.refer(ctx.ua, call, ctx.target)
    end
  end

  @tag :incoming_history
  test "a secure hop upgrades a managed Contact without a registration" do
    req =
      Message.request("UPDATE", "sips:peer@example.test")
      |> Message.add("Contact", "<sip:a@example.test>")

    assert Message.get(Gruu.refresh(req, :fallback), "Contact") == "<sips:a@example.test>"
  end

  for origin <- [:local, :peer, :pending] do
    @tag history: origin
    test "legacy REFER remembers #{origin} GRUU through UPDATE", ctx do
      grant(ctx, "")
      {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local", transfer: true, update: true)
      {port, invite} = request(ctx)
      target = if ctx.history == :peer, do: ctx.target <> ";gr", else: ctx.target
      answer(ctx, port, invite, target)
      {^port, %{method: "ACK"}} = request(ctx)
      assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500

      if ctx.history != :peer do
        renew(ctx)
        grant(ctx, ~s(;pub-gruu="#{@public}"))
      end

      assert {:ok, x} = Sipper.update(call, "leg", offer: :none)
      {^port, %{method: "UPDATE"} = update} = request(ctx)
      if ctx.history != :peer, do: assert(Message.get(update, "Contact") == "<#{@public}>")

      unless ctx.history == :pending do
        ok = Message.response(update, 200, "OK", [{"Contact", "<#{ctx.target}>"}])
        :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(ok))
        assert_receive {:sipper_call, ^call, {:change, "leg", ^x, :committed}}, 500
      end

      assert {:error, %{kind: :refer_denied}} = Sipper.refer(ctx.ua, call, ctx.target)
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
    end
  end

  for temporary <- [nil, @public] do
    @tag ordinary: temporary
    test "SIP-only formation skips SIPS public with alternative #{inspect(temporary)}", ctx do
      params = if ctx.ordinary, do: ~s(;temp-gruu="#{@public}"), else: ""
      grant(ctx, ~s(;pub-gruu="#{@temporary}") <> params)
      {_, uri} = advertised(ctx)
      assert String.starts_with?(uri, "sip:")
      if ctx.ordinary, do: assert(uri == @public), else: assert(String.ends_with?(uri, ";ob"))
    end
  end

  for route <- [:target, :route] do
    @tag secure_refresh: route
    test "secure #{route} upgrades the GRUU on a routed refresh", ctx do
      route = grant(ctx, ~s(;pub-gruu="#{@public}";temp-gruu="#{@temporary}"))
      source = Gruu.source(route, false, "sip:600@localhost;ob")

      req =
        if ctx.secure_refresh == :target,
          do: Message.request("INVITE", "sips:a@example.test"),
          else:
            Message.request("UPDATE", "sip:a@example.test")
            |> Message.add("Route", "<sips:first.example.test;lr>")

      assert Message.get(Gruu.refresh(req, source), "Contact") == "<#{@temporary}>"
    end
  end

  @spec advertised(map()) :: {:inet.port_number(), binary()}
  defp advertised(ctx) do
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local", transfer: true)
    {port, invite} = request(ctx)
    assert invite.method == "INVITE"
    [_, uri] = Regex.run(~r/^<([^>]+)>$/, Message.get(invite, "Contact"))

    busy =
      Message.response(invite, 486, "Busy")
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=busy")

    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(busy))
    {^port, %{method: "ACK"}} = request(ctx)
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 500
    {port, uri}
  end

  @spec target_instance(map(), %{binary() => :inet.port_number()}, binary(), :inet.port_number()) ::
          :ok
  defp target_instance(ctx, locations, uri, expected) do
    {:ok, port} = :inet.port(ctx.s)
    n = System.unique_integer([:positive])

    wire = [
      "OPTIONS #{uri} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:#{port};branch=z9hG4bK-#{n};rport\r\n",
      "Max-Forwards: 69\r\nFrom: <sip:remote@example.test>;tag=peer\r\nTo: <sip:600@127.0.0.1>\r\n",
      "Call-ID: probe-#{n}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    ]

    :ok = :gen_udp.send(ctx.s, @ip, Map.fetch!(locations, uri), wire)
    assert {:ok, {@ip, ^expected, raw}} = :gen_udp.recv(ctx.s, 0, 500)
    assert String.starts_with?(raw, "SIP/2.0 200 ")
    assert raw =~ "Call-ID: probe-#{n}\r\n"
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 40)
    :ok
  end

  @spec answer(map(), :inet.port_number(), Message.t(), binary()) :: :ok
  defp answer(ctx, port, invite, target) do
    reply =
      Message.response(invite, 200, "OK", [
        {"Contact", "<#{target}>"},
        {"Supported", "tdialog"},
        {"Allow", "INVITE, UPDATE"}
      ])
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=leg")
      |> Message.set_body("answer", "application/sdp")

    :gen_udp.send(ctx.s, @ip, port, Message.encode(reply))
  end
end
