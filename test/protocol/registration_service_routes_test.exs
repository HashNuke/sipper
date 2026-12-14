defmodule Sipper.Protocol.RegistrationServiceRoutesTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  @ip {127, 0, 0, 1}
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  setup context do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    service = "sip:127.0.0.1:#{port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]
    config = [aor: "sip:600@127.0.0.1", registrar: service, outbound: policy]

    config =
      if context[:retry_status] == 401 do
        key = "SIPPER_SERVICE_TEST_#{System.unique_integer([:positive])}"
        System.put_env(key, "fixture")
        on_exit(fn -> System.delete_env(key) end)

        credential =
          Sipper.Credential.new!(
            scope: :origin,
            realm: "lab",
            username: "600",
            service: service,
            source: {:env, key}
          )

        Keyword.merge(config, profile: :loopback_lab, credentials: [credential])
      else
        config
      end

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

  for status <- [401, 422] do
    @tag registered_retry: true, retry_status: status
    test "renewal preserves #{status} retry on the same association", ctx do
      routes = ["<sip:initial.example.test;lr>"]
      port = grant(ctx, routes)
      {:ok, _} = Sipper.call(ctx.ua, ctx.target, offer: "local", session_timer: [interval: 90])
      {^port, invite} = receive_request(ctx, "INVITE")
      renew(ctx)
      assert ^port = grant(ctx, ["<sip:renewed.example.test;lr>"])

      fields =
        case ctx.retry_status do
          401 -> [{"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}]
          422 -> [{"Min-SE", "120"}]
        end

      response =
        Message.response(invite, ctx.retry_status, "Retry", fields)
        |> Message.put_first("To", Message.get(invite, "To") <> ";tag=leg")

      :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(response))
      {^port, _} = receive_request(ctx, "ACK")
      {^port, retry} = receive_request(ctx, "INVITE")
      assert Message.cseq(retry) == {2, "INVITE"}
      assert Message.get_all(retry, "Route") == routes
      if ctx.retry_status == 401, do: assert(Message.get(retry, "Authorization"))
    end
  end

  @tag retry_status: 401
  test "OPTIONS authenticates after a same-socket renewal", ctx do
    port = grant(ctx, [])
    assert {:ok, _} = Sipper.options(ctx.ua, ctx.target)
    {^port, req} = receive_request(ctx, "OPTIONS")
    renew(ctx)
    assert ^port = grant(ctx, [])

    response =
      Message.response(req, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
      ])
      |> Message.put_first("To", Message.get(req, "To") <> ";tag=edge")

    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(response))
    {^port, retry} = receive_request(ctx, "OPTIONS")
    assert Message.get(retry, "Authorization")
  end

  @spec rotate(map(), :inet.port_number()) :: :inet.port_number()
  defp rotate(%{b: b} = ctx, port) do
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:probe, f.endpoint, 1, f.physical, :failed})
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    [down] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, down.recovery, {:recover, 1, f.physical}})
    replacement = grant(ctx, [])
    refute replacement == port
    replacement
  end

  @spec final(map(), :inet.port_number(), Message.t(), integer()) :: :ok
  defp final(ctx, port, invite, status) do
    response =
      Message.response(invite, status, "Response", [{"Contact", "<#{ctx.target}>"}])
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=leg")

    response =
      if status == 200,
        do: Message.set_body(response, "answer", "application/sdp"),
        else: response

    :gen_udp.send(ctx.s, @ip, port, Message.encode(response))
  end

  for action <- [:cancel, :cancel_retry, :failure, :success, :local_bye, :remote_bye] do
    @tag rotation: true, action: action
    test "registration replacement preserves #{action} on its original UDP socket", ctx do
      port = grant(ctx, [])
      {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
      {^port, invite} = receive_request(ctx, "INVITE")
      :ok = final(ctx, port, invite, 180)
      assert_receive {:sipper_call, ^call, {:progress, "leg", 180}}, 500

      case ctx.action do
        :cancel ->
          rotate(ctx, port)
          :ok = Sipper.hangup(call)
          {^port, _} = receive_request(ctx, "CANCEL")

        :cancel_retry ->
          :ok = Sipper.hangup(call)
          {^port, cancel} = receive_request(ctx, "CANCEL")
          rotate(ctx, port)
          {^port, ^cancel} = receive_request(ctx, "CANCEL")

        :failure ->
          rotate(ctx, port)
          :ok = final(ctx, port, invite, 486)
          {^port, _} = receive_request(ctx, "ACK")

        :success ->
          rotate(ctx, port)
          :ok = final(ctx, port, invite, 200)
          {^port, ack} = receive_request(ctx, "ACK")
          assert Message.get(ack, "Via") =~ ":#{port};"
          :ok = Sipper.hangup(call)
          {^port, bye} = receive_request(ctx, "BYE")
          assert Message.get(bye, "Via") =~ ":#{port};"

        action ->
          :ok = final(ctx, port, invite, 200)
          {^port, _} = receive_request(ctx, "ACK")
          assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500
          established(ctx, action, call, port, invite)
      end
    end
  end

  @spec established(map(), atom(), Sipper.Call.t(), :inet.port_number(), Message.t()) :: term()
  defp established(ctx, :local_bye, call, port, _) do
    :ok = Sipper.hangup(call)
    {^port, bye} = receive_request(ctx, "BYE")
    rotate(ctx, port)
    {^port, ^bye} = receive_request(ctx, "BYE")
  end

  defp established(ctx, :remote_bye, call, port, invite) do
    rotate(ctx, port)
    {:ok, p} = :inet.port(ctx.s)

    bye =
      Message.request("BYE", "sip:600@127.0.0.1:#{port};ob")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{p};branch=z9hG4bK-remote")
      |> Message.add("From", Message.get(invite, "To") <> ";tag=leg")
      |> Message.add("To", Message.get(invite, "From"))
      |> Message.add("Call-ID", Message.call_id(invite))
      |> Message.add("CSeq", "1 BYE")
      |> Message.add("Max-Forwards", "70")

    :ok = :gen_udp.send(ctx.s, @ip, port, Message.encode(bye))
    assert {:ok, {@ip, ^port, <<"SIP/2.0 200 ", _::binary>>}} = :gen_udp.recv(ctx.s, 0, 800)
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 500
  end

  @tag :rotation
  test "a replacement cannot receive responses for an INVITE pinned to the old socket", ctx do
    port = grant(ctx, [])
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    {^port, invite} = receive_request(ctx, "INVITE")
    fresh = rotate(ctx, port)
    :ok = final(ctx, fresh, invite, 486)
    {^port, ^invite} = receive_request(ctx, "INVITE")
    :ok = final(ctx, port, invite, 486)
    {^port, _} = receive_request(ctx, "ACK")
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 500
  end

  for method <- ["OPTIONS", "INVITE"],
      routes <- [[], ["<sip:initial.example.test;lr>"], ["<sip:replacement.example.test;lr>"]] do
    @tag queued_renewal: true, routes: routes, method: method
    test "an unsent #{method} observes the latest grant #{inspect(routes)}", ctx do
      port = grant(ctx, ["<sip:initial.example.test;lr>"])
      renew(ctx)
      {^port, req} = receive_request(ctx, "REGISTER")
      b = ctx.b
      [f] = :sys.get_state(b.flow).flows

      headers =
        [{"Contact", Message.get(req, "Contact")}, {"Expires", "120"}, {"Require", "outbound"}] ++
          Enum.map(ctx.routes, &{"Service-Route", &1})

      :sys.suspend(b.flow)

      probe =
        try do
          :ok =
            :gen_udp.send(
              ctx.s,
              @ip,
              port,
              Message.encode(Message.response(req, 200, "OK", headers))
            )

          await_queued(b.flow, :response, 100)
          :sys.suspend(f.endpoint)

          {probe, command} = queue_initial(ctx)
          await_queued(f.endpoint, command, 100)
          :sys.resume(b.flow)
          assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
          probe
        after
          :sys.resume(b.flow)
          :sys.resume(f.endpoint)
        end

      {^port, request} = receive_request(ctx, ctx.method)
      assert Message.get_all(request, "Route") == ctx.routes

      if ctx.method == "OPTIONS" do
        :ok =
          :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(request, 200, "OK")))

        assert_receive {:sipper_options, ^probe, {:ok, 200}}, 500
      else
        :ok = final(ctx, port, request, 486)
        {^port, _} = receive_request(ctx, "ACK")
        assert_receive {:sipper_call, ^probe, {:ended, _, _}}, 500
      end
    end
  end

  @spec queue_initial(map()) :: {Sipper.Call.t() | Sipper.Probe.t(), atom()}
  defp queue_initial(%{method: "INVITE"} = ctx) do
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    {call, :queue_invite}
  end

  defp queue_initial(ctx) do
    {:ok, probe} = Sipper.options(ctx.ua, ctx.target)
    {probe, :submit_options}
  end

  @spec await_queued(pid(), atom(), non_neg_integer()) :: :ok
  defp await_queued(_, _, 0), do: flunk("operation not queued")

  defp await_queued(flow, event, n) do
    {:messages, messages} = Process.info(flow, :messages)

    if Enum.any?(messages, fn
         {:sipper, _, {^event, _}} -> true
         {:binding_event, _, _, {^event, _}} -> true
         {:"$gen_cast", {^event, _, _, _, _}} -> true
         _ -> false
       end) do
      :ok
    else
      Process.sleep(2)
      await_queued(flow, event, n - 1)
    end
  end

  test "a live UDP association has no gap between published renewal snapshots", ctx do
    port = grant(ctx, ["<sip:first.example.test;lr>"])
    b = ctx.b
    [snapshot] = :sys.get_state(ctx.ua).bindings[b.ref].routes
    renew(ctx)
    {^port, req} = receive_request(ctx, "REGISTER")
    rows = for n <- 1..24, do: "<sip:r#{n}.test;lr>"

    headers =
      [{"Contact", Message.get(req, "Contact")}, {"Expires", "120"}, {"Require", "outbound"}] ++
        Enum.map(rows, &{"Service-Route", &1})

    :sys.suspend(ctx.ua)

    try do
      :ok =
        :gen_udp.send(ctx.s, @ip, port, Message.encode(Message.response(req, 200, "OK", headers)))

      await_queued(ctx.ua, :routes, 100)
      assert Sipper.RegistrationRoute.live?(snapshot)
    after
      :sys.resume(ctx.ua)
    end

    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    refute Sipper.RegistrationRoute.live?(snapshot)
    assert ^port = probe(ctx, rows)
  end

  for method <- ["OPTIONS", "INVITE"] do
    @tag suppression: true, method: method
    test "an unwritten #{method} reports suppression when renewal forces reselection", ctx do
      {port, reg} = receive_request(ctx, "REGISTER")
      {:ok, probe} = Sipper.options(ctx.ua, ctx.target)
      {ordinary, options} = receive_request(ctx, "OPTIONS")
      b = ctx.b

      grant_request = fn request ->
        headers = [
          {"Contact", Message.get(request, "Contact")},
          {"Expires", "120"},
          {"Require", "outbound"}
        ]

        :ok =
          :gen_udp.send(
            ctx.s,
            @ip,
            port,
            Message.encode(Message.response(request, 200, "OK", headers))
          )
      end

      grant_request.(reg)
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      renew(ctx)
      {^port, req} = receive_request(ctx, "REGISTER")
      [f] = :sys.get_state(b.flow).flows
      :sys.suspend(b.flow)

      call =
        try do
          grant_request.(req)
          await_queued(b.flow, :response, 100)
          :sys.suspend(f.endpoint)
          {call, command} = queue_initial(ctx)
          await_queued(f.endpoint, command, 100)
          :sys.resume(b.flow)
          assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
          busy = Message.response(options, 503, "Busy", [{"Retry-After", "60"}])
          :ok = :gen_udp.send(ctx.s, @ip, ordinary, Message.encode(busy))
          assert_receive {:sipper_options, ^probe, {:error, %{status: 503}}}, 500
          call
        after
          :sys.resume(b.flow)
          :sys.resume(f.endpoint)
        end

      if ctx.method == "OPTIONS" do
        assert_receive {:sipper_options, ^call, {:error, %{kind: :no_route, retry_after: 60}}},
                       300
      else
        assert_receive {:sipper_call, ^call,
                        {:ended, {:failed, %{kind: :no_route, retry_after: 60}}, :no_request}},
                       500
      end

      refute match?({:ok, _}, :gen_udp.recv(ctx.s, 0, 60))
    end
  end
end
