defmodule Sipper.Protocol.OutboundStreamTest do
  use ExUnit.Case, async: false
  alias Sipper.Test.TLSPeer
  @ip {127, 0, 0, 1}
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"
  @type socket :: :gen_tcp.socket() | :ssl.sslsocket()
  @type stream :: {:gen_tcp | :ssl, socket()}

  @spec tcp() :: {pid(), Sipper.Binding.t(), :gen_tcp.socket(), stream()}
  defp tcp do
    {:ok, l} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(l)
    service = "sip:127.0.0.1:#{port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: service, transport: :tcp, outbound: policy]
      )

    {:ok, b} = Sipper.register(ua)
    {:ok, s} = :gen_tcp.accept(l, 1000)
    {ua, b, l, {:gen_tcp, s}}
  end

  # Independent edge. Read a zero-body REGISTER directly from the stream.
  @spec grant(stream(), binary(), binary()) :: binary()
  defp grant({mod, s}, seq, acc \\ "") do
    {:ok, data} = mod.recv(s, 0, 1500)
    raw = acc <> data

    if String.ends_with?(raw, "\r\n\r\n") do
      assert String.starts_with?(raw, "REGISTER ")
      assert raw =~ "CSeq: #{seq} REGISTER\r\n"
      fields = String.split(raw, "\r\n")

      copied = copy_fields(fields)
      assert Enum.at(copied, 5) =~ "reg-id=1"

      :ok =
        mod.send(s, [
          "SIP/2.0 200 OK\r\n",
          Enum.join(copied, "\r\n"),
          "\r\nRequire: outbound\r\nFlow-Timer: 1\r\nContent-Length: 0\r\n\r\n"
        ])

      Enum.at(copied, 3)
    else
      grant({mod, s}, seq, raw)
    end
  end

  @spec copy_fields([binary()]) :: [binary()]
  defp copy_fields(fields) do
    for name <- ["Via", "From", "To", "Call-ID", "CSeq", "Contact", "Expires"] do
      field = Enum.find(fields, &String.starts_with?(&1, name <> ": "))
      if name == "To", do: field <> ";tag=edge", else: field
    end
  end

  test "a fragmented pong and a coalesced SIP message keep the original flow" do
    {ua, b, _, {:gen_tcp, s} = stream} = tcp()
    grant(stream, "1")
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1500)
    :ok = :gen_tcp.send(s, "\r")
    Process.sleep(25)
    :ok = :gen_tcp.send(s, "\nSIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n")
    assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1400)
    :ok = :gen_tcp.send(s, "\r\n")
    :ok = Sipper.unregister(b)
    grant(stream, "2")
    assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, :removed}}, 500
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end

  test "close replaces the connection and stale close cannot retire the new socket" do
    {ua, b, l, {:gen_tcp, s} = stream} = tcp()
    call_id = grant(stream, "1")
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    f = hd(:sys.get_state(b.flow).flows)
    [old] = Map.values(:sys.get_state(f.endpoint).conns)
    :gen_tcp.close(s)
    assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, %{kind: :flow_failed}}}}, 500
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    timer = hd(:sys.get_state(b.flow).flows).recovery
    send(b.flow, {:timeout, timer, {:recover, 1, g}})
    {:ok, next} = :gen_tcp.accept(l, 1000)
    assert ^call_id = grant({:gen_tcp, next}, "2")
    assert_receive {:sipper_registration, ^b, {:flow, 1, new, :up}}, 500
    refute new == g
    send(f.endpoint, {:tcp_closed, old})
    assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(next, 4, 1500)
    :gen_tcp.send(next, "\r\n")
    :ok = Sipper.unregister(b)
    grant({:gen_tcp, next}, "3")
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end

  @spec tls_edge() :: {pid(), Sipper.Binding.t(), :ssl.sslsocket(), binary()}
  @spec tls_edge(:outbound | keyword()) :: {pid(), Sipper.Binding.t(), :ssl.sslsocket(), binary()}
  defp tls_edge(options \\ :outbound) do
    dir = Path.join(System.tmp_dir!(), "sipper-stream-#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    host = "voice.example.test"
    {cert, key, ca} = TLSPeer.generate_cert(dir, host, host)

    {:ok, l} =
      :ssl.listen(0, [
        :binary,
        active: false,
        ip: @ip,
        certfile: String.to_charlist(cert),
        keyfile: String.to_charlist(key)
      ])

    {:ok, {_, port}} = :ssl.sockname(l)
    policy = [instance: @instance, flows: [{1, "sips:#{host}:#{port}"}], mode: :required]

    config = [
      aor: "sip:600@#{host}",
      registrar: "sips:registrar.example.test",
      transport: :tls,
      next_hop: {@ip, port},
      tls: [trust: {:cacertfile, ca}]
    ]

    {config, options} =
      case options do
        :outbound -> {Keyword.put(config, :outbound, policy), []}
        direct -> {Keyword.put(config, :registrar, "sip:#{host}"), direct}
      end

    {:ok, ua} =
      Sipper.start_link(
        account: config,
        refer_owner: self(),
        advertised: {"ua.example.test", 5091}
      )

    assert {:ok, b} = Sipper.register(ua, options)
    {:ok, s} = :ssl.transport_accept(l, 2000)
    {:ok, s} = :ssl.handshake(s, 2000)
    {ua, b, s, host}
  end

  for scheme <- ["sip", "sips"] do
    @tag service_tls: true, scheme: scheme
    test "preserve compatible Service-Route rows on TLS for #{scheme}", %{scheme: scheme} do
      {ua, b, s, host} = tls_edge()
      {:ok, register} = :ssl.recv(s, 0, 1500)
      fields = register |> String.split("\r\n") |> copy_fields()
      route = ~s("<sip:label>" <sip:one.test;lr>;x=1, <sips:two.test;lr>)

      :ok =
        :ssl.send(s, [
          "SIP/2.0 200 OK\r\n",
          Enum.join(fields, "\r\n"),
          "\r\nRequire: outbound\r\nService-Route: ",
          route,
          "\r\nContent-Length: 0\r\n\r\n"
        ])

      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      assert {:ok, _} = Sipper.options(ua, "#{scheme}:peer@#{host}")
      assert {:ok, <<"OPTIONS ", _::binary>> = raw} = :ssl.recv(s, 0, 1000)
      assert raw =~ ~s(Route: "<sip:label>" <#{scheme}:one.test;lr>;x=1, <sips:two.test;lr>)
    end
  end

  for mode <- [:ordinary, :public, :temporary] do
    @tag secure_gruu: mode
    test "a SIPS top Service-Route requires secure Contact in #{mode} mode", ctx do
      {ua, b, s, host} = tls_edge()
      {:ok, register} = :ssl.recv(s, 0, 1500)
      params = ~s(;pub-gruu="sip:unsafe@example.test;gr")

      extra =
        if ctx.secure_gruu == :temporary, do: ~s(;temp-gruu="sips:safe@example.test;gr"), else: ""

      fields =
        register
        |> String.split("\r\n")
        |> copy_fields()
        |> List.update_at(5, &(&1 <> params <> extra))

      :ok =
        :ssl.send(s, [
          "SIP/2.0 200 OK\r\n",
          Enum.join(fields, "\r\n"),
          "\r\nRequire: outbound\r\nService-Route: <sips:first.test;lr>\r\nContent-Length: 0\r\n\r\n"
        ])

      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500

      assert {:ok, _} =
               Sipper.call(ua, "sip:peer@#{host}",
                 offer: "local",
                 transfer: ctx.secure_gruu != :ordinary
               )

      assert {:ok, <<"INVITE ", _::binary>> = raw} = :ssl.recv(s, 0, 1000)
      assert raw =~ "Route: <sips:first.test;lr>"
      assert raw =~ "Contact: <sips:"

      if ctx.secure_gruu == :temporary,
        do: assert(raw =~ "Contact: <sips:safe@example.test;gr>"),
        else: assert(raw =~ ";ob>")
    end
  end

  @spec direct_grant(:ssl.sslsocket(), binary()) :: :ok
  defp direct_grant(s, expires) do
    {:ok, register} = :ssl.recv(s, 0, 1500)
    assert String.starts_with?(register, "REGISTER ")
    assert register =~ ";transport=tls"
    refute register =~ "reg-id="
    fields = register |> String.split("\r\n") |> copy_fields()
    assert List.last(fields) == "Expires: #{expires}"

    :ssl.send(s, [
      "SIP/2.0 200 OK\r\n",
      Enum.join(fields, "\r\n"),
      "\r\nContent-Length: 0\r\n\r\n"
    ])
  end

  test "a configured direct TLS contact pings the registered stream and stops on removal" do
    {ua, b, s, _} = tls_edge(expires: 600, contact_profile: :legacy_tls, keepalive: {:crlf, 1})
    :ok = direct_grant(s, "600")
    assert_receive {:sipper_registration, ^b, {:registered, %{expires: 600}}}, 1000
    assert {:ok, "\r\n\r\n"} = :ssl.recv(s, 4, 1500)
    :ok = :ssl.send(s, "\r\n")
    :ok = Sipper.refresh(b)
    :ok = direct_grant(s, "600")
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 1000
    assert {:ok, "\r\n\r\n"} = :ssl.recv(s, 4, 1500)
    :ok = :ssl.send(s, "\r\n")
    :ok = Sipper.unregister(b)
    :ok = direct_grant(s, "0")
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 1000
    assert {:error, :timeout} = :ssl.recv(s, 0, 1200)
    :ok = Sipper.close(ua)
  end

  test "a lost direct TLS stream retires the binding without Outbound recovery" do
    {ua, b, s, _} =
      tls_edge(
        expires: 600,
        refresh: {:percent, 90},
        contact_profile: :legacy_tls,
        keepalive: {:crlf, 180}
      )

    :ok = direct_grant(s, "600")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1000
    [flow] = :sys.get_state(b.flow).flows
    assert Process.read_timer(flow.renew_timer) in 538_000..540_000
    [ping] = :sys.get_state(flow.endpoint).routing.pings |> Map.values()
    assert Process.read_timer(ping.cadence) in 178_000..180_000
    :ok = :ssl.close(s)
    assert_receive {:sipper_registration, ^b, {:lost, %Sipper.Error{kind: :flow_failed}}}, 1000

    assert_receive {:sipper_registration, ^b,
                    {:ended, {:failed, %Sipper.Error{kind: :flow_failed}}}},
                   1000

    :ok = Sipper.close(ua)
  end

  @tag :direct_loss
  test "a rejected refresh does not hide a subsequent direct TLS loss" do
    {ua, b, s, _} = tls_edge(expires: 600, contact_profile: :legacy_tls, keepalive: {:crlf, 180})
    :ok = direct_grant(s, "600")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1000
    :ok = Sipper.refresh(b)
    {:ok, register} = :ssl.recv(s, 0, 1500)
    fields = register |> String.split("\r\n") |> copy_fields()

    :ok =
      :ssl.send(s, [
        "SIP/2.0 503 Service Unavailable\r\n",
        Enum.join(fields, "\r\n"),
        "\r\nContent-Length: 0\r\n\r\n"
      ])

    assert_receive {:sipper_registration, ^b, {:refresh_failed, %{status: 503}, _}}, 1000
    :ok = :ssl.close(s)
    assert_receive {:sipper_registration, ^b, {:lost, %Sipper.Error{kind: :flow_failed}}}, 1000
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, _}}}, 1000
    :ok = Sipper.close(ua)
  end

  @tag :direct_loss
  test "a queued refresh cannot redial before the owner processes a direct TLS loss" do
    {ua, b, s, _} = tls_edge(expires: 600, contact_profile: :legacy_tls, keepalive: {:crlf, 180})
    :ok = direct_grant(s, "600")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1000
    [flow] = :sys.get_state(b.flow).flows
    ep = flow.endpoint
    assert Map.has_key?(:sys.get_state(ep).routing.pings, flow.socket)
    :ok = :sys.suspend(ep)

    try do
      send(ep, {:ssl_closed, flow.socket})
      :ok = Sipper.refresh(b)
      assert map_size(:sys.get_state(b.flow).pending) == 1
      :ok = :sys.suspend(b.flow)
    after
      :ok = :sys.resume(ep)
    end

    try do
      state = :sys.get_state(ep)
      assert state.conns == %{}
      assert map_size(state.stream_dials) == 0
    after
      :ok = :sys.resume(b.flow)
    end

    assert_receive {:sipper_registration, ^b, {:lost, %Sipper.Error{kind: :flow_failed}}}, 1000
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, _}}}, 1000
    :ok = :ssl.close(s)
    :ok = Sipper.close(ua)
  end

  test "a missing direct TLS pong closes the stream and reports loss only once" do
    {ua, b, s, _} = tls_edge(expires: 600, contact_profile: :legacy_tls, keepalive: {:crlf, 1})
    :ok = direct_grant(s, "600")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 1000
    assert {:ok, "\r\n\r\n"} = :ssl.recv(s, 4, 1500)
    [flow] = :sys.get_state(b.flow).flows
    ping = Map.fetch!(:sys.get_state(flow.endpoint).routing.pings, flow.socket)
    assert Process.read_timer(ping.timer) in 9_000..10_000
    send(flow.endpoint, {:timeout, ping.timer, {:pong, flow.socket, flow.physical}})
    assert_receive {:sipper_registration, ^b, {:lost, %Sipper.Error{kind: :flow_failed}}}, 1000
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, _}}}, 1000
    assert {:error, :closed} = :ssl.recv(s, 0, 1000)
    :ok = Sipper.close(ua)
    refute_received {:sipper_registration, ^b, _}
  end

  test "TLS ping and fragmented pong use the verified registration channel" do
    {_, b, s, _} = tls_edge()
    grant({:ssl, s}, "1")
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    assert {:ok, "\r\n\r\n"} = :ssl.recv(s, 4, 1500)
    :ok = :ssl.send(s, "\r")
    :ok = :ssl.send(s, "\n")
    assert {:ok, "\r\n\r\n"} = :ssl.recv(s, 4, 1500)
    :ssl.close(s)
    assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, _}}}, 500
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
  end

  for scenario <- [:timeout, :body, :after_message, :too_late] do
    @tag scenario: scenario
    test "pong deadline with #{scenario}", ctx do
      {_, b, _, {:gen_tcp, s} = stream} = tcp()
      grant(stream, "1")
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1500)
      ep = hd(:sys.get_state(b.flow).flows).endpoint
      [socket] = Map.values(:sys.get_state(ep).conns)
      probe = :sys.get_state(ep).routing.pings[socket]
      assert Process.read_timer(probe.timer) in 9_000..10_000
      header = "SIP/2.0 200 OK\r\nContent-Length: 2\r\n\r\n"

      if ctx.scenario != :timeout do
        send(ep, {:tcp, socket, header <> "\r"})
      end

      send(ep, {:timeout, probe.timer, {:pong, socket, g}})

      if ctx.scenario != :timeout do
        refute_receive {:sipper_registration, ^b, {:lost, _}}, 80

        suffix =
          case ctx.scenario do
            :after_message -> "\r\n"
            :too_late -> header <> "xx\r\n"
            :body -> ""
          end

        send(ep, {:tcp, socket, "\n" <> suffix})
      end

      if ctx.scenario == :after_message do
        assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1500)
      else
        assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, _}}}, 500
        assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
        assert {:error, :closed} = :gen_tcp.recv(s, 0, 500)
      end
    end
  end

  for reason <- [:preexisting, :malformed, :late] do
    @tag reason: reason, stream_extra: true
    test "a #{reason} fragment cannot satisfy the outstanding ping", ctx do
      {_, b, _, {:gen_tcp, s} = stream} = tcp()
      grant(stream, "1")
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      ep = hd(:sys.get_state(b.flow).flows).endpoint
      [socket] = Map.values(:sys.get_state(ep).conns)
      if ctx.reason == :preexisting, do: send(ep, {:tcp, socket, "\r"})
      assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1500)
      probe = :sys.get_state(ep).routing.pings[socket]
      timeout = {:timeout, probe.timer, {:pong, socket, g}}

      case ctx.reason do
        :malformed ->
          send(ep, {:tcp, socket, "SIP/2.0 200 OK\r\nContent-Length:"})
          send(ep, timeout)
          send(ep, {:tcp, socket, " invalid\r\n\r\n"})

        :preexisting ->
          send(ep, {:tcp, socket, "\n"})
          send(ep, timeout)

        :late ->
          :sys.replace_state(ep, fn state ->
            update_in(state.routing.pings[socket].start, &(&1 - 10_001))
          end)

          send(ep, {:tcp, socket, "\r\n"})
      end

      assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
      assert {:error, :closed} = :gen_tcp.recv(s, 0, 500)
    end
  end

  for scenario <- [
        :retiring,
        :queued,
        :split,
        :lf,
        :bad_cr,
        :cadence,
        :long_finish,
        :non_digit,
        :zero,
        :request_version,
        :later_invalid,
        :while_finishing
      ] do
    @tag scenario: scenario, stream_holds: true
    test "stream deadline with #{scenario}", ctx do
      {ua, b, _, {:gen_tcp, s} = stream} = tcp()
      grant(stream, "1")
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1500)
      ep = hd(:sys.get_state(b.flow).flows).endpoint
      [socket] = Map.values(:sys.get_state(ep).conns)
      probe = :sys.get_state(ep).routing.pings[socket]
      timeout = {:timeout, probe.timer, {:pong, socket, g}}

      case ctx.scenario do
        :while_finishing ->
          send(ep, {:tcp, socket, "SIP/2.0 200 OK\r\nContent-Length: 2\r\n\r\nx"})
          send(ep, timeout)
          assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1400)
          assert :sys.get_state(ep).routing.pings[socket].timer == probe.timer
          send(ep, {:tcp, socket, "y"})
          assert_receive {:sipper_registration, ^b, {:lost, _}}, 500

        kind when kind in [:non_digit, :zero, :request_version, :later_invalid] ->
          fragment = %{
            non_digit: "SIP/2.0 X",
            zero: "SIP/2.0 000 Bad\r\n",
            request_version: "OPTIONS sip:a@b SIP/3",
            later_invalid: "SIP/2.0 2"
          }

          send(ep, {:tcp, socket, fragment[kind]})
          send(ep, timeout)

          if kind == :later_invalid do
            assert :sys.get_state(ep).routing.pings[socket].phase == :finishing
            send(ep, {:tcp, socket, "X"})
          end

          assert_receive {:sipper_registration, ^b, {:lost, _}}, 500

        :long_finish ->
          send(ep, {:tcp, socket, "SIP/2.0 200 OK\r\nContent-Length: 2\r\n\r\nx"})
          send(ep, timeout)
          Process.sleep(1100)
          send(ep, {:tcp, socket, "y\r\n"})
          assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 500)
          refute_receive {:sipper_registration, ^b, {:lost, _}}, 80

        :retiring ->
          :ok = Sipper.unregister(b)
          send(ep, timeout)
          grant(stream, "2")
          assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
          assert :ok = Sipper.close(ua)

        :cadence ->
          assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1400)
          send(ep, timeout)
          assert_receive {:sipper_registration, ^b, {:lost, _}}, 500

        kind when kind in [:lf, :bad_cr] ->
          send(ep, {:tcp, socket, if(kind == :lf, do: "\n", else: "\rx")})
          send(ep, timeout)
          assert_receive {:sipper_registration, ^b, {:lost, _}}, 500

        kind ->
          :sys.suspend(ep)

          try do
            send(ep, {:tcp, socket, "SIP/2.0 200 OK\r\nContent-Length: 2\r\n\r\nx"})
            send(ep, timeout)

            for part <- if(kind == :split, do: ["y\r", "\n"], else: ["y", "\r\n"]) do
              send(ep, {:tcp, socket, part})
            end
          after
            :sys.resume(ep)
          end

          assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1400)
          refute_receive {:sipper_registration, ^b, {:lost, _}}, 80
      end
    end
  end

  for {prefix, suffix, valid} <- [
        {"OPTIONS x-test://u:a:b@[::1]/", " SIP/2.0", true},
        {"OPTIONS x-test://u:a;b@[::1]/", " SIP/2.0", true},
        {"OPTIONS x-test://@[::1]/", " SIP/2.0", true},
        {"OPTIONS http://proxy.example/leg@[::1]/ SIP/2.0", "", false},
        {"OPTIONS http://proxy.example?x=@[::1]", "", false},
        {"OPTIONS http://bob@x@[::1]", "", false},
        {"OPTIONS http://proxy.example/leg@", "[::1]/ SIP/2.0", false},
        {"OPTIONS http://bob:pass@[::", "1]/%5Bx%5D SIP/2.0", true},
        {"OPTIONS http://[::", "1]/ SIP/2.0", true},
        {"OPTIONS http://[::1]/ SIP/2.0", "\r\nX-Test: ok", true},
        {"OPTIONS sip:user@a@", "", false},
        {"OPTIONS sip:a@[gggg", "", false},
        {"OPTIONS sip:@host SIP/2.0", "", false},
        {"OPTIONS sip:a@host/path SIP/2.0", "", false},
        {"OPTIONS sip:alice@domain.test:", "+5600 SIP/2.0", false},
        {"OPTIONS sip:alice@domain.test:", "5600;lr SIP/2.0", true},
        {"OPTIONS <sip:a@b> SIP/2.0\r\n", "", false},
        {"OPTIONS <sip:", "", false},
        {"OPTIONS abc SIP/2.0\r\n", "", false},
        {"SIP/2.0 200 No\0", "", false},
        {"SIP/2.0 ", "0200 OK", false},
        {"SIP/2.0 ", "+200 OK", false},
        {"SIP/2.0 200 %", "2Z", false},
        {"SIP/2.0 200 %", "20", true},
        {"OPTIONS tel:+12", "34 SIP/2.0", true},
        {"OPTIONS sip:a@[::", "1] SIP/2.0", true}
      ] do
    @tag line_check: true, prefix: prefix, suffix: suffix, valid: valid
    test "pong after deadline checks #{inspect(prefix)} and #{inspect(suffix)}", ctx do
      {_, b, _, {:gen_tcp, s} = stream} = tcp()
      grant(stream, "1")
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      assert {:ok, "\r\n\r\n"} = :gen_tcp.recv(s, 4, 1500)
      ep = hd(:sys.get_state(b.flow).flows).endpoint
      [socket] = Map.values(:sys.get_state(ep).conns)
      probe = :sys.get_state(ep).routing.pings[socket]
      send(ep, {:tcp, socket, ctx.prefix})
      send(ep, {:timeout, probe.timer, {:pong, socket, g}})

      if ctx.suffix != "" do
        assert :sys.get_state(ep).routing.pings[socket].phase == :finishing
        send(ep, {:tcp, socket, ctx.suffix <> "\r\nContent-Length: 0\r\n\r\n\r\n"})
      end

      if ctx.valid do
        assert :sys.get_state(ep).routing.pings[socket].phase == :idle
      else
        assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
      end
    end
  end

  @tag :edge_dns
  test "a replacement stream remains pinned through renewal and removal" do
    {:ok, l} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(l)
    parent = self()

    resolver = fn
      "edge.example.test", :a ->
        send(parent, :edge_query)
        {:ok, [%{type: :a, address: @ip, ttl: 0}]}

      _, _ ->
        {:error, :nodata}
    end

    policy = [instance: @instance, flows: [{1, "sip:edge.example.test:#{port}"}], mode: :required]

    config = [
      aor: "sip:600@127.0.0.1",
      registrar: "sip:127.0.0.1",
      transport: :tcp,
      routing: :rfc3263,
      outbound: policy
    ]

    {:ok, ua} = Sipper.Account.start_link([account: config], resolver)
    assert {:ok, b} = Sipper.register(ua)
    assert_receive :edge_query, 500
    {:ok, s} = :gen_tcp.accept(l, 1000)
    call = grant({:gen_tcp, s}, "1")
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    :gen_tcp.close(s)
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, g}})
    assert_receive :edge_query, 500
    {:ok, next} = :gen_tcp.accept(l, 1000)
    assert ^call = grant({:gen_tcp, next}, "2")
    assert_receive {:sipper_registration, ^b, {:flow, 1, _, :up}}, 500
    f = hd(:sys.get_state(b.flow).flows)
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    assert ^call = grant({:gen_tcp, next}, "3")
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    :ok = Sipper.unregister(b)
    assert ^call = grant({:gen_tcp, next}, "4")
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    refute_received :edge_query
  end

  test "OPTIONS uses the already registered stream" do
    {ua, b, l, {:gen_tcp, s} = stream} = tcp()
    grant(stream, "1")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    {:ok, port} = :inet.port(l)
    assert {:ok, probe} = Sipper.options(ua, "sip:peer@127.0.0.1:#{port}")
    assert {:ok, <<"OPTIONS ", _::binary>> = request} = :gen_tcp.recv(s, 0, 700)

    headers =
      for key <- ["Via", "From", "To", "Call-ID", "CSeq"] do
        field = Enum.find(String.split(request, "\r\n"), &String.starts_with?(&1, key <> ": "))
        if key == "To", do: field <> ";tag=edge", else: field
      end

    :ok =
      :gen_tcp.send(s, [
        "SIP/2.0 200 OK\r\n",
        Enum.join(headers, "\r\n"),
        "\r\nContent-Length: 0\r\n\r\n"
      ])

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 500
  end

  test "an initial INVITE and negative ACK share the registered stream" do
    {ua, b, l, {:gen_tcp, s} = stream} = tcp()
    grant(stream, "1")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    {:ok, port} = :inet.port(l)
    assert {:ok, _} = Sipper.call(ua, "sip:peer@127.0.0.1:#{port}", offer: "local")
    assert {:ok, <<"INVITE ", _::binary>> = request} = :gen_tcp.recv(s, 0, 700)
    assert request =~ ";transport=tcp;ob>"
    assert request =~ "Supported: outbound\r\n"
    fields = request |> String.split("\r\n") |> copy_fields() |> Enum.take(5)

    :ok =
      :gen_tcp.send(s, [
        "SIP/2.0 486 Busy Here\r\n",
        Enum.join(fields, "\r\n"),
        "\r\nContent-Length: 0\r\n\r\n"
      ])

    assert {:ok, <<"ACK ", _::binary>>} = :gen_tcp.recv(s, 0, 700)
  end

  @tag :physical_loss
  test "a closed stream is fenced before the binding consumes the loss" do
    {ua, b, l, {:gen_tcp, s} = stream} = tcp()
    grant(stream, "1")
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    {:ok, port} = :inet.port(l)
    [f] = :sys.get_state(b.flow).flows
    :sys.suspend(b.flow)

    try do
      :ok = :gen_tcp.close(s)
      await_closed(f.endpoint, 100)
      assert {:ok, _} = Sipper.options(ua, "sip:peer@127.0.0.1:#{port}")
      assert {:ok, fresh} = :gen_tcp.accept(l, 700)
      assert {:ok, <<"OPTIONS ", _::binary>>} = :gen_tcp.recv(fresh, 0, 700)
    after
      :sys.resume(b.flow)
    end
  end

  @spec await_closed(pid(), non_neg_integer()) :: :ok
  defp await_closed(_, 0), do: flunk("stream still connected")

  defp await_closed(endpoint, n) do
    if :sys.get_state(endpoint).conns == %{} do
      :ok
    else
      Process.sleep(2)
      await_closed(endpoint, n - 1)
    end
  end

  for method <- ["OPTIONS", "INVITE"] do
    @tag queued_close: true, method: method
    test "a close queued before #{method} reselects before dialing", %{method: method} do
      {ua, b, l, {:gen_tcp, s} = stream} = tcp()
      grant(stream, "1")
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      {:ok, port} = :inet.port(l)
      [f] = :sys.get_state(b.flow).flows
      [socket] = Map.values(:sys.get_state(f.endpoint).conns)
      :sys.suspend(f.endpoint)

      try do
        send(f.endpoint, {:tcp_closed, socket})
        :ok = :gen_tcp.close(s)
        target = "sip:peer@127.0.0.1:#{port}"

        if method == "INVITE" do
          assert {:ok, _} = Sipper.call(ua, target, offer: "local")
          await_submission(f.endpoint, :prepare_invite, 100)
        else
          assert {:ok, _} = Sipper.options(ua, target)
          await_submission(f.endpoint, :submit_options, 100)
        end
      after
        :sys.resume(f.endpoint)
      end

      assert {:ok, fresh} = :gen_tcp.accept(l, 700)
      assert {:ok, data} = :gen_tcp.recv(fresh, 0, 700)
      assert String.starts_with?(data, method <> " ")
      assert {:error, :timeout} = :gen_tcp.accept(l, 60)
    end
  end

  @spec await_submission(pid(), atom(), non_neg_integer()) :: :ok
  defp await_submission(_, _, 0), do: flunk("missing pending submission")

  defp await_submission(ep, event, n) do
    {:messages, messages} = Process.info(ep, :messages)

    if Enum.any?(messages, &match?({:"$gen_cast", {^event, _, _, _, _}}, &1)) do
      :ok
    else
      Process.sleep(2)
      await_submission(ep, event, n - 1)
    end
  end

  @tag :secondary
  test "a retired secondary edge cannot dial before INVITE reselection" do
    {:ok, l} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(l)
    service = "sip:127.0.0.1:#{port}"
    policy = [instance: @instance, flows: [{1, service}, {2, service}], mode: :required]

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: service, transport: :tcp, outbound: policy]
      )

    {:ok, b} = Sipper.register(ua)
    {:ok, s1} = :gen_tcp.accept(l, 1000)
    {:ok, s2} = :gen_tcp.accept(l, 1000)

    for s <- [s1, s2] do
      {:ok, raw} = :gen_tcp.recv(s, 0, 1000)
      [_, id] = Regex.run(~r/reg-id=(\d+)/, raw)
      fields = copy_fields(String.split(raw, "\r\n"))
      status = if id == "1", do: "439 Refused", else: "200 OK"

      :ok =
        :gen_tcp.send(s, [
          "SIP/2.0 ",
          status,
          "\r\n",
          Enum.join(fields, "\r\n"),
          "\r\nRequire: outbound\r\nContent-Length: 0\r\n\r\n"
        ])
    end

    assert_receive {:sipper_registration, ^b, {:flow, 2, _, :up}}, 500
    [_, f] = :sys.get_state(b.flow).flows
    [socket] = Map.values(:sys.get_state(f.endpoint).conns)
    :sys.suspend(f.endpoint)

    try do
      send(f.endpoint, {:tcp_closed, socket})
      assert {:ok, _} = Sipper.call(ua, "sip:peer@127.0.0.1:#{port}", offer: "local")
      await_submission(f.endpoint, :prepare_invite, 100)
    after
      :sys.resume(f.endpoint)
    end

    assert {:error, :timeout} = :gen_tcp.accept(l, 400)

    assert Enum.any?([s1, s2], fn s ->
             match?({:ok, <<"INVITE ", _::binary>>}, :gen_tcp.recv(s, 0, 200))
           end)
  end

  @tag :transfer_tls
  test "an independent TLS edge delivers action success before REFER acceptance" do
    {ua, b, s, host} = tls_edge()
    {:ok, register} = :ssl.recv(s, 0, 1500)
    local = "sips:device@#{host};gr=local"
    remote = "sips:peer@#{host};gr=other"

    fields =
      register
      |> String.split("\r\n")
      |> copy_fields()
      |> List.update_at(5, &(&1 <> ~s(;pub-gruu="#{local}")))

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 OK\r\n",
        Enum.join(fields, "\r\n"),
        "\r\nRequire: outbound\r\nContent-Length: 0\r\n\r\n"
      ])

    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    assert {:ok, call} = Sipper.call(ua, "sips:peer@#{host}", offer: "local", transfer: true)
    assert {:ok, <<"INVITE ", _::binary>> = invite} = :ssl.recv(s, 0, 1500)
    assert invite =~ "Contact: <#{local}>"

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 OK\r\n",
        transaction_fields(invite),
        "\r\nContact: <#{remote}>\r\nSupported: gruu, tdialog\r\nContent-Type: application/sdp\r\nContent-Length: 6\r\n\r\nanswer"
      ])

    assert {:ok, <<"ACK ", _::binary>>} = :ssl.recv(s, 0, 1500)
    assert_receive {:sipper_call, ^call, {:connected, "edge"}}, 500
    assert {:error, %{kind: :secure_route_required}} = Sipper.refer(call, "sip:other@#{host}")
    assert {:ok, t} = Sipper.refer(call, "sips:other@#{host}")
    assert {:ok, <<"REFER ", _::binary>> = req} = :ssl.recv(s, 0, 1500)
    assert req =~ "REFER #{remote} SIP/2.0"
    assert req =~ "Contact: <#{local}>"
    refute req =~ "Authorization:"
    [_, from, to, id, _] = String.split(transaction_fields(req), "\r\n")
    body = "SIP/2.0 200 OK\r\n"

    payload =
      [
        "NOTIFY #{local} SIP/2.0\r\nVia: SIP/2.0/TLS #{host};branch=z9hG4bK-nt1\r\n",
        String.replace_prefix(to, "To:", "From:"),
        "\r\n",
        String.replace_prefix(from, "From:", "To:"),
        "\r\n",
        id,
        "\r\nCSeq: 1 NOTIFY\r\nMax-Forwards: 70\r\nEvent: refer;id=1\r\nSubscription-State: terminated;reason=noresource\r\nContact: <#{remote}>\r\nContent-Type: message/sipfrag\r\nContent-Length: #{byte_size(body)}\r\n\r\n",
        body
      ]
      |> IO.iodata_to_binary()

    downgraded =
      payload
      |> String.replace_prefix("NOTIFY sips:", "NOTIFY sip:")
      |> String.replace("nt1", "nt0")

    :ok = :ssl.send(s, downgraded)
    assert {:ok, <<"SIP/2.0 480 ", _::binary>>} = :ssl.recv(s, 0, 1500)
    :ok = :ssl.send(s, payload)
    assert {:ok, <<"SIP/2.0 200 ", _::binary>>} = :ssl.recv(s, 0, 1500)
    refute_received {:sipper_transfer, ^t, _}

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 OK\r\n",
        transaction_fields(req),
        "\r\nContent-Length: 0\r\n\r\n"
      ])

    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
  end

  @spec transaction_fields(binary()) :: binary()
  defp transaction_fields(req) do
    req |> String.split("\r\n") |> copy_fields() |> Enum.take(5) |> Enum.join("\r\n")
  end

  @spec tls_decision() ::
          {pid(), Sipper.Binding.t(), term(), binary(), binary(), Sipper.Transfer.t()}
  defp tls_decision do
    {ua, b, s, host} = tls_edge()
    {:ok, register} = :ssl.recv(s, 0, 1500)
    local = "sip:device@#{host};gr=local"
    remote = "sip:peer@#{host};gr=other"

    fields =
      register
      |> String.split("\r\n")
      |> copy_fields()
      |> List.update_at(5, &(&1 <> ~s(;pub-gruu="#{local}")))

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 OK\r\n",
        Enum.join(fields, "\r\n"),
        "\r\nRequire: outbound\r\nContent-Length: 0\r\n\r\n"
      ])

    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    assert {:ok, call} = Sipper.call(ua, "sip:peer@#{host}", offer: "local", transfer: true)
    assert {:ok, <<"INVITE ", _::binary>> = invite} = :ssl.recv(s, 0, 1500)
    assert invite =~ "Contact: <#{local}>"

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 OK\r\n",
        transaction_fields(invite),
        "\r\nContact: <#{remote}>\r\nSupported: gruu, tdialog\r\nContent-Type: application/sdp\r\nContent-Length: 6\r\n\r\nanswer"
      ])

    assert {:ok, <<"ACK ", _::binary>>} = :ssl.recv(s, 0, 1500)
    assert_receive {:sipper_call, ^call, {:connected, "edge"}}, 500
    [_, tag] = Regex.run(~r/From: [^\r\n]+;tag=([^;\r\n]+)/, invite)
    [_, id] = Regex.run(~r/Call-ID: ([^\r\n]+)/, invite)

    req =
      "REFER #{local} SIP/2.0\r\nVia: SIP/2.0/TLS #{host};branch=z9hG4bK-rr\r\nFrom: <sip:peer@#{host}>;tag=a\r\nTo: <#{local}>\r\nCall-ID: inbound\r\nCSeq: 7 REFER\r\nMax-Forwards: 70\r\nContact: <#{remote}>\r\nRefer-To: <sip:other@#{host}>\r\nTarget-Dialog: #{id};local-tag=#{tag};remote-tag=edge\r\nContent-Length: 0\r\n\r\n"

    :ok = :ssl.send(s, req)
    assert_receive {:sipper_refer, t, _}, 1000
    {ua, b, s, host, req, t}
  end

  @spec tls_frame(term(), binary()) :: {binary(), binary()}
  defp tls_frame(s, buffer) do
    with [head, body] <- :binary.split(buffer, "\r\n\r\n"),
         [_, digits] <- Regex.run(~r/Content-Length: (\d+)/i, head),
         size = String.to_integer(digits),
         <<payload::binary-size(^size), rest::binary>> <- body do
      {head <> "\r\n\r\n" <> payload, rest}
    else
      _ ->
        {:ok, bytes} = :ssl.recv(s, 0, 1500)
        tls_frame(s, buffer <> bytes)
    end
  end

  @spec confirm_notify(term(), binary()) :: :ok
  defp confirm_notify(s, raw) do
    fields =
      for name <- ~w(Via From To Call-ID CSeq) do
        Enum.find(String.split(raw, "\r\n"), &String.starts_with?(&1, name <> ": "))
      end

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 OK\r\n",
        Enum.join(fields, "\r\n"),
        "\r\nContent-Length: 0\r\n\r\n"
      ])
  end

  @spec tls_target() ::
          {socket(), binary(), Sipper.Transfer.t(), Sipper.Call.t(), binary(), binary(), binary()}
  defp tls_target do
    {_, _, s, host, _, t} = tls_decision()
    assert {:ok, target} = Sipper.accept_refer(t, offer: "second")
    {frames, rest} = Enum.map_reduce(1..3, "", fn _, acc -> tls_frame(s, acc) end)
    assert Enum.any?(frames, &String.starts_with?(&1, "SIP/2.0 200 OK"))
    invite = Enum.find(frames, &String.starts_with?(&1, "INVITE sip:other@#{host} "))
    assert String.ends_with?(invite, "\r\n\r\nsecond")
    initial = Enum.find(frames, &String.starts_with?(&1, "NOTIFY sip:peer@#{host};gr=other "))
    assert initial =~ "Event: refer;id=7\r\n"
    assert String.ends_with?(initial, "\r\n\r\nSIP/2.0 100 Trying\r\n")
    confirm_notify(s, initial)

    assert_receive {:sipper_transfer, ^t, :accepted}, 1000
    {s, host, t, target, invite, initial, rest}
  end

  @tag :inbound_tls
  test "the independent TLS peer sees the target refusal after acceptance" do
    {s, _, t, target, invite, _, rest} = tls_target()

    :ok =
      :ssl.send(s, [
        "SIP/2.0 486 Private\r\n",
        transaction_fields(invite),
        "\r\nContent-Length: 0\r\n\r\n"
      ])

    {<<"ACK ", _::binary>>, rest} = tls_frame(s, rest)
    {<<"NOTIFY ", _::binary>> = last, ""} = tls_frame(s, rest)
    assert last =~ "Subscription-State: terminated;reason=noresource\r\n"
    assert String.ends_with?(last, "\r\n\r\nSIP/2.0 486 Busy Here\r\n")
    confirm_notify(s, last)

    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :sip_final, status: 486}}}},
                   1000

    assert_receive {:sipper_call, ^target, {:ending, {:failed, %{status: 486}}}}, 1000
  end

  @tag :inbound_tls
  test "the independent TLS subscriber expires before the target call ends" do
    {s, host, t, target, invite, initial, rest} = tls_target()
    [_, tag] = Regex.run(~r/From: [^\r\n]+;tag=([^;\r\n]+)/, initial)

    req =
      "SUBSCRIBE sip:device@#{host};gr=local SIP/2.0\r\nVia: SIP/2.0/TLS #{host};branch=z9hG4bK-lease\r\nFrom: <sip:peer@#{host}>;tag=a\r\nTo: <sip:device@#{host};gr=local>;tag=#{tag}\r\nCall-ID: inbound\r\nCSeq: 8 SUBSCRIBE\r\nMax-Forwards: 70\r\nContact: <sip:peer@#{host};gr=other>\r\nEvent: refer;id=7\r\nExpires: 1\r\nContent-Length: 0\r\n\r\n"

    :ok = :ssl.send(s, req)
    {<<"SIP/2.0 200 ", _::binary>> = grant, rest} = tls_frame(s, rest)
    assert grant =~ "Expires: 1\r\n"
    {<<"NOTIFY ", _::binary>> = active, rest} = tls_frame(s, rest)
    assert active =~ "Subscription-State: active;"
    confirm_notify(s, active)
    {<<"NOTIFY ", _::binary>> = last, rest} = tls_frame(s, rest)
    assert last =~ "Subscription-State: terminated;reason=timeout\r\n"
    assert String.ends_with?(last, "\r\n\r\nSIP/2.0 100 Trying\r\n")
    confirm_notify(s, last)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :notify_timeout}}}}, 1000

    :ok =
      :ssl.send(s, [
        "SIP/2.0 486 Busy\r\n",
        transaction_fields(invite),
        "\r\nContent-Length: 0\r\n\r\n"
      ])

    {<<"ACK ", _::binary>>, ""} = tls_frame(s, rest)
    assert_receive {:sipper_call, ^target, {:ending, {:failed, %{status: 486}}}}, 1000
    assert {:error, :timeout} = :ssl.recv(s, 0, 100)
  end

  @tag :inbound_tls
  test "the verified edge receives status-only NOTIFY for a separately answered call" do
    {s, host, t, target, invite, _, rest} = tls_target()

    :ok =
      :ssl.send(s, [
        "SIP/2.0 200 Private\r\n",
        transaction_fields(invite),
        "\r\nContact: <sip:other@#{host}>\r\nContent-Type: application/sdp\r\nContent-Length: 6\r\n\r\nanswer"
      ])

    assert_receive {:sipper_call, ^target, {:connected, "edge"}}, 1000
    {<<"ACK ", _::binary>>, rest} = tls_frame(s, rest)
    {<<"NOTIFY ", _::binary>> = last, ""} = tls_frame(s, rest)
    assert last =~ "Subscription-State: terminated;reason=noresource\r\n"
    assert String.ends_with?(last, "\r\n\r\nSIP/2.0 200 OK\r\n")
    confirm_notify(s, last)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 1000
  end

  @tag :inbound_tls
  test "the same TLS REFER cannot recreate a declined decision" do
    {ua, b, s, _, req, t} = tls_decision()
    assert :ok = Sipper.decline_refer(t)
    assert {:ok, <<"SIP/2.0 603 ", _::binary>> = first} = :ssl.recv(s, 0, 1000)
    [route] = :sys.get_state(ua).bindings[b.ref].routes
    for _ <- 1..100, map_size(:sys.get_state(route.endpoint).servers) > 0, do: Process.sleep(2)
    assert :sys.get_state(route.endpoint).servers == %{}
    :ok = :ssl.send(s, req)
    refute_receive {:sipper_refer, _, _}, 100
    assert {:ok, ^first} = :ssl.recv(s, 0, 1000)
  end
end
