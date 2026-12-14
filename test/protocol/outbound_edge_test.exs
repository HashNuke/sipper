defmodule Sipper.Protocol.OutboundEdgeTest do
  use ExUnit.Case, async: false
  @ip {127, 0, 0, 1}
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  # Independent loopback edge and registrar. No Sipper codecs or state
  # access on the peer side. The two ports distinguish edge services.
  @spec listener() :: {:gen_tcp.socket(), binary()}
  defp listener do
    {:ok, s} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip, packet: :line])
    {:ok, port} = :inet.port(s)
    {s, "sip:127.0.0.1:#{port}"}
  end

  @spec read_headers(:gen_tcp.socket(), binary()) :: binary()
  defp read_headers(s, acc) do
    case :gen_tcp.recv(s, 0, 1500) do
      {:ok, "\r\n"} -> acc
      {:ok, line} -> read_headers(s, acc <> line)
    end
  end

  @spec response(binary(), pos_integer(), pos_integer(), integer()) :: {binary(), iodata()}
  defp response(req, id, seq, status) do
    assert String.starts_with?(req, "REGISTER sip:127.0.0.1 SIP/2.0\r\n")
    fields = String.split(req, "\r\n")

    [via, from, to, call, cseq, contact, expires] =
      for prefix <- ~w(Via From To Call-ID CSeq Contact Expires) do
        Enum.find(fields, &String.starts_with?(&1, prefix <> ": "))
      end

    assert cseq == "CSeq: #{seq} REGISTER"
    if seq == 3, do: assert(expires == "Expires: 0")
    assert contact =~ "reg-id=#{id}"
    assert contact =~ @instance
    headers = [via, from, to <> ";tag=edge", call, cseq]

    extra =
      if status == 200, do: [contact, expires, "Require: outbound", "Flow-Timer: 1"], else: []

    {call,
     [
       "SIP/2.0 #{status} Edge\r\n",
       Enum.join(headers ++ extra, "\r\n"),
       "\r\nContent-Length: 0\r\n\r\n"
     ]}
  end

  @spec accept(:gen_tcp.socket(), pos_integer(), pos_integer()) :: {:gen_tcp.socket(), binary()}
  defp accept(l, id, seq) do
    {:ok, s} = :gen_tcp.accept(l, 1500)
    {call, data} = response(read_headers(s, ""), id, seq, 200)
    :ok = :gen_tcp.send(s, data)
    {s, call}
  end

  @spec pong(:gen_tcp.socket()) :: :ok
  defp pong(s) do
    assert {:ok, "\r\n"} = :gen_tcp.recv(s, 0, 1500)
    assert {:ok, "\r\n"} = :gen_tcp.recv(s, 0, 500)
    :gen_tcp.send(s, "\r\n")
  end

  test "a second live edge remains reachable when the first is replaced" do
    {la, a} = listener()
    {lb, b} = listener()
    policy = [instance: @instance, flows: [{1, a}, {2, b}], mode: :required]

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@127.0.0.1",
          registrar: "sip:127.0.0.1",
          transport: :tcp,
          outbound: policy
        ]
      )

    {:ok, h} = Sipper.register(ua)
    {sa, ca} = accept(la, 1, 1)
    assert_receive {:sipper_registration, ^h, {:flow, 1, g, :up}}, 500
    {sb, cb} = accept(lb, 2, 1)
    refute ca == cb
    assert_receive {:sipper_registration, ^h, {:flow, 2, g2, :up}}, 500
    [f, _] = :sys.get_state(h.flow).flows
    [old] = Map.values(:sys.get_state(f.endpoint).conns)
    :ok = :gen_tcp.close(sa)
    assert_receive {:sipper_registration, ^h, {:flow, 1, ^g, {:down, _}}}, 500
    timer = hd(:sys.get_state(h.flow).flows).recovery
    assert Process.read_timer(timer) in 89_000..180_000
    :ok = pong(sb)
    refute_receive {:sipper_registration, ^h, {:lost, _}}, 50
    send(h.flow, {:timeout, timer, {:recover, 1, g}})
    {next, ^ca} = accept(la, 1, 2)
    assert_receive {:sipper_registration, ^h, {:flow, 1, g3, :up}}, 500
    refute g == g3
    send(f.endpoint, {:tcp_closed, old})
    send(h.flow, {:probe, f.endpoint, 1, g, :failed})
    :ok = pong(next)
    :ok = pong(sb)
    refute_receive {:sipper_registration, ^h, {:flow, 2, ^g2, {:down, _}}}, 50
    refute_receive {:sipper_registration, ^h, {:flow, 1, ^g3, {:down, _}}}, 50
  end

  @spec udp() :: {:gen_udp.socket(), binary()}
  defp udp do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    {s, "sip:127.0.0.1:#{port}"}
  end

  @spec register_udp(:gen_udp.socket(), pos_integer(), pos_integer(), integer()) ::
          {non_neg_integer(), binary()}
  defp register_udp(s, id, seq, status) do
    assert {:ok, {@ip, src, req}} = :gen_udp.recv(s, 0, 1000)
    {call, data} = response(req, id, seq, status)
    :ok = :gen_udp.send(s, @ip, src, data)
    {src, call}
  end

  @spec mapped(:gen_udp.socket(), non_neg_integer(), non_neg_integer()) :: binary()
  defp mapped(s, src, port) do
    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, tx::96>>}} =
             :gen_udp.recv(s, 0, 1500)

    :ok =
      :gen_udp.send(
        s,
        @ip,
        src,
        <<0x101::16, 12::16, 0x2112A442::32, tx::96, 32::16, 8::16, 0, 1,
          Bitwise.bxor(port, 0x2112)::16, 0x5E12A443::32>>
      )

    <<tx::96>>
  end

  test "an unsupported edge stays retired across a sibling mapping change" do
    {sa, a} = udp()
    {sb, b} = udp()
    policy = [instance: @instance, flows: [{1, a}, {2, b}], mode: :preferred]

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:127.0.0.1", outbound: policy]
      )

    {:ok, h} = Sipper.register(ua)
    register_udp(sa, 1, 1, 439)
    assert_receive {:sipper_registration, ^h, {:flow, 1, _, {:down, %{status: 439}}}}, 500
    {port, call} = register_udp(sb, 2, 1, 200)
    assert_receive {:sipper_registration, ^h, {:flow, 2, g, :up}}, 500
    first = mapped(sb, port, 40_000)
    refute first == mapped(sb, port, 40_001)
    assert_receive {:sipper_registration, ^h, {:flow, 2, ^g, {:down, %{kind: :flow_failed}}}}, 500
    assert_receive {:sipper_registration, ^h, {:lost, _}}, 500
    [_, f] = :sys.get_state(h.flow).flows
    send(h.flow, {:timeout, f.recovery, {:recover, 2, g}})
    {next, ^call} = register_udp(sb, 2, 2, 200)
    refute next == port
    assert_receive {:sipper_registration, ^h, {:flow, 2, g2, :up}}, 500
    refute g == g2
    assert {:error, :timeout} = :gen_udp.recv(sa, 0, 100)
    :ok = Sipper.unregister(h)
    {^next, ^call} = register_udp(sb, 2, 3, 200)
    assert_receive {:sipper_registration, ^h, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end
end
