defmodule Sipper.Protocol.RegistrationPathTest do
  use ExUnit.Case, async: false
  @ip {127, 0, 0, 1}
  @typep peer :: {:gen_udp.socket(), :inet.port_number()}
  @spec peer() :: peer()
  defp peer do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, p} = :inet.port(s)
    {s, p}
  end

  @spec packet(peer()) :: {:inet.port_number(), binary()}
  defp packet({s, _}) do
    assert {:ok, {@ip, src, data}} = :gen_udp.recv(s, 0, 800)
    {src, data}
  end

  @spec deliver(peer(), :inet.port_number(), iodata()) :: :ok
  defp deliver({s, _}, port, data), do: :gen_udp.send(s, @ip, port, data)

  @spec path(:inet.port_number()) :: binary()
  defp path(p), do: "<sip:127.0.0.1:#{p};lr>"

  # Independent scripted relays. Insert Path in reverse arrival order and
  # preserve the client's end-to-end fields. Via processing is out of scope.
  @spec forward(peer(), peer(), binary()) :: binary()
  defp forward({_, src} = from, {_, dest} = to, data) do
    [line, headers] = :binary.split(data, "\r\n")
    :ok = deliver(from, dest, [line, "\r\nPath: ", path(src), "\r\n", headers])
    {^src, forwarded} = packet(to)
    forwarded
  end

  @spec values(binary(), binary()) :: [binary()]
  defp values(raw, name) do
    prefix = name <> ": "

    for line <- String.split(raw, "\r\n"),
        String.starts_with?(line, prefix),
        do: String.replace_prefix(line, prefix, "")
  end

  test "two-hop Path delivers OPTIONS on its registered socket until grant expiry" do
    {_, a} = access = peer()
    {_, p} = proxy = peer()
    {_, r} = registrar = peer()

    policy = [
      instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
      flows: [{1, "sip:127.0.0.1:#{a}"}],
      mode: :required
    ]

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:127.0.0.1:#{r}", outbound: policy]
      )

    {:ok, b} = Sipper.register(ua)
    {client, req} = packet(access)
    assert req =~ "Supported: path, outbound"
    assert values(req, "Path") == []
    received = forward(proxy, registrar, forward(access, proxy, req))
    routes = values(received, "Path")
    assert routes == [path(p), path(a)]

    copied =
      for name <- ~w(Via From To Call-ID CSeq Contact Path),
          v <- values(received, name),
          do: [name, ": ", v, if(name == "To", do: ";tag=r", else: ""), "\r\n"]

    :ok =
      deliver(registrar, p, [
        "SIP/2.0 200 OK\r\n",
        copied,
        "Expires: 2\r\nRequire: outbound\r\nContent-Length: 0\r\n\r\n"
      ])

    {^r, ok} = packet(proxy)
    :ok = deliver(proxy, a, ok)
    {^p, ok} = packet(access)
    :ok = deliver(access, client, ok)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    [flow] = :sys.get_state(b.flow).flows
    assert flow.path == routes
    Process.cancel_timer(flow.renew_timer)
    [contact] = values(received, "Contact")
    [_, target] = Regex.run(~r/<([^>]+)>/, contact)

    request =
      "Via: SIP/2.0/UDP 127.0.0.1:#{a};branch=z9hG4bK-path;rport\r\nMax-Forwards: 68\r\nFrom: <sip:remote@example.test>;tag=peer\r\nTo: <sip:600@127.0.0.1>\r\nCall-ID: options-path\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"

    :ok =
      deliver(registrar, p, [
        "OPTIONS #{target} SIP/2.0\r\nRoute: ",
        hd(routes),
        "\r\nRoute: ",
        List.last(routes),
        "\r\n",
        request
      ])

    {^r, wire} = packet(proxy)
    {^p, wire} = relay(proxy, access, wire)
    :ok = deliver(access, client, strip_route(access, wire))
    assert {^client, <<"SIP/2.0 200 ", _::binary>>} = packet(access)
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 2600
    assert [%{path: [], service_routes: []}] = :sys.get_state(b.flow).flows
  end

  @spec relay(peer(), peer(), binary()) :: {:inet.port_number(), binary()}
  defp relay(from, {_, dest} = to, data) do
    :ok = deliver(from, dest, strip_route(from, data))
    packet(to)
  end

  @spec strip_route(peer(), binary()) :: binary()
  defp strip_route({_, port}, data) do
    [line, headers] = :binary.split(data, "\r\n")
    [first, rest] = :binary.split(headers, "\r\n")
    assert first == "Route: " <> path(port)
    line <> "\r\n" <> rest
  end
end
