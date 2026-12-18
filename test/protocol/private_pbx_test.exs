defmodule Sipper.Protocol.PrivatePBXTest do
  use ExUnit.Case, async: true
  alias Sipper.{Dialog, SecureRoute, URI}
  @ip {127, 0, 0, 1}
  test "direct TLS binds the selected advertised port only on request" do
    {:ok, listener} = :gen_tcp.listen(0, ip: @ip, active: false)
    {:ok, peer} = :inet.sockname(listener)
    {:ok, probe} = :gen_tcp.listen(0, ip: @ip, active: false)
    {:ok, port} = :inet.port(probe)
    :gen_tcp.close(probe)

    account = [
      aor: "sip:1001@pbx.example.test",
      registrar: "sip:pbx.example.test",
      transport: :tls,
      next_hop: peer,
      tls_source_port: :advertised
    ]

    for opts <- [[port: port], [port: port, advertised: {"127.0.0.1", port + 1}]] do
      assert {:error, %Sipper.Error{kind: :invalid_option}} =
               Sipper.start_link([account: account] ++ opts)
    end

    {:ok, ua} = Sipper.start_link(account: account, port: port, advertised: {"127.0.0.1", port})

    try do
      {:ok, _} = Sipper.register(ua)
      assert {:ok, conn} = :gen_tcp.accept(listener, 2000)
      assert {:ok, {@ip, ^port}} = :inet.peername(conn)
      :gen_tcp.close(conn)
    after
      :gen_tcp.close(listener)
      Sipper.close(ua)
    end
  end

  test "private proxy mode alone permits a matching explicit TLS Contact" do
    peer = {{172, 20, 0, 2}, 5061}
    proxy = URI.parse("sip:pbx.example.test")

    policy = %{
      origin: URI.parse("sip:1002@172.20.0.2:5061"),
      proxy: proxy,
      socket: peer,
      dialog_routing: :private_pbx
    }

    dialog = %Dialog{remote_target: "sip:172.20.0.2:5061;transport=tls"}
    assert {:ok, ^dialog, route} = SecureRoute.plan(dialog, policy, true)
    assert route[:destination] == peer
    assert route[:dialog_proxy] == "sip:pbx.example.test"
    assert route[:tls_reference] == "pbx.example.test"

    for other <- [
          %{policy | dialog_routing: :standard},
          %{policy | socket: {{172, 20, 0, 3}, 5061}},
          %{policy | proxy: nil}
        ] do
      assert {:error, :secure_route_required} = SecureRoute.plan(dialog, other, false)
    end

    for target <- [
          "sip:172.20.0.3:5061;transport=tls",
          "sip:172.20.0.2:5062;transport=tls",
          "sip:172.20.0.2:5061;transport=udp",
          "sip:172.20.0.2:5061;transport=tls;maddr=evil.test"
        ] do
      assert {:error, :secure_route_required} =
               SecureRoute.plan(%{dialog | remote_target: target}, policy, true)
    end
  end
end
