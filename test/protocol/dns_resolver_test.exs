defmodule Sipper.Protocol.DNSResolverTest do
  use ExUnit.Case, async: true

  alias Sipper.Discovery
  alias Sipper.Discovery.DNS
  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer

  test "resolves NAPTR, SRV and A through the loopback fixture" do
    {:ok, server} =
      Sipper.Test.DNS.start_link(%{
        {"voice.example.test", :naptr} => [
          {:naptr, 10, 10, "s", "SIPS+D2T", "", "_sips._tcp.voice.example.test"}
        ],
        {"_sips._tcp.voice.example.test", :srv} => [
          {:srv, 0, 1, 5061, "secure.example.test"}
        ],
        {"secure.example.test", :a} => [{:a, {127, 0, 0, 1}}]
      })

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    assert {:ok, [candidate]} =
             Discovery.resolve("sips:600@voice.example.test", resolver: resolver)

    assert %{transport: :tls, host: "secure.example.test", address: {127, 0, 0, 1}, port: 5061} =
             candidate

    assert Sipper.Test.DNS.queries(server) == [
             {"voice.example.test", :naptr},
             {"_sips._tcp.voice.example.test", :srv},
             {"secure.example.test", :a},
             {"secure.example.test", :aaaa}
           ]
  end

  test "a managed probe fails over to the second SRV target" do
    silent = Peer.start(fn _request -> nil end)
    accepting = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    zone = %{
      {"voice.example.test", :naptr} => [
        {:naptr, 10, 10, "s", "SIP+D2U", "", "_sip._udp.voice.example.test"}
      ],
      {"_sip._udp.voice.example.test", :srv} => [
        {:srv, 0, 1, silent.port, "edge0.example.test"},
        {:srv, 10, 1, accepting.port, "edge1.example.test"}
      ],
      {"edge0.example.test", :a} => [{:a, {127, 0, 0, 1}}],
      {"edge1.example.test", :a} => [{:a, {127, 0, 0, 1}}]
    }

    {:ok, server} = Sipper.Test.DNS.start_link(zone)
    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@voice.example.test",
          routing: :rfc3263,
          resolver: resolver,
          supported: [:udp],
          t1: 10
        ]
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    assert Peer.requests(silent) != []
    assert Peer.requests(accepting) != []

    assert Sipper.Test.DNS.queries(server) == [
             {"voice.example.test", :naptr},
             {"_sip._udp.voice.example.test", :srv},
             {"edge0.example.test", :a},
             {"edge0.example.test", :aaaa},
             {"edge1.example.test", :a},
             {"edge1.example.test", :aaaa}
           ]
  end

  test "a truncated UDP answer is requeried over TCP" do
    {:ok, server} =
      Sipper.Test.DNS.start_link(
        %{
          {"voice.example.test", :naptr} => [
            {:naptr, 10, 10, "s", "SIP+D2T", "", "_sip._tcp.voice.example.test"}
          ],
          {"_sip._tcp.voice.example.test", :srv} => [
            {:srv, 0, 1, 5060, "edge.example.test"}
          ],
          {"edge.example.test", :a} => [{:a, {127, 0, 0, 1}}]
        },
        truncate_udp: true
      )

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 1_000)

    assert {:ok, [%{transport: :tcp, port: 5060}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    log = Sipper.Test.DNS.query_log(server)
    assert Enum.any?(log, &match?({:udp, "voice.example.test", :naptr}, &1))
    assert Enum.any?(log, &match?({:tcp, "voice.example.test", :naptr}, &1))
  end

  test "an empty nonterminal owner is NOERROR and falls through" do
    {:ok, server} =
      Sipper.Test.DNS.start_link(%{
        {"_sip._udp.voice.example.test", :srv} => [
          {:srv, 0, 1, 5099, "edge.example.test"}
        ],
        {"edge.example.test", :a} => [{:a, {127, 0, 0, 1}}]
      })

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    assert {:ok, [%{port: 5099, transport: :udp}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert Sipper.Test.DNS.queries(server) == [
             {"voice.example.test", :naptr},
             {"_sip._udp.voice.example.test", :srv},
             {"edge.example.test", :a},
             {"edge.example.test", :aaaa},
             {"_sip._tcp.voice.example.test", :srv}
           ]
  end

  test "an unknown name is nxdomain" do
    {:ok, server} = Sipper.Test.DNS.start_link(%{})

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    assert {:error, :nxdomain} =
             Discovery.resolve("sip:600@missing.example.test", resolver: resolver)
  end
end
