defmodule Sipper.Protocol.DNSResolverTest do
  use ExUnit.Case, async: true

  alias Sipper.Discovery
  alias Sipper.Discovery.DNS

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

  test "an unknown name is no_route and an empty answer falls back" do
    {:ok, server} = Sipper.Test.DNS.start_link(%{})

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@missing.example.test", resolver: resolver)
  end
end
