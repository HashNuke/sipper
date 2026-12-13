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

  test "an unrelated answer owner is ignored" do
    {:ok, server} =
      Sipper.Test.DNS.start_link(
        %{{"voice.example.test", :a} => [{:a, {127, 0, 0, 1}}]},
        extra: [{"poison.example.test", :a, {:a, {192, 0, 2, 9}}}]
      )

    assert {:ok, [record]} =
             DNS.resolve("voice.example.test", :a,
               nameservers: [Sipper.Test.DNS.address(server)],
               timeout: 500
             )

    assert record.address == {127, 0, 0, 1}
  end

  test "a truncated UDP answer is requeried over TCP and tracked" do
    {:ok, server} =
      Sipper.Test.DNS.start_link(
        %{
          {"voice.example.test", :naptr} => [
            {:naptr, 10, 10, "s", "SIP+D2U", "", "_sip._udp.voice.example.test"}
          ]
        },
        truncate: true
      )

    address = Sipper.Test.DNS.address(server)

    assert {:ok, [%{type: :naptr, services: "sip+d2u"}]} =
             DNS.resolve("voice.example.test", :naptr,
               nameservers: [address],
               timeout: 1_000
             )

    assert Sipper.Test.DNS.query_log(server) == [
             {:udp, "voice.example.test", :naptr},
             {:tcp, "voice.example.test", :naptr}
           ]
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

  test "an authorized alias answer uses the target address in one lookup" do
    {:ok, server} =
      Sipper.Test.DNS.start_link(
        %{
          {"voice.example.test", :cname} => [{:cname, "edge.example.test"}],
          {"edge.example.test", :a} => [{:a, {127, 0, 0, 1}}]
        },
        extra: [
          {"edge.example.test", :a, {:a, {127, 0, 0, 1}}}
        ]
      )

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    assert {:ok, [%{address: {127, 0, 0, 1}, port: 5060}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert Enum.count(Sipper.Test.DNS.queries(server), fn {_name, type} -> type == :a end) == 1
  end

  test "an answer CNAME authorizes its target only and bounds the additional address TTL" do
    {:ok, zone} =
      Sipper.Test.DNS.start_link(
        %{{"voice.test", :cname} => [{:cname, "edge.test", 9}]},
        additional: [
          {"edge.test", :a, {:a, {127, 0, 0, 1}}},
          {"other.test", :a, {:a, {192, 0, 2, 1}}}
        ]
      )

    r = DNS.resolver(nameservers: [Sipper.Test.DNS.address(zone)])
    assert {:ok, [%{address: {127, 0, 0, 1}, ttl: 9}]} = r.("voice.test", :a)
    assert Sipper.Test.DNS.queries(zone) == [{"voice.test", :a}]
  end

  test "the additional section cannot create an alias or extend the answer RRset" do
    {:ok, zone} =
      Sipper.Test.DNS.start_link(
        %{{"voice.test", :a} => [{:a, {127, 0, 0, 1}}]},
        additional: [
          {"voice.test", :cname, {:cname, "other.test"}},
          {"voice.test", :a, {:a, {192, 0, 2, 8}}},
          {"other.test", :a, {:a, {192, 0, 2, 9}}}
        ]
      )

    r = DNS.resolver(nameservers: [Sipper.Test.DNS.address(zone)])
    assert {:ok, [%{address: {127, 0, 0, 1}}]} = r.("voice.test", :a)
  end

  test "follow a CNAME-only answer in the same private zone and detect cross-packet cycles" do
    {:ok, zone} =
      Sipper.Test.DNS.start_link(%{
        {"voice.test", :cname} => [{:cname, "edge.test", 7}],
        {"edge.test", :a} => [{:a, {127, 0, 0, 1}}]
      })

    r = DNS.resolver(nameservers: [Sipper.Test.DNS.address(zone)])
    assert {:ok, [%{address: {127, 0, 0, 1}, ttl: 7}]} = r.("voice.test", :a)
    assert Sipper.Test.DNS.queries(zone) == [{"voice.test", :a}, {"edge.test", :a}]

    :ok =
      Sipper.Test.DNS.put_zone(zone, %{
        {"voice.test", :cname} => [{:cname, "edge.test"}],
        {"edge.test", :cname} => [{:cname, "voice.test"}]
      })

    assert {:error, :temporary} = r.("voice.test", :a)
    assert length(Sipper.Test.DNS.queries(zone)) == 4
  end

  test "CNAME follow-ups share the 32-question budget with sibling lookups" do
    aliases =
      Map.new(1..20, fn i ->
        {{"host#{i}.test", :cname}, [{:cname, "host#{i + 1}.test"}]}
      end)

    {:ok, zone} =
      Sipper.Test.DNS.start_link(Map.put(aliases, {"host21.test", :a}, [{:a, {127, 0, 0, 1}}]))

    r = DNS.resolver(nameservers: [Sipper.Test.DNS.address(zone)])
    assert {:error, :dns_unavailable} = Discovery.resolve("sip:600@host1.test:5060", resolver: r)
    assert length(Sipper.Test.DNS.queries(zone)) == 32
  end

  test "an unknown name is nxdomain" do
    {:ok, server} = Sipper.Test.DNS.start_link(%{})

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(server)], timeout: 500)

    assert {:error, :nxdomain} =
             Discovery.resolve("sip:600@missing.example.test", resolver: resolver)
  end
end
