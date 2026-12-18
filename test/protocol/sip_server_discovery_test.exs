defmodule Sipper.Protocol.SIPServerDiscoveryTest do
  use ExUnit.Case, async: true

  alias Sipper.Discovery

  @ttl 60

  test "one resolution spends at most 32 questions and cannot return partial routes" do
    domain = "voice.example.test"
    owner = "_sip._udp." <> domain

    for count <- [16, 15] do
      targets = for i <- 1..count, do: "peer#{i}.example.test"

      records =
        Map.new(targets, &{{&1, :a}, [a({192, 0, 2, 1})]})
        |> Map.put({domain, :naptr}, [naptr(1, 1, "SIP+D2U", owner)])
        |> Map.put({owner, :srv}, Enum.map(targets, &srv(0, 0, 5060, &1)))

      result = Discovery.resolve("sip:" <> domain, resolver: resolver(records, self()))

      if count == 16 do
        assert result == {:error, :dns_unavailable}
      else
        assert {:ok, [%{address: {192, 0, 2, 1}}]} = result
      end

      assert_received {:query, ^domain, :naptr}
      assert_received {:query, ^owner, :srv}

      for target <- Enum.take(targets, 15) do
        assert_received {:query, ^target, :a}
        assert_received {:query, ^target, :aaaa}
      end

      refute_received {:query, _, _}
    end
  end

  test "16 distinct destinations fit after deduplication but 17 fail closed" do
    name = "voice.example.test"
    addresses = for n <- 1..16, do: a({192, 0, 2, n})
    route = "sip:" <> name <> ":5070"
    duplicate = resolver(%{{name, :a} => addresses ++ [hd(addresses)]})

    overflow =
      resolver(%{{name, :a} => addresses, {name, :aaaa} => [aaaa({0, 0, 0, 0, 0, 0, 0, 1})]})

    assert {:ok, candidates} = Discovery.resolve(route, resolver: duplicate)
    assert length(candidates) == 16
    assert {:error, :dns_unavailable} = Discovery.resolve(route, resolver: overflow)
  end

  test "literal targets use UDP 5060 for sip and TLS 5061 for sips" do
    parent = self()
    resolver = resolver(%{}, parent)

    assert {:ok, [%{transport: :udp, address: {127, 0, 0, 1}, port: 5060, ttl: 0}]} =
             Discovery.resolve("sip:600@127.0.0.1", resolver: resolver)

    assert {:ok, [%{transport: :tls, address: {127, 0, 0, 1}, port: 5061, secure?: true}]} =
             Discovery.resolve("sips:600@127.0.0.1", resolver: resolver)

    refute_received {:query, _name, _type}
  end

  test "an explicit port resolves addresses without NAPTR or SRV" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :a} => [a({192, 0, 2, 10})],
          {"voice.example.test", :aaaa} => [aaaa({8193, 3512, 0, 0, 0, 0, 0, 10})]
        },
        parent
      )

    assert {:ok,
            [
              %{transport: :udp, port: 5070, address: {192, 0, 2, 10}, ttl: 60},
              %{
                transport: :udp,
                port: 5070,
                address: {8193, 3512, 0, 0, 0, 0, 0, 10},
                ttl: 60
              }
            ]} = Discovery.resolve("sip:600@voice.example.test:5070", resolver: resolver)

    assert_received {:query, "voice.example.test", :a}
    assert_received {:query, "voice.example.test", :aaaa}
    refute_received {:query, "voice.example.test", :naptr}
    refute_received {:query, "_sip._udp.voice.example.test", :srv}
    refute_received {:query, "_sip._tcp.voice.example.test", :srv}
    refute_received {:query, "_sips._tcp.voice.example.test", :srv}
  end

  test "an explicit transport queries its SRV service and skips NAPTR" do
    parent = self()

    resolver = fn name, type ->
      send(parent, {:query, name, type})

      case {name, type} do
        {"_sip._tcp.voice.example.test", :srv} -> {:ok, [srv(0, 1, 5060, "edge.example.test")]}
        {"edge.example.test", :a} -> {:ok, [a({192, 0, 2, 20})]}
        _other -> {:error, :nodata}
      end
    end

    assert {:ok, [%{transport: :tcp, port: 5060}]} =
             Discovery.resolve("sip:600@voice.example.test;transport=tcp", resolver: resolver)

    assert_received {:query, "_sip._tcp.voice.example.test", :srv}
    refute_received {:query, "voice.example.test", :naptr}
  end

  test "NAPTR matching lower order excludes higher orders" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => [
            naptr(20, 10, "SIP+D2U", "_sip._udp.voice.example.test"),
            naptr(10, 20, "SIP+D2T", "_sip._tcp.voice.example.test")
          ],
          {"_sip._tcp.voice.example.test", :srv} => [srv(0, 1, 5060, "tcp.example.test")],
          {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "udp.example.test")],
          {"tcp.example.test", :a} => [a({192, 0, 2, 31})],
          {"tcp.example.test", :aaaa} => {:error, :nodata},
          {"udp.example.test", :a} => [a({192, 0, 2, 32})],
          {"udp.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:ok, [%{transport: :tcp}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "voice.example.test", :naptr}
    assert_received {:query, "_sip._tcp.voice.example.test", :srv}
    refute_received {:query, "_sip._udp.voice.example.test", :srv}
  end

  test "NAPTR equal order uses preference and keeps applicable services" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 20, "SIP+D2U", "_sip._udp.voice.example.test"),
          naptr(10, 10, "SIP+D2T", "_sip._tcp.voice.example.test")
        ],
        {"_sip._tcp.voice.example.test", :srv} => [srv(0, 1, 5060, "tcp.example.test")],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "udp.example.test")],
        {"tcp.example.test", :a} => [a({192, 0, 2, 33})],
        {"tcp.example.test", :aaaa} => {:error, :nodata},
        {"udp.example.test", :a} => [a({192, 0, 2, 34})],
        {"udp.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :tcp}, %{transport: :udp}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  for flag <- ["", "a", "u", "ss"] do
    @tag flag: flag
    test "NAPTR skips #{inspect(flag)} before a terminal uppercase S", %{flag: flag} do
      ignored = naptr(10, 10, "SIP+D2T", "_sip._tcp.voice.example.test")
      accepted = naptr(20, 10, "SIP+D2U", "_sip._udp.selected.example.test")

      lookup =
        resolver(
          %{
            {"voice.example.test", :naptr} => [%{ignored | flags: flag}, %{accepted | flags: "S"}],
            {"_sip._udp.selected.example.test", :srv} => [srv(0, 1, 5081, "udp.example.test")],
            {"udp.example.test", :a} => [a({192, 0, 2, 35})],
            {"udp.example.test", :aaaa} => {:error, :nodata}
          },
          self()
        )

      assert {:ok, [%{transport: :udp, port: 5081}]} =
               Discovery.resolve("sip:600@voice.example.test", resolver: lookup)

      assert_received {:query, "_sip._udp.selected.example.test", :srv}
      refute_received {:query, "_sip._tcp.voice.example.test", :srv}
    end
  end

  test "NAPTR unsupported lower order is skipped" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 10, "SIPS+D2S", "_sips._sctp.voice.example.test"),
          naptr(20, 10, "SIP+D2U", "_sip._udp.voice.example.test")
        ],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "udp.example.test")],
        {"udp.example.test", :a} => [a({192, 0, 2, 35})],
        {"udp.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :udp}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "sips discards non-SIPS services even when they sort first" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test"),
          naptr(20, 10, "SIPS+D2T", "_sips._tcp.voice.example.test")
        ],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "plain.example.test")],
        {"_sips._tcp.voice.example.test", :srv} => [srv(0, 1, 5061, "secure.example.test")],
        {"plain.example.test", :a} => [a({192, 0, 2, 41})],
        {"plain.example.test", :aaaa} => {:error, :nodata},
        {"secure.example.test", :a} => [a({192, 0, 2, 42})],
        {"secure.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :tls, port: 5061, secure?: true}]} =
             Discovery.resolve("sips:600@voice.example.test", resolver: resolver)
  end

  test "sip keeps SIPS services when TLS is supported" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 20, "SIPS+D2T", "_sips._tcp.voice.example.test"),
          naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test")
        ],
        {"_sips._tcp.voice.example.test", :srv} => [srv(0, 1, 5061, "secure.example.test")],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "plain.example.test")],
        {"secure.example.test", :a} => [a({192, 0, 2, 51})],
        {"secure.example.test", :aaaa} => {:error, :nodata},
        {"plain.example.test", :a} => [a({192, 0, 2, 52})],
        {"plain.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :udp}, %{transport: :tls}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "no NAPTR falls back to SRV and then A/AAAA" do
    srv_resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => {:error, :nxdomain},
        {"_sip._tcp.voice.example.test", :srv} => [srv(0, 1, 5060, "tcp.example.test")],
        {"tcp.example.test", :a} => [a({192, 0, 2, 61})],
        {"tcp.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :tcp, address: {192, 0, 2, 61}}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: srv_resolver)

    address_resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => {:error, :nodata},
        {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"voice.example.test", :a} => [a({192, 0, 2, 71})],
        {"voice.example.test", :aaaa} => [aaaa({8193, 3512, 0, 0, 0, 0, 0, 71})]
      })

    assert {:ok,
            [
              %{port: 5060, address: {192, 0, 2, 71}},
              %{port: 5060, address: {8193, 3512, 0, 0, 0, 0, 0, 71}}
            ]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: address_resolver)
  end

  test "SRV priority sorts before weight and draw selects within a priority" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          srv(10, 1, 5062, "backup.example.test"),
          srv(0, 0, 5060, "zero.example.test"),
          srv(0, 10, 5061, "primary.example.test")
        ],
        {"zero.example.test", :a} => [a({192, 0, 2, 81})],
        {"zero.example.test", :aaaa} => {:error, :nodata},
        {"primary.example.test", :a} => [a({192, 0, 2, 82})],
        {"primary.example.test", :aaaa} => {:error, :nodata},
        {"backup.example.test", :a} => [a({192, 0, 2, 83})],
        {"backup.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{port: 5060}, %{port: 5061}, %{port: 5062}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver,
               draw: fn _sum -> 0 end
             )

    assert {:ok, [%{port: 5061}, %{port: 5060}, %{port: 5062}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver,
               draw: fn sum -> min(1, sum) end
             )
  end

  test "a dot SRV target denies service" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => [
            naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test")
          ],
          {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, ".")],
          {"voice.example.test", :a} => [a({192, 0, 2, 93})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "_sip._udp.voice.example.test", :srv}
    refute_received {:query, "voice.example.test", :a}
  end

  test "raw NXDOMAIN is distinct from no_route" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => {:error, :nxdomain}
        },
        parent
      )

    assert {:error, :nxdomain} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "voice.example.test", :naptr}
    refute_received {:query, "_sip._udp.voice.example.test", :srv}
    refute_received {:query, "_sip._tcp.voice.example.test", :srv}
    refute_received {:query, "_sips._tcp.voice.example.test", :srv}
    refute_received {:query, "voice.example.test", :a}
    refute_received {:query, "voice.example.test", :aaaa}
  end

  test "the secure branch never falls back to plaintext" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 20, "SIPS+D2T", "_sips._tcp.voice.example.test"),
          naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test")
        ],
        {"_sips._tcp.voice.example.test", :srv} => {:error, :temporary},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "plain.example.test")],
        {"plain.example.test", :a} => [a({192, 0, 2, 91})],
        {"plain.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :dns_unavailable} =
             Discovery.resolve("sips:600@voice.example.test", resolver: resolver)
  end

  test "transport=tls is rejected as a URI parameter" do
    assert {:error, :invalid_target} =
             Discovery.resolve("sip:600@voice.example.test;transport=tls",
               resolver: resolver(%{})
             )
  end

  test "temporary failure is distinct from an empty answer" do
    resolver = fn _name, _type -> {:error, :temporary} end

    assert {:error, :dns_unavailable} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "NAPTR service matching is case-insensitive" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 10, "sIp+D2u", "_sip._udp.voice.example.test")
        ],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "edge.example.test")],
        {"edge.example.test", :a} => [a({192, 0, 2, 36})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :udp, address: {192, 0, 2, 36}, ttl: 60}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "all-zero SRV weights keep deterministic input order" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          srv(0, 0, 5060, "first.example.test"),
          srv(0, 0, 5061, "second.example.test")
        ],
        {"first.example.test", :a} => [a({192, 0, 2, 37})],
        {"first.example.test", :aaaa} => {:error, :nodata},
        {"second.example.test", :a} => [a({192, 0, 2, 38})],
        {"second.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{port: 5060}, %{port: 5061}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver,
               draw: fn _sum -> 0 end
             )
  end

  test "sips with an explicit tcp transport resolves only secure candidates" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :a} => [a({192, 0, 2, 40})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:ok, [%{transport: :tls, port: 5070, secure?: true}]} =
             Discovery.resolve("sips:600@voice.example.test:5070;transport=tcp",
               resolver: resolver
             )

    assert_received {:query, "voice.example.test", :a}
  end

  test "a sips request never selects a plain NAPTR service" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test"),
          naptr(10, 20, "SIP+D2T", "_sip._tcp.voice.example.test")
        ],
        {"_sips._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"voice.example.test", :a} => {:error, :nodata},
        {"voice.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :no_route} =
             Discovery.resolve("sips:600@voice.example.test", resolver: resolver)
  end

  test "candidate TTL is the minimum address record TTL" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 1, 5060, "edge.example.test")],
        {"edge.example.test", :a} => [%{type: :a, address: {192, 0, 2, 38}, ttl: 30}],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{ttl: 30}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "duplicate SRV and address records do not duplicate candidates" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          srv(0, 1, 5060, "edge.example.test"),
          srv(0, 1, 5060, "edge.example.test")
        ],
        {"edge.example.test", :a} => [
          a({192, 0, 2, 39}),
          a({192, 0, 2, 39})
        ],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{address: {192, 0, 2, 39}}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "a provisional response blocks timer failover" do
    refute Discovery.retry_after_failure?(true, :timer_f)
    assert Discovery.retry_after_failure?(true, :transport)
    assert Discovery.retry_after_failure?(true, 503)
    assert Discovery.retry_after_failure?(false, :timer_f)
    assert Discovery.retry_after_failure?(false, :timer_b)
    assert Discovery.retry_after_failure?(false, :transport)
    assert Discovery.retry_after_failure?(false, 503)
    refute Discovery.retry_after_failure?(false, 404)
  end

  test "a numeric sip target honours a tcp-only supported set" do
    assert {:ok, [%{transport: :tcp, port: 5060}]} =
             Discovery.resolve("sip:600@127.0.0.1", resolver: resolver(%{}), supported: [:tcp])
  end

  test "sips over udp, transport=tls and maddr are rejected" do
    resolver = resolver(%{})

    assert {:error, :secure_route_required} =
             Discovery.resolve("sips:600@voice.example.test;transport=udp", resolver: resolver)

    assert {:error, :invalid_target} =
             Discovery.resolve("sip:600@voice.example.test;transport=tls", resolver: resolver)

    assert {:error, :invalid_target} =
             Discovery.resolve("sips:600@voice.example.test;transport=tls", resolver: resolver)

    assert {:error, :invalid_target} =
             Discovery.resolve("sip:600@voice.example.test;maddr=edge.example.test",
               resolver: resolver
             )
  end

  test "zero-weight SRV records sort first, dedup by socket and keep the SRV TTL" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          %{type: :srv, priority: 0, weight: 100, port: 5001, target: "a.example.test", ttl: 15},
          %{type: :srv, priority: 0, weight: 0, port: 5002, target: "b.example.test", ttl: 15},
          %{type: :srv, priority: 0, weight: 0, port: 5002, target: "c.example.test", ttl: 15}
        ],
        {"a.example.test", :a} => [%{type: :a, address: {192, 0, 2, 50}, ttl: 60}],
        {"a.example.test", :aaaa} => {:error, :nodata},
        {"b.example.test", :a} => [%{type: :a, address: {192, 0, 2, 51}, ttl: 60}],
        {"b.example.test", :aaaa} => {:error, :nodata},
        {"c.example.test", :a} => [%{type: :a, address: {192, 0, 2, 51}, ttl: 60}],
        {"c.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{port: 5002, ttl: 15}, %{port: 5001, ttl: 15}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver,
               draw: fn _sum -> 0 end
             )
  end

  test "mixed dot SRV targets and invalid draws are rejected" do
    mixed =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          srv(0, 0, 5060, "edge.example.test"),
          srv(0, 1, 5061, ".")
        ],
        {"edge.example.test", :a} => [a({192, 0, 2, 52})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test", resolver: mixed)

    bad_draw =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"edge.example.test", :a} => [a({192, 0, 2, 53})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: bad_draw,
               draw: fn _sum -> -1 end
             )
  end

  test "a usable AAAA sibling survives a temporary A failure" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"edge.example.test", :a} => {:error, :temporary},
        {"edge.example.test", :aaaa} => [aaaa({8193, 3512, 0, 0, 0, 0, 0, 54})]
      })

    assert {:ok, [%{address: {8193, 3512, 0, 0, 0, 0, 0, 54}}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "SRV fallback keeps both supported UDP and TCP candidates" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "udp.example.test")],
        {"_sip._tcp.voice.example.test", :srv} => [srv(0, 0, 5060, "tcp.example.test")],
        {"udp.example.test", :a} => [a({192, 0, 2, 55})],
        {"udp.example.test", :aaaa} => {:error, :nodata},
        {"tcp.example.test", :a} => [a({192, 0, 2, 56})],
        {"tcp.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, candidates} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert Enum.map(candidates, & &1.transport) == [:udp, :tcp]
  end

  test "NODATA NAPTR and SRV still honour a tcp-only or tls-only supported set" do
    records = %{
      {"voice.example.test", :naptr} => {:error, :nodata},
      {"_sip._udp.voice.example.test", :srv} => {:error, :nodata},
      {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
      {"_sips._tcp.voice.example.test", :srv} => {:error, :nodata},
      {"voice.example.test", :a} => [a({192, 0, 2, 60})],
      {"voice.example.test", :aaaa} => {:error, :nodata}
    }

    assert {:ok, [%{transport: :tcp}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver(records),
               supported: [:tcp]
             )

    assert {:ok, [%{transport: :tls}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver(records),
               supported: [:tls]
             )
  end

  test "the NAPTR TTL bounds the whole SRV and address chain" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          %{
            type: :naptr,
            order: 10,
            preference: 10,
            flags: "s",
            services: "SIP+D2U",
            regexp: "",
            replacement: "_sip._udp.voice.example.test",
            ttl: 1
          }
        ],
        {"_sip._udp.voice.example.test", :srv} => [
          %{type: :srv, priority: 0, weight: 0, port: 5060, target: "edge.example.test", ttl: 15}
        ],
        {"edge.example.test", :a} => [%{type: :a, address: {192, 0, 2, 61}, ttl: 30}],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{ttl: 1}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "an invalid draw is a route error on explicit transport and NAPTR paths" do
    srv =
      resolver(%{
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"edge.example.test", :a} => [a({192, 0, 2, 62})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test;transport=udp",
               resolver: srv,
               draw: fn _ -> 99 end
             )

    naptr =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test")
        ],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"edge.example.test", :a} => [a({192, 0, 2, 63})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: naptr,
               draw: fn _ -> 99 end
             )
  end

  test "NAPTR records with a regexp or bad replacement are skipped" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          %{
            type: :naptr,
            order: 1,
            preference: 1,
            flags: "s",
            services: "SIP+D2U",
            regexp: "!^.*$!sip:edge.example.test!",
            replacement: "",
            ttl: 60
          },
          %{
            type: :naptr,
            order: 2,
            preference: 1,
            flags: "s",
            services: "SIP+D2U",
            regexp: "",
            replacement: ".",
            ttl: 60
          },
          naptr(10, 10, "SIP+D2U", "_sip._udp.voice.example.test")
        ],
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"edge.example.test", :a} => [a({192, 0, 2, 64})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{port: 5060}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "an explicit port preserves NXDOMAIN instead of no_route" do
    resolver =
      resolver(%{
        {"voice.example.test", :a} => {:error, :nxdomain},
        {"voice.example.test", :aaaa} => {:error, :nxdomain}
      })

    assert {:error, :nxdomain} =
             Discovery.resolve("sip:600@voice.example.test:5070", resolver: resolver)
  end

  test "numeric sips tcp defaults to the TLS port" do
    assert {:ok, [%{transport: :tls, port: 5061, secure?: true}]} =
             Discovery.resolve("sips:600@127.0.0.1;transport=tcp",
               resolver: resolver(%{})
             )
  end

  test "an unusable SRV target does not fall back to the original A record" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => {:error, :nodata},
          {"_sip._udp.voice.example.test", :srv} => [
            srv(0, 0, 5080, "missing.example.test")
          ],
          {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
          {"missing.example.test", :a} => {:error, :nodata},
          {"missing.example.test", :aaaa} => {:error, :nodata},
          {"voice.example.test", :a} => [a({192, 0, 2, 70})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "_sip._udp.voice.example.test", :srv}
    assert_received {:query, "missing.example.test", :a}
    refute_received {:query, "voice.example.test", :a}
  end

  test "absent SRV records still allow the original A fallback" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => {:error, :nodata},
          {"_sip._udp.voice.example.test", :srv} => {:error, :nodata},
          {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
          {"voice.example.test", :a} => [a({192, 0, 2, 71})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:ok, [%{transport: :udp, port: 5060}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "voice.example.test", :a}
  end

  test "an invalid fallback draw does not fall back to the original A record" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => {:error, :nodata},
          {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
          {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
          {"edge.example.test", :a} => [a({192, 0, 2, 72})],
          {"edge.example.test", :aaaa} => {:error, :nodata},
          {"voice.example.test", :a} => [a({192, 0, 2, 73})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:error, :no_route} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver,
               draw: fn _sum -> 4 end
             )

    refute_received {:query, "voice.example.test", :a}
  end

  test "a missing NAPTR SRV replacement does not crash an equal-order sibling" do
    resolver =
      resolver(%{
        {"voice.example.test", :naptr} => [
          naptr(10, 10, "SIP+D2U", "_sip._udp.missing.example.test"),
          naptr(10, 20, "SIP+D2T", "_sip._tcp.voice.example.test")
        ],
        {"_sip._udp.missing.example.test", :srv} => {:error, :nxdomain},
        {"_sip._tcp.voice.example.test", :srv} => [srv(0, 0, 5060, "tcp.example.test")],
        {"tcp.example.test", :a} => [a({192, 0, 2, 80})],
        {"tcp.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{transport: :tcp, port: 5060}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)
  end

  test "a bad UDP SRV target keeps a good TCP sibling" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => {:error, :nodata},
          {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5080, "missing.example.test")],
          {"_sip._tcp.voice.example.test", :srv} => [srv(0, 0, 5060, "tcp.example.test")],
          {"missing.example.test", :a} => {:error, :nodata},
          {"missing.example.test", :aaaa} => {:error, :nodata},
          {"tcp.example.test", :a} => [a({192, 0, 2, 81})],
          {"tcp.example.test", :aaaa} => {:error, :nodata},
          {"voice.example.test", :a} => [a({192, 0, 2, 82})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:ok, [%{transport: :tcp}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "_sip._udp.voice.example.test", :srv}
    assert_received {:query, "_sip._tcp.voice.example.test", :srv}
    refute_received {:query, "voice.example.test", :a}
  end

  test "a good UDP SRV target survives a bad TCP sibling" do
    parent = self()

    resolver =
      resolver(
        %{
          {"voice.example.test", :naptr} => {:error, :nodata},
          {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "udp.example.test")],
          {"_sip._tcp.voice.example.test", :srv} => [srv(0, 0, 5080, "missing.example.test")],
          {"udp.example.test", :a} => [a({192, 0, 2, 83})],
          {"udp.example.test", :aaaa} => {:error, :nodata},
          {"missing.example.test", :a} => {:error, :nodata},
          {"missing.example.test", :aaaa} => {:error, :nodata},
          {"voice.example.test", :a} => [a({192, 0, 2, 84})],
          {"voice.example.test", :aaaa} => {:error, :nodata}
        },
        parent
      )

    assert {:ok, [%{transport: :udp}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: resolver)

    assert_received {:query, "_sip._udp.voice.example.test", :srv}
    assert_received {:query, "_sip._tcp.voice.example.test", :srv}
    refute_received {:query, "voice.example.test", :a}
  end

  test "invalid address octets or negative TTLs fail closed as dns_unavailable" do
    invalid_a =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"edge.example.test", :a} => [
          %{type: :a, address: {999, 0, 0, 1}, ttl: 60}
        ],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :dns_unavailable} =
             Discovery.resolve("sip:600@voice.example.test", resolver: invalid_a)

    invalid_ttl =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [srv(0, 0, 5060, "edge.example.test")],
        {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"edge.example.test", :a} => [%{type: :a, address: {192, 0, 2, 1}, ttl: -1}],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:error, :dns_unavailable} =
             Discovery.resolve("sip:600@voice.example.test", resolver: invalid_ttl)
  end

  test "a malformed resolver result cannot become absence or be hidden by a usable sibling" do
    valid_v6 = aaaa({0, 0, 0, 0, 0, 0, 0, 1})

    for malformed <- [
          {:ok, [a({999, 0, 0, 1})]},
          {:ok, [valid_v6]},
          {:ok, [a({127, 0, 0, 1}) | :invalid_tail]},
          {:ok, []},
          {:ok, [%{type: :a, address: nil, ttl: 30}]},
          {:ok, [%{a({127, 0, 0, 1}) | ttl: -1}]},
          {:error, :unknown},
          :invalid
        ] do
      resolve = fn
        _, :a -> malformed
        _, :aaaa -> {:ok, [valid_v6]}
      end

      assert {:error, :dns_unavailable} =
               Discovery.resolve("sip:600@voice.example.test:5060", resolver: resolve)
    end
  end

  test "mandatory NAPTR fields and 16-bit ordering fields are validated before selection" do
    valid = naptr(0, 0, "SIP+D2U", "_sip._udp.voice.example.test")

    for bad <- [Map.delete(valid, :flags), %{valid | order: 65_536}, %{valid | preference: -1}] do
      resolve = resolver(%{{"voice.example.test", :naptr} => [bad]})

      assert {:error, :dns_unavailable} =
               Discovery.resolve("sip:600@voice.example.test", resolver: resolve)
    end
  end

  test "malformed SRV records fail closed but a zero-port root target denies service" do
    uri = "sip:600@voice.example.test;transport=udp"
    key = {"_sip._udp.voice.example.test", :srv}

    for bad <- [
          srv(65_536, 1, 5060, "edge.test"),
          srv(1, 65_536, 5060, "edge.test"),
          srv(1, 0, 0, "edge.test"),
          srv(1, 0, 5060, "bad..test")
        ] do
      assert {:error, :dns_unavailable} =
               Discovery.resolve(uri, resolver: resolver(%{key => [bad]}))
    end

    assert {:error, :no_route} =
             Discovery.resolve(uri, resolver: resolver(%{key => [srv(0, 0, 0, ".")]}))
  end

  test "NAPTR selection keeps only the lowest order and sorts equal order by preference" do
    selected =
      Discovery.select_naptr_order([
        naptr(20, 1, "SIP+D2U", "_sip._udp.voice.example.test"),
        naptr(10, 20, "SIP+D2U", "_sip._udp.voice.example.test"),
        naptr(10, 5, "SIP+D2U", "_sip._udp.voice.example.test")
      ])

    assert Enum.map(selected, & &1.order) == [10, 10]
    assert Enum.map(selected, & &1.preference) == [5, 20]
  end

  test "the SRV traversal uses the proved priority comparison before drawing weights" do
    low = srv(0, 0, 5060, "low.example.test")
    high = srv(65_535, 65_535, 5061, "high.example.test")

    # The same ordering can pass all wire examples with a detached Lynx law.
    # Observe only this task and this function on two synthetic SRV records.
    Code.ensure_loaded!(Discovery)
    session = :trace.session_create(__MODULE__, self(), [])

    try do
      :trace.function(session, {Discovery, :srv_priority_before?, 2}, true, [:local])

      task =
        Task.async(fn ->
          :trace.process(session, self(), true, [:call])
          Discovery.order_srv([high, low], fn sum -> sum end)
        end)

      assert {:ok, [^low, ^high]} = Task.await(task)
      pid = task.pid
      assert_receive {:trace, ^pid, :call, {Discovery, :srv_priority_before?, [_, _]}}, 1_000
    after
      :trace.session_destroy(session)
    end
  end

  test "SRV order uses zero-first, inclusive draw bounds and removes each winner once" do
    records = [
      srv(0, 0, 5060, "zero.example.test"),
      srv(0, 2, 5061, "two.example.test"),
      srv(0, 3, 5062, "three.example.test")
    ]

    assert {:ok, [%{port: 5060} | _]} = Discovery.order_srv(records, fn _sum -> 0 end)

    assert {:ok, selected} =
             Discovery.order_srv([srv(0, 5, 5061, "only.example.test")], fn sum -> sum end)

    assert Enum.map(selected, & &1.port) == [5061]

    assert {:ok, all_zero} =
             Discovery.order_srv([srv(0, 0, 5060, "a"), srv(0, 0, 5061, "b")], fn _ -> 0 end)

    assert Enum.map(all_zero, & &1.port) == [5060, 5061]

    for invalid <- [-1, 0.5, 6] do
      assert :error = Discovery.order_srv(records, fn _ -> invalid end)
    end

    # Four is valid only on the first draw. The next total is two.
    assert :error = Discovery.order_srv(records, fn _ -> 4 end)

    parent = self()

    for {draw, winner, remaining} <- [{2, 5061, 3}, {3, 5062, 2}, {5, 5062, 2}] do
      assert {:ok, [%{port: ^winner}, %{port: 5060}, _]} =
               Discovery.order_srv(records, fn sum ->
                 send(parent, {:sum, sum})
                 if sum == 5, do: draw, else: 0
               end)

      assert_received {:sum, first}
      assert_received {:sum, second}
      assert_received {:sum, third}
      assert [first, second, third] == [5, remaining, remaining]
      refute_received {:sum, _}
    end

    assert {:ok, unique} = Discovery.order_srv(records, fn _ -> 0 end)
    assert length(unique) == 3
    assert length(Enum.uniq_by(unique, & &1.port)) == 3
  end

  test "socket dedup ignores host and TTL but keeps port and transport distinct" do
    duplicate_hosts =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          srv(0, 0, 5060, "first.example.test"),
          srv(0, 1, 5060, "second.example.test")
        ],
        {"_sip._tcp.voice.example.test", :srv} => [srv(0, 0, 5060, "first.example.test")],
        {"first.example.test", :a} => [%{a({192, 0, 2, 90}) | ttl: 30}],
        {"first.example.test", :aaaa} => {:error, :nodata},
        {"second.example.test", :a} => [%{a({192, 0, 2, 90}) | ttl: 5}],
        {"second.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [udp, tcp]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: duplicate_hosts,
               draw: fn _ -> 0 end
             )

    assert %{
             transport: :udp,
             host: "first.example.test",
             ttl: 30,
             address: {192, 0, 2, 90},
             port: 5060
           } = udp

    assert tcp == %{udp | transport: :tcp}

    distinct_ports =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          srv(0, 0, 5060, "edge.example.test"),
          srv(0, 1, 5061, "edge.example.test")
        ],
        {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"edge.example.test", :a} => [a({192, 0, 2, 91})],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{port: 5060}, %{port: 5061}]} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: distinct_ports,
               draw: fn _sum -> 0 end
             )
  end

  test "A and AAAA siblings keep independent TTLs and a zero SRV TTL wins" do
    sibling_ttls =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          %{type: :srv, priority: 0, weight: 0, port: 5060, target: "edge.example.test", ttl: 15}
        ],
        {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"edge.example.test", :a} => [%{type: :a, address: {192, 0, 2, 92}, ttl: 60}],
        {"edge.example.test", :aaaa} => [
          %{type: :aaaa, address: {8193, 3512, 0, 0, 0, 0, 0, 92}, ttl: 5}
        ]
      })

    assert {:ok, [%{ttl: 15}, %{ttl: 5}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: sibling_ttls)

    zero_ttl =
      resolver(%{
        {"voice.example.test", :naptr} => {:error, :nodata},
        {"_sip._udp.voice.example.test", :srv} => [
          %{type: :srv, priority: 0, weight: 0, port: 5060, target: "edge.example.test", ttl: 0}
        ],
        {"_sip._tcp.voice.example.test", :srv} => {:error, :nodata},
        {"edge.example.test", :a} => [%{type: :a, address: {192, 0, 2, 93}, ttl: 60}],
        {"edge.example.test", :aaaa} => {:error, :nodata}
      })

    assert {:ok, [%{ttl: 0}]} =
             Discovery.resolve("sip:600@voice.example.test", resolver: zero_ttl)
  end

  @spec resolver(map(), pid() | nil) :: Discovery.resolver()
  defp resolver(records, parent \\ nil) do
    fn name, type ->
      if parent, do: send(parent, {:query, name, type})

      case Map.fetch(records, {name, type}) do
        {:ok, {:error, _reason} = error} -> error
        {:ok, result} -> {:ok, result}
        :error -> {:error, :nxdomain}
      end
    end
  end

  @spec naptr(non_neg_integer(), non_neg_integer(), binary(), binary()) :: Discovery.dns_record()
  defp naptr(order, preference, service, replacement) do
    %{
      type: :naptr,
      order: order,
      preference: preference,
      flags: "s",
      services: service,
      regexp: "",
      replacement: replacement,
      ttl: @ttl
    }
  end

  @spec srv(non_neg_integer(), non_neg_integer(), :inet.port_number(), binary()) ::
          Discovery.dns_record()
  defp srv(priority, weight, port, target) do
    %{type: :srv, priority: priority, weight: weight, port: port, target: target, ttl: @ttl}
  end

  @spec a(:inet.ip4_address()) :: Discovery.dns_record()
  defp a(address), do: %{type: :a, address: address, ttl: @ttl}

  @spec aaaa(:inet.ip6_address()) :: Discovery.dns_record()
  defp aaaa(address), do: %{type: :aaaa, address: address, ttl: @ttl}

  test "a resolver question is clipped to the remaining operation budget" do
    parent = self()

    resolver = fn _name, _type ->
      send(parent, :resolver_started)
      Process.sleep(500)
      {:error, :nodata}
    end

    started = System.monotonic_time(:millisecond)

    assert {:error, :dns_unavailable} =
             Discovery.resolve("sip:600@voice.example.test",
               resolver: resolver,
               supported: [:udp],
               deadline_ms: started + 60
             )

    assert_receive :resolver_started, 200
    assert System.monotonic_time(:millisecond) - started < 400
  end
end
