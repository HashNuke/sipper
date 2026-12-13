defmodule Sipper.Protocol.RetryTest do
  use ExUnit.Case, async: true

  alias Sipper.Retry

  test "suppression keys separate transports and capacity evicts the earliest live expiry" do
    now = -4_000
    ip = {127, 0, 0, 1}

    entries =
      Enum.reduce(1..257, %{}, fn port, acc ->
        Retry.suppress(acc, {:udp, ip, port}, now, port * 1_000)
      end)

    assert map_size(entries) == 256
    refute Retry.active?(entries, {:udp, ip, 1}, now)
    assert Retry.active?(entries, {:udp, ip, 2}, now)
    tcp = %{transport: :tcp, address: ip, port: 2}
    assert [^tcp] = Retry.filter([tcp, %{tcp | transport: :udp}], entries, now)
    assert map_size(Retry.suppress(entries, {:tcp, ip, 2}, now + 257_000, 1_000)) == 1
  end

  test "a suppressed destination expires after its TTL" do
    now = 1_000
    suppressed = Retry.suppress(%{}, {{127, 0, 0, 1}, 5060}, now, 30_000)

    assert Retry.active?(suppressed, {{127, 0, 0, 1}, 5060}, now)
    assert Retry.active?(suppressed, {{127, 0, 0, 1}, 5060}, now + 29_999)
    refute Retry.active?(suppressed, {{127, 0, 0, 1}, 5060}, now + 30_000)
  end

  test "filter removes only active destinations and prune drops expired entries" do
    now = 5_000
    suppressed = Retry.suppress(%{}, {{127, 0, 0, 1}, 5060}, now, 1_000)

    candidates = [
      %{address: {127, 0, 0, 1}, port: 5060},
      %{address: {127, 0, 0, 1}, port: 5061}
    ]

    assert [%{port: 5061}] = Retry.filter(candidates, suppressed, now)
    assert candidates == Retry.filter(candidates, suppressed, now + 1_000)
    assert Retry.prune(suppressed, now + 1_000) == %{}
  end
end
