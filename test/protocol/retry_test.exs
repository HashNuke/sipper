defmodule Sipper.Protocol.RetryTest do
  use ExUnit.Case, async: true

  alias Sipper.Retry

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
