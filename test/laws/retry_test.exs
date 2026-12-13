defmodule Sipper.Laws.RetryTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Retry

  # Destination suppression is exercised through the production account paths
  # with monotonic clocks. The remaining boundary values are single examples,
  # so they are ExUnit tests rather than zero-variable Lean laws.
  # Single-value boundaries verified as examples, as Lynx recommends.
  describe "suppression boundaries" do
    test "suppression is active before expiry" do
      assert Retry.active_at?(Retry.expiry(1_000, 30_000), 1_000)
      refute Retry.active_at?(Retry.expiry(1_000, 30_000), 31_000)
    end

    test "suppression expires at the deadline" do
      refute Retry.active_at?(Retry.expiry(1_000, 30_000), 31_000)
    end
  end
end
