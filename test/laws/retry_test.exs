defmodule Sipper.Laws.RetryTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Retry

  # API-001 and RFC 3261 §§20.33, 21.5.4. The table counts unexpired
  # destinations. A parsed delay is a decimal number of seconds.
  laws "bounded positive Retry-After" do
    law(unsent(fallback),
      ensures: Retry.suppressed_result(nil, fallback) === fallback,
      proof: ~LEAN"""
      simp [«unsent:ensures/1», Elixir.Sipper.Retry.«suppressed_result/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(previous(failure, fallback),
      ensures: Retry.suppressed_result({:error, failure}, fallback) === {:error, failure},
      proof: ~LEAN"""
      simp [«previous:ensures/2», Elixir.Sipper.Retry.«suppressed_result/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(overflow(count),
      requires: is_integer(count) and count >= 0,
      ensures: Retry.over_capacity?(count) == count > 256,
      proof: ~LEAN"""
      simp [«overflow:ensures/1», Elixir.Sipper.Retry.«over_capacity?/1»,
        Erlang.erlang.«==/2», Erlang.erlang.«>/2»]
      """
    )

    law(positive(seconds),
      requires: is_integer(seconds) and seconds >= 0,
      ensures: Retry.positive_delay?(seconds) == seconds > 0,
      proof: ~LEAN"""
      simp [«positive:ensures/1», Elixir.Sipper.Retry.«positive_delay?/1»,
        Erlang.erlang.«==/2», Erlang.erlang.«>/2»]
      """
    )
  end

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
