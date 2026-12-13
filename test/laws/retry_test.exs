defmodule Sipper.Laws.RetryTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Retry

  # Input domain: explicit monotonic milliseconds and a positive TTL. Expected
  # result: suppression is active before expiry and inactive at the deadline.
  laws "bounded destination suppression" do
    law(suppression_is_active_before_expiry,
      ensures: Retry.active_at?(Retry.expiry(1_000, 30_000), 1_000) == true,
      proof: ~LEAN"""
      simp [«suppression_is_active_before_expiry:ensures/0»,
        Elixir.Sipper.Retry.«expiry/2», Elixir.Sipper.Retry.«active_at?/2»]
      """
    )

    law(suppression_expires_at_deadline,
      ensures: Retry.active_at?(Retry.expiry(1_000, 30_000), 31_000) == false,
      proof: ~LEAN"""
      simp [«suppression_expires_at_deadline:ensures/0»,
        Elixir.Sipper.Retry.«expiry/2», Elixir.Sipper.Retry.«active_at?/2»]
      """
    )
  end
end
