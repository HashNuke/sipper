defmodule Sipper.Laws.RegistrationPolicyTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.RegistrationPolicy

  # Input domain: any non-negative Min-Expires value. Expected result: a
  # removal request (expiry 0) is never retried as a positive registration.
  laws "registration retry policy" do
    law(removal_is_never_retried(min_expires),
      requires: is_integer(min_expires) and min_expires >= 0,
      ensures: RegistrationPolicy.next_expiry(0, min_expires, 0) == :error,
      proof: ~LEAN"""
      simp [«removal_is_never_retried:ensures/1»,
        Elixir.Sipper.RegistrationPolicy.«next_expiry/3»]
      """
    )
  end
end
