defmodule Sipper.Laws.RegistrationPolicyTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.RegistrationPolicy

  laws "registration admission" do
    law(valid_expiry(seconds),
      requires: is_integer(seconds),
      ensures:
        RegistrationPolicy.valid_expiry?(seconds) == (seconds > 0 and seconds <= 4_294_967_295),
      proof: ~LEAN"""
      cases seconds <;> simp [«valid_expiry:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«valid_expiry:ensures/1», Elixir.Sipper.RegistrationPolicy.«valid_expiry?/1», Erlang.erlang.«is_integer/1», Lynx.Except.andAlso, Lynx.Term.true, Lynx.Term.false]
      all_goals split <;> simp_all [Erlang.erlang.«==/2»]
      """
    )
  end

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
