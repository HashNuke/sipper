defmodule Sipper.Laws.SessionTimerTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  laws "RFC 4028 session interval" do
    law(retry_exhaustion(old, candidate),
      ensures: Sipper.SessionTimer.retry?(2, old, candidate) == false,
      proof: ~LEAN"""
      simp [«retry_exhaustion:ensures/2»,Elixir.Sipper.SessionTimer.«retry?/3»]
      """
    )

    law(below_minimum(n),
      requires: is_integer(n) and n < 90,
      ensures: Sipper.SessionTimer.interval?(n, 90) == false,
      proof: ~LEAN"""
      simp only [«below_minimum:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«below_minimum:ensures/1»,Elixir.Sipper.SessionTimer.«interval?/2»]
      split <;> first | omega | simp_all
      """
    )
  end
end
