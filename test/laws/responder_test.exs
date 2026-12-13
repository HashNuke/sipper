defmodule Sipper.Laws.ResponderTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Responder

  laws "responder provisional policy" do
    law(non_100_provisional_rejected(status),
      requires: is_integer(status) and status >= 101 and status <= 199,
      ensures: not Responder.provisional_allowed?(status),
      proof: ~LEAN"""
      simp only [«non_100_provisional_rejected:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases status <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«non_100_provisional_rejected:ensures/1»,
        Elixir.Sipper.Responder.«provisional_allowed?/1»]
      split <;> first | omega | simp [Erlang.erlang.«not/1»]
      """
    )

    law(final_status_variable(n),
      requires: is_integer(n) and n >= 200 and n <= 699,
      ensures: Responder.final_status_allowed?(n) == (n != 408),
      proof: ~LEAN"""
      simp only [«final_status_variable:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«final_status_variable:ensures/1»,
        Elixir.Sipper.Responder.«final_status_allowed?/1», Erlang.erlang.«==/2»,
        Erlang.erlang.«/=/2»]
      split <;> simp_all
      """
    )
  end
end
