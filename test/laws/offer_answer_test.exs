defmodule Sipper.Laws.OfferAnswerTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.OfferAnswer

  # Input domain: any two distinct binary exchange identifiers. Expected
  # result: an answer carrying another exchange identity cannot be treated as
  # the answer for the outstanding offer.
  laws "offer answer exchange matching" do
    law(unrelated_exchange_never_matches(pending_id, other_id),
      requires: is_binary(pending_id) and is_binary(other_id) and pending_id != other_id,
      ensures: not OfferAnswer.matching_exchange?(pending_id, other_id),
      proof: ~LEAN"""
      simp only [«unrelated_exchange_never_matches:ensures/2»,
        Elixir.Sipper.OfferAnswer.«matching_exchange?/2»]
      simp only [«unrelated_exchange_never_matches:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      rw [requires.1.1, requires.1.2] at *
      simp only [Erlang.erlang.«/=/2», Erlang.erlang.«==/2», Erlang.erlang.«not/1»,
        Lynx.Term.true, Lynx.Term.false] at *
      by_cases heq : Lynx.Term.compare (pending_id.fuel other_id) pending_id other_id = Ordering.eq <;>
        simp [heq] at *
      """
    )
  end
end
