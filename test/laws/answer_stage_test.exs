defmodule Sipper.Laws.AnswerStageTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.OfferAnswer

  # RFC 6337 §3.1.1. Phase and opaque body presence per dialog.
  laws "initial answer delivery" do
    law(first_sequence(rseq),
      ensures: OfferAnswer.in_order?(nil, rseq),
      proof: ~LEAN"""
      simp [«first_sequence:ensures/1», Elixir.Sipper.OfferAnswer.«in_order?/2»]
      """
    )

    law(next_only(previous, rseq),
      requires: is_integer(previous) and is_integer(rseq),
      ensures: OfferAnswer.in_order?(previous, rseq) == (rseq == previous + 1),
      proof: ~LEAN"""
      simp only [«next_only:requires/2», Lynx.Term.true,Lynx.Except.andAlso_eq_true] at requires
      cases previous <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases rseq <;> simp at requires
      simp [«next_only:ensures/2», Elixir.Sipper.OfferAnswer.«in_order?/2», Erlang.erlang.«==/2»]
      """
    )

    law(completed_ignores_copies(phase, present),
      ensures: OfferAnswer.delivery(:complete, phase, present) == :ignore,
      proof: ~LEAN"""
      simp [«completed_ignores_copies:ensures/2», Elixir.Sipper.OfferAnswer.«delivery/3»]
      """
    )

    law(preview_never_replaces(present),
      ensures: OfferAnswer.delivery(:preview, :preview, present) == :ignore,
      proof: ~LEAN"""
      simp [«preview_never_replaces:ensures/1», Elixir.Sipper.OfferAnswer.«delivery/3»]
      """
    )

    law(first_description(phase),
      ensures: OfferAnswer.delivery(:none, phase, true) == :deliver,
      proof: ~LEAN"""
      simp [«first_description:ensures/1», Elixir.Sipper.OfferAnswer.«delivery/3»]
      """
    )

    law(missing_final(previous),
      requires: previous == :none or previous == :preview,
      ensures: OfferAnswer.delivery(previous, :final, false) == :missing,
      proof: ~LEAN"""
      simp [«missing_final:requires/1», Lynx.Term.true] at requires
      simp [«missing_final:ensures/1», Elixir.Sipper.OfferAnswer.«delivery/3»]
      split <;> simp_all
      """
    )
  end
end
