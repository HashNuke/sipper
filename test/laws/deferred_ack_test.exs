defmodule Sipper.Laws.DeferredAckTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Ack

  # For one INVITE CSeq and dialog, nil denotes no pending receipt.
  # A pending count is a positive integer. The endpoint owns the clock,
  # dialog lookup, actual writes and Timer M retirement.
  laws "managed delayed INVITE receipts" do
    law(keep_received_count(count),
      requires: is_integer(count) and count > 0,
      ensures: Ack.outstanding(nil, {:pending, count}) == count,
      proof: ~LEAN"""
      simp [«keep_received_count:ensures/1», Elixir.Sipper.Ack.«outstanding/2»]
      """
    )

    law(repeated_failure(count),
      requires: is_integer(count) and count > 0,
      ensures: Ack.with_duplicate({:pending, count}) == count + 1,
      proof: ~LEAN"""
      simp only [«repeated_failure:requires/1», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases count <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«repeated_failure:ensures/1», Elixir.Sipper.Ack.«with_duplicate/1»]
      """
    )

    law(replay_failed_writes(ack, destination, count),
      requires: is_integer(count) and count > 0,
      ensures: Ack.replay_count({ack, destination}, {:pending, count}) == count,
      proof: ~LEAN"""
      simp [«replay_failed_writes:ensures/3», Elixir.Sipper.Ack.«replay_count/2»]
      """
    )

    law(discard_completed(ack, destination, pending),
      ensures: Ack.outstanding({ack, destination}, pending) == 0,
      proof: ~LEAN"""
      simp [«discard_completed:ensures/3», Elixir.Sipper.Ack.«outstanding/2»]
      """
    )

    law(manual_invite_never_defers(flag, body),
      ensures: Ack.defer?(false, flag, body) == false,
      proof: ~LEAN"""
      simp [«manual_invite_never_defers:ensures/2», Elixir.Sipper.Ack.«defer?/3»]
      """
    )

    law(first_receipt_delivers(response),
      ensures: Ack.deferred_receipt(nil, nil, response) == {:defer, response, 1},
      proof: ~LEAN"""
      simp [«first_receipt_delivers:ensures/1», Elixir.Sipper.Ack.«deferred_receipt/3»]
      """
    )

    law(answer_needs_an_outstanding_receipt(count),
      ensures:
        Ack.fresh_allowed?(true, nil) == false and
          Ack.fresh_allowed?(true, {:pending, count}) == true,
      proof: ~LEAN"""
      simp [«answer_needs_an_outstanding_receipt:ensures/1», Elixir.Sipper.Ack.«fresh_allowed?/2»]
      """
    )

    law(pending_receipt_adds_one(count, response),
      requires: is_integer(count) and count > 0,
      ensures: Ack.deferred_receipt(nil, {:pending, count}, response) == {:queue, count + 1},
      proof: ~LEAN"""
      simp only [«pending_receipt_adds_one:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases count <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«pending_receipt_adds_one:ensures/2», Elixir.Sipper.Ack.«deferred_receipt/3»]
      """
    )

    law(cache_takes_precedence(ack, destination, pending, response),
      ensures:
        Ack.deferred_receipt({ack, destination}, pending, response) == {:replay, ack, destination},
      proof: ~LEAN"""
      simp [«cache_takes_precedence:ensures/4», Elixir.Sipper.Ack.«deferred_receipt/3»]
      """
    )
  end
end
