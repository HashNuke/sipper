defmodule Sipper.Laws.DelayedAnswerTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallFlow

  # RFC 3261 §13.2.2.4 and §15.1.1. Role selection, first-reserve retention
  # and the final-T1 boundary are pure decisions. ACK/BYE bytes, process
  # identity and timer delivery stay in ExUnit and wire probes.
  laws "managed delayed answer decisions" do
    # PID comparisons hold for opaque identities. The fallback check has
    # priority even when the caller also matches another role.
    law(fallback_may_decline(caller, responder, owner),
      ensures: CallFlow.answer_role(caller, responder, caller, owner, true) == :fallback,
      proof: ~LEAN"""
      simp [«fallback_may_decline:ensures/3», Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(fallback_cannot_answer(caller, responder, owner),
      ensures: CallFlow.answer_role(caller, responder, caller, owner, false) == :reject,
      proof: ~LEAN"""
      simp [«fallback_cannot_answer:ensures/3», Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(responder_answers(caller, fallback, owner),
      requires: caller != fallback,
      ensures: CallFlow.answer_role(caller, caller, fallback, owner, false) == :primary,
      proof: ~LEAN"""
      simp [«responder_answers:requires/3», «responder_answers:ensures/3»,
        Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2», Erlang.erlang.«/=/2»,
        Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(owner_answers_without_responder(caller, fallback),
      requires: caller != fallback,
      ensures: CallFlow.answer_role(caller, nil, fallback, caller, false) == :primary,
      proof: ~LEAN"""
      simp [«owner_answers_without_responder:requires/2», «owner_answers_without_responder:ensures/2»,
        Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2», Erlang.erlang.«/=/2»,
        Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all <;> split <;> simp_all
      """
    )

    law(unrelated_caller_is_rejected(caller, responder, fallback, owner),
      requires: caller != responder and caller != fallback and caller != owner,
      ensures: CallFlow.answer_role(caller, responder, fallback, owner, false) == :reject,
      proof: ~LEAN"""
      simp only [«unrelated_caller_is_rejected:requires/4», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      simp [«unrelated_caller_is_rejected:ensures/4», Elixir.Sipper.CallFlow.«answer_role/5»,
        Erlang.erlang.«==/2», Erlang.erlang.«/=/2», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all <;> split <;> simp_all
      """
    )

    law(first_reserve_is_kept(taken),
      requires: is_boolean(taken),
      ensures: CallFlow.reserve_action(taken, true) == if(taken, do: :reject, else: :reserve),
      proof: ~LEAN"""
      simp only [«first_reserve_is_kept:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«first_reserve_is_kept:ensures/1»,
        Elixir.Sipper.CallFlow.«reserve_action/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(second_reserve_is_rejected(fits),
      ensures: CallFlow.reserve_action(true, fits) == :reject,
      proof: ~LEAN"""
      simp [«second_reserve_is_rejected:ensures/1», Elixir.Sipper.CallFlow.«reserve_action/2»]
      """
    )

    law(ack_commit_by_deadline(now, deadline),
      requires: is_integer(now) and is_integer(deadline),
      ensures: Sipper.Endpoint.commit_allowed?(now, deadline) == now < deadline,
      proof: ~LEAN"""
      simp only [«ack_commit_by_deadline:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases now <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp at requires
      simp [«ack_commit_by_deadline:ensures/2», Elixir.Sipper.Endpoint.«commit_allowed?/2», Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      """
    )

    law(earlier_budget(a, b),
      requires: is_integer(a) and is_integer(b),
      ensures: CallFlow.earlier(a, b) == if(a < b, do: a, else: b),
      proof: ~LEAN"""
      simp only [«earlier_budget:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases a <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases b <;> simp at requires
      simp [«earlier_budget:ensures/2», Elixir.Sipper.CallFlow.«earlier/2», Erlang.erlang.«</2», Erlang.erlang.«==/2»]
      split <;> simp_all
      """
    )

    law(primary_eligible_before_guard(now, deadline, t1),
      requires:
        is_integer(now) and is_integer(deadline) and is_integer(t1) and t1 > 0 and
          now + t1 < deadline,
      ensures: CallFlow.answer_eligible?(now, deadline, t1) == true,
      proof: ~LEAN"""
      simp only [«primary_eligible_before_guard:requires/3», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases now <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp at requires
      cases t1 <;> simp at requires
      simp [«primary_eligible_before_guard:ensures/3», Elixir.Sipper.CallFlow.«answer_eligible?/3»]
      split <;> first | omega | simp_all
      """
    )

    law(primary_closed_at_guard(now, deadline, t1),
      requires:
        is_integer(now) and is_integer(deadline) and is_integer(t1) and t1 > 0 and
          now + t1 >= deadline,
      ensures: CallFlow.answer_eligible?(now, deadline, t1) == false,
      proof: ~LEAN"""
      simp only [«primary_closed_at_guard:requires/3», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases now <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp at requires
      cases t1 <;> simp at requires
      simp [«primary_closed_at_guard:ensures/3», Elixir.Sipper.CallFlow.«answer_eligible?/3»]
      split <;> first | omega | simp_all
      """
    )
  end
end
