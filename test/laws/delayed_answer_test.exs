defmodule Sipper.Laws.DelayedAnswerTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallFlow

  # RFC 3261 §13.2.2.4 and §15.1.1. Role selection, first-reserve retention
  # and the final-T1 boundary are pure decisions. ACK/BYE bytes, process
  # identity and timer delivery stay in ExUnit and wire probes.
  laws "managed delayed answer decisions" do
    law(fallback_may_decline(),
      ensures: CallFlow.answer_role(:caller, :responder, :caller, :owner, true) == :fallback,
      proof: ~LEAN"""
      simp [«fallback_may_decline:ensures/0», Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(fallback_cannot_answer(),
      ensures: CallFlow.answer_role(:caller, :responder, :caller, :owner, false) == :reject,
      proof: ~LEAN"""
      simp [«fallback_cannot_answer:ensures/0», Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(responder_answers(),
      ensures: CallFlow.answer_role(:caller, :caller, :fallback, :owner, false) == :primary,
      proof: ~LEAN"""
      simp [«responder_answers:ensures/0», Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(owner_answers_without_responder(),
      ensures: CallFlow.answer_role(:caller, nil, :fallback, :caller, false) == :primary,
      proof: ~LEAN"""
      simp [«owner_answers_without_responder:ensures/0»,
        Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(unrelated_caller_is_rejected(),
      ensures: CallFlow.answer_role(:caller, :responder, :fallback, :owner, false) == :reject,
      proof: ~LEAN"""
      simp [«unrelated_caller_is_rejected:ensures/0»,
        Elixir.Sipper.CallFlow.«answer_role/5», Erlang.erlang.«==/2»]
      """
    )

    law(first_reserve_is_kept(),
      ensures: CallFlow.reserve_action(false, true) == :reserve,
      proof: ~LEAN"""
      simp [«first_reserve_is_kept:ensures/0», Elixir.Sipper.CallFlow.«reserve_action/2»]
      """
    )

    law(second_reserve_is_rejected(),
      ensures: CallFlow.reserve_action(true, true) == :reject,
      proof: ~LEAN"""
      simp [«second_reserve_is_rejected:ensures/0», Elixir.Sipper.CallFlow.«reserve_action/2»]
      """
    )

    law(ack_commit_by_deadline(now, deadline),
      requires: is_integer(now) and is_integer(deadline),
      ensures: Sipper.Endpoint.commit_allowed?(now, deadline) == now < deadline,
      proof: ~LEAN"""
      simp only [«ack_commit_by_deadline:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases now <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«ack_commit_by_deadline:ensures/2», Elixir.Sipper.Endpoint.«commit_allowed?/2», Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      """
    )

    law(earlier_budget(a, b),
      requires: is_integer(a) and is_integer(b),
      ensures: CallFlow.earlier(a, b) == if(a < b, do: a, else: b),
      proof: ~LEAN"""
      simp only [«earlier_budget:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases a <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases b <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«earlier_budget:ensures/2», Elixir.Sipper.CallFlow.«earlier/2», Erlang.erlang.«</2», Erlang.erlang.«==/2»]
      split <;> simp_all
      """
    )

    law(primary_eligible_before_guard(),
      ensures: CallFlow.answer_eligible?(1000, 2000, 500) == true,
      proof: ~LEAN"""
      simp [«primary_eligible_before_guard:ensures/0»,
        Elixir.Sipper.CallFlow.«answer_eligible?/3»]
      """
    )

    law(primary_closed_at_guard(),
      ensures: CallFlow.answer_eligible?(1500, 2000, 500) == false,
      proof: ~LEAN"""
      simp [«primary_closed_at_guard:ensures/0»,
        Elixir.Sipper.CallFlow.«answer_eligible?/3»]
      """
    )
  end
end
