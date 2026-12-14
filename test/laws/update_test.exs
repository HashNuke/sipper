defmodule Sipper.Laws.UpdateTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  laws "UPDATE admission and exclusion" do
    law(rejected_update(previous),
      ensures: Sipper.Update.local_body(previous, :rejected) == previous,
      proof: ~LEAN"""
      simp [«rejected_update:ensures/1», Elixir.Sipper.Update.«local_body/2»]
      """
    )

    law(answered_update(previous, accepted),
      ensures: Sipper.Update.local_body(previous, {:answered, accepted}) == accepted,
      proof: ~LEAN"""
      simp [«answered_update:ensures/2», Elixir.Sipper.Update.«local_body/2»]
      """
    )

    law(private_prack_keeps_route(same),
      ensures: Sipper.Update.refresh_prack?(true, same) == false,
      proof: ~LEAN"""
      simp [«private_prack_keeps_route:ensures/1», Elixir.Sipper.Update.«refresh_prack?/2»]
      """
    )

    law(old_prack_keeps_route(final),
      ensures: Sipper.Update.refresh_prack?(final, false) == false,
      proof: ~LEAN"""
      simp [«old_prack_keeps_route:ensures/1», Elixir.Sipper.Update.«refresh_prack?/2»]
      split <;> simp
      """
    )

    law(missing_update_answer(status),
      ensures: Sipper.Update.uncertain?(true, false, status) == status,
      proof: ~LEAN"""
      simp [«missing_update_answer:ensures/1», Elixir.Sipper.Update.«uncertain?/3»]
      """
    )

    law(early_deadline(limit, deadline),
      requires: is_integer(limit) and is_integer(deadline),
      ensures: Sipper.Endpoint.retry_cutoff(deadline, limit) <= limit,
      proof: ~LEAN"""
      simp only [«early_deadline:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases limit <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp at requires
      simp [«early_deadline:ensures/2», Elixir.Sipper.Endpoint.«retry_cutoff/2»]
      split <;> simp_all <;> omega
      """
    )

    law(expired_update_is_lost(reason),
      ensures: Sipper.Update.lost?({:timeout, reason}) == true,
      proof: ~LEAN"""
      simp [«expired_update_is_lost:ensures/1», Elixir.Sipper.Update.«lost?/1»]
      """
    )

    law(retired_leg_cannot_commit(selected),
      ensures: Sipper.Update.live_exchange?(false, selected) == false,
      proof: ~LEAN"""
      simp [«retired_leg_cannot_commit:ensures/1», Elixir.Sipper.Update.«live_exchange?/2»]
      """
    )

    law(managed_bye_requires_live_dialog(live),
      ensures: Sipper.Update.send_bye?(true, live) == live,
      proof: ~LEAN"""
      simp [«managed_bye_requires_live_dialog:ensures/1», Elixir.Sipper.Update.«send_bye?/2»]
      """
    )

    law(reinvite_never_reopens_a_dialog(reinvite),
      requires: is_boolean(reinvite),
      ensures: Sipper.Endpoint.install_dialog?(reinvite, false) == not reinvite,
      proof: ~LEAN"""
      simp only [«reinvite_never_reopens_a_dialog:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«reinvite_never_reopens_a_dialog:ensures/1», Elixir.Sipper.Endpoint.«install_dialog?/2», Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(retired_transaction_does_not_lock(same_leg),
      ensures: Sipper.Update.occupied?(false, same_leg) == false,
      proof: ~LEAN"""
      simp [«retired_transaction_does_not_lock:ensures/1», Elixir.Sipper.Update.«occupied?/2»]
      """
    )

    law(current_transaction_locks(same_leg),
      ensures: Sipper.Update.occupied?(true, same_leg) == same_leg,
      proof: ~LEAN"""
      simp [«current_transaction_locks:ensures/1», Elixir.Sipper.Update.«occupied?/2»]
      """
    )

    law(prack_answer_due(complete, locked),
      ensures: Sipper.Update.early_offer(true, complete, locked) == 500,
      proof: ~LEAN"""
      simp [«prack_answer_due:ensures/2», Elixir.Sipper.Update.«early_offer/3»]
      """
    )

    law(replaced_hop_discards_answer(answer),
      ensures: Sipper.Endpoint.resolved_hop(false, answer) == nil,
      proof: ~LEAN"""
      simp [«replaced_hop_discards_answer:ensures/1», Elixir.Sipper.Endpoint.«resolved_hop/2»]
      """
    )

    law(older_target_stays_retired(current, stale),
      ensures: Sipper.Update.commit_target(false, current, stale) == current,
      proof: ~LEAN"""
      simp [«older_target_stays_retired:ensures/2», Elixir.Sipper.Update.«commit_target/3»]
      """
    )

    law(unsupported_required_encoding(supported),
      ensures: Sipper.Update.content(false, false, supported) == :encoding,
      proof: ~LEAN"""
      simp [«unsupported_required_encoding:ensures/1», Elixir.Sipper.Update.«content/3»]
      """
    )

    law(no_initial_exchange(locked),
      ensures: Sipper.Update.early(false, locked) == :update_disallowed,
      proof: ~LEAN"""
      simp [«no_initial_exchange:ensures/1», Elixir.Sipper.Update.«early/2»]
      """
    )

    law(dialog_loss_is_local(status),
      ensures:
        Sipper.Update.disqualify?(:change_rejected, status) == (status == 408 or status == 481),
      proof: ~LEAN"""
      simp [«dialog_loss_is_local:ensures/1», Elixir.Sipper.Update.«disqualify?/2», Lynx.Except.orElse, Erlang.erlang.«==/2», Lynx.Term.true, Lynx.Term.false]
      all_goals split <;> simp_all
      """
    )

    law(incoming_update_excludes_update(body),
      ensures: Sipper.Update.incoming(:incoming_update, body) == 500,
      proof: ~LEAN"""
      simp [«incoming_update_excludes_update:ensures/1», Elixir.Sipper.Update.«incoming/2»]
      """
    )

    law(outgoing_update_excludes_update(body),
      ensures: Sipper.Update.incoming(:outgoing_update, body) == 491,
      proof: ~LEAN"""
      simp [«outgoing_update_excludes_update:ensures/1», Elixir.Sipper.Update.«incoming/2»]
      """
    )

    law(update_sequence(previous),
      ensures: Sipper.Endpoint.sequence_state("UPDATE", previous) == {:check, previous},
      proof: ~LEAN"""
      simp [«update_sequence:ensures/1», Elixir.Sipper.Endpoint.«sequence_state/2»]
      """
    )

    law(occupied_dialog(leg),
      ensures: Sipper.Update.admit(true, leg, leg, true) == :busy,
      proof: ~LEAN"""
      simp [«occupied_dialog:ensures/1», Elixir.Sipper.Update.«admit/4»]
      """
    )

    law(disabled_dialog(requested, leg, busy),
      ensures: Sipper.Update.admit(false, requested, leg, busy) == :update_disallowed,
      proof: ~LEAN"""
      simp [«disabled_dialog:ensures/3», Elixir.Sipper.Update.«admit/4»]
      """
    )
  end
end
