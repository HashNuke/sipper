defmodule Sipper.Laws.AnswerStageTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.OfferAnswer

  # RFC 6337 §3.1.1. Phase and opaque body presence per dialog.
  laws "initial answer delivery" do
    law(same_leg_blocks_write(leg, private),
      ensures: OfferAnswer.blocks_primary?(leg, leg, private) == true,
      proof: ~LEAN"""
      simp [«same_leg_blocks_write:ensures/2», Elixir.Sipper.OfferAnswer.«blocks_primary?/3»]
      """
    )

    law(closed_primary_never_retries(mode),
      ensures: OfferAnswer.reconsider?(mode, false) == false,
      proof: ~LEAN"""
      simp [«closed_primary_never_retries:ensures/1», Elixir.Sipper.OfferAnswer.«reconsider?/2»]
      """
    )

    law(queued_final_blocks_acceptance(pending),
      ensures:
        OfferAnswer.prack_window?(:accepted, pending) == if(pending, do: false, else: true),
      proof: ~LEAN"""
      simp [«queued_final_blocks_acceptance:ensures/1», Elixir.Sipper.OfferAnswer.«prack_window?/2»]
      split <;> simp_all
      """
    )

    law(premature_leg(sibling),
      ensures: OfferAnswer.premature_mode(true, sibling) == :loser,
      proof: ~LEAN"""
      simp [«premature_leg:ensures/1», Elixir.Sipper.OfferAnswer.«premature_mode/2»]
      """
    )

    law(ended_duty(current),
      ensures: OfferAnswer.private_prack?(:ended, current) == true,
      proof: ~LEAN"""
      simp [«ended_duty:ensures/1», Elixir.Sipper.OfferAnswer.«private_prack?/2»]
      """
    )

    law(wrong_receipt(expected, received),
      requires: expected !== received,
      ensures: Sipper.Responder.prack_status(expected, received) == 481,
      proof: ~LEAN"""
      simp [«wrong_receipt:requires/2»,«wrong_receipt:ensures/2»,Elixir.Sipper.Responder.«prack_status/2»,Erlang.erlang.«=/=/2», Erlang.erlang.«=:=/2», Lynx.Term.true] at *
      split <;> simp_all
      """
    )

    law(expired_prack_defers_reserve(reserved),
      ensures: OfferAnswer.inline_reserve?(true, reserved) == false,
      proof: ~LEAN"""
      simp [«expired_prack_defers_reserve:ensures/1», Elixir.Sipper.OfferAnswer.«inline_reserve?/2»]
      """
    )

    law(first_confirmed_offer_has_priority(pending),
      ensures: OfferAnswer.early_eligible?(:answering, pending) == false,
      proof: ~LEAN"""
      simp [«first_confirmed_offer_has_priority:ensures/1», Elixir.Sipper.OfferAnswer.«early_eligible?/2»]
      """
    )

    law(confirmed_fork_preserved(prack),
      ensures: OfferAnswer.release_pending?(:early_only, prack) == prack,
      proof: ~LEAN"""
      simp [«confirmed_fork_preserved:ensures/1», Elixir.Sipper.OfferAnswer.«release_pending?/2»]
      """
    )

    law(visible_deferred_failure(cause),
      ensures: OfferAnswer.visible_retirement?({:cancelled, cause}) == true,
      proof: ~LEAN"""
      simp [«visible_deferred_failure:ensures/1», Elixir.Sipper.OfferAnswer.«visible_retirement?/1»]
      """
    )

    law(active_gap(deadline),
      ensures: OfferAnswer.expiry(true, deadline) == :sequence_gap,
      proof: ~LEAN"""
      simp [«active_gap:ensures/1», Elixir.Sipper.OfferAnswer.«expiry/2»]
      """
    )

    law(previous_generation(current, original),
      requires: current !== original,
      ensures: OfferAnswer.current_invite?(current, original) == false,
      proof: ~LEAN"""
      simp [«previous_generation:requires/2»,«previous_generation:ensures/2»,Elixir.Sipper.OfferAnswer.«current_invite?/2», Erlang.erlang.«=/=/2», Erlang.erlang.«=:=/2», Lynx.Term.true] at *
      split <;> simp_all
      """
    )

    law(provisional_never_owns_visible_bye(mode),
      ensures: OfferAnswer.visible_cleanup?(true, mode) == false,
      proof: ~LEAN"""
      simp [«provisional_never_owns_visible_bye:ensures/1», Elixir.Sipper.OfferAnswer.«visible_cleanup?/2»]
      """
    )

    law(pending_prack_precedes_bye(mode),
      ensures: OfferAnswer.bye_order(:waiting, mode) == :wait,
      proof: ~LEAN"""
      simp [«pending_prack_precedes_bye:ensures/1», Elixir.Sipper.OfferAnswer.«bye_order/2»]
      """
    )

    law(no_gap_for_retransmission(seq),
      ensures: OfferAnswer.gap?(seq, seq) == false,
      proof: ~LEAN"""
      simp [«no_gap_for_retransmission:ensures/1», Elixir.Sipper.OfferAnswer.«gap?/2»]
      """
    )

    law(reordered_does_not_close_gap(seq, highest),
      requires: is_integer(seq) and is_integer(highest) and seq < highest,
      ensures: OfferAnswer.remaining_gap(highest, seq) == highest,
      proof: ~LEAN"""
      simp only [«reordered_does_not_close_gap:requires/2», Lynx.Term.true,Lynx.Except.andAlso_eq_true] at requires
      cases seq <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases highest <;> simp at requires
      simp [«reordered_does_not_close_gap:ensures/2», Elixir.Sipper.OfferAnswer.«remaining_gap/2»]
      split <;> simp_all
      """
    )

    law(caught_up(seq),
      ensures: OfferAnswer.remaining_gap(seq, seq) == nil,
      proof: ~LEAN"""
      simp [«caught_up:ensures/1», Elixir.Sipper.OfferAnswer.«remaining_gap/2»]
      """
    )

    law(late_final_cannot_select(cause),
      ensures: OfferAnswer.early_mode(true, nil, {:expired, cause}) == {:cancelled, cause},
      proof: ~LEAN"""
      simp [«late_final_cannot_select:ensures/1», Elixir.Sipper.OfferAnswer.«early_mode/3»]
      """
    )

    law(unselected_final(cause, status),
      ensures: OfferAnswer.early_mode(false, cause, status) == :loser,
      proof: ~LEAN"""
      simp [«unselected_final:ensures/2», Elixir.Sipper.OfferAnswer.«early_mode/3»]
      """
    )

    law(already_answered(body, mode),
      ensures:
        OfferAnswer.prack_final({:answered, body}, mode) ==
          if(mode === :candidate, do: :select, else: :retire),
      proof: ~LEAN"""
      simp [«already_answered:ensures/2», Elixir.Sipper.OfferAnswer.«prack_final/2», Erlang.erlang.«=:=/2»]
      split <;> simp_all
      """
    )

    law(declined_never_selects(mode),
      ensures: OfferAnswer.prack_final(:declined, mode) == :retire,
      proof: ~LEAN"""
      simp [«declined_never_selects:ensures/1», Elixir.Sipper.OfferAnswer.«prack_final/2»]
      """
    )

    law(mandatory_progress(reliable),
      ensures:
        OfferAnswer.provisional(:required, reliable) ==
          if(reliable, do: :reliable, else: :incompatible),
      proof: ~LEAN"""
      simp [«mandatory_progress:ensures/1», Elixir.Sipper.OfferAnswer.«provisional/2»]
      split <;> simp_all
      """
    )

    law(disabled_progress(reliable),
      ensures:
        OfferAnswer.provisional(:disabled, reliable) ==
          if(reliable, do: :unsolicited, else: :preview),
      proof: ~LEAN"""
      simp [«disabled_progress:ensures/1», Elixir.Sipper.OfferAnswer.«provisional/2»]
      split <;> simp_all
      """
    )

    law(extension_failure(status),
      requires: status === 420 or status === 421,
      ensures: OfferAnswer.failure_kind(status, true) == :reliable_required,
      proof: ~LEAN"""
      simp [«extension_failure:requires/1», Lynx.Term.true] at requires
      simp [«extension_failure:ensures/1», Elixir.Sipper.OfferAnswer.«failure_kind/2»]
      split <;> simp_all
      """
    )

    law(first_offer(body),
      ensures:
        OfferAnswer.prack_action(:delayed, nil, body) == if(body, do: :offer, else: :missing),
      proof: ~LEAN"""
      simp [«first_offer:ensures/1», Elixir.Sipper.OfferAnswer.«prack_action/3»]
      split <;> simp_all
      """
    )

    law(first_sequence(rseq),
      requires: is_integer(rseq),
      ensures: OfferAnswer.in_order?(nil, rseq) == (rseq >= 1 and rseq <= 2_147_483_647),
      proof: ~LEAN"""
      cases rseq <;> simp [«first_sequence:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«first_sequence:ensures/1», Elixir.Sipper.OfferAnswer.«in_order?/2», Erlang.erlang.«==/2»]
      split <;> simp_all <;> split <;> simp_all
      """
    )

    law(next_only(previous, rseq),
      requires: is_integer(previous) and is_integer(rseq),
      ensures:
        OfferAnswer.in_order?(previous, rseq) == (rseq == previous + 1 and rseq <= 4_294_967_295),
      proof: ~LEAN"""
      simp only [«next_only:requires/2», Lynx.Term.true,Lynx.Except.andAlso_eq_true] at requires
      cases previous <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases rseq <;> simp at requires
      simp [«next_only:ensures/2», Elixir.Sipper.OfferAnswer.«in_order?/2», Erlang.erlang.«==/2»]
      split <;> simp_all <;> split <;> simp_all
      """
    )

    law(identity_matches(id, tag, seq),
      ensures: OfferAnswer.same_invite?(id, tag, seq, id, tag, seq),
      proof: ~LEAN"""
      simp [«identity_matches:ensures/3», Elixir.Sipper.OfferAnswer.«same_invite?/6», Erlang.erlang.«and/2», Lynx.Term.true]
      """
    )

    law(retried_survives(left, right),
      ensures:
        OfferAnswer.combine_cleanup({:bye, left, :retried}, {:bye, right, :unchallenged}) ==
          {:bye, right, :retried},
      proof: ~LEAN"""
      simp [«retried_survives:ensures/2», Elixir.Sipper.OfferAnswer.«combine_cleanup/2»]
      """
    )

    law(bad_token(tag),
      ensures: OfferAnswer.valid_tags?([{:invalid, tag}]) == false,
      proof: ~LEAN"""
      simp [«bad_token:ensures/1», Elixir.Sipper.OfferAnswer.«valid_tags?/1»]
      """
    )

    law(ambiguous_tags(first, second, rest),
      ensures: OfferAnswer.valid_tags?([first, second | rest]) == false,
      proof: ~LEAN"""
      simp [«ambiguous_tags:ensures/3», Elixir.Sipper.OfferAnswer.«valid_tags?/1»]
      """
    )

    law(retried_success(auth),
      ensures:
        OfferAnswer.bye_result(200, auth) == {:bye, :confirmed, auth} and
          OfferAnswer.bye_result(481, auth) == {:bye, :gone, auth},
      proof: ~LEAN"""
      simp [«retried_success:ensures/1», Elixir.Sipper.OfferAnswer.«bye_result/2», Lynx.Term.true]
      """
    )

    law(reliable_target(old, new),
      ensures: OfferAnswer.early_target(true, old, new) == new,
      proof: ~LEAN"""
      simp [«reliable_target:ensures/2», Elixir.Sipper.OfferAnswer.«early_target/3»]
      """
    )

    law(early_route_set_stable(first, later),
      ensures: OfferAnswer.early_route({:known, first}, later) == first,
      proof: ~LEAN"""
      simp [«early_route_set_stable:ensures/2», Elixir.Sipper.OfferAnswer.«early_route/2»]
      """
    )

    law(unconfirmed_before_remote_bye(error),
      ensures:
        OfferAnswer.combine_cleanup({:unconfirmed, error}, :remote_bye) == {:unconfirmed, error},
      proof: ~LEAN"""
      simp [«unconfirmed_before_remote_bye:ensures/1», Elixir.Sipper.OfferAnswer.«combine_cleanup/2»]
      """
    )

    law(unconfirmed_before_success(error, auth),
      ensures:
        OfferAnswer.combine_cleanup({:unconfirmed, error}, {:bye, :confirmed, auth}) ==
          {:unconfirmed, error},
      proof: ~LEAN"""
      simp [«unconfirmed_before_success:ensures/2», Elixir.Sipper.OfferAnswer.«combine_cleanup/2»]
      """
    )

    law(failed_cleanup_persists(error, next),
      ensures: OfferAnswer.combine_cleanup({:failed, error}, next) == {:failed, error},
      proof: ~LEAN"""
      simp [«failed_cleanup_persists:ensures/2», Elixir.Sipper.OfferAnswer.«combine_cleanup/2»]
      """
    )

    law(retired_prack(phase, selected, leg),
      ensures: OfferAnswer.prack_failure(phase, selected, leg, true) == :ignore,
      proof: ~LEAN"""
      simp [«retired_prack:ensures/3», Elixir.Sipper.OfferAnswer.«prack_failure/4»]
      """
    )

    law(reject_foreign_tag(id, tag, seq, left, right),
      requires: left != right,
      ensures:
        not OfferAnswer.same_prack?(
          OfferAnswer.same_invite?(id, tag, seq, id, tag, seq),
          left,
          right
        ),
      proof: ~LEAN"""
      simp [«reject_foreign_tag:requires/5»,«reject_foreign_tag:ensures/5», Elixir.Sipper.OfferAnswer.«same_prack?/3», Elixir.Sipper.OfferAnswer.«same_invite?/6»,Erlang.erlang.«and/2», Erlang.erlang.«==/2», Erlang.erlang.«not/1», Erlang.erlang.«/=/2», Lynx.Term.true,Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(failed_selected(leg),
      ensures: OfferAnswer.prack_failure(:confirmed, leg, leg, false) == :bye,
      proof: ~LEAN"""
      simp [«failed_selected:ensures/1», Elixir.Sipper.OfferAnswer.«prack_failure/4»]
      """
    )

    law(during_termination(selected, leg),
      ensures: OfferAnswer.prack_failure(:ending, selected, leg, false) == :ignore,
      proof: ~LEAN"""
      simp [«during_termination:ensures/2», Elixir.Sipper.OfferAnswer.«prack_failure/4»]
      """
    )

    law(unusable_fork(other),
      ensures: OfferAnswer.selection(:missing, other) == if(other, do: :private, else: :fail),
      proof: ~LEAN"""
      simp [«unusable_fork:ensures/1», Elixir.Sipper.OfferAnswer.«selection/2»]
      split <;> simp_all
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
