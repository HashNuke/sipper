defmodule Sipper.Laws.OfferAnswerTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.OfferAnswer

  laws "re-INVITE session and target commitment" do
    law(wait_for_ack(phase),
      ensures: OfferAnswer.awaiting_ack?(phase, true) == true,
      proof: ~LEAN"""
      simp [«wait_for_ack:ensures/1», Elixir.Sipper.OfferAnswer.«awaiting_ack?/2»]
      """
    )

    law(unchanged_generation(target, generation),
      ensures: OfferAnswer.target_generation(target, target, generation) == generation,
      proof: ~LEAN"""
      simp [«unchanged_generation:ensures/2», Elixir.Sipper.OfferAnswer.«target_generation/3»]
      """
    )

    law(stable_response(final, later),
      ensures: OfferAnswer.response_choice({:sent, final}, later) == final,
      proof: ~LEAN"""
      simp [«stable_response:ensures/2», Elixir.Sipper.OfferAnswer.«response_choice/2»]
      """
    )

    law(ambiguous_target(old, candidate),
      ensures: OfferAnswer.refresh_target(old, candidate, false) == old,
      proof: ~LEAN"""
      simp [«ambiguous_target:ensures/2», Elixir.Sipper.OfferAnswer.«refresh_target/3»]
      """
    )

    law(outgoing_collision(body),
      ensures: OfferAnswer.incoming(:outgoing, body) == 491,
      proof: ~LEAN"""
      simp [«outgoing_collision:ensures/1», Elixir.Sipper.OfferAnswer.«incoming/2»]
      """
    )

    law(incoming_collision(body),
      ensures: OfferAnswer.incoming(:incoming, body) == 500,
      proof: ~LEAN"""
      simp [«incoming_collision:ensures/1», Elixir.Sipper.OfferAnswer.«incoming/2»]
      """
    )

    law(glare_window(now, deadline),
      requires: is_integer(now) and is_integer(deadline),
      ensures: OfferAnswer.glare_wait?(now, deadline) == now < deadline,
      proof: ~LEAN"""
      cases now <;> simp [«glare_window:requires/2», Erlang.erlang.«is_integer/1», Lynx.Except.andAlso, Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp at requires
      simp [«glare_window:ensures/2», Elixir.Sipper.OfferAnswer.«glare_wait?/2»]
      """
    )

    law(retain_dialog_routes(routes, replacement),
      ensures: OfferAnswer.ack_routes(true, routes, replacement) == routes,
      proof: ~LEAN"""
      simp [«retain_dialog_routes:ensures/2», Elixir.Sipper.OfferAnswer.«ack_routes/3»]
      """
    )

    law(rejected_change(old, offered, target, contact),
      ensures: OfferAnswer.change(:rejected, old, offered, target, contact) == {old, target},
      proof: ~LEAN"""
      simp [«rejected_change:ensures/4», Elixir.Sipper.OfferAnswer.«change/5»]
      """
    )

    law(unanswered_success(old, offered, target, contact),
      ensures: OfferAnswer.change(:missing, old, offered, target, contact) == {old, contact},
      proof: ~LEAN"""
      simp [«unanswered_success:ensures/4», Elixir.Sipper.OfferAnswer.«change/5»]
      """
    )

    law(answered_success(old, offered, target, contact),
      ensures: OfferAnswer.change(:answered, old, offered, target, contact) == {offered, contact},
      proof: ~LEAN"""
      simp [«answered_success:ensures/4», Elixir.Sipper.OfferAnswer.«change/5»]
      """
    )
  end

  laws "offer answer exchange matching" do
    law(keep_mismatch(changed),
      ensures: OfferAnswer.copy_mismatch?(true, changed) == true,
      proof: ~LEAN"""
      simp [«keep_mismatch:ensures/1», Elixir.Sipper.OfferAnswer.«copy_mismatch?/2»]
      """
    )

    law(record_difference(prior),
      ensures: OfferAnswer.copy_mismatch?(prior, true) == true,
      proof: ~LEAN"""
      simp [«record_difference:ensures/1», Elixir.Sipper.OfferAnswer.«copy_mismatch?/2»]
      split <;> simp_all
      """
    )

    # Client.start_dial/5 sets a local pending offer under the INVITE
    # reference. Provisional answers only update the separate early map.
    law(same_local_exchange_applies(id, agreed, pending, answer),
      ensures:
        OfferAnswer.decide_answer(id, id, true, agreed, pending, answer) ==
          {:apply, answer, pending, agreed},
      proof: ~LEAN"""
      simp [«same_local_exchange_applies:ensures/4»,
        Elixir.Sipper.OfferAnswer.«decide_answer/6»,
        Elixir.Sipper.OfferAnswer.«matching_exchange?/2»,
        Erlang.erlang.«==/2», Lynx.Term.true]
      """
    )

    # Input domain: any two distinct binary exchange identifiers. Expected
    # result: an answer carrying another exchange identity cannot be treated as
    # the answer for the outstanding offer.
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

    law(
      unrelated_answer_preserves_pending_state(
        pending_id,
        answer_id,
        applies?,
        agreed,
        pending,
        answer
      ),
      requires: pending_id != answer_id,
      ensures:
        OfferAnswer.decide_answer(
          pending_id,
          answer_id,
          applies?,
          agreed,
          pending,
          answer
        ) == {:unrelated, pending, agreed},
      proof: ~LEAN"""
      simp only [«unrelated_answer_preserves_pending_state:requires/6»,
        Lynx.Term.true] at requires
      simp only [«unrelated_answer_preserves_pending_state:ensures/6»,
        Elixir.Sipper.OfferAnswer.«decide_answer/6»,
        Elixir.Sipper.OfferAnswer.«matching_exchange?/2»]
      simp only [Erlang.erlang.«/=/2», Erlang.erlang.«==/2»] at *
      by_cases heq : Lynx.Term.compare (pending_id.fuel answer_id) pending_id answer_id = Ordering.eq <;>
        simp [heq] at *
      """
    )
  end
end
