defmodule Sipper.Laws.ManagedByeTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallFlow

  # RFC 3261 §§13.2.2.4, 17.1.2.2. The two cleanup arguments are opaque
  # to this selection. Production supplies a typed error and a disposition.
  laws "managed BYE disposition" do
    law(transport_loss_is_unconfirmed(error),
      ensures: CallFlow.transport_cleanup(:bye, error) == {:unconfirmed, error},
      proof: ~LEAN"""
      simp [«transport_loss_is_unconfirmed:ensures/1», Elixir.Sipper.CallFlow.«transport_cleanup/2»]
      """
    )

    law(refusal_is_private_failure(status),
      requires: is_integer(status) and status >= 300 and status < 481,
      ensures: CallFlow.private_bye_failure?(status),
      proof: ~LEAN"""
      simp only [«refusal_is_private_failure:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases status <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«refusal_is_private_failure:ensures/1», Elixir.Sipper.CallFlow.«private_bye_failure?/1»]
      split <;> first | omega | simp_all
      """
    )

    law(retry_retains_cause(cause),
      ensures: CallFlow.retry_cause({:cancelled, cause}) == cause,
      proof: ~LEAN"""
      simp [«retry_retains_cause:ensures/1», Elixir.Sipper.CallFlow.«retry_cause/1»]
      """
    )

    law(retry_uses_chosen_decline(mime, bytes),
      ensures: CallFlow.decline_options({mime, bytes}) == [content_type: mime, body: bytes],
      proof: ~LEAN"""
      simp [«retry_uses_chosen_decline:ensures/2», Elixir.Sipper.CallFlow.«decline_options/1»]
      """
    )

    law(rejected_method_bypasses_sequence(previous),
      ensures: Sipper.Endpoint.sequence_state("INFO", previous) == :dispatch,
      proof: ~LEAN"""
      simp [«rejected_method_bypasses_sequence:ensures/1», Elixir.Sipper.Endpoint.«sequence_state/2»]
      """
    )

    law(invite_sequence(previous),
      ensures: Sipper.Endpoint.sequence_state("INVITE", previous) == {:check, previous},
      proof: ~LEAN"""
      simp [«invite_sequence:ensures/1», Elixir.Sipper.Endpoint.«sequence_state/2»]
      """
    )

    law(retire_own_early(branch),
      ensures: Sipper.Endpoint.retire_early?(branch, branch, false),
      proof: ~LEAN"""
      simp [«retire_own_early:ensures/1», Elixir.Sipper.Endpoint.«retire_early?/3»]
      """
    )

    law(preserve_live_dialog(branch, owner),
      ensures: Sipper.Endpoint.retire_early?(branch, owner, true) == false,
      proof: ~LEAN"""
      simp [«preserve_live_dialog:ensures/2», Elixir.Sipper.Endpoint.«retire_early?/3»]
      """
    )

    law(rejected_method_preserves_sequence(previous, incoming),
      ensures: Sipper.Endpoint.remote_cseq(false, previous, incoming) == previous,
      proof: ~LEAN"""
      simp [«rejected_method_preserves_sequence:ensures/2», Elixir.Sipper.Endpoint.«remote_cseq/3»]
      """
    )

    law(reject_stale_request(previous, incoming),
      requires: is_integer(previous) and is_integer(incoming),
      ensures: Sipper.Endpoint.stale_request?(previous, incoming) == incoming < previous,
      proof: ~LEAN"""
      simp only [«reject_stale_request:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases previous <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«reject_stale_request:ensures/2», Elixir.Sipper.Endpoint.«stale_request?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      """
    )

    law(unknown_dialog(sequence),
      ensures: Sipper.Endpoint.bye_status(false, sequence) == 481,
      proof: ~LEAN"""
      simp [«unknown_dialog:ensures/1», Elixir.Sipper.Endpoint.«bye_status/2»]
      """
    )

    law(valid_bye(number),
      requires: is_integer(number) and number >= 0 and number < 2_147_483_648,
      ensures: Sipper.Endpoint.bye_status(true, {number, "BYE"}) == 200,
      proof: ~LEAN"""
      simp only [«valid_bye:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases number <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«valid_bye:ensures/1», Elixir.Sipper.Endpoint.«bye_status/2»]
      split <;> first | omega | simp_all
      """
    )

    law(retry_before_deadline(now, deadline),
      requires: is_integer(now) and is_integer(deadline),
      ensures: CallFlow.retry_ack?(now, deadline) == now < deadline,
      proof: ~LEAN"""
      simp [«retry_before_deadline:ensures/2», Elixir.Sipper.CallFlow.«retry_ack?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      """
    )

    law(keep_cancelled_cause(cause, error),
      ensures: CallFlow.failure_cause({:cancelled, cause}, error) == cause,
      proof: ~LEAN"""
      simp [«keep_cancelled_cause:ensures/2», Elixir.Sipper.CallFlow.«failure_cause/2»]
      """
    )

    law(answer_failure_is_terminal(error),
      ensures: CallFlow.failure_cause(:candidate, error) == {:failed, error},
      proof: ~LEAN"""
      simp [«answer_failure_is_terminal:ensures/1», Elixir.Sipper.CallFlow.«failure_cause/2»]
      """
    )

    law(reserve_requires_fit(fits),
      requires: is_boolean(fits),
      ensures: CallFlow.reserve_action(false, fits) == if(fits, do: :reserve, else: :too_large),
      proof: ~LEAN"""
      simp only [«reserve_requires_fit:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«reserve_requires_fit:ensures/1»,
        Elixir.Sipper.CallFlow.«reserve_action/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(late_answer_failure(error),
      ensures: CallFlow.retain_ack(:ok, {:error, error}) == {:error, error},
      proof: ~LEAN"""
      simp [«late_answer_failure:ensures/1», Elixir.Sipper.CallFlow.«retain_ack/2»]
      """
    )

    law(first_failure_survives(error, later),
      ensures: CallFlow.retain_ack({:error, error}, later) == {:error, error},
      proof: ~LEAN"""
      simp [«first_failure_survives:ensures/2», Elixir.Sipper.CallFlow.«retain_ack/2»]
      """
    )

    law(preserve_reserve(mime, bytes),
      ensures: CallFlow.decline_body({{mime, bytes}, true}) == {mime, bytes},
      proof: ~LEAN"""
      simp [«preserve_reserve:ensures/2», Elixir.Sipper.CallFlow.«decline_body/1»]
      """
    )

    law(provisional_keeps_bye(status),
      requires: is_integer(status) and status >= 100 and status < 200,
      ensures: not CallFlow.bye_final?(status),
      proof: ~LEAN"""
      simp only [«provisional_keeps_bye:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases status <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«provisional_keeps_bye:ensures/1», Elixir.Sipper.CallFlow.«bye_final?/1»]
      split <;> first | omega | simp [Erlang.erlang.«not/1»]
      """
    )

    law(final_resolves_bye(status),
      requires: is_integer(status) and status >= 200 and status <= 699,
      ensures: CallFlow.bye_final?(status),
      proof: ~LEAN"""
      simp only [«final_resolves_bye:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases status <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«final_resolves_bye:ensures/1», Elixir.Sipper.CallFlow.«bye_final?/1»]
      exact requires.1
      """
    )

    law(failed_ack_survives_teardown(error, disposition),
      ensures: CallFlow.cleanup_result({:error, error}, disposition) == {:unconfirmed, error},
      proof: ~LEAN"""
      simp [«failed_ack_survives_teardown:ensures/2», Elixir.Sipper.CallFlow.«cleanup_result/2»]
      """
    )

    law(ordinary_teardown(disposition),
      ensures: CallFlow.cleanup_result(:ok, disposition) == disposition,
      proof: ~LEAN"""
      simp [«ordinary_teardown:ensures/1», Elixir.Sipper.CallFlow.«cleanup_result/2»]
      """
    )
  end
end
