defmodule Sipper.Laws.ManagedRetirementTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.{Account, CallFlow}

  # Remaining time is signed milliseconds. The account tracks local call
  # references until each worker retires after all its wire obligations.
  laws "account drain follows monitored retirement" do
    law(retry_retirement(complete, private_clean),
      ensures: Account.retention_clean?(true, complete, private_clean) == complete,
      proof: ~LEAN"""
      simp [«retry_retirement:ensures/2», Elixir.Sipper.Account.«retention_clean?/3»]
      """
    )

    law(retain_private_failure(ref, previous),
      ensures: Account.retain_failure(false, ref, previous) == [ref | previous],
      proof: ~LEAN"""
      simp [«retain_private_failure:ensures/2», Elixir.Sipper.Account.«retain_failure/3»]
      """
    )

    law(recovery_requires_same_leg(a, b),
      ensures: CallFlow.recovered_ack?(a, b) == (a == b),
      proof: ~LEAN"""
      simp [«recovery_requires_same_leg:ensures/2», Elixir.Sipper.CallFlow.«recovered_ack?/2», Erlang.erlang.«==/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(recovered_without_selection(done),
      ensures: CallFlow.private_recovery?(nil, done) == done,
      proof: ~LEAN"""
      simp [«recovered_without_selection:ensures/1», Elixir.Sipper.CallFlow.«private_recovery?/2», Elixir.Sipper.SecureRoute.«recovered?/2»]
      """
    )

    law(prack_is_not_ack(pending),
      requires: is_boolean(pending),
      ensures: CallFlow.answer_method(pending) == if(pending, do: :prack, else: :ack),
      proof: ~LEAN"""
      simp only [«prack_is_not_ack:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;>
        simp_all [«prack_is_not_ack:ensures/1», Elixir.Sipper.CallFlow.«answer_method/1», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(open_window_needs_endpoint(pending),
      ensures: CallFlow.ack_lost?(:open, pending),
      proof: ~LEAN"""
      simp [«open_window_needs_endpoint:ensures/1», Elixir.Sipper.CallFlow.«ack_lost?/2»]
      """
    )

    law(answer_needs_endpoint(window),
      ensures: CallFlow.ack_lost?(window, true),
      proof: ~LEAN"""
      simp [«answer_needs_endpoint:ensures/1», Elixir.Sipper.CallFlow.«ack_lost?/2»]
      split <;> simp_all
      """
    )

    law(unconfirmed_cleanup(error),
      ensures: Account.cleanup_complete?({:unconfirmed, error}, nil) == false,
      proof: ~LEAN"""
      simp [«unconfirmed_cleanup:ensures/1», Elixir.Sipper.Account.«cleanup_complete?/2»]
      """
    )

    law(confirmed_bye(auth),
      ensures: Account.cleanup_complete?({:bye, :confirmed, auth}, nil),
      proof: ~LEAN"""
      simp [«confirmed_bye:ensures/1», Elixir.Sipper.Account.«cleanup_complete?/2»]
      """
    )

    law(worker_loss_is_incomplete(cleanup),
      ensures: Account.retired_cleanly?(false, cleanup, nil) == false,
      proof: ~LEAN"""
      simp [«worker_loss_is_incomplete:ensures/1», Elixir.Sipper.Account.«retired_cleanly?/3»]
      """
    )

    law(recovered_cleanup(error),
      ensures: Account.drain_cleanup({:unconfirmed, error}, true) == :recovered,
      proof: ~LEAN"""
      simp [«recovered_cleanup:ensures/1», Elixir.Sipper.Account.«drain_cleanup/2»]
      """
    )

    law(unrecovered_cleanup(cleanup),
      ensures: Account.drain_cleanup(cleanup, false) == cleanup,
      proof: ~LEAN"""
      simp [«unrecovered_cleanup:ensures/1», Elixir.Sipper.Account.«drain_cleanup/2»]
      """
    )

    law(failed_cleanup(error),
      ensures: Account.cleanup_complete?({:failed, error}, nil) == false,
      proof: ~LEAN"""
      simp [«failed_cleanup:ensures/1», Elixir.Sipper.Account.«cleanup_complete?/2»]
      """
    )

    law(private_failure(disposition, kind),
      ensures: Account.cleanup_complete?(disposition, {:error, kind}) == false,
      proof: ~LEAN"""
      simp [«private_failure:ensures/2», Elixir.Sipper.Account.«cleanup_complete?/2»]
      """
    )

    law(no_outstanding_calls(ms),
      ensures: Account.drain_action([], ms) == :done,
      proof: ~LEAN"""
      simp [«no_outstanding_calls:ensures/1», Elixir.Sipper.Account.«drain_action/2»]
      """
    )

    law(wait_for_retirement(ref, ms),
      requires: is_integer(ms) and ms > 0,
      ensures: Account.drain_action([ref], ms) == :wait,
      proof: ~LEAN"""
      simp only [«wait_for_retirement:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases ms <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«wait_for_retirement:ensures/2», Elixir.Sipper.Account.«drain_action/2»]
      split <;> first | omega | simp_all
      """
    )

    law(expiry_retains_both_references(first, second, ms),
      requires: is_integer(ms) and ms <= 0,
      ensures: Account.drain_action([first, second], ms) == {:expired, [first, second]},
      proof: ~LEAN"""
      simp only [«expiry_retains_both_references:requires/3», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases ms <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«expiry_retains_both_references:ensures/3», Elixir.Sipper.Account.«drain_action/2»]
      split <;> first | omega | simp_all
      """
    )
  end

  # RFC 6026 §7.2. The endpoint owns the actual Timer M. Once the call
  # has visibly ended, both M and private BYE transactions constrain exit.
  laws "managed call retirement" do
    law(keep_during_acceptance(phase, private_bye),
      ensures: CallFlow.retirement_action(phase, :open, private_bye) == :keep,
      proof: ~LEAN"""
      simp [«keep_during_acceptance:ensures/2», Elixir.Sipper.CallFlow.«retirement_action/3»]
      """
    )

    law(keep_outstanding_bye(phase, window),
      ensures: CallFlow.retirement_action(phase, window, true) == :keep,
      proof: ~LEAN"""
      simp [«keep_outstanding_bye:ensures/2», Elixir.Sipper.CallFlow.«retirement_action/3»]
      """
    )

    law(keep_live_dialog(window, private_bye),
      ensures: CallFlow.retirement_action(:confirmed, window, private_bye) == :keep,
      proof: ~LEAN"""
      simp [«keep_live_dialog:ensures/2», Elixir.Sipper.CallFlow.«retirement_action/3»]
      """
    )
  end

  test "an ended flow with both obligations cleared retires" do
    assert CallFlow.retirement_action(:ended, :closed, false) == :retire
  end
end
