defmodule Sipper.Laws.ReferralTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.Referral

  # RFC 3515 §§2.4.5–7. Only a terminated notification with
  # successful sipfrag can complete an accepted action.
  laws "REFER evidence" do
    law(reserve_terminal_slot(full),
      requires: is_boolean(full),
      ensures: Sipper.Notifier.capacity?(true, full) == true,
      proof: ~LEAN"""
      simp [«reserve_terminal_slot:ensures/1», Elixir.Sipper.Notifier.«capacity?/2», Erlang.erlang.«==/2»]
      """
    )

    law(expired_grant(seconds),
      requires: is_integer(seconds) and seconds == 0,
      ensures: Sipper.Notifier.terminate?(seconds) == true,
      proof: ~LEAN"""
      simp [«expired_grant:requires/1», Erlang.erlang.«is_integer/1», Erlang.erlang.«==/2»] at requires
      cases seconds <;> simp_all [«expired_grant:ensures/1», Elixir.Sipper.Notifier.«terminate?/1», Erlang.erlang.«==/2»]
      """
    )

    law(missing_dialog_removes(status),
      requires: is_integer(status) and status == 481,
      ensures: Sipper.Notifier.fatal?(status) == true,
      proof: ~LEAN"""
      simp [«missing_dialog_removes:requires/1», Erlang.erlang.«is_integer/1», Erlang.erlang.«==/2»] at requires
      cases status <;> simp_all [«missing_dialog_removes:ensures/1», Elixir.Sipper.Notifier.«fatal?/1», Erlang.erlang.«==/2»]
      """
    )

    law(bound_expiry(previous, proposed),
      requires: is_integer(previous) and is_integer(proposed),
      ensures:
        Referral.expiry(previous, proposed) ==
          if(previous < proposed, do: previous, else: proposed),
      proof: ~LEAN"""
      simp [«bound_expiry:requires/2», Erlang.erlang.«is_integer/1»] at requires
      cases previous <;> cases proposed <;> simp_all [«bound_expiry:ensures/2», Elixir.Sipper.Referral.«expiry/2», Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      rename_i a b
      cases compare a b <;> simp
      """
    )

    law(require_authority(matched, trusted),
      requires: is_boolean(matched) and is_boolean(trusted),
      ensures: Referral.authorized?(matched, trusted) == (matched and trusted),
      proof: ~LEAN"""
      simp only [«require_authority:requires/2», Erlang.erlang.«is_boolean/1»] at requires
      repeat' first | split at requires | contradiction
      all_goals simp_all [«require_authority:ensures/2», Elixir.Sipper.Referral.«authorized?/2»,
        Erlang.erlang.«==/2»]
      """
    )

    law(hold_before_acceptance(event),
      ensures: Referral.release(false, event) == [],
      proof: ~LEAN"""
      simp [«hold_before_acceptance:ensures/1», Elixir.Sipper.Referral.«release/2»]
      """
    )

    law(preserve_order(events),
      ensures: Referral.release(true, events) === events,
      proof: ~LEAN"""
      simp [«preserve_order:ensures/1», Elixir.Sipper.Referral.«release/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(acceptance_alone(status),
      requires: status == 200 or status == 202,
      ensures: Referral.outcome(:accepted, status) == :accepted,
      proof: ~LEAN"""
      simp [«acceptance_alone:ensures/1», Elixir.Sipper.Referral.«outcome/2»]
      """
    )

    law(terminal_success(status),
      requires: is_integer(status) and status >= 100 and status <= 699,
      ensures:
        Referral.outcome(:terminated, status) == :succeeded == (status >= 200 and status < 300),
      proof: ~LEAN"""
      simp [«terminal_success:requires/1», Erlang.erlang.«is_integer/1»] at requires
      cases status <;> simp_all [«terminal_success:ensures/1», Elixir.Sipper.Referral.«outcome/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«>=/2», Erlang.erlang.«</2»]
      rename_i n
      cases compare n 200 <;> cases compare n 300 <;> simp
      """
    )
  end
end
