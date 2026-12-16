defmodule Sipper.Laws.RegistrationPolicyTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.RegistrationPolicy

  # The registrar grants positive whole seconds. A 90 percent refresh
  # leaves 100 ms per granted second, regardless of the requested lifetime.
  laws "automatic registration schedule" do
    law(ten_percent_margin(grant),
      requires: is_integer(grant) and grant > 0,
      ensures: RegistrationPolicy.refresh_margin_ms(grant, 90) == grant * 100,
      proof: ~LEAN"""
      cases grant <;> simp [«ten_percent_margin:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false, Lynx.Except.andAlso] at requires
      simp [«ten_percent_margin:ensures/1», Elixir.Sipper.RegistrationPolicy.«refresh_margin_ms/2»]
      """
    )

    law(direct_keepalive(secure, direct),
      requires: is_boolean(secure) and is_boolean(direct),
      ensures: RegistrationPolicy.crlf_allowed?(secure, direct, 180) == (secure and direct),
      proof: ~LEAN"""
      simp only [«direct_keepalive:requires/2», Erlang.erlang.«is_boolean/1»] at requires
      repeat' first | split at requires | contradiction
      all_goals simp_all [«direct_keepalive:ensures/2», Elixir.Sipper.RegistrationPolicy.«crlf_allowed?/3»,
        Elixir.Sipper.RegistrationPolicy.«valid_expiry?/1», Erlang.erlang.«==/2»]
      """
    )
  end

  laws "registration admission" do
    law(lost_stream_only_allows_removal(stopped, removal),
      requires: is_boolean(stopped) and is_boolean(removal),
      ensures: RegistrationPolicy.write?(stopped, removal, true, true) == removal,
      proof: ~LEAN"""
      simp only [«lost_stream_only_allows_removal:requires/2», Erlang.erlang.«is_boolean/1»] at requires
      repeat' first | split at requires | contradiction
      all_goals simp_all [«lost_stream_only_allows_removal:ensures/2», Elixir.Sipper.RegistrationPolicy.«write?/4»,
        Elixir.Sipper.RegistrationPolicy.«write?/3», Erlang.erlang.«==/2»]
      """
    )

    law(cutoff_blocks_writes(stopped, removal),
      requires: is_boolean(stopped) and is_boolean(removal),
      ensures: RegistrationPolicy.write?(stopped, removal, false) == false,
      proof: ~LEAN"""
      simp [«cutoff_blocks_writes:ensures/2», Elixir.Sipper.RegistrationPolicy.«write?/3»]
      """
    )

    law(proceeding_retransmit(live),
      requires: is_boolean(live),
      ensures: RegistrationPolicy.transmit?(true, :retransmit, live) == live,
      proof: ~LEAN"""
      simp [«proceeding_retransmit:ensures/1», Elixir.Sipper.RegistrationPolicy.«transmit?/3»]
      """
    )

    law(uncertain_evidence(expired),
      requires: is_boolean(expired),
      ensures: RegistrationPolicy.uncertain(expired) == if(expired, do: :cleanup, else: :reject),
      proof: ~LEAN"""
      simp only [«uncertain_evidence:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«uncertain_evidence:ensures/1», Elixir.Sipper.RegistrationPolicy.«uncertain/1», Lynx.Term.true,Lynx.Term.false]
      """
    )

    law(expired_generation(replacement_live),
      requires: is_boolean(replacement_live),
      ensures: RegistrationPolicy.activation(:expired, replacement_live) == :cleanup,
      proof: ~LEAN"""
      simp [«expired_generation:ensures/1», Elixir.Sipper.RegistrationPolicy.«activation/2»]
      """
    )

    law(expired_replacement(now),
      requires: is_integer(now),
      ensures: RegistrationPolicy.activation(:live, RegistrationPolicy.live?(now, now)) == :lose,
      proof: ~LEAN"""
      cases now <;> simp [«expired_replacement:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true,Lynx.Term.false] at requires
      simp [«expired_replacement:ensures/1», Elixir.Sipper.RegistrationPolicy.«live?/2», Elixir.Sipper.RegistrationPolicy.«activation/2»]
      """
    )

    law(possible_grant_requires_cleanup(pending),
      requires: is_boolean(pending),
      ensures: RegistrationPolicy.cleanup?(pending, true) == true,
      proof: ~LEAN"""
      simp [«possible_grant_requires_cleanup:ensures/1», Elixir.Sipper.RegistrationPolicy.«cleanup?/2»]
      """
    )

    law(no_new_signature_after_retirement(live),
      requires: is_boolean(live),
      ensures: RegistrationPolicy.sign?(true, false, live) == false,
      proof: ~LEAN"""
      simp [«no_new_signature_after_retirement:ensures/1», Elixir.Sipper.RegistrationPolicy.«sign?/3»]
      """
    )

    law(no_registration_downgrade(advertised),
      requires: is_boolean(advertised),
      ensures: RegistrationPolicy.profile(true, false, advertised) == :secure_route_required,
      proof: ~LEAN"""
      simp [«no_registration_downgrade:ensures/1», Elixir.Sipper.RegistrationPolicy.«profile/3»]
      """
    )

    law(positive_counterpart(seconds),
      requires: is_integer(seconds) and seconds > 0,
      ensures: RegistrationPolicy.conflict?(0, true, seconds) == true,
      proof: ~LEAN"""
      cases seconds <;> simp [«positive_counterpart:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true,Lynx.Term.false,Lynx.Except.andAlso] at requires
      simp [«positive_counterpart:ensures/1», Elixir.Sipper.RegistrationPolicy.«conflict?/3»]
      all_goals split <;> simp_all <;> omega
      """
    )

    law(withdrawn_dial(alive, allowed),
      requires: is_boolean(alive) and is_boolean(allowed),
      ensures: RegistrationPolicy.resume?(false, alive, allowed) == false,
      proof: ~LEAN"""
      simp [«withdrawn_dial:ensures/2», Elixir.Sipper.RegistrationPolicy.«resume?/3»]
      """
    )

    law(first_failure(pending),
      requires: is_integer(pending),
      ensures:
        RegistrationPolicy.failure(false, pending > 0) == if(pending > 0, do: :wait, else: :end),
      proof: ~LEAN"""
      cases pending <;> simp [«first_failure:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«first_failure:ensures/1», Elixir.Sipper.RegistrationPolicy.«failure/2», Lynx.Term.true, Lynx.Term.false]
      rename_i n
      by_cases h : 0 < n <;> simp [h]
      """
    )

    law(provisional(status),
      requires: is_integer(status) and status >= 100 and status < 200,
      ensures: RegistrationPolicy.provisional?(status),
      proof: ~LEAN"""
      cases status <;> simp [«provisional:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false, Lynx.Except.andAlso] at requires
      simp [«provisional:ensures/1», Elixir.Sipper.RegistrationPolicy.«provisional?/1», Lynx.Term.true, Lynx.Term.false]
      split at requires <;> simp_all
      """
    )

    law(valid_expiry(seconds),
      requires: is_integer(seconds),
      ensures:
        RegistrationPolicy.valid_expiry?(seconds) == (seconds > 0 and seconds <= 4_294_967_295),
      proof: ~LEAN"""
      cases seconds <;> simp [«valid_expiry:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«valid_expiry:ensures/1», Elixir.Sipper.RegistrationPolicy.«valid_expiry?/1», Erlang.erlang.«is_integer/1», Lynx.Except.andAlso, Lynx.Term.true, Lynx.Term.false]
      all_goals split <;> simp_all [Erlang.erlang.«==/2»]
      """
    )
  end

  # Input domain: any non-negative Min-Expires value. Expected result: a
  # removal request (expiry 0) is never retried as a positive registration.
  laws "registration retry policy" do
    law(stale_generation(live, pending),
      ensures: RegistrationPolicy.renew?(false, live, pending) == false,
      proof: ~LEAN"""
      simp [«stale_generation:ensures/2», Elixir.Sipper.RegistrationPolicy.«renew?/3»]
      """
    )

    law(expired_grant(now),
      requires: is_integer(now),
      ensures: RegistrationPolicy.live?(now, now) == false,
      proof: ~LEAN"""
      cases now <;> simp [«expired_grant:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true,Lynx.Term.false] at requires
      simp [«expired_grant:ensures/1», Elixir.Sipper.RegistrationPolicy.«live?/2»]
      """
    )

    law(capped_backoff(count),
      requires: is_integer(count) and count >= 5,
      ensures: RegistrationPolicy.backoff(count) == 16,
      proof: ~LEAN"""
      cases count <;> simp [«capped_backoff:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true,Lynx.Term.false,Lynx.Except.andAlso] at requires
      simp [«capped_backoff:ensures/1», Elixir.Sipper.RegistrationPolicy.«backoff/1»]
      all_goals split <;> simp_all <;> omega
      """
    )

    law(wait_before_removal(possible),
      ensures: RegistrationPolicy.retirement(true, possible) == :wait,
      proof: ~LEAN"""
      simp [«wait_before_removal:ensures/1», Elixir.Sipper.RegistrationPolicy.«retirement/2»]
      """
    )

    law(retry_cap(current, minimum),
      ensures: RegistrationPolicy.retry(current, minimum, 2) == :error,
      proof: ~LEAN"""
      simp [«retry_cap:ensures/2», Elixir.Sipper.RegistrationPolicy.«retry/3»]
      """
    )

    law(removal_is_never_retried(min_expires),
      requires: is_integer(min_expires) and min_expires >= 0,
      ensures: RegistrationPolicy.next_expiry(0, min_expires, 0) == :error,
      proof: ~LEAN"""
      simp [«removal_is_never_retried:ensures/1»,
        Elixir.Sipper.RegistrationPolicy.«next_expiry/3»]
      """
    )
  end
end
