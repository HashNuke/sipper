defmodule Sipper.Laws.SessionTimerTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  laws "RFC 4028 session interval" do
    law(no_peer_grant(token),
      ensures: Sipper.SessionTimer.wait_for_peer?(nil, token) == false,
      proof: ~LEAN"""
      simp [«no_peer_grant:ensures/1», Elixir.Sipper.SessionTimer.«wait_for_peer?/2»]
      """
    )

    law(grant_applied(token),
      ensures: Sipper.SessionTimer.pending_grant?(token, token) == false,
      proof: ~LEAN"""
      simp [«grant_applied:ensures/1», Elixir.Sipper.SessionTimer.«pending_grant?/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(single_glare_retry(room),
      ensures: Sipper.SessionTimer.retry_glare?(true, room) == false,
      proof: ~LEAN"""
      simp [«single_glare_retry:ensures/1», Elixir.Sipper.SessionTimer.«retry_glare?/2»]
      """
    )

    law(selected_progress(status),
      requires: status === 100 or status === 199,
      ensures: Sipper.SessionTimer.selected_result?(status) == true,
      proof: ~LEAN"""
      simp [«selected_progress:requires/1», Lynx.Term.true] at requires
      by_cases h : status = Lynx.Term.integer 100
      · subst status; rfl
      · have h199 := requires h
        subst status
        rfl
      """
    )

    law(selected_refusal(status),
      requires: status === 405 or status === 501,
      ensures: Sipper.SessionTimer.selected_result?(status) == false,
      proof: ~LEAN"""
      simp [«selected_refusal:requires/1», Lynx.Term.true] at requires
      by_cases h : status = Lynx.Term.integer 405
      · subst status; rfl
      · have h501 := requires h
        subst status
        rfl
      """
    )

    law(retired_attempt(live),
      ensures: Sipper.SessionTimer.accept_result?(false, live) == false,
      proof: ~LEAN"""
      simp [«retired_attempt:ensures/1», Elixir.Sipper.SessionTimer.«accept_result?/2»]
      """
    )

    law(ack_exception(enabled),
      ensures: Sipper.SessionTimer.advertise?(enabled, true) == false,
      proof: ~LEAN"""
      simp [«ack_exception:ensures/1», Elixir.Sipper.SessionTimer.«advertise?/2»]
      """
    )

    law(no_reuse(status),
      ensures: Sipper.SessionTimer.method(status, false) == :fail,
      proof: ~LEAN"""
      simp [«no_reuse:ensures/1», Elixir.Sipper.SessionTimer.«method/2»]
      """
    )

    law(expired_receipt(deadline),
      requires: is_integer(deadline),
      ensures: Sipper.SessionTimer.timely?(deadline, deadline) == false,
      proof: ~LEAN"""
      simp only [«expired_receipt:requires/1», Lynx.Term.true] at requires
      cases deadline <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«expired_receipt:ensures/1», Elixir.Sipper.SessionTimer.«timely?/2»]
      """
    )

    law(stale_timer(event),
      ensures: Sipper.SessionTimer.callback(false, event) == :ignore,
      proof: ~LEAN"""
      simp [«stale_timer:ensures/1», Elixir.Sipper.SessionTimer.«callback/2»]
      """
    )

    law(provisional_keeps_expiry(current),
      ensures: Sipper.SessionTimer.refresh_result(current, 183) != :replace,
      proof: ~LEAN"""
      simp [«provisional_keeps_expiry:ensures/1», Elixir.Sipper.SessionTimer.«refresh_result/2», Erlang.erlang.«/=/2»]
      split <;> simp_all
      """
    )

    law(retry_keeps_expiry(current),
      ensures: Sipper.SessionTimer.refresh_result(current, 422) != :replace,
      proof: ~LEAN"""
      simp [«retry_keeps_expiry:ensures/1», Elixir.Sipper.SessionTimer.«refresh_result/2», Erlang.erlang.«/=/2»]
      split <;> simp_all
      """
    )

    law(peer_choice(current, choice),
      ensures: Sipper.SessionTimer.responder(true, {:explicit, choice}, current) == choice,
      proof: ~LEAN"""
      simp [«peer_choice:ensures/2», Elixir.Sipper.SessionTimer.«responder/3»]
      """
    )

    law(unsupported_peer(current),
      ensures: Sipper.SessionTimer.responder(false, :none, current) == :local,
      proof: ~LEAN"""
      simp [«unsupported_peer:ensures/1», Elixir.Sipper.SessionTimer.«responder/3»]
      """
    )

    law(maintain_interval(n),
      ensures: Sipper.SessionTimer.request_interval(n, n) == n,
      proof: ~LEAN"""
      simp [«maintain_interval:ensures/1», Elixir.Sipper.SessionTimer.«request_interval/2», Erlang.erlang.«</2», Erlang.erlang.«==/2»]
      """
    )

    law(dialog_floor(n, floor),
      requires: is_integer(n) and is_integer(floor),
      ensures: Sipper.SessionTimer.request_interval(n, floor) >= floor,
      proof: ~LEAN"""
      simp only [«dialog_floor:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases floor <;> simp at requires
      simp [«dialog_floor:ensures/2», Elixir.Sipper.SessionTimer.«request_interval/2»]
      split <;> simp_all <;> omega
      """
    )

    law(refusal_on_exhaustion(reason),
      ensures: Sipper.SessionTimer.exhaustion(true, reason) == :interval_refused,
      proof: ~LEAN"""
      simp [«refusal_on_exhaustion:ensures/1», Elixir.Sipper.SessionTimer.«exhaustion/2»]
      """
    )

    law(required_without_method(mode),
      ensures: Sipper.SessionTimer.allowed?(mode, :local, false) == (mode != :required),
      proof: ~LEAN"""
      simp [«required_without_method:ensures/1»,Elixir.Sipper.SessionTimer.«allowed?/3», Erlang.erlang.«/=/2», Erlang.erlang.«==/2»]
      """
    )

    law(local_sender(role),
      ensures: Sipper.SessionTimer.role(:uac, role) == role,
      proof: ~LEAN"""
      simp [«local_sender:ensures/1», Elixir.Sipper.SessionTimer.«role/2»]
      """
    )

    law(remote_sender(role),
      ensures:
        Sipper.SessionTimer.role(:uas, role) == if(role == :local, do: :remote, else: :local),
      proof: ~LEAN"""
      simp [«remote_sender:ensures/1», Elixir.Sipper.SessionTimer.«role/2», Erlang.erlang.«==/2»]
      split <;> simp_all
      """
    )

    law(remember_refused_minimum(floor, higher),
      ensures: Sipper.SessionTimer.learn(floor, higher, true) == higher,
      proof: ~LEAN"""
      simp [«remember_refused_minimum:ensures/2», Elixir.Sipper.SessionTimer.«learn/3»]
      """
    )

    law(retry_exhaustion(old, candidate),
      ensures: Sipper.SessionTimer.retry?(2, old, candidate) == false,
      proof: ~LEAN"""
      simp [«retry_exhaustion:ensures/2»,Elixir.Sipper.SessionTimer.«retry?/3»]
      """
    )

    law(below_minimum(n),
      requires: is_integer(n) and n < 90,
      ensures: Sipper.SessionTimer.interval?(n, 90) == false,
      proof: ~LEAN"""
      simp only [«below_minimum:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«below_minimum:ensures/1»,Elixir.Sipper.SessionTimer.«interval?/2»]
      split <;> first | omega | simp_all
      """
    )
  end
end
