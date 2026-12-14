defmodule Sipper.Laws.ManagedByeTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallFlow

  # RFC 3261 §§13.2.2.4, 17.1.2.2. The two cleanup arguments are opaque
  # to this selection. Production supplies a typed error and a disposition.
  laws "managed BYE disposition" do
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
