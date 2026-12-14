defmodule Sipper.Laws.AttemptTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.Attempt

  laws "first INVITE write" do
    law(preserve_stop(reason),
      requires: reason in [:closing, :owner_down, :ring_timeout],
      ensures: Attempt.cancellation(reason, true) == reason,
      proof: ~LEAN"""
      simp [«preserve_stop:requires/1», Lynx.Term.true] at requires
      simp [«preserve_stop:ensures/1», Elixir.Sipper.Attempt.«cancellation/2»]
      split <;> simp_all
      """
    )

    law(withdrawal_fences(live, before_deadline),
      requires: live in [true, false] and before_deadline in [true, false],
      ensures: Attempt.permission(:withdrawn, live, before_deadline) == :deny,
      proof: ~LEAN"""
      simp [«withdrawal_fences:ensures/2», Elixir.Sipper.Attempt.«permission/3»]
      """
    )

    law(owner_loss_fences_retry(before_deadline),
      requires: before_deadline in [true, false],
      ensures: Attempt.permission(:authorized, false, before_deadline) == :cancel,
      proof: ~LEAN"""
      simp [«owner_loss_fences_retry:ensures/1», Elixir.Sipper.Attempt.«permission/3»]
      """
    )

    law(expiry_fences(state, live),
      requires: state in [:queued, :withdrawn] and live in [true, false],
      ensures: Attempt.permission(state, live, false) == :deny,
      proof: ~LEAN"""
      simp [«expiry_fences:requires/2», Lynx.Term.true] at requires
      simp [«expiry_fences:ensures/2», Elixir.Sipper.Attempt.«permission/3»]
      split <;> simp_all
      """
    )
  end
end
