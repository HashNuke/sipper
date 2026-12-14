defmodule Sipper.Laws.CallCancellationTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallCancellation

  # The endpoint belongs to the account. Its loss ends the worker
  # without any attempt to send through it, regardless of call phase.
  laws "managed call process loss" do
    law(responder_loss_while_answering(phase),
      ensures:
        CallCancellation.loss(:responder, phase) ==
          if(phase === :answering, do: :decline, else: :keep),
      proof: ~LEAN"""
      simp [«responder_loss_while_answering:ensures/1», Elixir.Sipper.CallCancellation.«loss/2», Erlang.erlang.«=:=/2»]
      split <;> simp_all
      """
    )

    law(owner_loss_preserves_ack(phase),
      requires: phase in [:calling, :answering, :confirmed, :ending, :ended],
      ensures:
        CallCancellation.loss(:owner, phase) ==
          case phase do
            :calling -> :cancel
            :answering -> :decline
            :confirmed -> :bye
            _ -> :keep
          end,
      proof: ~LEAN"""
      simp [«owner_loss_preserves_ack:requires/1», Lynx.Term.true] at requires
      simp [«owner_loss_preserves_ack:ensures/1», Elixir.Sipper.CallCancellation.«loss/2»]
      split <;> simp_all
      """
    )

    law(account_loss_stops_in_every_phase(phase),
      ensures: CallCancellation.loss(:account, phase) == :stop,
      proof: ~LEAN"""
      simp [«account_loss_stops_in_every_phase:ensures/1», Elixir.Sipper.CallCancellation.«loss/2»]
      """
    )
  end

  # Cause is opaque to this decision. Production supplies :setup_timeout,
  # :ring_timeout, :local, :media_failed, :closing or :owner_down. Prove preservation for any term.
  laws "managed INVITE termination (RFC 3261 sections 9.1 and 13.2.2.4)" do
    law(media_before_confirmation(cause),
      ensures: CallCancellation.termination(:calling, cause) == {:cancel, cause},
      proof: ~LEAN"""
      simp [«media_before_confirmation:ensures/1», Elixir.Sipper.CallCancellation.«termination/2»]
      """
    )

    law(media_after_confirmation(cause),
      ensures: CallCancellation.termination(:confirmed, cause) == {:bye, cause},
      proof: ~LEAN"""
      simp [«media_after_confirmation:ensures/1», Elixir.Sipper.CallCancellation.«termination/2»]
      """
    )

    law(seal_primary(cause),
      ensures: CallCancellation.termination(:answering, cause) == {:decline, cause},
      proof: ~LEAN"""
      simp [«seal_primary:ensures/1», Elixir.Sipper.CallCancellation.«termination/2»]
      """
    )

    law(keep_terminal(cause),
      ensures: CallCancellation.termination(:ended, cause) == :keep,
      proof: ~LEAN"""
      simp [«keep_terminal:ensures/1», Elixir.Sipper.CallCancellation.«termination/2»]
      """
    )

    law(keep_first_cause(cause),
      ensures: CallCancellation.termination(:ending, cause) == :keep,
      proof: ~LEAN"""
      simp [«keep_first_cause:ensures/1», Elixir.Sipper.CallCancellation.«termination/2»]
      """
    )

    law(no_early_cancel(cause),
      ensures: CallCancellation.step(:calling, :stop, cause) == {:wait, cause},
      proof: ~LEAN"""
      simp [«no_early_cancel:ensures/1», Elixir.Sipper.CallCancellation.«step/3»]
      """
    )

    law(cancel_after_progress(cause),
      ensures: CallCancellation.step(:proceeding, :stop, cause) == {:cancel, cause},
      proof: ~LEAN"""
      simp [«cancel_after_progress:ensures/1», Elixir.Sipper.CallCancellation.«step/3»]
      """
    )

    law(cancel_only_once(cause),
      ensures: CallCancellation.step(:cancelling, :stop, cause) == {:wait, cause},
      proof: ~LEAN"""
      simp [«cancel_only_once:ensures/1», Elixir.Sipper.CallCancellation.«step/3»]
      """
    )

    law(crossed_success(cause),
      ensures: CallCancellation.step(:cancelling, :success, cause) == {:ack_bye, cause},
      proof: ~LEAN"""
      simp [«crossed_success:ensures/1», Elixir.Sipper.CallCancellation.«step/3»]
      """
    )

    law(confirmed_cancellation(cause),
      ensures: CallCancellation.step(:cancelling, :terminated, cause) == {:cancelled, cause},
      proof: ~LEAN"""
      simp [«confirmed_cancellation:ensures/1», Elixir.Sipper.CallCancellation.«step/3»]
      """
    )

    law(unsolicited_487(cause),
      ensures: CallCancellation.step(:calling, :terminated, cause) == {:final_acked, cause},
      proof: ~LEAN"""
      simp [«unsolicited_487:ensures/1», Elixir.Sipper.CallCancellation.«step/3»]
      """
    )
  end
end
