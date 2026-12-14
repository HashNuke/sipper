defmodule Sipper.Laws.PrivateAckTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallFlow

  # RFC 3261 §13.2.2.4. For a normalized application answer and authorized
  # role, a losing or cancelled leg can only take the fallback decline.
  # The receiving process, serialized ACK and BYE are exercised over UDP.
  laws "private mandatory ACK answer decisions" do
    law(incomplete_fork_preserves_candidate(error),
      ensures: CallFlow.missing_offer_mode(true, error) == :loser,
      proof: ~LEAN"""
      simp [«incomplete_fork_preserves_candidate:ensures/1», Elixir.Sipper.CallFlow.«missing_offer_mode/2»]
      """
    )

    law(retry_is_sealed(role, body),
      ensures: CallFlow.answer_decision(:retrying, role, body) == :expired,
      proof: ~LEAN"""
      simp [«retry_is_sealed:ensures/2», Elixir.Sipper.CallFlow.«answer_decision/3»]
      """
    )

    law(dead_owner_precludes_primary(body),
      ensures: CallFlow.primary_decision(false, body) == :owner_down,
      proof: ~LEAN"""
      simp [«dead_owner_precludes_primary:ensures/1», Elixir.Sipper.CallFlow.«primary_decision/2»]
      """
    )

    law(loser_never_accepts(body),
      ensures: CallFlow.answer_decision(:loser, :primary, body) == :expired,
      proof: ~LEAN"""
      simp [«loser_never_accepts:ensures/1», Elixir.Sipper.CallFlow.«answer_decision/3»]
      """
    )

    law(loser_declines_with_own_bytes(body),
      ensures: CallFlow.answer_decision(:loser, :fallback, body) == {:decline, body},
      proof: ~LEAN"""
      simp [«loser_declines_with_own_bytes:ensures/1», Elixir.Sipper.CallFlow.«answer_decision/3»]
      """
    )

    law(cancellation_excludes_acceptance(cause, body),
      ensures: CallFlow.answer_decision({:cancelled, cause}, :primary, body) == :expired,
      proof: ~LEAN"""
      simp [«cancellation_excludes_acceptance:ensures/2», Elixir.Sipper.CallFlow.«answer_decision/3»]
      """
    )

    law(cancellation_preserves_decline(cause, body),
      ensures: CallFlow.answer_decision({:cancelled, cause}, :fallback, body) == {:decline, body},
      proof: ~LEAN"""
      simp [«cancellation_preserves_decline:ensures/2», Elixir.Sipper.CallFlow.«answer_decision/3»]
      """
    )

    law(unselected_reserves_instead_of_sending(body),
      ensures: CallFlow.answer_decision(:candidate, :fallback, body) == :reserve,
      proof: ~LEAN"""
      simp [«unselected_reserves_instead_of_sending:ensures/1», Elixir.Sipper.CallFlow.«answer_decision/3»]
      """
    )
  end
end
