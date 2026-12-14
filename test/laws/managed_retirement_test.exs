defmodule Sipper.Laws.ManagedRetirementTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallFlow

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
