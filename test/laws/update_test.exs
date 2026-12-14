defmodule Sipper.Laws.UpdateTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  laws "UPDATE admission and exclusion" do
    law(occupied_dialog(leg),
      ensures: Sipper.Update.admit(true, leg, leg, true) == :busy,
      proof: ~LEAN"""
      simp [«occupied_dialog:ensures/1», Elixir.Sipper.Update.«admit/4»]
      """
    )

    law(disabled_dialog(requested, leg, busy),
      ensures: Sipper.Update.admit(false, requested, leg, busy) == :update_disallowed,
      proof: ~LEAN"""
      simp [«disabled_dialog:ensures/3», Elixir.Sipper.Update.«admit/4»]
      """
    )
  end
end
