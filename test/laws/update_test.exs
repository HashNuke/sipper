defmodule Sipper.Laws.UpdateTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  laws "UPDATE admission and exclusion" do
    law(incoming_update_excludes_update(body),
      ensures: Sipper.Update.incoming(:incoming_update, body) == 500,
      proof: ~LEAN"""
      simp [«incoming_update_excludes_update:ensures/1», Elixir.Sipper.Update.«incoming/2»]
      """
    )

    law(outgoing_update_excludes_update(body),
      ensures: Sipper.Update.incoming(:outgoing_update, body) == 491,
      proof: ~LEAN"""
      simp [«outgoing_update_excludes_update:ensures/1», Elixir.Sipper.Update.«incoming/2»]
      """
    )

    law(update_sequence(previous),
      ensures: Sipper.Endpoint.sequence_state("UPDATE", previous) == {:check, previous},
      proof: ~LEAN"""
      simp [«update_sequence:ensures/1», Elixir.Sipper.Endpoint.«sequence_state/2»]
      """
    )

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
