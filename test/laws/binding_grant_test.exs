defmodule Sipper.Laws.BindingGrantTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.BindingFlow

  # RFC 3261 §10.2.3 and §10.3. The matched Contact's expires parameter is
  # the grant. A global Expires applies only when the Contact omits one.
  laws "managed binding grant selection" do
    law(contact_grant_wins(),
      ensures: BindingFlow.effective_grant(31, 60, 120) == 31,
      proof: ~LEAN"""
      simp [«contact_grant_wins:ensures/0», Elixir.Sipper.BindingFlow.«effective_grant/3»]
      """
    )

    law(global_grant_is_fallback(),
      ensures: BindingFlow.effective_grant(nil, 60, 120) == 60,
      proof: ~LEAN"""
      simp [«global_grant_is_fallback:ensures/0»,
        Elixir.Sipper.BindingFlow.«effective_grant/3»]
      """
    )

    law(requested_grant_is_last_resort(),
      ensures: BindingFlow.effective_grant(nil, nil, 120) == 120,
      proof: ~LEAN"""
      simp [«requested_grant_is_last_resort:ensures/0»,
        Elixir.Sipper.BindingFlow.«effective_grant/3»]
      """
    )
  end
end
