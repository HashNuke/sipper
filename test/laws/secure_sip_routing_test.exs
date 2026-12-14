defmodule Sipper.Laws.SecureSipRoutingTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.SecureRoute

  # RFC 5630 §5.1.1.2. The inputs describe the logical target and first Route.
  laws "local Contact policy" do
    law(secure_target_keeps_sips(top_route),
      ensures: SecureRoute.secure_contact?(true, top_route) == true,
      proof: ~LEAN"""
      simp [«secure_target_keeps_sips:ensures/1», Elixir.Sipper.SecureRoute.«secure_contact?/2»]
      """
    )

    law(ordinary_target_follows_first_route(top_route),
      ensures: SecureRoute.secure_contact?(false, top_route) == top_route,
      proof: ~LEAN"""
      simp [«ordinary_target_follows_first_route:ensures/1», Elixir.Sipper.SecureRoute.«secure_contact?/2»]
      """
    )
  end
end
