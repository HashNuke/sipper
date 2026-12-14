defmodule Sipper.Laws.SecureSipRoutingTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.SecureRoute

  laws "TLS transaction delivery" do
    law(other_socket_rejected(live),
      ensures: SecureRoute.matching_connection?(false, live) == false,
      proof: ~LEAN"""
      simp [«other_socket_rejected:ensures/1», Elixir.Sipper.SecureRoute.«matching_connection?/2»]
      """
    )

    law(original_socket_requires_live_generation(live),
      ensures: SecureRoute.matching_connection?(true, live) == live,
      proof: ~LEAN"""
      simp [«original_socket_requires_live_generation:ensures/1», Elixir.Sipper.SecureRoute.«matching_connection?/2»]
      """
    )
  end

  # RFC 5630 §5.1.1.2. The inputs describe the logical target and first Route.
  laws "local Contact policy" do
    law(malformed_entry_is_rejected(compatible),
      ensures: SecureRoute.route_allowed?(false, compatible) == false,
      proof: ~LEAN"""
      simp [«malformed_entry_is_rejected:ensures/1», Elixir.Sipper.SecureRoute.«route_allowed?/2»]
      """
    )

    law(valid_entry_needs_compatible_uri(compatible),
      ensures: SecureRoute.route_allowed?(true, compatible) == compatible,
      proof: ~LEAN"""
      simp [«valid_entry_needs_compatible_uri:ensures/1», Elixir.Sipper.SecureRoute.«route_allowed?/2»]
      """
    )

    law(duplicates_are_invalid(maddr),
      ensures: SecureRoute.parameters_allowed?(true, maddr) == false,
      proof: ~LEAN"""
      simp [«duplicates_are_invalid:ensures/1», Elixir.Sipper.SecureRoute.«parameters_allowed?/2»]
      """
    )

    law(maddr_is_invalid(duplicate),
      ensures: SecureRoute.parameters_allowed?(duplicate, true) == false,
      proof: ~LEAN"""
      simp [«maddr_is_invalid:ensures/1», Elixir.Sipper.SecureRoute.«parameters_allowed?/2»]
      """
    )

    law(secure_dialog_rejects_sip(compatible),
      ensures: SecureRoute.target_allowed?(true, false, compatible) == false,
      proof: ~LEAN"""
      by_cases h : compatible = Lynx.Term.atom "false" <;>
        simp [«secure_dialog_rejects_sip:ensures/1», Elixir.Sipper.SecureRoute.«target_allowed?/3», h]
      """
    )

    law(incompatible_target_rejected(secure, scheme),
      ensures: SecureRoute.target_allowed?(secure, scheme, false) == false,
      proof: ~LEAN"""
      simp [«incompatible_target_rejected:ensures/2», Elixir.Sipper.SecureRoute.«target_allowed?/3»]
      """
    )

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
