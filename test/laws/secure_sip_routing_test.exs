defmodule Sipper.Laws.SecureSipRoutingTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.SecureRoute

  laws "managed request schemes" do
    law(inconsistent_secure_request(policy),
      ensures: SecureRoute.request_policy(policy, true, true) == 400,
      proof: ~LEAN"""
      simp [«inconsistent_secure_request:ensures/1», Elixir.Sipper.SecureRoute.«request_policy/3»]
      """
    )

    law(secure_dialog_requires_sips(contact),
      ensures: SecureRoute.request_policy(:sips, false, contact) == 381,
      proof: ~LEAN"""
      simp [«secure_dialog_requires_sips:ensures/1», Elixir.Sipper.SecureRoute.«request_policy/3»]
      """
    )

    law(sip_only_rejects_sips(inconsistent),
      requires: is_boolean(inconsistent),
      ensures:
        SecureRoute.request_policy(:sip, true, inconsistent) ==
          if(inconsistent, do: 400, else: 380),
      proof: ~LEAN"""
      simp only [«sip_only_rejects_sips:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«sip_only_rejects_sips:ensures/1»,
        Elixir.Sipper.SecureRoute.«request_policy/3», Lynx.Term.true, Lynx.Term.false]
      """
    )
  end

  laws "incoming verified dialog connection" do
    law(udp_route(transport),
      ensures: SecureRoute.dialog_transport?(:udp, [transport]) == (transport === "udp"),
      proof: ~LEAN"""
      simp [«udp_route:ensures/1», Elixir.Sipper.SecureRoute.«dialog_transport?/2», Erlang.erlang.«==/2», Erlang.erlang.«=:=/2»]
      all_goals split <;> simp_all
      """
    )

    law(tcp_route(transport),
      ensures: SecureRoute.dialog_transport?(:tcp, [transport]) == (transport === "tcp"),
      proof: ~LEAN"""
      simp [«tcp_route:ensures/1», Elixir.Sipper.SecureRoute.«dialog_transport?/2», Erlang.erlang.«==/2», Erlang.erlang.«=:=/2»]
      all_goals split <;> simp_all
      """
    )

    law(terminal_state(token),
      ensures: SecureRoute.terminal?(token) == (token === "terminated"),
      proof: ~LEAN"""
      simp [«terminal_state:ensures/1», Elixir.Sipper.SecureRoute.«terminal?/1», Erlang.erlang.«=:=/2», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all
      """
    )

    law(invalid_event_name(seq),
      ensures: SecureRoute.refer_matches?(seq, :invalid) == false,
      proof: ~LEAN"""
      simp [«invalid_event_name:ensures/1», Elixir.Sipper.SecureRoute.«refer_matches?/2»]
      all_goals split <;> simp_all
      """
    )

    law(no_foreign_refer(event),
      ensures: SecureRoute.refer_matches?(nil, event) == false,
      proof: ~LEAN"""
      simp [«no_foreign_refer:ensures/1», Elixir.Sipper.SecureRoute.«refer_matches?/2»]
      """
    )

    law(no_unmatched_notification(tag),
      ensures: SecureRoute.unmatched("NOTIFY", tag) == :reject,
      proof: ~LEAN"""
      simp [«no_unmatched_notification:ensures/1», Elixir.Sipper.SecureRoute.«unmatched/2»]
      """
    )

    law(unknown_tag_never_dispatches(socket),
      ensures: SecureRoute.dialog_delivery(true, false, socket) == :reject,
      proof: ~LEAN"""
      simp [«unknown_tag_never_dispatches:ensures/1», Elixir.Sipper.SecureRoute.«dialog_delivery/3»]
      """
    )

    law(known_dialog_checks_socket(tagged),
      ensures: SecureRoute.dialog_delivery(tagged, true, false) == :reject,
      proof: ~LEAN"""
      simp [«known_dialog_checks_socket:ensures/1», Elixir.Sipper.SecureRoute.«dialog_delivery/3», Elixir.Sipper.SecureRoute.«incoming/2»]
      """
    )

    law(other_socket_cannot_deliver(matched),
      requires: is_boolean(matched),
      ensures: SecureRoute.incoming(matched, false) == if(matched, do: :ignore, else: :reject),
      proof: ~LEAN"""
      simp only [«other_socket_cannot_deliver:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«other_socket_cannot_deliver:ensures/1»,
        Elixir.Sipper.SecureRoute.«incoming/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(same_socket_can_deliver(matched),
      ensures: SecureRoute.incoming(matched, true) == :deliver,
      proof: ~LEAN"""
      simp [«same_socket_can_deliver:ensures/1», Elixir.Sipper.SecureRoute.«incoming/2»]
      """
    )
  end

  laws "PRACK transport errors" do
    law(managed_dns_failure(reason),
      requires: reason === :nxdomain or reason === :no_route,
      ensures: SecureRoute.managed_error(reason) == :no_route,
      proof: ~LEAN"""
      simp [«managed_dns_failure:requires/1», Lynx.Term.true] at requires
      simp [«managed_dns_failure:ensures/1», Elixir.Sipper.SecureRoute.«managed_error/1»]
      split <;> simp_all
      """
    )

    law(tls_failure_survives_fallback(kind),
      requires:
        kind === :tls_identity or kind === :tls_handshake or kind === :secure_route_required or
          kind === :no_route or kind === :dns_unavailable,
      ensures: SecureRoute.prack_failure(kind) == kind,
      proof: ~LEAN"""
      simp [«tls_failure_survives_fallback:requires/1», Erlang.erlang.«=:=/2», Lynx.Term.true] at requires
      simp [«tls_failure_survives_fallback:ensures/1», Elixir.Sipper.SecureRoute.«prack_failure/1»]
      split <;> simp_all
      """
    )
  end

  laws "private secure fork recovery" do
    law(pending_private_bye_can_recover(kind),
      ensures: SecureRoute.recoverable?(:bye, kind) == (kind == :drain_incomplete),
      proof: ~LEAN"""
      simp [«pending_private_bye_can_recover:ensures/1», Elixir.Sipper.SecureRoute.«recoverable?/2», Erlang.erlang.«==/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(unconfirmed_ack_can_recover(kind),
      ensures: SecureRoute.recoverable?(:ack, kind) == true,
      proof: ~LEAN"""
      simp [«unconfirmed_ack_can_recover:ensures/1», Elixir.Sipper.SecureRoute.«recoverable?/2»]
      """
    )

    law(unusable_route_is_not_frozen(response),
      ensures: SecureRoute.retry_source(:secure_route_required, response) == nil,
      proof: ~LEAN"""
      simp [«unusable_route_is_not_frozen:ensures/1», Elixir.Sipper.SecureRoute.«retry_source/2»]
      """
    )

    law(verified_route_is_frozen(response),
      ensures: SecureRoute.retry_source(:tls_handshake, response) == response,
      proof: ~LEAN"""
      simp [«verified_route_is_frozen:ensures/1», Elixir.Sipper.SecureRoute.«retry_source/2»]
      """
    )

    law(failed_discovery_isolated(secure),
      ensures: SecureRoute.ack_failure(secure, :dns_unavailable) == {:blocked, :dns_unavailable},
      proof: ~LEAN"""
      simp [«failed_discovery_isolated:ensures/1», Elixir.Sipper.SecureRoute.«ack_failure/2»]
      """
    )

    law(learned_write(reason),
      ensures:
        SecureRoute.ack_error(:tcp, true, {:transport_error, reason}) ==
          {:learned_transport, reason},
      proof: ~LEAN"""
      simp [«learned_write:ensures/1», Elixir.Sipper.SecureRoute.«ack_error/3»]
      """
    )

    law(learned_tcp_failure(reason),
      ensures:
        SecureRoute.ack_failure(false, {:learned_transport, reason}) == {:blocked, :transport},
      proof: ~LEAN"""
      simp [«learned_tcp_failure:ensures/1», Elixir.Sipper.SecureRoute.«ack_failure/2»]
      """
    )

    law(failed_transport_isolated(reason),
      ensures:
        SecureRoute.ack_failure(true, {:transport_error, reason}) == {:blocked, :transport},
      proof: ~LEAN"""
      simp [«failed_transport_isolated:ensures/1», Elixir.Sipper.SecureRoute.«ack_failure/2»]
      """
    )

    law(selected_cleanup_is_independent(done),
      ensures: SecureRoute.recovered?(false, done) == false,
      proof: ~LEAN"""
      simp [«selected_cleanup_is_independent:ensures/1», Elixir.Sipper.SecureRoute.«recovered?/2»]
      """
    )

    law(all_private_legs_required(done),
      ensures: SecureRoute.recovered?(true, done) == done,
      proof: ~LEAN"""
      simp [«all_private_legs_required:ensures/1», Elixir.Sipper.SecureRoute.«recovered?/2»]
      """
    )
  end

  laws "secure dialog failure classification" do
    law(completed_setup_protects_bye(ending),
      ensures: SecureRoute.finish_setup?(false, ending) == false,
      proof: ~LEAN"""
      simp [«completed_setup_protects_bye:ensures/1», Elixir.Sipper.SecureRoute.«finish_setup?/2»]
      """
    )

    law(pending_setup_respects_termination(ending),
      ensures: SecureRoute.finish_setup?(true, ending) == ending,
      proof: ~LEAN"""
      simp [«pending_setup_respects_termination:ensures/1», Elixir.Sipper.SecureRoute.«finish_setup?/2»]
      """
    )

    law(rejected_fork_stays_private(eligible),
      ensures: SecureRoute.candidate?(true, eligible) == false,
      proof: ~LEAN"""
      simp [«rejected_fork_stays_private:ensures/1», Elixir.Sipper.SecureRoute.«candidate?/2»]
      """
    )

    law(unaffected_sibling_keeps_eligibility(eligible),
      ensures: SecureRoute.candidate?(false, eligible) == eligible,
      proof: ~LEAN"""
      simp [«unaffected_sibling_keeps_eligibility:ensures/1», Elixir.Sipper.SecureRoute.«candidate?/2»]
      """
    )

    law(identity_failure_is_preserved(reason, fallback),
      ensures: SecureRoute.failure({:tls_identity, reason}, fallback) == :tls_identity,
      proof: ~LEAN"""
      simp [«identity_failure_is_preserved:ensures/2», Elixir.Sipper.SecureRoute.«failure/2»]
      """
    )

    law(handshake_failure_is_preserved(reason, fallback),
      ensures: SecureRoute.failure({:tls_handshake, reason}, fallback) == :tls_handshake,
      proof: ~LEAN"""
      simp [«handshake_failure_is_preserved:ensures/2», Elixir.Sipper.SecureRoute.«failure/2»]
      """
    )

    law(blocked_route_is_preserved(fallback),
      ensures: SecureRoute.failure(:secure_route_required, fallback) == :secure_route_required,
      proof: ~LEAN"""
      simp [«blocked_route_is_preserved:ensures/1», Elixir.Sipper.SecureRoute.«failure/2»]
      """
    )
  end

  # The first route is selected before strict routing rewrites the URI.
  laws "early and confirmed service selection" do
    law(fixed_proxy_precedes_routes(proxy, route, target),
      requires: proxy != nil,
      ensures: SecureRoute.next_service(proxy, route, target) == proxy,
      proof: ~LEAN"""
      simp [«fixed_proxy_precedes_routes:requires/3», «fixed_proxy_precedes_routes:ensures/3»,
        Elixir.Sipper.SecureRoute.«next_service/3», Erlang.erlang.«==/2»,
        Erlang.erlang.«/=/2», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(first_route_precedes_target(route, target),
      requires: route != nil,
      ensures: SecureRoute.next_service(nil, route, target) == route,
      proof: ~LEAN"""
      simp [«first_route_precedes_target:requires/2», «first_route_precedes_target:ensures/2»,
        Elixir.Sipper.SecureRoute.«next_service/3», Erlang.erlang.«==/2»,
        Erlang.erlang.«/=/2», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(direct_service_uses_target(target),
      ensures: SecureRoute.next_service(nil, nil, target) == target,
      proof: ~LEAN"""
      simp [«direct_service_uses_target:ensures/1», Elixir.Sipper.SecureRoute.«next_service/3»]
      """
    )
  end

  laws "TLS transaction delivery" do
    law(cancel_retains_reference(service),
      ensures: SecureRoute.cancel_reference(true, service) == {:ok, service},
      proof: ~LEAN"""
      simp [«cancel_retains_reference:ensures/1», Elixir.Sipper.SecureRoute.«cancel_reference/2»]
      """
    )

    law(cancel_requires_original_connection(service),
      ensures: SecureRoute.cancel_reference(false, service) == {:error, :no_connection},
      proof: ~LEAN"""
      simp [«cancel_requires_original_connection:ensures/1», Elixir.Sipper.SecureRoute.«cancel_reference/2»]
      """
    )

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
