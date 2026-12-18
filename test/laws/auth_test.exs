defmodule Sipper.Laws.AuthTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Auth

  # A validated service and a scope/realm pair identify at most one account
  # credential. A selected address, endpoint or operation never changes it.
  laws "managed nonce identity" do
    law(expired_resolution(open),
      requires: is_boolean(open),
      ensures: Sipper.CredentialHolder.resolved_in_time?(false, open) == false,
      proof: ~LEAN"""
      simp [«expired_resolution:ensures/1», Elixir.Sipper.CredentialHolder.«resolved_in_time?/2»]
      """
    )

    law(edge_registration(edge, default),
      ensures: Sipper.CredentialHolder.proxy_service(true, edge, default) === edge,
      proof: ~LEAN"""
      simp [«edge_registration:ensures/2», Elixir.Sipper.CredentialHolder.«proxy_service/3», Erlang.erlang.«=:=/2»]
      """
    )

    law(ordinary_registration(edge, default),
      ensures: Sipper.CredentialHolder.proxy_service(false, edge, default) === default,
      proof: ~LEAN"""
      simp [«ordinary_registration:ensures/2», Elixir.Sipper.CredentialHolder.«proxy_service/3», Erlang.erlang.«=:=/2»]
      """
    )

    law(update_needs_dialog(live),
      ensures: Sipper.CredentialHolder.update_allowed?(false, live) == false,
      proof: ~LEAN"""
      simp [«update_needs_dialog:ensures/1», Elixir.Sipper.CredentialHolder.«update_allowed?/2»]
      """
    )

    law(refused_after_signature(attempts),
      requires: is_integer(attempts) and attempts >= 0,
      ensures: Auth.retry_challenge(true, false, attempts) == :auth_rejected,
      proof: ~LEAN"""
      simp [«refused_after_signature:ensures/1», Elixir.Sipper.Auth.«retry_challenge/3»]
      """
    )

    law(exhausted_stale(seen),
      requires: is_boolean(seen),
      ensures: Auth.retry_challenge(seen, true, 3) == :retry_exhausted,
      proof: ~LEAN"""
      simp [«exhausted_stale:ensures/1», Elixir.Sipper.Auth.«retry_challenge/3», Elixir.Sipper.Auth.«retry_allowed?/1»]
      all_goals split <;> simp_all
      """
    )

    law(cleartext_transport(transport),
      ensures:
        Auth.profile_allowed?(:digest_md5_unencrypted, transport, :direct) ==
          transport in [:udp, :tcp],
      proof: ~LEAN"""
      simp [«cleartext_transport:ensures/1», Elixir.Sipper.Auth.«profile_allowed?/3», Elixir.Sipper.Auth.«transport_allowed?/2», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all
      """
    )

    law(cleartext_requires_direct(transport),
      ensures: Auth.profile_allowed?(:digest_md5_unencrypted, transport, :rfc3263) == false,
      proof: ~LEAN"""
      simp [«cleartext_requires_direct:ensures/1», Elixir.Sipper.Auth.«profile_allowed?/3»]
      """
    )

    law(cleartext_algorithms(algorithm),
      ensures:
        Auth.algorithm_allowed?(:digest_md5_unencrypted, algorithm) ==
          Auth.algorithm_allowed?(:tls_legacy_digest, algorithm),
      proof: ~LEAN"""
      simp [«cleartext_algorithms:ensures/1», Elixir.Sipper.Auth.«algorithm_allowed?/2»]
      """
    )

    law(legacy_endpoint(transport),
      ensures: Auth.transport_allowed?(:tls_legacy_digest, transport) == (transport == :tls),
      proof: ~LEAN"""
      simp [«legacy_endpoint:ensures/1», Elixir.Sipper.Auth.«transport_allowed?/2», Erlang.erlang.«==/2»]
      """
    )

    law(legacy_digest_transport(transport),
      ensures:
        Auth.profile_allowed?(:tls_legacy_digest, transport, :direct) == (transport == :tls),
      proof: ~LEAN"""
      simp [«legacy_digest_transport:ensures/1», Elixir.Sipper.Auth.«profile_allowed?/3», Elixir.Sipper.Auth.«transport_allowed?/2», Erlang.erlang.«==/2»]
      """
    )

    law(legacy_digest_requires_direct(transport),
      ensures: Auth.profile_allowed?(:tls_legacy_digest, transport, :rfc3263) == false,
      proof: ~LEAN"""
      simp [«legacy_digest_requires_direct:ensures/1», Elixir.Sipper.Auth.«profile_allowed?/3»]
      """
    )

    law(legacy_digest_algorithm(algorithm),
      ensures:
        Auth.algorithm_allowed?(:tls_legacy_digest, algorithm) ==
          algorithm in ["MD5", "SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess"],
      proof: ~LEAN"""
      simp [«legacy_digest_algorithm:ensures/1», Elixir.Sipper.Auth.«algorithm_allowed?/2», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all
      """
    )

    law(standard_digest(algorithm),
      ensures:
        Auth.algorithm_allowed?(:standard, algorithm) ==
          algorithm in ["SHA-256", "SHA-256-sess", "SHA-512-256", "SHA-512-256-sess"],
      proof: ~LEAN"""
      simp [«standard_digest:ensures/1», Elixir.Sipper.Auth.«algorithm_allowed?/2», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all
      """
    )

    law(reuse_dialog_socket(service, socket),
      ensures: Sipper.Endpoint.dialog_socket({service, socket}, service) == socket,
      proof: ~LEAN"""
      simp [«reuse_dialog_socket:ensures/2», Elixir.Sipper.Endpoint.«dialog_socket/2»]
      """
    )

    law(changed_ack_target(hop),
      ensures: Sipper.Endpoint.signed_ack_allowed?(false, hop) == false,
      proof: ~LEAN"""
      simp [«changed_ack_target:ensures/1», Elixir.Sipper.Endpoint.«signed_ack_allowed?/2»]
      """
    )

    law(changed_ack_hop(target),
      ensures: Sipper.Endpoint.signed_ack_allowed?(target, false) == false,
      proof: ~LEAN"""
      simp [«changed_ack_hop:ensures/1», Elixir.Sipper.Endpoint.«signed_ack_allowed?/2»]
      """
    )

    law(changed_cleanup_hop(service, initial, current),
      requires: initial !== current,
      ensures: Sipper.Endpoint.cleanup_hop?({service, initial}, {service, current}) == false,
      proof: ~LEAN"""
      simp [«changed_cleanup_hop:requires/3», «changed_cleanup_hop:ensures/3»,
        Elixir.Sipper.Endpoint.«cleanup_hop?/2», Erlang.erlang.«=/=/2», Erlang.erlang.«=:=/2», Lynx.Term.true] at *
      split <;> simp_all
      """
    )

    law(source_match(expected, actual),
      ensures: Sipper.Endpoint.challenge_source?(expected, actual) == (expected === actual),
      proof: ~LEAN"""
      simp [«source_match:ensures/2», Elixir.Sipper.Endpoint.«challenge_source?/2», Erlang.erlang.«==/2», Erlang.erlang.«=:=/2»]
      all_goals split <;> simp_all
      """
    )

    law(retry_lost_socket(ready),
      ensures: Sipper.Endpoint.retry_permission(ready, false) == :transport,
      proof: ~LEAN"""
      simp [«retry_lost_socket:ensures/1», Elixir.Sipper.Endpoint.«retry_permission/2»]
      """
    )

    law(retry_after_ack(reason),
      ensures: Sipper.CallFlow.retry_cleanup(:retry_write, reason) == :final_acked,
      proof: ~LEAN"""
      simp [«retry_after_ack:ensures/1», Elixir.Sipper.CallFlow.«retry_cleanup/2»]
      """
    )

    law(retry_write_error(reason),
      ensures: Sipper.Endpoint.retry_result({:error, reason}) == :failed,
      proof: ~LEAN"""
      simp [«retry_write_error:ensures/1», Elixir.Sipper.Endpoint.«retry_result/1»]
      all_goals split <;> simp_all
      """
    )

    law(retry_cutoff(setup, ring),
      ensures:
        Sipper.Endpoint.retry_cutoff(setup, ring) == if(ring < setup, do: ring, else: setup),
      proof: ~LEAN"""
      simp [«retry_cutoff:ensures/2», Elixir.Sipper.Endpoint.«retry_cutoff/2», Erlang.erlang.«</2», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all
      """
    )

    law(unrelated_realm(role, current, other),
      requires: current !== other,
      ensures: Sipper.CredentialHolder.required?(role, current, role, other) == false,
      proof: ~LEAN"""
      simp [«unrelated_realm:requires/3», «unrelated_realm:ensures/3»,
        Elixir.Sipper.CredentialHolder.«required?/4», Erlang.erlang.«=/=/2», Erlang.erlang.«=:=/2», Lynx.Term.true] at *
      split <;> simp_all
      """
    )

    law(off_service_cleanup(credentials),
      ensures: Sipper.SecureRoute.cleanup_credentials(false, credentials) == nil,
      proof: ~LEAN"""
      simp [«off_service_cleanup:ensures/1», Elixir.Sipper.SecureRoute.«cleanup_credentials/2»]
      """
    )

    law(frozen_scope_only(service),
      ensures: Sipper.CredentialHolder.eligible?(false, service, service) == false,
      proof: ~LEAN"""
      simp [«frozen_scope_only:ensures/1», Elixir.Sipper.CredentialHolder.«eligible?/3»]
      """
    )

    law(service_change_denied(original, current),
      requires: original !== current,
      ensures: Sipper.CredentialHolder.eligible?(true, original, current) == false,
      proof: ~LEAN"""
      simp [«service_change_denied:requires/2», «service_change_denied:ensures/2»,
        Elixir.Sipper.CredentialHolder.«eligible?/3», Erlang.erlang.«=/=/2», Erlang.erlang.«=:=/2», Lynx.Term.true] at *
      split <;> simp_all
      """
    )

    law(scoped_counter(service, scope, realm, nonce),
      ensures:
        Sipper.CredentialHolder.nonce_key(service, {scope, realm, nonce}) ==
          {service, scope, realm, nonce},
      proof: ~LEAN"""
      simp [«scoped_counter:ensures/4», Elixir.Sipper.CredentialHolder.«nonce_key/2»]
      """
    )
  end

  laws "authentication retry budget" do
    law(exhausted_budget(n),
      requires: is_integer(n) and n >= 3,
      ensures: not Auth.retry_allowed?(n),
      proof: ~LEAN"""
      simp only [«exhausted_budget:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«exhausted_budget:ensures/1», Elixir.Sipper.Auth.«retry_allowed?/1»,
        Erlang.erlang.«not/1», Erlang.erlang.«</2», Lynx.Term.true, Lynx.Term.false]
      split <;> simp_all
      exact (Int.compare_ne_lt.mpr requires) (by assumption)
      """
    )

    law(retry_below_budget(n),
      requires: is_integer(n) and n >= 0 and n < 3,
      ensures: Auth.retry_allowed?(n),
      proof: ~LEAN"""
      simp only [«retry_below_budget:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«retry_below_budget:ensures/1», Elixir.Sipper.Auth.«retry_allowed?/1»]
      exact requires.2
      """
    )

    law(origin_cannot_sign_proxy(other),
      requires: other == :proxy,
      ensures: not Auth.scope_allows?(:origin, other),
      proof: ~LEAN"""
      simp [«origin_cannot_sign_proxy:requires/1», «origin_cannot_sign_proxy:ensures/1»,
        Elixir.Sipper.Auth.«scope_allows?/2», Erlang.erlang.«==/2»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(proxy_cannot_sign_origin(other),
      requires: other == :origin,
      ensures: not Auth.scope_allows?(:proxy, other),
      proof: ~LEAN"""
      simp [«proxy_cannot_sign_origin:requires/1», «proxy_cannot_sign_origin:ensures/1»,
        Elixir.Sipper.Auth.«scope_allows?/2», Erlang.erlang.«==/2»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )
  end

  # Single-value boundary verified as an example, as Lynx recommends.
  test "retries stop at the configured budget" do
    refute Auth.retry_allowed?(3)
    assert Auth.retry_allowed?(2)
  end
end
