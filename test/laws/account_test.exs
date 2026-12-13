defmodule Sipper.Laws.AccountTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Account
  alias Sipper.Credential

  # RFC 5954 §4.2. Parsing an address to a tuple is an OTP boundary tested
  # with alternate spellings. For every parsed host and scheme the key must
  # retain that host and distinguish an omitted port from explicit 5060.
  laws "managed credential service keys" do
    law(default_service_port(scheme, host),
      ensures: Credential.service_key(scheme, {:ok, host}, nil) == {scheme, host, :default},
      proof: ~LEAN"""
      simp [«default_service_port:ensures/2», Elixir.Sipper.Credential.«service_key/3»]
      """
    )

    law(explicit_service_port(scheme, host),
      ensures: Credential.service_key(scheme, {:ok, host}, 5060) == {scheme, host, 5060},
      proof: ~LEAN"""
      simp [«explicit_service_port:ensures/2», Elixir.Sipper.Credential.«service_key/3»]
      """
    )

    law(invalid_service_host(scheme, port),
      ensures: Credential.service_key(scheme, :error, port) == nil,
      proof: ~LEAN"""
      simp [«invalid_service_host:ensures/2», Elixir.Sipper.Credential.«service_key/3»]
      """
    )
  end

  # RFC 3263 §§4.1–4.2 and API-001. A proxy changes the service being
  # resolved, independent of the request target retained by the operation.
  laws "managed discovery service" do
    law(resolve_target_without_proxy(target),
      ensures: Account.discovery_service(target, nil) == target,
      proof: ~LEAN"""
      simp [«resolve_target_without_proxy:ensures/1», Elixir.Sipper.Account.«discovery_service/2»]
      """
    )

    law(resolve_proxy_when_present(target, proxy),
      requires: is_binary(proxy),
      ensures: Account.discovery_service(target, proxy) == proxy,
      proof: ~LEAN"""
      simp only [«resolve_proxy_when_present:requires/2»] at requires
      cases proxy <;> simp [Erlang.erlang.«is_binary/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«resolve_proxy_when_present:ensures/2», Elixir.Sipper.Account.«discovery_service/2»]
      """
    )

    law(discovery_forbids_fixed_hop,
      ensures: not Account.route_compatible?(:rfc3263, true),
      proof: ~LEAN"""
      simp [«discovery_forbids_fixed_hop:ensures/0», Elixir.Sipper.Account.«route_compatible?/2»,
        Erlang.erlang.«not/1», Lynx.Term.true]
      """
    )
  end

  # API-000 classifies failures by when delivery was possible. OTP
  # message ordering and correlation propagation are covered by ExUnit.
  laws "OPTIONS admission uncertainty" do
    law(loss_at_lookup,
      ensures: Account.admission_loss(:lookup) == :ua_down,
      proof: ~LEAN"""
      simp [«loss_at_lookup:ensures/0», Elixir.Sipper.Account.«admission_loss/1»]
      """
    )

    law(loss_after_submission,
      ensures: Account.admission_loss(:submitted) == :admission_unknown,
      proof: ~LEAN"""
      simp [«loss_after_submission:ensures/0», Elixir.Sipper.Account.«admission_loss/1»]
      """
    )
  end

  # API-000 fixed socket admission. OTP validates the address tuple.
  # A valid IP still requires a usable, nonzero port.
  laws "managed fixed sockets" do
    law(invalid_ip_refused(port),
      requires: is_integer(port),
      ensures: not Account.fixed_socket_allowed?(false, port),
      proof: ~LEAN"""
      simp [«invalid_ip_refused:ensures/1», Elixir.Sipper.Account.«fixed_socket_allowed?/2»,
        Erlang.erlang.«not/1», Lynx.Term.true]
      """
    )

    law(valid_ip_requires_usable_port(port),
      requires: is_integer(port),
      ensures: Account.fixed_socket_allowed?(true, port) == (port >= 1 and port <= 65_535),
      proof: ~LEAN"""
      simp [«valid_ip_requires_usable_port:ensures/1», Elixir.Sipper.Account.«fixed_socket_allowed?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2», Erlang.erlang.«>=/2»]
      split <;> simp_all
      """
    )
  end

  # API-000. A destination must share the local bind's address family before
  # any packet is written.
  laws "bind compatibility" do
    law(ipv4_bind_accepts_ipv4,
      ensures: Account.bind_compatible?({127, 0, 0, 1}, {192, 0, 2, 1}) == true,
      proof: ~LEAN"""
      simp [«ipv4_bind_accepts_ipv4:ensures/0»,
        Elixir.Sipper.Account.«bind_compatible?/2», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.integer, Lynx.Term.true]
      """
    )

    law(ipv4_bind_rejects_ipv6,
      ensures: Account.bind_compatible?({127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}) == false,
      proof: ~LEAN"""
      simp [«ipv4_bind_rejects_ipv6:ensures/0»,
        Elixir.Sipper.Account.«bind_compatible?/2», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.integer, Lynx.Term.true, Lynx.Term.false]
      """
    )
  end

  # RFC 3261 §8.1.2 and API-000. A direct proxy's socket override must
  # survive selection exactly, but never override secure route refusal.
  laws "direct proxy sockets" do
    law(secure_refusal_wins(hop),
      ensures: Account.proxy_socket(true, hop) == :refuse,
      proof: ~LEAN"""
      simp [«secure_refusal_wins:ensures/1», Elixir.Sipper.Account.«proxy_socket/2»]
      """
    )

    law(allowed_route_preserves_pin(ip, port),
      ensures: Account.proxy_socket(false, {ip, port}) == {ip, port},
      proof: ~LEAN"""
      simp [«allowed_route_preserves_pin:ensures/2», Elixir.Sipper.Account.«proxy_socket/2»]
      """
    )
  end

  # Input domain: any boolean secure-request flag and any transport security.
  # Expected result: a secure request is refused on a plaintext transport and
  # allowed on a secure one; a plain request is never refused by this rule.
  laws "direct account admission decisions" do
    law(secure_request_refuses_plaintext,
      ensures: Account.secure_refusal?(true, false),
      proof: ~LEAN"""
      simp [«secure_request_refuses_plaintext:ensures/0»,
        Elixir.Sipper.Account.«secure_refusal?/2»]
      """
    )

    law(secure_request_allows_secure_transport,
      ensures: not Account.secure_refusal?(true, true),
      proof: ~LEAN"""
      simp [«secure_request_allows_secure_transport:ensures/0»,
        Elixir.Sipper.Account.«secure_refusal?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true]
      """
    )

    law(plain_request_is_never_refused(secure_transport?),
      ensures: not Account.secure_refusal?(false, secure_transport?),
      proof: ~LEAN"""
      simp [«plain_request_is_never_refused:ensures/1»,
        Elixir.Sipper.Account.«secure_refusal?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true]
      """
    )

    law(sips_proxy_refuses_plaintext,
      ensures: Account.proxy_refusal?(true, false),
      proof: ~LEAN"""
      simp [«sips_proxy_refuses_plaintext:ensures/0»,
        Elixir.Sipper.Account.«proxy_refusal?/2»]
      """
    )

    law(sips_proxy_allows_tls,
      ensures: not Account.proxy_refusal?(true, true),
      proof: ~LEAN"""
      simp [«sips_proxy_allows_tls:ensures/0»,
        Elixir.Sipper.Account.«proxy_refusal?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true]
      """
    )

    law(sip_proxy_is_never_refused(secure_transport?),
      ensures: not Account.proxy_refusal?(false, secure_transport?),
      proof: ~LEAN"""
      simp [«sip_proxy_is_never_refused:ensures/1»,
        Elixir.Sipper.Account.«proxy_refusal?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true]
      """
    )

    law(disabled_auth_is_required_for_401_and_407,
      ensures:
        Account.auth_outcome(401, :none, true, false, true) == :auth_required and
          Account.auth_outcome(407, :none, true, false, true) == :auth_required,
      proof: ~LEAN"""
      simp [«disabled_auth_is_required_for_401_and_407:ensures/0»,
        Elixir.Sipper.Account.«auth_outcome/5»]
      """
    )

    law(no_proxy_407_is_scope,
      ensures: Account.auth_outcome(407, :account, false, false, true) == :auth_scope,
      proof: ~LEAN"""
      simp [«no_proxy_407_is_scope:ensures/0»,
        Elixir.Sipper.Account.«auth_outcome/5»]
      """
    )

    law(filtered_service_is_scope,
      ensures: Account.auth_outcome(401, :account, true, true, true) == :auth_scope,
      proof: ~LEAN"""
      simp [«filtered_service_is_scope:ensures/0»,
        Elixir.Sipper.Account.«auth_outcome/5»]
      """
    )
  end

  # Given service-filtered credentials, only an exact role and realm
  # match can make a supported challenge eligible. Parsing is an ExUnit boundary.
  laws "managed challenge scope" do
    law(matching_challenge(role, realm),
      ensures: Account.challenge_matches?(role, realm, role, realm),
      proof: ~LEAN"""
      simp [«matching_challenge:ensures/2», Elixir.Sipper.Account.«challenge_matches?/4»]
      """
    )

    law(other_realm_excluded(realm, other),
      requires: realm != other,
      ensures: not Account.challenge_matches?(:origin, realm, :origin, other),
      proof: ~LEAN"""
      simp [«other_realm_excluded:requires/2», «other_realm_excluded:ensures/2»,
        Elixir.Sipper.Account.«challenge_matches?/4», Erlang.erlang.«==/2»,
        Erlang.erlang.«/=/2», Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(proxy_cannot_match_origin(realm),
      ensures: not Account.challenge_matches?(:proxy, realm, :origin, realm),
      proof: ~LEAN"""
      simp [«proxy_cannot_match_origin:ensures/1»,
        Elixir.Sipper.Account.«challenge_matches?/4», Erlang.erlang.«not/1»,
        Lynx.Term.true, Lynx.Term.false]
      rfl
      """
    )
  end
end
