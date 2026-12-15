defmodule Sipper.Laws.AccountTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Account
  alias Sipper.Credential

  laws "Registration Contact compatibility" do
    law(only_on_tls(t, direct, sip),
      requires: direct in [true, false] and sip in [true, false],
      ensures: Account.legacy_contact_allowed?(t, direct, sip) == (t === :tls and direct and sip),
      proof: ~LEAN"""
      simp [«only_on_tls:requires/3», Lynx.Term.true] at requires
      by_cases transport : t = Lynx.Term.atom "tls" <;>
        by_cases d : direct = Lynx.Term.atom "true" <;>
        by_cases s : sip = Lynx.Term.atom "true" <;>
        simp_all [«only_on_tls:ensures/3», Elixir.Sipper.Account.«legacy_contact_allowed?/3»,
          Erlang.erlang.«=:=/2», Lynx.Term.true] <;> rfl
      """
    )
  end

  laws "Calling number admission" do
    law(only_direct_tls(transport, routing, valid),
      requires: valid in [true, false],
      ensures:
        Account.calling_number_allowed?(transport, routing, valid) ==
          (transport === :tls and routing === :direct and valid),
      proof: ~LEAN"""
      simp [«only_direct_tls:requires/3», Lynx.Term.true] at requires
      by_cases t : transport = Lynx.Term.atom "tls" <;>
        by_cases r : routing = Lynx.Term.atom "direct" <;>
        by_cases v : valid = Lynx.Term.atom "true" <;>
        simp_all [«only_direct_tls:ensures/3», Elixir.Sipper.Account.«calling_number_allowed?/3»,
          Erlang.erlang.«=:=/2», Lynx.Term.true] <;> rfl
      """
    )
  end

  laws "OPTIONS admission work" do
    law(bracketed_address(reserved),
      ensures: Sipper.Address.form_allowed?(true, reserved) == true,
      proof: ~LEAN"""
      simp [«bracketed_address:ensures/1», Elixir.Sipper.Address.«form_allowed?/2»]
      """
    )

    law(bare_address(reserved),
      ensures: Sipper.Address.form_allowed?(false, reserved) == (reserved == false),
      proof: ~LEAN"""
      simp [«bare_address:ensures/1», Elixir.Sipper.Address.«form_allowed?/2», Erlang.erlang.«==/2», Lynx.Term.true,Lynx.Term.false]
      all_goals split <;> simp_all
      """
    )

    law(reject_multicast(method),
      ensures: Sipper.SecureRoute.probe_parameters?(true, method) == false,
      proof: ~LEAN"""
      simp [«reject_multicast:ensures/1», Elixir.Sipper.SecureRoute.«probe_parameters?/2»]
      """
    )

    law(reject_uri_method(multicast),
      ensures: Sipper.SecureRoute.probe_parameters?(multicast, true) == false,
      proof: ~LEAN"""
      simp [«reject_uri_method:ensures/1», Elixir.Sipper.SecureRoute.«probe_parameters?/2»]
      """
    )

    law(unrelated_probe(valid),
      ensures: Sipper.Endpoint.probe_response(false, valid) == :ignore,
      proof: ~LEAN"""
      simp [«unrelated_probe:ensures/1», Elixir.Sipper.Endpoint.«probe_response/2»]
      """
    )

    law(matched_probe(valid),
      ensures:
        Sipper.Endpoint.probe_response(true, valid) ==
          if(valid == true, do: :accept, else: :malformed_response),
      proof: ~LEAN"""
      simp [«matched_probe:ensures/1», Elixir.Sipper.Endpoint.«probe_response/2», Erlang.erlang.«==/2», Lynx.Term.true, Lynx.Term.false]
      <;> split <;> simp_all
      """
    )

    law(rejected_probe(error, state),
      ensures: Account.probe_work({:error, error, state}) == [],
      proof: ~LEAN"""
      simp [«rejected_probe:ensures/2», Elixir.Sipper.Account.«probe_work/1»]
      """
    )
  end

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
    law(inherit_transport(transport),
      ensures: Account.route_transport(transport, nil) == transport,
      proof: ~LEAN"""
      simp [«inherit_transport:ensures/1», Elixir.Sipper.Account.«route_transport/2»]
      """
    )

    law(proxy_transport(transport),
      ensures: Account.route_transport(nil, transport) == transport,
      proof: ~LEAN"""
      simp [«proxy_transport:ensures/1», Elixir.Sipper.Account.«route_transport/2»]
      all_goals split <;> simp_all
      """
    )

    law(conflicting_transport(transport),
      ensures:
        Account.route_transport("tcp", "udp") == :conflict and
          Account.route_transport("udp", "tcp") == :conflict and
          Account.route_transport(transport, transport) == transport,
      proof: ~LEAN"""
      simp [«conflicting_transport:ensures/1», Elixir.Sipper.Account.«route_transport/2»]
      all_goals split <;> simp_all
      all_goals rfl
      """
    )

    law(no_empty_uri_user(host),
      ensures: Account.valid_service_host?(host, "") == false,
      proof: ~LEAN"""
      simp [«no_empty_uri_user:ensures/1», Elixir.Sipper.Account.«valid_service_host?/2»]
      """
    )

    law(tls_service_scheme(scheme),
      ensures: Account.discovery_scheme(scheme, [:tls]) == "sips",
      proof: ~LEAN"""
      simp [«tls_service_scheme:ensures/1», Elixir.Sipper.Account.«discovery_scheme/2»]
      """
    )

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
  end

  # API-000 fixed socket admission. OTP validates the address tuple.
  # A valid IP still requires a usable, nonzero port.
  laws "managed fixed sockets" do
    law(wildcard_v4_is_never_advertised(port),
      requires: is_integer(port),
      ensures: not Account.advertised_allowed?({:ok, {0, 0, 0, 0}}, port),
      proof: ~LEAN"""
      simp [«wildcard_v4_is_never_advertised:ensures/1», Elixir.Sipper.Account.«advertised_allowed?/2»,
        Elixir.Sipper.Account.«wildcard?/1», Elixir.Sipper.Account.«fixed_socket_allowed?/2»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(wildcard_v6_is_never_advertised(port),
      requires: is_integer(port),
      ensures: not Account.advertised_allowed?({:ok, {0, 0, 0, 0, 0, 0, 0, 0}}, port),
      proof: ~LEAN"""
      simp [«wildcard_v6_is_never_advertised:ensures/1», Elixir.Sipper.Account.«advertised_allowed?/2»,
        Elixir.Sipper.Account.«wildcard?/1», Elixir.Sipper.Account.«fixed_socket_allowed?/2»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
      """
    )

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
    law(ipv4_bind_accepts_ipv4(a, b, c, d, e, f, g, h),
      ensures: Account.bind_compatible?({a, b, c, d}, {e, f, g, h}) == true,
      proof: ~LEAN"""
      simp [«ipv4_bind_accepts_ipv4:ensures/8»,
        Elixir.Sipper.Account.«bind_compatible?/2», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.true]
      """
    )

    law(mixed_bind_family_is_rejected(a, b, c, d, e, f, g, h),
      ensures: Account.bind_compatible?({a, b, c, d}, {e, f, g, h, e, f, g, h}) == false,
      proof: ~LEAN"""
      simp [«mixed_bind_family_is_rejected:ensures/8»,
        Elixir.Sipper.Account.«bind_compatible?/2», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.true, Lynx.Term.false]
      """
    )
  end

  # API-000 bind selection. A loopback bind never sends off host; a wildcard
  # bind accepts any destination of its address family.
  laws "bind reachability" do
    law(loopback_bind_accepts_loopback(a, b, c),
      ensures: Account.bind_allows?({127, 0, 0, 1}, {127, a, b, c}) == true,
      proof: ~LEAN"""
      simp [«loopback_bind_accepts_loopback:ensures/3»,
        Elixir.Sipper.Account.«bind_allows?/2», Elixir.Sipper.Account.«bind_compatible?/2»,
        Elixir.Sipper.Account.«loopback?/1», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.true]
      """
    )

    law(loopback_bind_rejects_off_host(d),
      ensures: Account.bind_allows?({127, 0, 0, 1}, {192, 0, 2, d}) == false,
      proof: ~LEAN"""
      simp [«loopback_bind_rejects_off_host:ensures/1»,
        Elixir.Sipper.Account.«bind_allows?/2», Elixir.Sipper.Account.«bind_compatible?/2»,
        Elixir.Sipper.Account.«loopback?/1», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.true]
      """
    )

    law(wildcard_bind_accepts_ipv4(d),
      ensures: Account.bind_allows?({0, 0, 0, 0}, {192, 0, 2, d}) == true,
      proof: ~LEAN"""
      simp [«wildcard_bind_accepts_ipv4:ensures/1»,
        Elixir.Sipper.Account.«bind_allows?/2», Elixir.Sipper.Account.«bind_compatible?/2»,
        Elixir.Sipper.Account.«loopback?/1», Erlang.erlang.«tuple_size/1»,
        Erlang.erlang.«==/2», Lynx.Term.true]
      """
    )
  end

  # RFC 5630 §5.1.1 and the managed OPTIONS policy. For each 3xx code
  # the operation ends with the original status. Parsing the original URI
  # and classifying the Contact list are covered by the TLS peer tests.
  laws "redirect classification" do
    law(sips_refuses_downgrade(code),
      ensures:
        Account.redirect_outcome(true, :insecure_only, code) ==
          {:secure_route_required, :route, code},
      proof: ~LEAN"""
      simp [«sips_refuses_downgrade:ensures/1», Elixir.Sipper.Account.«redirect_outcome/3»]
      """
    )

    law(other_redirects_are_final(secure?, code),
      ensures: Account.redirect_outcome(secure?, :other, code) == {:sip_final, :options, code},
      proof: ~LEAN"""
      simp [«other_redirects_are_final:ensures/2», Elixir.Sipper.Account.«redirect_outcome/3»]
      """
    )

    law(plain_sip_is_terminal(code),
      ensures:
        Account.redirect_outcome(false, :insecure_only, code) == {:sip_final, :options, code},
      proof: ~LEAN"""
      simp [«plain_sip_is_terminal:ensures/1», Elixir.Sipper.Account.«redirect_outcome/3»]
      """
    )
  end

  # RFC 3261 §8.1.2 and API-000. A direct proxy's socket override must
  # survive selection exactly, but never override secure route refusal.
  laws "direct proxy sockets" do
    law(unsafe_registration_service(transport),
      ensures: Account.refuse_service?("sips", transport, true) == true,
      proof: ~LEAN"""
      simp [«unsafe_registration_service:ensures/1», Elixir.Sipper.Account.«refuse_service?/3»]
      """
    )

    law(secure_registration_refusal(compatible),
      ensures: Account.registration_policy(true, compatible) == :secure_route_required,
      proof: ~LEAN"""
      simp [«secure_registration_refusal:ensures/1», Elixir.Sipper.Account.«registration_policy/2»]
      """
    )

    law(registration_pin(address, port, other),
      requires: port !== other,
      ensures: Account.registration_pin?({address, port}, {address, other}) == false,
      proof: ~LEAN"""
      simp [«registration_pin:requires/3», «registration_pin:ensures/3»,
        Elixir.Sipper.Account.«registration_pin?/2», Erlang.erlang.«=/=/2», Erlang.erlang.«=:=/2», Lynx.Term.true] at *
      split <;> simp_all
      """
    )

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
    law(plain_request_is_never_refused(secure_transport?),
      ensures: not Account.secure_refusal?(false, secure_transport?),
      proof: ~LEAN"""
      simp [«plain_request_is_never_refused:ensures/1»,
        Elixir.Sipper.Account.«secure_refusal?/2», Erlang.erlang.«not/1»,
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

  # Single-value boundaries verified as examples, as Lynx recommends for
  # zero-variable laws. The universal branches remain Lean laws above.
  describe "documented admission boundaries" do
    test "discovery routing forbids a fixed hop" do
      refute Account.route_compatible?(:rfc3263, true)
    end

    test "a lookup loss is a down account and a submitted loss is unknown" do
      assert Account.admission_loss(:lookup) == :ua_down
      assert Account.admission_loss(:submitted) == :admission_unknown
    end

    test "a secure request is refused on plaintext and allowed on TLS" do
      assert Account.secure_refusal?(true, false)
      refute Account.secure_refusal?(true, true)
      refute Account.secure_refusal?(false, true)
      refute Account.secure_refusal?(false, false)
    end

    test "a SIPS proxy is refused on plaintext and allowed on TLS" do
      assert Account.proxy_refusal?(true, false)
      refute Account.proxy_refusal?(true, true)
      refute Account.proxy_refusal?(false, true)
      refute Account.proxy_refusal?(false, false)
    end

    test "a filtered service is out of scope" do
      assert Account.auth_outcome(401, :account, true, true, true) == :auth_scope
    end

    test "disabled authentication requires a challenge for 401 and 407" do
      assert Account.auth_outcome(401, :none, true, false, true) == :auth_required
      assert Account.auth_outcome(407, :none, true, false, true) == :auth_required
    end

    test "a 407 without a configured proxy is out of scope" do
      assert Account.auth_outcome(407, :account, false, false, true) == :auth_scope
    end
  end
end
