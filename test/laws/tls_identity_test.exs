defmodule Sipper.Laws.TLSIdentityTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.TLS.{Identity, Policy, Verify}

  laws "TLS version negotiation" do
    law(required_post_quantum(allow, available),
      ensures:
        Policy.select(allow, {:ok, :required}, available) ==
          case {allow, available} do
            {false, true} -> :post_quantum
            _ -> :error
          end,
      proof: ~LEAN"""
      simp [«required_post_quantum:ensures/2», Elixir.Sipper.TLS.Policy.«select/3», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all <;> split <;> simp_all
      """
    )

    law(only_explicit_compatibility(flag),
      ensures:
        Policy.versions(flag) ==
          if(flag === true, do: [:"tlsv1.3", :"tlsv1.2"], else: [:"tlsv1.3"]),
      proof: ~LEAN"""
      simp [«only_explicit_compatibility:ensures/1», Elixir.Sipper.TLS.Policy.«versions/1», Erlang.erlang.«=:=/2», Erlang.erlang.«==/2»]
      all_goals split <;> simp_all
      """
    )
  end

  # RFC 5922 §§7.1–7.3. Booleans denote eligible SIP names and exact
  # matches after DER parsing, DNS validation and ASCII case normalization.
  laws "SIP service authorization" do
    law(hostname_rejection(reference),
      ensures:
        Verify.event({:bad_cert, :hostname_check_failed}, reference) ==
          {:fail, :tls_identity},
      proof: ~LEAN"""
      simp [«hostname_rejection:ensures/1», Elixir.Sipper.TLS.Verify.«event/2», Erlang.erlang.«==/2»]
      """
    )

    law(conflicting_uri_prevents_fallback(dns_match),
      ensures: Identity.authorization(true, false, dns_match) == {:error, :tls_identity},
      proof: ~LEAN"""
      simp [«conflicting_uri_prevents_fallback:ensures/1», Elixir.Sipper.TLS.Identity.«authorization/3»]
      """
    )

    law(no_dns_match_without_uri(sip_match),
      ensures: Identity.authorization(false, sip_match, false) == {:error, :tls_identity},
      proof: ~LEAN"""
      simp [«no_dns_match_without_uri:ensures/1», Elixir.Sipper.TLS.Identity.«authorization/3»]
      """
    )

    law(extension_delegated(extension, reference),
      ensures:
        Verify.event({:extension, extension}, reference) ==
          {:unknown, reference},
      proof: ~LEAN"""
      simp [«extension_delegated:ensures/2», Elixir.Sipper.TLS.Verify.«event/2»]
      """
    )
  end

  # RFC 5630 §§3.1.4 and 5.1.1. For a SIPS URI, transport=tcp
  # selects TLS over TCP. An explicit UDP parameter always conflicts.
  laws "managed SIPS transport admission" do
    law(sips_rejects_forced_udp(transport),
      ensures: Sipper.Account.sips_transport_allowed?(transport, true) == false,
      proof: ~LEAN"""
      simp [«sips_rejects_forced_udp:ensures/1», Elixir.Sipper.Account.«sips_transport_allowed?/2»]
      """
    )

    law(sips_requires_tls(transport),
      ensures: Sipper.Account.sips_transport_allowed?(transport, false) == (transport == :tls),
      proof: ~LEAN"""
      simp [«sips_requires_tls:ensures/1», Elixir.Sipper.Account.«sips_transport_allowed?/2»,
        Elixir.Sipper.TLS.Identity.«secure_route?/2», Erlang.erlang.«==/2»]
      """
    )
  end

  # RFC 3261 §17.1.2.2. UDP is the only unreliable client transport.
  laws "SIP stream reliability" do
    law(stopped_stream_cannot_dial(now, deadline),
      ensures: Sipper.Endpoint.dial_allowed?(false, now, deadline) == false,
      proof: ~LEAN"""
      simp [«stopped_stream_cannot_dial:ensures/2», Elixir.Sipper.Endpoint.«dial_allowed?/3»]
      """
    )

    law(stream_invite_requires_preparation(transport),
      requires: transport == :tcp or transport == :tls,
      ensures: Sipper.Endpoint.reliable_transport?(transport),
      proof: ~LEAN"""
      simp [«stream_invite_requires_preparation:requires/1», Lynx.Term.true] at requires
      simp [«stream_invite_requires_preparation:ensures/1», Elixir.Sipper.Endpoint.«reliable_transport?/1», Erlang.erlang.«/=/2»]
      intro h; subst transport; simp at requires
      """
    )

    law(stream_uses_reliable_timers(transport),
      ensures: Sipper.Endpoint.reliable_transport?(transport) == (transport != :udp),
      proof: ~LEAN"""
      simp [«stream_uses_reliable_timers:ensures/1», Elixir.Sipper.Endpoint.«reliable_transport?/1», Erlang.erlang.«/=/2»]
      """
    )
  end

  # RFC 5630 §5.1.1. A TLS account must resolve and start only TLS endpoints,
  # whether TLS was explicit or inferred from the SIPS address of record.
  laws "managed TLS discovery" do
    law(only_tls_endpoints(explicit),
      ensures: Sipper.Account.discovery_transports(:tls, explicit) == [:tls],
      proof: ~LEAN"""
      simp [«only_tls_endpoints:ensures/1», Elixir.Sipper.Account.«discovery_transports/2»]
      """
    )
  end

  # For every logical target and configured proxy, the route service
  # supplies the TLS identity before any socket or DNS substitution.
  laws "TLS route identity" do
    law(direct_service_is_original(target),
      ensures: Identity.reference_service(target, nil) == target,
      proof: ~LEAN"""
      simp [«direct_service_is_original:ensures/1», Elixir.Sipper.TLS.Identity.«reference_service/2»]
      """
    )

    law(proxy_is_its_own_service(target, proxy),
      requires: is_binary(proxy),
      ensures: Identity.reference_service(target, proxy) == proxy,
      proof: ~LEAN"""
      simp only [«proxy_is_its_own_service:requires/2»] at requires
      cases proxy <;> simp [Erlang.erlang.«is_binary/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«proxy_is_its_own_service:ensures/2», Elixir.Sipper.TLS.Identity.«reference_service/2»]
      """
    )
  end

  # RFC 5922 §7.1: identity comparison is exact; a suffix or wildcard cannot
  # authorize another service.
  laws "exact identity comparison" do
    law(identity_comparison_is_exact(reference, presented),
      ensures: Identity.identity_equal?(reference, presented) == (reference == presented),
      proof: ~LEAN"""
      simp [«identity_comparison_is_exact:ensures/2»,
        Elixir.Sipper.TLS.Identity.«identity_equal?/2», Erlang.erlang.«==/2»]
      """
    )
  end

  # Single-value boundaries verified as examples, as Lynx recommends.
  describe "secure route boundaries" do
    test "a secure route accepts TLS and rejects plaintext transports" do
      assert Identity.secure_route?(true, :tls)
      refute Identity.secure_route?(true, :udp)
      refute Identity.secure_route?(true, :tcp)
    end

    test "a plain route adds no transport restriction" do
      assert Identity.secure_route?(false, :tls)
      assert Identity.secure_route?(false, :udp)
      assert Identity.secure_route?(false, :tcp)
    end
  end
end
