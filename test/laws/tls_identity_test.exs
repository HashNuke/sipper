defmodule Sipper.Laws.TLSIdentityTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.TLS.Identity

  # RFC 3261 §17.1.2.2. UDP is the only unreliable client transport.
  laws "SIP stream reliability" do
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
