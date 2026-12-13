defmodule Sipper.Laws.TLSIdentityTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.TLS.Identity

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

  # Input domain: whether the request requires a secure route. Expected result:
  # a secure request accepts only TLS; a plain request adds no restriction.
  laws "secure route admission" do
    law(secure_request_accepts_tls,
      ensures: Identity.secure_route?(true, :tls) == true,
      proof: ~LEAN"""
      simp [«secure_request_accepts_tls:ensures/0», Elixir.Sipper.TLS.Identity.«secure_route?/2»]
      """
    )

    law(secure_request_rejects_udp,
      ensures: Identity.secure_route?(true, :udp) == false,
      proof: ~LEAN"""
      simp [«secure_request_rejects_udp:ensures/0», Elixir.Sipper.TLS.Identity.«secure_route?/2»]
      """
    )

    law(secure_request_rejects_tcp,
      ensures: Identity.secure_route?(true, :tcp) == false,
      proof: ~LEAN"""
      simp [«secure_request_rejects_tcp:ensures/0», Elixir.Sipper.TLS.Identity.«secure_route?/2»]
      """
    )
  end
end
