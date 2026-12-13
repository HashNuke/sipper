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
