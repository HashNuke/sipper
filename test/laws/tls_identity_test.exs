defmodule Sipper.Laws.TLSIdentityTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.TLS.Identity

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
