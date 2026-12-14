defmodule Sipper.Laws.OptionsDeadlineTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Endpoint

  laws "OPTIONS size route" do
    law(only_permitted_udp_upgrade(allowed),
      requires: is_boolean(allowed),
      ensures: Sipper.Account.size_transport(:udp, allowed) == if(allowed, do: :tcp, else: nil),
      proof: ~LEAN"""
      simp only [«only_permitted_udp_upgrade:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«only_permitted_udp_upgrade:ensures/1»,
        Elixir.Sipper.Account.«size_transport/2», Lynx.Term.true, Lynx.Term.false]
      """
    )
  end

  # RFC 3261 §18.1.1 at unknown path MTU. The byte count comes from the
  # serialized message, including any newly generated Digest headers.
  laws "Managed datagram size" do
    law(structural_limit_stops(fits),
      ensures: Endpoint.request_size(false, fits) == :message_limit,
      proof: ~LEAN"""
      simp [«structural_limit_stops:ensures/1», Elixir.Sipper.Endpoint.«request_size/2»]
      """
    )

    law(signed_invite_limit(bytes),
      requires: is_integer(bytes),
      ensures: Endpoint.signed_fits?(true, nil, :udp, bytes) == bytes <= 1_300,
      proof: ~LEAN"""
      simp [«signed_invite_limit:ensures/1», Elixir.Sipper.Endpoint.«signed_fits?/4», Elixir.Sipper.Endpoint.«fits_transport?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2»]
      """
    )

    law(udp_limit(bytes),
      requires: is_integer(bytes),
      ensures: Endpoint.fits_transport?(:udp, bytes) == bytes <= 1_300,
      proof: ~LEAN"""
      simp [«udp_limit:ensures/1», Elixir.Sipper.Endpoint.«fits_transport?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2»]
      """
    )

    law(tcp_is_a_stream(bytes),
      requires: is_integer(bytes),
      ensures: Endpoint.fits_transport?(:tcp, bytes) == true,
      proof: ~LEAN"""
      simp [«tcp_is_a_stream:ensures/1», Elixir.Sipper.Endpoint.«fits_transport?/2»]
      """
    )
  end

  # API-000 and API-001 use absolute monotonic milliseconds, which may be
  # negative. A raw transaction has no managed OPTIONS deadline.
  laws "OPTIONS write boundary" do
    law(before_expiry(now, deadline),
      requires: is_integer(now) and is_integer(deadline),
      ensures: Endpoint.write_open?(now, deadline) == now < deadline,
      proof: ~LEAN"""
      cases now <;> simp [«before_expiry:requires/2», Erlang.erlang.«is_integer/1»,
        Lynx.Except.andAlso, Lynx.Term.true, Lynx.Term.false] at requires
      cases deadline <;> simp at requires
      simp [«before_expiry:ensures/2», Elixir.Sipper.Endpoint.«write_open?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      """
    )

    law(unmanaged_request(now),
      requires: is_integer(now),
      ensures: Endpoint.write_open?(now, nil) == true,
      proof: ~LEAN"""
      simp [«unmanaged_request:ensures/1», Elixir.Sipper.Endpoint.«write_open?/2»]
      """
    )
  end
end
