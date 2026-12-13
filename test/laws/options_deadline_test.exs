defmodule Sipper.Laws.OptionsDeadlineTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Endpoint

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
