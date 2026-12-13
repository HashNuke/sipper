defmodule Sipper.Laws.AuthTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Auth

  laws "authentication retry budget" do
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

    law(retry_stops_at_budget,
      ensures: not Auth.retry_allowed?(3),
      proof: ~LEAN"""
      simp [«retry_stops_at_budget:ensures/0», Elixir.Sipper.Auth.«retry_allowed?/1»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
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
end
