defmodule Sipper.Laws.AccountTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Account

  # API-000 fixed socket admission. OTP validates the address tuple.
  # A valid IP still requires a usable, nonzero port.
  laws "managed fixed sockets" do
    law(invalid_ip_refused(port),
      requires: is_integer(port),
      ensures: not Account.fixed_socket_allowed?(false, port),
      proof: ~LEAN"""
      simp [«invalid_ip_refused:ensures/1», Elixir.Sipper.Account.«fixed_socket_allowed?/2»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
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
        Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(plain_request_is_never_refused(secure_transport?),
      ensures: not Account.secure_refusal?(false, secure_transport?),
      proof: ~LEAN"""
      simp [«plain_request_is_never_refused:ensures/1»,
        Elixir.Sipper.Account.«secure_refusal?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true, Lynx.Term.false]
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
end
