defmodule Sipper.Laws.AccountTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Account
  alias Sipper.Credential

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
  end
end
