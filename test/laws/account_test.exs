defmodule Sipper.Laws.AccountTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Account

  # RFC 3263 §§4.1–4.2 and API-001. A proxy changes the service being
  # resolved, independent of the request target retained by the operation.
  laws "managed discovery service" do
    law(resolve_target_without_proxy(target),
      ensures: Account.discovery_service(target, nil) == target,
      proof: ~LEAN"""
      simp [«resolve_target_without_proxy:ensures/1», Elixir.Sipper.Account.«discovery_service/2»]
      """
    )

    law(resolve_proxy_when_present(target, proxy),
      requires: is_binary(proxy),
      ensures: Account.discovery_service(target, proxy) == proxy,
      proof: ~LEAN"""
      simp only [«resolve_proxy_when_present:requires/2»] at requires
      cases proxy <;> simp [Erlang.erlang.«is_binary/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«resolve_proxy_when_present:ensures/2», Elixir.Sipper.Account.«discovery_service/2»]
      """
    )

    law(discovery_forbids_fixed_hop,
      ensures: not Account.route_compatible?(:rfc3263, true),
      proof: ~LEAN"""
      simp [«discovery_forbids_fixed_hop:ensures/0», Elixir.Sipper.Account.«route_compatible?/2»,
        Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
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
