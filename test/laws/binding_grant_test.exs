defmodule Sipper.Laws.BindingGrantTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.BindingGrant

  # RFC 3261 §10.2.3 and §10.3. The matched Contact's expires parameter is
  # the grant. A global Expires applies only when the Contact omits one.
  laws "managed binding grant selection" do
    law(contact_grant_wins(global, requested),
      ensures: BindingGrant.effective_grant(31, global, requested) == 31,
      proof: ~LEAN"""
      simp [«contact_grant_wins:ensures/2», Elixir.Sipper.BindingGrant.«effective_grant/3»]
      """
    )

    law(global_grant_is_fallback(requested),
      ensures: BindingGrant.effective_grant(nil, 60, requested) == 60,
      proof: ~LEAN"""
      simp [«global_grant_is_fallback:ensures/1»,
        Elixir.Sipper.BindingGrant.«effective_grant/3»]
      """
    )

    law(reject_bad_uuid(assigned),
      ensures: BindingGrant.assigned_name("uuid", assigned, false) == nil,
      proof: ~LEAN"""
      simp [«reject_bad_uuid:ensures/1», Elixir.Sipper.BindingGrant.«assigned_name/3»]
      """
    )

    law(no_address_transport(value),
      ensures: BindingGrant.aor_parameter?({"transport", value}) == false,
      proof: ~LEAN"""
      simp [«no_address_transport:ensures/1», Elixir.Sipper.BindingGrant.«aor_parameter?/1»]
      """
    )

    law(ordinary_excludes_outbound(instance, reg_id),
      ensures: BindingGrant.identity?(nil, {instance, reg_id}) == false,
      proof: ~LEAN"""
      simp [«ordinary_excludes_outbound:ensures/2», Elixir.Sipper.BindingGrant.«identity?/2»]
      """
    )

    law(outbound_key(instance, reg_id),
      ensures: BindingGrant.same_binding?({instance, reg_id}, {instance, reg_id}, false),
      proof: ~LEAN"""
      simp [«outbound_key:ensures/2», Elixir.Sipper.BindingGrant.«same_binding?/3», Elixir.Sipper.BindingGrant.«identity?/2», Erlang.erlang.«and/2», Lynx.Term.true]
      """
    )

    law(wrong_flow(instance),
      ensures: BindingGrant.identity?({instance, 1}, {instance, 2}) == false,
      proof: ~LEAN"""
      simp [«wrong_flow:ensures/1», Elixir.Sipper.BindingGrant.«identity?/2», Erlang.erlang.«and/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(removal_positive(seconds),
      requires: is_integer(seconds) and seconds > 0,
      ensures: BindingGrant.outcome(0, seconds) == :unconfirmed,
      proof: ~LEAN"""
      cases seconds <;> simp [«removal_positive:requires/1», Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false, Lynx.Except.andAlso] at requires
      simp [«removal_positive:ensures/1», Elixir.Sipper.BindingGrant.«outcome/2», Lynx.Term.true]
      all_goals split <;> simp_all <;> omega
      """
    )

    law(missing_expiry(requested),
      ensures: BindingGrant.effective_grant(nil, nil, requested) == :invalid_expiry,
      proof: ~LEAN"""
      simp [«missing_expiry:ensures/1»,
        Elixir.Sipper.BindingGrant.«effective_grant/3»]
      """
    )
  end
end
