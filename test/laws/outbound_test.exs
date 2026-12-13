defmodule Sipper.Laws.OutboundTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Outbound

  # Input domain: integer reg-ids and flow generations. Expected result: only
  # 1..2^31-1 are valid, and only the matching generation applies a disconnect.
  laws "outbound flow decisions" do
    law(reg_id_in_range(reg_id),
      requires: is_integer(reg_id) and reg_id >= 1 and reg_id <= 2_147_483_647,
      ensures: Outbound.valid_reg_id?(reg_id) == true,
      proof: ~LEAN"""
      simp only [«reg_id_in_range:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      simp [«reg_id_in_range:ensures/1», Elixir.Sipper.Outbound.«valid_reg_id?/1»]
      omega
      """
    )

    law(reg_id_zero_or_negative_is_invalid(reg_id),
      requires: is_integer(reg_id) and reg_id <= 0,
      ensures: Outbound.valid_reg_id?(reg_id) == false,
      proof: ~LEAN"""
      simp only [«reg_id_zero_or_negative_is_invalid:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      simp [«reg_id_zero_or_negative_is_invalid:ensures/1»,
        Elixir.Sipper.Outbound.«valid_reg_id?/1»]
      omega
      """
    )

    law(same_generation_applies(generation),
      requires: is_integer(generation),
      ensures: Outbound.disconnect_applies?(generation, generation) == true,
      proof: ~LEAN"""
      simp [«same_generation_applies:ensures/1», Elixir.Sipper.Outbound.«disconnect_applies?/2»]
      """
    )

    law(different_generation_is_stale(current, event),
      requires: is_integer(current) and is_integer(event) and current != event,
      ensures: Outbound.disconnect_applies?(current, event) == false,
      proof: ~LEAN"""
      simp only [«different_generation_is_stale:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      simp [«different_generation_is_stale:ensures/2»,
        Elixir.Sipper.Outbound.«disconnect_applies?/2»]
      omega
      """
    )
  end
end
