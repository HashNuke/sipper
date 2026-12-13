defmodule Sipper.Laws.OutboundTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Outbound

  # Input domain: integer reg-ids and flow generations. Expected result: only
  # 1..2^31-1 are valid, and only the matching generation applies a disconnect.
  laws "outbound flow decisions" do
    law(valid_reg_id_bounds,
      ensures:
        Outbound.valid_reg_id?(1) == true and
          Outbound.valid_reg_id?(2_147_483_647) == true,
      proof: ~LEAN"""
      simp [«valid_reg_id_bounds:ensures/0», Elixir.Sipper.Outbound.«valid_reg_id?/1»]
      """
    )

    law(reg_id_out_of_range_is_invalid,
      ensures:
        Outbound.valid_reg_id?(0) == false and Outbound.valid_reg_id?(-1) == false and
          Outbound.valid_reg_id?(2_147_483_648) == false,
      proof: ~LEAN"""
      simp [«reg_id_out_of_range_is_invalid:ensures/0»,
        Elixir.Sipper.Outbound.«valid_reg_id?/1»]
      """
    )

    law(same_generation_applies(generation),
      requires: is_integer(generation),
      ensures: Outbound.disconnect_applies?(generation, generation) == true,
      proof: ~LEAN"""
      simp [«same_generation_applies:ensures/1», Elixir.Sipper.Outbound.«disconnect_applies?/2»]
      """
    )

    law(stale_generation_is_ignored,
      ensures: Outbound.disconnect_applies?(1, 2) == false,
      proof: ~LEAN"""
      simp [«stale_generation_is_ignored:ensures/0»,
        Elixir.Sipper.Outbound.«disconnect_applies?/2»]
      """
    )
  end
end
