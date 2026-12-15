defmodule Sipper.Laws.AckRetirementTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Ack

  # For every ACK key, including nil fields, only Call-ID and INVITE
  # CSeq determine the retirement group. The tags still select replay.
  laws "RFC 6026 section 7.2 INVITE retirement" do
    law(retirement_group(id, local, remote, number),
      ensures: Ack.invite_key({id, local, remote, number}) == {id, number},
      proof: ~LEAN"""
      simp [«retirement_group:ensures/4», Elixir.Sipper.Ack.«invite_key/1»]
      """
    )
  end
end
