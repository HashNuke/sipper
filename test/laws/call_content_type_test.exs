defmodule Sipper.Laws.CallContentTypeTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.CallContentType

  # Production scans a binary one byte at a time. Reject ASCII control
  # octets except horizontal tab. Syntax and UTF-8 use ExUnit fixtures.
  laws "managed call header octets" do
    law(preserve_pair(mime, bytes),
      ensures: CallContentType.offer({mime, bytes}, nil) == {mime, bytes},
      proof: ~LEAN"""
      simp [«preserve_pair:ensures/2», Elixir.Sipper.CallContentType.«offer/2»]
      """
    )

    law(control_boundary(octet),
      requires: is_integer(octet),
      ensures:
        CallContentType.allowed_octet?(octet) == (octet == 9 or (octet >= 32 and octet != 127)),
      proof: ~LEAN"""
      simp [«control_boundary:ensures/1», Elixir.Sipper.CallContentType.«allowed_octet?/1»,
        Erlang.erlang.«==/2», Erlang.erlang.«>=/2», Erlang.erlang.«/=/2»]
      split <;> simp_all
      split <;> simp_all
      """
    )
  end
end
