defmodule Sipper.Protocol.StunTransactionsTest do
  use ExUnit.Case, async: true
  alias Sipper.Stun
  @id <<1::96>>
  @cookie 0x2112A442
  @mapped <<32::16, 8::16, 0, 1, 0x2113::16, 0x5E12A443::32>>
  @address {{127, 0, 0, 1}, 1}

  @spec packet(binary(), non_neg_integer()) :: binary()
  defp packet(attrs, kind \\ 0x101),
    do: <<kind::16, byte_size(attrs)::16, @cookie::32, @id::binary, attrs::binary>>

  test "a fresh Binding request has no attributes and a 96 bit identifier" do
    {id, bytes} = Stun.request()
    assert <<1::16, 0::16, @cookie::32, ^id::binary-size(12)>> = bytes
    refute id == elem(Stun.request(), 0)
  end

  test "only an exact Binding response completes the transaction" do
    response = packet(@mapped)
    assert Stun.response(response, @id) == {:ok, @address}
    assert Stun.response(response, <<2::96>>) == :discard

    for junk <- [
          <<>>,
          <<0, 1>>,
          response <> <<0>>,
          packet(@mapped, 1),
          packet(@mapped, 0x102),
          packet(<<32::16, 12::16>>),
          packet(<<1, 2, 3>>),
          :binary.replace(response, <<@cookie::32>>, <<0::32>>)
        ] do
      assert Stun.response(junk, @id) == :discard
    end
  end

  test "ignore optional padding and decode IPv6 using cookie and ID" do
    attrs =
      <<0x8001::16, 1::16, 2, 3, 4, 5, 32::16, 20::16, 0, 2, 0x2113::16, @cookie::32, 0::96>>

    assert Stun.response(packet(attrs), @id) == {:ok, {{0, 0, 0, 0, 0, 0, 0, 1}, 1}}
  end

  test "matched transaction failures cannot be rescued by a valid mapping" do
    for bytes <- [
          packet(<<>>),
          packet(<<0x7FFE::16, 0::16, @mapped::binary>>),
          packet(<<@mapped::binary, 0x7FFE::16, 0::16>>),
          packet(@mapped, 0x111),
          packet(<<9::16, 4::16, 0, 0, 4, 0>>, 0x111)
        ] do
      assert Stun.response(bytes, @id) == :failed
    end
  end

  test "validate a supplied final fingerprint" do
    prefix = <<0x101::16, 20::16, @cookie::32, @id::binary, @mapped::binary>>
    crc = Bitwise.bxor(:erlang.crc32(prefix), 0x5354554E)
    assert Stun.response(<<prefix::binary, 0x8028::16, 4::16, crc::32>>, @id) == {:ok, @address}
    assert Stun.response(<<prefix::binary, 0x8028::16, 4::16, 0::32>>, @id) == :discard
    assert Stun.response(packet(<<0x8028::16, 4::16, 0::32, @mapped::binary>>), @id) == :discard
  end

  test "seven retransmissions and a final 16 RTO wait" do
    assert Enum.map(0..7, &Stun.delay/1) == [500, 1000, 2000, 4000, 8000, 16_000, 32_000, 8000]
  end

  @spec fingerprint(binary()) :: binary()
  defp fingerprint(attrs) do
    prefix = <<0x101::16, byte_size(attrs) + 8::16, @cookie::32, @id::binary, attrs::binary>>
    crc = Bitwise.bxor(:erlang.crc32(prefix), 0x5354554E)
    <<prefix::binary, 0x8028::16, 4::16, crc::32>>
  end

  test "integrity ends semantic processing but preserves frame and fingerprint checks" do
    sha1 = <<8::16, 20::16, 0::160>>
    sha256 = <<28::16, 32::16, 0::256>>

    for seal <- [sha1, sha256, sha1 <> sha256] do
      assert Stun.response(fingerprint(seal <> @mapped), @id) == :failed
      attrs = @mapped <> seal <> <<0x7FFE::16, 0::16>>
      assert Stun.response(fingerprint(attrs), @id) == {:ok, @address}
      assert Stun.response(packet(attrs <> <<32::16, 8::16>>), @id) == :discard
      assert Stun.response(packet(attrs <> <<0x8028::16, 4::16, 0::32>>), @id) == :discard
    end
  end

  test "bad mapping lengths never complete even alongside a valid duplicate" do
    for bad <- [
          <<32::16, 4::16, 0, 1, 1::16>>,
          <<32::16, 8::16, 0, 2, 0::48>>,
          <<1::16, 0::16>>,
          <<8::16, 4::16, 0::32>>,
          <<28::16, 4::16, 0::32>>
        ],
        other <- [<<>>, @mapped] do
      assert Stun.response(packet(bad <> other), @id) == :discard
      assert Stun.response(packet(other <> bad), @id) == :discard
    end
  end

  test "malformed error codes are discarded" do
    for value <- [
          <<>>,
          <<0, 0, 2, 99>>,
          <<0, 0, 7, 0>>,
          <<0, 0, 4, 100>>,
          <<0, 0, 4, 0, 255, 255, 255, 255>>,
          <<0, 0, 4, 0, 0::1024>>
        ] do
      assert Stun.response(packet(<<9::16, byte_size(value)::16, value::binary>>, 0x111), @id) ==
               :discard
    end

    assert Stun.response(packet(<<9::16, 4::16, 255, 255, 252, 99>>, 0x111), @id) == :failed
  end
end
