defmodule Sipper.Stun do
  @moduledoc false
  # RFC 5626 §§4.4.2, 8. Only unauthenticated Binding on a negotiated SIP flow.
  @type id :: <<_::96>>
  @type mapping :: {:inet.ip_address(), :inet.port_number()}
  @type result :: {:ok, mapping()} | :discard | :failed
  @cookie 0x2112A442

  @spec request() :: {id(), binary()}
  def request do
    id = :crypto.strong_rand_bytes(12)
    {id, <<1::16, 0::16, @cookie::32, id::binary>>}
  end

  @spec delay(0..7) :: pos_integer()
  def delay(7), do: 8000
  def delay(attempt), do: Bitwise.bsl(500, attempt)

  @spec matches?(id(), id()) :: boolean()
  def matches?(expected, actual), do: expected === actual

  # RFC 8489 §§5–7. Validate the entire frame before delivering a result.
  @spec response(binary(), id()) :: result()
  def response(
        <<kind::16, n::16, @cookie::32, id::binary-size(12), attrs::binary-size(n)>> = packet,
        expected
      )
      when kind in [0x101, 0x111] and rem(n, 4) == 0 do
    if matches?(expected, id) do
      initial = if kind == 0x111, do: :failed, else: :missing
      attributes(attrs, packet, id, {initial, :open})
    else
      :discard
    end
  end

  def response(_, _), do: :discard

  @typep outcome :: :missing | :failed | {:ok, mapping()}
  @typep boundary :: :open | :sha1 | :sealed
  @typep scan :: {outcome(), boundary()} | :discard

  # RFC 8489 §9. FINGERPRINT is checked separately, even after integrity.
  @spec process?(boundary(), 0..65_535) :: boolean()
  def process?(:open, _), do: true
  def process?(:sha1, 28), do: true
  def process?(_, _), do: false

  @spec attributes(binary(), binary(), id(), scan()) :: result()
  defp attributes(_, _, _, :discard), do: :discard
  defp attributes(<<>>, _, _, {:missing, _}), do: :failed
  defp attributes(<<>>, _, _, {result, _}), do: result

  defp attributes(<<0x8028::16, 4::16, crc::32>>, packet, id, result) do
    prefix = binary_part(packet, 0, byte_size(packet) - 8)

    if Bitwise.bxor(:erlang.crc32(prefix), 0x5354554E) == crc,
      do: attributes(<<>>, packet, id, result),
      else: :discard
  end

  defp attributes(<<0x8028::16, _::binary>>, _, _, _), do: :discard

  defp attributes(<<type::16, n::16, value::binary-size(n), rest::binary>>, packet, id, result) do
    pad = rem(4 - rem(n, 4), 4)

    case rest do
      <<_::binary-size(^pad), tail::binary>> ->
        attributes(tail, packet, id, scan(type, value, id, result))

      _ ->
        :discard
    end
  end

  defp attributes(_, _, _, _), do: :discard

  @spec scan(non_neg_integer(), binary(), id(), {outcome(), boundary()}) :: scan()
  defp scan(type, value, id, {result, boundary} = current) do
    cond do
      not process?(boundary, type) -> current
      not valid?(type, value) -> :discard
      type == 8 -> {result, :sha1}
      type == 28 -> {result, :sealed}
      true -> {attribute(type, value, id, result), boundary}
    end
  end

  # RFC 8489 §§14.1–2, 14.5–6, 14.8. Validate before duplicate handling.
  @spec valid?(non_neg_integer(), binary()) :: boolean()
  defp valid?(type, <<_, 1, _::48>>) when type in [1, 32], do: true
  defp valid?(type, <<_, 2, _::144>>) when type in [1, 32], do: true

  defp valid?(type, <<_, family, _::16, _::binary>>)
       when type in [1, 32] and family not in [1, 2], do: true

  defp valid?(8, value), do: byte_size(value) == 20
  defp valid?(28, value), do: byte_size(value) == 32

  defp valid?(9, <<_::21, class::3, number, reason::binary>>) do
    class in 3..6 and number < 100 and byte_size(reason) <= 508 and String.valid?(reason) and
      length(String.to_charlist(reason)) < 128
  end

  defp valid?(type, _), do: type not in [1, 32, 9]

  # RFC 8489 §§6.3.3–4, 14.2. Ignore known unexpected and optional attributes.
  @spec attribute(non_neg_integer(), binary(), id(), outcome()) :: outcome()
  defp attribute(32, <<_, 1, port::16, ip::binary-size(4)>>, _, :missing) do
    <<a, b, c, d>> = :crypto.exor(ip, <<@cookie::32>>)
    {:ok, {{a, b, c, d}, Bitwise.bxor(port, 0x2112)}}
  end

  defp attribute(32, <<_, 2, port::16, ip::binary-size(16)>>, id, :missing) do
    <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>> =
      :crypto.exor(ip, <<@cookie::32, id::binary>>)

    {:ok, {{a, b, c, d, e, f, g, h}, Bitwise.bxor(port, 0x2112)}}
  end

  defp attribute(type, _, _, result)
       when type >= 0x8000 or type in [1, 6, 8, 9, 10, 20, 21, 28, 29, 30, 32], do: result

  defp attribute(_, _, _, _), do: :failed
end
