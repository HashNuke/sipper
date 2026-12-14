defmodule Sipper.CallContentType do
  @moduledoc false

  # RFC 3261 sections 20.15 and 25.1. The managed API takes a single
  # unfolded field value. Never trim, unfold or rewrite application bytes.
  @token ~S"[a-zA-Z0-9.!%*_+~'\x60-]+"
  @quoted ~S/"(?:[^"\\]|\\[\t\x20-\x7e])*"/
  @parameter ~r/[ \t]*;[ \t]*#{@token}[ \t]*=[ \t]*(?:#{@token}|#{@quoted})/
  @media_type ~r/\A#{@token}[ \t]*\/[ \t]*#{@token}(?:#{Regex.source(@parameter)})*\z/

  @type offer :: :delayed | {binary(), binary()}

  @doc false
  @spec offer(offer() | binary(), binary() | nil) :: offer()
  def offer({mime, bytes}, _), do: {mime, bytes}
  def offer(:delayed, _), do: :delayed
  def offer(bytes, nil), do: {"application/sdp", bytes}
  def offer(bytes, mime), do: {mime, bytes}

  @spec valid?(term()) :: boolean()
  def valid?(value) when is_binary(value) do
    valid_octets?(value) and String.valid?(value) and Regex.match?(@media_type, value)
  end

  def valid?(_value), do: false

  @spec valid_octets?(binary()) :: boolean()
  defp valid_octets?(<<>>), do: true

  defp valid_octets?(<<octet, rest::binary>>) do
    allowed_octet?(octet) and valid_octets?(rest)
  end

  @doc false
  @spec allowed_octet?(byte()) :: boolean()
  def allowed_octet?(octet), do: octet == 9 or (octet >= 32 and octet != 127)
end
