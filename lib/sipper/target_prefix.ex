defmodule Sipper.TargetPrefix do
  @moduledoc false
  # RFC 3261 §25.1 and RFC 5954 §4.1. Before an @ arrives a
  # partial host can still turn out to be userinfo.
  @user ~S"[a-zA-Z0-9.!~*'();/?&=+$,_-]|%[0-9a-fA-F]{2}"
  @password ~S"[a-zA-Z0-9.!~*'()&=+$,_-]|%[0-9a-fA-F]{2}"
  @userinfo ~r/\A(?:#{@user})+(?::(?:#{@password})*)?\z/
  @parameter ~S"[a-zA-Z0-9.!~*'()\[\]/:&+$_-]|%[0-9a-fA-F]{2}"
  @header ~S"[a-zA-Z0-9.!~*'()\[\]/?:+$_-]|%[0-9a-fA-F]{2}"
  @params ~r/\A(?:;(?:#{@parameter})+(?:=(?:#{@parameter})+)?)*\z/
  @headers ~r/\A(?:#{@header})+=(?:#{@header})*(?:&(?:#{@header})+=(?:#{@header})*)*\z/
  @ip_prefix ~r/\A[0-9a-fA-F:.]*\z/
  @domain_prefix ~r/\A(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)*(?:[a-zA-Z0-9][a-zA-Z0-9-]*)?\z/

  @spec sip?(binary(), boolean()) :: boolean()
  def sip?(rest, partial) do
    case :binary.split(rest, "@") do
      [user, address] ->
        Regex.match?(@userinfo, user) and server?(address, partial)

      [part] ->
        Sipper.Outbound.target_possible?(
          partial,
          server?(part, partial),
          Regex.match?(@userinfo, part <> "x") or Regex.match?(@userinfo, part)
        )
    end
  end

  @spec server?(binary(), boolean()) :: boolean()
  defp server?(address, partial) do
    case :binary.split(address, [";", "?"]) do
      [hostport] ->
        hostport?(hostport, partial)

      [hostport, _] ->
        hostport?(hostport, false) and
          suffix?(
            binary_part(address, byte_size(hostport), byte_size(address) - byte_size(hostport)),
            partial
          )
    end
  end

  @spec suffix?(binary(), boolean()) :: boolean()
  defp suffix?(suffix, partial) do
    case :binary.split(suffix, "?") do
      [params] ->
        Regex.match?(@params, params) or (partial and Regex.match?(@params, params <> "x"))

      [params, headers] ->
        Regex.match?(@params, params) and
          (Regex.match?(@headers, headers) or
             (partial and Regex.match?(@headers, headers <> "x=")))
    end
  end

  @spec hostport?(binary(), boolean()) :: boolean()
  defp hostport?("[" <> rest, partial) do
    case :binary.split(rest, "]") do
      [ip] -> partial and ipv6_prefix?(ip)
      [ip, tail] -> ipv6?(ip) and port?(tail, partial)
    end
  end

  defp hostport?(part, partial) do
    case :binary.split(part, ":") do
      [host] when partial -> Regex.match?(@domain_prefix, host)
      [host] -> Sipper.Credential.strict_host?(host)
      [host, port] -> Sipper.Credential.strict_host?(host) and port?(":" <> port, partial)
    end
  end

  @spec port?(binary(), boolean()) :: boolean()
  defp port?("", _), do: true
  defp port?(":", partial), do: partial
  defp port?(":" <> digits, _), do: Regex.match?(~r/\A[0-9]+\z/, digits)
  defp port?(_, _), do: false

  @spec ipv6?(binary()) :: boolean()
  defp ipv6?(ip),
    do:
      Regex.match?(@ip_prefix, ip) and
        match?(
          {:ok, {_, _, _, _, _, _, _, _}},
          :inet.parse_strict_address(:binary.bin_to_list(ip))
        )

  @spec ipv6_prefix?(binary()) :: boolean()
  defp ipv6_prefix?(ip) do
    byte_size(ip) <= 45 and Regex.match?(@ip_prefix, ip) and
      Enum.any?(
        ["", "0", "::", "::1", ":", "0::", ".0", ".0.0", ".0.0.0", "0.0.0", "0.0", ":0"],
        &ipv6?(ip <> &1)
      )
  end

  # Authority ends at the first literal slash or question mark.
  # Escaped delimiters remain part of userinfo.
  # Generic URI userinfo follows RFC 3986 §3.2.1.
  @authority_user ~r/\A(?:[a-zA-Z0-9.!~*'();:&=+$,_-]|%[0-9a-fA-F]{2})*@\z/
  @spec absolute_ip?(binary(), boolean()) :: boolean()
  def absolute_ip?("//" <> authority, partial) do
    case :binary.split(authority, "[") do
      [prefix, rest] ->
        (prefix == "" or Regex.match?(@authority_user, prefix)) and bracketed?(rest, partial)

      _ ->
        false
    end
  end

  def absolute_ip?(_, _), do: false

  @spec bracketed?(binary(), boolean()) :: boolean()
  defp bracketed?(rest, partial) do
    case :binary.split(rest, "]") do
      [ip] -> partial and ipv6_prefix?(ip)
      [ip, tail] -> ipv6?(ip) and authority_end?(tail, partial)
    end
  end

  @spec authority_end?(binary(), boolean()) :: boolean()
  defp authority_end?(tail, partial) do
    case :binary.split(tail, ["/", "?"]) do
      [port] -> port?(port, partial)
      [port, path] -> port?(port, false) and not String.contains?(path, ["[", "]"])
    end
  end
end
