defmodule Sipper.URI do
  @moduledoc """
  SIP and SIPS URI boundaries.

  Only the components needed for signaling are interpreted: scheme, user,
  password, host, port, URI parameters and URI headers. Escaping is preserved.
  Address-of-record header parameters such as `tag` are handled by the caller
  with `Sipper.Address`.
  """

  alias Sipper.Message

  defstruct scheme: "sip",
            user: nil,
            password: nil,
            host: "",
            port: nil,
            params: [],
            headers: [],
            raw: nil

  @type t :: %__MODULE__{}

  @doc "Parses a SIP or SIPS URI."
  def parse(value) when is_binary(value) do
    with [scheme, rest] <- :binary.split(value, ":"),
         scheme when scheme in ["sip", "sips"] <- String.downcase(scheme) do
      {userinfo, after_user} = split_userinfo(rest)
      {main, header_part} = split_headers(after_user)
      {user, password} = split_password(userinfo)
      {hostport, params} = Message.parameters(main)
      {host, port} = Message.split_host_port(hostport, nil)

      if valid_host?(host) do
        %__MODULE__{
          scheme: scheme,
          user: user,
          password: password,
          host: host,
          port: port,
          params: params,
          headers: parse_headers(header_part),
          raw: value
        }
      end
    else
      _ -> nil
    end
  end

  defp valid_host?(""), do: false

  defp valid_host?("[" <> rest = host) do
    case :binary.split(rest, "]") do
      [inner, ""] ->
        case :inet.parse_address(String.to_charlist(inner)) do
          {:ok, address} -> tuple_size(address) == 8
          _ -> false
        end

      _ ->
        _ = host
        false
    end
  end

  defp valid_host?(host) do
    not String.contains?(host, [":", "@", " ", "\t", "[", "]"])
  end

  @doc "Parses a URI, raising for invalid input."
  def parse!(value) do
    case parse(value) do
      nil -> raise ArgumentError, "invalid SIP URI: #{inspect(value)}"
      uri -> uri
    end
  end

  defp split_headers(rest) do
    case :binary.split(rest, "?") do
      [main, headers] -> {main, headers}
      [main] -> {main, nil}
    end
  end

  defp split_userinfo(main) do
    # A literal '@' delimits userinfo. Escaped user characters use '%40' and
    # therefore contain no literal delimiter. The user part may itself contain
    # '?', so the last '@' is considered before looking for URI headers.
    case :binary.matches(main, "@") do
      [] ->
        {nil, main}

      matches ->
        {pos, 1} = List.last(matches)
        {binary_part(main, 0, pos), binary_part(main, pos + 1, byte_size(main) - pos - 1)}
    end
  end

  defp split_password(nil), do: {nil, nil}

  defp split_password(userinfo) do
    case :binary.split(userinfo, ":") do
      [user, password] -> {user, password}
      [user] -> {user, nil}
    end
  end

  defp parse_headers(nil), do: []

  defp parse_headers(headers) do
    headers
    |> String.split("&")
    |> Enum.map(fn header ->
      case :binary.split(header, "=") do
        [name, value] -> {name, value}
        [name] -> {name, nil}
      end
    end)
  end

  @doc "Returns the effective port, applying the scheme default."
  def effective_port(%__MODULE__{port: port, scheme: scheme}) do
    port || if(scheme == "sips", do: 5061, else: 5060)
  end

  @doc "Returns the host as an IP tuple when it is a literal address."
  def ip(%__MODULE__{host: host}) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, address} -> address
      {:error, _} -> nil
    end
  end

  @doc "Serializes the URI without the original raw form."
  def to_string(%__MODULE__{} = uri) do
    uri.scheme <>
      ":" <>
      userinfo(uri) <>
      formatted_host(uri.host) <>
      formatted_port(uri.port) <>
      formatted_params(uri.params) <>
      formatted_headers(uri.headers)
  end

  defp userinfo(%__MODULE__{user: nil}), do: ""

  defp userinfo(%__MODULE__{user: user, password: nil}), do: user <> "@"

  defp userinfo(%__MODULE__{user: user, password: password}),
    do: user <> ":" <> password <> "@"

  defp formatted_host(host) do
    if String.contains?(host, ":") and not String.starts_with?(host, "[") do
      "[" <> host <> "]"
    else
      host
    end
  end

  defp formatted_port(nil), do: ""
  defp formatted_port(port), do: ":" <> Integer.to_string(port)

  defp formatted_params(params) do
    Enum.map_join(params, "", fn
      {name, nil} -> ";" <> name
      {name, value} -> ";" <> name <> "=" <> value
    end)
  end

  defp formatted_headers([]), do: ""

  defp formatted_headers(headers) do
    "?" <> Enum.map_join(headers, "&", fn {name, value} -> name <> "=" <> (value || "") end)
  end

  defimpl String.Chars do
    def to_string(uri), do: Sipper.URI.to_string(uri)
  end
end
