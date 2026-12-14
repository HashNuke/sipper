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
  @spec parse(binary()) :: t() | nil
  def parse(value) when is_binary(value) do
    with [scheme, rest] <- :binary.split(value, ":"),
         scheme when scheme in ["sip", "sips"] <- String.downcase(scheme) do
      {userinfo, after_user} = split_userinfo(rest)
      {main, header_part} = split_headers(after_user)
      {user, password} = split_password(userinfo)
      {hostport, params} = Message.parameters(main)

      case split_hostport(hostport) do
        {:ok, host, port} ->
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

        :error ->
          nil
      end
    else
      _ -> nil
    end
  end

  @spec split_headers(binary()) :: {binary(), binary() | nil}
  defp split_headers(rest) do
    case :binary.split(rest, "?") do
      [main, headers] -> {main, headers}
      [main] -> {main, nil}
    end
  end

  @spec split_userinfo(binary()) :: {binary() | nil, binary()}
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

  @spec split_password(binary() | nil) :: {binary() | nil, binary() | nil}
  defp split_password(nil), do: {nil, nil}

  defp split_password(userinfo) do
    case :binary.split(userinfo, ":") do
      [user, password] -> {user, password}
      [user] -> {user, nil}
    end
  end

  @spec parse_headers(binary() | nil) :: [{binary(), binary() | nil}]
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

  @spec split_hostport(binary()) :: {:ok, binary(), integer() | nil} | :error
  defp split_hostport("[" <> rest) do
    case :binary.split(rest, "]") do
      [inner, ""] ->
        if ipv6?(inner), do: {:ok, inner, nil}, else: :error

      [inner, ":" <> port] ->
        with true <- ipv6?(inner),
             {:ok, port} <- parse_port(port) do
          {:ok, inner, port}
        else
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp split_hostport(hostport) do
    case String.split(hostport, ":", parts: 2) do
      [host, port] ->
        with true <- valid_plain_host?(host),
             {:ok, port} <- parse_port(port) do
          {:ok, host, port}
        else
          _ -> :error
        end

      [host] ->
        if valid_plain_host?(host), do: {:ok, host, nil}, else: :error
    end
  end

  @spec ipv6?(binary()) :: boolean()
  defp ipv6?(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, address} -> tuple_size(address) == 8
      _ -> false
    end
  end

  @spec valid_plain_host?(binary()) :: boolean()
  defp valid_plain_host?(host) do
    host != "" and not String.contains?(host, [":", "@", " ", "\t", "[", "]"])
  end

  @spec parse_port(binary()) :: {:ok, integer()} | :error
  defp parse_port(port) do
    case Integer.parse(port) do
      {number, ""} when number in 1..65_535 -> {:ok, number}
      _ -> :error
    end
  end

  @doc "Returns the effective port, applying the scheme default."
  @spec effective_port(t()) :: 1..65_535
  def effective_port(%__MODULE__{port: port, scheme: scheme}) do
    port || if(scheme == "sips", do: 5061, else: 5060)
  end

  @doc "Returns the host as an IP tuple when it is a literal address."
  @spec ip(t()) :: :inet.ip_address() | nil
  def ip(%__MODULE__{host: host}) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, address} -> address
      {:error, _} -> nil
    end
  end

  @doc "Serializes the URI without the original raw form."
  @spec to_string(t()) :: binary()
  def to_string(%__MODULE__{} = uri) do
    uri.scheme <>
      ":" <>
      userinfo(uri) <>
      formatted_host(uri.host) <>
      formatted_port(uri.port) <>
      formatted_params(uri.params) <>
      formatted_headers(uri.headers)
  end

  @spec userinfo(t()) :: binary()
  defp userinfo(%__MODULE__{user: nil}), do: ""

  defp userinfo(%__MODULE__{user: user, password: nil}), do: user <> "@"

  defp userinfo(%__MODULE__{user: user, password: password}),
    do: user <> ":" <> password <> "@"

  @spec formatted_host(binary()) :: binary()
  defp formatted_host(host) do
    if String.contains?(host, ":") and not String.starts_with?(host, "[") do
      "[" <> host <> "]"
    else
      host
    end
  end

  @spec formatted_port(integer() | nil) :: binary()
  defp formatted_port(nil), do: ""
  defp formatted_port(port), do: ":" <> Integer.to_string(port)

  @spec formatted_params([{binary(), binary() | nil}]) :: binary()
  defp formatted_params(params) do
    Enum.map_join(params, "", fn
      {name, nil} -> ";" <> name
      {name, value} -> ";" <> name <> "=" <> value
    end)
  end

  @spec formatted_headers([{binary(), binary() | nil}]) :: binary()
  defp formatted_headers([]), do: ""

  defp formatted_headers(headers) do
    "?" <> Enum.map_join(headers, "&", fn {name, value} -> name <> "=" <> (value || "") end)
  end

  defimpl String.Chars do
    def to_string(uri), do: Sipper.URI.to_string(uri)
  end

  # RFC 3261 §§19.1.1 and 19.1.4. Compare unreserved escapes for
  # routing policy only. Preserve the provisioned URI on the flow.
  @doc false
  @spec policy_parameters(t()) :: t()
  def policy_parameters(uri) do
    params =
      for {name, value} <- uri.params,
          do: {policy_component(name), value && policy_component(value)}

    %{uri | params: params}
  end

  @spec policy_component(binary()) :: binary()
  defp policy_component(value) do
    Regex.replace(~r/%[0-9A-Fa-f]{2}/, value, fn encoded ->
      decoded = Elixir.URI.decode(encoded)

      if Regex.match?(~r/^[a-zA-Z0-9_.!~*'()-]$/, decoded),
        do: decoded,
        else: String.upcase(encoded)
    end)
  end
end
