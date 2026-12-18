defmodule Sipper.Address do
  @moduledoc """
  Parses SIP name-addr and addr-spec header values while preserving the URI.

  Header parameters (`tag`, `q`, `expires`) are separated from URI parameters
  without re-encoding either. The display name is kept verbatim.
  """

  alias Sipper.{Message, URI}

  @type t :: %__MODULE__{
          display_name: binary() | nil,
          uri: Sipper.URI.t() | nil,
          params: [{binary(), binary() | nil}]
        }

  defstruct display_name: nil, uri: nil, params: []

  # Parameters that belong to the header field, not the URI, when they follow
  # an addr-spec without angle brackets.
  @header_params ~w(tag q expires retry-after methods received rport)

  @doc "Parses an address value, returning nil when no URI is present."
  @spec parse(binary()) :: t() | nil
  def parse(value) when is_binary(value) do
    value = String.trim(value)

    case angle_brackets(value) do
      {display, inside, suffix} ->
        uri = URI.parse(inside)

        if uri do
          %__MODULE__{
            display_name: nilify(String.trim(display)),
            uri: uri,
            params: after_params(suffix)
          }
        end

      nil ->
        addr_spec(value)
    end
  end

  def parse(_), do: nil

  # RFC 3261 §20.10. A display name or a URI inside angle brackets
  # can contain a comma. Keep unparseable entries as nil.
  @doc false
  @spec parse_list(binary()) :: nonempty_list(t() | nil)
  def parse_list(value), do: Enum.map(split_list(value), &parse/1)

  @doc false
  @spec split_list(binary()) :: nonempty_list(binary())
  def split_list(value) do
    case find_unquoted(value, ?,) do
      nil ->
        [value]

      index ->
        <<first::binary-size(^index), ?,, rest::binary>> = value
        [first | split_list(rest)]
    end
  end

  # RFC 3261 §25.1 rec-route, display-name and generic-param.
  @token ~r/\A[a-zA-Z0-9.!%*_+`'~-]+\z/
  @quoted ~r/\A"(?:[\t !\x23-\x5B\x5D-\x7E\x80-\xFF]|\\[\x00-\x09\x0B\x0C\x0E-\x7F])*"\z/

  # RFC 8217 §3 updates RFC 3261 §20. A bare From or To has no
  # URI parameters. Split the header suffix without opening quoted values.
  @doc false
  @spec header_uri(binary() | nil) :: URI.t() | nil
  def header_uri(nil), do: nil

  def header_uri(field) do
    {bracketed, raw, valid} =
      case angle_brackets(field) do
        nil ->
          [address | params] = Message.split_unquoted(field, ?;)
          {false, Message.trim_ows(address), parameters_valid?(["" | params])}

        {display, inside, suffix} ->
          {true, inside,
           display_valid?(display) and parameters_valid?(Message.split_unquoted(suffix, ?;))}
      end

    if valid and form_allowed?(bracketed, String.contains?(raw, [",", ";", "?"])) and
         raw_route?(raw),
       do: URI.parse(raw)
  end

  @doc false
  @spec form_allowed?(boolean(), boolean()) :: boolean()
  def form_allowed?(true, _), do: true
  def form_allowed?(false, reserved), do: reserved == false

  @doc false
  @spec route_entry?(binary()) :: boolean()
  def route_entry?(entry) do
    case angle_brackets(entry) do
      {display, inside, suffix} ->
        raw_route?(inside) and display_valid?(display) and
          parameters_valid?(Message.split_unquoted(suffix, ?;))

      nil ->
        false
    end
  end

  # The secure profile excludes passwords and URI headers. Check the
  # original octets before the general URI parser normalizes parameters.
  @user ~r/\A(?:[a-zA-Z0-9_.!~*'()&=+$,;?\/-]|%[\da-fA-F]{2})+\z/
  @param ~r/\A(?:[a-zA-Z0-9_.!~*'()\[\]\/:&+$-]|%[\da-fA-F]{2})+\z/
  @authority ~r/\A(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]+)?\z/

  @doc false
  @spec raw_route?(binary()) :: boolean()
  def raw_route?(inside) do
    with [_, rest] <- :binary.split(inside, ":"),
         [user, target] <- split_route_user(rest),
         true <- user == nil or Regex.match?(@user, user) do
      [authority | params] = :binary.split(target, ";", [:global])
      Regex.match?(@authority, authority) and Enum.all?(params, &route_param?/1)
    else
      _ -> false
    end
  end

  @spec split_route_user(binary()) :: [binary() | nil]
  defp split_route_user(rest) do
    case :binary.split(rest, "@") do
      [target] -> [nil, target]
      parts -> parts
    end
  end

  @spec route_param?(binary()) :: boolean()
  defp route_param?(param) do
    param |> :binary.split("=") |> Enum.all?(&Regex.match?(@param, &1))
  end

  @doc false
  @spec display_valid?(binary()) :: boolean()
  def display_valid?(display) do
    String.valid?(display) and
      (Regex.match?(@quoted, Message.trim_ows(display)) or display == "" or
         (String.ends_with?(display, [" ", "\t"]) and
            Enum.all?(String.split(display, [" ", "\t"], trim: true), &Regex.match?(@token, &1))))
  end

  @doc false
  @spec parameters_valid?(nonempty_list(binary())) :: boolean()
  def parameters_valid?([start | params]) do
    entries =
      Enum.map(params, fn param ->
        param |> String.split("=", parts: 2) |> Enum.map(&Message.trim_ows/1)
      end)

    names = Enum.map(entries, &String.downcase(hd(&1), :ascii))

    Message.trim_ows(start) == "" and names == Enum.uniq(names) and
      Enum.all?(entries, &parameter_valid?/1)
  end

  @spec parameter_valid?(nonempty_list(binary())) :: boolean()
  defp parameter_valid?([key]), do: Regex.match?(@token, key)

  defp parameter_valid?([key, value]) do
    Regex.match?(@token, key) and
      (Regex.match?(@token, value) or
         (String.valid?(value) and Regex.match?(@quoted, value)) or ipv6_value?(value))
  end

  @spec ipv6_value?(binary()) :: boolean()
  defp ipv6_value?("[" <> rest) do
    case :binary.split(rest, "]") do
      [ip, ""] ->
        Regex.match?(~r/\A[a-fA-F0-9:.]+\z/, ip) and
          match?({:ok, _}, :inet.parse_ipv6strict_address(String.to_charlist(ip)))

      _ ->
        false
    end
  end

  defp ipv6_value?(_), do: false

  @doc false
  @spec parameter_source(binary()) :: binary() | :invalid
  def parameter_source(value) do
    case angle_brackets(value) do
      {_, _, suffix} ->
        if Regex.match?(~r/\A[ \t]*(?:;|\z)/, suffix), do: suffix, else: :invalid

      nil ->
        value
    end
  end

  @doc false
  @spec angle_brackets(binary()) :: {binary(), binary(), binary()} | nil
  def angle_brackets(value) do
    case find_unquoted(value, ?<) do
      nil ->
        nil

      start ->
        display = binary_part(value, 0, start)
        rest = binary_part(value, start + 1, byte_size(value) - start - 1)

        case find_unquoted(rest, ?>) do
          nil ->
            nil

          finish ->
            {display, binary_part(rest, 0, finish),
             binary_part(rest, finish + 1, byte_size(rest) - finish - 1)}
        end
    end
  end

  @spec find_unquoted(binary(), byte()) :: non_neg_integer() | nil
  defp find_unquoted(value, char) do
    do_find(value, char, 0, false)
  end

  @spec do_find(binary(), byte(), non_neg_integer(), boolean()) :: non_neg_integer() | nil
  defp do_find(<<>>, _char, _index, _quoted), do: nil

  defp do_find(<<?\\, _next, rest::binary>>, char, index, true) do
    do_find(rest, char, index + 2, true)
  end

  defp do_find(<<?", rest::binary>>, char, index, quoted) do
    do_find(rest, char, index + 1, not quoted)
  end

  defp do_find(<<?<, rest::binary>>, ?,, index, false) do
    case :binary.split(rest, ">") do
      [uri, tail] -> do_find(tail, ?,, index + byte_size(uri) + 2, false)
      [_unterminated] -> nil
    end
  end

  defp do_find(<<byte, _rest::binary>>, char, index, false) when byte == char, do: index

  defp do_find(<<_byte, rest::binary>>, char, index, quoted) do
    do_find(rest, char, index + 1, quoted)
  end

  @spec addr_spec(binary()) :: t() | nil
  defp addr_spec(value) do
    case String.split(value, ";") do
      [uri_text | rest] ->
        uri = URI.parse(String.trim(uri_text))

        if uri do
          {header, uri_params} = split_params(rest, [], [])

          %__MODULE__{
            display_name: nil,
            uri: %{uri | params: uri.params ++ Enum.reverse(uri_params)},
            params: header
          }
        end
    end
  end

  # The bare addr-spec form cannot distinguish URI parameters from extension
  # header parameters syntactically. Parameters defined for the SIP URI stay in
  # the URI; everything else belongs to the header field.
  @uri_params ~w(transport user method ttl maddr lr comp sigcomp-id gr ob)

  @spec split_params([binary()], [{binary(), binary() | nil}], [{binary(), binary() | nil}]) ::
          {[{binary(), binary() | nil}], [{binary(), binary() | nil}]}
  defp split_params([], header, uri), do: {Enum.reverse(header), uri}

  defp split_params([text | rest], header, uri) do
    case Message.parse_parameter(text) do
      {name, _value} = param ->
        if String.downcase(name) in @header_params or String.downcase(name) not in @uri_params do
          split_params(rest, [param | header], uri)
        else
          split_params(rest, header, [param | uri])
        end
    end
  end

  @spec after_params(binary()) :: [{binary(), binary() | nil}]
  defp after_params(suffix) do
    suffix
    |> Message.parameters()
    |> elem(1)
  end

  @spec nilify(binary()) :: binary() | nil
  defp nilify(""), do: nil
  defp nilify(value), do: value

  @doc "Returns the value of a header parameter such as `tag`."
  @spec param(t() | nil, binary()) :: binary() | nil
  def param(%__MODULE__{params: params}, name) do
    wanted = String.downcase(name)

    Enum.find_value(params, fn {param, value} ->
      if String.downcase(param) == wanted, do: value
    end)
  end

  def param(nil, _name), do: nil

  @doc "Returns the URI binary without surrounding header parameters."
  @spec uri_string(t() | nil) :: binary() | nil
  def uri_string(%__MODULE__{uri: %URI{} = uri}), do: URI.to_string(uri)
  def uri_string(nil), do: nil

  @doc "Returns true when the address carries `;tag=`."
  @spec tagged?(t() | nil) :: boolean()
  def tagged?(%__MODULE__{} = address), do: not is_nil(param(address, "tag"))
  def tagged?(nil), do: false
end
