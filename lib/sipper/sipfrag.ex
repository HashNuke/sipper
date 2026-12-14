defmodule Sipper.Sipfrag do
  @moduledoc false
  alias Sipper.{Address, CallContentType, Message}

  # RFC 3515 §2.4.5 requires a Status-Line. RFC 3420 §2 permits
  # complete optional fields and a separately delimited binary body.
  @line ~r/\Asip\/2\.0 ([1-6][0-9]{2}) (?:[A-Za-z0-9;\/?:@&=+$,_.!~*'() \t-]|%[0-9A-Fa-f]{2}|[\x80-\xbf]|[\xc0-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf7][\x80-\xbf]{3}|[\xf8-\xfb][\x80-\xbf]{4}|[\xfc-\xfd][\x80-\xbf]{5})*\z/i
  @word ~S|[a-zA-Z0-9.!%*_+\x60'~()<>:\\"/\[\]?{}-]+|
  @id ~r/\A#{@word}(?:@#{@word})?\z/
  @single ~w(call-id cseq from to content-type content-length max-forwards expires content-disposition retry-after)

  @spec status(binary()) :: 100..699 | nil
  def status(body) when byte_size(body) <= 4096 do
    with [line, rest] <- :binary.split(body, "\r\n"),
         [_, digits] <- Regex.run(@line, line),
         true <- fields?(rest) do
      String.to_integer(digits)
    else
      _ -> nil
    end
  end

  def status(_), do: nil

  @spec fields?(binary()) :: boolean()
  defp fields?(""), do: true
  defp fields?(<<c, _::binary>>) when c in [32, 9], do: false

  defp fields?(rest) do
    case :binary.split("\r\n" <> rest, "\r\n\r\n") do
      [_, body] -> parse_fields(rest, body)
      [_] -> String.ends_with?(rest, "\r\n") and parse_fields(rest <> "\r\n", "")
    end
  end

  @spec parse_fields(binary(), binary()) :: boolean()
  defp parse_fields(rest, body) do
    with {:ok, msg} <- Message.fragment_fields(rest),
         true <- msg.body == body,
         true <-
           body == "" or
             (Message.get(msg, "Content-Type") != nil and
                Message.get(msg, "Content-Length") != nil),
         true <- Enum.all?(@single, &(length(Message.get_all(msg, &1)) <= 1)) do
      Enum.all?(msg.headers, fn {name, value} ->
        String.valid?(value) and not Regex.match?(~r/[\x00-\x08\x0a-\x1f\x7f]/, value) and
          valid?(Message.normalize_name(name), value)
      end)
    else
      _ -> false
    end
  end

  @doc false
  @spec valid_field?(binary(), binary()) :: boolean()
  def valid_field?(name, value), do: valid?(name, value)

  @doc false
  @spec valid_uri?(binary()) :: boolean()
  def valid_uri?(uri), do: uri?(uri)

  @spec valid?(binary(), binary()) :: boolean()
  defp valid?("call-id", value), do: Regex.match?(@id, value)

  defp valid?("content-type", value),
    do: CallContentType.valid?(value) and unique_parameters?(value)

  defp valid?("content-disposition", value) do
    [kind | fields] = Message.split_unquoted(value, ?;)

    Regex.match?(~r/\A[a-zA-Z0-9.!%*_+\x60'~-]+\z/, Message.trim_ows(kind)) and
      params?("content-disposition", Enum.map_join(fields, &(";" <> &1)))
  end

  defp valid?("retry-after", value) do
    case Sipper.Retry.parameters(value) do
      nil -> false
      suffix -> unique_parameters?("0" <> suffix)
    end
  end

  defp valid?("cseq", value) do
    case Regex.run(~r/\A([0-9]+)[ \t]+[A-Za-z0-9.!%*_+\x60'~-]+\z/, value) do
      [_, n] -> String.to_integer(n) < 2_147_483_648
      _ -> false
    end
  end

  defp valid?(name, value) when name in ["to", "from"], do: address?(name, value)
  defp valid?("contact", "*"), do: true

  defp valid?(name, value) when name in ["contact", "route", "record-route"],
    do: Enum.all?(Address.split_list(value), &address?(name, Message.trim_ows(&1)))

  defp valid?("via", value), do: Enum.all?(Address.split_list(value), &via?(Message.trim_ows(&1)))

  defp valid?(name, value) when name in ["expires", "max-forwards"],
    do: Regex.match?(~r/\A[0-9]+\z/, value)

  defp valid?(_, _), do: true

  @spec unique_parameters?(binary()) :: boolean()
  defp unique_parameters?(value) do
    {_, params} = Message.parameters(value)
    names = Enum.map(params, fn {name, _} -> Message.ascii_downcase(name) end)
    names == Enum.uniq(names)
  end

  @spec address?(binary(), binary()) :: boolean()
  defp address?(name, value) do
    case Address.angle_brackets(value) do
      {display, uri, suffix} ->
        Address.display_valid?(display) and uri?(uri) and params?(name, suffix)

      nil when name in ["route", "record-route"] ->
        false

      nil ->
        [uri | fields] = Message.split_unquoted(value, ?;)
        uri?(Message.trim_ows(uri)) and params?(name, Enum.map_join(fields, &(";" <> &1)))
    end
  end

  @spec uri?(binary()) :: boolean()
  defp uri?(value) do
    with [scheme, rest] <- :binary.split(value, ":"),
         true <- Regex.match?(~r/\A[a-zA-Z][a-zA-Z0-9+.-]*\z/, scheme),
         true <-
           Regex.match?(~r/\A(?:[a-zA-Z0-9_.!~*'();\/?:@&=+$,\[\]-]|%[0-9A-Fa-f]{2})+\z/, rest) do
      Message.ascii_downcase(scheme) not in ["sip", "sips"] or sip_uri?(value)
    else
      _ -> false
    end
  end

  # Validate the wire form before URI parsing can collapse repeated keys.
  # RFC 3261 §§19.1.1 and 25.1 give user, password, parameter and header
  # components different sets of permitted unescaped delimiters.
  @token ~S|[a-zA-Z0-9.!%*_+\x60'~-]+|
  @base ~S|a-zA-Z0-9_.!~*'()%-|
  @header ~S|\[\]/?:+$|
  @sip ~r/\Asips?:(?:[&=+$,;?\/#{@base}]+(?::[&=+$,#{@base}]*)?@)?(\[[a-f0-9:.]+\]|[a-z0-9.-]+)(?::([0-9]+))?((?:;[\[\]\/:&+$#{@base}]+(?:=[\[\]\/:&+$#{@base}]+)?)*)((?:\?[#{@header}#{@base}]+=[#{@header}#{@base}]*(?:&[#{@header}#{@base}]+=[#{@header}#{@base}]*)*)?)\z/i

  @spec sip_uri?(binary()) :: boolean()
  defp sip_uri?(value) do
    case Regex.run(@sip, value) do
      [_, host, port, suffix, _] ->
        host?(host) and (port == "" or String.to_integer(port) in 1..65_535) and
          uri_parameters?(suffix)

      _ ->
        false
    end
  end

  @spec uri_parameters?(binary()) :: boolean()
  defp uri_parameters?(suffix) do
    [_ | fields] = :binary.split(suffix, ";", [:global])

    params =
      Enum.map(fields, fn field ->
        [key | rest] = :binary.split(field, "=")
        {Message.ascii_downcase(URI.decode(key)), List.first(rest, "")}
      end)

    length(params) == map_size(Map.new(params)) and
      Enum.all?(params, fn
        {key, value} when key in ["user", "method", "transport"] ->
          Regex.match?(~r/\A#{@token}\z/, value)

        {key, value} when key in ["maddr", "ttl"] ->
          parameter?("via", key, value, "")

        _ ->
          true
      end)
  end

  @via ~r/\A#{@token}[ \t]*\/[ \t]*#{@token}[ \t]*\/[ \t]*#{@token}[ \t]+(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?:[ \t]*:[ \t]*([0-9]+))?([ \t]*(?:;.*)?)\z/
  @spec via?(binary()) :: boolean()
  defp via?(value) do
    case Regex.run(@via, value) do
      [_, host, port, params] ->
        host?(host) and (port == "" or String.to_integer(port) in 1..65_535) and
          params?("via", params)

      _ ->
        false
    end
  end

  @spec host?(binary()) :: boolean()
  defp host?("[" <> _ = value) do
    case Regex.run(~r/\A\[([0-9a-fA-F:.]+)\]\z/, value) do
      [_, host] -> match?({:ok, _}, :inet.parse_ipv6strict_address(:binary.bin_to_list(host)))
      _ -> false
    end
  end

  defp host?(host), do: Sipper.Credential.strict_host?(host)

  @spec params?(binary(), binary()) :: boolean()
  defp params?(context, suffix) do
    [start | fields] = Message.split_unquoted(suffix, ?;)

    names =
      for field <- fields,
          do:
            field |> :binary.split("=") |> hd() |> Message.trim_ows() |> Message.ascii_downcase()

    Message.trim_ows(start) == "" and names == Enum.uniq(names) and
      Enum.all?(Enum.zip(names, fields), fn {name, field} ->
        [_ | rest] = :binary.split(field, "=")
        value = Message.trim_ows(List.first(rest, ""))
        parameter?(context, name, value, field)
      end)
  end

  @spec parameter?(binary(), binary(), binary(), binary()) :: boolean()
  defp parameter?("via", "received", value, _),
    do: match?({:ok, _}, :inet.parse_strict_address(:binary.bin_to_list(value)))

  defp parameter?("via", "ttl", value, _),
    do: Regex.match?(~r/\A[0-9]{1,3}\z/, value) and String.to_integer(value) <= 255

  defp parameter?("via", "maddr", value, _), do: host?(value)
  defp parameter?("via", "branch", value, _), do: Regex.match?(~r/\A#{@token}\z/, value)

  defp parameter?("via", "rport", value, field) do
    if String.contains?(field, "="), do: Regex.match?(~r/\A[0-9]+\z/, value), else: true
  end

  defp parameter?("contact", "expires", value, _), do: Regex.match?(~r/\A[0-9]+\z/, value)

  defp parameter?("contact", "q", value, _),
    do: Regex.match?(~r/\A(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)\z/, value)

  defp parameter?(name, "tag", value, _) when name in ["to", "from"],
    do: Regex.match?(~r/\A#{@token}\z/, value)

  defp parameter?("content-disposition", "handling", value, _),
    do: Regex.match?(~r/\A#{@token}\z/, value)

  defp parameter?(_, _, _, field), do: Address.parameters_valid?(["", field])
end
