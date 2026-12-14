defmodule Sipper.Sipfrag do
  @moduledoc false
  alias Sipper.{Address, CallContentType, Message}

  # RFC 3515 §2.4.5 requires a Status-Line. RFC 3420 §2 permits
  # complete optional fields and a separately delimited binary body.
  @line ~r/\Asip\/2\.0 ([1-6][0-9]{2}) (?:[A-Za-z0-9;\/?:@&=+$,_.!~*'() \t-]|%[0-9A-Fa-f]{2}|[\x80-\xbf]|[\xc0-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf7][\x80-\xbf]{3}|[\xf8-\xfb][\x80-\xbf]{4}|[\xfc-\xfd][\x80-\xbf]{5})*\z/i
  @word ~S|[a-zA-Z0-9.!%*_+\x60'~()<>:\\"/\[\]?{}-]+|
  @id ~r/\A#{@word}(?:@#{@word})?\z/
  @single ~w(call-id cseq from to content-type content-length max-forwards expires)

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
        not Regex.match?(~r/[\x00-\x08\x0a-\x1f\x7f]/, value) and
          valid?(Message.normalize_name(name), value)
      end)
    else
      _ -> false
    end
  end

  @spec valid?(binary(), binary()) :: boolean()
  defp valid?("call-id", value), do: Regex.match?(@id, value)
  defp valid?("content-type", value), do: CallContentType.valid?(value)

  defp valid?("cseq", value) do
    case Regex.run(~r/\A([0-9]+)[ \t]+[A-Za-z0-9.!%*_+\x60'~-]+\z/, value) do
      [_, n] -> String.to_integer(n) < 2_147_483_648
      _ -> false
    end
  end

  defp valid?(name, value) when name in ["to", "from"], do: address?(value)
  defp valid?("contact", "*"), do: true

  defp valid?(name, value) when name in ["contact", "route", "record-route"],
    do: Enum.all?(Address.split_list(value), &address?(Message.trim_ows(&1)))

  defp valid?("via", value), do: Enum.all?(Address.split_list(value), &via?(Message.trim_ows(&1)))

  defp valid?(name, value) when name in ["expires", "max-forwards"],
    do: Regex.match?(~r/\A[0-9]+\z/, value)

  defp valid?(_, _), do: true

  @spec address?(binary()) :: boolean()
  defp address?(value) do
    case Address.angle_brackets(value) do
      {display, uri, suffix} ->
        Address.display_valid?(display) and uri?(uri) and params?(suffix)

      nil ->
        [uri | fields] = Message.split_unquoted(value, ?;)
        uri?(Message.trim_ows(uri)) and params?(Enum.map_join(fields, &(";" <> &1)))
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

  @spec sip_uri?(binary()) :: boolean()
  defp sip_uri?(value) do
    case Sipper.URI.parse(value) do
      %Sipper.URI{host: host, port: port} ->
        Sipper.Credential.strict_host?(host) and (port == nil or port in 1..65_535)

      _ ->
        false
    end
  end

  @token ~S|[a-zA-Z0-9.!%*_+\x60'~-]+|
  @via ~r/\A#{@token}[ \t]*\/[ \t]*#{@token}[ \t]*\/[ \t]*#{@token}[ \t]+(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?:[ \t]*:[ \t]*([0-9]+))?([ \t]*(?:;.*)?)\z/
  @spec via?(binary()) :: boolean()
  defp via?(value) do
    case Regex.run(@via, value) do
      [_, host, port, params] ->
        Sipper.Credential.strict_host?(
          String.trim_leading(host, "[")
          |> String.trim_trailing("]")
        ) and
          (port == "" or String.to_integer(port) in 1..65_535) and params?(params)

      _ ->
        false
    end
  end

  @spec params?(binary()) :: boolean()
  defp params?(suffix) do
    [_ | fields] = parts = Message.split_unquoted(suffix, ?;)

    Address.parameters_valid?(parts) and
      Enum.all?(fields, fn field ->
        [name | rest] = :binary.split(field, "=")

        case Message.ascii_downcase(Message.trim_ows(name)) do
          key when key in ["tag", "branch"] ->
            Regex.match?(~r/\A#{@token}\z/, Message.trim_ows(List.first(rest, "")))

          _ ->
            true
        end
      end)
  end
end
