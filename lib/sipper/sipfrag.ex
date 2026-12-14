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
    with {:ok, msg, ""} <- Message.parse("SIP/2.0 200 OK\r\n" <> rest, framing: :datagram),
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

  defp valid?(name, value) when name in ["to", "from"] do
    match?(%Address{uri: %Sipper.URI{}}, Address.parse(value)) and
      case Message.address_tags(value) do
        [] -> true
        [tag] -> is_binary(tag)
        _ -> false
      end
  end

  defp valid?("via", value) do
    Enum.all?(Address.split_list(value), fn item ->
      match?(
        %{host: host, port: port} when host != "" and port in 1..65_535,
        Message.parse_via(Message.trim_ows(item))
      )
    end)
  end

  defp valid?(name, value) when name in ["expires", "max-forwards"],
    do: Regex.match?(~r/\A[0-9]+\z/, value)

  defp valid?(_, _), do: true
end
