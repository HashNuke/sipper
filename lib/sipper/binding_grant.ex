defmodule Sipper.BindingGrant do
  @moduledoc false
  alias Sipper.{Address, Credential, Message, URI}

  @type expiry :: 0..4_294_967_295
  @type evidence :: expiry() | :absent | :invalid_expiry | :protocol
  @type decision ::
          :removed
          | :unconfirmed
          | :binding_missing
          | :invalid_expiry
          | :protocol
          | {:grant, pos_integer()}

  # RFC 3261 §§10.2.3, 10.3. Only a complete current list can
  # establish absence. The request interval never proves a grant.
  @type identity :: {binary(), pos_integer()} | nil
  @spec resolve(Message.t(), binary(), expiry(), identity()) :: decision()
  def resolve(response, ours, requested, identity) do
    fields = Message.get_all(response, "Contact")
    entries = Enum.flat_map(fields, &Address.split_list/1)
    global = seconds(Message.get_all(response, "Expires"))

    evidence =
      Enum.reduce_while(entries, :absent, fn entry, previous ->
        case parse_entry(Message.trim_ows(entry), ours, identity) do
          :foreign -> {:cont, previous}
          :protocol -> {:halt, :protocol}
          {:match, _} when previous != :absent -> {:halt, :protocol}
          {:match, local} -> {:cont, effective_grant(local, global, requested)}
        end
      end)

    outcome(requested, evidence)
  end

  @spec effective_grant(
          expiry() | nil | :invalid_expiry,
          expiry() | nil | :invalid_expiry,
          expiry()
        ) :: expiry() | :invalid_expiry
  def effective_grant(nil, nil, _), do: :invalid_expiry
  def effective_grant(nil, global, _), do: global
  def effective_grant(local, _, _), do: local

  @spec outcome(expiry(), evidence()) :: decision()
  def outcome(0, :absent), do: :removed
  def outcome(0, 0), do: :removed
  def outcome(0, _), do: :unconfirmed
  def outcome(_, :absent), do: :binding_missing
  def outcome(_, 0), do: :binding_missing
  def outcome(_, n) when is_integer(n), do: {:grant, n}
  def outcome(_, error), do: error

  @spec parse_entry(binary(), binary(), identity()) ::
          :foreign | :protocol | {:match, expiry() | :invalid_expiry | nil}
  defp parse_entry(entry, ours, identity) do
    with {raw, suffix} <- parts(entry),
         %URI{} = uri <- URI.parse(raw),
         true <- Credential.strict_host?(uri.host),
         true <- valid_uri?(raw, uri),
         [start | params] <- Message.split_unquoted(suffix, ?;),
         "" <- Message.trim_ows(start),
         {expiry, other} <- Enum.split_with(params, &expiry?/1),
         true <- Address.parameters_valid?(["" | other]),
         true <- Enum.all?(other, &valid_quality?/1) do
      value = seconds(Enum.map(expiry, &expiry_value/1))

      cond do
        matches?(raw, ours) and identity?(identity, flow_identity(suffix)) -> {:match, value}
        value == :invalid_expiry -> :protocol
        true -> :foreign
      end
    else
      _ -> :protocol
    end
  end

  @spec parts(binary()) :: {binary(), binary()} | :invalid
  defp parts(entry) do
    case Address.angle_brackets(entry) do
      nil ->
        case :binary.split(entry, ";") do
          [raw] -> {raw, ""}
          [raw, params] -> {Message.trim_ows(raw), ";" <> params}
        end

      {display, raw, suffix} ->
        if Address.display_valid?(display), do: {raw, suffix}, else: :invalid
    end
  end

  @spec identity?(identity(), identity()) :: boolean()
  def identity?(nil, _), do: true
  def identity?({instance, id}, {instance, id}), do: true
  def identity?(_, _), do: false

  @spec flow_identity(binary()) :: identity()
  defp flow_identity(suffix) do
    with "<" <> value <- Message.parameter(suffix, "+sip.instance"),
         true <- String.ends_with?(value, ">"),
         id when is_binary(id) <- Message.parameter(suffix, "reg-id"),
         number when is_integer(number) and number > 0 <- seconds([id]) do
      {String.replace_suffix(value, ">", ""), number}
    else
      _ -> nil
    end
  end

  @spec valid_quality?(binary()) :: boolean()
  defp valid_quality?(param) do
    case :binary.split(param, "=") do
      [name, value] ->
        String.downcase(Message.trim_ows(name), :ascii) != "q" or
          Regex.match?(~r/\A(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)\z/, Message.trim_ows(value))

      [name] ->
        String.downcase(Message.trim_ows(name), :ascii) != "q"
    end
  end

  @header ~r/\A(?:[a-zA-Z0-9_.!~*'()\[\]\/?:+$-]|%[\da-fA-F]{2})*\z/
  @spec valid_uri?(binary(), URI.t()) :: boolean()
  defp valid_uri?(raw, uri) do
    names = Enum.map(uri.params, fn {name, _} -> fold(name) end)

    base =
      case :binary.split(raw, "@") do
        [user, rest] -> user <> "@" <> hd(:binary.split(rest, "?"))
        [target] -> hd(:binary.split(target, "?"))
      end

    names == Enum.uniq(names) and Address.raw_route?(base) and Enum.all?(uri.headers, &header?/1)
  end

  @spec header?({binary(), binary() | nil}) :: boolean()
  defp header?({name, value}) do
    name != "" and is_binary(value) and Regex.match?(@header, name) and
      Regex.match?(@header, value)
  end

  @spec expiry?(binary()) :: boolean()
  defp expiry?(field), do: Regex.match?(~r/\A[ \t]*expires[ \t]*(?:=|\z)/i, field)

  @spec expiry_value(binary()) :: binary()
  defp expiry_value(field) do
    case :binary.split(field, "=") do
      [_, value] -> Message.trim_ows(value)
      _ -> ""
    end
  end

  @spec seconds([binary()]) :: expiry() | nil | :invalid_expiry
  def seconds([]), do: nil

  def seconds([value]) do
    digits = String.trim_leading(value, "0")

    cond do
      value == "" -> :invalid_expiry
      digits == "" -> 0
      byte_size(digits) > 10 or not Regex.match?(~r/\A[0-9]+\z/, digits) -> :invalid_expiry
      true -> bounded(String.to_integer(digits))
    end
  end

  def seconds(_), do: :invalid_expiry

  @spec bounded(non_neg_integer()) :: expiry() | :invalid_expiry
  defp bounded(n) when n <= 4_294_967_295, do: n
  defp bounded(_), do: :invalid_expiry

  # RFC 3261 §19.1.4 and RFC 5954 §4.2. Our Contact has no URI
  # headers or password. Compare literal hosts without DNS resolution.
  @spec matches?(binary(), binary()) :: boolean()
  def matches?(raw, ours) do
    with %URI{headers: [], password: nil} = first <- URI.parse(raw),
         %URI{headers: [], password: nil} = second <- URI.parse(ours),
         {:ok, host} <- Credential.normalize_host(first.host),
         {:ok, ^host} <- Credential.normalize_host(second.host) do
      first.scheme == second.scheme and first.port == second.port and
        normalize(first.user) == normalize(second.user) and
        compatible?(parameters(first), parameters(second))
    else
      _ -> false
    end
  end

  @typep params :: %{binary() => binary() | nil}
  @spec parameters(URI.t()) :: params()
  defp parameters(uri) do
    Map.new(uri.params, fn {k, v} -> {fold(k), fold(v)} end)
  end

  @spec compatible?(params(), params()) :: boolean()
  defp compatible?(a, b) do
    Enum.all?(Map.keys(a) ++ Map.keys(b), fn key ->
      if key in ~w(transport user ttl method maddr) or
           (Map.has_key?(a, key) and Map.has_key?(b, key)),
         do: Map.fetch(a, key) == Map.fetch(b, key),
         else: true
    end)
  end

  @spec fold(binary() | nil) :: binary() | nil
  defp fold(nil), do: nil
  defp fold(value), do: String.downcase(normalize(value), :ascii)

  @spec normalize(binary() | nil) :: binary() | nil
  defp normalize(nil), do: nil

  defp normalize(value) do
    Regex.replace(~r/%([0-9a-fA-F]{2})/, value, fn escape, hex ->
      byte = String.to_integer(hex, 16)
      if byte in ~c";/?:@&=+$,", do: String.upcase(escape, :ascii), else: <<byte>>
    end)
  end
end
