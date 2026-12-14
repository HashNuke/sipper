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
  @spec resolve(Message.t(), binary(), binary(), expiry(), identity()) :: decision()
  def resolve(response, aor, ours, requested, identity) do
    with [field] <- Message.get_all(response, "To"),
         {raw, suffix} <- parts(Message.trim_ows(field)),
         true <- valid_to?(suffix),
         %URI{} = uri <- URI.parse(raw),
         true <- valid_uri?(raw, uri),
         true <- matches?(address(raw), address(aor)) do
      resolve_list(response, ours, requested, canonical(identity))
    else
      _ -> outcome(requested, :protocol)
    end
  end

  # RFC 3261 §8.2.6.2. A response may add a To tag, but neither URI changes.
  @spec same_address?(binary(), binary()) :: boolean()
  def same_address?(expected, actual) do
    with {ours, _} <- parts(Message.trim_ows(expected)),
         {raw, suffix} <- parts(Message.trim_ows(actual)),
         true <- valid_to?(suffix),
         %URI{} = uri <- URI.parse(raw) do
      valid_uri?(raw, uri) and matches?(raw, ours)
    else
      _ -> false
    end
  end

  @tag_value ~r/\A[ \t]*tag[ \t]*=[ \t]*[a-zA-Z0-9.!%*_+`'~-]+[ \t]*\z/i
  @spec valid_to?(binary()) :: boolean()
  defp valid_to?(suffix) do
    fields = Message.split_unquoted(suffix, ?;)

    Address.parameters_valid?(fields) and
      Enum.all?(fields, fn item ->
        name = item |> :binary.split("=") |> hd() |> Message.trim_ows() |> String.downcase(:ascii)
        name != "tag" or Regex.match?(@tag_value, item)
      end)
  end

  # RFC 3261 §19.1.1 Table 1 limits To and From independently
  # of the registrar target and the Contact URI.
  @spec address(binary()) :: binary()
  def address(value) do
    uri = URI.parse(value)
    params = Enum.filter(uri.params, fn {name, v} -> aor_parameter?({fold(name), v}) end)
    URI.to_string(%{uri | port: nil, params: params, headers: []})
  end

  @spec aor_parameter?({binary(), binary() | nil}) :: boolean()
  def aor_parameter?({"transport", _}), do: false
  def aor_parameter?({"method", _}), do: false
  def aor_parameter?({"ttl", _}), do: false
  def aor_parameter?({"maddr", _}), do: false
  def aor_parameter?({"lr", _}), do: false
  def aor_parameter?(_), do: true

  @spec resolve_list(Message.t(), binary(), expiry(), identity()) :: decision()
  defp resolve_list(response, ours, requested, identity) do
    fields = Message.get_all(response, "Contact")
    entries = Enum.flat_map(fields, &Address.split_list/1)
    global = seconds(Message.get_all(response, "Expires"))

    evidence =
      Enum.reduce_while(entries, :absent, fn entry, previous ->
        case parse_entry(Message.trim_ows(entry), ours, identity) do
          :foreign ->
            {:cont, previous}

          {:counterpart, local} ->
            effective = effective_grant(local, global, requested)

            check_counterpart(requested, effective, previous)

          :protocol ->
            {:halt, :protocol}

          {:match, _} when previous != :absent ->
            {:halt, :protocol}

          {:match, local} ->
            {:cont, effective_grant(local, global, requested)}
        end
      end)

    outcome(requested, evidence)
  end

  @spec check_counterpart(expiry(), expiry() | :invalid_expiry, evidence()) ::
          {:halt, :protocol} | {:cont, evidence()}
  defp check_counterpart(requested, effective, previous) do
    if Sipper.RegistrationPolicy.conflict?(requested, true, effective),
      do: {:halt, :protocol},
      else: {:cont, previous}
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

  # Called only after resolve/5 proves a single positive Outbound grant.
  @spec gruu(Message.t(), binary(), {binary(), pos_integer()}) :: Sipper.Gruu.t() | nil
  def gruu(response, ours, identity) do
    matches =
      for row <- Message.get_all(response, "Contact"),
          entry <- Address.split_list(row),
          raw = Message.trim_ows(entry),
          match?({:match, _}, parse_entry(raw, ours, canonical(identity))),
          {_, suffix} = parts(raw),
          do: suffix

    case matches do
      [suffix] -> Sipper.Gruu.from_contact(suffix)
      _ -> nil
    end
  end

  @spec parse_entry(binary(), binary(), identity()) ::
          :foreign | :protocol | {:match | :counterpart, expiry() | :invalid_expiry | nil}
  defp parse_entry(entry, ours, identity) do
    with {raw, suffix} <- parts(entry),
         true <- contact_uri?(raw),
         [start | params] <- Message.split_unquoted(suffix, ?;),
         "" <- Message.trim_ows(start),
         {expiry, other} <- Enum.split_with(params, &expiry?/1),
         true <- Address.parameters_valid?(["" | other]),
         true <- Enum.all?(other, &valid_quality?/1),
         actual when actual != :invalid <- flow_identity(other) do
      value = seconds(Enum.map(expiry, &expiry_value/1))

      cond do
        same_binding?(identity, actual, matches?(raw, ours)) -> {:match, value}
        value == :invalid_expiry -> :protocol
        counterpart?(raw, ours) -> {:counterpart, value}
        true -> :foreign
      end
    else
      _ -> :protocol
    end
  end

  @spec counterpart?(binary(), binary()) :: boolean()
  defp counterpart?(raw, "sips:" <> rest), do: matches?(raw, "sip:" <> rest)
  defp counterpart?(_, _), do: false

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

  # RFC 3261 §§10.2.1, 25.1 also allow absolute URIs in the list.
  @absolute ~r/\A([a-zA-Z][a-zA-Z0-9+.-]*):(?:[a-zA-Z0-9_.!~*'();\/?:@&=+$,-]|%[\da-fA-F]{2})+\z/
  @spec contact_uri?(binary()) :: boolean()
  defp contact_uri?(raw) do
    case URI.parse(raw) do
      %URI{} = uri ->
        Credential.strict_host?(uri.host) and valid_uri?(raw, uri)

      nil ->
        case Regex.run(@absolute, raw) do
          [_, scheme] -> String.downcase(scheme, :ascii) not in ["sip", "sips"]
          _ -> absolute_ipv6?(raw)
        end
    end
  end

  @spec absolute_ipv6?(binary()) :: boolean()
  defp absolute_ipv6?(raw) do
    with {:ok, %Elixir.URI{scheme: scheme, host: host}} when is_binary(host) and is_binary(scheme) <-
           Elixir.URI.new(raw),
         false <- scheme in ["sip", "sips"],
         {:ok, _} <- :inet.parse_ipv6strict_address(:binary.bin_to_list(host)) do
      Regex.match?(@absolute, String.replace(raw, "[" <> host <> "]", "host"))
    else
      _ -> false
    end
  end

  # RFC 5626 §§4.1, 6, 10. Our configured instances are UUID URNs,
  # whose scheme, namespace and hexadecimal digits ignore ASCII case.
  @spec canonical(identity()) :: identity()
  defp canonical(nil), do: nil
  defp canonical({instance, id}), do: {String.downcase(instance, :ascii), id}

  @spec same_binding?(identity(), identity(), boolean()) :: boolean()
  def same_binding?(nil, actual, same_uri), do: same_uri and identity?(nil, actual)
  def same_binding?(expected, actual, _), do: identity?(expected, actual)

  @spec identity?(identity(), identity()) :: boolean()
  def identity?(nil, nil), do: true
  def identity?({instance, id}, {instance, id}), do: true
  def identity?(_, _), do: false

  @spec flow_identity([binary()]) :: identity() | :invalid
  defp flow_identity(fields) do
    params =
      Map.new(fields, fn field ->
        [name | values] = :binary.split(field, "=")
        {String.downcase(Message.trim_ows(name), :ascii), Enum.map(values, &Message.trim_ows/1)}
      end)

    case {params["+sip.instance"], params["reg-id"]} do
      {nil, nil} -> nil
      {[instance], nil} -> if instance_value(instance), do: nil, else: :invalid
      {[instance], [id]} -> parse_identity(instance, id)
      _ -> :invalid
    end
  end

  # RFC 8141 §§2–3.1. Compare only the assigned name. The local
  # instance uses RFC 9562 §4 UUID syntax.
  @urn ~r/\A"<([Uu][Rr][Nn]:([a-zA-Z0-9][a-zA-Z0-9-]{0,30}[a-zA-Z0-9]):[^\/?#][^?#]*)([^"]*)>"\z/
  @spec instance_value(binary()) :: binary() | nil
  defp instance_value(value) do
    with [_, name, nid, optional] <- Regex.run(@urn, value),
         true <- Regex.match?(@absolute, name <> optional),
         true <- components?(optional) do
      assigned_name(String.downcase(nid, :ascii), name, Sipper.Outbound.valid_instance_id?(name))
    else
      _ -> nil
    end
  end

  # RFC 8141 §§2.3.1–2.3.2. Validate each component before ignoring
  # it. The enclosing RFC 5626 uric grammar excludes raw fragments.
  @spec components?(binary()) :: boolean()
  defp components?(""), do: true
  defp components?("?+" <> rest), do: Enum.all?(:binary.split(rest, "?="), &component?/1)
  defp components?("?=" <> rest), do: component?(rest)
  defp components?(_), do: false

  @spec component?(binary()) :: boolean()
  defp component?(<<first, _::binary>>) when first not in [?/, ??], do: true
  defp component?(_), do: false

  @spec assigned_name(binary(), binary(), boolean()) :: binary() | nil
  def assigned_name("uuid", _, false), do: nil
  def assigned_name(_, name, _), do: name

  @spec parse_identity(binary(), binary()) :: identity() | :invalid
  defp parse_identity(instance, id) do
    with raw when is_binary(raw) <- instance_value(instance),
         number = seconds([id]),
         true <- Sipper.Outbound.valid_reg_id?(number) do
      canonical({raw, number})
    else
      _ -> :invalid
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
  @password ~r/\A(?:[a-zA-Z0-9_.!~*\x27()&=+$,-]|%[\da-fA-F]{2})*\z/
  @spec valid_uri?(binary(), URI.t()) :: boolean()
  defp valid_uri?(raw, uri) do
    names = Enum.map(uri.params, fn {name, _} -> fold(name) end)

    raw =
      if uri.password && Regex.match?(@password, uri.password),
        do: String.replace(raw, ":" <> uri.password <> "@", "@", global: false),
        else: raw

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
