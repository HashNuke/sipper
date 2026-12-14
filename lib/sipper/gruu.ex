defmodule Sipper.Gruu do
  @moduledoc false
  alias Sipper.{Address, Credential, Message, SecureRoute, URI}

  @derive {Inspect, only: []}
  defstruct [:public, :temporary]
  @opaque t :: %__MODULE__{public: binary() | nil, temporary: binary() | nil}

  # RFC 5627 §§4.2 and 7. Decode quoted-pairs in the enclosing quoted
  # string. The resulting URI is opaque, including percent escapes.
  @spec from_contact(binary()) :: t()
  def from_contact(suffix) do
    [_ | fields] = Message.split_unquoted(suffix, ?;)

    params =
      Map.new(fields, fn field ->
        [name | value] = :binary.split(field, "=")
        {Message.ascii_downcase(Message.trim_ows(name)), List.first(value)}
      end)

    %__MODULE__{public: decode(params["pub-gruu"]), temporary: decode(params["temp-gruu"])}
  end

  @spec decode(binary() | nil) :: binary() | nil
  defp decode(nil), do: nil

  defp decode(value) do
    with [_, body] <- Regex.run(~r/\A"(.*)"\z/, Message.trim_ows(value)),
         raw = Regex.replace(~r/\\(.)/, body, "\\1"),
         true <- valid?(raw) do
      raw
    else
      _ -> nil
    end
  end

  @spec valid?(binary()) :: boolean()
  def valid?(raw) do
    with true <- Address.raw_route?(raw),
         %URI{} = uri <- URI.parse(raw),
         true <- Credential.strict_host?(uri.host) do
      # RFC 3261 §§19.1.4, 25.1. Compare escaped names only for policy.
      # Never rebuild the opaque URI from this normalized view.
      policy = URI.policy_parameters(uri)
      names = Enum.map(policy.params, fn {name, _} -> Message.ascii_downcase(name) end)

      "gr" in names and "method" not in names and "ttl" not in names and
        compatible?(policy)
    else
      _ -> false
    end
  end

  @spec compatible?(URI.t()) :: boolean()
  defp compatible?(%URI{scheme: "sips"} = uri), do: SecureRoute.supports_hop?(uri, :tls)

  defp compatible?(uri),
    do: SecureRoute.supports_hop?(uri, :udp) or SecureRoute.supports_hop?(uri, :tcp)

  # RFC 7647 §4. Presence alone rules out the legacy dialog usage,
  # even if policy would reject the target for a new subscription.
  @spec marked?(binary() | nil) :: boolean()
  def marked?(nil), do: false

  def marked?(raw) do
    case URI.parse(raw) do
      %URI{} = uri ->
        Enum.any?(URI.policy_parameters(uri).params, fn {name, _} ->
          Message.ascii_downcase(name) == "gr"
        end)

      nil ->
        false
    end
  end

  @spec remember(boolean(), boolean()) :: boolean()
  def remember(true, _), do: true
  def remember(false, marker), do: marker

  @spec legacy_allowed?(boolean(), boolean()) :: boolean()
  def legacy_allowed?(false, false), do: true
  def legacy_allowed?(_, _), do: false

  @spec contact(Sipper.RegistrationRoute.t() | nil, boolean()) :: binary() | nil
  def contact(nil, _), do: nil

  def contact(route, secure) do
    if Sipper.RegistrationRoute.live?(route) do
      select(current(route), secure)
    end
  end

  @spec current(Sipper.RegistrationRoute.t()) :: t() | nil
  defp current(route) do
    case :ets.lookup(route.identities, :current) do
      [{:current, pairs}] -> pairs[route.physical_guard]
      [] -> nil
    end
  rescue
    ArgumentError -> nil
  end

  @opaque source :: :fallback | {Sipper.RegistrationRoute.t(), boolean(), binary()}
  @spec source(Sipper.RegistrationRoute.t(), boolean(), binary()) :: source()
  def source(route, secure, fallback),
    do: {%{Map.put(route, :retry, true) | gruu: nil}, secure, fallback}

  @spec refresh(Message.t(), source() | nil) :: Message.t()
  def refresh(message, nil), do: message

  def refresh(message, :fallback) do
    case Message.get(message, "Contact") do
      "<sip:" <> rest ->
        if secure_request?(message),
          do: Message.put_first(message, "Contact", "<sips:" <> rest),
          else: message

      _ ->
        message
    end
  end

  def refresh(message, {route, secure, fallback}) do
    # RFC 5630 §5.1.1.2. A refresh can add a secure hop.
    required = secure or secure_request?(message)
    uri = contact(route, required) || fallback_scheme(fallback, required)
    Message.put_first(message, "Contact", "<#{uri}>")
  end

  @spec secure_request?(Message.t()) :: boolean()
  defp secure_request?(%{request_uri: nil}), do: false

  defp secure_request?(message) do
    target = match?(%URI{scheme: "sips"}, URI.parse(message.request_uri))
    Sipper.RegistrationRoute.requires_sips?(Message.get_all(message, "Route"), target)
  end

  @spec fallback_scheme(binary(), boolean()) :: binary()
  defp fallback_scheme("sip:" <> rest, true), do: "sips:" <> rest
  defp fallback_scheme(uri, _), do: uri

  @spec select(t() | nil, boolean()) :: binary() | nil
  def select(nil, _), do: nil

  def select(pair, secure),
    do: prefer(eligible(pair.public, secure), eligible(pair.temporary, secure))

  @spec eligible(binary() | nil, boolean()) :: binary() | nil
  defp eligible(nil, _), do: nil

  defp eligible(raw, secure),
    do: if(eligible_scheme?(secure, URI.parse(raw).scheme == "sips"), do: raw)

  @spec eligible_scheme?(boolean(), boolean()) :: boolean()
  def eligible_scheme?(secure, sips), do: secure === sips

  @spec prefer(binary() | nil, binary() | nil) :: binary() | nil
  def prefer(nil, temporary), do: temporary
  def prefer(public, _), do: public
end
