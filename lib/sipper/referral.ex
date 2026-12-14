defmodule Sipper.Referral do
  @moduledoc false
  alias Sipper.{Address, BindingGrant, CallContentType, Message, SecureRoute}
  @type state :: :active | :pending | :terminated
  @type evidence :: {:ok, state(), 100..699, non_neg_integer() | nil} | :invalid_notify
  @type outcome :: :accepted | :progress | :succeeded | :sip_final | :invalid_notify

  # RFC 3515 §§2.4.5–7 and RFC 7647 §5. The transaction and the
  # referred action supply different status lines.
  @spec outcome(state() | :accepted, 100..699) :: outcome()
  def outcome(:accepted, _), do: :accepted
  def outcome(:terminated, status) when status < 200, do: :invalid_notify
  def outcome(:terminated, status) when status < 300, do: :succeeded
  def outcome(:terminated, _), do: :sip_final
  def outcome(_, status) when status < 200, do: :progress
  def outcome(_, _), do: :invalid_notify

  # RFC 6665 §4.2.2. A notification alone cannot extend the grant.
  @spec expiry(integer(), integer()) :: integer()
  def expiry(previous, proposed), do: if(previous < proposed, do: previous, else: proposed)

  @spec authorized?(boolean(), boolean()) :: boolean()
  def authorized?(true, true), do: true
  def authorized?(_, _), do: false

  @spec release(boolean(), [Sipper.Transfer.event()]) :: [Sipper.Transfer.event()]
  def release(false, _), do: []
  def release(true, events), do: events

  @spec matches?(Message.t(), non_neg_integer()) :: boolean()
  def matches?(request, sequence) do
    with [value] <- Message.get_all(request, "Event"),
         {"refer", params} <- parameters(value) do
      ids = for {"id", value} <- params, do: value
      SecureRoute.refer_matches?(Integer.to_string(sequence), ids)
    else
      _ -> false
    end
  end

  @spec parameters(binary()) :: {binary(), [{binary(), binary() | nil}]} | :error
  defp parameters(value) do
    [token | fields] = Message.split_unquoted(value, ?;)

    if Address.parameters_valid?(["" | fields]) do
      params =
        for field <- fields do
          [key | rest] = :binary.split(field, "=")
          {normalize(key), List.first(Enum.map(rest, &Message.trim_ows/1))}
        end

      {Message.trim_ows(token), params}
    else
      :error
    end
  end

  @spec normalize(binary()) :: binary()
  defp normalize(value), do: value |> Message.trim_ows() |> Message.ascii_downcase()

  # RFC 6665 §§4.1.3, 8.2.3. Never retain arbitrary sipfrag fields.
  @spec evidence(Message.t()) :: evidence()
  def evidence(request) do
    with [state] <- Message.get_all(request, "Subscription-State"),
         {token, fields} <- parameters(state),
         true <- Enum.all?(fields, &valid_field?/1),
         {kind, seconds} <- subscription({normalize(token), fields}),
         [mime] <- Message.get_all(request, "Content-Type"),
         true <- sipfrag?(mime),
         status when is_integer(status) <- Sipper.Sipfrag.status(request.body),
         true <- outcome(kind, status) != :invalid_notify do
      {:ok, kind, status, seconds}
    else
      _ -> :invalid_notify
    end
  end

  # RFC 3420 §5. Default to the only SIP version parsed here.
  @spec sipfrag?(binary()) :: boolean()
  defp sipfrag?(mime) do
    with true <- CallContentType.valid?(mime),
         {type, params} <- parameters(mime),
         true <- Regex.match?(~r/\Amessage[ \t]*\/[ \t]*sipfrag\z/i, type) do
      Enum.all?(params, fn
        {"version", value} -> value in ["2.0", ~s("2.0")]
        _ -> true
      end)
    else
      _ -> false
    end
  end

  @spec valid_field?({binary(), binary() | nil}) :: boolean()
  defp valid_field?({"reason", value}),
    do: is_binary(value) and not String.starts_with?(value, ["[", "\""])

  defp valid_field?({"retry-after", value}), do: is_integer(BindingGrant.seconds([value || ""]))
  defp valid_field?(_), do: true

  @spec subscription({binary(), [{binary(), binary() | nil}]} | :error) ::
          {state(), non_neg_integer() | nil} | :error
  defp subscription({"terminated", _}), do: {:terminated, nil}

  defp subscription({name, params}) when name in ["active", "pending"] do
    values = for {"expires", value} <- params, do: value || ""

    case BindingGrant.seconds(values) do
      :invalid_expiry -> :error
      n -> {if(name == "active", do: :active, else: :pending), n}
    end
  end

  defp subscription(_), do: :error
end
