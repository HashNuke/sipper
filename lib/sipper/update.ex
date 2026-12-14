defmodule Sipper.Update do
  @moduledoc false

  alias Sipper.{CallContentType, Message, OfferAnswer}

  @type offer :: OfferAnswer.description() | :none
  @type admission :: :ok | :busy | :update_disallowed

  @type resolution :: :rejected | {:answered, OfferAnswer.description()}

  # RFC 3311 §5 and RFC 3264 §4. A refused offer leaves the previous
  # description in force. A nil early override inherits the initial one.
  @spec local_body(OfferAnswer.description() | nil, resolution()) ::
          OfferAnswer.description() | nil
  def local_body(previous, :rejected), do: previous
  def local_body(_, {:answered, body}), do: body

  # RFC 3311 §§4–5 and RFC 3261 §20.5. Method tokens are case-sensitive.
  @spec supported?(Message.t()) :: boolean()
  def supported?(message) do
    message
    |> Message.get_all("Allow")
    |> Enum.flat_map(&:binary.split(&1, ",", [:global]))
    |> Enum.any?(&(Message.trim_ows(&1) == "UPDATE"))
  end

  @spec admit(boolean(), term(), binary(), boolean()) :: admission()
  def admit(false, _, _, _), do: :update_disallowed
  def admit(true, leg, leg, true), do: :busy
  def admit(true, leg, leg, false), do: :ok
  def admit(true, _, _, _), do: :update_disallowed

  # RFC 3311 §5.1 and RFC 6337 §4.3. An early offer waits for
  # completion of the reliable exchange and all corresponding PRACKs.
  # A private PRACK must never inherit the final or replacement route.
  @spec refresh_prack?(boolean(), boolean()) :: boolean()
  def refresh_prack?(true, _), do: false
  def refresh_prack?(_, same), do: same

  @spec uncertain?(boolean(), boolean(), boolean()) :: boolean()
  def uncertain?(true, false, success), do: success
  def uncertain?(_, _, _), do: false

  @spec lost?(Sipper.Transaction.effect()) :: boolean()
  def lost?({:timeout, _}), do: true
  def lost?({:transport_error, _}), do: true
  def lost?({:deliver, %{status: status}}), do: status in [408, 481]
  def lost?(_), do: false

  @spec live_exchange?(boolean(), boolean()) :: boolean()
  def live_exchange?(false, _), do: false
  def live_exchange?(true, selected), do: selected

  @spec send_bye?(boolean(), boolean()) :: boolean()
  def send_bye?(true, live), do: live
  def send_bye?(false, _), do: true

  @spec occupied?(boolean(), boolean()) :: boolean()
  def occupied?(false, _), do: false
  def occupied?(true, same_leg), do: same_leg

  @spec early(boolean(), boolean()) :: admission()
  def early(false, _), do: :update_disallowed
  def early(true, true), do: :busy
  def early(true, false), do: :ok

  # RFC 6337 §4.3. An unanswered peer offer takes precedence over
  # outstanding client transactions on that early dialog.
  @spec early_offer(boolean(), boolean(), boolean()) :: :offer | 488 | 491 | 500
  def early_offer(true, _, _), do: 500
  def early_offer(false, false, _), do: 488
  def early_offer(false, true, true), do: 491
  def early_offer(false, true, false), do: :offer

  @spec disqualify?(Sipper.Error.kind(), integer() | nil) :: boolean()
  def disqualify?(:change_rejected, status), do: status == 408 or status == 481
  def disqualify?(:glare, _), do: false
  def disqualify?(_, _), do: true

  @type lock :: :incoming_update | :outgoing_update | :incoming_invite | :outgoing_invite | :idle
  # RFC 3311 §5.2. A bodyless UPDATE may overlap the INVITE exchange.
  @spec incoming(lock(), boolean()) :: 491 | 500 | :offer | :refresh
  def incoming(:incoming_update, _), do: 500
  def incoming(:outgoing_update, _), do: 491
  def incoming(_, false), do: :refresh
  def incoming(:incoming_invite, true), do: 500
  def incoming(:outgoing_invite, true), do: 491
  def incoming(:idle, true), do: :offer

  # RFC 6141 §§4.6–4.8. A later successful remote request supersedes
  # an older pending one regardless of application decision order.
  @spec commit_target(boolean(), binary() | nil, binary() | nil) :: binary() | nil
  def commit_target(false, current, _), do: current
  def commit_target(true, _, target), do: target

  @type content :: :offer | :ignore | :encoding | :type
  @spec content(boolean(), boolean(), boolean()) :: content()
  def content(_, true, true), do: :offer
  def content(true, _, _), do: :ignore
  def content(false, false, _), do: :encoding
  def content(false, true, false), do: :type

  # RFC 3261 §§8.2.3 and 20.11. An absent handling parameter means required.
  @spec inbound(Message.t()) :: {:ok, OfferAnswer.description() | nil} | {:error, Message.t()}
  def inbound(%{body: ""}), do: {:ok, nil}

  def inbound(request) do
    offer = OfferAnswer.description(request)
    encodings = Message.get_all(request, "Content-Encoding")

    identity =
      encodings == [] or
        Enum.all?(encodings, &(Message.ascii_downcase(Message.trim_ows(&1)) == "identity"))

    case content(optional?(request), identity, offer != nil) do
      :offer ->
        {:ok, offer}

      :ignore ->
        {:ok, nil}

      problem ->
        accept = if offer == nil, do: [{"Accept", "application/sdp"}], else: []

        fields =
          if problem == :encoding, do: [{"Accept-Encoding", "identity"} | accept], else: accept

        {:error, Message.response(request, 415, "Unsupported Media Type", fields)}
    end
  end

  @spec optional?(Message.t()) :: boolean()
  defp optional?(request) do
    with [field] <- Message.get_all(request, "Content-Disposition"),
         {_, params} <- Message.parameters(field),
         [{_, value}] when is_binary(value) <-
           Enum.filter(params, fn {name, _} -> Message.ascii_downcase(name) == "handling" end) do
      Message.ascii_downcase(value) == "optional"
    else
      _ -> false
    end
  end

  @spec offer(term()) :: {:ok, offer()} | :error
  def offer(offer: :none), do: {:ok, :none}

  def offer(offer: body) do
    with {mime, bytes} when is_binary(bytes) and bytes != "" <- CallContentType.offer(body, nil),
         true <- CallContentType.valid?(mime) do
      {:ok, {mime, bytes}}
    else
      _ -> :error
    end
  end

  def offer(_), do: :error
end
