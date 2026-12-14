defmodule Sipper.Update do
  @moduledoc false

  alias Sipper.{CallContentType, Message, OfferAnswer}

  @type offer :: OfferAnswer.description() | :none
  @type admission :: :ok | :busy | :update_disallowed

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

  @type lock :: :incoming_update | :outgoing_update | :incoming_invite | :outgoing_invite | :idle
  # RFC 3311 §5.2. A bodyless UPDATE may overlap the INVITE exchange.
  @spec incoming(lock(), boolean()) :: 491 | 500 | :offer | :refresh
  def incoming(:incoming_update, _), do: 500
  def incoming(:outgoing_update, _), do: 491
  def incoming(_, false), do: :refresh
  def incoming(:incoming_invite, true), do: 500
  def incoming(:outgoing_invite, true), do: 491
  def incoming(:idle, true), do: :offer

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
