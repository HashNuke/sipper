defmodule Sipper.TrunkRoute do
  @moduledoc false
  alias Sipper.{Address, Dialog, Invitation, Message, URI}

  @type mode :: :direct | :loose_proxy
  @type peers :: [Invitation.peer()]

  @spec policy(:inet.ip_address(), term(), keyword()) ::
          {:ok, peers(), mode(), keyword()} | :error
  def policy({127, 0, 0, 1}, {{127, 0, 0, 1}, port} = peer, opts) when port in 1..65_535,
    do: {:ok, [peer], :direct, opts}

  def policy({_, _, _, _} = bind, opts, []) when is_list(opts) do
    with true <- Keyword.keyword?(opts),
         [] <- Keyword.keys(opts) -- [:peers, :routing, :pending_limit, :decision_timeout],
         peers when length(peers) in 1..64 <- Keyword.get(opts, :peers),
         true <- Enum.uniq(peers) == peers and Enum.all?(peers, &peer?/1),
         true <- Enum.all?(peers, fn {ip, _port} -> Sipper.Account.bind_allows?(bind, ip) end),
         mode when mode in [:direct, :loose_proxy] <- Keyword.get(opts, :routing, :direct) do
      {:ok, peers, mode, Keyword.drop(opts, [:peers, :routing])}
    else
      _ -> :error
    end
  end

  def policy(_, _, _), do: :error

  @spec peer?(term()) :: boolean()
  defp peer?({{a, b, c, d}, port}),
    do: a in 1..223 and b in 0..255 and c in 0..255 and d in 0..255 and port in 1..65_535

  defp peer?(_), do: false

  @spec via?(Message.t(), mode()) :: boolean()
  def via?(request, mode) do
    vias = request |> Message.get_all("Via") |> Enum.flat_map(&Message.split_unquoted(&1, ?,))
    via_count?(mode, length(vias))
  end

  @spec via_count?(mode(), non_neg_integer()) :: boolean()
  def via_count?(:direct, count), do: count === 1
  def via_count?(:loose_proxy, count), do: count in 1..8

  @spec route_allowed?(mode(), boolean(), boolean()) :: boolean()
  def route_allowed?(:loose_proxy, true, true), do: true
  def route_allowed?(_, _, _), do: false

  @spec contact_allowed?(boolean(), boolean()) :: boolean()
  def contact_allowed?(false, matches), do: matches
  def contact_allowed?(true, _), do: true

  # RFC 3261 §12.1.1. Preserve request order and URI parameters.
  @spec routes(Message.t()) :: [binary()]
  def routes(request) do
    request |> Message.get_all("Record-Route") |> Enum.flat_map(&Address.split_list/1)
  end

  @spec refusal(Message.t(), Invitation.peer(), mode()) :: 400 | 403 | nil
  def refusal(request, peer, mode) do
    routes = routes(request)

    cond do
      Message.get(request, "Route") != nil -> 403
      not permitted?(routes, mode, peer) -> 403
      not contact?(request, peer, routes != []) -> 400
      true -> nil
    end
  end

  @spec permitted?([binary()], mode(), Invitation.peer()) :: boolean()
  defp permitted?([], _, _), do: true

  defp permitted?([route], mode, peer) when byte_size(route) <= 512 do
    with %Address{} = address <- Address.parse(route),
         %URI{scheme: "sip", password: nil, headers: [], params: params} = uri <-
           URI.parse(Address.uri_string(address)) do
      route_allowed?(mode, Enum.member?(params, {"lr", nil}), matches?(uri, peer)) and
        udp?(List.delete(params, {"lr", nil}))
    else
      _ -> false
    end
  end

  defp permitted?(_, _, _), do: false

  @spec contact?(Message.t(), Invitation.peer(), boolean()) :: boolean()
  defp contact?(req, peer, routed?) do
    with [c] <- Message.get_all(req, "Contact"),
         [_] <- Address.split_list(c),
         target when is_binary(target) <- Dialog.remote_target(req),
         %URI{scheme: "sip", password: nil, headers: [], params: params} = uri <-
           URI.parse(target) do
      udp?(params) and contact_allowed?(routed?, matches?(uri, peer))
    else
      _ -> false
    end
  end

  @spec matches?(URI.t(), Invitation.peer()) :: boolean()
  defp matches?(uri, {ip, port}),
    do: uri.host == List.to_string(:inet.ntoa(ip)) and (uri.port || 5060) == port

  @spec udp?([{binary(), binary() | nil}]) :: boolean()
  defp udp?([]), do: true

  defp udp?([{name, value}]) when is_binary(value),
    do: String.downcase(name, :ascii) == "transport" and String.downcase(value, :ascii) == "udp"

  defp udp?(_), do: false
end
