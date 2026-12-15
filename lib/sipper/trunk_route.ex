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

  @spec refusal(Message.t(), Invitation.peer(), mode(), :udp | :tls) :: 400 | 403 | nil
  def refusal(request, peer, mode, transport) do
    routes = routes(request)

    cond do
      Message.get(request, "Route") != nil -> 403
      not permitted?(routes, mode, peer, Message.from_tag(request), transport) -> 403
      not contact?(request, peer, routes != [], transport) -> 400
      true -> nil
    end
  end

  @spec permitted?([binary()], mode(), Invitation.peer(), binary() | nil, :udp | :tls) ::
          boolean()
  defp permitted?([], _, _, _, _), do: true

  defp permitted?([route], mode, peer, _, transport) when byte_size(route) <= 512 do
    with %Address{} = address <- Address.parse(route),
         %URI{scheme: "sip", password: nil, headers: [], params: params} = uri <-
           URI.parse(Address.uri_string(address)) do
      route_allowed?(mode, Enum.member?(params, {"lr", nil}), matches?(uri, peer, transport)) and
        transport?(List.delete(params, {"lr", nil}), transport)
    else
      _ -> false
    end
  end

  # RFC 5658 §5. A proxy may record both interfaces. Only the first
  # URI is the next hop, the second is carried unchanged back to it.
  # The r2 and ftag markers are proxy conventions specific to this profile.
  defp permitted?([outer, inner], mode, peer, tag, transport) when is_binary(tag) and tag != "" do
    with %URI{} = first <- double_route(outer),
         %URI{} = second <- double_route(inner) do
      valid =
        paired_tags?(tag, route_tag(first.params, transport), route_tag(second.params, :udp))

      route_allowed?(mode, valid, matches?(first, peer, transport))
    else
      _ -> false
    end
  end

  defp permitted?(_, _, _, _, _), do: false

  @spec paired_tags?(binary(), binary() | nil, binary() | nil) :: boolean()
  def paired_tags?(tag, tag, tag), do: true
  def paired_tags?(_, _, _), do: false

  @spec double_route(binary()) :: URI.t() | nil
  defp double_route(route) when byte_size(route) <= 512 do
    with %Address{
           params: [],
           uri: %URI{scheme: "sip", user: nil, password: nil, headers: []} = uri
         } <-
           Address.parse(route),
         {:ok, _} <- :inet.parse_ipv4strict_address(String.to_charlist(uri.host)) do
      uri
    else
      _ -> nil
    end
  end

  defp double_route(_), do: nil

  @spec route_tag([{binary(), binary() | nil}], :udp | :tls) :: binary() | nil
  defp route_tag(params, expected) do
    {markers, transport} =
      Enum.split_with(params, fn {name, _} -> name in ["lr", "r2", "ftag"] end)

    with true <- transport?(transport, expected),
         [{"ftag", tag}, {"lr", nil}, {"r2", "on"}] <- Enum.sort(markers) do
      tag
    else
      _ -> nil
    end
  end

  @spec contact?(Message.t(), Invitation.peer(), boolean(), :udp | :tls) :: boolean()
  defp contact?(req, peer, routed?, transport) do
    with [c] <- Message.get_all(req, "Contact"),
         [_] <- Address.split_list(c),
         target when is_binary(target) <- Dialog.remote_target(req),
         %URI{scheme: "sip", password: nil, headers: [], params: params} = uri <-
           URI.parse(target) do
      transport?(params, transport) and
        contact_allowed?(routed?, matches?(uri, peer, transport))
    else
      _ -> false
    end
  end

  # RFC 3261 §19.1.2. The pinned transport determines the default port.
  @spec default_port(:tls | :udp) :: 5061 | 5060
  def default_port(:tls), do: 5061
  def default_port(:udp), do: 5060

  @spec matches?(URI.t(), Invitation.peer(), :udp | :tls) :: boolean()
  defp matches?(uri, {ip, port}, transport),
    do:
      uri.host == List.to_string(:inet.ntoa(ip)) and (uri.port || default_port(transport)) == port

  @spec transport?([{binary(), binary() | nil}], :udp | :tls) :: boolean()
  defp transport?([], :tls), do: true
  defp transport?(params, :udp), do: udp?(params)

  defp transport?([{"transport", value}], :tls) when is_binary(value),
    do: String.downcase(value, :ascii) == "tls"

  defp transport?(_, :tls), do: false

  @spec udp?([{binary(), binary() | nil}]) :: boolean()
  defp udp?([]), do: true

  defp udp?([{name, value}]) when is_binary(value),
    do: String.downcase(name, :ascii) == "transport" and String.downcase(value, :ascii) == "udp"

  defp udp?(_), do: false
end
