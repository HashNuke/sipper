defmodule Sipper.TrunkRoute do
  @moduledoc false
  alias Sipper.{Address, Dialog, Invitation, Message, URI}

  @type mode :: :direct | :loose_proxy
  @type peers :: [Invitation.peer()]

  @spec policy(:inet.ip_address(), term(), keyword()) ::
          {:ok, peers(), mode(), keyword()} | :error
  def policy({127, 0, 0, 1}, {{127, 0, 0, 1}, port} = peer, opts) when port in 1..65_535,
    do: {:ok, [peer], :direct, opts}

  def policy(bind, opts, [])
      when is_tuple(bind) and tuple_size(bind) in [4, 8] and is_list(opts) do
    with true <- Keyword.keyword?(opts),
         [] <-
           Keyword.keys(opts) --
             [:peers, :peer_limit, :routing, :entry_limit, :pending_limit, :decision_timeout],
         peers when is_list(peers) <- Keyword.get(opts, :peers),
         true <- peer_count_allowed?(length(peers), Keyword.get(opts, :peer_limit, 64)),
         true <- Enum.uniq(peers) == peers and Enum.all?(peers, &peer?/1),
         true <- Enum.all?(peers, fn {ip, _port} -> Sipper.Account.bind_allows?(bind, ip) end),
         mode when mode in [:direct, :loose_proxy] <- Keyword.get(opts, :routing, :direct) do
      {:ok, peers, mode, Keyword.drop(opts, [:peers, :peer_limit, :routing])}
    else
      _ -> :error
    end
  end

  def policy(_, _, _), do: :error

  @doc false
  @spec peer_count_allowed?(non_neg_integer(), term()) :: boolean()
  def peer_count_allowed?(count, limit) when limit in 1..1024, do: count >= 1 and count <= limit
  def peer_count_allowed?(_, _), do: false

  @spec peer?(term()) :: boolean()
  defp peer?({{a, b, c, d}, port}),
    do: a in 1..223 and b in 0..255 and c in 0..255 and d in 0..255 and port in 1..65_535

  defp peer?({{0, 0, 0, 0, 0, 0, 0, 1}, port}), do: port in 1..65_535

  defp peer?({{first, _, _, _, _, _, _, _} = ip, port}) do
    :inet.is_ip_address(ip) and port in 1..65_535 and
      (first in 0x2000..0x3FFF or first in 0xFC00..0xFDFF)
  end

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

  # RFC 3261 §§12.1.2 and 12.2.1.1, RFC 5658 §5. Only the
  # first interface is dialled. The other addresses are opaque to us.
  @spec proxy_dialog?(Dialog.t(), Invitation.peer(), :udp | :tls) :: boolean()
  def proxy_dialog?(%Dialog{secure: false, route_set: [_, _] = routes} = dialog, peer, transport) do
    with target when is_binary(target) <- dialog.remote_target,
         %URI{
           scheme: "sip",
           password: nil,
           headers: [],
           port: port,
           params: [{"transport", "udp"}]
         } = uri
         when port in 1..65_535 <- URI.parse(target),
         {:ok, _} <- :inet.parse_ipv4strict_address(:binary.bin_to_list(uri.host)) do
      permitted?(routes, :loose_proxy, peer, dialog.local_tag, transport)
    else
      _ -> false
    end
  end

  def proxy_dialog?(_, _, _), do: false

  @spec dialog_allowed?(boolean(), boolean()) :: boolean()
  def dialog_allowed?(true, true), do: true
  def dialog_allowed?(_, _), do: false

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
         %URI{} = second <- double_route(inner),
         true <- same_family?(second, peer) do
      valid =
        paired_tags?(tag, route_tag(first.params, transport), route_tag(second.params, :udp))

      route_allowed?(mode, valid, matches?(first, peer, transport))
    else
      _ -> false
    end
  end

  defp permitted?([outer, inner, last], :loose_proxy, peer, tag, transport) do
    paired = permitted?([outer, inner], :loose_proxy, peer, tag, transport)
    tail = double_route(last)
    tail_allowed?(transport, paired, loose_tail?(tail) and same_family?(tail, peer))
  end

  defp permitted?(_, _, _, _, _), do: false

  @spec tail_allowed?(:udp | :tls, boolean(), boolean()) :: boolean()
  def tail_allowed?(:tls, true, true), do: true
  def tail_allowed?(:udp, true, true), do: true
  def tail_allowed?(_, _, _), do: false

  # RFC 3261 §12.1.1. This route only travels back to the verified first
  # hop. Do not interpret a proxy's opaque parameter as a new destination.
  @spec loose_tail?(URI.t() | nil) :: boolean()
  defp loose_tail?(%URI{port: port, params: params})
       when port in 1..65_535 and length(params) == 2 do
    case List.delete(params, {"lr", nil}) do
      [{name, value}] when is_binary(value) and byte_size(value) <= 256 ->
        String.downcase(name, :ascii) not in ~w(lr transport maddr ttl user method r2 ftag) and
          Regex.match?(~r/\A[A-Za-z0-9._-]{1,48}\z/, name) and
          Regex.match?(~r/\A(?:[A-Za-z0-9._~+-]|%[0-9a-fA-F]{2})+\z/, value)

      _ ->
        false
    end
  end

  defp loose_tail?(_), do: false

  @spec paired_tags?(binary(), binary() | nil, binary() | nil) :: boolean()
  def paired_tags?(tag, tag, tag), do: true
  def paired_tags?(_, _, _), do: false

  @spec same_family?(URI.t(), Invitation.peer()) :: boolean()
  defp same_family?(uri, {ip, _}), do: tuple_size(URI.ip(uri)) == tuple_size(ip)

  @spec double_route(binary()) :: URI.t() | nil
  defp double_route(route) when byte_size(route) <= 512 do
    with %Address{
           params: [],
           uri: %URI{scheme: "sip", user: nil, password: nil, headers: []} = uri
         } <-
           Address.parse(route),
         {:ok, _} <- :inet.parse_strict_address(:binary.bin_to_list(uri.host)) do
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
    do: host_matches?(uri.host, ip) and (uri.port || default_port(transport)) == port

  # RFC 5954 §4.2 compares IPv6 literals by address, not spelling.
  @spec host_matches?(binary(), :inet.ip_address()) :: boolean()
  defp host_matches?(host, ip) when tuple_size(ip) == 8,
    do: :inet.parse_ipv6strict_address(:binary.bin_to_list(host)) == {:ok, ip}

  defp host_matches?(host, ip), do: host == List.to_string(:inet.ntoa(ip))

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
