defmodule Sipper.SecureRoute do
  @moduledoc false
  alias Sipper.{Address, Credential, Dialog, Discovery, Message, TrunkRoute, URI}

  @type policy :: %{
          optional(:transport) => :tls | :udp,
          optional(:dialog_routing) => :standard | :pinned_proxy | :private_pbx,
          optional(:resolver) => Discovery.resolver() | nil,
          origin: URI.t(),
          proxy: URI.t() | nil,
          socket: {:inet.ip_address(), :inet.port_number()} | nil
        }

  # Freeze the received target only once route validation succeeded.
  @spec retry_source(term(), Message.t()) :: Message.t() | nil
  def retry_source(:secure_route_required, _), do: nil
  def retry_source(_, response), do: response

  @spec ack_error(:udp | :tcp | :tls, boolean(), term()) :: term()
  def ack_error(:tcp, true, {:transport_error, reason}), do: {:learned_transport, reason}
  def ack_error(_, _, reason), do: reason

  @spec ack_failure(boolean(), term()) :: :error | {:blocked, Sipper.Error.kind()}
  def ack_failure(_, {:learned_transport, _}), do: {:blocked, :transport}
  def ack_failure(_, :dns_unavailable), do: {:blocked, :dns_unavailable}
  def ack_failure(_, :no_route), do: {:blocked, :no_route}
  def ack_failure(_, :unreachable_bind), do: {:blocked, :unreachable_bind}
  def ack_failure(true, {:transport_error, _}), do: {:blocked, :transport}
  def ack_failure(true, reason), do: {:blocked, failure(reason, :ack_failed)}
  def ack_failure(false, _), do: :error

  @spec recoverable?(Sipper.Error.stage(), Sipper.Error.kind()) :: boolean()
  def recoverable?(:ack, _), do: true
  def recoverable?(:bye, kind), do: kind == :drain_incomplete
  def recoverable?(_, _), do: false

  @spec recovered?(boolean(), boolean()) :: boolean()
  def recovered?(false, _), do: false
  def recovered?(true, done), do: done

  # RFC 3261 §§17.2.3 and 18.2.2. The transaction key is independent
  # of the live connection permitted to deliver or replay the request.
  @spec incoming(boolean(), boolean()) :: :deliver | :ignore | :reject
  def incoming(_, true), do: :deliver
  def incoming(true, false), do: :ignore
  def incoming(false, false), do: :reject

  # RFC 3261 §12.2.2. A tagged request needs a live matching dialog.
  @spec dialog_delivery(boolean(), boolean(), boolean()) :: :deliver | :reject
  def dialog_delivery(_, true, same), do: incoming(false, same)
  def dialog_delivery(true, false, _), do: :reject
  def dialog_delivery(false, false, _), do: :deliver

  # RFC 6665 §8.4. Compare the entire normalized substate token.
  @spec terminal?(binary()) :: boolean()
  def terminal?(token), do: token === "terminated"

  # RFC 3515 §§2.4.4 and 2.4.6. For a first REFER, the event id
  # is optional. When supplied it names the REFER CSeq.
  @spec refer_matches?(binary() | nil, [binary() | nil] | :invalid) :: boolean()
  def refer_matches?(nil, _), do: false
  def refer_matches?(_, []), do: true
  def refer_matches?(seq, [seq]), do: true
  def refer_matches?(_, _), do: false

  # RFC 6665 §4.1.3. An untagged NOTIFY cannot introduce a subscription.
  @spec unmatched(binary(), boolean()) :: :deliver | :reject
  def unmatched("NOTIFY", _), do: :reject
  def unmatched(_, tagged), do: dialog_delivery(tagged, false, false)

  # RFC 5630 §5.1.2. An inconsistent Contact takes precedence over
  # local policy. 380 and 381 are Warning codes accompanying a 480.
  @type incoming_policy :: :sip | :sips | :both
  @spec request_policy(incoming_policy(), boolean(), boolean()) :: 400 | 380 | 381 | :allow
  def request_policy(_, true, true), do: 400
  def request_policy(:sips, false, _), do: 381
  def request_policy(:sip, true, _), do: 380
  def request_policy(_, _, _), do: :allow

  @spec check_request(incoming_policy(), Message.t()) :: 400 | 380 | 381 | :allow
  def check_request(policy, request) do
    secure = match?(%URI{scheme: "sips"}, URI.parse(request.request_uri))

    inconsistent =
      request
      |> Message.get_all("Contact")
      |> Enum.flat_map(&Address.parse_list/1)
      |> Enum.any?(&(not match?(%Address{uri: %URI{scheme: "sips"}}, &1)))

    request_policy(policy, secure, inconsistent)
  end

  @spec managed_error(Discovery.error()) ::
          :no_route | :dns_unavailable | :invalid_target | :secure_route_required
  def managed_error(:nxdomain), do: :no_route
  def managed_error(reason), do: reason

  @spec prack_failure(Sipper.Error.kind()) :: Sipper.Error.kind()
  def prack_failure(:tls_identity), do: :tls_identity
  def prack_failure(:tls_handshake), do: :tls_handshake
  def prack_failure(:secure_route_required), do: :secure_route_required
  def prack_failure(:no_route), do: :no_route
  def prack_failure(:dns_unavailable), do: :dns_unavailable
  def prack_failure(_), do: :prack_failed

  @spec failure(term(), Sipper.Error.kind()) :: Sipper.Error.kind()
  def failure({:tls_identity, _}, _), do: :tls_identity
  def failure({:tls_handshake, _}, _), do: :tls_handshake
  def failure(:secure_route_required, _), do: :secure_route_required
  def failure(_, fallback), do: fallback

  @spec finish_setup?(boolean(), boolean()) :: boolean()
  def finish_setup?(false, _), do: false
  def finish_setup?(true, ending), do: ending

  @spec candidate?(boolean(), boolean()) :: boolean()
  def candidate?(true, _), do: false
  def candidate?(false, eligible), do: eligible

  # RFC 3261 §9.1. CANCEL uses the original verified INVITE hop.
  @spec cancel_reference(boolean(), binary()) :: {:ok, binary()} | {:error, :no_connection}
  def cancel_reference(true, service), do: {:ok, service}
  def cancel_reference(false, _), do: {:error, :no_connection}

  @spec matching_connection?(boolean(), boolean()) :: boolean()
  def matching_connection?(false, _live), do: false
  def matching_connection?(true, live), do: live

  # RFC 5630 §5.1.1.2. Hop TLS alone does not imply a SIPS Contact.
  @spec secure_contact?(boolean(), boolean()) :: boolean()
  def secure_contact?(true, _top_route), do: true
  def secure_contact?(false, top_route), do: top_route

  @spec target_allowed?(boolean(), boolean(), boolean()) :: boolean()
  def target_allowed?(_, _, false), do: false
  def target_allowed?(true, false, _), do: false
  def target_allowed?(_, _, _), do: true

  @spec next_service(URI.t() | nil, URI.t() | nil, URI.t()) :: URI.t()
  def next_service(nil, nil, target), do: target
  def next_service(nil, route, _), do: route
  def next_service(proxy, _, _), do: proxy

  @spec cleanup_credentials(boolean(), [Sipper.Credential.t()] | nil) ::
          [Sipper.Credential.t()] | nil
  def cleanup_credentials(false, _), do: nil
  def cleanup_credentials(true, credentials), do: credentials

  @spec plan(Dialog.t(), policy() | nil, boolean()) ::
          {:ok, Dialog.t(), keyword()} | {:error, :secure_route_required}
  def plan(dialog, nil, _), do: {:ok, dialog, []}

  def plan(
        dialog,
        %{
          dialog_routing: :pinned_proxy,
          origin: origin,
          proxy: %URI{scheme: "sip"} = proxy,
          socket: {{_, _, _, _}, _} = peer
        } = policy,
        _
      ) do
    transport = Map.get(policy, :transport, :tls)

    with true <-
           TrunkRoute.dialog_allowed?(
             service(origin) == service(proxy),
             TrunkRoute.proxy_dialog?(dialog, peer, transport)
           ),
         {:ok, host} when is_binary(host) <- Credential.normalize_host(proxy.host) do
      {:ok, dialog,
       [
         tls_reference: if(transport == :tls, do: host),
         destination: peer,
         service: proxy,
         dialog_proxy: URI.to_string(proxy)
       ]}
    else
      _ -> {:error, :secure_route_required}
    end
  end

  def plan(_, %{dialog_routing: :pinned_proxy}, _), do: {:error, :secure_route_required}

  # RFC 5630 §3.1.4 deprecates transport=tls. Only an explicitly
  # selected private PBX may return it on a numeric, unrouted dialog.
  def plan(%Dialog{remote_target: target} = dialog, %{dialog_routing: :private_pbx} = policy, _) do
    with true <- is_binary(target),
         %URI{} = uri <- URI.parse(target),
         true <- pbx_contact?(uri, dialog, policy),
         {:ok, host} when is_binary(host) <- Credential.normalize_host(policy.proxy.host) do
      {:ok, dialog,
       [
         tls_reference: host,
         destination: policy.socket,
         service: policy.proxy,
         dialog_proxy: URI.to_string(policy.proxy)
       ]}
    else
      _ -> {:error, :secure_route_required}
    end
  end

  def plan(dialog, policy, authorized) do
    secure = policy.origin.scheme == "sips" or dialog.secure

    with target when is_binary(target) <- dialog.remote_target,
         %URI{} = uri <- URI.parse(target),
         true <- target_allowed?(secure, uri.scheme == "sips", compatible?(uri)),
         {:ok, routes} <- routes(dialog.route_set, uri.scheme == "sips"),
         next = next_service(policy.proxy, List.first(routes), uri),
         {:ok, host} when is_binary(host) <- Credential.normalize_host(next.host),
         true <- not authorized or scoped?(policy, next, uri) do
      entries = Enum.map(routes, &("<" <> URI.to_string(&1) <> ">"))

      {:ok, %{dialog | secure: secure, route_set: entries},
       [tls_reference: host, destination: policy.socket, service: next]}
    else
      _ -> {:error, :secure_route_required}
    end
  end

  # RFC 3263 §§4.1–4.2. Only the socket comes from DNS. The reference
  # remains the service selected before strict routing rewrites the URI.
  @spec resolve(Dialog.t(), policy() | nil, boolean(), integer() | nil) ::
          {:ok, Dialog.t(), keyword()} | {:error, Discovery.error()}
  def resolve(dialog, %{socket: nil, resolver: resolver} = policy, signed, deadline)
      when is_function(resolver, 2) do
    with {:ok, routed, route} <- plan(dialog, policy, signed),
         service = %{route[:service] | scheme: "sips"},
         {:ok, [%{transport: :tls, address: ip, port: port} | _]} <-
           Discovery.resolve(URI.to_string(service),
             resolver: resolver,
             supported: [:tls],
             deadline_ms: deadline
           ) do
      {:ok, routed, Keyword.put(route, :destination, {ip, port})}
    else
      {:error, reason} -> {:error, managed_error(reason)}
    end
  end

  def resolve(dialog, policy, signed, _), do: plan(dialog, policy, signed)

  # RFC 3261 §25.1. Validate the original URI before serialization.
  @spec refresh_contact?(Message.t()) :: boolean()
  def refresh_contact?(response) do
    with true <- single_contact?(response),
         value = Message.get(response, "Contact"),
         %Address{uri: %URI{} = uri} <- Address.parse(value) do
      Address.raw_route?(uri.raw) and Credential.strict_host?(uri.host) and
        valid_parameters?(uri) and (is_nil(uri.port) or uri.port in 1..65_535)
    else
      _ -> false
    end
  end

  @spec single_contact?(Message.t()) :: boolean()
  def single_contact?(response) do
    case Message.get_all(response, "Contact") do
      [one] ->
        match?([%Address{}], Address.parse_list(one)) and
          Address.parameter_source(one) != :invalid

      _ ->
        false
    end
  end

  # RFC 3261 §§19.1.1, 25.1 and Table 1. This profile has no
  # multicast route. Method is only valid for external references.
  @spec request_parameters?(URI.t()) :: boolean()
  def request_parameters?(uri) do
    Enum.all?(uri.params, fn {name, value} ->
      case Message.ascii_downcase(name) do
        token when token in ["user", "transport"] ->
          is_binary(value) and Regex.match?(~r/\A[a-zA-Z0-9.!%*_+`'~-]+\z/, value)

        other ->
          probe_parameters?(other in ["ttl", "maddr"], other == "method")
      end
    end)
  end

  @doc false
  @spec probe_parameters?(boolean(), boolean()) :: boolean()
  def probe_parameters?(false, false), do: true
  def probe_parameters?(_, _), do: false

  @spec valid_parameters?(URI.t()) :: boolean()
  def valid_parameters?(uri) do
    names = Enum.map(uri.params, fn {name, _} -> String.downcase(name, :ascii) end)
    parameters_allowed?(names != Enum.uniq(names), "maddr" in names)
  end

  @spec parameters_allowed?(boolean(), boolean()) :: boolean()
  def parameters_allowed?(false, false), do: true
  def parameters_allowed?(_, _), do: false

  # RFC 3263 §4.1. The managed endpoint is already bound to one
  # transport. Do not silently substitute it for another named hop.
  @spec dialog_transport?(:udp | :tcp | :tls, [binary()]) :: boolean()
  def dialog_transport?(_, []), do: true
  def dialog_transport?(:udp, [value]), do: value === "udp"
  def dialog_transport?(:tcp, [value]), do: value === "tcp"
  def dialog_transport?(:tls, [value]), do: value === "tcp"
  def dialog_transport?(_, _), do: false

  @spec supports_hop?(URI.t(), :udp | :tcp | :tls) :: boolean()
  def supports_hop?(uri, transport) do
    transports =
      for {k, v} <- uri.params,
          Message.ascii_downcase(k) == "transport",
          do: Message.ascii_downcase(v || "")

    valid_parameters?(uri) and dialog_transport?(transport, transports)
  end

  # Compatibility for a private Asterisk PBX behind the configured TLS name.
  # Never take an address, port or TLS identity from a received Contact.
  @spec pbx_contact?(URI.t(), Dialog.t(), policy()) :: boolean()
  defp pbx_contact?(
         %URI{
           scheme: "sip",
           host: host,
           port: port,
           password: nil,
           headers: [],
           params: [{key, value}]
         },
         %{secure: false, route_set: []},
         %{
           dialog_routing: :private_pbx,
           socket: {peer, port},
           origin: %URI{scheme: "sip", host: host, port: port, user: number, params: []},
           proxy: %URI{scheme: "sip", user: nil, params: []}
         }
       )
       when port in 1..65_535 and is_binary(number) and is_binary(value) do
    Regex.match?(~r/\A[0-9]{1,32}\z/, number) and
      pinned_pbx_contact?(
        peer,
        Credential.normalize_host(host),
        Message.ascii_downcase(key),
        Message.ascii_downcase(value)
      )
  end

  defp pbx_contact?(_, _, _), do: false

  @doc false
  @spec pinned_pbx_contact?(term(), term(), term(), term()) :: boolean()
  def pinned_pbx_contact?({10, _, _, _} = ip, {:ok, ip}, "transport", "tls"), do: true

  def pinned_pbx_contact?({172, n, _, _} = ip, {:ok, ip}, "transport", "tls") when n in 16..31,
    do: true

  def pinned_pbx_contact?({192, 168, _, _} = ip, {:ok, ip}, "transport", "tls"), do: true
  def pinned_pbx_contact?(_, _, _, _), do: false

  @spec compatible?(URI.t()) :: boolean()
  defp compatible?(uri) do
    supports_hop?(uri, :tls) and uri.password == nil and uri.headers == [] and
      Credential.strict_host?(uri.host)
  end

  @spec route_allowed?(boolean(), boolean()) :: boolean()
  def route_allowed?(false, _compatible), do: false
  def route_allowed?(true, compatible), do: compatible

  # RFC 5630 §5.1.1. Convert Route entries before strict routing.
  @spec routes([binary()], boolean()) :: {:ok, [URI.t()]} | :error
  defp routes([], _), do: {:ok, []}

  defp routes([entry | rest], secure) do
    with %Address{uri: uri} <- Address.parse(entry),
         true <- route_allowed?(Address.route_entry?(entry), compatible?(uri)),
         {:ok, tail} <- routes(rest, secure) do
      {:ok, [if(secure, do: %{uri | scheme: "sips"}, else: uri) | tail]}
    else
      _ -> :error
    end
  end

  @spec scoped?(policy(), URI.t(), URI.t()) :: boolean()
  defp scoped?(policy, next, target) do
    service(next) == service(policy.proxy || policy.origin) and
      service(target) == service(policy.origin)
  end

  @spec service(URI.t()) :: {binary(), term(), integer() | nil}
  defp service(uri), do: {uri.scheme, Credential.normalize_host(uri.host), uri.port}
end
