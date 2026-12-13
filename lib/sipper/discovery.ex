defmodule Sipper.Discovery do
  @moduledoc """
  RFC 3263 client resolution with an injected DNS seam.

  Resolution maps a SIP or SIPS URI to an ordered list of next-hop candidates.
  The URI itself is never rewritten. The caller tries candidates in order and
  gives each retry a fresh transaction branch.

  The resolver function receives a binary name and `:naptr | :srv | :a | :aaaa`
  and returns `{:ok, records}` with typed records or
  `{:error, :nodata | :nxdomain | :temporary}`. The draw function receives the
  sum of remaining SRV weights and returns an integer in `0..sum` inclusive.
  """

  alias Sipper.URI

  @type transport :: :udp | :tcp | :tls
  @type rr_type :: :naptr | :srv | :a | :aaaa
  @type name :: binary()

  @type naptr :: %{
          required(:type) => :naptr,
          required(:order) => non_neg_integer(),
          required(:preference) => non_neg_integer(),
          required(:flags) => binary(),
          required(:services) => binary(),
          required(:regexp) => binary(),
          required(:replacement) => binary(),
          required(:ttl) => non_neg_integer()
        }
  @type srv :: %{
          required(:type) => :srv,
          required(:priority) => non_neg_integer(),
          required(:weight) => non_neg_integer(),
          required(:port) => :inet.port_number(),
          required(:target) => binary(),
          required(:ttl) => non_neg_integer()
        }
  @type address :: %{
          required(:type) => :a | :aaaa,
          required(:address) => :inet.ip_address(),
          required(:ttl) => non_neg_integer()
        }
  @type record :: naptr() | srv() | address()
  @type resolver ::
          (name(), rr_type() -> {:ok, [record()]} | {:error, :nodata | :nxdomain | :temporary})
  @type draw :: (non_neg_integer() -> integer())

  @type candidate :: %{
          transport: transport(),
          host: binary(),
          address: :inet.ip_address(),
          port: :inet.port_number(),
          secure?: boolean(),
          ttl: non_neg_integer()
        }

  @type error ::
          :no_route | :dns_unavailable | :invalid_target | :secure_route_required | :nxdomain
  @type retry_reason :: :timer_b | :timer_f | :transport | 503

  @default_supported [:udp, :tcp, :tls]

  @doc """
  True when a transport is acceptable for a secure request.

  RFC 3263 section 4.1 and RFC 5630 section 5.1.1: a SIPS request never uses a
  plaintext hop, even after every secure candidate fails.
  """
  @spec candidate_allowed?(boolean(), boolean()) :: boolean()
  def candidate_allowed?(true, secure_transport?), do: secure_transport?
  def candidate_allowed?(false, _secure_transport?), do: true

  @doc false
  @spec secure_transport_conflict?(boolean(), boolean()) :: boolean()
  def secure_transport_conflict?(true, true), do: true
  def secure_transport_conflict?(_secure_request?, _plaintext_transport?), do: false

  @doc "True when a response or provisional was received on the attempt."
  @spec eligible_failure?(retry_reason()) :: boolean()
  def eligible_failure?(reason) when reason in [:timer_b, :timer_f, :transport, 503], do: true
  def eligible_failure?(_reason), do: false

  @doc """
  True when a failed attempt may advance to the next candidate.

  RFC 3263 section 4.3: a 503 advances even though a final response arrived.
  A transport failure or timer B/F advances only when no response at all,
  including no provisional, was received.
  """
  @spec retry_after_failure?(boolean(), retry_reason()) :: boolean()
  def retry_after_failure?(_response_seen?, 503), do: true

  def retry_after_failure?(false, reason) when reason in [:timer_b, :timer_f, :transport],
    do: true

  def retry_after_failure?(_response_seen?, _reason), do: false

  @doc """
  Resolves `uri` to ordered next-hop candidates.

  Options:

    * `:resolver` — required DNS seam.
    * `:supported` — supported transports, default `[:udp, :tcp, :tls]`.
    * `:draw` — weighted SRV draw, default random in `0..sum`.
  """
  @spec resolve(binary(), keyword()) :: {:ok, [candidate()]} | {:error, error()}
  def resolve(uri_string, opts) when is_binary(uri_string) and is_list(opts) do
    with %URI{} = uri <- URI.parse(uri_string),
         {:ok, config} <- config(uri, opts),
         {:ok, candidates, temporary?} <- resolve_uri(uri, config) do
      finish(candidates, temporary?)
    else
      nil -> {:error, :invalid_target}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec finish([candidate()], boolean()) :: {:ok, [candidate()]} | {:error, error()}
  defp finish([], true), do: {:error, :dns_unavailable}
  defp finish([], false), do: {:error, :no_route}

  defp finish(candidates, _temporary?) do
    unique =
      Enum.uniq_by(candidates, fn candidate ->
        {candidate.transport, candidate.address, candidate.port, candidate.host}
      end)

    {:ok, unique}
  end

  @spec config(URI.t(), keyword()) :: {:ok, map()} | {:error, error()}
  defp config(uri, opts) do
    resolver = opts[:resolver]

    supported =
      opts
      |> Keyword.get(:supported, @default_supported)
      |> Enum.map(&normalize_transport/1)
      |> Enum.reject(&is_nil/1)
      |> Enum.uniq()

    draw = opts[:draw] || fn sum -> :rand.uniform(sum + 1) - 1 end
    validate_config(uri, resolver, explicit_transport(uri), supported, draw)
  end

  @spec validate_config(URI.t(), term(), transport() | nil | :invalid, [transport()], draw()) ::
          {:ok, map()} | {:error, error()}
  defp validate_config(_uri, resolver, _transport, _supported, _draw)
       when not is_function(resolver, 2),
       do: {:error, :invalid_target}

  defp validate_config(_uri, _resolver, :invalid, _supported, _draw),
    do: {:error, :invalid_target}

  defp validate_config(uri, resolver, transport, supported, draw) do
    cond do
      transport == :tls and uri.scheme == "sip" ->
        # RFC 5630 section 5.1.1: TLS is a transport policy, not a URI parameter.
        {:error, :invalid_target}

      secure_transport_conflict?(uri.scheme == "sips", transport in [:udp, :tcp]) ->
        {:error, :secure_route_required}

      uri.scheme == "sips" and :tls not in supported ->
        {:error, :secure_route_required}

      true ->
        {:ok,
         %{
           resolver: resolver,
           draw: draw,
           supported: supported,
           transport: transport,
           secure?: uri.scheme == "sips",
           host: target_host(uri),
           port: uri.port
         }}
    end
  end

  @spec target_host(URI.t()) :: binary()
  defp target_host(%URI{} = uri) do
    case param(uri, "maddr") do
      nil -> normalize(uri.host)
      maddr -> normalize(maddr)
    end
  end

  @spec normalize(binary()) :: binary()
  defp normalize(host), do: host |> String.trim_trailing(".") |> String.downcase()

  @spec explicit_transport(URI.t()) :: transport() | nil | :invalid
  defp explicit_transport(%URI{} = uri) do
    case param(uri, "transport") do
      nil -> nil
      value -> normalize_transport(value) || :invalid
    end
  end

  @spec normalize_transport(binary() | atom()) :: transport() | nil
  defp normalize_transport(transport) when transport in [:udp, :tcp, :tls], do: transport

  defp normalize_transport(value) when is_binary(value) do
    case String.downcase(value) do
      "udp" -> :udp
      "tcp" -> :tcp
      "tls" -> :tls
      _other -> nil
    end
  end

  defp normalize_transport(_value), do: nil

  @spec param(URI.t(), binary()) :: binary() | nil
  defp param(%URI{params: params}, name) do
    Enum.find_value(params, fn {key, value} ->
      if String.downcase(key) == name, do: value
    end)
  end

  @spec resolve_uri(URI.t(), map()) :: {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_uri(%URI{} = uri, config) do
    cond do
      URI.ip(uri) != nil -> literal_uri(uri, config)
      config.port != nil -> explicit_port_uri(uri, config)
      config.transport != nil -> explicit_transport_uri(uri, config)
      true -> resolve_naptr(uri, config)
    end
  end

  @spec literal_uri(URI.t(), map()) :: {:ok, [candidate()], boolean()} | {:error, error()}
  defp literal_uri(uri, config) do
    transport = config.transport || default_transport(uri.scheme)
    port = config.port || default_port(transport)
    {:ok, [candidate(transport, uri.host, URI.ip(uri), port, 0)], false}
  end

  @spec explicit_port_uri(URI.t(), map()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp explicit_port_uri(uri, config) do
    addresses(uri, config, config.transport || default_transport(uri.scheme), config.port)
  end

  @spec explicit_transport_uri(URI.t(), map()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp explicit_transport_uri(uri, config) do
    case resolve_srv(uri, config, config.transport) do
      {:ok, [], false, false} ->
        addresses(uri, config, config.transport, default_port(config.transport))

      {:ok, found, temporary?, _denied?} ->
        {:ok, found, temporary?}

      :denied ->
        {:error, :no_route}

      {:error, :temporary} ->
        {:error, :dns_unavailable}
    end
  end

  @spec resolve_naptr(URI.t(), map()) :: {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_naptr(%URI{} = uri, config) do
    case config.resolver.(config.host, :naptr) do
      {:ok, records} ->
        naptrs =
          records
          |> Enum.filter(
            &(match?(%{type: :naptr}, &1) and
                naptr_applicable?(&1, uri.scheme, config.supported))
          )
          |> Enum.sort_by(&{&1.order, &1.preference})

        if naptrs == [] do
          resolve_srv_fallback(uri, config)
        else
          lowest = naptrs |> Enum.map(& &1.order) |> Enum.min()
          resolve_naptr_records(config, Enum.filter(naptrs, &(&1.order == lowest)))
        end

      {:error, :temporary} ->
        {:error, :dns_unavailable}

      {:error, :nxdomain} ->
        {:error, :nxdomain}

      {:error, :nodata} ->
        resolve_srv_fallback(uri, config)
    end
  end

  @spec resolve_naptr_records(map(), [naptr()]) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_naptr_records(config, naptrs) do
    {candidates, temporary?} =
      Enum.reduce(naptrs, {[], false}, fn naptr, {acc, temp?} ->
        case resolve_srv_name(naptr.replacement, naptr_transport(naptr), config) do
          {:ok, found, found_temp?, _found_denied?} -> {acc ++ found, temp? or found_temp?}
          :denied -> {acc, temp?}
          {:error, :temporary} -> {acc, true}
        end
      end)

    cond do
      candidates != [] -> {:ok, candidates, temporary?}
      temporary? -> {:error, :dns_unavailable}
      true -> {:error, :no_route}
    end
  end

  @spec resolve_srv_fallback(URI.t(), map()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_srv_fallback(%URI{} = uri, config) do
    resolve_transports(
      uri,
      config,
      fallback_transports(uri.scheme, config.supported),
      [],
      false,
      false
    )
  end

  @spec resolve_transports(URI.t(), map(), [transport()], [candidate()], boolean(), boolean()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_transports(_uri, _config, [], [], true, _denied?),
    do: {:error, :dns_unavailable}

  defp resolve_transports(_uri, _config, [], [], _temporary?, true), do: {:error, :no_route}

  defp resolve_transports(uri, config, [], [], false, false) do
    transport = default_transport(uri.scheme)
    addresses(uri, config, transport, default_port(transport))
  end

  defp resolve_transports(_uri, _config, [], found, temporary?, _denied?),
    do: {:ok, found, temporary?}

  defp resolve_transports(uri, config, [transport | rest], found, temporary?, denied?) do
    case resolve_srv(uri, config, transport) do
      {:ok, [], found_temp?, found_denied?} ->
        resolve_transports(
          uri,
          config,
          rest,
          found,
          temporary? or found_temp?,
          denied? or found_denied?
        )

      {:ok, records, found_temp?, found_denied?} ->
        resolve_transports(
          uri,
          config,
          rest,
          found ++ records,
          temporary? or found_temp?,
          denied? or found_denied?
        )

      :denied ->
        resolve_transports(uri, config, rest, found, temporary?, true)

      {:error, :temporary} ->
        resolve_transports(uri, config, rest, found, true, denied?)
    end
  end

  @spec resolve_srv(URI.t(), map(), transport()) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary}
  defp resolve_srv(%URI{} = uri, config, transport) do
    resolve_srv_name("#{srv_service(uri.scheme, transport)}.#{config.host}", transport, config)
  end

  @spec resolve_srv_name(binary(), transport(), map()) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary}
  defp resolve_srv_name(".", _transport, _config), do: :denied

  defp resolve_srv_name(name, transport, config) do
    case config.resolver.(name, :srv) do
      {:ok, records} -> srv_records(records, transport, config)
      {:error, :temporary} -> {:error, :temporary}
      {:error, _absence} -> {:ok, [], false, false}
    end
  end

  @spec srv_records([record()], transport(), map()) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary}
  defp srv_records(records, transport, config) do
    ordered = records |> Enum.filter(&match?(%{type: :srv}, &1)) |> weighted(config.draw)
    denied? = Enum.any?(ordered, &(&1.target == "."))
    usable = Enum.reject(ordered, &(&1.target == "."))
    {candidates, temporary?} = srv_addresses(usable, transport, config)

    cond do
      candidates != [] -> {:ok, candidates, temporary?, denied?}
      temporary? -> {:error, :temporary}
      denied? -> :denied
      true -> {:ok, [], false, false}
    end
  end

  @spec srv_addresses([srv()], transport(), map()) :: {[candidate()], boolean()}
  defp srv_addresses(records, transport, config) do
    Enum.reduce(records, {[], false}, fn record, {acc, temp?} ->
      case addresses_for(record.target, config, transport, record.port) do
        {:ok, found, found_temp?} -> {acc ++ found, temp? or found_temp?}
        {:error, :temporary} -> {acc, true}
      end
    end)
  end

  @spec addresses(URI.t(), map(), transport(), :inet.port_number()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp addresses(%URI{host: host}, config, transport, port) do
    addresses_for(host, config, transport, port)
  end

  @spec addresses_for(binary(), map(), transport(), :inet.port_number()) ::
          {:ok, [candidate()], boolean()} | {:error, :temporary}
  defp addresses_for(host, config, transport, port) do
    with {:ok, v4, temp4} <- lookup(host, :a, config),
         {:ok, v6, temp6} <- lookup(host, :aaaa, config) do
      records = v4 ++ v6
      ttl = if records == [], do: 0, else: Enum.min_by(records, & &1.ttl).ttl

      candidates =
        Enum.map(records, fn record ->
          candidate(transport, host, record.address, port, min(ttl, record.ttl))
        end)

      {:ok, candidates, temp4 or temp6}
    end
  end

  @spec lookup(binary(), :a | :aaaa, map()) ::
          {:ok, [address()], boolean()} | {:error, :temporary}
  defp lookup(host, type, config) do
    case config.resolver.(host, type) do
      {:ok, records} ->
        found =
          records
          |> Enum.filter(&(match?(%{type: ^type}, &1) and valid_address?(&1.address, type)))

        {:ok, found, false}

      {:error, :temporary} ->
        {:error, :temporary}

      {:error, _absence} ->
        {:ok, [], false}
    end
  end

  @spec valid_address?(term(), :a | :aaaa) :: boolean()
  defp valid_address?(address, :a), do: is_tuple(address) and tuple_size(address) == 4
  defp valid_address?(address, :aaaa), do: is_tuple(address) and tuple_size(address) == 8
  defp valid_address?(_address, _type), do: false

  @spec naptr_applicable?(naptr(), binary(), [transport()]) :: boolean()
  defp naptr_applicable?(%{type: :naptr} = naptr, scheme, supported) do
    case naptr_transport(naptr) do
      nil ->
        false

      transport ->
        service = String.upcase(naptr.services)
        secure_service? = String.starts_with?(service, "SIPS+")
        insecure_scheme? = scheme == "sips" and not secure_service?

        transport in supported and not insecure_scheme? and
          (scheme != "sips" or secure_service?) and String.downcase(naptr.flags) == "s" and
          candidate_allowed?(scheme == "sips", transport == :tls)
    end
  end

  @spec naptr_transport(naptr()) :: transport() | nil
  defp naptr_transport(%{services: services}) do
    case services |> String.upcase() |> String.split("+") do
      ["SIPS", "D2T"] -> :tls
      ["SIPS", "D2U"] -> nil
      ["SIP", "D2U"] -> :udp
      ["SIP", "D2T"] -> :tcp
      _other -> nil
    end
  end

  @spec srv_service(binary(), transport()) :: binary()
  defp srv_service("sips", :tls), do: "_sips._tcp"
  defp srv_service("sip", :tls), do: "_sips._tcp"
  defp srv_service(_scheme, :udp), do: "_sip._udp"
  defp srv_service(_scheme, :tcp), do: "_sip._tcp"

  @spec fallback_transports(binary(), [transport()]) :: [transport()]
  defp fallback_transports("sips", supported), do: Enum.filter(supported, &(&1 == :tls))
  defp fallback_transports("sip", supported), do: Enum.filter(supported, &(&1 in [:udp, :tcp]))

  @spec default_transport(binary()) :: transport()
  defp default_transport("sips"), do: :tls
  defp default_transport(_scheme), do: :udp

  @spec default_port(transport()) :: :inet.port_number()
  defp default_port(:tls), do: 5061
  defp default_port(_transport), do: 5060

  @spec candidate(transport(), binary(), :inet.ip_address(), integer(), non_neg_integer()) ::
          candidate()
  defp candidate(transport, host, address, port, ttl) do
    %{
      transport: transport,
      host: host,
      address: address,
      port: port,
      secure?: transport == :tls,
      ttl: ttl
    }
  end

  @spec weighted([srv()], draw()) :: [srv()]
  defp weighted(records, draw) do
    records
    |> Enum.group_by(& &1.priority)
    |> Enum.sort_by(fn {priority, _records} -> priority end)
    |> Enum.flat_map(fn {_priority, group} -> select_weighted(group, draw) end)
  end

  @spec select_weighted([srv()], draw()) :: [srv()]
  defp select_weighted([], _draw), do: []

  defp select_weighted(records, draw) do
    sum = Enum.sum(Enum.map(records, & &1.weight))
    draw_value = apply_draw(draw, sum)
    {selected, rest} = take_weighted(records, draw_value)
    [selected | select_weighted(rest, draw)]
  end

  @spec apply_draw(draw(), non_neg_integer()) :: non_neg_integer()
  defp apply_draw(draw, sum) do
    value = draw.(sum)

    cond do
      not is_integer(value) -> 0
      value < 0 -> 0
      value > sum -> sum
      true -> value
    end
  end

  @spec take_weighted([srv()], non_neg_integer()) :: {srv(), [srv()]}
  defp take_weighted(records, target), do: take_weighted(records, target, 0, [])

  @spec take_weighted([srv()], non_neg_integer(), non_neg_integer(), [srv()]) :: {srv(), [srv()]}
  defp take_weighted([record | rest], target, running, seen) do
    next = running + record.weight

    if next >= target do
      {record, Enum.reverse(seen) ++ rest}
    else
      take_weighted(rest, target, next, [record | seen])
    end
  end

  defp take_weighted([], _target, _running, seen) do
    [first | rest] = Enum.reverse(seen)
    {first, rest}
  end
end
