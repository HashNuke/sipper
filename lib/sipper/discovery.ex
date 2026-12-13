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
          :no_route | :dns_unavailable | :nxdomain | :invalid_target | :secure_route_required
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
      candidates |> secure_filter(config.secure?) |> finish(temporary?)
    else
      nil -> {:error, :invalid_target}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec secure_filter([candidate()], boolean()) :: [candidate()]
  defp secure_filter(candidates, true), do: Enum.filter(candidates, & &1.secure?)
  defp secure_filter(candidates, false), do: candidates

  @spec finish([candidate()], boolean()) :: {:ok, [candidate()]} | {:error, error()}
  defp finish(candidates, temporary?) do
    candidates = Enum.uniq_by(candidates, &{&1.transport, &1.address, &1.port})

    case candidates do
      [] -> if temporary?, do: {:error, :dns_unavailable}, else: {:error, :no_route}
      candidates -> {:ok, candidates}
    end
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
    transport = explicit_transport(uri)

    with :ok <- validate_resolver(resolver),
         :ok <- validate_transport(uri, transport),
         :ok <- validate_secure(uri, transport, supported) do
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

  @spec validate_resolver(term()) :: :ok | {:error, error()}
  defp validate_resolver(resolver) when is_function(resolver, 2), do: :ok
  defp validate_resolver(_resolver), do: {:error, :invalid_target}

  @spec validate_transport(URI.t(), transport() | nil | :invalid) :: :ok | {:error, error()}
  defp validate_transport(_uri, :invalid), do: {:error, :invalid_target}
  defp validate_transport(%URI{scheme: "sip"}, :tls), do: {:error, :invalid_target}
  defp validate_transport(_uri, _transport), do: :ok

  @spec validate_secure(URI.t(), transport() | nil | :invalid, [transport()]) ::
          :ok | {:error, error()}
  defp validate_secure(%URI{scheme: scheme}, _transport, _supported) when scheme != "sips",
    do: :ok

  defp validate_secure(%URI{}, transport, supported) do
    cond do
      :tls not in supported -> {:error, :secure_route_required}
      transport != nil and transport != :tls -> {:error, :secure_route_required}
      true -> :ok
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
      URI.ip(uri) != nil ->
        resolve_literal(uri, config)

      config.port != nil ->
        addresses(uri, config, config.transport || preferred_transport(uri, config), config.port)

      config.transport != nil ->
        resolve_explicit(uri, config)

      true ->
        resolve_naptr(uri, config)
    end
  end

  @spec resolve_literal(URI.t(), map()) :: {:ok, [candidate()], boolean()}
  defp resolve_literal(%URI{} = uri, config) do
    transport = config.transport || preferred_transport(uri, config)
    port = config.port || default_port(transport)
    {:ok, [candidate(transport, uri.host, URI.ip(uri), port, 0)], false}
  end

  @spec resolve_explicit(URI.t(), map()) :: {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_explicit(%URI{} = uri, config) do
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
        applicable =
          records
          |> Enum.filter(
            &(match?(%{type: :naptr}, &1) and
                naptr_applicable?(&1, uri.scheme, config.supported))
          )

        case applicable do
          [] ->
            resolve_srv_fallback(uri, config)

          _records ->
            lowest = applicable |> Enum.map(& &1.order) |> Enum.min()

            selected =
              applicable
              |> Enum.filter(&(&1.order == lowest))
              |> Enum.sort_by(&{&1.order, &1.preference})

            resolve_naptr_records(config, selected)
        end

      {:error, :temporary} ->
        {:error, :dns_unavailable}

      {:error, :nxdomain} ->
        {:error, :nxdomain}

      {:error, _nodata} ->
        resolve_srv_fallback(uri, config)
    end
  end

  @spec resolve_naptr_records(map(), [naptr()]) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp resolve_naptr_records(config, naptrs) do
    {candidates, temporary?} =
      Enum.reduce(naptrs, {[], false}, fn naptr, {acc, temp?} ->
        case resolve_srv_name(naptr.replacement, naptr_transport(naptr), config, naptr.ttl) do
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
    transport = preferred_transport(uri, config)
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

      {:ok, records, found_temp?, _found_denied?} ->
        {:ok, found ++ records, temporary? or found_temp?}

      :denied ->
        resolve_transports(uri, config, rest, found, temporary?, true)

      {:error, :temporary} ->
        resolve_transports(uri, config, rest, found, true, denied?)
    end
  end

  @spec resolve_srv(URI.t(), map(), transport()) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary}
  defp resolve_srv(%URI{} = uri, config, transport) do
    resolve_srv_name(
      "#{srv_service(uri.scheme, transport)}.#{config.host}",
      transport,
      config,
      nil
    )
  end

  @spec resolve_srv_name(binary(), transport(), map(), non_neg_integer() | nil) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary}
  defp resolve_srv_name(".", _transport, _config, _ttl), do: :denied

  defp resolve_srv_name(name, transport, config, ttl_limit) do
    case config.resolver.(name, :srv) do
      {:ok, records} -> usable_srv(records, transport, config, ttl_limit)
      {:error, :temporary} -> {:error, :temporary}
      {:error, _absence} -> {:ok, [], false, false}
    end
  end

  @spec usable_srv([record()], transport(), map(), non_neg_integer() | nil) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary}
  defp usable_srv(records, transport, config, ttl_limit) do
    srv_records = records |> Enum.filter(&match?(%{type: :srv}, &1)) |> weighted(config.draw)
    denied? = Enum.any?(srv_records, &(&1.target == "."))
    usable = Enum.reject(srv_records, &(&1.target == "."))
    {candidates, temporary?} = resolve_srv_addresses(usable, transport, config, ttl_limit)

    cond do
      candidates != [] -> {:ok, candidates, temporary?, denied?}
      temporary? -> {:error, :temporary}
      denied? -> :denied
      true -> {:ok, [], false, false}
    end
  end

  @spec resolve_srv_addresses([srv()], transport(), map(), non_neg_integer() | nil) ::
          {[candidate()], boolean()}
  defp resolve_srv_addresses(records, transport, config, ttl_limit) do
    Enum.reduce(records, {[], false}, fn record, {acc, temp?} ->
      chain_ttl = min_ttl(ttl_limit, record.ttl)

      case addresses_for(record.target, config, transport, record.port, chain_ttl) do
        {:ok, found, found_temp?} -> {acc ++ found, temp? or found_temp?}
        {:error, :temporary} -> {acc, true}
      end
    end)
  end

  @spec addresses(URI.t(), map(), transport(), :inet.port_number(), non_neg_integer() | nil) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp addresses(%URI{host: host}, config, transport, port, ttl_limit \\ nil) do
    addresses_for(host, config, transport, port, ttl_limit)
  end

  @spec addresses_for(binary(), map(), transport(), :inet.port_number(), non_neg_integer() | nil) ::
          {:ok, [candidate()], boolean()} | {:error, :temporary}
  defp addresses_for(host, config, transport, port, ttl_limit) do
    with {:ok, v4, temp4} <- lookup(host, :a, config),
         {:ok, v6, temp6} <- lookup(host, :aaaa, config) do
      records = v4 ++ v6

      candidates =
        Enum.map(records, fn record ->
          candidate(transport, host, record.address, port, min_ttl(ttl_limit, record.ttl))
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
          Enum.filter(
            records,
            &(match?(%{type: ^type}, &1) and valid_address?(&1.address, type))
          )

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

  @spec preferred_transport(URI.t(), map()) :: transport()
  defp preferred_transport(%URI{scheme: "sips"}, _config), do: :tls

  defp preferred_transport(%URI{} = uri, config) do
    cond do
      :udp in config.supported -> :udp
      :tcp in config.supported -> :tcp
      :tls in config.supported -> :tls
      true -> default_transport(uri.scheme)
    end
  end

  @spec default_port(transport()) :: :inet.port_number()
  defp default_port(:tls), do: 5061
  defp default_port(_transport), do: 5060

  @spec min_ttl(non_neg_integer() | nil, non_neg_integer()) :: non_neg_integer()
  defp min_ttl(nil, ttl), do: ttl
  defp min_ttl(limit, ttl), do: min(limit, ttl)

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
