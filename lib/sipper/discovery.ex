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
  @type answer :: {:ok, nonempty_list(record())} | {:error, :nodata | :nxdomain | :temporary}
  @type resolver :: (name(), rr_type() -> answer())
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
  @question_timeout_ms 2_000
  @resolution_timeout_ms 5_000

  # API-001 resource policy for RFC 3263 §§4.1–4.2. A destination is
  # distinct by transport, address and port, independent of DNS priority.
  @doc false
  @spec within_budget?(:questions | :destinations, non_neg_integer()) :: boolean()
  def within_budget?(:questions, count), do: count <= 32
  def within_budget?(:destinations, count), do: count <= 16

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

  @doc false
  @spec naptr_order_decision(non_neg_integer(), non_neg_integer()) ::
          :replace | :retain | :exclude
  def naptr_order_decision(order, current) when order < current, do: :replace
  def naptr_order_decision(order, current) when order == current, do: :retain
  def naptr_order_decision(_order, _current), do: :exclude

  @doc false
  @spec select_naptr_order([naptr()]) :: [naptr()]
  def select_naptr_order(naptrs) do
    naptrs
    |> Enum.reduce([], &merge_naptr/2)
    |> Enum.sort_by(&naptr_preference_key/1)
  end

  @spec merge_naptr(naptr(), [naptr()]) :: [naptr()]
  defp merge_naptr(naptr, []), do: [naptr]

  defp merge_naptr(naptr, [first | _rest] = acc) do
    case naptr_order_decision(naptr.order, first.order) do
      :replace -> [naptr]
      :retain -> acc ++ [naptr]
      :exclude -> acc
    end
  end

  @doc false
  @spec srv_zero_first?(non_neg_integer()) :: boolean()
  def srv_zero_first?(weight), do: weight == 0

  @doc false
  @spec srv_weight_selected?(non_neg_integer(), non_neg_integer(), non_neg_integer()) :: boolean()
  def srv_weight_selected?(running, weight, draw), do: running + weight >= draw

  @doc false
  @spec valid_draw?(integer(), non_neg_integer()) :: boolean()
  def valid_draw?(draw, sum), do: is_integer(draw) and draw >= 0 and draw <= sum

  @doc false
  @spec socket_key(candidate()) :: {transport(), :inet.ip_address(), :inet.port_number()}
  def socket_key(candidate), do: {candidate.transport, candidate.address, candidate.port}

  @doc false
  @spec socket_step(boolean(), tuple(), candidate()) :: {:emit, tuple(), candidate()} | :skip
  def socket_step(false, key, candidate), do: {:emit, key, candidate}
  def socket_step(true, _key, _candidate), do: :skip

  @doc false
  @spec srv_priority_before?(srv(), srv()) :: boolean()
  def srv_priority_before?(left, right), do: left.priority <= right.priority

  @doc false
  @spec naptr_preference_key(naptr()) :: non_neg_integer()
  def naptr_preference_key(naptr), do: naptr.preference

  @doc false
  @spec first_socket_use?(boolean()) :: boolean()
  def first_socket_use?(seen?), do: not seen?

  @doc "True for failure classes eligible for RFC 3263 section 4.3 failover."
  @spec eligible_failure?(retry_reason()) :: boolean()
  def eligible_failure?(reason) when reason in [:timer_b, :timer_f, :transport, 503], do: true
  def eligible_failure?(_reason), do: false

  @doc """
  True when a failed attempt may advance to the next candidate.

  A 503 or transport failure advances even after a provisional response.
  Timer B/F advances only when no response was received (RFC 3263 §4.3).
  """
  @spec retry_after_failure?(boolean(), retry_reason()) :: boolean()
  def retry_after_failure?(response_seen?, reason) do
    cond do
      not eligible_failure?(reason) -> false
      reason in [:timer_b, :timer_f] -> not response_seen?
      true -> true
    end
  end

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
         {:ok, config} <- config(uri, opts, resolution_deadline(opts)),
         {:ok, candidates, temporary?} <- resolve_uri(uri, config) do
      finish(candidates, temporary?, uri.scheme == "sips")
    else
      nil -> {:error, :invalid_target}
      {:error, reason} -> {:error, reason}
    end
  catch
    {__MODULE__, :question_limit} -> {:error, :dns_unavailable}
    {__MODULE__, :invalid_answer} -> {:error, :dns_unavailable}
  end

  # One counter per resolve/2, shared by every branch of this lookup.
  # Abort before issuing an excess question, even with usable siblings.
  @spec bounded_resolver(resolver(), integer()) :: resolver()
  defp bounded_resolver(resolver, deadline) do
    counter = :atomics.new(1, [])

    fn name, type ->
      check_questions!(:atomics.add_get(counter, 1, 1))
      result = bounded_question(resolver, name, type, deadline, counter)
      check_questions!(:atomics.get(counter, 1))
      result
    end
  end

  @spec check_questions!(non_neg_integer()) :: :ok | no_return()
  defp check_questions!(count) do
    if within_budget?(:questions, count), do: :ok, else: throw({__MODULE__, :question_limit})
  end

  # API-001: one question gets at most 2,000 ms and the whole resolution at
  # most 5,000 ms, both clipped to the operation deadline. A worker crash or
  # timeout is a temporary resolver error.
  @spec bounded_question(resolver(), binary(), rr_type(), integer(), reference()) :: answer()
  defp bounded_question(resolver, name, type, deadline, counter) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error, :temporary}
    else
      task =
        Task.async(fn ->
          # A fresh worker owns exactly one resolver invocation. The private
          # counter lets the OTP adapter charge CNAME follow-ups without
          # changing resolver/2 or touching shared VM resolver settings.
          Process.put({__MODULE__, :question_counter}, counter)
          resolver.(name, type)
        end)

      timeout = min(@question_timeout_ms, remaining)

      case Task.yield(task, timeout) || Task.shutdown(task, :brutal_kill) do
        {:ok, result} -> validate_answer(result, type)
        {:exit, _reason} -> {:error, :temporary}
        nil -> {:error, :temporary}
      end
    end
  end

  @doc false
  @spec reserve_alias_question?() :: boolean()
  def reserve_alias_question? do
    case Process.get({__MODULE__, :question_counter}) do
      nil -> true
      counter -> within_budget?(:questions, :atomics.add_get(counter, 1, 1))
    end
  end

  # Invalid resolver output is a failure of the whole operation. Only a
  # genuine temporary lookup failure may be masked by a usable sibling.
  @spec validate_answer(term(), rr_type()) :: answer()
  defp validate_answer({:error, reason} = result, _type)
       when reason in [:nodata, :nxdomain, :temporary], do: result

  defp validate_answer({:ok, [_ | _] = records} = result, type) do
    if valid_records?(records, type),
      do: result,
      else: throw({__MODULE__, :invalid_answer})
  end

  defp validate_answer(_result, _type), do: throw({__MODULE__, :invalid_answer})

  @spec valid_records?(term(), rr_type()) :: boolean()
  defp valid_records?([], _type), do: true

  defp valid_records?([record | rest], type),
    do: valid_record?(type, record) and valid_records?(rest, type)

  defp valid_records?(_improper, _type), do: false

  @spec valid_record?(rr_type(), term()) :: boolean()
  defp valid_record?(:a, %{type: :a, address: address, ttl: ttl}),
    do: valid_ttl?(ttl) and :inet.is_ipv4_address(address)

  defp valid_record?(:aaaa, %{type: :aaaa, address: address, ttl: ttl}),
    do: valid_ttl?(ttl) and :inet.is_ipv6_address(address)

  defp valid_record?(:srv, %{
         type: :srv,
         priority: p,
         weight: w,
         port: port,
         target: target,
         ttl: ttl
       }) do
    valid_ttl?(ttl) and u16?(p) and u16?(w) and u16?(port) and
      (target == "." or (port > 0 and valid_name?(target)))
  end

  defp valid_record?(:naptr, %{
         type: :naptr,
         ttl: ttl,
         order: order,
         preference: pref,
         flags: flags,
         services: services,
         regexp: regexp,
         replacement: replacement
       }) do
    valid_ttl?(ttl) and u16?(order) and u16?(pref) and
      Enum.all?([flags, services, regexp], &(is_binary(&1) and byte_size(&1) <= 255)) and
      is_binary(replacement)
  end

  defp valid_record?(_type, _record), do: false

  @spec valid_ttl?(term()) :: boolean()
  defp valid_ttl?(ttl), do: ttl in 0..2_147_483_647

  @spec u16?(term()) :: boolean()
  defp u16?(value), do: is_integer(value) and valid_u16?(value)

  @doc false
  @spec valid_u16?(integer()) :: boolean()
  def valid_u16?(n), do: n >= 0 and n <= 65_535

  @spec valid_name?(term()) :: boolean()
  defp valid_name?(name) when is_binary(name) do
    bare = String.replace_suffix(name, ".", "")

    byte_size(bare) in 1..253 and
      Enum.all?(String.split(bare, "."), fn label ->
        byte_size(label) in 1..63 and Regex.match?(~r/\A[a-zA-Z0-9_][-a-zA-Z0-9_]*\z/, label)
      end)
  end

  defp valid_name?(_name), do: false

  @spec resolution_deadline(keyword()) :: integer()
  defp resolution_deadline(opts) do
    now = System.monotonic_time(:millisecond)
    operation = opts[:deadline_ms]
    cap = now + @resolution_timeout_ms

    if is_integer(operation), do: min(cap, operation), else: cap
  end

  @spec finish([candidate()], boolean(), boolean()) ::
          {:ok, [candidate()]} | {:error, error()}
  defp finish([], true, _secure?), do: {:error, :dns_unavailable}
  defp finish([], false, _secure?), do: {:error, :no_route}

  defp finish(candidates, _temporary?, secure?) do
    secure =
      if secure?,
        do: Enum.filter(candidates, &candidate_allowed?(true, &1.transport == :tls)),
        else: candidates

    if secure == [] do
      {:error, :secure_route_required}
    else
      {unique, _seen} = Enum.reduce(secure, {[], MapSet.new()}, &first_socket/2)

      unique = Enum.reverse(unique)

      if within_budget?(:destinations, length(unique)) do
        {:ok, unique}
      else
        {:error, :dns_unavailable}
      end
    end
  end

  @spec first_socket(candidate(), {[candidate()], MapSet.t()}) ::
          {[candidate()], MapSet.t()}
  defp first_socket(candidate, {acc, seen}) do
    key = socket_key(candidate)

    case socket_step(MapSet.member?(seen, key), key, candidate) do
      {:emit, key, candidate} -> {[candidate | acc], MapSet.put(seen, key)}
      :skip -> {acc, seen}
    end
  end

  @spec config(URI.t(), keyword(), integer()) :: {:ok, map()} | {:error, error()}
  defp config(uri, opts, deadline) do
    resolver = opts[:resolver]

    supported =
      opts
      |> Keyword.get(:supported, @default_supported)
      |> Enum.map(&normalize_transport/1)
      |> Enum.reject(&is_nil/1)
      |> Enum.uniq()

    draw = opts[:draw] || fn sum -> :rand.uniform(sum + 1) - 1 end
    validate_config(uri, resolver, explicit_transport(uri), supported, draw, deadline)
  end

  @spec validate_config(
          URI.t(),
          term(),
          transport() | nil | :invalid,
          [transport()],
          draw(),
          integer()
        ) :: {:ok, map()} | {:error, error()}
  defp validate_config(_uri, resolver, _transport, _supported, _draw, _deadline)
       when not is_function(resolver, 2),
       do: {:error, :invalid_target}

  defp validate_config(_uri, _resolver, :invalid, _supported, _draw, _deadline),
    do: {:error, :invalid_target}

  defp validate_config(uri, resolver, transport, supported, draw, deadline) do
    original_transport = transport
    transport = effective_transport(uri.scheme, transport)

    cond do
      original_transport == :tls ->
        # RFC 5630 section 5.1.1: TLS is a transport policy, not a URI parameter.
        {:error, :invalid_target}

      transport != nil and transport not in supported ->
        {:error, :invalid_target}

      param(uri, "maddr") != nil ->
        {:error, :invalid_target}

      secure_scheme_error(uri.scheme, transport, supported) != nil ->
        {:error, secure_scheme_error(uri.scheme, transport, supported)}

      true ->
        {:ok,
         %{
           resolver: bounded_resolver(resolver, deadline),
           draw: draw,
           supported: supported,
           transport: transport,
           secure?: uri.scheme == "sips",
           host: target_host(uri),
           port: uri.port
         }}
    end
  end

  @spec effective_transport(binary(), transport() | nil | :invalid) ::
          transport() | nil | :invalid
  defp effective_transport("sips", :tcp), do: :tls
  defp effective_transport(_scheme, transport), do: transport

  @spec secure_scheme_error(binary(), transport() | nil, [transport()]) :: error() | nil
  defp secure_scheme_error("sips", transport, supported) do
    if secure_transport_conflict?(true, transport == :udp) or :tls not in supported do
      :secure_route_required
    end
  end

  defp secure_scheme_error(_scheme, _transport, _supported), do: nil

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
    case config.transport || preferred_transport(uri.scheme, config.supported) do
      nil ->
        {:error, :no_route}

      transport ->
        wire = wire_transport(uri.scheme, transport)
        port = config.port || default_port(wire)
        {:ok, [candidate(wire, uri.host, URI.ip(uri), port, 0)], false}
    end
  end

  @spec explicit_port_uri(URI.t(), map()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp explicit_port_uri(uri, config) do
    case config.transport || preferred_transport(uri.scheme, config.supported) do
      nil -> {:error, :no_route}
      transport -> addresses(uri, config, wire_transport(uri.scheme, transport), config.port)
    end
  end

  @spec explicit_transport_uri(URI.t(), map()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp explicit_transport_uri(uri, config) do
    case resolve_srv(uri, config, config.transport) do
      {:ok, [], false, false} ->
        transport = wire_transport(uri.scheme, config.transport)
        addresses(uri, config, transport, default_port(transport))

      {:ok, found, temporary?, _denied?} ->
        {:ok, found, temporary?}

      :absent ->
        transport = wire_transport(uri.scheme, config.transport)
        addresses(uri, config, transport, default_port(transport))

      :denied ->
        {:error, :no_route}

      {:error, :no_route} ->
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
          |> select_naptr_order()

        if naptrs == [] do
          resolve_srv_fallback(uri, config)
        else
          resolve_naptr_records(config, naptrs)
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
        {found, found_temp?} = naptr_candidates(naptr, config)
        {acc ++ found, temp? or found_temp?}
      end)

    cond do
      candidates != [] -> {:ok, candidates, temporary?}
      temporary? -> {:error, :dns_unavailable}
      true -> {:error, :no_route}
    end
  end

  @spec naptr_candidates(naptr(), map()) :: {[candidate()], boolean()}
  defp naptr_candidates(naptr, config) do
    case resolve_srv_name(naptr.replacement, naptr_transport(naptr), config) do
      {:ok, found, found_temp?, _found_denied?} ->
        found = Enum.map(found, &%{&1 | ttl: min(&1.ttl, naptr.ttl)})
        {found, found_temp?}

      :absent ->
        {[], false}

      :denied ->
        {[], false}

      {:error, :no_route} ->
        {[], false}

      {:error, :temporary} ->
        {[], true}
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
    case preferred_transport(uri.scheme, config.supported) do
      nil ->
        {:error, :no_route}

      transport ->
        addresses(uri, config, wire_transport(uri.scheme, transport), default_port(transport))
    end
  end

  defp resolve_transports(_uri, _config, [], found, temporary?, _denied?),
    do: {:ok, found, temporary?}

  defp resolve_transports(uri, config, [transport | rest], found, temporary?, denied?) do
    result = resolve_srv(uri, config, transport)
    continue_transports(uri, config, rest, found, temporary?, denied?, result)
  end

  @spec continue_transports(
          URI.t(),
          map(),
          [transport()],
          [candidate()],
          boolean(),
          boolean(),
          term()
        ) :: {:ok, [candidate()], boolean()} | {:error, error()}
  defp continue_transports(uri, config, rest, found, temp?, denied?, {:ok, [], ft, fd}) do
    resolve_transports(uri, config, rest, found, temp? or ft, denied? or fd)
  end

  defp continue_transports(uri, config, rest, found, temp?, denied?, {:ok, records, ft, fd}) do
    resolve_transports(uri, config, rest, found ++ records, temp? or ft, denied? or fd)
  end

  defp continue_transports(uri, config, rest, found, temp?, denied?, :absent) do
    resolve_transports(uri, config, rest, found, temp?, denied?)
  end

  defp continue_transports(uri, config, rest, found, temp?, _denied?, :denied) do
    resolve_transports(uri, config, rest, found, temp?, true)
  end

  defp continue_transports(uri, config, rest, found, temp?, _denied?, {:error, :no_route}) do
    resolve_transports(uri, config, rest, found, temp?, true)
  end

  defp continue_transports(uri, config, rest, found, _temp?, denied?, {:error, :temporary}) do
    resolve_transports(uri, config, rest, found, true, denied?)
  end

  @spec resolve_srv(URI.t(), map(), transport()) ::
          {:ok, [candidate()], boolean(), boolean()}
          | :absent
          | :denied
          | {:error, :temporary | :no_route}
  defp resolve_srv(%URI{} = uri, config, transport) do
    name = "#{srv_service(uri.scheme, transport)}.#{config.host}"
    resolve_srv_name(name, wire_transport(uri.scheme, transport), config)
  end

  @spec resolve_srv_name(binary(), transport(), map()) ::
          {:ok, [candidate()], boolean(), boolean()}
          | :absent
          | :denied
          | {:error, :temporary | :no_route}
  defp resolve_srv_name(".", _transport, _config), do: :denied

  defp resolve_srv_name(name, transport, config) do
    case config.resolver.(name, :srv) do
      {:ok, records} -> srv_records(records, transport, config)
      {:error, :no_route} -> {:error, :no_route}
      {:error, :temporary} -> {:error, :temporary}
      {:error, _absence} -> :absent
    end
  end

  @spec srv_records([record()], transport(), map()) ::
          {:ok, [candidate()], boolean(), boolean()}
          | :absent
          | :denied
          | {:error, :temporary | :no_route}
  defp srv_records(records, transport, config) do
    srv = Enum.filter(records, &match?(%{type: :srv}, &1))

    if srv == [] do
      :absent
    else
      case order_srv(srv, config.draw) do
        {:ok, ordered} -> srv_selection(ordered, transport, config)
        :error -> {:error, :no_route}
      end
    end
  end

  @spec srv_selection([srv()], transport(), map()) ::
          {:ok, [candidate()], boolean(), boolean()} | :denied | {:error, :temporary | :no_route}
  defp srv_selection(ordered, transport, config) do
    denied? = Enum.any?(ordered, &(&1.target == "."))
    usable = Enum.reject(ordered, &(&1.target == "."))
    {candidates, temporary?} = srv_addresses(usable, transport, config)

    cond do
      denied? -> :denied
      candidates != [] -> {:ok, candidates, temporary?, false}
      temporary? -> {:error, :temporary}
      true -> {:error, :no_route}
    end
  end

  @spec srv_addresses([srv()], transport(), map()) :: {[candidate()], boolean()}
  defp srv_addresses(records, transport, config) do
    Enum.reduce(records, {[], false}, fn record, {acc, temp?} ->
      case addresses_for(record.target, config, transport, record.port, record.ttl) do
        {:ok, found, found_temp?} -> {acc ++ found, temp? or found_temp?}
        {:error, :nxdomain} -> {acc, temp?}
      end
    end)
  end

  @spec addresses(URI.t(), map(), transport(), :inet.port_number()) ::
          {:ok, [candidate()], boolean()} | {:error, error()}
  defp addresses(%URI{host: host}, config, transport, port) do
    addresses_for(host, config, transport, port, nil)
  end

  @spec addresses_for(binary(), map(), transport(), :inet.port_number(), non_neg_integer() | nil) ::
          {:ok, [candidate()], boolean()} | {:error, :nxdomain}
  defp addresses_for(host, config, transport, port, srv_ttl) do
    combine_addresses(
      lookup_or_empty(host, :a, config),
      lookup_or_empty(host, :aaaa, config),
      host,
      transport,
      port,
      srv_ttl
    )
  end

  @spec combine_addresses(
          {:ok, [address()], boolean(), boolean()},
          {:ok, [address()], boolean(), boolean()},
          binary(),
          transport(),
          :inet.port_number(),
          non_neg_integer() | nil
        ) :: {:ok, [candidate()], boolean()} | {:error, :nxdomain}
  defp combine_addresses(
         {:ok, v4, temp4, nx4},
         {:ok, v6, temp6, nx6},
         host,
         transport,
         port,
         srv_ttl
       ) do
    records = v4 ++ v6

    if records == [] do
      absence_result(temp4 or temp6, nx4 or nx6, nx4 and nx6)
    else
      {:ok, address_candidates(records, host, transport, port, srv_ttl), temp4 or temp6}
    end
  end

  @spec address_candidates(
          [address()],
          binary(),
          transport(),
          :inet.port_number(),
          integer() | nil
        ) ::
          [candidate()]
  defp address_candidates(records, host, transport, port, srv_ttl) do
    Enum.map(records, fn record ->
      ttl = if srv_ttl, do: min(srv_ttl, record.ttl), else: record.ttl
      candidate(transport, host, record.address, port, ttl)
    end)
  end

  @spec absence_result(boolean(), boolean(), boolean()) ::
          {:ok, [], boolean()} | {:error, :nxdomain}
  defp absence_result(_temporary?, _nxdomain?, true), do: {:error, :nxdomain}
  defp absence_result(true, _nxdomain?, _both?), do: {:ok, [], true}
  defp absence_result(_temporary?, true, _both?), do: {:error, :nxdomain}
  defp absence_result(_temporary?, _nxdomain?, _both?), do: {:ok, [], false}

  @spec lookup_or_empty(binary(), :a | :aaaa, map()) ::
          {:ok, [address()], boolean(), boolean()}
  defp lookup_or_empty(host, type, config) do
    case lookup(host, type, config) do
      {:ok, records, temporary?} -> {:ok, records, temporary?, false}
      {:error, :temporary} -> {:ok, [], true, false}
      {:error, :nxdomain} -> {:ok, [], false, true}
    end
  end

  @spec lookup(binary(), :a | :aaaa, map()) ::
          {:ok, [address()], boolean()} | {:error, :temporary | :nxdomain}
  defp lookup(host, type, config) do
    case config.resolver.(host, type) do
      {:ok, records} ->
        found =
          records
          |> Enum.filter(&(match?(%{type: ^type}, &1) and valid_address?(&1.address, type)))

        {:ok, found, false}

      {:error, :temporary} ->
        {:error, :temporary}

      {:error, :nxdomain} ->
        {:error, :nxdomain}

      {:error, :nodata} ->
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
        transport in supported and naptr_shape_ok?(naptr) and
          naptr_service_ok?(scheme, naptr.services, transport) and
          candidate_allowed?(scheme == "sips", transport == :tls)
    end
  end

  @spec naptr_shape_ok?(naptr()) :: boolean()
  defp naptr_shape_ok?(naptr) do
    naptr.regexp in ["", nil] and valid_replacement?(naptr.replacement) and
      String.downcase(naptr.flags) == "s"
  end

  @spec naptr_service_ok?(binary(), binary(), transport()) :: boolean()
  defp naptr_service_ok?(scheme, services, transport) do
    service = String.upcase(services)
    secure_service? = String.starts_with?(service, "SIPS+")
    insecure_scheme? = scheme == "sips" and not secure_service?
    not insecure_scheme? and (scheme != "sips" or secure_service?) and transport != nil
  end

  @spec valid_replacement?(binary() | nil) :: boolean()
  defp valid_replacement?(nil), do: false
  defp valid_replacement?("."), do: false

  defp valid_replacement?(replacement),
    do: valid_name?(replacement)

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
  defp srv_service("sips", :tcp), do: "_sips._tcp"
  defp srv_service("sip", :tls), do: "_sips._tcp"
  defp srv_service(_scheme, :udp), do: "_sip._udp"
  defp srv_service(_scheme, :tcp), do: "_sip._tcp"

  @spec fallback_transports(binary(), [transport()]) :: [transport()]
  @spec preferred_transport(binary(), [transport()]) :: transport() | nil
  defp preferred_transport("sips", supported) do
    if :tls in supported, do: :tls
  end

  defp preferred_transport("sip", supported) do
    cond do
      :udp in supported -> :udp
      :tcp in supported -> :tcp
      :tls in supported -> :tls
      true -> nil
    end
  end

  defp fallback_transports("sips", supported), do: Enum.filter(supported, &(&1 == :tls))
  defp fallback_transports("sip", supported), do: Enum.filter(supported, &(&1 in [:udp, :tcp]))

  @spec wire_transport(binary(), transport()) :: transport()
  defp wire_transport("sips", _transport), do: :tls
  defp wire_transport(_scheme, transport), do: transport

  @spec candidate_transport(transport()) :: transport()
  defp candidate_transport(:tcp), do: :tcp
  defp candidate_transport(:udp), do: :udp
  defp candidate_transport(:tls), do: :tls

  @spec default_port(transport()) :: :inet.port_number()
  defp default_port(:tls), do: 5061
  defp default_port(_transport), do: 5060

  @spec candidate(transport(), binary(), :inet.ip_address(), integer(), non_neg_integer()) ::
          candidate()
  defp candidate(transport, host, address, port, ttl) do
    %{
      transport: candidate_transport(transport),
      host: host,
      address: address,
      port: port,
      secure?: transport == :tls,
      ttl: ttl
    }
  end

  @doc false
  @spec order_srv([srv()], draw()) :: {:ok, [srv()]} | :error
  def order_srv(records, draw) do
    # RFC 2782. Stable priority order preserves the input order within each draw group.
    records
    |> Enum.sort(&srv_priority_before?/2)
    |> Enum.chunk_by(& &1.priority)
    |> Enum.reduce_while({:ok, []}, fn group, {:ok, acc} ->
      case select_weighted(group, draw) do
        {:ok, selected} -> {:cont, {:ok, acc ++ selected}}
        :error -> {:halt, :error}
      end
    end)
  end

  @spec select_weighted([srv()], draw()) :: {:ok, [srv()]} | :error
  defp select_weighted([], _draw), do: {:ok, []}

  defp select_weighted(records, draw) do
    ordered = Enum.sort_by(records, &(not srv_zero_first?(&1.weight)))
    sum = Enum.sum(Enum.map(ordered, & &1.weight))

    case apply_draw(draw, sum) do
      :error ->
        :error

      draw_value ->
        {selected, rest} = take_weighted(ordered, draw_value)

        case select_weighted(rest, draw) do
          {:ok, tail} -> {:ok, [selected | tail]}
          :error -> :error
        end
    end
  end

  @spec apply_draw(draw(), non_neg_integer()) :: non_neg_integer() | :error
  defp apply_draw(draw, sum) do
    value = draw.(sum)

    if valid_draw?(value, sum), do: value, else: :error
  end

  @spec take_weighted([srv()], non_neg_integer()) :: {srv(), [srv()]}
  defp take_weighted(records, target), do: take_weighted(records, target, 0, [])

  @spec take_weighted([srv()], non_neg_integer(), non_neg_integer(), [srv()]) :: {srv(), [srv()]}
  defp take_weighted([record | rest], target, running, seen) do
    next = running + record.weight

    if srv_weight_selected?(running, record.weight, target) do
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
