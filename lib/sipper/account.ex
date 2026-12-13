defmodule Sipper.Account do
  @moduledoc false
  # Managed account process. It owns one endpoint, admits operations, tracks
  # owner processes and emits typed events from a single sender.

  use GenServer

  alias Sipper.Discovery.DNS
  alias Sipper.TLS.Identity

  alias Sipper.{
    Binding,
    BindingFlow,
    Call,
    CallFlow,
    Discovery,
    Endpoint,
    Error,
    Message,
    Outbound,
    Probe,
    Retry,
    URI
  }

  @type transport :: :udp | :tcp | :tls
  @type routing :: :direct | :rfc3263

  @type t :: %__MODULE__{
          endpoint: pid(),
          incarnation: reference(),
          aor: binary(),
          user: binary(),
          credentials: list(),
          routing: routing(),
          next_hop: {:inet.ip_address(), :inet.port_number()} | nil,
          resolver: Discovery.resolver() | nil,
          supported: [Discovery.transport()],
          transport: transport(),
          outbound_proxy: binary() | nil,
          closing: boolean(),
          pending: %{reference() => map()},
          calls: %{reference() => map()},
          bindings: %{reference() => map()},
          suppressed: Retry.t(),
          suppress_ttl: pos_integer(),
          session_timer: keyword() | atom()
        }

  defstruct endpoint: nil,
            incarnation: nil,
            aor: nil,
            user: nil,
            credentials: [],
            routing: :direct,
            next_hop: nil,
            resolver: nil,
            supported: [:udp],
            transport: :udp,
            tls: [],
            tls_reference: nil,
            tls_listen: nil,
            t1: 500,
            t2: 4_000,
            t4: 5_000,
            session_timer: :disabled,
            registrar: nil,
            outbound: nil,
            outbound_proxy: nil,
            closing: false,
            pending: %{},
            calls: %{},
            bindings: %{},
            suppressed: %{},
            suppress_ttl: 30_000

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    {name, opts} = Keyword.pop(opts, :name)
    server_opts = if name, do: [name: name], else: []

    case validate(opts) do
      {:ok, config} -> GenServer.start_link(__MODULE__, {:config, config}, server_opts)
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  @spec options(GenServer.server(), binary(), keyword()) ::
          {:ok, Probe.t()} | {:error, Error.t()}
  def options(account, uri, opts \\ []) do
    correlation = make_ref()

    try do
      GenServer.call(account, {:options, uri, opts, self(), correlation}, 1_000)
    catch
      :exit, {:timeout, _call} ->
        {:error, Error.new(:admission_unknown, :admit, correlation: correlation)}

      :exit, {:noproc, _call} ->
        {:error, Error.new(:ua_down, :admit, correlation: correlation)}

      :exit, _reason ->
        {:error, Error.new(:ua_down, :admit, correlation: correlation)}
    end
  end

  @spec call(GenServer.server(), binary(), keyword()) :: {:ok, Call.t()} | {:error, Error.t()}
  def call(account, uri, opts) do
    GenServer.call(account, {:call, uri, opts, self()}, :infinity)
  end

  @spec hangup(GenServer.server(), Call.t()) :: :ok | {:error, Error.t()}
  def hangup(_account, %Call{flow: flow}) when is_pid(flow), do: CallFlow.hangup(flow)
  def hangup(_account, _call), do: {:error, Error.new(:stale_handle, :bye)}

  @spec reoffer(GenServer.server(), Call.t(), binary()) ::
          {:ok, reference()} | {:error, Error.t()}
  def reoffer(_account, %Call{flow: flow}, body) when is_pid(flow),
    do: CallFlow.reoffer(flow, body)

  def reoffer(_account, _call, _body), do: {:error, Error.new(:stale_handle, :negotiate)}

  @spec update(GenServer.server(), Call.t(), term(), keyword()) ::
          {:ok, reference()} | {:error, Error.t()}
  def update(_account, %Call{flow: flow}, leg, opts) when is_pid(flow),
    do: CallFlow.update(flow, leg, opts)

  def update(_account, _call, _leg, _opts), do: {:error, Error.new(:stale_handle, :update)}

  @spec refer(GenServer.server(), Call.t(), binary()) ::
          {:ok, reference()} | {:error, Error.t()}
  def refer(_account, %Call{flow: flow}, target) when is_pid(flow),
    do: CallFlow.refer(flow, target)

  def refer(_account, _call, _target), do: {:error, Error.new(:stale_handle, :refer)}

  @spec register(GenServer.server(), keyword()) :: {:ok, Binding.t()} | {:error, Error.t()}
  def register(account, opts), do: GenServer.call(account, {:register, opts, self()}, :infinity)

  @spec unregister(GenServer.server(), Binding.t()) :: :ok | {:error, Error.t()}
  def unregister(_account, %Binding{flow: flow}) when is_pid(flow),
    do: BindingFlow.unregister(flow)

  def unregister(_account, _binding), do: {:error, Error.new(:stale_handle, :remove)}

  @spec refresh(GenServer.server(), Binding.t()) :: :ok | {:error, Error.t()}
  def refresh(_account, %Binding{flow: flow}) when is_pid(flow), do: BindingFlow.refresh(flow)
  def refresh(_account, _binding), do: {:error, Error.new(:stale_handle, :register)}

  @doc """
  True when a secure request must be refused on a plaintext transport.

  RFC 5630 section 5.1.1: SIPS never downgrades. The caller still checks the
  configured policy before sending.
  """
  @spec secure_refusal?(boolean(), boolean()) :: boolean()
  def secure_refusal?(true, false), do: true
  def secure_refusal?(_secure_request?, _secure_transport?), do: false

  @doc "True when a SIPS proxy route must be refused on a plaintext transport."
  @spec proxy_refusal?(boolean(), boolean()) :: boolean()
  def proxy_refusal?(true, false), do: true
  def proxy_refusal?(_secure?, _secure_transport?), do: false

  @spec close(GenServer.server(), timeout()) :: :ok | {:error, Error.t()}
  def close(account, timeout) do
    GenServer.call(account, :close, timeout)
  end

  @spec monitor(GenServer.server()) :: reference() | nil
  def monitor(account) do
    case GenServer.whereis(account) do
      nil -> nil
      pid -> Process.monitor(pid)
    end
  end

  @impl true
  @spec init({:config, map()}) :: {:ok, t()} | {:stop, Error.t()}
  def init({:config, config}) do
    case start_endpoint(config) do
      {:ok, endpoint} ->
        state =
          struct(
            __MODULE__,
            Map.merge(config, %{
              endpoint: endpoint,
              incarnation: make_ref(),
              closing: false,
              pending: %{}
            })
          )

        {:ok, state}

      {:error, %Error{} = error} ->
        {:stop, error}
    end
  end

  @spec validate(keyword()) :: {:ok, map()} | {:error, Error.t()}
  defp validate(opts) do
    account = Keyword.get(opts, :account, opts)

    with {:ok, aor, uri} <- validate_aor(account),
         {:ok, transport} <- validate_transport(account, uri),
         {:ok, routing} <- validate_routing(account),
         {:ok, next_hop} <- validate_next_hop(account),
         {:ok, resolver} <- validate_resolver(account, routing) do
      {:ok,
       %{
         aor: aor,
         user: uri.user,
         credentials: Keyword.get(account, :credentials, []),
         routing: routing,
         next_hop: next_hop,
         resolver: resolver,
         supported: Keyword.get(account, :supported, [transport]),
         transport: transport,
         tls: tls_options(account),
         tls_reference: nil,
         tls_listen: Keyword.get(account, :tls_listen),
         registrar: Keyword.get(account, :registrar, "sip:#{uri.host}"),
         outbound: Keyword.get(account, :outbound),
         outbound_proxy: Keyword.get(account, :outbound_proxy),
         session_timer: Keyword.get(account, :session_timer, :disabled),
         suppress_ttl: Keyword.get(account, :suppress_ttl, 30_000),
         t1: Keyword.get(account, :t1, 500),
         t2: Keyword.get(account, :t2, 4_000),
         t4: Keyword.get(account, :t4, 5_000)
       }}
    end
  end

  @spec validate_aor(keyword()) :: {:ok, binary(), URI.t()} | {:error, Error.t()}
  defp validate_aor(account) do
    aor = Keyword.get(account, :aor)

    case is_binary(aor) && URI.parse(aor) do
      %URI{user: user, host: host} = uri
      when is_binary(user) and user != "" and is_binary(host) and host != "" ->
        {:ok, aor, uri}

      _other ->
        {:error, Error.new(:invalid_option, :admit, summary: "account aor is required")}
    end
  end

  @spec validate_transport(keyword(), URI.t()) :: {:ok, transport()} | {:error, Error.t()}
  defp validate_transport(account, uri) do
    transport = Keyword.get(account, :transport, if(uri.scheme == "sips", do: :tls, else: :udp))

    cond do
      Keyword.has_key?(account, :tls_reference) ->
        {:error, Error.new(:invalid_option, :admit)}

      transport in [:udp, :tcp] ->
        {:ok, transport}

      transport == :tls and is_list(Keyword.get(account, :tls)) ->
        {:ok, :tls}

      transport == :tls ->
        {:error, Error.new(:invalid_option, :admit, summary: "TLS configuration is required")}

      true ->
        {:error, Error.new(:invalid_option, :admit, summary: "unknown transport")}
    end
  end

  @spec tls_options(keyword()) :: keyword()
  defp tls_options(account) do
    account
    |> Keyword.get(:tls, [])
    |> Enum.flat_map(fn
      {:trust, :system} -> []
      {:trust, {:cacertfile, path}} when is_binary(path) -> [cacertfile: path]
      {:trust, {:cacerts, certs}} when is_list(certs) -> [cacerts: certs]
      {:client_identity, {:pem_files, cert, key}} -> [certfile: cert, keyfile: key]
      other -> [other]
    end)
  end

  @spec validate_routing(keyword()) :: {:ok, routing()} | {:error, Error.t()}
  defp validate_routing(account) do
    case Keyword.get(account, :routing, :direct) do
      routing when routing in [:direct, :rfc3263] -> {:ok, routing}
      _other -> {:error, Error.new(:invalid_option, :admit, summary: "unknown routing")}
    end
  end

  @spec validate_next_hop(keyword()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()} | nil} | {:error, Error.t()}
  defp validate_next_hop(account) do
    case Keyword.get(account, :next_hop) do
      nil ->
        {:ok, nil}

      {ip, port} when is_tuple(ip) and is_integer(port) and port in 1..65_535 ->
        {:ok, {ip, port}}

      _other ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid next_hop")}
    end
  end

  @spec validate_resolver(keyword(), routing()) ::
          {:ok, Discovery.resolver() | nil} | {:error, Error.t()}
  defp validate_resolver(account, :rfc3263) do
    case Keyword.get(account, :resolver) do
      resolver when is_function(resolver, 2) -> {:ok, resolver}
      nil -> {:ok, DNS.resolver()}
      _other -> {:error, Error.new(:invalid_option, :admit, summary: "invalid resolver")}
    end
  end

  defp validate_resolver(_account, :direct), do: {:ok, nil}

  @spec start_endpoint(map()) :: {:ok, pid()} | {:error, Error.t()}
  defp start_endpoint(config) do
    endpoint_opts =
      [
        transport: config.transport,
        t1: config.t1,
        t2: config.t2,
        t4: config.t4
      ] ++
        (config |> Map.take([:tls, :tls_reference, :tls_listen]) |> Map.to_list()) ++
        [handler: self()]

    case Endpoint.start_link(endpoint_opts) do
      {:ok, endpoint} -> {:ok, endpoint}
      {:error, _reason} -> {:error, Error.new(:unreachable_bind, :admit)}
    end
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), t()) ::
          {:reply, term(), t()} | {:stop, term(), term(), t()}
  def handle_call({:options, _uri, _opts, _owner, _correlation}, _from, %{closing: true} = state) do
    {:reply, {:error, Error.new(:closing, :admit)}, state}
  end

  def handle_call({:options, uri, opts, owner, _correlation}, _from, state) do
    case bind_reference(uri, opts, state) do
      {:ok, opts} -> admit_options(uri, opts, owner, state)
      {:error, error} -> {:reply, {:error, error}, state}
    end
  end

  def handle_call({:call, _uri, _opts, _owner}, _from, %{closing: true} = state) do
    {:reply, {:error, Error.new(:closing, :admit)}, state}
  end

  def handle_call({:call, uri, opts, owner}, _from, state) do
    case admit_call(uri, opts, owner, state) do
      {:ok, call, state} -> {:reply, {:ok, call}, state}
      {:error, %Error{} = error} -> {:reply, {:error, error}, state}
    end
  end

  def handle_call({:register, _opts, _owner}, _from, %{closing: true} = state) do
    {:reply, {:error, Error.new(:closing, :admit)}, state}
  end

  def handle_call({:register, opts, owner}, _from, state) do
    case admit_binding(opts, owner, state) do
      {:ok, binding, state} -> {:reply, {:ok, binding}, state}
      {:error, %Error{} = error} -> {:reply, {:error, error}, state}
    end
  end

  def handle_call(:close, _from, state) do
    stop_endpoint(state.endpoint)
    {:stop, :normal, :ok, %{state | closing: true}}
  end

  @impl true
  @spec handle_info(term(), t()) :: {:noreply, t()}
  def handle_info({:sipper, ref, event}, state) do
    case Map.fetch(state.pending, ref) do
      :error -> {:noreply, state}
      {:ok, pending} -> handle_event(ref, pending, event, state)
    end
  end

  def handle_info({:admit_candidates, probe, uri, opts, owner, candidates}, state) do
    case send_options(uri, candidates, owner, opts, state, probe) do
      {:ok, ref, pending} ->
        {:noreply, %{state | pending: Map.put(state.pending, ref, pending)}}

      {:error, %Error{} = error} ->
        send(owner, {:sipper_options, probe, {:error, error}})
        {:noreply, state}
    end
  end

  def handle_info({:admit_options, probe, uri, opts, owner}, state) do
    case candidates(uri, opts, state) do
      {:ok, candidates} ->
        case send_options(uri, candidates, owner, opts, state, probe) do
          {:ok, ref, pending} ->
            {:noreply, %{state | pending: Map.put(state.pending, ref, pending)}}

          {:error, %Error{} = error} ->
            send(owner, {:sipper_options, probe, {:error, error}})
            {:noreply, state}
        end

      {:error, %Error{} = error} ->
        send(owner, {:sipper_options, probe, {:error, error}})
        {:noreply, state}
    end
  end

  def handle_info({:sipper_request, ref, request}, state) do
    case Map.fetch(state.pending, ref) do
      {:ok, pending} ->
        carry = request_carry_from(request, state, pending.uri)
        {:noreply, update_pending(state, ref, %{pending | carry: carry})}

      :error ->
        {:noreply, state}
    end
  end

  def handle_info({:flow_call_id, ref, call_id}, state) do
    calls =
      case Map.fetch(state.calls, ref) do
        {:ok, call} -> Map.put(state.calls, ref, %{call | call_id: call_id})
        :error -> state.calls
      end

    {:noreply, %{state | calls: calls}}
  end

  def handle_info({:DOWN, _monitor, :process, flow, _reason}, state) do
    calls = state.calls |> Enum.reject(fn {_ref, call} -> call.flow == flow end) |> Map.new()
    {:noreply, %{state | calls: calls}}
  end

  def handle_info({:sipper_server, {:request, request, key}}, state) do
    {:noreply, handle_server_request(request, key, state)}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec handle_event(reference(), map(), term(), t()) :: {:noreply, t()}
  defp handle_event(ref, pending, {:response, response}, state) do
    cond do
      response.status < 200 ->
        {:noreply, update_pending(state, ref, %{pending | seen_response?: true})}

      response.status in 200..299 ->
        emit(pending, {:ok, response.status})
        {:noreply, drop_pending(state, ref)}

      response.status == 503 ->
        retry_or_emit(ref, pending, 503, {:error, sip_error(response, :options)}, state)

      response.status in [401, 407] ->
        emit(pending, {:error, auth_error(response, pending, state)})
        {:noreply, drop_pending(state, ref)}

      true ->
        emit(pending, {:error, sip_error(response, :options)})
        {:noreply, drop_pending(state, ref)}
    end
  end

  defp handle_event(ref, pending, {:timeout, reason}, state) do
    retry_or_emit(
      ref,
      pending,
      reason,
      {:error, Error.new(timer_kind(reason, pending), :options)},
      state
    )
  end

  defp handle_event(ref, pending, {:transport_error, _reason}, state) do
    retry_or_emit(ref, pending, :transport, {:error, Error.new(:transport, :options)}, state)
  end

  defp handle_event(ref, _pending, _other, state) do
    {:noreply, drop_pending(state, ref)}
  end

  @spec retry_or_emit(reference(), map(), term(), {:ok, integer()} | {:error, Error.t()}, t()) ::
          {:noreply, t()}
  defp retry_or_emit(ref, pending, reason, result, state) do
    if Discovery.retry_after_failure?(pending.seen_response?, reason) and pending.candidates != [] do
      retry_options(ref, pending, state)
    else
      state = suppress_failed_candidate(state, pending)
      emit(pending, result)
      {:noreply, drop_pending(state, ref)}
    end
  end

  @spec retry_options(reference(), map(), t()) :: {:noreply, t()}
  defp retry_options(ref, pending, state) do
    opts =
      pending.opts
      |> Keyword.merge(pending.carry)
      |> Keyword.put(:credentials, [])

    state = suppress_failed_candidate(state, pending)

    if System.monotonic_time(:millisecond) >= pending.deadline do
      emit(pending, {:error, Error.new(:timer_f, :options)})
      {:noreply, drop_pending(state, ref)}
    else
      retry_candidate(ref, pending, pending.candidates, opts, state)
    end
  end

  @spec suppress_failed_candidate(t(), map()) :: t()
  defp suppress_failed_candidate(state, pending) do
    case pending.tried do
      [candidate | _rest] ->
        now = System.monotonic_time(:millisecond)

        %{
          state
          | suppressed:
              Retry.suppress(
                state.suppressed,
                {candidate.address, candidate.port},
                now,
                state.suppress_ttl
              )
        }

      [] ->
        state
    end
  end

  @spec retry_candidate(reference(), map(), [map()], keyword(), t()) :: {:noreply, t()}
  defp retry_candidate(ref, pending, [candidate | rest], opts, state) do
    case send_options(pending.uri, [candidate | rest], pending.owner, opts, state, pending.probe) do
      {:ok, new_ref, new_pending} ->
        pending = %{
          new_pending
          | probe: pending.probe,
            candidates: rest,
            tried: [candidate | pending.tried],
            deadline: pending.deadline
        }

        state = state |> drop_pending(ref) |> put_pending(new_ref, pending)
        {:noreply, state}

      {:error, %Error{} = error} ->
        emit(pending, {:error, error})
        {:noreply, drop_pending(state, ref)}
    end
  end

  defp retry_candidate(ref, pending, [], _opts, state) do
    emit(pending, {:error, Error.new(:no_route, :route)})
    {:noreply, drop_pending(state, ref)}
  end

  @spec send_options(binary(), [map()], pid(), keyword(), t(), Probe.t()) ::
          {:ok, reference(), map()} | {:error, Error.t()}
  defp send_options(uri, [candidate | rest], owner, opts, state, probe) do
    credentials = credentials_for(opts, state)

    request_opts =
      [
        destination: {candidate.address, candidate.port},
        from_uri: state.aor,
        to_uri: uri,
        user: state.user,
        credentials: credentials,
        tls_reference: opts[:tls_reference],
        notify_request: true,
        allow_proxy_auth: state.outbound_proxy != nil
      ] ++ carry(opts)

    case Endpoint.request(state.endpoint, "OPTIONS", uri, request_opts) do
      {:ok, ref} ->
        carry = request_carry(state, ref, uri, opts)

        {:ok, ref,
         %{
           probe: probe,
           owner: owner,
           uri: uri,
           opts: opts,
           carry: carry,
           candidates: rest,
           tried: [candidate],
           seen_response?: false,
           had_credentials: credentials != [],
           started_at: System.monotonic_time(:millisecond),
           deadline:
             System.monotonic_time(:millisecond) +
               (opts[:timeout] || 32_000)
         }}

      {:error, {:tls_handshake, _reason}} ->
        {:error, Error.new(:tls_handshake, :route)}

      {:error, {:tls_identity, _reason}} ->
        {:error, Error.new(:tls_identity, :route)}

      {:error, _reason} ->
        {:error, Error.new(:transport, :options, summary: "request rejected")}
    end
  end

  defp send_options(_uri, [], _owner, _opts, _state, _probe) do
    {:error, Error.new(:no_route, :route)}
  end

  @spec credentials_for(keyword(), t()) :: list()
  defp credentials_for(opts, state) do
    case opts[:auth] do
      :none -> []
      _other -> state.credentials
    end
  end

  @spec request_carry_from(Sipper.Message.t(), t(), binary()) :: keyword()
  defp request_carry_from(request, state, uri) do
    {cseq, _method} = Message.cseq(request)

    [
      call_id: Message.call_id(request),
      cseq: cseq,
      from_tag: Message.from_tag(request),
      from_uri: state.aor,
      to_uri: uri,
      credentials: state.credentials
    ]
  end

  @spec request_carry(t(), reference(), binary(), keyword()) :: keyword()
  defp request_carry(state, ref, uri, opts) do
    case Endpoint.request_info(state.endpoint, ref) do
      {:ok, %{request: request}} ->
        {cseq, _method} = Sipper.Message.cseq(request)

        [
          call_id: Sipper.Message.call_id(request),
          cseq: cseq,
          from_tag: Sipper.Message.from_tag(request),
          from_uri: state.aor,
          to_uri: uri,
          credentials: state.credentials
        ]

      _other ->
        carry(opts)
    end
  end

  @spec carry(keyword()) :: keyword()
  defp carry(opts) do
    Keyword.take(opts, [:call_id, :cseq, :from_tag, :from_uri, :to_uri, :credentials])
  end

  @spec bind_reference(binary(), keyword(), t()) :: {:ok, keyword()} | {:error, Error.t()}
  defp bind_reference(uri, opts, %{transport: :tls} = state) do
    service = Identity.reference_service(uri, state.outbound_proxy)

    with false <- Keyword.has_key?(opts, :tls_reference),
         true <- is_binary(service),
         %URI{} = route <- URI.parse(service),
         {:ok, name} <- Identity.dns_name(route.host) do
      {:ok, Keyword.put(opts, :tls_reference, name)}
    else
      true -> {:error, Error.new(:invalid_option, :admit)}
      _other -> {:error, Error.new(:secure_route_required, :admit)}
    end
  end

  defp bind_reference(_uri, opts, _state), do: {:ok, opts}

  @spec admit_options(binary(), keyword(), pid(), t()) ::
          {:reply, {:ok, Probe.t()} | {:error, Error.t()}, t()}
  defp admit_options(uri, opts, owner, %{routing: :direct} = state) do
    case direct_candidates(uri, opts, state) do
      {:ok, candidates} ->
        probe = Probe.new(self(), state.incarnation, make_ref())
        send(self(), {:admit_candidates, probe, uri, opts, owner, candidates})
        {:reply, {:ok, probe}, state}

      {:error, %Error{} = error} ->
        {:reply, {:error, error}, state}
    end
  end

  defp admit_options(uri, opts, owner, state) do
    probe = Probe.new(self(), state.incarnation, make_ref())
    send(self(), {:admit_options, probe, uri, opts, owner})
    {:reply, {:ok, probe}, state}
  end

  @spec candidates(binary(), keyword(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp candidates(uri, opts, state) do
    result =
      case state.routing do
        :direct -> direct_candidates(uri, opts, state)
        :rfc3263 -> discovery_candidates(uri, state)
      end

    apply_suppression(result, state)
  end

  @spec apply_suppression({:ok, [map()]} | {:error, Error.t()}, t()) ::
          {:ok, [map()]} | {:error, Error.t()}
  defp apply_suppression({:ok, candidates}, state) do
    now = System.monotonic_time(:millisecond)
    suppressed = Retry.prune(state.suppressed, now)
    available = Retry.filter(candidates, suppressed, now)

    case available do
      [] -> {:error, Error.new(:targets_exhausted, :route)}
      available -> {:ok, available}
    end
  end

  defp apply_suppression({:error, error}, _state), do: {:error, error}

  @spec direct_candidates(binary(), keyword(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp direct_candidates(uri, opts, state) do
    case opts[:destination] || state.next_hop do
      nil -> direct_from_uri(uri, state)
      {ip, port} -> {:ok, [direct_candidate(state, ip, port)]}
    end
  end

  @spec direct_from_uri(binary(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp direct_from_uri(uri, state) do
    case URI.parse(uri) do
      nil -> {:error, Error.new(:invalid_target, :route)}
      %URI{scheme: "sips"} -> direct_secure(uri, state)
      %URI{} = parsed -> direct_address(parsed, state)
    end
  end

  @spec direct_secure(binary(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp direct_secure(uri, state) do
    if secure_refusal?(true, state.transport == :tls) do
      {:error, Error.new(:secure_route_required, :route)}
    else
      case URI.parse(uri) do
        %URI{} = parsed -> direct_address(parsed, state)
        nil -> {:error, Error.new(:invalid_target, :route)}
      end
    end
  end

  @spec direct_address(URI.t(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp direct_address(%URI{} = parsed, state) do
    case URI.ip(parsed) do
      nil ->
        {:error, Error.new(:no_route, :route)}

      ip ->
        port = parsed.port || default_port(state)
        {:ok, [direct_candidate(state, ip, port)]}
    end
  end

  @spec direct_candidate(t(), :inet.ip_address(), :inet.port_number()) :: map()
  defp direct_candidate(state, ip, port) do
    %{
      transport: state.transport,
      address: ip,
      port: port,
      host: state.tls_reference || format_ip(ip),
      secure?: state.transport == :tls
    }
  end

  @spec default_port(t()) :: :inet.port_number()
  defp default_port(%{transport: :tls}), do: 5061
  defp default_port(_state), do: 5060

  @spec discovery_candidates(binary(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp discovery_candidates(uri, state) do
    case Discovery.resolve(uri, resolver: state.resolver, supported: state.supported) do
      {:ok, candidates} ->
        supported = Enum.filter(candidates, &(&1.transport == state.transport))

        if supported == [] do
          {:error, Error.new(:no_route, :route)}
        else
          {:ok, supported}
        end

      {:error, :nxdomain} ->
        {:error, Error.new(:no_route, :route)}

      {:error, reason} ->
        {:error, Error.new(reason, :route)}
    end
  end

  @spec sip_error(Sipper.Message.t(), Error.stage()) :: Error.t()
  defp sip_error(response, stage) do
    Error.new(:sip_final, stage, status: response.status)
  end

  @spec auth_error(Sipper.Message.t(), map(), t()) :: Error.t()
  defp auth_error(response, pending, state) do
    kind =
      cond do
        response.status == 407 and state.outbound_proxy == nil -> :auth_scope
        pending.had_credentials -> :auth_rejected
        true -> :auth_required
      end

    Error.new(kind, :authenticate, status: response.status)
  end

  @spec timer_kind(atom(), map()) :: Error.kind()
  defp timer_kind(:timer_b, _pending), do: :timer_b
  defp timer_kind(:timer_f, _pending), do: :timer_f
  defp timer_kind(_reason, _pending), do: :timer_f

  @spec emit(map(), {:ok, integer()} | {:error, Error.t()}) :: :ok
  defp emit(pending, result) do
    send(pending.owner, {:sipper_options, pending.probe, result})
    :ok
  end

  @spec update_pending(t(), reference(), map()) :: t()
  defp update_pending(state, ref, pending) do
    %{state | pending: Map.put(state.pending, ref, pending)}
  end

  @spec put_pending(t(), reference(), map()) :: t()
  defp put_pending(state, ref, pending) do
    %{state | pending: Map.put(state.pending, ref, pending)}
  end

  @spec drop_pending(t(), reference()) :: t()
  defp drop_pending(state, ref) do
    %{state | pending: Map.delete(state.pending, ref)}
  end

  @spec stop_endpoint(pid() | nil) :: :ok
  defp stop_endpoint(nil), do: :ok

  defp stop_endpoint(endpoint) do
    if Process.alive?(endpoint), do: GenServer.stop(endpoint)
    :ok
  catch
    :exit, _reason -> :ok
  end

  @spec admit_call(binary(), keyword(), pid(), t()) :: {:ok, Call.t(), t()} | {:error, Error.t()}
  defp admit_call(uri, opts, owner, state) do
    offer = opts[:offer]

    cond do
      offer == :delayed ->
        {:error, Error.new(:unsupported, :admit, summary: "delayed offer is not enabled")}

      not is_binary(offer) or offer == "" ->
        {:error, Error.new(:missing_offer, :admit)}

      true ->
        admit_offer_call(uri, opts, owner, state)
    end
  end

  @spec admit_offer_call(binary(), keyword(), pid(), t()) ::
          {:ok, Call.t(), t()} | {:error, Error.t()}
  defp admit_offer_call(uri, opts, owner, state) do
    case candidates(uri, opts, state) do
      {:ok, candidates} -> start_call(uri, opts, owner, candidates, state)
      {:error, error} -> {:error, error}
    end
  end

  @spec start_call(binary(), keyword(), pid(), [map()], t()) ::
          {:ok, Call.t(), t()} | {:error, Error.t()}
  defp start_call(uri, opts, owner, candidates, state) do
    call = %Call{
      account: self(),
      incarnation: state.incarnation,
      ref: make_ref(),
      account_aor: state.aor
    }

    config = call_config(state, call, owner, uri, opts, candidates)

    case CallFlow.start(config) do
      {:ok, flow} ->
        admit_call_flow(call, flow, owner, state)

      {:error, _reason} ->
        {:error, Error.new(:protocol, :admit, summary: "operation admission failed")}
    end
  end

  @spec call_config(t(), Call.t(), pid(), binary(), keyword(), [map()]) :: map()
  defp call_config(state, call, owner, uri, opts, candidates) do
    %{
      endpoint: state.endpoint,
      call: call,
      owner: owner,
      uri: uri,
      offer: {opts[:content_type] || "application/sdp", opts[:offer]},
      opts:
        opts
        |> Keyword.put_new(:credentials, state.credentials)
        |> Keyword.put_new(:from_uri, state.aor)
        |> Keyword.put_new(:user, state.user)
        |> Keyword.put_new(:contact, local_contact(state)),
      candidates: candidates,
      reliable: opts[:reliable] || :disabled,
      session_timer: opts[:session_timer] || state.session_timer,
      tls_reference: state.tls_reference,
      account: self()
    }
  end

  @spec admit_call_flow(Call.t(), pid(), pid(), t()) :: {:ok, Call.t(), t()}
  defp admit_call_flow(call, flow, owner, state) do
    call = %{call | flow: flow}
    monitor = Process.monitor(flow)
    record = %{flow: flow, owner: owner, call: call, call_id: nil, monitor: monitor}
    {:ok, call, %{state | calls: Map.put(state.calls, call.ref, record)}}
  end

  @spec handle_server_request(Message.t(), term(), t()) :: t()
  defp handle_server_request(%Message{method: "ACK"}, _key, state), do: state

  defp handle_server_request(%Message{method: "NOTIFY"} = request, key, state) do
    respond(state, key, Message.response(request, 200, "OK"))

    case find_call(state, request) do
      nil -> state
      record -> send(record.flow, {:notify, request}) && state
    end
  end

  defp handle_server_request(%Message{method: "BYE"} = request, key, state) do
    respond(state, key, Message.response(request, 200, "OK"))

    case find_call(state, request) do
      nil ->
        state

      record ->
        send(record.flow, {:remote_bye, request})
        state
    end
  end

  defp handle_server_request(%Message{method: "OPTIONS"} = request, key, state) do
    respond(
      state,
      key,
      Message.response(request, 200, "OK", [
        {"Allow", "OPTIONS, INVITE, BYE, UPDATE, PRACK, REFER, NOTIFY"}
      ])
    )

    state
  end

  defp handle_server_request(%Message{method: "INVITE"} = request, key, state) do
    respond(
      state,
      key,
      Message.response(request, 405, "Method Not Allowed", [{"Allow", "OPTIONS"}])
    )

    state
  end

  defp handle_server_request(request, key, state) do
    respond(state, key, Message.response(request, 501, "Not Implemented"))
    state
  end

  @spec respond(t(), term(), Message.t()) :: :ok
  defp respond(state, key, response) do
    _ = Endpoint.respond(state.endpoint, key, response)
    :ok
  end

  @spec find_call(t(), Message.t()) :: map() | nil
  defp find_call(state, request) do
    call_id = Message.call_id(request)

    Enum.find_value(state.calls, fn {_ref, record} ->
      if record.call_id == call_id, do: record
    end)
  end

  @spec admit_binding(keyword(), pid(), t()) :: {:ok, Binding.t(), t()} | {:error, Error.t()}
  defp admit_binding(opts, owner, state) do
    outbound = opts[:outbound] || state.outbound

    with :ok <- validate_outbound(outbound) do
      binding = Binding.new(self(), state.incarnation, make_ref(), nil)

      config = %{
        endpoint: state.endpoint,
        binding: binding,
        owner: owner,
        aor: state.aor,
        registrar: opts[:registrar] || state.registrar,
        user: state.user,
        credentials: opts[:credentials] || state.credentials,
        outbound: outbound,
        expires: opts[:expires] || 60,
        refresh: opts[:refresh] || :manual,
        tls_reference: state.tls_reference
      }

      case BindingFlow.start(config) do
        {:ok, flow} ->
          monitor = Process.monitor(flow)
          binding = %{binding | flow: flow}

          record = %{flow: flow, owner: owner, binding: binding, monitor: monitor}
          {:ok, binding, %{state | bindings: Map.put(state.bindings, binding.ref, record)}}

        {:error, _reason} ->
          {:error, Error.new(:protocol, :admit, summary: "operation admission failed")}
      end
    end
  end

  @spec validate_outbound(map() | nil) :: :ok | {:error, Error.t()}
  defp validate_outbound(nil), do: :ok

  defp validate_outbound(outbound) when is_list(outbound) do
    instance = outbound[:instance]
    flows = outbound[:flows] || []

    cond do
      not Outbound.valid_instance_id?(instance) ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid outbound instance")}

      not Enum.all?(flows, fn {id, uri} -> Outbound.valid_reg_id?(id) and is_binary(uri) end) ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid outbound flow")}

      true ->
        :ok
    end
  end

  @spec local_contact(t()) :: binary()
  defp local_contact(state) do
    ip = state.endpoint |> Endpoint.local_ip() |> format_ip()
    port = Endpoint.local_port(state.endpoint)
    "sip:#{state.user}@#{ip}:#{port}"
  end

  @spec format_ip(:inet.ip_address()) :: binary()
  defp format_ip(ip), do: ip |> :inet.ntoa() |> to_string()
end
