defmodule Sipper.BindingFlow do
  @moduledoc false
  # One managed registration binding. Owns REGISTER refreshes and the flow set.

  use GenServer
  use Sipper.Status

  alias Sipper.{Binding, BindingGrant, Endpoint, Error, Message, Outbound, RegistrationPolicy}

  @typep socket_address :: {:inet.ip_address(), :inet.port_number()}
  @type lookup :: (integer() -> {:ok, socket_address()} | {:error, Error.t()})
  @type route :: socket_address() | lookup()
  @type flow :: %{
          id: pos_integer(),
          endpoint: pid(),
          contact: binary(),
          uri: binary(),
          destination: route(),
          call_id: binary(),
          cseq: non_neg_integer(),
          state: :new | :registered | :failed | :unsupported,
          physical: reference(),
          physical_guard: reference(),
          failure: Error.t() | nil,
          gruu: Sipper.Gruu.t() | nil,
          path: [binary()],
          service_routes: [binary()],
          expires_at: integer() | nil,
          grant: non_neg_integer() | nil,
          generation: reference(),
          expiry_timer: reference() | nil,
          renew_timer: reference() | nil,
          socket: Sipper.StreamProbe.socket() | nil,
          interval: pos_integer() | nil,
          retry_remaining: non_neg_integer(),
          retry_due?: boolean(),
          minimum_retry: {pos_integer(), 1..2, non_neg_integer()} | nil,
          replace?: boolean(),
          recovered?: boolean(),
          route_guard: reference() | nil,
          contacts: MapSet.t(binary()),
          recovery: reference() | nil,
          failures: non_neg_integer()
        }

  @type t :: %__MODULE__{
          endpoint: pid(),
          binding: Binding.t(),
          channel: reference(),
          stop_ref: reference(),
          identities: :ets.tid() | nil,
          retiring: boolean(),
          possible: MapSet.t(pos_integer()),
          removal_error: Error.t() | nil,
          account_monitor: reference(),
          endpoint_monitor: reference(),
          aor: binary(),
          registrar: binary(),
          destinations: %{pos_integer() => route()},
          local_contact: binary(),
          user: binary(),
          credentials: [Sipper.Credential.t()] | nil,
          credential_holder: pid() | nil,
          auth: :none | :account,
          proxy_configured: boolean(),
          auth_profile: Sipper.Auth.managed_profile(),
          outbound: keyword() | nil,
          transport: Sipper.Account.transport(),
          edge_endpoints: %{pos_integer() => {pid(), binary()}},
          cleaned: boolean(),
          fallback_route:
            {%{pos_integer() => {:inet.ip_address(), :inet.port_number()}}, binary() | nil} | nil,
          expires: pos_integer(),
          timers: %{
            refresh: :manual | :auto,
            percent: 1..99,
            keepalive: {:crlf, pos_integer()} | nil
          },
          generation: non_neg_integer(),
          flows: [flow()],
          pending: %{reference() => map()},
          tls_reference: binary() | nil
        }

  defstruct endpoint: nil,
            binding: nil,
            channel: nil,
            stop_ref: nil,
            identities: nil,
            retiring: false,
            possible: MapSet.new(),
            removal_error: nil,
            account_monitor: nil,
            endpoint_monitor: nil,
            aor: nil,
            registrar: nil,
            destinations: %{},
            local_contact: nil,
            user: nil,
            credentials: nil,
            credential_holder: nil,
            auth: :account,
            proxy_configured: false,
            auth_profile: :standard,
            outbound: nil,
            transport: :udp,
            edge_endpoints: %{},
            cleaned: false,
            fallback_route: nil,
            expires: 60,
            timers: %{refresh: :manual, percent: 50, keepalive: nil},
            generation: 0,
            flows: [],
            pending: %{},
            tls_reference: nil

  @spec start(map()) :: GenServer.on_start()
  def start(config), do: GenServer.start(__MODULE__, config)

  @spec command(pid(), reference(), :refresh | :unregister | :retire) :: :ok
  def command(flow, channel, command), do: GenServer.cast(flow, {channel, command})

  @impl true
  @spec format_status(map()) :: map()
  def format_status(status), do: Sipper.Status.redact(status)

  @impl true
  @spec init(map()) :: {:ok, t(), {:continue, :start}}
  def init(config) do
    state =
      struct(
        __MODULE__,
        config
        |> Map.put(
          :identities,
          if(config.outbound || config.transport == :tls, do: :ets.new(:identities, [:protected]))
        )
        |> Map.put(:account_monitor, Process.monitor(config.binding.account))
        |> Map.put(:endpoint_monitor, Process.monitor(config.endpoint))
      )

    {:ok, state, {:continue, :start}}
  end

  @impl true
  @spec handle_continue(:start, t()) :: {:noreply, t()}
  def handle_continue(:start, state) do
    state = %{state | binding: %{state.binding | flow: self()}, flows: build_flows(state)}
    {:noreply, register_all(state)}
  end

  @impl true
  @spec handle_cast(term(), t()) :: {:noreply, t()} | {:stop, :normal, t()}
  def handle_cast({channel, :retire}, %{channel: channel} = state), do: {:stop, :normal, state}

  def handle_cast({channel, :unregister}, %{channel: channel, retiring: false} = state) do
    pending =
      Map.reject(state.pending, fn {ref, request} ->
        withdrawn =
          request.expires > 0 and :atomics.compare_exchange(request.gate, 1, 0, 2) == :ok

        if withdrawn, do: cancel_submission(request, ref)
        withdrawn
      end)

    if state.identities, do: :ets.delete_all_objects(state.identities)
    flows = Enum.map(state.flows, &%{&1 | gruu: nil})
    {:noreply, maybe_remove(%{state | retiring: true, pending: pending, flows: flows})}
  end

  def handle_cast({channel, :refresh}, %{channel: channel} = state) do
    state =
      case state.flows do
        [flow | _rest] -> refresh_flow(state, flow)
        [] -> state
      end

    {:noreply, state}
  end

  def handle_cast(_, state), do: {:noreply, state}

  @spec cancel_submission(map(), reference()) :: :ok
  defp cancel_submission(%{lookup: pid, lookup_monitor: monitor}, _) do
    Process.demonitor(monitor, [:flush])
    Process.exit(pid, :kill)
    :ok
  end

  defp cancel_submission(request, ref), do: Endpoint.abort_async(request.endpoint, ref)

  @impl true
  @spec handle_info(term(), t()) :: {:noreply, t()} | {:stop, :normal, t()}
  def handle_info({:DOWN, ref, :process, _, _}, %{account_monitor: ref} = state),
    do: {:stop, :normal, state}

  def handle_info({:DOWN, ref, :process, _, _}, %{endpoint_monitor: ref} = state) do
    if stopped?(state),
      do: emit(state, {:ended, {:removal_unconfirmed, Error.new(:transport, :remove)}}),
      else: emit(state, {:ended, {:failed, Error.new(:transport, :register)}})

    {:stop, :normal, state}
  end

  def handle_info({:DOWN, monitor, :process, _, _}, state) do
    case Enum.find(state.pending, fn {_, p} -> p[:lookup_monitor] == monitor end) do
      nil ->
        {:noreply, state}

      {ref, _} ->
        handle_info(
          {:sipper, ref, {:resolved, {:error, Error.new(:dns_unavailable, :route)}}},
          state
        )
    end
  end

  def handle_info({:sipper, ref, event}, state) do
    state = expire_due(state)

    case Map.fetch(state.pending, ref) do
      :error -> {:noreply, state}
      {:ok, pending} -> {:noreply, handle_event(ref, pending, event, state)}
    end
  end

  def handle_info({:timeout, timer, {:lease, kind, id, generation}}, state) do
    state = expire_due(state)
    flow = Enum.find(state.flows, &(&1.id == id))
    {:noreply, lease_timer(state, flow, kind, generation, timer)}
  end

  def handle_info({:probe, endpoint, id, token, result}, state) do
    state = expire_due(state)
    flow = Enum.find(state.flows, &(&1.id == id and &1.endpoint == endpoint))
    {:noreply, probe_result(state, flow, token, result)}
  end

  def handle_info({:timeout, timer, {:recover, id, token}}, state) do
    state = expire_due(state)
    flow = Enum.find(state.flows, &(&1.id == id))

    case flow do
      %{physical: ^token, recovery: ^timer} when is_reference(timer) ->
        {:noreply, recover(state, flow)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec probe_result(t(), flow() | nil, reference(), :ok | :failed) :: t()
  # A failed refresh leaves the previous grant live. A pong must not reset
  # its retry backoff, but transport loss still invalidates that grant.
  defp probe_result(state, flow, token, result)
       when flow.state == :registered or
              (is_nil(state.outbound) and not is_nil(flow.grant) and result == :failed) do
    if Outbound.live_probe?(flow.physical, token, not stopped?(state)) do
      case result do
        :ok -> %{state | flows: replace_flow(state.flows, %{flow | failures: 0})}
        :failed -> lose_flow(state, flow)
      end
    else
      state
    end
  end

  defp probe_result(state, _, _, _), do: state

  @spec recover(t(), flow()) :: t()
  defp recover(state, %{retry_remaining: delay} = flow) when delay > 0 do
    %{state | flows: replace_flow(state.flows, arm_retry(flow, delay))}
  end

  defp recover(state, flow) do
    withdrawing =
      Enum.any?(state.pending, fn {_, p} -> p.flow_id == flow.id and p[:withdrawn] == true end)

    case Outbound.recovery_action(stopped?(state), withdrawing) do
      :stop ->
        state

      :wait ->
        %{state | flows: replace_flow(state.flows, %{flow | retry_due?: true})}

      :retry ->
        flow =
          if flow.state == :registered do
            %{flow | recovery: nil}
          else
            %{
              flow
              | physical: make_ref(),
                physical_guard: :atomics.new(2, []),
                recovery: nil,
                retry_due?: false,
                recovered?: true,
                state: :new,
                failure: nil
            }
          end

        refresh_flow(%{state | flows: replace_flow(state.flows, flow)}, flow)
    end
  end

  @spec lose_flow(t(), flow()) :: t()
  # Direct registrations have no Outbound flow set to recover. Withdraw
  # admission immediately and let the owner decide whether to register again.
  defp lose_flow(%{outbound: nil} = state, flow) do
    error = Error.new(:flow_failed, :register)
    :atomics.put(state.stop_ref, 1, 1)
    :ets.delete_all_objects(state.identities)
    state = withdraw_refresh(state, flow)
    emit(state, {:lost, error})
    emit(state, {:ended, {:failed, error}})
  end

  defp lose_flow(state, flow), do: outage(state, flow, Error.new(:flow_failed, :register))

  @spec outage(t(), flow(), Error.t()) :: t()
  defp outage(state, flow, error) do
    :atomics.put(flow.physical_guard, 1, 1)
    if flow.route_guard, do: :atomics.put(flow.route_guard, 1, 1)
    if flow.expiry_timer, do: Process.cancel_timer(flow.expiry_timer)
    if flow.renew_timer, do: Process.cancel_timer(flow.renew_timer)
    Endpoint.stop_probe(flow.endpoint, flow.physical)
    active = flow.state == :registered
    last = not Enum.any?(state.flows, &(&1.id != flow.id and &1.state == :registered))
    state = withdraw_refresh(state, flow)
    possible = if active, do: MapSet.put(state.possible, flow.id), else: state.possible
    flow = schedule_recovery(flow, last, error)

    flow = %{
      flow
      | state: :failed,
        replace?: true,
        failure: error,
        grant: nil,
        generation: make_ref(),
        expires_at: nil,
        gruu: nil,
        path: [],
        service_routes: [],
        expiry_timer: nil,
        renew_timer: nil
    }

    state = %{state | flows: replace_flow(state.flows, flow), possible: possible}
    state = flow_event(state, flow, {:down, error})
    if active and last, do: emit(state, {:lost, error}), else: state
  end

  @spec withdraw_refresh(t(), flow()) :: t()
  defp withdraw_refresh(state, flow) do
    Enum.reduce(state.pending, state, fn {ref, p}, acc ->
      if p.flow_id == flow.id and p.expires > 0 do
        :atomics.compare_exchange(p.gate, 1, 0, 2)
        GenServer.cast(flow.endpoint, {:withdraw_register, ref, self()})
        put_in(acc.pending[ref][:withdrawn], true)
      else
        acc
      end
    end)
  end

  @spec arm_retry(flow(), non_neg_integer()) :: flow()
  defp arm_retry(flow, delay) do
    chunk = Outbound.timer_chunk(delay)
    timer = :erlang.start_timer(chunk, self(), {:recover, flow.id, flow.physical})
    %{flow | recovery: timer, retry_due?: false, retry_remaining: delay - chunk}
  end

  @spec schedule_recovery(flow(), boolean(), Error.t()) :: flow()
  defp schedule_recovery(%{recovery: timer} = flow, _, _) when is_reference(timer), do: flow

  defp schedule_recovery(flow, last, error) do
    failures = flow.failures + 1
    jitter = Outbound.recovery_delay(last, min(failures, 30), &Sipper.UdpProbe.draw/1)
    delay = Outbound.retry_delay(jitter, (error.retry_after || 0) * 1000)
    arm_retry(%{flow | failures: failures}, delay)
  end

  @spec start_probe(t(), flow()) :: :ok
  defp start_probe(%{outbound: nil, timers: %{keepalive: nil}}, _), do: :ok

  defp start_probe(state, flow) do
    spec = %{
      owner: self(),
      guard: state.stop_ref,
      generation: flow.physical,
      physical_guard: flow.physical_guard,
      id: flow.id,
      peer: flow.destination,
      interval: state.timers.keepalive || flow.interval,
      expires: flow.expires_at
    }

    if state.transport == :udp,
      do: Endpoint.monitor_udp(flow.endpoint, spec),
      else: Endpoint.monitor_stream(flow.endpoint, flow.socket, spec)
  end

  @spec lease_timer(t(), flow() | nil, atom(), reference(), reference()) :: t()
  defp lease_timer(state, %{renew_timer: timer} = flow, :renew, generation, timer) do
    current = flow.generation == generation and not stopped?(state)
    busy = Enum.any?(state.pending, fn {_, p} -> p.flow_id == flow.id end)
    live = is_integer(flow.expires_at) and RegistrationPolicy.live?(now(), flow.expires_at)

    if RegistrationPolicy.renew?(current, live, busy) do
      flow = %{flow | renew_timer: nil}
      refresh_flow(%{state | flows: replace_flow(state.flows, flow)}, flow)
    else
      state
    end
  end

  defp lease_timer(state, _, _, _, _), do: state

  @spec expire_due(t()) :: t()
  defp expire_due(%{outbound: nil, flows: [%{expires_at: deadline} = flow]} = state)
       when is_integer(deadline) do
    if stopped?(state) or RegistrationPolicy.live?(now(), deadline) do
      state
    else
      cleanup =
        RegistrationPolicy.cleanup?(
          map_size(state.pending) > 0,
          MapSet.member?(state.possible, flow.id)
        )

      expire_grant(state, flow, cleanup)
    end
  end

  defp expire_due(%{outbound: policy} = state) when policy != nil do
    if stopped?(state) do
      state
    else
      Enum.reduce(state.flows, state, &expire_edge/2)
    end
  end

  defp expire_due(state), do: state

  @spec expire_edge(flow(), t()) :: t()
  defp expire_edge(%{state: :registered} = flow, state) do
    if RegistrationPolicy.live?(now(), flow.expires_at), do: state, else: lose_flow(state, flow)
  end

  defp expire_edge(_, state), do: state

  @spec expire_grant(t(), flow(), boolean()) :: t()
  defp expire_grant(state, flow, pending) do
    :atomics.put(state.stop_ref, 1, 1)
    flow = %{flow | grant: nil, expires_at: nil, generation: make_ref()}
    emit(%{state | flows: replace_flow(state.flows, flow)}, {:expired, pending})
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)

  @spec stopped?(t()) :: boolean()
  defp stopped?(state), do: :atomics.get(state.stop_ref, 1) == 1

  @spec maybe_remove(t()) :: t()
  defp maybe_remove(state) do
    targets =
      Enum.filter(state.flows, &(&1.grant != nil or MapSet.member?(state.possible, &1.id)))

    case RegistrationPolicy.retirement(map_size(state.pending) > 0, targets != []) do
      :wait ->
        state

      :cancel when state.removal_error != nil or state.cleaned ->
        finish_removal(state, nil)

      :cancel ->
        emit(state, {:ended, :cancelled})

      :remove ->
        targets |> Enum.reduce(state, &remove_flow/2) |> finish_removal(nil)
    end
  end

  @spec remove_flow(flow(), t()) :: t()
  defp remove_flow(flow, state) do
    case send_register(state, flow, 0) do
      {:ok, next, _} -> next
      {:error, _, next} -> %{next | removal_error: Error.new(:transport, :remove)}
    end
  end

  @spec finish_removal(t(), Error.t() | nil) :: t()
  defp finish_removal(state, error) do
    state = %{state | removal_error: state.removal_error || error}

    cond do
      map_size(state.pending) > 0 ->
        state

      state.removal_error != nil ->
        emit(state, {:ended, {:removal_unconfirmed, state.removal_error}})

      true ->
        emit(state, {:ended, :removed})
    end
  end

  @spec consume_pending(t(), map(), boolean()) :: t()
  defp consume_pending(state, pending, possible) do
    state =
      if possible,
        do: %{state | possible: MapSet.put(state.possible, pending.flow_id)},
        else: state

    if state.retiring, do: maybe_remove(state), else: state
  end

  @spec build_flows(t()) :: [flow()]
  defp build_flows(state) do
    configured = (state.outbound && state.outbound[:flows]) || []

    configured
    |> Enum.map(fn {id, uri} ->
      {pid, contact} = Map.get(state.edge_endpoints, id, {state.endpoint, state.local_contact})

      %{
        endpoint: pid,
        contact: contact <> ";ob",
        id: id,
        uri: uri,
        destination: Map.fetch!(state.destinations, id),
        call_id: "#{unique_id()}@#{host(state.aor)}",
        expiry_timer: nil,
        renew_timer: nil,
        cseq: 0,
        state: :new,
        physical: make_ref(),
        physical_guard: :atomics.new(2, []),
        failure: nil,
        gruu: nil,
        path: [],
        service_routes: [],
        expires_at: nil,
        grant: nil,
        generation: make_ref(),
        socket: nil,
        interval: nil,
        retry_remaining: 0,
        minimum_retry: nil,
        retry_due?: false,
        replace?: false,
        recovered?: false,
        route_guard: nil,
        contacts: MapSet.new(),
        recovery: nil,
        failures: 0
      }
    end)
    |> case do
      [] ->
        [
          %{
            id: 1,
            endpoint: state.endpoint,
            contact: state.local_contact,
            uri: state.registrar,
            destination: Map.fetch!(state.destinations, 1),
            call_id: "#{unique_id()}@#{host(state.aor)}",
            expiry_timer: nil,
            renew_timer: nil,
            cseq: 0,
            state: :new,
            physical: make_ref(),
            physical_guard: :atomics.new(2, []),
            failure: nil,
            gruu: nil,
            path: [],
            service_routes: [],
            expires_at: nil,
            grant: nil,
            generation: make_ref(),
            socket: nil,
            interval: nil,
            retry_remaining: 0,
            minimum_retry: nil,
            retry_due?: false,
            replace?: false,
            recovered?: false,
            route_guard: nil,
            contacts: MapSet.new(),
            recovery: nil,
            failures: 0
          }
        ]

      flows ->
        flows
    end
  end

  @spec register_all(t()) :: t()
  defp register_all(%{flows: []} = state) do
    emit(state, {:ended, {:failed, Error.new(:no_route, :register)}})
    state
  end

  defp register_all(state) do
    Enum.reduce(state.flows, state, fn flow, state ->
      case send_register(state, flow, state.expires) do
        {:ok, state, _ref} -> state
        {:error, error, state} -> mark_failed(state, flow, error)
      end
    end)
  end

  @spec refresh_flow(t(), flow()) :: t()
  defp refresh_flow(state, flow) do
    state = expire_due(state)

    if stopped?(state) do
      state
    else
      {expires, retries, attempts} = flow.minimum_retry || {state.expires, 0, 0}
      flow = %{flow | minimum_retry: nil}
      state = %{state | flows: replace_flow(state.flows, flow)}

      case send_register(state, flow, expires, {retries, attempts}) do
        {:ok, state, _ref} -> state
        {:error, error, state} -> mark_failed(state, flow, error)
      end
    end
  end

  @spec send_register(t(), flow(), non_neg_integer(), {0..2, non_neg_integer()}) ::
          {:ok, t(), reference()} | {:error, Error.t(), t()}
  defp send_register(state, flow, expires, {retries, attempts} \\ {0, 0}) do
    submit_register(state, flow, expires, retries, attempts, flow.contact, false)
  end

  @spec submit_register(
          t(),
          flow(),
          non_neg_integer(),
          0..2,
          non_neg_integer(),
          binary(),
          boolean()
        ) :: {:ok, t(), reference()} | {:error, Error.t(), t()}
  defp submit_register(state, flow, expires, retries, attempts, contact, bare) do
    aor = BindingGrant.address(state.aor)
    gate = :atomics.new(1, [])
    stop = if expires > 0, do: state.stop_ref
    identity = if state.outbound, do: {state.outbound[:instance], flow.id}
    headers = supported_headers(state) ++ [{"Expires", Integer.to_string(expires)}]

    opts =
      [
        replace_udp: flow.replace?,
        destination: flow.destination,
        from_uri: aor,
        to_uri: aor,
        call_id: flow.call_id,
        cseq: flow.cseq + 1,
        notify_request: true,
        registration_guard: state.stop_ref,
        registration_stream_guard: if(state.timers.keepalive, do: flow.physical_guard),
        registration_gate: gate,
        stop_ref: stop,
        accept_ref: stop,
        user: state.user,
        credentials: state.credentials,
        credential_holder: state.credential_holder,
        auth_profile: state.auth_profile,
        auth_progress: {attempts, %{}},
        expires: expires,
        contact: contact,
        outbound_identity: unless(bare, do: identity),
        registration_edge: if(identity, do: flow.id),
        headers: headers,
        tls_reference: registration_reference(state, flow)
      ]

    pending = %{
      flow_id: flow.id,
      endpoint: flow.endpoint,
      expires: expires,
      contact: contact,
      identity: identity,
      gate: gate,
      sent_at: nil,
      attempts: attempts,
      retries: retries
    }

    lookup = Map.fetch!(state.destinations, flow.id)
    fresh = is_function(flow.destination, 1) or flow.replace?

    if Outbound.lookup_required?(is_function(lookup, 1), fresh) do
      start_lookup(state, pending, opts, lookup)
    else
      submit_pending(state, pending, opts)
    end
  catch
    :exit, _ -> {:error, Error.new(:transport, :register), state}
  end

  @spec submit_pending(t(), map(), keyword()) :: {:ok, t(), reference()}
  defp submit_pending(state, pending, opts) do
    {:ok, ref} = Endpoint.submit_register(pending.endpoint, state.registrar, opts)
    {:ok, put_in(state.pending[ref], pending), ref}
  end

  @spec start_lookup(t(), map(), keyword(), lookup()) :: {:ok, t(), reference()}
  defp start_lookup(state, pending, opts, lookup) do
    ref = make_ref()
    parent = self()
    deadline = min(now() + 5000, :atomics.get(state.stop_ref, 2))

    {pid, monitor} =
      spawn_monitor(fn ->
        send(parent, {:sipper, ref, {:resolved, resolve(lookup, deadline)}})
      end)

    entry =
      Map.merge(pending, %{lookup: pid, lookup_monitor: monitor, opts: opts, deadline: deadline})

    {:ok, put_in(state.pending[ref], entry), ref}
  end

  @spec resolve(lookup(), integer()) :: {:ok, socket_address()} | {:error, Error.t()}
  defp resolve(lookup, deadline) do
    lookup.(deadline)
  catch
    _, _ -> {:error, Error.new(:dns_unavailable, :route)}
  end

  @spec registration_reference(t(), flow()) :: binary() | nil
  defp registration_reference(%{outbound: nil} = state, _), do: state.tls_reference
  defp registration_reference(%{tls_reference: nil}, _), do: nil

  defp registration_reference(_, flow) do
    {:ok, name} = Sipper.Credential.normalize_host(Sipper.URI.parse(flow.uri).host)
    name
  end

  @spec supported_headers(t()) :: [{binary(), binary()}]
  defp supported_headers(%{outbound: nil}), do: []
  defp supported_headers(_state), do: [{"Supported", "path, outbound"}, {"Supported", "gruu"}]

  @spec handle_event(reference(), map(), term(), t()) :: t()
  defp handle_event(ref, %{lookup: _} = pending, {:resolved, result}, state) do
    Process.demonitor(pending.lookup_monitor, [:flush])
    state = drop_pending(state, ref)
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    cond do
      pending.expires > 0 and stopped?(state) ->
        consume_pending(state, pending, false)

      now() >= pending.deadline ->
        lookup_error(state, flow, pending, Error.new(:dns_unavailable, :route))

      true ->
        finish_lookup(state, flow, pending, result)
    end
  end

  defp handle_event(ref, _pending, {:register_attempts, attempts}, state),
    do: put_in(state.pending[ref].attempts, attempts)

  defp handle_event(ref, pending, {:register_stream, socket}, state) do
    state = put_in(state.pending[ref][:socket], socket)
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    if pending[:withdrawn],
      do: state,
      else: %{state | flows: replace_flow(state.flows, %{flow | replace?: false})}
  end

  defp handle_event(ref, pending, {:register_sent, seq, sent}, state) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
    state = put_in(state.pending[ref].sent_at, sent)

    contacts =
      if pending.expires > 0 and pending.identity != nil,
        do: MapSet.put(flow.contacts, pending.contact),
        else: flow.contacts

    %{state | flows: replace_flow(state.flows, %{flow | cseq: seq, contacts: contacts})}
  end

  defp handle_event(ref, pending, {:edge_contact, contact}, state) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
    state = put_in(state.pending[ref].contact, contact)

    %{
      state
      | flows:
          replace_flow(state.flows, %{
            flow
            | contact: contact,
              replace?: flow.replace? and pending[:withdrawn] == true
          })
    }
  end

  # Preserve earlier endpoint sends and Retry-After before its ordered abort
  # acknowledgement, without allowing a fenced 2xx to reactivate the flow.
  defp handle_event(ref, %{withdrawn: true} = pending, :withdrawn, state) do
    state = drop_pending(state, ref)
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    cond do
      state.retiring ->
        maybe_remove(state)

      stopped?(state) ->
        state

      pending[:terminal] != nil ->
        {phase, error} = pending.terminal
        cleanup_edge(state, flow, phase, error)

      flow.retry_due? ->
        recover(state, flow)

      true ->
        state
    end
  end

  defp handle_event(
         _,
         %{withdrawn: true} = pending,
         {:response, %{status: 503} = response},
         state
       ) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
    seconds = Sipper.Retry.delay_seconds(Message.get_all(response, "Retry-After")) || 0
    left = Process.read_timer(flow.recovery) || 0

    if seconds * 1000 > left + flow.retry_remaining do
      Process.cancel_timer(flow.recovery)
      %{state | flows: replace_flow(state.flows, arm_retry(flow, seconds * 1000))}
    else
      state
    end
  end

  defp handle_event(
         ref,
         %{withdrawn: true} = pending,
         {:response, %{status: status} = response},
         state
       )
       when status >= 200 do
    case Outbound.withdrawn(status, Outbound.negotiated?(response)) do
      :recover ->
        case BindingGrant.resolve(
               response,
               state.aor,
               pending.contact,
               pending.expires,
               pending.identity
             ) do
          {:grant, _} ->
            state

          error when error in [:protocol, :invalid_expiry, :binding_missing] ->
            put_in(state.pending[ref][:terminal], {:failed, Error.new(error, :register)})
        end

      :minimum ->
        withdrawn_minimum(state, ref, pending, response)

      :reject ->
        put_in(
          state.pending[ref][:terminal],
          {:failed, Error.new(:sip_final, :register, status: status)}
        )

      :unsupported ->
        put_in(state.pending[ref][:terminal], withdrawn_grant(state, pending, response))
    end
  end

  defp handle_event(_, %{withdrawn: true}, _, state), do: state

  defp handle_event(ref, %{cleanup: true} = pending, event, state) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    case event do
      {:response, %{status: status}} when status < 200 ->
        state

      {:response, %{status: status} = response} when status < 300 ->
        settle_removal(drop_pending(state, ref), flow, pending, response)

      _ ->
        finish_cleanup(drop_pending(state, ref), flow, Error.new(:flow_failed, :remove))
    end
  end

  defp handle_event(ref, pending, {:response, response}, state) do
    if RegistrationPolicy.provisional?(response.status) do
      state
    else
      final_response(drop_pending(state, ref), pending, response)
    end
  end

  defp handle_event(ref, pending, {kind, status}, state)
       when kind in [:auth_rejected, :auth_exhausted] do
    challenge_failed(
      drop_pending(state, ref),
      pending,
      Error.new(kind, :authenticate, status: status)
    )
  end

  defp handle_event(ref, pending, :auth_unavailable, state),
    do:
      challenge_failed(
        drop_pending(state, ref),
        pending,
        Error.new(:auth_unavailable, :authenticate)
      )

  defp handle_event(ref, pending, {:timeout, _}, state),
    do: failed_request(drop_pending(state, ref), pending, :timer_f)

  defp handle_event(ref, pending, {:tls_error, kind}, state),
    do: failed_request(drop_pending(state, ref), pending, kind)

  defp handle_event(ref, pending, {:transport_error, reason}, state),
    do:
      failed_request(
        drop_pending(state, ref),
        pending,
        Sipper.SecureRoute.failure(reason, :transport)
      )

  defp handle_event(ref, pending, _, state),
    do: failed_request(drop_pending(state, ref), pending, :protocol)

  @spec finish_lookup(t(), flow(), map(), {:ok, socket_address()} | {:error, Error.t()}) :: t()
  defp finish_lookup(state, flow, pending, {:ok, socket}) do
    flow = %{flow | destination: socket}
    state = %{state | flows: replace_flow(state.flows, flow)}
    opts = Keyword.put(pending.opts, :destination, socket)
    entry = Map.drop(pending, [:lookup, :lookup_monitor, :opts, :deadline])
    {:ok, next, _} = submit_pending(state, entry, opts)
    next
  end

  defp finish_lookup(state, flow, pending, {:error, error}),
    do: lookup_error(state, flow, pending, error)

  @spec lookup_error(t(), flow(), map(), Error.t()) :: t()
  defp lookup_error(state, flow, %{cleanup: true}, error), do: finish_cleanup(state, flow, error)
  defp lookup_error(state, _, %{expires: 0}, error), do: finish_removal(state, error)

  defp lookup_error(state, flow, pending, error) do
    retry = if pending.retries > 0, do: {pending.expires, pending.retries, pending.attempts}
    outage(state, %{flow | minimum_retry: retry}, error)
  end

  # RFC 3261 §10.2.8. The new physical association continues
  # the same interval negotiation and challenge budget.
  @spec withdrawn_minimum(t(), reference(), map(), Message.t()) :: t()
  defp withdrawn_minimum(state, ref, pending, response) do
    minimum = BindingGrant.seconds(Message.get_all(response, "Min-Expires"))

    case RegistrationPolicy.retry(pending.expires, minimum, pending.retries) do
      {:retry, expires} ->
        flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
        retry = {expires, pending.retries + 1, pending.attempts}
        %{state | flows: replace_flow(state.flows, %{flow | minimum_retry: retry})}

      :error ->
        put_in(
          state.pending[ref][:terminal],
          {:failed, Error.new(:invalid_expiry, :register, status: 423)}
        )
    end
  end

  @spec withdrawn_grant(t(), map(), Message.t()) :: {:failed | :unsupported, Error.t()}
  defp withdrawn_grant(_, _, %{status: 439}),
    do: {:unsupported, Error.new(:outbound_required, :register, status: 439)}

  defp withdrawn_grant(state, pending, response) do
    identified =
      BindingGrant.resolve(
        response,
        state.aor,
        pending.contact,
        pending.expires,
        pending.identity
      )

    ordinary = BindingGrant.resolve(response, state.aor, pending.contact, pending.expires, nil)

    case Outbound.unnegotiated(identified, ordinary) do
      :protocol ->
        {:failed, Error.new(:protocol, :register)}

      :missing ->
        {:failed, Error.new(:binding_missing, :register)}

      :unsupported ->
        {:unsupported, Error.new(:outbound_required, :register, status: response.status)}
    end
  end

  @spec failed_request(t(), map(), Error.kind()) :: t()
  defp failed_request(state, %{expires: 0}, kind),
    do: finish_removal(state, Error.new(kind, :remove))

  defp failed_request(state, pending, kind) do
    # The account can already have close queued ahead of the failure.
    # Retain send evidence until the account decides which intent won.
    state =
      if pending.sent_at,
        do: %{state | possible: MapSet.put(state.possible, pending.flow_id)},
        else: state

    if stopped?(state) do
      consume_pending(state, pending, false)
    else
      flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
      mark_failed(state, flow, Error.new(kind, :register))
    end
  end

  @spec final_response(t(), map(), Message.t()) :: t()
  defp final_response(state, pending, response) do
    if pending.expires > 0 and stopped?(state) do
      consume_pending(state, pending, response.status in 200..299)
    else
      apply_final(state, pending, response)
    end
  end

  @spec challenge_failed(t(), map(), Error.t()) :: t()
  defp challenge_failed(state, %{expires: 0}, error), do: finish_removal(state, error)

  defp challenge_failed(state, pending, error) do
    if stopped?(state) do
      consume_pending(state, pending, false)
    else
      flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
      mark_failed(state, flow, error)
    end
  end

  @spec apply_final(t(), map(), Message.t()) :: t()
  defp apply_final(state, pending, %{status: status}) when status in [401, 407] do
    had = is_pid(state.credential_holder)

    kind =
      Sipper.Account.auth_outcome(
        status,
        state.auth,
        state.proxy_configured or pending.identity != nil,
        had,
        had
      )

    challenge_failed(state, pending, Error.new(kind, :authenticate, status: status))
  end

  defp apply_final(state, pending, response) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    cond do
      response.status in 200..299 ->
        handle_success(state, flow, response, pending)

      pending.expires == 0 ->
        finish_removal(state, Error.new(:sip_final, :remove, status: response.status))

      response.status == 423 ->
        retry_min_expires(state, flow, response, pending)

      response.status == 439 and state.outbound != nil ->
        unsupported_edge(
          state,
          flow,
          439,
          flow.grant != nil or MapSet.member?(state.possible, flow.id)
        )

      true ->
        delay =
          if response.status == 503,
            do: Sipper.Retry.delay_seconds(Message.get_all(response, "Retry-After"))

        mark_failed(
          state,
          flow,
          Error.new(:sip_final, :register, status: response.status, retry_after: delay)
        )
    end
  end

  # RFC 3261 §10.2.2. An older UDP association can leave a bare
  # binding behind. Attempt each evidenced URI once on the same edge.
  @spec settle_removal(t(), flow(), map(), Message.t()) :: t()
  defp settle_removal(state, flow, pending, response) do
    tried = MapSet.put(Map.get(pending, :tried, MapSet.new()), pending.contact)

    remaining =
      Enum.find(flow.contacts, fn uri ->
        not MapSet.member?(tried, uri) and
          match?({:grant, _}, BindingGrant.resolve(response, state.aor, uri, 1, nil))
      end)

    if remaining do
      remove_previous(state, flow, pending, remaining, tried)
    else
      removed = cleanup_confirmed?(state, pending, response)

      result = if removed, do: :removed, else: :unconfirmed
      error = unless removed, do: Error.new(:protocol, :remove)

      if pending[:cleanup],
        do: finish_cleanup(state, flow, error),
        else: apply_grant(state, flow, response, pending, result)
    end
  end

  @spec remove_previous(t(), flow(), map(), binary(), MapSet.t(binary())) :: t()
  defp remove_previous(state, flow, pending, remaining, tried) do
    case submit_register(state, flow, 0, 0, 0, remaining, true) do
      {:ok, next, ref} ->
        update_in(
          next.pending[ref],
          &Map.merge(&1, %{tried: tried, cleanup: pending[:cleanup] == true})
        )

      {:error, error, next} ->
        if pending[:cleanup],
          do: finish_cleanup(next, flow, error),
          else: finish_removal(next, error)
    end
  end

  @spec cleanup_confirmed?(t(), map(), Message.t()) :: boolean()
  defp cleanup_confirmed?(state, pending, response) do
    identified = BindingGrant.resolve(response, state.aor, pending.contact, 0, pending.identity)
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    Enum.all?(MapSet.put(flow.contacts, pending.contact), fn contact ->
      ordinary = BindingGrant.resolve(response, state.aor, contact, 0, nil)
      Outbound.cleanup_confirmed?(identified, ordinary)
    end)
  end

  @spec handle_success(t(), flow() | nil, Message.t(), map()) :: t()
  defp handle_success(state, nil, _response, _pending), do: state

  defp handle_success(state, flow, response, %{expires: 0, identity: identity} = pending)
       when identity != nil do
    settle_removal(state, flow, pending, response)
  end

  defp handle_success(state, flow, response, pending) do
    decision =
      BindingGrant.resolve(
        response,
        state.aor,
        pending.contact,
        pending.expires,
        pending.identity
      )

    if state.outbound != nil and pending.expires > 0 and not Outbound.negotiated?(response) do
      ordinary = BindingGrant.resolve(response, state.aor, pending.contact, pending.expires, nil)

      case Outbound.unnegotiated(decision, ordinary) do
        :protocol -> cleanup_edge(state, flow, :failed, Error.new(:protocol, :register))
        :unsupported -> unsupported_edge(state, flow, response.status, true)
        :missing -> apply_grant(state, flow, response, pending, decision)
      end
    else
      apply_grant(state, flow, response, pending, decision)
    end
  end

  @spec apply_grant(t(), flow(), Message.t(), map(), BindingGrant.decision()) :: t()
  defp apply_grant(state, flow, response, pending, decision) do
    case decision do
      :removed ->
        state = flow_event(state, flow, :removed)
        finish_removal(state, nil)

      :unconfirmed ->
        finish_removal(state, Error.new(:protocol, :remove))

      :binding_missing when flow.grant != nil and is_nil(state.outbound) ->
        emit(state, {:lost, :binding_missing})
        emit(state, {:ended, {:failed, Error.new(:binding_missing, :register)}})

      :binding_missing ->
        mark_failed(state, flow, Error.new(:binding_missing, :register))

      error when error in [:protocol, :invalid_expiry] ->
        uncertain_grant(state, flow, error)

      {:grant, expires} ->
        negotiated_grant(
          state,
          %{flow | socket: pending[:socket]},
          response,
          pending.sent_at + expires * 1000,
          expires
        )
    end
  end

  @spec negotiated_grant(t(), flow(), Message.t(), integer(), pos_integer()) :: t()
  defp negotiated_grant(%{outbound: nil} = state, flow, _, deadline, expires),
    do: commit_grant(state, flow, deadline, expires)

  defp negotiated_grant(state, flow, response, deadline, expires) do
    if Outbound.negotiated?(response) do
      flow = %{
        flow
        | gruu: BindingGrant.gruu(response, flow.contact, {state.outbound[:instance], flow.id}),
          path: Message.get_all(response, "Path"),
          interval: flow_interval(response),
          service_routes: Message.get_all(response, "Service-Route")
      }

      commit_grant(state, flow, deadline, expires)
    else
      unsupported_edge(state, flow, response.status, true)
    end
  end

  @spec flow_interval(Message.t()) :: pos_integer() | nil
  defp flow_interval(response) do
    case BindingGrant.seconds(Message.get_all(response, "Flow-Timer")) do
      n when is_integer(n) and n > 0 -> n
      _ -> nil
    end
  end

  @spec unsupported_edge(t(), flow(), integer(), boolean()) :: t()
  defp unsupported_edge(state, flow, status, cleanup) do
    error = Error.new(:outbound_required, :register, status: status)
    cleanup_edge(state, flow, :unsupported, error, cleanup)
  end

  @spec cleanup_edge(t(), flow(), :unsupported | :failed, Error.t(), boolean()) :: t()
  defp cleanup_edge(state, flow, phase, error, cleanup \\ true) do
    state = retire_edge(state, flow, phase, error)

    if flow.state == :registered and not Enum.any?(state.flows, &(&1.state == :registered)),
      do: emit(state, {:lost, error})

    if cleanup do
      case send_register(state, flow, 0) do
        {:ok, next, ref} -> put_in(next.pending[ref][:cleanup], true)
        {:error, error, next} -> finish_cleanup(next, flow, error)
      end
    else
      settle_edges(state)
    end
  end

  @spec retire_edge(t(), flow(), :failed | :unsupported, Error.t()) :: t()
  defp retire_edge(state, flow, phase, error) do
    :atomics.put(flow.physical_guard, 1, 1)
    if flow.route_guard, do: :atomics.put(flow.route_guard, 1, 1)
    Endpoint.stop_probe(flow.endpoint, flow.physical)
    if flow.recovery, do: Process.cancel_timer(flow.recovery)
    if flow.expiry_timer, do: Process.cancel_timer(flow.expiry_timer)
    if flow.renew_timer, do: Process.cancel_timer(flow.renew_timer)

    down = flow.state == :failed

    flow = %{
      flow
      | state: phase,
        recovery: nil,
        renew_timer: nil,
        expiry_timer: nil,
        grant: nil,
        expires_at: nil,
        gruu: nil,
        path: [],
        service_routes: [],
        generation: make_ref()
    }

    state = %{state | flows: replace_flow(state.flows, %{flow | failure: error})}
    if down, do: state, else: flow_event(state, flow, {:down, error})
  end

  @spec finish_cleanup(t(), flow(), Error.t() | nil) :: t()
  defp finish_cleanup(state, flow, error) do
    state = %{
      state
      | cleaned: true,
        removal_error: state.removal_error || error,
        possible: MapSet.delete(state.possible, flow.id)
    }

    state = if error, do: state, else: flow_event(state, flow, :removed)

    cond do
      state.retiring -> maybe_remove(state)
      stopped?(state) -> state
      true -> settle_edges(state)
    end
  end

  @spec waiting_edge?(flow()) :: boolean()
  defp waiting_edge?(flow), do: flow.state in [:registered, :new] or flow.recovery != nil

  @spec settle_edges(t()) :: t()
  defp settle_edges(state) do
    waiting =
      map_size(state.pending) > 0 or
        Enum.any?(state.flows, &waiting_edge?/1)

    failed = Enum.find(state.flows, &(&1.state == :failed))

    case Outbound.unsupported(state.outbound[:mode], waiting) do
      :wait ->
        state

      :fail when state.removal_error != nil ->
        reason =
          Outbound.failure_reason(
            failed != nil,
            failed && failed.failure,
            hd(state.flows).failure
          )

        emit(state, {:failed_cleanup, reason})

      _ when state.removal_error != nil ->
        finish_removal(state, nil)

      _ when failed != nil ->
        emit(state, {:ended, {:failed, failed.failure}})

      :fallback ->
        ordinary_fallback(state)

      :fail ->
        emit(state, {:ended, {:failed, hd(state.flows).failure}})
    end
  end

  @spec ordinary_fallback(t()) :: t()
  defp ordinary_fallback(%{fallback_route: nil} = state),
    do: emit(state, {:ended, {:failed, Error.new(:no_route, :register)}})

  defp ordinary_fallback(%{fallback_route: {routes, reference}} = state) do
    next = %{
      state
      | outbound: nil,
        cleaned: false,
        destinations: routes,
        tls_reference: reference
    }

    register_all(%{next | flows: build_flows(next)})
  end

  @spec uncertain_grant(t(), flow(), :protocol | :invalid_expiry) :: t()
  defp uncertain_grant(state, flow, error) do
    state = %{state | possible: MapSet.put(state.possible, flow.id)}

    expired =
      is_nil(state.outbound) and is_integer(flow.expires_at) and
        not RegistrationPolicy.live?(now(), flow.expires_at)

    case RegistrationPolicy.uncertain(expired) do
      :cleanup -> expire_grant(state, flow, true)
      :reject -> mark_failed(state, flow, Error.new(error, :register))
    end
  end

  # RFC 3261 §§10.2.4 and 10.3. A replacement supersedes the
  # prior grant. Validation itself can straddle the prior deadline.
  @spec commit_grant(t(), flow(), integer(), pos_integer()) :: t()
  defp commit_grant(state, flow, deadline, expires) do
    state = %{state | possible: MapSet.delete(state.possible, flow.id)}
    instant = now()

    prior =
      cond do
        is_nil(flow.expires_at) -> :initial
        state.outbound != nil or RegistrationPolicy.live?(instant, flow.expires_at) -> :live
        true -> :expired
      end

    case RegistrationPolicy.activation(prior, RegistrationPolicy.live?(instant, deadline)) do
      :cleanup ->
        state = %{state | possible: MapSet.put(state.possible, flow.id)}
        expire_grant(state, flow, true)

      :lose when is_nil(state.outbound) ->
        expire_grant(state, flow, false)

      :activate ->
        activate(state, flow, deadline, expires)

      _ ->
        mark_failed(state, flow, Error.new(:invalid_expiry, :register))
    end
  end

  @spec activate(t(), flow(), integer(), pos_integer()) :: t()
  defp activate(state, flow, deadline, expires) do
    :atomics.put(flow.physical_guard, 2, deadline)
    if flow.expiry_timer, do: Process.cancel_timer(flow.expiry_timer)
    if flow.renew_timer, do: Process.cancel_timer(flow.renew_timer)
    initial = flow.state != :registered
    generation = make_ref()

    timer =
      :erlang.start_timer(deadline, self(), {:lease, :expire, flow.id, generation}, abs: true)

    flow = %{
      flow
      | state: :registered,
        route_guard: :atomics.new(1, []),
        expires_at: deadline,
        grant: expires,
        failures: if(state.outbound, do: flow.failures, else: 0),
        generation: generation,
        expiry_timer: timer,
        renew_timer: nil
    }

    start_probe(state, flow)
    state = publish_routes(%{state | flows: replace_flow(state.flows, flow)})
    state = if initial, do: flow_event(state, flow, :up), else: state
    success(state, flow)
  end

  @spec aggregate(t(), flow()) :: Binding.Info.t()
  defp aggregate(state, flow) do
    earliest =
      state.flows
      |> Enum.filter(&(&1.state == :registered and &1.expires_at > now()))
      |> Enum.min_by(& &1.expires_at, fn -> flow end)

    info(state, earliest)
  end

  @spec success(t(), flow()) :: t()
  defp success(state, flow) do
    state = %{state | flows: replace_flow(state.flows, flow), generation: state.generation + 1}

    info = aggregate(state, flow)

    event = if state.generation == 1, do: {:registered, info}, else: {:refreshed, info}
    state = emit(state, event)

    if state.timers.refresh == :auto do
      margin = RegistrationPolicy.refresh_margin_ms(flow.grant, state.timers.percent)
      schedule_refresh(state, flow, flow.expires_at - margin)
    else
      state
    end
  end

  @spec retry_min_expires(t(), flow(), Message.t(), map()) :: t()
  defp retry_min_expires(state, flow, response, pending) do
    minimum = BindingGrant.seconds(Message.get_all(response, "Min-Expires"))

    case RegistrationPolicy.retry(pending.expires, minimum, pending.retries) do
      {:retry, expires} ->
        case send_register(state, flow, expires, {pending.retries + 1, pending.attempts}) do
          {:ok, state, _} -> state
          {:error, error, state} -> mark_failed(state, flow, error)
        end

      :error ->
        mark_failed(state, flow, Error.new(:invalid_expiry, :register, status: 423))
    end
  end

  @spec mark_failed(t(), flow(), Error.t()) :: t()
  defp mark_failed(
         %{outbound: policy} = state,
         %{state: :registered} = flow,
         %{status: 503} = error
       )
       when policy != nil do
    emit(state, {:refresh_failed, error, aggregate(state, flow)})
    flow = schedule_recovery(flow, false, error)
    %{state | flows: replace_flow(state.flows, flow)}
  end

  defp mark_failed(%{outbound: policy} = state, flow, error)
       when policy != nil and (error.status == 503 or error.kind in [:timer_f, :transport]) do
    outage(state, flow, error)
  end

  defp mark_failed(%{outbound: policy} = state, %{state: :registered} = flow, error)
       when policy != nil do
    last = not Enum.any?(state.flows, &(&1.id != flow.id and &1.state == :registered))

    state =
      if error.kind == :binding_missing,
        do: state,
        else: %{state | possible: MapSet.put(state.possible, flow.id)}

    if MapSet.member?(state.possible, flow.id) do
      cleanup_edge(state, flow, :failed, error)
    else
      state = retire_edge(state, flow, :failed, error)
      if last, do: emit(state, {:lost, error})
      settle_edges(state)
    end
  end

  defp mark_failed(%{outbound: policy} = state, %{state: :new} = flow, error)
       when policy != nil do
    if MapSet.member?(state.possible, flow.id) and flow.recovered? do
      cleanup_edge(state, flow, :failed, error)
    else
      flow = %{flow | state: :failed, failures: flow.failures + 1, failure: error}
      state = %{state | flows: replace_flow(state.flows, flow)}
      state |> flow_event(flow, {:down, error}) |> settle_edges()
    end
  end

  defp mark_failed(state, flow, error) do
    flow = %{flow | state: :failed, failures: flow.failures + 1}
    state = %{state | flows: replace_flow(state.flows, flow)}

    case RegistrationPolicy.failure(
           state.generation > 0,
           Enum.any?(state.flows, &(&1.state == :new))
         ) do
      :end -> emit(state, {:ended, {:failed, error}})
      :wait -> state
      :refresh_failed -> refresh_failure(state, flow, error)
    end
  end

  @spec refresh_failure(t(), flow(), Error.t()) :: t()
  defp refresh_failure(state, flow, error) do
    emit(state, {:refresh_failed, error, info(state, flow)})
    transient = error.kind in [:transport, :timer_f] or error.status == 503

    if transient and state.timers.refresh == :auto and is_nil(state.outbound) do
      delay = max(RegistrationPolicy.backoff(flow.failures), error.retry_after || 0)
      schedule_refresh(state, flow, now() + delay * 1000)
    else
      state
    end
  end

  @spec schedule_refresh(t(), flow(), integer()) :: t()
  defp schedule_refresh(state, flow, at) do
    if at < flow.expires_at do
      timer =
        :erlang.start_timer(at, self(), {:lease, :renew, flow.id, flow.generation}, abs: true)

      %{state | flows: replace_flow(state.flows, %{flow | renew_timer: timer})}
    else
      state
    end
  end

  @spec info(t(), flow() | nil) :: Binding.Info.t()
  defp info(state, nil) do
    %Binding.Info{
      aor: state.aor,
      contact: state.aor,
      expires: 0,
      expires_at_ms: 0,
      generation: state.generation,
      refresh: state.timers.refresh
    }
  end

  defp info(state, flow) do
    %Binding.Info{
      aor: state.aor,
      contact: flow.contact,
      expires: flow.grant || 0,
      expires_at_ms: flow.expires_at || 0,
      generation: state.generation,
      refresh: state.timers.refresh
    }
  end

  @spec replace_flow([flow()], flow()) :: [flow()]
  defp replace_flow(flows, flow) do
    Enum.map(flows, fn existing -> if existing.id == flow.id, do: flow, else: existing end)
  end

  @spec publish_routes(t()) :: t()
  defp publish_routes(
         %{outbound: nil, transport: :tls, flows: [%{state: :registered} = flow]} = state
       ) do
    unless stopped?(state),
      do: :ets.insert(state.identities, {:ingress, flow.socket, flow.expires_at})

    emit(state, {:ingress, state.identities})
  end

  defp publish_routes(%{outbound: nil} = state), do: state

  defp publish_routes(state) do
    routes =
      for flow <- state.flows, flow.state == :registered do
        %{
          endpoint: flow.endpoint,
          owner: self(),
          guard: flow.route_guard,
          physical_guard: flow.physical_guard,
          stop: state.stop_ref,
          deadline: flow.expires_at,
          destination: flow.destination,
          transport: state.transport,
          socket: flow.socket,
          reference: registration_reference(state, flow),
          identities: state.identities,
          registered_contact: flow.contact,
          gruu: flow.gruu,
          headers: Sipper.RegistrationRoute.headers(flow.service_routes, state.transport)
        }
      end

    # One atomic snapshot per binding, bounded by the configured flows.
    # A physical replacement never inherits a prior dialog's identity.
    unless stopped?(state) do
      entries = Map.new(routes, &{&1.physical_guard, &1.gruu})

      :ets.insert(state.identities, [
        {:current, entries},
        {:routes, Map.new(routes, &{&1.physical_guard, &1})}
      ])
    end

    emit(state, {:routes, routes})
  end

  @spec flow_event(t(), flow(), :up | :removed | {:down, Error.t()}) :: t()
  defp flow_event(%{outbound: nil} = state, _, _), do: state

  defp flow_event(state, flow, {:down, _} = event),
    do: emit(publish_routes(state), {:flow, flow.id, flow.physical, event})

  defp flow_event(state, flow, event), do: emit(state, {:flow, flow.id, flow.physical, event})

  @spec emit(t(), term()) :: t()
  defp emit(state, event) do
    send(state.binding.account, {:binding_event, state.channel, state.binding, event})
    state
  end

  @spec drop_pending(t(), reference()) :: t()
  defp drop_pending(state, ref), do: %{state | pending: Map.delete(state.pending, ref)}

  @spec unique_id() :: binary()
  defp unique_id, do: Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)

  @spec host(binary()) :: binary()
  defp host(aor) do
    case Sipper.URI.parse(aor) do
      nil -> "sipper"
      uri -> uri.host
    end
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), t()) :: {:stop, :unexpected_call, t()}
  def handle_call(_, _, state), do: {:stop, :unexpected_call, state}
end
