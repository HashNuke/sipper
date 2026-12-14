defmodule Sipper.BindingFlow do
  @moduledoc false
  # One managed registration binding. Owns REGISTER refreshes and the flow set.

  use GenServer

  alias Sipper.{Binding, BindingGrant, Endpoint, Error, Message, RegistrationPolicy}

  @type flow :: %{
          id: pos_integer(),
          uri: binary(),
          destination: {:inet.ip_address(), :inet.port_number()},
          call_id: binary(),
          cseq: non_neg_integer(),
          state: :new | :registered | :failed,
          expires_at: integer() | nil,
          grant: non_neg_integer() | nil,
          generation: reference(),
          failures: non_neg_integer()
        }

  @type t :: %__MODULE__{
          endpoint: pid(),
          binding: Binding.t(),
          channel: reference(),
          account_monitor: reference(),
          endpoint_monitor: reference(),
          aor: binary(),
          registrar: binary(),
          destinations: %{pos_integer() => {:inet.ip_address(), :inet.port_number()}},
          user: binary(),
          credentials: list(),
          auth_profile: :standard | :loopback_lab,
          outbound: keyword() | nil,
          expires: pos_integer(),
          refresh: :manual | :auto,
          generation: non_neg_integer(),
          flows: [flow()],
          pending: %{reference() => map()},
          tls_reference: binary() | nil
        }

  defstruct endpoint: nil,
            binding: nil,
            channel: nil,
            account_monitor: nil,
            endpoint_monitor: nil,
            aor: nil,
            registrar: nil,
            destinations: %{},
            user: nil,
            credentials: [],
            auth_profile: :standard,
            outbound: nil,
            expires: 60,
            refresh: :manual,
            generation: 0,
            flows: [],
            pending: %{},
            tls_reference: nil

  @spec start(map()) :: GenServer.on_start()
  def start(config), do: GenServer.start(__MODULE__, config)

  @spec command(pid(), reference(), :refresh | :unregister | :retire) :: :ok
  def command(flow, channel, command), do: GenServer.cast(flow, {channel, command})

  @impl true
  @spec format_status(:normal | :terminate, [list() | t()]) :: [%{state: :redacted}]
  def format_status(_reason, [_pdict, _state]), do: [%{state: :redacted}]

  @impl true
  @spec init(map()) :: {:ok, t(), {:continue, :start}}
  def init(config) do
    state =
      struct(
        __MODULE__,
        config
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

  def handle_cast({channel, :unregister}, %{channel: channel} = state) do
    {state, refs} =
      Enum.reduce(state.flows, {state, []}, fn flow, {state, refs} ->
        case send_register(state, flow, 0) do
          {:ok, state, ref} -> {state, [ref | refs]}
          {:error, _error, state} -> {state, refs}
        end
      end)

    if refs == [] do
      emit(state, {:ended, {:removal_unconfirmed, Error.new(:transport, :remove)}})
    else
      emit(state, {:ending, :remove})
    end

    {:noreply, state}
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

  @impl true
  @spec handle_info(term(), t()) :: {:noreply, t()} | {:stop, :normal, t()}
  def handle_info({:DOWN, ref, :process, _, _}, %{account_monitor: ref} = state),
    do: {:stop, :normal, state}

  def handle_info({:DOWN, ref, :process, _, _}, %{endpoint_monitor: ref} = state) do
    emit(state, {:ended, {:failed, Error.new(:transport, :register)}})
    {:stop, :normal, state}
  end

  def handle_info({:sipper, ref, event}, state) do
    case Map.fetch(state.pending, ref) do
      :error -> {:noreply, state}
      {:ok, pending} -> {:noreply, handle_event(ref, pending, event, state)}
    end
  end

  def handle_info({:refresh, flow_id, generation}, state) do
    case Enum.find(state.flows, &(&1.id == flow_id and &1.generation == generation)) do
      nil -> {:noreply, state}
      flow -> {:noreply, refresh_flow(state, flow)}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec build_flows(t()) :: [flow()]
  defp build_flows(state) do
    configured = (state.outbound && state.outbound[:flows]) || []

    configured
    |> Enum.map(fn {id, uri} ->
      %{
        id: id,
        uri: uri,
        destination: Map.fetch!(state.destinations, id),
        call_id: "#{unique_id()}@#{host(state.aor)}",
        cseq: 0,
        state: :new,
        expires_at: nil,
        grant: nil,
        generation: make_ref(),
        failures: 0
      }
    end)
    |> case do
      [] ->
        [
          %{
            id: 1,
            uri: state.registrar,
            destination: Map.fetch!(state.destinations, 1),
            call_id: "#{unique_id()}@#{host(state.aor)}",
            cseq: 0,
            state: :new,
            expires_at: nil,
            grant: nil,
            generation: make_ref(),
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
    case send_register(state, flow, state.expires) do
      {:ok, state, _ref} -> state
      {:error, error, state} -> mark_failed(state, flow, error)
    end
  end

  @spec send_register(t(), flow(), non_neg_integer(), 0..2) ::
          {:ok, t(), reference()} | {:error, Error.t(), t()}
  defp send_register(state, flow, expires, retries \\ 0) do
    aor = BindingGrant.address(state.aor)
    contact = contact(state)
    identity = if state.outbound, do: {state.outbound[:instance], flow.id}
    headers = supported_headers(state) ++ [{"Expires", Integer.to_string(expires)}]

    opts =
      [
        destination: flow.destination,
        from_uri: aor,
        to_uri: aor,
        call_id: flow.call_id,
        cseq: flow.cseq + 1,
        notify_request: true,
        user: state.user,
        credentials: state.credentials,
        auth_profile: state.auth_profile,
        expires: expires,
        contact: contact,
        outbound_identity: identity,
        headers: headers,
        tls_reference: state.tls_reference
      ]

    {:ok, ref} = Endpoint.submit_register(state.endpoint, state.registrar, opts)

    pending = %{
      flow_id: flow.id,
      expires: expires,
      contact: contact,
      identity: identity,
      sent_at: nil,
      retries: retries
    }

    {:ok, %{state | pending: Map.put(state.pending, ref, pending)}, ref}
  catch
    :exit, _ -> {:error, Error.new(:transport, :register), state}
  end

  @spec supported_headers(t()) :: [{binary(), binary()}]
  defp supported_headers(%{outbound: nil}), do: []
  defp supported_headers(_state), do: [{"Supported", "path, outbound"}]

  @spec contact(t()) :: binary()
  defp contact(state) do
    ip = state.endpoint |> Endpoint.local_ip() |> format_ip()
    port = Endpoint.local_port(state.endpoint)
    base = Sipper.URI.to_string(%Sipper.URI{user: state.user, host: ip, port: port})
    if state.outbound, do: base <> ";ob", else: base
  end

  @spec handle_event(reference(), map(), term(), t()) :: t()
  defp handle_event(ref, pending, {:register_sent, seq, sent}, state) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
    state = put_in(state.pending[ref].sent_at, sent)
    %{state | flows: replace_flow(state.flows, %{flow | cseq: seq})}
  end

  defp handle_event(ref, pending, {:response, response}, state) do
    if RegistrationPolicy.provisional?(response.status) do
      state
    else
      final_response(drop_pending(state, ref), pending, response)
    end
  end

  defp handle_event(ref, pending, {:timeout, _reason}, state) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
    mark_failed(drop_pending(state, ref), flow, Error.new(:timer_f, :register))
  end

  defp handle_event(ref, pending, {:transport_error, _reason}, state) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))
    mark_failed(drop_pending(state, ref), flow, Error.new(:transport, :register))
  end

  defp handle_event(ref, _pending, _other, state), do: drop_pending(state, ref)

  @spec final_response(t(), map(), Message.t()) :: t()
  defp final_response(state, pending, response) do
    flow = Enum.find(state.flows, &(&1.id == pending.flow_id))

    cond do
      response.status in 200..299 ->
        handle_success(state, flow, response, pending)

      pending.expires == 0 ->
        emit(
          state,
          {:ended,
           {:removal_unconfirmed, Error.new(:sip_final, :remove, status: response.status)}}
        )

      response.status == 423 ->
        retry_min_expires(state, flow, response, pending)

      response.status == 439 and state.outbound != nil and state.outbound[:mode] == :required ->
        emit(state, {:ended, {:failed, Error.new(:outbound_required, :register, status: 439)}})
        state

      true ->
        error = Error.new(:sip_final, :register, status: response.status)
        emit(state, {:ended, {:failed, error}})
        state
    end
  end

  @spec handle_success(t(), flow() | nil, Message.t(), map()) :: t()
  defp handle_success(state, nil, _response, _pending), do: state

  defp handle_success(state, flow, response, pending) do
    case BindingGrant.resolve(
           response,
           state.aor,
           pending.contact,
           pending.expires,
           pending.identity
         ) do
      :removed ->
        emit(state, {:ended, :removed})

      :unconfirmed ->
        emit(state, {:ended, {:removal_unconfirmed, Error.new(:protocol, :remove)}})

      error when is_atom(error) ->
        emit(state, {:ended, {:failed, Error.new(error, :register)}})

      {:grant, expires} ->
        flow = %{
          flow
          | state: :registered,
            expires_at: pending.sent_at + expires * 1_000,
            grant: expires,
            failures: 0,
            generation: make_ref()
        }

        success(state, flow)
    end
  end

  @spec success(t(), flow()) :: t()
  defp success(state, flow) do
    state = %{state | flows: replace_flow(state.flows, flow), generation: state.generation + 1}
    info = info(state, flow)

    event = if state.generation == 1, do: {:registered, info}, else: {:refreshed, info}
    state = emit(state, event)
    if state.refresh == :auto and flow.grant > 0, do: schedule_refresh(state, flow, flow.grant)
    state
  end

  @spec retry_min_expires(t(), flow(), Message.t(), map()) :: t()
  defp retry_min_expires(state, flow, response, pending) do
    minimum = BindingGrant.seconds(Message.get_all(response, "Min-Expires"))

    case RegistrationPolicy.retry(pending.expires, minimum, pending.retries) do
      {:retry, expires} ->
        case send_register(state, flow, expires, pending.retries + 1) do
          {:ok, state, _} -> state
          {:error, error, state} -> mark_failed(state, flow, error)
        end

      :error ->
        mark_failed(state, flow, Error.new(:invalid_expiry, :register, status: 423))
    end
  end

  @spec mark_failed(t(), flow(), Error.t()) :: t()
  defp mark_failed(state, flow, error) do
    flow = %{flow | state: :failed, failures: flow.failures + 1, generation: make_ref()}
    state = %{state | flows: replace_flow(state.flows, flow)}

    case RegistrationPolicy.failure(
           state.generation > 0,
           Enum.any?(state.flows, &(&1.state == :new))
         ) do
      :end -> emit(state, {:ended, {:failed, error}})
      :wait -> state
      :refresh_failed -> emit(state, {:refresh_failed, error, info(state, flow)})
    end
  end

  @spec schedule_refresh(t(), flow(), pos_integer()) :: t()
  defp schedule_refresh(state, flow, expires) do
    delay = max(div(expires * 1_000, 2), 10)
    Process.send_after(self(), {:refresh, flow.id, flow.generation}, delay)
    state
  end

  @spec info(t(), flow() | nil) :: map()
  defp info(state, nil) do
    %{
      aor: state.aor,
      contact: state.aor,
      expires: 0,
      expires_at_ms: 0,
      generation: state.generation,
      refresh: state.refresh
    }
  end

  defp info(state, flow) do
    %{
      aor: state.aor,
      contact: contact(state),
      expires: flow.grant || 0,
      expires_at_ms: flow.expires_at || 0,
      generation: state.generation,
      refresh: state.refresh
    }
  end

  @spec replace_flow([flow()], flow()) :: [flow()]
  defp replace_flow(flows, flow) do
    Enum.map(flows, fn existing -> if existing.id == flow.id, do: flow, else: existing end)
  end

  @spec emit(t(), term()) :: t()
  defp emit(state, event) do
    send(state.binding.account, {:binding_event, state.channel, state.binding, event})
    state
  end

  @spec drop_pending(t(), reference()) :: t()
  defp drop_pending(state, ref), do: %{state | pending: Map.delete(state.pending, ref)}

  @spec unique_id() :: binary()
  defp unique_id, do: Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)

  @spec format_ip(:inet.ip_address()) :: binary()
  defp format_ip(ip), do: ip |> :inet.ntoa() |> to_string()

  @spec host(binary()) :: binary()
  defp host(aor) do
    case Sipper.URI.parse(aor) do
      nil -> "sipper"
      uri -> uri.host
    end
  end
end
