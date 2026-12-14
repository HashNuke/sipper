defmodule Sipper.BindingFlow do
  @moduledoc false
  # One managed registration binding. Owns REGISTER refreshes and the flow set.

  use GenServer

  alias Sipper.{Binding, Endpoint, Error, Message, RegistrationPolicy}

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
        Map.put(config, :account_monitor, Process.monitor(config.binding.account))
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
        case send_register(state, flow, 0, false) do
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
        cseq: 1,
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
            cseq: 1,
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
      case send_register(state, flow, state.expires, true) do
        {:ok, state, _ref} -> state
        {:error, error, state} -> mark_failed(state, flow, error)
      end
    end)
  end

  @spec refresh_flow(t(), flow()) :: t()
  defp refresh_flow(state, flow) do
    case send_register(state, %{flow | cseq: flow.cseq + 1}, state.expires, true) do
      {:ok, state, _ref} -> state
      {:error, error, state} -> mark_failed(state, flow, error)
    end
  end

  @spec send_register(t(), flow(), non_neg_integer(), boolean()) ::
          {:ok, t(), reference()} | {:error, Error.t(), t()}
  defp send_register(state, flow, expires, outbound?) do
    contact = contact(state, flow, outbound?)
    headers = supported_headers(state, outbound?) ++ [{"Expires", Integer.to_string(expires)}]

    opts =
      [
        destination: flow.destination,
        from_uri: state.aor,
        to_uri: state.aor,
        call_id: flow.call_id,
        cseq: flow.cseq,
        user: state.user,
        credentials: state.credentials,
        auth_profile: state.auth_profile,
        expires: expires,
        contact: contact,
        headers: headers,
        tls_reference: state.tls_reference
      ]

    case Endpoint.request(state.endpoint, "REGISTER", state.registrar, opts) do
      {:ok, ref} ->
        pending = %{
          flow_id: flow.id,
          expires: expires,
          contact: contact,
          outbound?: outbound?,
          sent_at: now()
        }

        {:ok, %{state | pending: Map.put(state.pending, ref, pending)}, ref}

      {:error, _reason} ->
        {:error, Error.new(:transport, :register, summary: "REGISTER rejected"), state}
    end
  catch
    :exit, _ -> {:error, Error.new(:transport, :register), state}
  end

  @spec supported_headers(t(), boolean()) :: [{binary(), binary()}]
  defp supported_headers(%{outbound: nil}, _outbound?), do: []
  defp supported_headers(_state, false), do: [{"Supported", "path"}]
  defp supported_headers(_state, true), do: [{"Supported", "path, outbound"}]

  @spec contact(t(), flow(), boolean()) :: binary()
  defp contact(state, flow, outbound?) do
    ip = state.endpoint |> Endpoint.local_ip() |> format_ip()
    port = Endpoint.local_port(state.endpoint)
    base = "sip:#{state.user}@#{ip}:#{port}"

    cond do
      outbound? and state.outbound != nil ->
        instance = state.outbound[:instance]
        "#{base};+sip.instance=\"<#{instance}>\";reg-id=#{flow.id};ob"

      state.outbound != nil ->
        base

      true ->
        base
    end
  end

  @spec handle_event(reference(), map(), term(), t()) :: t()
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

      response.status == 423 ->
        retry_min_expires(state, flow, response)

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
    case response_grant(response, pending, state.expires) do
      :mismatch ->
        mismatch(state, flow)

      expires ->
        expires = if pending.expires == 0, do: 0, else: expires

        flow = %{
          flow
          | state: :registered,
            expires_at: now() + expires * 1_000,
            grant: expires,
            failures: 0,
            generation: make_ref()
        }

        success(state, flow, pending)
    end
  end

  @spec success(t(), flow(), map()) :: t()
  defp success(state, flow, pending) do
    state = %{state | flows: replace_flow(state.flows, flow), generation: state.generation + 1}
    info = info(state, flow)

    event =
      if pending.expires == 0 do
        {:ended, :removed}
      else
        if state.generation == 1, do: {:registered, info}, else: {:refreshed, info}
      end

    state = emit(state, event)
    if state.refresh == :auto and flow.grant > 0, do: schedule_refresh(state, flow, flow.grant)
    state
  end

  @spec mismatch(t(), flow()) :: t()
  defp mismatch(state, flow) do
    error = Error.new(:invalid_expiry, :register, summary: "binding Contact mismatch")
    flow = %{flow | state: :failed, expires_at: nil, grant: nil}
    state = %{state | flows: replace_flow(state.flows, flow)}
    emit(state, {:ended, {:failed, error}})
  end

  @spec retry_min_expires(t(), flow() | nil, Message.t()) :: t()
  defp retry_min_expires(state, nil, _response), do: state

  defp retry_min_expires(state, flow, response) do
    case min_expires(response) do
      nil ->
        emit(state, {:ended, {:failed, Error.new(:invalid_expiry, :register, status: 423)}})
        state

      minimum when flow.failures < 2 ->
        flow = %{flow | failures: flow.failures + 1, cseq: flow.cseq + 1}

        case send_register(state, flow, max(minimum, state.expires), true) do
          {:ok, state, _ref} -> %{state | flows: replace_flow(state.flows, flow)}
          {:error, error, state} -> mark_failed(state, flow, error)
        end

      _minimum ->
        emit(state, {:ended, {:failed, Error.new(:invalid_expiry, :register, status: 423)}})
        state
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
      contact: contact(state, flow, state.outbound != nil),
      expires: flow.grant || 0,
      expires_at_ms: flow.expires_at || 0,
      generation: state.generation,
      refresh: state.refresh
    }
  end

  # RFC 3261 §10.2.3 and §10.3. The matched Contact's expires parameter
  # wins over a global Expires. A response naming only foreign contacts
  # cannot confirm our binding.
  @spec response_grant(Message.t(), map(), pos_integer()) :: pos_integer() | :mismatch
  defp response_grant(response, pending, fallback) do
    global = response |> Message.get("Expires") |> parse_positive()

    case Message.get_all(response, "Contact") do
      [] ->
        global || fallback

      contacts ->
        case Enum.find(contacts, &contact_matches?(&1, pending.contact)) do
          nil -> :mismatch
          contact -> effective_grant(contact_param(contact, "expires"), global, fallback)
        end
    end
  end

  @doc false
  @spec effective_grant(pos_integer() | nil, pos_integer() | nil, pos_integer()) ::
          pos_integer()
  def effective_grant(contact, _global, _fallback) when is_integer(contact), do: contact
  def effective_grant(nil, global, _fallback) when is_integer(global), do: global
  def effective_grant(nil, nil, fallback), do: fallback

  @spec contact_matches?(binary(), binary()) :: boolean()
  defp contact_matches?(header, ours) do
    header
    |> String.split(",")
    |> Enum.any?(&(String.downcase(contact_uri(&1)) == String.downcase(contact_uri(ours))))
  end

  @spec contact_uri(binary()) :: binary()
  defp contact_uri(value) do
    value
    |> String.split(";", parts: 2)
    |> hd()
    |> String.trim()
    |> String.trim_leading("<")
    |> String.trim_trailing(">")
    |> String.trim()
  end

  @spec min_expires(Message.t()) :: pos_integer() | nil
  defp min_expires(response) do
    response |> Message.get("Min-Expires") |> parse_positive()
  end

  @spec contact_param(binary(), binary()) :: pos_integer() | nil
  defp contact_param(value, name) do
    value
    |> String.split(";")
    |> Enum.find_value(fn part ->
      case String.split(String.trim(part), "=", parts: 2) do
        [^name, number] -> parse_positive(number)
        _other -> nil
      end
    end)
  end

  @spec parse_positive(binary() | nil) :: pos_integer() | nil
  defp parse_positive(nil), do: nil

  defp parse_positive(value) do
    case Integer.parse(String.trim(value)) do
      {number, ""} when number > 0 -> number
      _other -> nil
    end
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

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)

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
