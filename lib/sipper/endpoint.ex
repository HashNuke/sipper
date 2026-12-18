defmodule Sipper.Endpoint do
  @moduledoc false
  use GenServer
  use Sipper.Status

  alias Sipper.{Dialog, Message, SecureRoute, Subscription, Transaction, URI}
  alias Sipper.{IncomingRefer, Notifier}
  alias Sipper.TLS.{Policy, Verify}
  alias Sipper.Transport.UDP, as: UDPTransport

  @typep managed_dialog :: %{
           flow: pid(),
           allow: binary(),
           contact: binary() | nil,
           identity: Sipper.Gruu.source() | nil,
           gruu_seen: boolean(),
           transfer_peer: request_source() | nil,
           transfer_local: binary() | nil,
           update?: boolean(),
           timer: Sipper.SessionTimer.negotiation(),
           peer_grant: reference() | nil,
           lost: boolean(),
           prack: nil | :due | :sent,
           final: boolean(),
           rseq: pos_integer() | nil,
           early_target: binary() | nil,
           retry_window: :atomics.atomics_ref() | nil,
           refreshed_at: integer() | nil,
           generation: {reference(), pos_integer()},
           answer_timeout: pos_integer(),
           remote_cseq: non_neg_integer() | nil,
           branch: binary() | nil,
           socket: :ssl.sslsocket() | :gen_tcp.socket() | nil,
           secure: boolean(),
           refer_cseq: binary() | nil
         }
  @typep lookup :: {:discover, URI.t(), integer() | nil}
  @typep resolution ::
           {:ok, {:inet.ip_address(), :inet.port_number()}}
           | {:error, atom() | {:learned_transport, term()}}
  @typep lookup_key :: reference() | {reference(), Sipper.Ack.key()}
  @typep continuation :: {:reply, GenServer.from(), tuple()} | {:offer, Message.t()}
  @typep routing :: %{
           trunk: Sipper.Trunk.t() | nil,
           refer_replays: %{term() => {term(), term(), Message.t(), integer()}},
           refer_channel: reference() | nil,
           notifiers: %{reference() => Notifier.t()},
           subscriptions: %{reference() => Subscription.t()},
           pings: Sipper.StreamProbe.t(),
           probes: Sipper.UdpProbe.t(),
           udp_dialogs: Sipper.UdpDialogs.t(),
           ack_keys: Sipper.Ack.index(),
           tcp_switch: boolean(),
           resolver: Sipper.Discovery.resolver() | nil,
           jobs: %{
             optional(lookup_key()) =>
               {pid(), reference(), continuation(), pid(), integer() | nil, URI.t()}
           },
           answer: {URI.t(), resolution()} | nil
         }
  @opaque t :: state()
  # Shared only with the endpoint's synchronous trunk handlers.
  @typedoc false
  @type state :: %__MODULE__{
          servers: map(),
          acks: %{optional(Sipper.Ack.key()) => {Message.t(), Sipper.AckFields.destination()}},
          t1: pos_integer(),
          t2: pos_integer(),
          managed_dialogs: %{optional(dialog_id()) => managed_dialog()},
          routing: routing()
        }

  defstruct transport: :udp,
            routing: %{
              trunk: nil,
              refer_replays: %{},
              refer_channel: nil,
              notifiers: %{},
              subscriptions: %{},
              pings: %{},
              probes: %{},
              udp_dialogs: %{},
              ack_keys: %{},
              tcp_switch: false,
              resolver: nil,
              jobs: %{},
              answer: nil
            },
            socket: nil,
            ip: nil,
            advertised: nil,
            tls_pool_id: nil,
            stream_dials: %{},
            stream_registry: nil,
            port: nil,
            conns: %{},
            listen_socket: nil,
            listen_port: nil,
            inbound: %{},
            buffers: %{},
            user_agent: "Sipper/0.1",
            id_source: nil,
            t1: 500,
            t2: 4_000,
            t4: 5_000,
            transactions: %{},
            by_ref: %{},
            servers: %{},
            acks: %{},
            owed_answers: %{},
            dialogs: %{},
            managed_dialogs: %{},
            nonce_counts: %{},
            handler: nil,
            tls: [],
            tls_reference: nil,
            tls_sockets: MapSet.new()

  # The account must be able to fence a blocked sender without waiting
  # for the endpoint mailbox or the TLS controller to make progress.
  @doc false
  @spec stream_registry(pid() | nil) :: :ets.tid() | nil
  def stream_registry(nil), do: nil
  def stream_registry(endpoint), do: GenServer.call(endpoint, :stream_registry)

  @doc false
  @spec close_transports(:ets.tid() | nil) :: :ok
  def close_transports(nil), do: :ok

  def close_transports(table) do
    Enum.each(:ets.tab2list(table), fn {_, tcp, _} -> abort_tcp(tcp) end)
  rescue
    ArgumentError -> :ok
  end

  @doc false
  @spec abort_flow_write(:ets.tid() | nil, pid() | nil, pid()) :: :ok
  def abort_flow_write(nil, _, _), do: :ok

  def abort_flow_write(table, endpoint, flow) when is_pid(endpoint) do
    Enum.each(:ets.match_object(table, {:_, :_, flow}), fn {socket, tcp, _} ->
      retire_stream(endpoint, socket, tcp)
    end)
  rescue
    ArgumentError -> :ok
  end

  # Fence the payload even if both OTP TLS processes are stalled. The
  # ordinary socket-loss path retires only this connection generation.
  @doc false
  @spec retire_stream(pid(), :ssl.sslsocket() | :gen_tcp.socket(), :gen_tcp.socket()) :: :ok
  def retire_stream(endpoint, socket, tcp) do
    abort_tcp(tcp)
    send(endpoint, {if(socket == tcp, do: :tcp_closed, else: :ssl_closed), socket})
    :ok
  end

  # Forced retirement cannot wait for an unresponsive reader to drain
  # the inet driver's output queue. Normal transaction close is unchanged.
  @spec abort_tcp(:gen_tcp.socket()) :: :ok
  defp abort_tcp(tcp) do
    :inet.setopts(tcp, linger: {true, 0})
    :gen_tcp.close(tcp)
  end

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts)
  end

  @spec child_spec(keyword()) :: Supervisor.child_spec()
  def child_spec(opts) do
    %{id: Keyword.get(opts, :name, __MODULE__), start: {__MODULE__, :start_link, [opts]}}
  end

  @spec local_port(GenServer.server()) :: integer()
  def local_port(endpoint), do: GenServer.call(endpoint, :local_port)
  @spec transport(GenServer.server()) :: :udp | :tcp
  def transport(endpoint), do: GenServer.call(endpoint, :transport)

  @spec local_ip(GenServer.server()) :: :inet.ip_address()
  def local_ip(endpoint), do: GenServer.call(endpoint, :local_ip)

  @doc false
  @spec monitor_stream(pid(), Sipper.StreamProbe.socket(), Sipper.UdpProbe.spec()) :: :ok
  def monitor_stream(endpoint, socket, spec),
    do: GenServer.cast(endpoint, {:monitor_stream, socket, spec})

  @doc false
  @spec monitor_udp(pid(), Sipper.UdpProbe.spec()) :: :ok
  def monitor_udp(endpoint, spec), do: GenServer.cast(endpoint, {:monitor_udp, spec})

  @doc false
  @spec stop_probe(pid(), reference()) :: :ok
  def stop_probe(endpoint, key), do: GenServer.cast(endpoint, {:stop_probe, key})

  @doc false
  @spec abort_registration(pid(), reference()) :: :ok
  def abort_registration(endpoint, guard),
    do: GenServer.cast(endpoint, {:abort_registration, guard})

  # Allocate correlation before dispatch, even while the endpoint is blocked.
  @doc false
  @spec submit_register(pid(), binary(), keyword()) :: {:ok, reference()}
  def submit_register(endpoint, target, opts) do
    ref = make_ref()
    GenServer.cast(endpoint, {:submit_register, ref, target, opts, self()})
    {:ok, ref}
  end

  @doc false
  @spec submit_options(pid(), binary(), keyword()) :: {:ok, reference()}
  def submit_options(endpoint, target, opts) do
    ref = :atomics.new(1, [])
    GenServer.cast(endpoint, {:submit_options, ref, target, opts, self()})
    {:ok, ref}
  end

  @doc false
  @spec prepare_invite(GenServer.server(), binary(), keyword()) :: reference()
  def prepare_invite(endpoint, target, opts) do
    ref = make_ref()

    route =
      Keyword.take(opts, [
        :destination,
        :tls_reference,
        :commit_before,
        :stop_ref,
        :registered_route
      ])

    GenServer.cast(endpoint, {:prepare_invite, ref, target, route, self()})
    ref
  end

  @doc false
  @spec queue_invite(GenServer.server(), binary(), keyword()) :: reference()
  def queue_invite(endpoint, target, opts) do
    gate = :atomics.new(1, [])
    GenServer.cast(endpoint, {:queue_invite, gate, target, opts, self()})
    gate
  end

  # Only one side can move the handoff out of pending. After the write
  # claims it, the flow must wait for the real transaction disposition.
  @doc false
  @spec withdraw_invite(reference()) :: boolean()
  def withdraw_invite(gate), do: :atomics.compare_exchange(gate, 1, 0, 2) == :ok

  @spec claim_write(reference() | nil, map(), t()) :: boolean()
  defp claim_write(nil, _, _), do: true

  defp claim_write(gate, %{pid: flow}, %{transport: :udp}) do
    Process.alive?(flow) and :atomics.compare_exchange(gate, 1, 0, 1) == :ok
  end

  defp claim_write(gate, %{pid: flow, connection: connection} = record, state) do
    tcp = :ets.lookup_element(state.stream_registry, connection, 2)
    notification = {:writing_invite, gate, connection, tcp}
    send(flow, notification)
    if guard = record[:write_guard], do: send(guard, notification)
    Process.alive?(flow) and :atomics.compare_exchange(gate, 1, 0, 1) == :ok
  end

  @spec request(GenServer.server(), binary(), binary(), keyword()) ::
          {:ok, reference()} | {:error, term()}
  def request(endpoint, method, target, opts) do
    request = {:request, method, target, opts, self()}

    case opts[:options_deadline] do
      nil -> GenServer.call(endpoint, request, 15_000)
      deadline -> request_before(endpoint, request, deadline)
    end
  end

  # A timed out GenServer call can still be queued. The endpoint must
  # independently enforce the same absolute deadline before writing.
  @spec request_before(
          GenServer.server(),
          {:request, binary(), binary(), keyword(), pid()},
          integer()
        ) ::
          {:ok, reference()} | {:error, term()}
  defp request_before(endpoint, request, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining > 0,
      do: GenServer.call(endpoint, request, remaining),
      else: {:error, :options_deadline}
  catch
    :exit, {:timeout, _call} -> {:error, :options_deadline}
  end

  # API-000 and API-001 share one absolute operation cutoff. Unmanaged
  # transactions keep their normal RFC 3261 §17.1.2.2 timers.
  @doc false
  @spec write_open?(integer(), integer() | nil) :: boolean()
  def write_open?(_now, nil), do: true
  def write_open?(now, deadline), do: now < deadline

  @spec check_write(integer() | nil) :: :ok | {:error, :options_deadline}
  defp check_write(deadline) do
    if write_open?(System.monotonic_time(:millisecond), deadline),
      do: :ok,
      else: {:error, :options_deadline}
  end

  @doc false
  @spec prack_fits?(pid(), Message.t()) :: boolean()
  def prack_fits?(endpoint, message) do
    GenServer.call(endpoint, {:prack_fits, message}, 32_000)
  catch
    :exit, _ -> false
  end

  # RFC 7647 §4. Remember either direction for the lifetime of this
  # dialog. Formation Contact remains available separately on the binding.
  @spec remember_gruu(managed_dialog(), binary() | nil) :: managed_dialog()
  defp remember_gruu(binding, uri) do
    %{binding | gruu_seen: Sipper.Gruu.remember(binding.gruu_seen, Sipper.Gruu.marked?(uri))}
  end

  @spec legacy_access(t(), Message.t(), pid()) :: :ok | {:error, :refer_denied}
  defp legacy_access(state, %{method: "REFER"} = request, pid) do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    case state.managed_dialogs[id] do
      %{flow: ^pid, gruu_seen: true} -> {:error, :refer_denied}
      _ -> :ok
    end
  end

  defp legacy_access(_, _, _), do: :ok

  @spec request_message(GenServer.server(), Sipper.Message.t(), keyword()) ::
          {:ok, reference()} | {:error, term()}
  def request_message(endpoint, message, opts) do
    GenServer.call(endpoint, {:request_message, message, opts, self()}, 15_000)
  end

  @spec cancel(GenServer.server(), reference()) :: {:ok, reference()} | {:error, atom()}
  def cancel(endpoint, invite_ref) do
    GenServer.call(endpoint, {:cancel, invite_ref}, 5_000)
  end

  # The account enforces the shared administrative deadline and terminates
  # outstanding workers on expiry. Keep raw Client waits independent.
  @doc false
  @spec managed_cancel(GenServer.server(), reference()) :: {:ok, reference()} | {:error, atom()}
  def managed_cancel(endpoint, ref), do: GenServer.call(endpoint, {:cancel, ref}, 65_000)

  @doc false
  @spec managed_bye(GenServer.server(), Sipper.Dialog.t(), keyword()) ::
          {:ok, reference()} | {:error, term()}
  def managed_bye(endpoint, dialog, opts) do
    GenServer.call(
      endpoint,
      {:bye, dialog, Keyword.put(opts, :notify_request, true), self()},
      65_000
    )
  catch
    :exit, _ -> {:error, :endpoint_unavailable}
  end

  @doc false
  @spec prepare_cancel(GenServer.server(), reference()) ::
          {:ok, :calling | :proceeding, pos_integer()} | :final
  def prepare_cancel(endpoint, ref), do: GenServer.call(endpoint, {:prepare_cancel, ref}, 65_000)

  @doc false
  @spec abort_async(GenServer.server(), reference()) :: :ok
  def abort_async(endpoint, ref), do: GenServer.cast(endpoint, {:abort, ref})

  @doc false
  @spec expire_cancel(GenServer.server(), reference()) :: :expired | :final
  def expire_cancel(endpoint, ref), do: GenServer.call(endpoint, {:expire_cancel, ref}, 65_000)

  @doc false
  @spec abort(GenServer.server(), reference()) :: :ok
  def abort(endpoint, ref) do
    GenServer.call(endpoint, {:abort, ref}, 5_000)
  end

  @doc false
  @spec ack_fits?(GenServer.server(), reference(), Message.t(), keyword()) :: boolean()
  def ack_fits?(endpoint, ref, response, opts) do
    GenServer.call(endpoint, {:ack_fits, ref, response, opts}, 32_000)
  catch
    :exit, _ -> false
  end

  @spec ack(GenServer.server(), reference(), Sipper.Message.t(), keyword()) ::
          {:ok, map()} | {:error, atom() | {:transport_error, term()}}
  def ack(endpoint, invite_ref, response, opts) do
    GenServer.call(endpoint, {:ack, invite_ref, response, opts, self()}, 5_000)
  end

  # Keep the caller alive through the maximum 31.5 s decision window.
  # Bound automatic cleanup too, so a timed-out request cannot commit later.
  @doc false
  @spec managed_ack(GenServer.server(), reference(), Message.t(), keyword()) ::
          {:ok, map()} | {:error, atom() | {:transport_error, term()}}
  def managed_ack(endpoint, invite_ref, response, opts) do
    opts = Keyword.put_new(opts, :commit_before, System.monotonic_time(:millisecond) + 31_500)
    GenServer.call(endpoint, {:ack, invite_ref, response, opts, self()}, 32_000)
  catch
    :exit, _ -> {:error, :endpoint_unavailable}
  end

  @spec bye(GenServer.server(), Sipper.Dialog.t(), keyword()) ::
          {:ok, reference()} | {:error, term()}
  def bye(endpoint, dialog, opts) do
    GenServer.call(endpoint, {:bye, dialog, opts, self()}, 5_000)
  end

  @spec dialog(GenServer.server(), reference(), Sipper.Message.t()) ::
          {:ok, Sipper.Dialog.t()} | {:error, atom()}
  def dialog(endpoint, invite_ref, response) do
    GenServer.call(endpoint, {:dialog, invite_ref, response}, 5_000)
  end

  @spec request_info(GenServer.server(), reference()) :: {:ok, map()} | {:error, atom()}
  def request_info(endpoint, ref) do
    GenServer.call(endpoint, {:request_info, ref}, 5_000)
  end

  @spec forget_dialog(pid(), Dialog.t()) :: :ok
  def forget_dialog(endpoint, dialog), do: GenServer.call(endpoint, {:forget_dialog, dialog})

  @spec answer_change(GenServer.server(), term(), Message.t(), integer(), reference()) ::
          {:ok, binary() | nil} | {:error, atom()}
  def answer_change(endpoint, key, response, deadline, stop_ref),
    do: GenServer.call(endpoint, {:answer_change, key, response, deadline, stop_ref})

  @spec respond(GenServer.server(), term(), Sipper.Message.t()) ::
          {:ok, Sipper.Message.t()} | {:error, atom()}
  def respond(endpoint, server_key, %Message{} = response) do
    GenServer.call(endpoint, {:respond, server_key, response}, 5_000)
  end

  @spec accept_loop(port(), pid()) :: :ok
  defp accept_loop(listen_socket, parent) do
    case :gen_tcp.accept(listen_socket) do
      {:ok, socket} ->
        :gen_tcp.controlling_process(socket, parent)
        send(parent, {:tcp_accepted, socket})
        accept_loop(listen_socket, parent)

      {:error, :closed} ->
        :ok

      {:error, _reason} ->
        accept_loop(listen_socket, parent)
    end
  end

  @impl true
  @spec init(keyword()) :: {:ok, t()} | {:stop, term()} | {:error, term()}
  def init(opts) do
    ip = Keyword.get(opts, :ip, {127, 0, 0, 1})
    port = Keyword.get(opts, :port, 0)
    transport = Keyword.get(opts, :transport, :udp)

    cond do
      transport == :tcp -> start_tcp(ip, port, opts)
      transport == :tls -> start_tls(ip, port, opts)
      true -> start_udp(ip, port, opts)
    end
  end

  @spec initial_routing(keyword()) :: routing()
  defp initial_routing(opts) do
    %{
      __MODULE__.__struct__().routing
      | refer_channel: opts[:refer_channel],
        resolver: opts[:dialog_resolver],
        tcp_switch: Keyword.get(opts, :tcp_switch, false)
    }
  end

  @spec start_tls(:inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:stop, term()}
  defp start_tls(ip, port, opts) do
    state = %__MODULE__{
      transport: :tls,
      routing: %{__MODULE__.__struct__().routing | refer_channel: opts[:refer_channel]},
      stream_registry: :ets.new(:sipper_tls_transports, [:set, :protected]),
      ip: ip,
      advertised: Keyword.get(opts, :advertised),
      tls_pool_id: Keyword.get(opts, :tls_pool_id),
      port: port,
      listen_port: port,
      tls: Keyword.get(opts, :tls, []),
      tls_reference: Keyword.get(opts, :tls_reference),
      user_agent: Keyword.get(opts, :user_agent, "Sipper/0.1"),
      id_source: Keyword.get(opts, :id_source, &default_id/0),
      handler: Keyword.get(opts, :handler),
      t1: Keyword.get(opts, :t1, 500),
      t2: Keyword.get(opts, :t2, 4_000),
      t4: Keyword.get(opts, :t4, 5_000)
    }

    case Keyword.get(opts, :tls_listen) do
      nil ->
        {:ok, state}

      listen_opts ->
        listen_tls(state, ip, port, listen_opts)
    end
  end

  @spec listen_tls(t(), :inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:stop, term()}
  defp listen_tls(state, ip, port, listen_opts) do
    socket_opts = [:binary, active: false, packet: :raw, reuseaddr: true, ip: ip]

    case :ssl.listen(port, socket_opts ++ listen_opts) do
      {:ok, listen_socket} ->
        {:ok, {_listen_ip, bound}} = :ssl.sockname(listen_socket)
        parent = self()
        spawn_link(fn -> tls_accept_loop(listen_socket, parent) end)

        {:ok,
         %{
           state
           | socket: listen_socket,
             listen_socket: listen_socket,
             listen_port: bound,
             port: bound
         }}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @spec tls_accept_loop(:ssl.sslsocket() | port(), pid()) :: :ok
  defp tls_accept_loop(listen_socket, parent) do
    case :ssl.transport_accept(listen_socket) do
      {:ok, transport_socket} ->
        case :ssl.handshake(transport_socket, 5_000) do
          {:ok, socket} ->
            :ssl.controlling_process(socket, parent)
            send(parent, {:tls_accepted, socket})
            tls_accept_loop(listen_socket, parent)

          {:error, _reason} ->
            tls_accept_loop(listen_socket, parent)
        end

      {:error, :closed} ->
        :ok

      {:error, _reason} ->
        tls_accept_loop(listen_socket, parent)
    end
  end

  @spec start_tcp(:inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, term()}
  defp start_tcp(ip, port, opts) do
    case :gen_tcp.listen(port, [
           :binary,
           active: false,
           packet: :raw,
           reuseaddr: true,
           ip: ip
         ]) do
      {:ok, listen_socket} ->
        {:ok, bound_port} = :inet.port(listen_socket)
        parent = self()
        spawn_link(fn -> accept_loop(listen_socket, parent) end)

        state = %__MODULE__{
          transport: :tcp,
          stream_registry: :ets.new(:sipper_streams, [:set, :protected]),
          socket: listen_socket,
          listen_socket: listen_socket,
          listen_port: bound_port,
          port: bound_port,
          ip: ip,
          advertised: Keyword.get(opts, :advertised),
          tls_pool_id: Keyword.get(opts, :tls_pool_id),
          user_agent: Keyword.get(opts, :user_agent, "Sipper/0.1"),
          id_source: Keyword.get(opts, :id_source, &default_id/0),
          handler: Keyword.get(opts, :handler),
          t1: Keyword.get(opts, :t1, 500),
          t2: Keyword.get(opts, :t2, 4_000),
          t4: Keyword.get(opts, :t4, 5_000),
          routing: initial_routing(opts)
        }

        {:ok, state}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec start_udp(:inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, term()}
  defp start_udp(ip, port, opts) do
    case :gen_udp.open(port, [:binary, active: true, ip: ip]) do
      {:ok, socket} ->
        {:ok, bound_port} = :inet.port(socket)

        state = %__MODULE__{
          socket: socket,
          ip: ip,
          advertised: Keyword.get(opts, :advertised),
          tls_pool_id: Keyword.get(opts, :tls_pool_id),
          port: bound_port,
          user_agent: Keyword.get(opts, :user_agent, "Sipper/0.1"),
          id_source: Keyword.get(opts, :id_source, &default_id/0),
          handler: Keyword.get(opts, :handler),
          t1: Keyword.get(opts, :t1, 500),
          t2: Keyword.get(opts, :t2, 4_000),
          t4: Keyword.get(opts, :t4, 5_000),
          routing: initial_routing(opts)
        }

        {:ok, state}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), t()) :: {:reply, term(), t()} | {:noreply, t()}
  def handle_call(
        {:listen, dispatcher, peer, opts, channel, lease},
        {account, _},
        %{handler: {:managed, account}} = state
      ) do
    {result, state} = Sipper.Trunk.install(state, dispatcher, peer, opts, channel, lease)
    {:reply, result, state}
  end

  def handle_call({:invitation, %Sipper.Invitation{} = i, action}, {caller, _}, state) do
    {result, state} = Sipper.Trunk.command(state, i, action, caller)
    {:reply, result, state}
  end

  def handle_call(:stream_registry, _from, state), do: {:reply, state.stream_registry, state}

  def handle_call(:local_port, _from, %{transport: transport} = state)
      when transport in [:tcp, :tls] do
    {:reply, state.listen_port || state.port, state}
  end

  def handle_call(:local_port, _from, state), do: {:reply, state.port, state}
  def handle_call(:local_ip, _from, state), do: {:reply, state.ip, state}
  def handle_call(:transport, _from, state), do: {:reply, state.transport, state}

  def handle_call({:request, method, target, opts, pid}, _from, state) do
    submit_request(state, method, target, opts, pid)
  end

  def handle_call({:prack_fits, message}, _from, state) do
    bytes = message |> prepare_message(state) |> Message.encode() |> IO.iodata_length()
    {:reply, fits_transport?(state.transport, bytes), state}
  end

  def handle_call({:request_message, message, opts, pid} = command, from, state) do
    {reply, state} = request_message(state, message, opts, pid)
    dialog_reply(state, command, from, reply)
  end

  def handle_call({:cancel, invite_ref}, _from, state) do
    {reply, state} = cancel_transaction(state, invite_ref)
    {:reply, reply, state}
  end

  # Freeze fresh authentication attempts while leaving this transaction
  # alive for the first provisional, its final response and ACK processing.
  def handle_call({:prepare_cancel, ref}, _from, state) do
    case state.by_ref[ref] do
      %{tx: %{kind: :client_invite, state: phase} = tx} = record
      when phase in [:calling, :proceeding] ->
        record = %{record | auth: nil}
        {:reply, {:ok, phase, tx.t1}, store_invite(state, record)}

      _other ->
        {:reply, :final, state}
    end
  end

  # Serialize expiry against the INVITE final. Do not remove a record
  # after its 2xx has entered Accepted but before the flow receives it.
  def handle_call({:expire_cancel, ref}, _from, state) do
    case state.by_ref[ref] do
      %{tx: %{kind: :client_invite, state: :proceeding, branch: branch}, auth: nil} ->
        state = retire_dialogs(state, branch, %{})

        {:reply, :expired,
         %{
           state
           | transactions: Map.delete(state.transactions, {branch, "INVITE"}),
             by_ref: Map.delete(state.by_ref, ref)
         }}

      _other ->
        {:reply, :final, state}
    end
  end

  def handle_call({:abort, ref}, _from, state), do: {:reply, :ok, abort_request(state, ref)}

  def handle_call({:ack_fits, ref, response, opts}, {caller, _}, state) do
    fits =
      with {:ok, record} <- ack_context(state, ref, caller),
           :ok <- valid_ack(record, response) do
        dialog = Dialog.from_response(record.request, response)
        ack = build_ack(state, record, dialog, opts)
        fits_transport?(state.transport, IO.iodata_length(Message.encode(ack)))
      else
        _ -> false
      end

    {:reply, fits, state}
  end

  def handle_call({:ack, invite_ref, response, opts, _pid} = command, {caller, _} = from, state) do
    with {:ok, record} <- ack_context(state, invite_ref, caller),
         :ok <- valid_ack(record, response) do
      dialog = Dialog.from_response(record.request, response)
      key = Sipper.Ack.key(response)

      choice = Sipper.AckFields.choose(Map.get(state.acks, key), :fresh)
      allowed? = Sipper.Ack.fresh_allowed?(record.defer_ack, record.deferred_acks[key])

      case {choice, allowed?} do
        {:fresh, false} ->
          {:reply, {:error, :unknown_dialog}, state}

        {:fresh, true} ->
          {result, state} = build_and_send_ack(state, record, dialog, response, opts, key)
          dialog_reply(flush_deferred(state, record, key, result), command, from, result)

        {cached, _} ->
          cached_ack_reply(state, dialog, cached, record.managed_invite?)
      end
    else
      :error -> {:reply, {:error, :unknown_transaction}, state}
      {:error, reason} -> {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:bye, dialog, opts, pid} = command, from, state) do
    dialog = current_target(state, dialog, pid)

    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}

    with true <-
           Sipper.Update.send_bye?(opts[:notify_request] == true, Map.has_key?(state.dialogs, id)),
         {:ok, dialog, route} <-
           SecureRoute.resolve(dialog, opts[:tls_route], false, opts[:commit_before]),
         opts = Keyword.merge(opts, route),
         next = route[:dialog_proxy] || Dialog.routing(dialog).destination,
         opts = pin_dialog(opts, next, opts[:authorized_hop], opts[:tls_route]),
         {:ok, destination} <- destination(state, next, opts) do
      opts = cleanup_options(opts, dialog, next, destination)
      request = Dialog.request(dialog, "BYE", body: opts[:body])
      {reply, state} = send_bye(state, request, opts, pid, destination, dialog)
      {:reply, reply, state}
    else
      false -> {:reply, {:error, :peer_ended}, state}
      {:error, reason} -> dialog_reply(state, command, from, {:error, reason})
    end
  end

  def handle_call({:dialog, invite_ref, response}, _from, state) do
    case Map.fetch(state.by_ref, invite_ref) do
      {:ok, record} -> {:reply, {:ok, Dialog.from_response(record.request, response)}, state}
      :error -> {:reply, {:error, :unknown_transaction}, state}
    end
  end

  def handle_call({:request_info, ref}, _from, state) do
    case Map.fetch(state.by_ref, ref) do
      {:ok, record} ->
        signed? =
          case record[:auth] do
            %{signed: signed} -> map_size(signed) > 0
            _other -> false
          end

        {:reply, {:ok, %{request: record.request, tx: record.tx, signed?: signed?}}, state}

      :error ->
        {:reply, {:error, :unknown_transaction}, state}
    end
  end

  def handle_call({:forget_dialog, dialog}, {flow, _}, state) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}

    case state.managed_dialogs[id] do
      %{flow: ^flow} when not is_map_key(state.dialogs, id) ->
        {:reply, :ok, put_in(state.managed_dialogs[id].lost, true)}

      %{flow: ^flow} ->
        {:reply, :ok, remove_dialog(state, dialog)}

      _ ->
        {:reply, :ok, state}
    end
  end

  def handle_call({:answer_change, key, response, deadline, stop_ref}, {flow, _}, state) do
    with %{change_flow: ^flow, tx: %{state: phase}} = record when phase in [:trying, :proceeding] <-
           state.servers[key],
         true <- current_change?(state, record),
         true <- commit_allowed?(System.monotonic_time(:millisecond), deadline),
         {:ok, record} <- current_timer(state, record) do
      response = refresh_response(state, record, timer_headers(record, response))
      prepared = prepare_response(response, record.request, record.source, record.to_tag)
      {tx, [{:send_response, ^prepared}]} = Transaction.respond(record.tx, prepared)

      cond do
        not fits_transport?(state.transport, IO.iodata_length(Message.encode(prepared))) ->
          {:reply, {:error, :limit}, state}

        not Sipper.Call.may_send?(stop_ref, :accept) ->
          {:reply, {:error, :expired_exchange}, state}

        send_response(state, record.source, prepared) == :ok ->
          state = commit_timer(state, record)
          record = completed_change(%{record | tx: tx}, key, state.t1)
          {state, target} = commit_remote_target(state, record.request, prepared)
          {:reply, {:ok, target}, apply_server_effects(state, key, record, [])}

        true ->
          {:reply, {:error, :transport}, state}
      end
    else
      {:error, status, headers} ->
        record = state.servers[key]
        refusal = Message.response(record.request, status, Message.reason_phrase(status), headers)
        {_, state} = respond_to_server(state, key, record, refusal)
        send(flow, {:change_final, key, status})
        {:reply, {:error, :expired_exchange}, state}

      _ ->
        {:reply, {:error, :expired_exchange}, state}
    end
  end

  def handle_call({:respond, server_key, response}, _from, state) do
    case Map.fetch(state.servers, server_key) do
      {:ok, record} ->
        {reply, state} = respond_to_server(state, server_key, record, response)
        {:reply, reply, state}

      :error ->
        {:reply, {:error, :unknown_transaction}, state}
    end
  end

  @spec check_flow_before_dial(binary(), Sipper.RegistrationRoute.t() | nil) ::
          :ok | {:error, :flow_lost | :transport}
  defp check_flow_before_dial(method, %{stop: stop} = route)
       when method in ["INVITE", "OPTIONS"] do
    cond do
      :atomics.get(stop, 1) != 0 -> {:error, :transport}
      Sipper.RegistrationRoute.live?(route) -> :ok
      route[:retry] -> {:error, :transport}
      true -> {:error, :flow_lost}
    end
  end

  defp check_flow_before_dial(_, _), do: :ok

  @spec submit_request(t(), binary(), binary(), keyword(), pid()) ::
          {:reply, {:ok, reference()} | {:error, term()}, t()}
  defp submit_request(state, method, target, opts, pid) do
    with :ok <- check_write(opts[:options_deadline]),
         :ok <- check_flow_before_dial(method, opts[:registered_route]),
         {:ok, destination} <- destination(state, target, opts),
         {:ok, state} <- ensure_transport(state, destination, opts) do
      message = build_request(state, method, target, opts)
      {reply, state} = do_request_message(state, message, opts, pid, destination)
      {:reply, reply, state}
    else
      {:dial, destination} -> begin_stream_dial(state, destination, opts, pid)
      {:error, reason} -> {:reply, {:error, reason}, state}
    end
  end

  @impl true
  @spec handle_cast(
          {:transfer, Sipper.Transfer.t(), reference(), pid(), reference(),
           Sipper.TransferRoute.t()}
          | {:accept_refer, IncomingRefer.t(), reference(), reference()}
          | {:recheck_notifier, reference()}
          | {:notify_status, reference(), 100..699}
          | {:refer_reply, term(), binary(), 403 | 603}
          | {:retire_transfer, reference()}
          | {:drain_transfer, Sipper.Transfer.t(), reference()}
          | {:prepare_invite, reference(), binary(), keyword(), pid()}
          | {:queue_invite, reference(), binary(), keyword(), pid()}
          | {:withdraw_register, reference(), pid()}
          | {:abort, reference()}
          | {:monitor_stream, Sipper.StreamProbe.socket(), Sipper.UdpProbe.spec()}
          | {:monitor_udp, Sipper.UdpProbe.spec()}
          | {:stop_probe, reference()}
          | {:abort_registration, reference()}
          | {:submit_register, reference(), binary(), keyword(), pid()}
          | {:submit_options, reference(), binary(), keyword(), pid()},
          t()
        ) :: {:noreply, t()}
  def handle_cast({:transfer, handle, channel, owner, gate, plan}, state) do
    id = state.id_source.() <> "@sipper"
    tag = state.id_source.()
    now = System.monotonic_time(:millisecond)
    sub = Subscription.start(handle, channel, owner, gate, plan, {id, tag}, now)
    {:noreply, submit_transfer(state, sub)}
  end

  def handle_cast({:accept_refer, inc, channel, gate}, state) do
    n = Notifier.start(inc, channel, gate)
    {:noreply, begin_notifier(put_in(state.routing.notifiers[channel], n), n)}
  end

  def handle_cast({:recheck_notifier, channel}, state) do
    with %Notifier{} = n <- state.routing.notifiers[channel],
         false <- Notifier.live?(n.inc.plan, n.gate) do
      {:noreply, finish_notifier(state, n, Subscription.failure(:no_gruu, :notify))}
    else
      _ -> {:noreply, state}
    end
  end

  def handle_cast({:notify_status, channel, status}, state) do
    case state.routing.notifiers[channel] do
      %{terminal: false} = n -> {:noreply, send_notify(state, n, status, false)}
      _ -> {:noreply, state}
    end
  end

  def handle_cast({:refer_reply, key, tag, status}, state) do
    case state.servers[key] do
      %{to_tag: ^tag, request: req, tx: %{state: phase}} when phase in [:trying, :proceeding] ->
        {:noreply, dialog_response(state, key, req, status)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_cast({:drain_transfer, handle, channel}, state) do
    next = state |> retire_transfer(channel) |> retire_notifier(channel)
    send(handle.account, {:transfer_retired, handle.ref, channel})
    {:noreply, next}
  end

  def handle_cast({:retire_transfer, ref}, state), do: {:noreply, retire_transfer(state, ref)}

  def handle_cast({:queue_invite, gate, target, opts, flow}, state) do
    opts = Keyword.put(opts, :write_gate, gate)
    {:reply, result, next} = submit_request(state, "INVITE", target, opts, flow)
    # A concurrent withdrawal guard may only retire a still-claimed
    # write. Mark completion before publishing the result to the flow.
    :atomics.compare_exchange(gate, 1, 1, 3)
    send(flow, {:invite_submission, gate, result})
    {:noreply, next}
  end

  def handle_cast({:prepare_invite, ref, target, opts, flow}, state) do
    with true <- Process.alive?(flow) and Sipper.Call.may_send?(opts[:stop_ref], :accept),
         :ok <- check_write(opts[:commit_before]),
         :ok <- check_flow_before_dial("INVITE", opts[:registered_route]),
         {:ok, destination} <- destination(state, target, opts),
         :ok <- check_destination(state, destination) do
      if Map.has_key?(state.conns, conn_key(state, destination, opts)) do
        send(flow, {:sipper, ref, :stream_ready})
        {:noreply, state}
      else
        {:reply, {:ok, ^ref}, next} =
          begin_stream_dial(state, destination, Keyword.put(opts, :probe_ref, ref), flow)

        {:noreply, next}
      end
    else
      false ->
        {:noreply, state}

      {:error, reason} ->
        send(flow, {:sipper, ref, {:transport_error, reason}})
        {:noreply, state}
    end
  end

  def handle_cast({:submit_register, ref, target, opts, flow}, state) do
    opts = Keyword.put(opts, :register_ref, ref)
    destination = opts[:destination]
    key = conn_key(state, destination, opts)

    cond do
      not registration_ready?(flow, opts) ->
        {:noreply, state}

      state.transport == :udp and opts[:outbound_identity] != nil ->
        udp_registration(state, flow, ref, target, opts)

      reliable_transport?(state.transport) and not Map.has_key?(state.conns, key) ->
        dial_registration(state, flow, ref, target, opts)

      true ->
        submit_registration(state, flow, ref, target, opts)
    end
  end

  def handle_cast({:submit_options, ref, target, opts, account}, state) do
    if Process.alive?(account) and probe_active?(ref) do
      opts = Keyword.put(opts, :probe_ref, ref)

      case submit_request(state, "OPTIONS", target, opts, account) do
        {:reply, {:ok, ^ref}, state} ->
          {:noreply, state}

        {:reply, {:error, reason}, state} ->
          send(account, {:sipper, ref, {:submission_error, reason}})
          {:noreply, state}
      end
    else
      {:noreply, state}
    end
  end

  def handle_cast({:monitor_stream, socket, spec}, state) do
    live = socket in Map.values(state.conns)
    {:noreply, update_in(state.routing.pings, &Sipper.StreamProbe.enable(&1, socket, spec, live))}
  end

  def handle_cast({:monitor_udp, spec}, %{transport: :udp} = state) do
    {:noreply, update_in(state.routing.probes, &Sipper.UdpProbe.enable(&1, spec))}
  end

  def handle_cast({:stop_probe, key}, state) do
    state = update_in(state.routing.pings, &Sipper.StreamProbe.remove(&1, key))
    {:noreply, update_in(state.routing.probes, &Sipper.UdpProbe.remove(&1, key))}
  end

  def handle_cast({:abort_registration, guard}, state) do
    state = update_in(state.routing.pings, &Sipper.StreamProbe.remove(&1, guard))
    state = update_in(state.routing.probes, &Sipper.UdpProbe.remove(&1, guard))

    state =
      Enum.reduce(state.stream_dials, state, fn
        {ref, %{registration: {^guard, _, _}}}, acc -> cancel_stream_dial(acc, ref)
        _, acc -> acc
      end)

    next =
      Enum.reduce(state.by_ref, state, fn
        {ref, %{registration_guard: ^guard, tx: %{state: phase}}}, acc
        when phase in [:trying, :proceeding] ->
          abort_request(acc, ref)

        _, acc ->
          acc
      end)

    {:noreply, next}
  end

  def handle_cast({:withdraw_register, ref, flow}, state) do
    next = abort_request(state, ref)
    send(flow, {:sipper, ref, :withdrawn})
    {:noreply, next}
  end

  def handle_cast({:abort, ref}, state), do: {:noreply, abort_request(state, ref)}

  @spec registration_ready?(pid(), keyword()) :: boolean()
  defp registration_ready?(flow, opts) do
    available = :atomics.get(opts[:registration_gate], 1) == 0
    guard = opts[:registration_guard]

    live =
      Sipper.RegistrationPolicy.live?(System.monotonic_time(:millisecond), :atomics.get(guard, 2))

    # The endpoint observes TLS loss before the binding can withdraw queued
    # refreshes. Check the same stream guard before dialing and at handoff.
    stream = opts[:registration_stream_guard]
    lost = is_reference(stream) and :atomics.get(stream, 1) == 1
    stopped = :atomics.get(guard, 1) == 1
    allowed = Sipper.RegistrationPolicy.write?(stopped, opts[:expires] == 0, live, lost)

    Sipper.RegistrationPolicy.resume?(available, Process.alive?(flow), allowed)
  end

  @spec dial_registration(t(), pid(), reference(), binary(), keyword()) :: {:noreply, t()}
  defp dial_registration(state, flow, ref, target, opts) do
    guard = opts[:registration_guard]
    deadline = min(:atomics.get(guard, 2), System.monotonic_time(:millisecond) + 5000)
    dial = Keyword.merge(opts, probe_ref: ref, commit_before: deadline)

    case check_destination(state, opts[:destination]) do
      :ok ->
        {:reply, {:ok, ^ref}, next} = begin_stream_dial(state, opts[:destination], dial, flow)
        {:noreply, put_in(next.stream_dials[ref][:registration], {guard, target, opts})}

      {:error, reason} ->
        send(flow, {:sipper, ref, {:transport_error, reason}})
        {:noreply, state}
    end
  end

  # Each UDP edge has a dedicated endpoint. Allocate before closing the old
  # socket so even a same-destination recovery changes the association.
  @spec udp_registration(t(), pid(), reference(), binary(), keyword()) :: {:noreply, t()}
  defp udp_registration(state, flow, ref, target, opts) do
    case replace_socket(state, opts[:replace_udp]) do
      {:ok, next} ->
        contact =
          if opts[:expires] == 0,
            do: opts[:contact],
            else: default_contact_uri(next, opts) <> ";ob"

        send(flow, {:sipper, ref, {:edge_contact, contact}})
        submit_registration(next, flow, ref, target, Keyword.put(opts, :contact, contact))

      {:error, reason} ->
        send(flow, {:sipper, ref, {:transport_error, reason}})
        {:noreply, state}
    end
  end

  @spec replace_socket(t(), boolean() | nil) :: {:ok, t()} | {:error, term()}
  defp replace_socket(state, true) do
    with {:ok, socket} <- :gen_udp.open(0, [:binary, active: true, ip: state.ip]) do
      {:ok, port} = :inet.port(socket)
      Sipper.UdpDialogs.close_unused(state.routing.udp_dialogs, state.socket)
      {:ok, %{state | socket: socket, port: port}}
    end
  end

  defp replace_socket(state, _), do: {:ok, state}

  @spec submit_registration(t(), pid(), reference(), binary(), keyword()) :: {:noreply, t()}
  defp submit_registration(state, flow, ref, target, opts) do
    case submit_request(state, "REGISTER", target, Keyword.put(opts, :stream_ready, true), flow) do
      {:reply, {:ok, ^ref}, next} ->
        {:noreply, next}

      {:reply, {:error, reason}, next} ->
        send(flow, {:sipper, ref, {:transport_error, reason}})
        {:noreply, next}
    end
  end

  @spec begin_notifier(t(), Notifier.t()) :: t()
  defp begin_notifier(state, n) do
    inc = n.inc
    record = state.servers[inc.key]

    {flow, stop, _, _} = inc.reservation
    contact = {"Contact", "<#{inc.plan.local}>"}

    routes =
      for value <- Message.get_all(inc.request, "Record-Route"), do: {"Record-Route", value}

    response = Message.response(inc.request, 200, "OK", [contact | routes])
    final = prepare_response(response, inc.request, inc.source, inc.tag)

    with %{to_tag: tag, tx: tx} when tag == inc.tag <- record,
         {tx, [{:send_response, ^final}]} <- Transaction.respond(tx, final),
         true <- reservation_live?(state, n),
         :ok <- send_response(state, inc.source, final) do
      next =
        state
        |> pin_notifier(n)
        |> cache_refer(inc.key, record, final)
        |> apply_server_effects(inc.key, cancel_trying(%{record | tx: tx}), [])

      notify_owner(n, :accepted)
      send(flow, {:refer_commit, stop, true})
      send_notify(next, n, 100, false)
    else
      _ ->
        send(flow, {:refer_commit, stop, false})

        next =
          if record && record.to_tag == inc.tag,
            do: dialog_response(state, inc.key, inc.request, 403),
            else: state

        kind = if Notifier.live?(inc.plan, n.gate), do: :refer_denied, else: :no_gruu
        finish_notifier(next, n, Subscription.failure(kind, :refer))
    end
  end

  @spec reservation_live?(t(), Notifier.t()) :: boolean()
  defp reservation_live?(state, n) do
    inc = n.inc
    {flow, stop, owner, original} = inc.reservation
    binding = state.managed_dialogs[inc.relation]

    with %{flow: related, transfer_local: local, lost: false} <- binding,
         %{remote_target: remote} <- state.dialogs[inc.relation],
         true <-
           related == inc.call.flow and local == inc.plan.local and remote == inc.plan.remote,
         true <- Enum.all?([owner, flow, related, inc.handle.account], &Process.alive?/1),
         true <- Sipper.Call.may_send?(stop, :accept) and Sipper.Call.may_send?(original, :accept) do
      Notifier.live?(inc.plan, n.gate) and System.monotonic_time(:millisecond) < inc.deadline
    else
      _ -> false
    end
  end

  @spec pin_notifier(t(), Notifier.t()) :: t()
  defp pin_notifier(%{transport: :udp} = state, n) do
    pin = %{socket: state.socket, port: state.port, monitor: n.channel}

    case state.routing.udp_dialogs[n.dialog.call_id] do
      %{retiring: _, socket: socket} when socket == state.socket ->
        put_in(state.routing.udp_dialogs[n.dialog.call_id], pin)

      _ ->
        state
    end
  end

  defp pin_notifier(state, _), do: state

  @spec notify_owner(Notifier.t(), Sipper.Transfer.event()) :: :ok
  defp notify_owner(n, event) do
    send(n.inc.handle.account, {:transfer_event, n.inc.handle.ref, n.channel, event})
    :ok
  end

  @spec send_notify(t(), Notifier.t(), 100..699, boolean()) :: t()
  defp send_notify(state, n, code, timeout) do
    plan = n.inc.plan
    route = Sipper.RegistrationRoute.retry(plan.route)
    timeout = timeout or System.monotonic_time(:millisecond) >= n.deadline

    opts = [
      registered_route: route,
      tls_reference: route.reference,
      notifier: n.channel,
      notify_timeout: timeout
    ]

    {req, next, event} = Notifier.request(n, code, timeout)

    with true <- Notifier.live?(plan, n.gate),
         :ok <-
           if(Notifier.capacity?(next.terminal, map_size(n.pending) >= 32), do: :ok, else: :limit),
         {{:ok, ref}, updated} <- do_request_message(state, req, opts, self(), route.destination) do
      n = put_in(next.pending[ref], event)
      if not timeout and code in 101..199, do: notify_owner(n, {:progress, code})
      put_in(updated.routing.notifiers[n.channel], n)
    else
      {{:error, :notify_expired}, _} -> send_notify(state, n, n.latest, true)
      :limit -> put_in(state.routing.notifiers[n.channel], %{n | deferred: true, latest: code})
      false -> finish_notifier(state, n, Subscription.failure(:no_gruu, :notify))
      _ -> finish_notifier(state, n, Subscription.failure(:transport, :notify))
    end
  end

  @spec check_notifier_write(t(), map(), atom()) :: :ok | {:error, :no_gruu | :notify_expired}
  defp check_notifier_write(state, %{notifier: channel} = record, kind)
       when is_reference(channel) do
    case state.routing.notifiers[channel] do
      nil ->
        {:error, :no_gruu}

      n ->
        cond do
          not Notifier.live?(n.inc.plan, n.gate) ->
            {:error, :no_gruu}

          kind == :new and not record.notify_timeout and
              System.monotonic_time(:millisecond) >= n.deadline ->
            {:error, :notify_expired}

          true ->
            :ok
        end
    end
  end

  defp check_notifier_write(_, _, _), do: :ok

  @spec notify_result(t(), reference(), term()) :: t()
  defp notify_result(state, ref, event) do
    case Enum.find(state.routing.notifiers, fn {_, n} -> Map.has_key?(n.pending, ref) end) do
      nil -> state
      {_, n} -> apply_notify_result(state, n, ref, event)
    end
  end

  @spec apply_notify_result(t(), Notifier.t(), reference(), term()) :: t()
  defp apply_notify_result(state, _, _, {:response, %{status: code}}) when code < 200, do: state

  defp apply_notify_result(state, n, ref, event) do
    result =
      if Notifier.live?(n.inc.plan, n.gate),
        do: Notifier.result(n, ref, event),
        else: {:done, Subscription.failure(:no_gruu, :notify)}

    case result do
      :keep ->
        next = %{n | pending: Map.delete(n.pending, ref)}
        state = put_in(state.routing.notifiers[n.channel], next)

        if next.deferred and not next.terminal,
          do: send_notify(state, next, next.latest, false),
          else: state

      {:done, event} ->
        finish_notifier(state, n, event)
    end
  end

  @spec finish_notifier(t(), Notifier.t(), Sipper.Transfer.event()) :: t()
  defp finish_notifier(state, n, event) do
    notify_owner(n, event)
    retire_notifier(state, n.channel)
  end

  @spec retire_notifier(t(), reference()) :: t()
  defp retire_notifier(state, channel) do
    case Map.pop(state.routing.notifiers, channel) do
      {nil, _} ->
        state

      {n, rest} ->
        Process.cancel_timer(n.timer)
        if state.transport == :udp, do: send(self(), {:release_refer, n.dialog.call_id, channel})

        Enum.reduce(Map.keys(n.pending), put_in(state.routing.notifiers, rest), fn ref, acc ->
          abort_request(acc, ref)
        end)
    end
  end

  @spec submit_transfer(t(), Subscription.t()) :: t()
  defp submit_transfer(state, sub) do
    case Sipper.TransferRoute.current(sub.plan) do
      nil -> advance_transfer(state, {sub, [Subscription.failure(:no_gruu, :refer)]})
      plan -> submit_current_transfer(state, sub, plan)
    end
  end

  @spec submit_current_transfer(t(), Subscription.t(), Sipper.TransferRoute.t()) :: t()
  defp submit_current_transfer(state, sub, plan) do
    sub = %{sub | plan: plan}
    route = plan.route

    opts = [
      from_tag: sub.tag,
      call_id: sub.id,
      contact: plan.local,
      from_uri: plan.dialog.local_uri,
      destination: route.destination,
      registered_route: route,
      tls_reference: route.reference,
      transfer_ref: sub.channel,
      options_owner: sub.owner,
      headers: Sipper.TransferRoute.headers(plan)
    ]

    state = put_in(state.routing.subscriptions[sub.channel], sub)

    cond do
      not transfer_live?(sub) ->
        advance_transfer(state, {sub, [Subscription.failure(:no_gruu, :refer)]})

      route.transport == :tls and
          state.conns[conn_key(state, route.destination, opts)] != route.socket ->
        advance_transfer(state, {sub, [Subscription.failure(:transport, :refer)]})

      true ->
        case submit_request(state, "REFER", plan.remote, opts, self()) do
          {:reply, {:ok, _}, next} ->
            advance_transfer(
              next,
              {Subscription.written(sub, System.monotonic_time(:millisecond), state.t1), []}
            )

          {:reply, {:error, :transfer_changed}, next} ->
            rebuild_transfer(next, sub)

          {:reply, {:error, _}, next} ->
            advance_transfer(next, {sub, [Subscription.failure(:transport, :refer)]})
        end
    end
  end

  @spec rebuild_transfer(t(), Subscription.t()) :: t()
  defp rebuild_transfer(state, sub) do
    if System.monotonic_time(:millisecond) < sub.rebuild_until do
      submit_transfer(state, sub)
    else
      advance_transfer(state, {sub, [Subscription.failure(:no_gruu, :refer)]})
    end
  end

  @spec transfer_live?(Subscription.t()) :: boolean()
  defp transfer_live?(sub) do
    :atomics.get(sub.gate, 1) == 0 and Process.alive?(sub.owner) and
      Sipper.Gruu.contact(sub.plan.route, sub.plan.secure) == sub.plan.local
  end

  @spec advance_transfer(t(), {Subscription.t(), [Sipper.Transfer.event()]}) :: t()
  defp advance_transfer(state, {sub, events}) do
    ref = sub.channel

    for event <- events,
        do: send(sub.handle.account, {:transfer_event, sub.handle.ref, sub.channel, event})

    if match?({:ended, _}, List.last(events)) do
      retire_transfer(state, ref)
    else
      if sub.timer, do: Process.cancel_timer(sub.timer)

      timer =
        unless sub.terminal,
          do: :erlang.start_timer(sub.deadline, self(), {:subscription, ref}, abs: true)

      put_in(state.routing.subscriptions[ref], %{sub | timer: timer})
    end
  end

  @spec retire_transfer(t(), reference()) :: t()
  defp retire_transfer(state, ref) do
    case Map.pop(state.routing.subscriptions, ref) do
      {nil, _} ->
        state

      {sub, remaining} ->
        if sub.timer, do: Process.cancel_timer(sub.timer)
        state = abort_request(put_in(state.routing.subscriptions, remaining), ref)

        if state.transport == :udp do
          Process.send_after(self(), {:release_refer, sub.id, ref}, 64 * state.t1)
        end

        state
    end
  end

  @spec abort_request(t(), reference()) :: t()
  defp abort_request(state, ref) do
    state = cancel_stream_dial(state, ref)

    case Map.fetch(state.by_ref, ref) do
      {:ok, record} ->
        Enum.each(record.timer_refs, fn {_name, {_ms, timer}} -> Process.cancel_timer(timer) end)
        key = {Message.top_via_branch(record.request), record.request.method}
        state = retire_dialogs(state, record.tx.branch, %{})

        %{
          state
          | transactions: Map.delete(state.transactions, key),
            by_ref: Map.delete(state.by_ref, ref)
        }

      :error ->
        state
    end
  end

  @impl true
  @spec handle_info(term(), t()) :: {:noreply, t()}
  def handle_info(
        {:trunk_drain, channel},
        %{routing: %{trunk: %{channel: channel}}, handler: {:managed, account}} = state
      ) do
    next = Sipper.Trunk.drain(state)
    send(account, {:trunk_drained, channel})
    {:noreply, next}
  end

  def handle_info({:trunk_down, monitor, :process, _, _}, state),
    do: {:noreply, Sipper.Trunk.down(state, monitor)}

  def handle_info({:timeout, timer, {:invitation, ref}}, state),
    do: {:noreply, Sipper.Trunk.timeout(state, ref, timer)}

  def handle_info({:tcp_accepted, socket}, state) do
    :inet.setopts(socket, active: true)
    peer = tcp_peer(socket)
    {:noreply, %{state | inbound: Map.put(state.inbound, peer, socket)}}
  end

  def handle_info({:tls_accepted, socket}, state) do
    :ssl.setopts(socket, active: true)
    peer = tcp_peer(socket)
    tls_sockets = MapSet.put(state.tls_sockets, socket)
    {:noreply, %{state | inbound: Map.put(state.inbound, peer, socket), tls_sockets: tls_sockets}}
  end

  def handle_info({:ssl, socket, data}, state) do
    {:noreply, stream_data(state, socket, data)}
  end

  def handle_info({:ssl_closed, socket}, state) do
    {:noreply, fail_tcp_socket(state, socket, :closed)}
  end

  def handle_info({:ssl_error, socket, reason}, state) do
    {:noreply, fail_tcp_socket(state, socket, reason)}
  end

  def handle_info({:tcp, socket, data}, state) do
    {:noreply, stream_data(state, socket, data)}
  end

  def handle_info({:tcp_closed, socket}, state) do
    {:noreply, fail_tcp_socket(state, socket, :closed)}
  end

  def handle_info({:tcp_error, socket, reason}, state) do
    {:noreply, fail_tcp_socket(state, socket, reason)}
  end

  def handle_info({:timeout, timer, {:ping, socket, g}}, state) do
    pings =
      Sipper.StreamProbe.tick(
        state.routing.pings,
        socket,
        g,
        timer,
        state.buffers[socket] == "\r",
        fn ->
          transport_send(state, socket, "\r\n\r\n")
        end
      )

    {:noreply, probe_outcome(state, socket, pings)}
  end

  def handle_info({:check_pong, socket, timer}, state) do
    if Sipper.StreamProbe.missing?(state.routing.pings, socket, timer),
      do: {:noreply, probe_outcome(state, socket, :failed)},
      else: {:noreply, state}
  end

  def handle_info({:timeout, timer, {:pong, socket, g}}, state) do
    pings =
      Sipper.StreamProbe.timeout(
        state.routing.pings,
        socket,
        g,
        timer,
        Map.get(state.buffers, socket, "")
      )

    {:noreply, probe_outcome(state, socket, pings)}
  end

  def handle_info({:timeout, timer, {:stun, key}}, state) do
    {:noreply,
     update_in(state.routing.probes, &Sipper.UdpProbe.tick(&1, state.socket, key, timer))}
  end

  def handle_info({:udp_error, socket, _}, %{socket: socket} = state) do
    {:noreply, update_in(state.routing.probes, &Sipper.UdpProbe.socket_error/1)}
  end

  def handle_info({:udp, socket, ip, port, <<byte, _::binary>> = data}, %{socket: socket} = state)
      when byte in [0, 1] do
    {:noreply,
     update_in(state.routing.probes, &Sipper.UdpProbe.receive_packet(&1, {ip, port}, data))}
  end

  # Leave Timer D and server replay windows intact after CallFlow exits.
  def handle_info({{:udp_call, id}, monitor, :process, _, _}, state) do
    Process.send_after(self(), {:release_udp, id, monitor}, max(32_000, 64 * state.t1))
    {:noreply, state}
  end

  def handle_info({:release_udp, id, monitor}, state) do
    {:noreply,
     update_in(
       state.routing.udp_dialogs,
       &Sipper.UdpDialogs.release(&1, id, monitor, state.socket)
     )}
  end

  def handle_info({:release_refer, id, ref}, state) do
    case state.routing.udp_dialogs[id] do
      %{monitor: ^ref} -> {:noreply, release_refer(state, id, ref)}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:udp, socket, ip, port, data}, state) do
    case Message.parse(data, framing: :datagram) do
      {:ok, message, _rest} ->
        state =
          cond do
            not Sipper.UdpDialogs.accept?(
              state.routing.udp_dialogs,
              message,
              socket,
              state.socket
            ) ->
              state

            Message.response?(message) ->
              handle_response(state, message, {ip, port})

            true ->
              handle_request(state, message, {ip, port})
          end

        {:noreply, state}

      {:error, _reason} ->
        {:noreply, state}

      {:incomplete, _} ->
        {:noreply, state}
    end
  end

  def handle_info({:retry_ready, ref, token, ready}, state) do
    case state.by_ref[ref] do
      %{retry_wait: {^token, timer}} = waiting ->
        Process.cancel_timer(timer)
        {:noreply, resume_challenge(state, Map.delete(waiting, :retry_wait), ready)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:timer, key, name}, state) do
    case Map.fetch(state.transactions, key) do
      {:ok, %{retry_wait: _} = record} when name == :d ->
        {:noreply, retire_challenge(state, key, record)}

      {:ok, record} ->
        record = %{record | timer_refs: Map.delete(record.timer_refs, name)}
        {tx, effects} = Transaction.timer(record.tx, name)
        {tx, effects} = retransmit_probe(state, record, tx, effects)
        state = apply_client_effects(state, key, %{record | tx: tx}, effects)
        {:noreply, state}

      :error ->
        {:noreply, state}
    end
  end

  def handle_info({:decision_limit, flow, key, deadline}, state) do
    case state.servers[key] do
      %{change_flow: ^flow, decision: timer, decision_at: previous, tx: %{state: phase}}
      when phase in [:trying, :proceeding] and deadline < previous ->
        Process.cancel_timer(timer)
        next = :erlang.start_timer(deadline, self(), {:decision, key}, abs: true)
        {:noreply, put_in(state.servers[key].decision, next)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:timeout, timer, {:decision, key}}, state) do
    case state.servers[key] do
      %{decision: ^timer, tx: %{state: phase}} = record when phase in [:trying, :proceeding] ->
        status = if record.request.method == "UPDATE", do: 504, else: 488
        response = Message.response(record.request, status, Message.reason_phrase(status))
        {_, next} = respond_to_server(state, key, record, response)
        send(record.change_flow, {:change_final, key, status})
        {:noreply, next}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:timeout, timer, {:repeat_success, key}}, state) do
    case state.servers[key] do
      %{success: {^timer, interval}} = record ->
        send_response(state, record.source, record.tx.last_response)
        next = schedule_success(record, key, min(2 * interval, state.t2))
        {:noreply, put_in(state.servers[key], next)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:server_timer, key, name}, state) do
    case Map.fetch(state.servers, key) do
      {:ok, record} ->
        if name == :l and not is_nil(record[:success]) do
          Process.cancel_timer(elem(record.success, 0))
          send(record.change_flow, {:server_complete, key, true})
        end

        if name == :h and is_pid(record[:change_flow]),
          do: send(record.change_flow, {:server_complete, key, false})

        record = %{record | timer_refs: Map.delete(record.timer_refs, name)}
        {tx, effects} = Transaction.timer(record.tx, name)
        {:noreply, apply_server_effects(state, key, %{record | tx: tx}, effects)}

      :error ->
        {:noreply, state}
    end
  end

  def handle_info({:server_trying, key}, state) do
    case Map.fetch(state.servers, key) do
      {:ok, %{tx: %{state: :trying, last_response: nil}} = record} ->
        response = Message.response(record.request, 100, "Trying", [])
        {_reply, state} = respond_to_server(state, key, record, response)
        {:noreply, state}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:stream_handoff, ref, socket}, state) do
    case state.stream_dials[ref] do
      nil ->
        close_stream(state.transport, socket)
        {:noreply, state}

      dial ->
        send(dial.worker, {:transfer, ref})
        {:noreply, put_in(state.stream_dials[ref].socket, socket)}
    end
  end

  def handle_info({:stream_dialed, ref, result}, state) do
    case Map.pop(state.stream_dials, ref) do
      {nil, _} ->
        with {:ok, {socket, _}} <- result, do: close_stream(state.transport, socket)
        {:noreply, state}

      {dial, rest} ->
        Process.demonitor(dial.monitor, [:flush])
        complete_dial(%{state | stream_dials: rest}, dial, ref, result)
    end
  end

  def handle_info({:expire_answers, ref}, state), do: {:noreply, clear_answers(state, ref)}

  def handle_info({{:dialog_dns, key}, monitor, :process, pid, reason}, state) do
    case state.routing.jobs[key] do
      {^pid, ^monitor, continuation, caller, deadline, _} ->
        answer =
          case reason do
            {:resolved, result} -> result
            _ -> {:error, :dns_unavailable}
          end

        {:noreply, lookup_result(state, key, continuation, caller, deadline, answer)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:DOWN, monitor, :process, _pid, _reason}, state) do
    case Enum.find(state.stream_dials, fn {_ref, dial} -> dial.monitor == monitor end) do
      nil ->
        {:noreply, clear_monitored_answers(state, monitor)}

      {ref, dial} ->
        close_handoff(state.transport, dial)
        next = %{state | stream_dials: Map.delete(state.stream_dials, ref)}

        if dial[:dialog_job] do
          complete_dial(next, %{dial | socket: nil}, ref, {:error, :closed})
        else
          send(dial.account, {:sipper, ref, dial_failure(state.transport)})
          {:noreply, next}
        end
    end
  end

  def handle_info({:timeout, timer, {:notifier, channel}}, state) do
    case state.routing.notifiers[channel] do
      %{timer: ^timer, terminal: false} = n -> {:noreply, send_notify(state, n, n.latest, true)}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:sipper, ref, event}, state) do
    case state.routing.subscriptions[ref] do
      nil ->
        {:noreply,
         Sipper.TrunkDialog.result(state, ref, event) || notify_result(state, ref, event)}

      sub ->
        {:noreply, advance_transfer(state, Subscription.result(sub, event))}
    end
  end

  def handle_info({:timeout, timer, {:subscription, ref}}, state) do
    case state.routing.subscriptions[ref] do
      %{timer: ^timer} = sub ->
        {:noreply, advance_transfer(state, Subscription.expire(sub))}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  @spec format_status(map()) :: map()
  def format_status(status), do: Sipper.Status.redact(status)

  @spec message_destination(t(), Sipper.Message.t(), keyword()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}}
          | {:error, atom() | {:learned_transport, term()} | lookup()}
  @spec check_destination(t(), {:inet.ip_address(), :inet.port_number()}) ::
          :ok | {:error, :unreachable_bind}
  defp check_destination(%{handler: {:managed, _}, ip: bind}, {ip, _}) do
    if Sipper.Account.bind_allows?(bind, ip), do: :ok, else: {:error, :unreachable_bind}
  end

  defp check_destination(_, _), do: :ok

  @spec ensure_transport(t(), {:inet.ip_address(), :inet.port_number()}, keyword()) ::
          {:ok, t()} | {:error, term()} | {:dial, {:inet.ip_address(), :inet.port_number()}}
  defp ensure_transport(state, destination, opts) do
    with :ok <- check_destination(state, destination),
         do: open_transport(state, destination, opts)
  end

  @spec open_transport(t(), {:inet.ip_address(), :inet.port_number()}, keyword()) ::
          {:ok, t()} | {:error, term()} | {:dial, {:inet.ip_address(), :inet.port_number()}}
  defp open_transport(%__MODULE__{transport: :udp} = state, _destination, _opts),
    do: {:ok, state}

  defp open_transport(%__MODULE__{transport: :tls} = state, destination, opts) do
    case Map.get(state.conns, conn_key(state, destination, opts)) do
      nil ->
        cond do
          opts[:stream_ready] -> {:error, :stream_lost_before_write}
          opts[:options_owner] -> {:dial, destination}
          true -> connect_tls(state, destination, opts)
        end

      socket ->
        # A queued submission can precede ssl_closed after the socket
        # has already gone away. No write has been claimed here.
        prepared = opts[:stream_ready]

        case :ssl.sockname(socket) do
          {:ok, {_, local_port}} -> {:ok, %{state | port: local_port}}
          {:error, _} when prepared == true -> {:error, :stream_lost_before_write}
          {:error, _} = failure -> failure
        end
    end
  end

  defp open_transport(%__MODULE__{transport: :tcp} = state, {ip, port} = destination, opts) do
    case Map.get(state.conns, destination) do
      nil ->
        connect_unprepared(state, ip, port, opts)

      _socket ->
        {:ok, state}
    end
  end

  @spec connect_unprepared(t(), :inet.ip_address(), :inet.port_number(), keyword()) ::
          {:ok, t()} | {:error, term()}
  defp connect_unprepared(state, ip, port, opts) do
    destination = {ip, port}

    if opts[:stream_ready] do
      {:error, :stream_lost_before_write}
    else
      case :gen_tcp.connect(
             ip,
             port,
             [:binary, active: true, packet: :raw, nodelay: true, ip: state.ip],
             5_000
           ) do
        {:ok, socket} ->
          {:ok, %{state | conns: Map.put(state.conns, destination, socket)}}

        {:error, reason} ->
          {:error, {:transport_error, reason}}
      end
    end
  end

  # Only the endpoint can install a socket. The worker performs the blocking
  # handshake and hands off a passive connection. It never writes SIP.
  @typep tls_key ::
           {{:inet.ip_address(), :inet.port_number()}, {binary() | nil, reference() | nil}}
  @typep tls_connection :: {:ssl.sslsocket(), :gen_tcp.socket()}
  @typep stream_key :: tls_key() | {:inet.ip_address(), :inet.port_number()}
  @typep stream_result :: tls_result() | {:ok, {:gen_tcp.socket(), :gen_tcp.socket()}}
  @typep tls_result :: {:ok, tls_connection()} | {:error, term()}
  @spec begin_stream_dial(t(), {:inet.ip_address(), :inet.port_number()}, keyword(), pid()) ::
          {:reply, {:ok, reference()}, t()}
  defp begin_stream_dial(state, destination, opts, account) do
    endpoint = self()
    ref = opts[:probe_ref] || make_ref()
    key = conn_key(state, destination, opts)

    config =
      {state.ip, state.tls, opts[:options_deadline] || opts[:commit_before], opts[:stop_ref]}

    {worker, monitor} =
      spawn_monitor(fn ->
        worker = self()
        guardian = spawn(fn -> guard_worker(worker, account, endpoint) end)

        receive do
          {:protected, ^guardian} ->
            result =
              with {:ok, socket} <- prepare_stream_dial(key, config),
                   do: transfer_socket(socket, endpoint, ref)

            send(endpoint, {:stream_dialed, ref, result})
        end
      end)

    dial = %{worker: worker, monitor: monitor, account: account, key: key, socket: nil}
    {:reply, {:ok, ref}, %{state | stream_dials: Map.put(state.stream_dials, ref, dial)}}
  end

  @doc false
  @spec dial_allowed?(boolean(), integer(), integer() | nil) :: boolean()
  def dial_allowed?(false, _, _), do: false
  def dial_allowed?(true, now, deadline), do: write_open?(now, deadline)

  @doc false
  @spec prepare_stream_dial(
          stream_key(),
          {:inet.ip_address(), keyword(), integer() | nil, reference() | nil}
        ) :: stream_result()
  def prepare_stream_dial(key, {ip, tls, deadline, stop}) do
    allowed = Sipper.Call.may_send?(stop, :accept)

    if dial_allowed?(allowed, System.monotonic_time(:millisecond), deadline),
      do: dial_stream(key, {ip, tls, deadline}),
      else: {:error, :expired_exchange}
  end

  @spec dial_stream(stream_key(), {:inet.ip_address(), keyword(), integer() | nil}) ::
          stream_result()
  defp dial_stream({ip, port}, {bind_ip, _, deadline}) when is_integer(port) do
    limit = System.monotonic_time(:millisecond) + 5_000
    timeout = remaining_ms(min(deadline || limit, limit))
    opts = [:binary, active: false, ip: bind_ip, nodelay: true]

    case connect_before_expiry(ip, port, opts, timeout) do
      {:ok, tcp} -> {:ok, {tcp, tcp}}
      {:error, reason} -> {:error, {:transport_error, reason}}
    end
  end

  defp dial_stream(key, config), do: dial_tls(key, config)

  # Register the passive socket before ownership changes, so either the
  # worker's exit or the endpoint's cancellation path can always close it.
  @spec transfer_socket(
          tls_connection() | {:gen_tcp.socket(), :gen_tcp.socket()},
          pid(),
          reference()
        ) :: stream_result()
  defp transfer_socket({socket, tcp} = connection, endpoint, ref) do
    send(endpoint, {:stream_handoff, ref, socket})

    receive do
      {:transfer, ^ref} ->
        module = if socket == tcp, do: :gen_tcp, else: :ssl
        with :ok <- module.controlling_process(socket, endpoint), do: {:ok, connection}
    end
  end

  @spec close_stream(:tcp | :tls, :ssl.sslsocket() | :gen_tcp.socket()) :: :ok | {:error, term()}
  defp close_stream(:tcp, socket), do: :gen_tcp.close(socket)
  defp close_stream(:tls, socket), do: :ssl.close(socket, 0)

  @spec close_handoff(:tcp | :tls, map()) :: :ok
  defp close_handoff(_, %{socket: nil}), do: :ok

  defp close_handoff(transport, %{socket: socket}) do
    close_stream(transport, socket)
    :ok
  end

  # The endpoint can itself be stalled or killed during shutdown.
  @doc false
  @spec guard_worker(pid(), pid(), pid()) :: :ok
  def guard_worker(worker, requester, endpoint) do
    worker_ref = Process.monitor(worker)
    Process.monitor(requester)
    Process.monitor(endpoint)

    if Process.alive?(endpoint) and Process.alive?(requester),
      do: send(worker, {:protected, self()})

    receive do
      {:DOWN, ^worker_ref, :process, _, _} ->
        :ok

      {:DOWN, _, :process, _, _} ->
        Process.exit(worker, :kill)
        :ok
    end
  end

  @spec cancel_stream_dial(t(), reference()) :: t()
  defp cancel_stream_dial(state, ref) do
    case Map.pop(state.stream_dials, ref) do
      {nil, _rest} ->
        state

      {dial, rest} ->
        Process.demonitor(dial.monitor, [:flush])
        Process.exit(dial.worker, :kill)
        close_handoff(state.transport, dial)
        %{state | stream_dials: rest}
    end
  end

  @spec complete_dial(t(), map(), reference(), stream_result()) :: {:noreply, t()}
  defp complete_dial(state, %{dialog_job: {key, continuation}} = dial, _ref, result) do
    {event, next} = finish_stream_dial(state, dial.key, result)

    answer =
      if event == :stream_ready, do: {:ok, dial.key}, else: {:error, {:learned_transport, event}}

    {:noreply, deliver_lookup(next, key, continuation, answer)}
  end

  defp complete_dial(state, %{registration: {_, target, opts}} = dial, ref, result) do
    if registration_ready?(dial.account, opts) do
      case finish_stream_dial(state, dial.key, result) do
        {:stream_ready, next} ->
          submit_registration(next, dial.account, ref, target, opts)

        {event, next} ->
          send(dial.account, {:sipper, ref, event})
          {:noreply, next}
      end
    else
      close_handoff(state.transport, dial)
      {:noreply, state}
    end
  end

  defp complete_dial(state, dial, ref, result) do
    {event, next} = finish_stream_dial(state, dial.key, result)
    send(dial.account, {:sipper, ref, event})
    {:noreply, next}
  end

  @spec finish_stream_dial(t(), stream_key(), stream_result()) ::
          {:stream_ready
           | {:transport_error, :closed}
           | {:tls_error, :tls_identity | :tls_handshake}, t()}
  defp finish_stream_dial(%{transport: :tcp} = state, key, {:ok, {tcp, tcp}}) do
    with false <- Map.has_key?(state.conns, key),
         :ok <- :inet.setopts(tcp, active: true) do
      {:stream_ready, %{state | conns: Map.put(state.conns, key, tcp)}}
    else
      result ->
        :gen_tcp.close(tcp)
        if result == true, do: {:stream_ready, state}, else: {{:transport_error, :closed}, state}
    end
  end

  defp finish_stream_dial(state, key, {:ok, socket}) do
    case install_tls(state, key, socket) do
      {:ok, next} -> {:stream_ready, next}
      {:error, _reason} -> {{:transport_error, :closed}, state}
    end
  end

  defp finish_stream_dial(state, _key, {:error, {:transport_error, _reason}}),
    do: {{:transport_error, :closed}, state}

  defp finish_stream_dial(state, _key, {:error, {:tls_identity, _reason}}),
    do: {{:tls_error, :tls_identity}, state}

  defp finish_stream_dial(state, _key, {:error, :expired_exchange}),
    do: {{:transport_error, :closed}, state}

  defp finish_stream_dial(state, _key, {:error, _reason}),
    do: {dial_failure(state.transport), state}

  @spec dial_failure(:tcp | :tls) :: {:transport_error, :closed} | {:tls_error, :tls_handshake}
  defp dial_failure(:tcp), do: {:transport_error, :closed}
  defp dial_failure(:tls), do: {:tls_error, :tls_handshake}

  @spec connect_tls(t(), {:inet.ip_address(), :inet.port_number()}, keyword()) ::
          {:ok, t()} | {:error, term()}
  defp connect_tls(state, destination, opts) do
    key = conn_key(state, destination, opts)

    deadline = opts[:options_deadline] || opts[:commit_before]

    with {:ok, socket} <- dial_tls(key, {state.ip, state.tls, deadline}) do
      install_tls(state, key, socket)
    end
  end

  @spec dial_tls(tls_key(), {:inet.ip_address(), keyword(), integer() | nil}) :: tls_result()
  defp dial_tls({{ip, port}, {reference, _profile}}, {bind_ip, tls, deadline})
       when is_binary(reference) do
    {policy, tls} = Keyword.pop(tls, :sipper_policy, :tls13)
    {source_port, tls} = Keyword.pop(tls, :sipper_source_port, 0)

    tls_opts =
      tls ++
        Policy.options(policy) ++
        [
          :binary,
          active: false,
          verify: :verify_peer,
          server_name_indication: String.to_charlist(reference),
          customize_hostname_check: [match_fun: fn _reference, _presented -> true end],
          verify_fun: {&Verify.verify_fun/3, reference}
        ]

    open_tls(ip, port, {bind_ip, source_port}, tls_opts, deadline)
  end

  defp dial_tls(_key, _config), do: {:error, :tls_identity_required}

  @spec install_tls(t(), tls_key(), tls_connection()) :: {:ok, t()} | {:error, term()}
  defp install_tls(state, key, {socket, tcp}) do
    with false <- Map.has_key?(state.conns, key),
         {:ok, {_, local_port}} <- :ssl.sockname(socket),
         :ok <- :ssl.setopts(socket, active: true) do
      true = :ets.insert(state.stream_registry, {socket, tcp, nil})

      {:ok,
       %{
         state
         | conns: Map.put(state.conns, key, socket),
           tls_sockets: MapSet.put(state.tls_sockets, socket),
           port: local_port
       }}
    else
      duplicate_or_error ->
        :ssl.close(socket)
        if duplicate_or_error == true, do: {:ok, state}, else: duplicate_or_error
    end
  end

  # RFC 3263 §4.3. Only TCP setup errors may advance to another candidate.
  # After TCP connects, even a close or timeout can be a TLS refusal.
  @spec open_tls(
          :inet.ip_address(),
          :inet.port_number(),
          {:inet.ip_address(), :inet.port_number()},
          list(),
          integer() | nil
        ) ::
          tls_result()
  defp open_tls(ip, port, {bind_ip, source_port}, tls_opts, deadline) do
    limit = System.monotonic_time(:millisecond) + 5_000
    cutoff = min(deadline || limit, limit)
    tcp_opts = [:binary, active: false, ip: bind_ip, port: source_port, nodelay: true]

    case connect_before_expiry(ip, port, tcp_opts, remaining_ms(cutoff)) do
      {:ok, tcp} ->
        case :ssl.connect(tcp, tls_opts, remaining_ms(cutoff)) do
          {:ok, socket} ->
            {:ok, {socket, tcp}}

          {:error, reason} ->
            :gen_tcp.close(tcp)
            {:error, tls_connect_error(reason)}
        end

      {:error, reason} ->
        {:error, {:transport_error, reason}}
    end
  end

  @spec connect_before_expiry(:inet.ip_address(), :inet.port_number(), list(), non_neg_integer()) ::
          {:ok, :gen_tcp.socket()} | {:error, term()}
  defp connect_before_expiry(_, _, _, 0), do: {:error, :timeout}

  defp connect_before_expiry(ip, port, opts, timeout),
    do: :gen_tcp.connect(ip, port, opts, timeout)

  @spec remaining_ms(integer()) :: non_neg_integer()
  defp remaining_ms(cutoff), do: max(0, cutoff - System.monotonic_time(:millisecond))

  @spec tls_connect_error(term()) :: {:tls_identity, :mismatch} | {:tls_handshake, term()}
  defp tls_connect_error({:bad_cert, :tls_identity}), do: {:tls_identity, :mismatch}

  defp tls_connect_error({:tls_alert, {:handshake_failure, message}} = reason) do
    if String.contains?(to_string(message), "tls_identity") do
      {:tls_identity, :mismatch}
    else
      {:tls_handshake, reason}
    end
  end

  defp tls_connect_error(reason), do: {:tls_handshake, reason}

  defp message_destination(state, message, opts) do
    case URI.parse(message.request_uri) do
      %URI{scheme: "sips"} when state.transport != :tls -> {:error, :sips_not_supported}
      _ -> routed_destination(state, message, opts)
    end
  end

  @spec routed_destination(t(), Message.t(), keyword()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}}
          | {:error, atom() | {:learned_transport, term()} | lookup()}
  defp routed_destination(state, message, opts) do
    case opts[:dialog_target] do
      nil ->
        if opts[:destination] do
          {:ok, opts[:destination]}
        else
          destination(state, message.request_uri, opts)
        end

      target ->
        # RFC 3262 §4. Keep the early dialog target and validate its
        # transport even when the admitted socket supplies the address.
        pinned = pin_dialog(Keyword.take(opts, [:commit_before]), target, opts[:prack_hop], nil)
        destination(state, target, pinned)
    end
  end

  @spec cancel_transaction(t(), reference()) :: {term(), t()}
  defp cancel_transaction(state, invite_ref) do
    case Map.fetch(state.by_ref, invite_ref) do
      {:ok, record} -> cancel_record(state, record)
      :error -> {{:error, :unknown_transaction}, state}
    end
  end

  @spec cancel_record(t(), map()) :: {term(), t()}
  defp cancel_record(state, record) do
    with :ok <- cancellable(record),
         {:ok, opts} <- cancel_options(state, record) do
      cancel =
        Transaction.cancel_for(record.request)
        |> Sipper.SessionTimer.advertise(record.session_timer)

      {reply, state} = do_request_message(state, cancel, opts, record.pid, record.destination)

      case reply do
        {:ok, cancel_ref} -> {reply, mark_cancel_sent(state, record, cancel_ref)}
        _ -> {reply, state}
      end
    else
      {:error, reason} -> {{:error, reason}, state}
    end
  end

  @spec cancel_options(t(), map()) :: {:ok, keyword()} | {:error, :no_connection}
  defp cancel_options(%{transport: :tls} = state, record) do
    {_, {service, _}} = record.conn_key
    live = delivery_allowed?(state, record, record.connection)

    with {:ok, name} <- SecureRoute.cancel_reference(live, service),
         do: {:ok, [tls_reference: name]}
  end

  defp cancel_options(_, _), do: {:ok, []}

  @spec admit_change(t(), Dialog.t() | binary() | nil, pid()) :: :ok | {:error, :busy}
  defp admit_change(_, nil, _), do: :ok

  defp admit_change(state, %Dialog{remote_tag: leg}, flow), do: admit_change(state, leg, flow)

  defp admit_change(state, leg, flow) do
    active =
      Enum.any?(state.servers, fn {_, record} ->
        record[:change_flow] == flow and Message.from_tag(record.request) == leg and
          change_pending?(record)
      end)

    if active, do: {:error, :busy}, else: :ok
  end

  @spec change_pending?(map()) :: boolean()
  defp change_pending?(%{request: %{method: "UPDATE"}} = r),
    do: r.tx.state in [:trying, :proceeding]

  defp change_pending?(r),
    do: Sipper.OfferAnswer.awaiting_ack?(r.tx.state, Map.has_key?(r, :success))

  @spec request_message(t(), Sipper.Message.t(), keyword(), pid()) ::
          {{:ok, reference()} | {:error, term()}, t()}
  defp request_message(state, message, opts, pid) do
    with :ok <- legacy_access(state, message, pid),
         :ok <- admit_change(state, opts[:reinvite] || opts[:update_leg], pid),
         {:ok, message, opts} <- route_change(state, message, opts, pid),
         {:ok, destination} <- message_destination(state, message, opts),
         {:ok, state} <- ensure_transport(state, destination, opts) do
      do_request_message(state, message, opts, pid, destination)
    else
      {:error, reason} -> {{:error, reason}, state}
    end
  end

  @typep hop ::
           {Sipper.Credential.service_key() | nil,
            {:inet.ip_address(), :inet.port_number()} | nil}

  @doc false
  @spec cleanup_hop?(hop(), hop()) :: boolean()
  def cleanup_hop?({service, initial}, {service, current}), do: initial === current
  def cleanup_hop?(_, _), do: false

  @spec cleanup_options(
          keyword(),
          Dialog.t(),
          binary(),
          {:inet.ip_address(), :inet.port_number()}
        ) ::
          keyword()
  defp cleanup_options(opts, dialog, next, destination) do
    scoped =
      cond do
        opts[:tls_route] ->
          match?({:ok, _, _}, SecureRoute.plan(dialog, opts[:tls_route], true))

        opts[:authorized_hop] ->
          cleanup_hop?(opts[:authorized_hop], {Sipper.Account.service_key(next), destination})

        true ->
          true
      end

    Keyword.put(opts, :credentials, SecureRoute.cleanup_credentials(scoped, opts[:credentials]))
  end

  @spec send_bye(
          t(),
          Sipper.Message.t(),
          keyword(),
          pid(),
          {:inet.ip_address(), :inet.port_number()},
          Sipper.Dialog.t()
        ) ::
          {term(), t()}
  defp send_bye(state, request, opts, pid, destination, dialog) do
    case ensure_transport(state, destination, opts) do
      {:ok, state} ->
        {reply, state} = do_request_message(state, request, opts, pid, destination)
        state = if match?({:ok, _}, reply), do: remove_dialog(state, dialog), else: state
        {reply, state}

      {:error, reason} ->
        {{:error, reason}, state}
    end
  end

  @spec current_target(t(), Dialog.t() | nil, pid()) :: Dialog.t() | nil
  defp current_target(_, nil, _), do: nil

  defp current_target(state, dialog, flow) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}

    case {state.managed_dialogs[id], state.dialogs[id]} do
      {%{flow: ^flow}, %Dialog{remote_target: target}} ->
        %{dialog | remote_target: target}

      {%{flow: ^flow, early_target: target}, nil} when is_binary(target) ->
        %{dialog | remote_target: target}

      _ ->
        dialog
    end
  end

  # Publish accepted Contacts from the endpoint in the same mailbox
  # order as REFER delivery. CallFlow may still be waiting for its ACK.
  @spec publish_contact(t(), dialog_id(), Message.t(), binary() | nil) :: t()
  defp publish_contact(state, id, message, target) do
    case {state.handler, state.managed_dialogs[id], Dialog.remote_target(message)} do
      {{:managed, account}, %{flow: flow}, local} when is_binary(local) ->
        send(flow, {:local_refresh, id, local})
        send(account, {:committed_contact, state.routing.refer_channel, flow, id, local, target})
        put_in(state.managed_dialogs[id].transfer_local, local)

      _ ->
        state
    end
  end

  @spec commit_remote_target(t(), Message.t(), Message.t()) :: {t(), binary() | nil}
  defp commit_remote_target(state, request, response) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}
    {n, _} = Message.cseq(request)
    state = remember_contacts(state, id, request, response)

    previous = state.managed_dialogs[id][:refreshed_at]
    newer = is_nil(previous) or previous < n

    current =
      (state.dialogs[id] && state.dialogs[id].remote_target) ||
        state.managed_dialogs[id][:early_target]

    valid = SecureRoute.refresh_contact?(request)
    target = Sipper.Update.commit_target(newer and valid, current, Dialog.remote_target(request))

    if newer and valid and Map.has_key?(state.managed_dialogs, id) do
      next =
        if state.dialogs[id],
          do: put_in(state.dialogs[id].remote_target, target),
          else: put_in(state.managed_dialogs[id].early_target, target)

      next = publish_contact(next, id, response, target)
      {put_in(next.managed_dialogs[id].refreshed_at, n), target}
    else
      {state, target}
    end
  end

  @spec prack_route(t(), keyword()) :: Dialog.t() | nil
  defp prack_route(state, opts) do
    with %Dialog{} = dialog <- opts[:prack_dialog],
         id = {dialog.call_id, dialog.local_tag, dialog.remote_tag},
         %{generation: generation, final: final} <- state.managed_dialogs[id],
         true <- Sipper.Update.refresh_prack?(final, generation == opts[:invite_generation]) do
      dialog
    else
      _ -> nil
    end
  end

  @spec route_change(t(), Message.t(), keyword(), pid()) ::
          {:ok, Message.t(), keyword()} | {:error, atom()}
  defp route_change(state, message, opts, pid) do
    original = opts[:reinvite] || opts[:update_dialog] || prack_route(state, opts)

    case current_target(state, original, pid) do
      ^original ->
        {:ok, message, opts}

      current ->
        with {:ok, dialog, route} <-
               SecureRoute.resolve(current, opts[:tls_route], false, opts[:commit_before]) do
          routing = Dialog.routing(dialog)
          message = Message.delete(%{message | request_uri: routing.request_uri}, "Route")
          message = Enum.reduce(routing.route_set, message, &Message.add(&2, "Route", &1))

          opts =
            Keyword.merge(opts,
              destination: route[:destination],
              tls_reference: route[:tls_reference],
              dialog_target: unless(route[:destination], do: routing.destination)
            )

          {:ok, message, opts}
        end
    end
  end

  @spec remove_dialog(t(), Sipper.Dialog.t()) :: t()
  defp remove_dialog(state, dialog) do
    key = {dialog.call_id, dialog.local_tag, dialog.remote_tag}

    state =
      case state.dialogs[key] do
        nil -> state
        current -> retain_ack_routes(state, key, current)
      end

    %{
      state
      | dialogs: Map.delete(state.dialogs, key),
        managed_dialogs: Map.delete(state.managed_dialogs, key)
    }
  end

  # RFC 3261 §13.2.2.4. The INVITE transaction still owes ACKs after
  # dialog teardown, including a lookup held beyond Timer M.
  @spec retain_ack_routes(t(), dialog_id(), Dialog.t()) :: t()
  defp retain_ack_routes(state, {id, local, remote}, dialog) do
    Enum.reduce(state.by_ref, state, fn
      {ref, %{reinvite: %Dialog{call_id: ^id, local_tag: ^local, remote_tag: ^remote}} = record},
      acc ->
        record = put_in(record.reinvite.remote_target, dialog.remote_target)

        if record[:held_effects],
          do: put_in(acc.by_ref[ref], record),
          else: store_invite(acc, record)

      _, acc ->
        acc
    end)
  end

  @spec cached_ack_reply(
          t(),
          Sipper.Dialog.t(),
          {Sipper.Message.t(), Sipper.AckFields.destination()},
          boolean()
        ) ::
          {:reply, {:ok, map()} | {:error, term()}, t()}
  defp cached_ack_reply(state, dialog, {ack, destination}, managed_invite?) do
    result = %{dialog: dialog, ack: ack}
    result = if managed_invite?, do: Map.put(result, :source, :replay), else: result

    case ensure_transport(state, destination, []) do
      {:ok, state} ->
        case send_datagram(state, destination, ack) do
          :ok ->
            {:reply, {:ok, result}, state}

          {:error, reason} ->
            {:reply, {:error, {:transport_error, reason}}, state}
        end

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  # RFC 3261 §13.2.2.4 requires every INVITE credential on the ACK.
  # Block the entire write if either service changed.
  @doc false
  @spec signed_ack_allowed?(boolean(), boolean()) :: boolean()
  def signed_ack_allowed?(true, true), do: true
  def signed_ack_allowed?(_, _), do: false

  @doc false
  @spec dialog_socket(hop(), Sipper.Credential.service_key() | nil) ::
          {:inet.ip_address(), :inet.port_number()} | nil
  def dialog_socket({service, socket}, service), do: socket
  def dialog_socket(_, _), do: nil

  @spec pin_dialog(keyword(), binary() | nil, hop() | nil, SecureRoute.policy() | nil) ::
          keyword()
  defp pin_dialog(opts, next, {service, _} = hop, nil)
       when is_binary(next) and not is_nil(service) do
    case dialog_socket(hop, Sipper.Account.service_key(next)) do
      nil -> opts
      socket -> Keyword.put(opts, :destination, socket)
    end
  end

  defp pin_dialog(opts, _, _, _), do: opts

  @spec authorize_ack(map(), Dialog.t(), keyword(), boolean()) ::
          {:ok, keyword()} | {:error, :auth_scope}
  defp authorize_ack(%{managed_dialog?: true, tls_route: nil} = record, dialog, opts, signed) do
    next = Dialog.routing(dialog).destination
    opts = pin_dialog(opts, next, record.authorized_hop, nil)
    origin = Sipper.Account.service_key(record.request.request_uri)
    target = Sipper.Account.service_key(dialog.remote_target)
    hop = {Sipper.Account.service_key(next), opts[:destination]}

    if not signed or
         signed_ack_allowed?(
           origin != nil and origin == target,
           cleanup_hop?(record.authorized_hop, hop)
         ),
       do: {:ok, opts},
       else: {:error, :auth_scope}
  end

  defp authorize_ack(_, _, opts, _), do: {:ok, opts}

  @spec build_and_send_ack(
          t(),
          map(),
          Sipper.Dialog.t(),
          Sipper.Message.t(),
          keyword(),
          {binary() | nil, binary() | nil, binary() | nil, integer() | nil}
        ) ::
          {{:ok, map()} | {:error, term()}, t()}
  defp build_and_send_ack(state, record, dialog, response, opts, key) do
    dialog =
      if record.managed_dialog? && !record[:reinvite],
        do: current_target(state, dialog, record.pid),
        else: dialog

    signed =
      Enum.any?(
        ["Authorization", "Proxy-Authorization"],
        &(Message.get(record.request, &1) != nil)
      )

    with true <-
           (record[:tls_route] == nil and not (signed and record.managed_dialog?)) or
             SecureRoute.single_contact?(response),
         {:ok, opts} <- authorize_ack(record, dialog, opts, signed),
         {:ok, dialog, route} <-
           SecureRoute.resolve(dialog, record[:tls_route], signed, opts[:commit_before]) do
      send_dialog_ack(state, record, dialog, Keyword.merge(opts, route), key)
    else
      false -> {{:error, :secure_route_required}, state}
      {:error, reason} -> {{:error, reason}, state}
    end
  end

  @spec send_dialog_ack(t(), map(), Dialog.t(), keyword(), Sipper.Ack.key()) ::
          {{:ok, map()} | {:error, term()}, t()}
  defp send_dialog_ack(state, record, dialog, opts, key) do
    ack = build_ack(state, record, dialog, opts)

    if record.managed_dialog? and record.defer_ack and
         not fits_transport?(state.transport, IO.iodata_length(Message.encode(ack))) do
      {{:error, :limit}, state}
    else
      opts = Keyword.put(opts, :stop_ref, record[:stop_ref])

      case route_ack(state, ack, dialog, opts, key) do
        {{:ok, receipt}, state} ->
          state = install_ack_dialog(state, record, dialog, key)
          receipt = ack_grant_receipt(state, record, dialog, receipt)
          {{:ok, receipt}, state}

        other ->
          other
      end
    end
  end

  @spec ack_grant_receipt(t(), map(), Dialog.t(), map()) :: map()
  defp ack_grant_receipt(state, %{managed_dialog?: true, defer_ack: true}, dialog, receipt) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}
    Map.put(receipt, :peer_grant, state.managed_dialogs[id][:peer_grant])
  end

  defp ack_grant_receipt(_, _, _, receipt), do: receipt

  @doc false
  @spec install_dialog?(boolean(), boolean()) :: boolean()
  def install_dialog?(reinvite, live), do: live or not reinvite

  @spec install_ack_dialog(t(), map(), Dialog.t(), Sipper.Ack.key()) :: t()
  defp install_ack_dialog(state, record, dialog, key) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}
    live = Map.has_key?(state.dialogs, id)

    if install_dialog?(record[:reinvite] != nil, live) do
      state = put_in(state.dialogs[id], dialog)

      if record.managed_dialog? do
        owner = state.managed_dialogs[id] || new_binding(record, dialog.secure)
        owner = remember_gruu(owner, dialog.remote_target)

        {_, destination} = Map.fetch!(state.acks, key)

        put_in(state.managed_dialogs[id], %{
          owner
          | socket: state.conns[destination],
            prack: :sent,
            retry_window: nil,
            early_target: nil
        })
      else
        state
      end
    else
      state
    end
  end

  @spec build_ack(t(), map(), Dialog.t(), keyword()) :: Message.t()
  defp build_ack(state, record, dialog, opts) do
    invite_branch = Message.top_via_branch(record.request) || ""

    dialog_suffix = Base.url_encode64(dialog.remote_tag || "", padding: false)
    candidate = new_branch(state) <> "-" <> dialog_suffix

    identity =
      Sipper.Ack.identity(
        Sipper.Ack.fresh_branch(candidate, invite_branch),
        invite_branch,
        dialog.invite_cseq,
        advertised_host(state),
        advertised_port(state, record.request),
        state.transport
      )

    Sipper.Ack.build(dialog, record.request, opts, identity)
  end

  @spec route_ack(t(), Message.t(), Dialog.t(), keyword(), Sipper.Ack.key()) ::
          {{:ok, map()} | {:error, term()}, t()}
  defp route_ack(state, ack, dialog, opts, key) do
    route_target = opts[:dialog_proxy] || Dialog.routing(dialog).destination

    with {:ok, destination} <- destination(state, route_target, opts),
         {:ok, state} <- ensure_transport(state, destination, opts) do
      action = if opts[:acceptance], do: :accept, else: :cleanup

      if commit_allowed?(System.monotonic_time(:millisecond), opts[:commit_before]) and
           Sipper.Call.may_send?(opts[:stop_ref], action) do
        send_built_ack(state, conn_key(state, destination, opts), ack, dialog, key)
      else
        {{:error, :expired_exchange}, state}
      end
    else
      {:error, reason} -> {{:error, reason}, state}
    end
  end

  @doc false
  @spec commit_allowed?(integer(), integer() | nil) :: boolean()
  def commit_allowed?(_, nil), do: true
  def commit_allowed?(now, deadline), do: now < deadline

  @spec send_built_ack(
          t(),
          Sipper.AckFields.destination(),
          Sipper.Message.t(),
          Sipper.Dialog.t(),
          Sipper.Ack.key()
        ) ::
          {{:ok, map()} | {:error, term()}, t()}
  defp send_built_ack(state, destination, ack, dialog, key) do
    case send_datagram(state, destination, ack) do
      :ok ->
        state = cache_ack(state, key, {ack, destination})

        {{:ok, %{dialog: dialog, ack: ack}}, state}

      {:error, reason} ->
        {{:error, {:transport_error, reason}}, state}
    end
  end

  # -- client requests ------------------------------------------------------

  @spec do_request_message(
          t(),
          Sipper.Message.t(),
          keyword(),
          pid(),
          {:inet.ip_address(), :inet.port_number()}
        ) :: {{:ok, reference()} | {:error, term()}, t()}
  @spec conn_key(t(), {:inet.ip_address(), :inet.port_number()}, keyword()) ::
          {:inet.ip_address(), :inet.port_number()} | tls_key()
  defp conn_key(%{transport: :tls} = state, destination, opts) do
    {destination, {opts[:tls_reference] || state.tls_reference, state.tls_pool_id}}
  end

  defp conn_key(_state, destination, _opts), do: destination

  # RFC 3261 §18.1.1 at unknown path MTU. Count the bytes after signing too.
  @doc false
  @spec fits_transport?(:udp | :tcp | :tls, non_neg_integer()) :: boolean()
  def fits_transport?(:udp, bytes), do: bytes <= 1_300
  def fits_transport?(_stream, _bytes), do: true

  @spec prepare_message(Message.t(), t()) :: Message.t()
  defp prepare_message(message, state) do
    branch = Message.top_via_branch(message) || new_branch(state)

    message
    |> ensure_via(state, branch)
    |> ensure_header("Max-Forwards", "70")
    |> ensure_header("User-Agent", state.user_agent)
  end

  @spec add_session_headers(t(), Message.t(), pid()) :: Message.t()
  defp add_session_headers(state, message, pid) do
    id = {Message.call_id(message), Message.from_tag(message), Message.to_tag(message)}

    case state.managed_dialogs[id] do
      %{flow: ^pid, timer: timer} ->
        headers = Sipper.SessionTimer.in_dialog(timer.config, timer.active, timer.floor)
        Enum.reduce(headers, message, fn {name, value}, msg -> Message.put(msg, name, value) end)

      _ ->
        message
    end
  end

  @spec contact_source(t(), Message.t(), keyword(), pid()) :: Sipper.Gruu.source() | nil
  defp contact_source(state, message, opts, pid) do
    cond do
      opts[:transfer_contact] ->
        fallback = default_contact_uri(state, opts) <> ";ob"
        Sipper.Gruu.source(opts[:registered_route], opts[:secure_contact] == true, fallback)

      opts[:reinvite] || opts[:update_dialog] ->
        id = {Message.call_id(message), Message.from_tag(message), Message.to_tag(message)}

        case state.managed_dialogs[id] do
          %{flow: ^pid, identity: source} -> source || :fallback
          _ -> nil
        end

      true ->
        nil
    end
  end

  defp do_request_message(state, message, opts, pid, destination) do
    source = contact_source(state, message, opts, pid)
    opts = Keyword.put(opts, :identity, source)
    message = Sipper.Gruu.refresh(message, source)
    message = if opts[:timer_receipt], do: add_session_headers(state, message, pid), else: message
    message = Sipper.SessionTimer.advertise(message, opts[:session_timer] || :disabled)
    message = prepare_message(message, state) |> stamp_notification(state, opts[:notifier])
    encoded = IO.iodata_to_binary(Message.encode(message))

    parsed = Message.parse(encoded, framing: :datagram)
    fits = state.routing.tcp_switch or fits_transport?(state.transport, byte_size(encoded))

    case request_size(match?({:ok, _, _}, parsed), fits) do
      :ok ->
        {:ok, wire, _} = parsed
        do_request_after_size(state, wire, encoded, opts, pid, destination)

      :message_limit when message.method == "INVITE" ->
        {{:error, :message_limit}, state}

      _ ->
        {{:error, :limit}, state}
    end
  end

  @spec stamp_notification(Message.t(), t(), reference() | nil) :: Message.t()
  defp stamp_notification(message, _, nil), do: message

  defp stamp_notification(message, state, channel) do
    if Message.get(message, "Subscription-State") == "active" do
      deadline = state.routing.notifiers[channel].deadline
      remaining = max(0, div(deadline - System.monotonic_time(:millisecond), 1000))
      Message.put(message, "Subscription-State", "active;expires=#{remaining}")
    else
      message
    end
  end

  @doc false
  @spec request_size(boolean(), boolean()) :: :message_limit | :limit | :ok
  def request_size(false, _), do: :message_limit
  def request_size(true, false), do: :limit
  def request_size(true, true), do: :ok

  @doc false
  @spec reliable_transport?(:udp | :tcp | :tls) :: boolean()
  def reliable_transport?(transport), do: transport != :udp

  @spec request_reference(keyword()) :: reference()
  defp request_reference(opts),
    do: opts[:transfer_ref] || opts[:probe_ref] || opts[:register_ref] || make_ref()

  @spec do_request_after_size(t(), Sipper.Message.t(), binary(), keyword(), pid(), tuple()) ::
          {{:ok, reference()} | {:error, term()}, t()}
  defp do_request_after_size(state, message, encoded, opts, pid, destination) do
    {state, message, _encoded, reliable, socket} =
      if state.routing.tcp_switch and not fits_transport?(state.transport, byte_size(encoded)) do
        switch_to_tcp(state, message, encoded, destination)
      else
        {state, message, encoded, reliable_transport?(state.transport), nil}
      end

    client_opts =
      [t1: state.t1, t2: state.t2, t4: state.t4, reliable: reliable]
      |> Keyword.merge(opts)
      |> Keyword.put(:reliable, reliable)

    tx = Transaction.client(message, client_opts)

    ref = request_reference(opts)
    key = {Message.top_via_branch(message), message.method}
    connection_key = conn_key(state, destination, opts)

    record = %{
      tx: tx,
      ref: ref,
      pid: pid,
      request: message,
      destination: destination,
      defer_ack:
        Sipper.Ack.defer?(
          Keyword.get(opts, :managed_invite, false),
          Keyword.get(opts, :defer_ack, false),
          message.body
        ),
      deferred_acks: %{},
      failed_offers: %{},
      conn_key: connection_key,
      connection: Map.get(state.conns, connection_key),
      timer_refs: %{},
      provisional: false,
      cancel_ref: nil,
      transport: if(socket, do: :tcp, else: state.transport),
      auth: change_auth(state, opts, pid, destination),
      change_opts:
        Keyword.take(opts, [
          :reinvite,
          :update_dialog,
          :refresh_guard,
          :early_generation,
          :private_finals
        ]),
      options_deadline: opts[:options_deadline],
      options_owner: opts[:options_owner],
      probe_ref: opts[:probe_ref],
      registration_guard: opts[:registration_guard],
      registered_route: opts[:registered_route],
      identity: opts[:identity],
      original_socket: udp_socket(state, message) || state.socket,
      outbound_binding?: opts[:outbound_identity] != nil,
      trunk_bye: opts[:trunk_bye] == true,
      transfer?: opts[:transfer_ref] != nil,
      notifier: opts[:notifier],
      notify_timeout: opts[:notify_timeout],
      referral_target: opts[:referral_target] == true,
      stop_ref: opts[:stop_ref],
      submission: opts[:submission],
      managed_invite?: Keyword.get(opts, :managed_invite, false),
      session_timer: opts[:session_timer] || :disabled,
      answer_timeout: opts[:answer_timeout],
      retry_window: opts[:retry_window],
      ring_timeout: opts[:ring_timeout],
      reliable_policy: opts[:reliable_policy],
      reinvite: opts[:reinvite],
      early_generation: opts[:early_generation],
      tls_route: opts[:tls_route],
      authorized_hop: opts[:prack_hop] || {opts[:route_service], destination},
      managed_dialog?: Keyword.get(opts, :managed_dialog, false),
      timer_receipt?: opts[:timer_receipt] == true,
      notify_request?: Keyword.get(opts, :notify_request, false)
    }

    start_client_transaction(state, key, record, socket, opts)
  end

  @spec start_client_transaction(t(), tuple(), map(), term(), keyword()) ::
          {{:ok, reference()} | {:error, term()}, t()}
  defp start_client_transaction(
         state,
         key,
         %{ref: ref, tx: tx, request: message} = record,
         socket,
         opts
       ) do
    case tracked_write(state, record, message, socket, opts) do
      {:error, reason}
      when reason in [:withdrawn, :attempt_cancelled, :notify_expired, :expired_exchange] ->
        {{:error, reason}, state}

      {:error, :prack_write} ->
        {{:error, :transport}, state}

      {:error, :transfer_changed} ->
        {{:error, :transfer_changed}, state}

      :ok ->
        record = sync_timers(record)

        notify_prack_write(record, opts[:invite_generation])
        state = bind_early_request(state, record, opts[:invite_generation])
        state = remember_local_contact(state, record)
        state = remember_referral(state, record)
        state = pin_udp(state, record)
        notify_initial_invite(record, ref, message)

        notify_timer_bounds(record)

        notify_probe_identity(record, message)

        state = %{
          state
          | transactions: Map.put(state.transactions, key, record),
            by_ref: Map.put(state.by_ref, ref, record)
        }

        {{:ok, ref}, state}

      {:error, :options_deadline} ->
        {{:error, :options_deadline}, state}

      {:error, :flow_lost} ->
        {{:error, :flow_lost}, state}

      {:error, _reason} ->
        {tx, effects} = Transaction.transport_error(tx, :send_failed)
        {{:ok, ref}, apply_client_effects(state, key, %{record | tx: tx}, effects)}
    end
  end

  @spec pin_udp(t(), map()) :: t()
  defp pin_udp(%{transport: :udp} = state, record),
    do:
      update_in(
        state.routing.udp_dialogs,
        &Sipper.UdpDialogs.pin(&1, record, state.socket, state.port)
      )

  defp pin_udp(state, _), do: state

  @spec udp_socket(t(), Message.t()) :: :gen_udp.socket() | nil
  defp udp_socket(%{transport: :udp} = state, message),
    do: state.routing.udp_dialogs[Message.call_id(message)][:socket] || state.socket

  defp udp_socket(_, _), do: nil

  @spec notify_timer_bounds(map()) :: :ok
  defp notify_timer_bounds(%{timer_receipt?: true, request: message} = record) do
    send(
      record.pid,
      {:timer_bounds, record.ref, Message.get(message, "Min-SE"),
       Message.get(message, "Session-Expires")}
    )

    :ok
  end

  defp notify_timer_bounds(_), do: :ok

  @spec new_binding(map(), boolean()) :: managed_dialog()
  defp new_binding(record, secure) do
    %{
      flow: record.pid,
      allow: Message.get(record.request, "Allow") || "OPTIONS",
      contact: Message.get(record.request, "Contact"),
      identity: record.identity,
      gruu_seen: Sipper.Gruu.marked?(Dialog.remote_target(record.request)),
      transfer_peer: record[:registered_route][:destination],
      transfer_local: Dialog.remote_target(record.request),
      update?: Sipper.Update.supported?(record.request),
      timer: Sipper.SessionTimer.negotiation(record.session_timer),
      peer_grant: nil,
      lost: false,
      prack: nil,
      final: false,
      rseq: nil,
      early_target: nil,
      retry_window: record[:retry_window],
      refreshed_at: nil,
      generation: {record.ref, elem(Message.cseq(record.request), 0)},
      answer_timeout: record[:answer_timeout] || 5000,
      remote_cseq: nil,
      branch: Message.top_via_branch(record.request),
      socket: record[:connection],
      secure: secure,
      refer_cseq: nil
    }
  end

  @spec clear_referral(t(), dialog_id()) :: t()
  defp clear_referral(state, id) do
    if Map.has_key?(state.managed_dialogs, id),
      do: put_in(state.managed_dialogs[id].refer_cseq, nil),
      else: state
  end

  # Install before the first NOTIFY, which can precede the REFER final.
  @spec remember_referral(t(), map()) :: t()
  defp remember_referral(state, %{
         request: %{method: "REFER"} = request,
         notify_request?: true,
         pid: flow
       }) do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    with %{flow: ^flow} <- state.managed_dialogs[id],
         true <- Map.has_key?(state.dialogs, id),
         {seq, "REFER"} <- Message.cseq(request) do
      put_in(state.managed_dialogs[id].refer_cseq, Integer.to_string(seq))
    else
      _ -> state
    end
  end

  defp remember_referral(state, _), do: state

  @spec retire_referral(t(), map(), [Transaction.effect()]) :: t()
  defp retire_referral(state, %{request: %{method: "REFER"} = req}, effects) do
    if Enum.any?(effects, fn
         {:deliver, %{status: status}} -> status >= 300
         {:transport_error, _} -> true
         {:timeout, _} -> true
         _ -> false
       end) do
      id = {Message.call_id(req), Message.from_tag(req), Message.to_tag(req)}
      clear_referral(state, id)
    else
      state
    end
  end

  defp retire_referral(state, _, _), do: state

  # RFC 3262 §4. A successful PRACK uses the early route. A late
  # PRACK must never replace the confirmed dialog's selected connection.
  # The same endpoint serializes INVITE final receipt and PRACK writes.
  # Preserve that ordering even when a worker is stalled in a synchronous call.
  @spec notify_prack_write(map(), {reference(), non_neg_integer()} | nil) :: :ok
  defp notify_prack_write(%{request: %{method: "PRACK"} = request, pid: pid}, {ref, cseq}) do
    case Sipper.Responder.receipt(request) do
      {_, {n, ^cseq, "INVITE"}} ->
        send(pid, {:sipper, ref, {:prack_written, cseq, Message.to_tag(request), n}})

      _ ->
        :ok
    end

    :ok
  end

  defp notify_prack_write(_, _), do: :ok

  @spec bind_early_request(t(), map(), {reference(), non_neg_integer()} | nil) :: t()
  defp bind_early_request(
         state,
         %{request: %{method: "PRACK"} = request, notify_request?: true} = record,
         generation
       )
       when is_tuple(generation) do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    with false <- Map.has_key?(state.dialogs, id),
         %{branch: branch} <- state.managed_dialogs[id],
         %{request: invite, ref: ref} <- state.transactions[{branch, "INVITE"}],
         {current, "INVITE"} <- Message.cseq(invite),
         true <- Sipper.OfferAnswer.current_invite?({ref, current}, generation) do
      state = put_in(state.managed_dialogs[id].prack, :sent)
      bind_existing(state, id, record.connection)
    else
      _ -> state
    end
  end

  defp bind_early_request(state, _, _), do: state

  @spec bind_existing(t(), dialog_id(), :ssl.sslsocket() | nil) :: t()
  defp bind_existing(%{transport: :tls} = state, id, socket) when not is_nil(socket) do
    case Map.fetch(state.managed_dialogs, id) do
      {:ok, binding} -> put_in(state.managed_dialogs[id], %{binding | socket: socket})
      :error -> state
    end
  end

  defp bind_existing(state, _, _), do: state

  @spec current_dialog_write?(t(), keyword(), pid()) :: boolean()
  defp current_dialog_write?(state, opts, flow) do
    change = opts[:reinvite] || opts[:update_dialog]

    current_grant?(state, change, opts[:refresh_guard]) and
      current_confirmed?(state, change, opts[:early_generation], flow) and
      current_early?(state, opts[:early_generation], opts) and
      current_acceptance?(state, opts[:accepting_invite])
  end

  @spec current_grant?(t(), Dialog.t() | binary() | nil, nil | {:peer, reference() | nil}) ::
          boolean()
  defp current_grant?(_, _, nil), do: true

  defp current_grant?(state, %Dialog{} = dialog, {:peer, token}) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}
    match?(%{peer_grant: ^token}, state.managed_dialogs[id])
  end

  @spec current_confirmed?(t(), Dialog.t() | nil, {reference(), pos_integer()} | nil, pid()) ::
          boolean()
  defp current_confirmed?(state, %Dialog{} = dialog, nil, flow) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}
    owner = state.managed_dialogs[id]

    Sipper.Update.live_exchange?(
      match?(%{flow: ^flow, lost: false}, owner),
      Map.has_key?(state.dialogs, id)
    )
  end

  defp current_confirmed?(state, %Dialog{} = dialog, generation, flow) do
    id = {dialog.call_id, dialog.local_tag, dialog.remote_tag}

    case state.managed_dialogs[id] do
      %{flow: ^flow, generation: ^generation, lost: false, retry_window: window} ->
        is_nil(window) or
          write_open?(System.monotonic_time(:millisecond), :atomics.get(window, 1))

      _ ->
        false
    end
  end

  defp current_confirmed?(_, _, _, _), do: true

  @spec current_early?(t(), nil | {reference(), pos_integer()}, keyword()) :: boolean()
  defp current_early?(_, nil, _), do: true

  defp current_early?(state, {ref, n}, opts) do
    case state.by_ref[ref] do
      %{tx: %{state: phase}, request: request} when phase in [:proceeding, :accepted] ->
        Message.cseq(request) == {n, "INVITE"} and
          (phase == :proceeding or private_window?(state, request, opts))

      _ ->
        false
    end
  end

  @spec private_window?(t(), Message.t(), keyword()) :: boolean()
  defp private_window?(state, request, opts) do
    id = Message.call_id(request)
    tag = Message.from_tag(request)
    private = opts[:private_finals]
    # The endpoint can observe a final before the worker classifies it.
    # Require every received success to belong to an already private leg.
    Enum.all?(state.acks, fn
      {{^id, ^tag, leg, _}, _} -> MapSet.member?(private, leg)
      _ -> true
    end) and
      map_size(Map.fetch!(state.by_ref, elem(opts[:early_generation], 0)).deferred_acks) == 0
  end

  @spec current_acceptance?(
          t(),
          nil | {{reference(), pos_integer()}, binary(), MapSet.t(binary())}
        ) :: boolean()
  defp current_acceptance?(_, nil), do: true

  defp current_acceptance?(state, {{ref, cseq}, leg, private}) do
    case state.by_ref[ref] do
      %{request: request, tx: %{state: phase}, deferred_acks: pending} ->
        {current, _} = Message.cseq(request)

        blocked =
          Enum.any?(pending, fn {{_, _, tag, _}, _} ->
            Sipper.OfferAnswer.blocks_primary?(tag, leg, MapSet.member?(private, tag))
          end)

        Sipper.OfferAnswer.current_invite?(current, cseq) and
          Sipper.OfferAnswer.prack_window?(phase, blocked)

      _ ->
        false
    end
  end

  # Publish the claimant before checking liveness. An abnormal flow exit
  # must fence its own pending INVITE without closing unrelated services.
  @spec tracked_write(t(), map(), Message.t(), term(), keyword()) :: :ok | {:error, term()}
  defp tracked_write(state, record, message, socket, opts) do
    if reliable_transport?(state.transport) && opts[:write_gate] do
      table = state.stream_registry

      if state.transport == :tcp,
        do: :ets.insert(table, {record.connection, record.connection, nil})

      true = :ets.update_element(table, record.connection, {3, record.pid})

      try do
        initial_write(state, record, message, socket, opts)
      after
        :ets.update_element(table, record.connection, {3, nil})
      end
    else
      initial_write(state, record, message, socket, opts)
    end
  end

  @spec initial_write(t(), map(), Message.t(), term(), keyword()) :: :ok | {:error, term()}
  defp initial_write(state, record, message, socket, opts) do
    if commit_allowed?(System.monotonic_time(:millisecond), opts[:commit_before]) and
         Sipper.Call.may_send?(opts[:accept_ref], :accept) and
         current_dialog_write?(state, opts, record.pid) and
         claim_registration(opts[:registration_gate]) and
         claim_write(opts[:write_gate], Map.put(record, :write_guard, opts[:write_guard]), state) do
      case write_new_request(state, record, message, socket) do
        {:error, _} when message.method == "PRACK" and record.notify_request? ->
          {:error, :prack_write}

        result ->
          result
      end
    else
      {:error, :expired_exchange}
    end
  end

  @spec notify_probe_identity(map(), Message.t()) :: :ok
  defp notify_probe_identity(%{probe_ref: nil}, _), do: :ok

  defp notify_probe_identity(%{probe_ref: ref, pid: pid}, request) do
    {seq, _} = Message.cseq(request)

    send(
      pid,
      {:sipper, ref, {:probe_identity, Message.call_id(request), Message.from_tag(request), seq}}
    )

    :ok
  end

  @spec probe_active?(reference() | nil) :: boolean()
  defp probe_active?(nil), do: true
  defp probe_active?(ref), do: :atomics.get(ref, 1) == 0

  @spec notify_retry(pid(), reference(), Message.t()) :: :ok
  defp notify_retry(_, _, %{method: "REGISTER"}), do: :ok

  defp notify_retry(pid, ref, %{method: "BYE"}) do
    send(pid, {:bye_retried, ref})
    :ok
  end

  defp notify_retry(pid, ref, request) do
    send(pid, {:sipper_request, ref, request})
    :ok
  end

  @spec notify_initial_invite(map(), reference(), Message.t()) :: :ok
  defp notify_initial_invite(
         %{notify_request?: true, managed_dialog?: true, pid: pid} = record,
         ref,
         %{method: "INVITE"} = message
       ) do
    if record[:managed_invite?] && Sipper.Gruu.marked?(Dialog.remote_target(message)) do
      send(pid, {:formation_guard, ref, record[:registered_route][:physical_guard]})
    end

    send(pid, {:sipper_request, ref, message})
    :ok
  end

  defp notify_initial_invite(_, _, _), do: :ok

  @spec switch_to_tcp(
          t(),
          Sipper.Message.t(),
          binary(),
          {:inet.ip_address(), :inet.port_number()}
        ) ::
          {t(), Sipper.Message.t(), binary(), boolean(), port() | nil}
  defp switch_to_tcp(state, message, encoded, destination) do
    case connect_tcp(state, destination) do
      {:ok, state, socket, local_port} ->
        branch = Message.top_via_branch(message)
        via = "SIP/2.0/TCP #{format_host(state.ip)}:#{local_port};branch=#{branch}"
        message = Message.put(message, "Via", via)
        encoded = IO.iodata_to_binary(Message.encode(message))
        {state, message, encoded, true, socket}

      {:error, _reason} ->
        {state, message, encoded, reliable_transport?(state.transport), nil}
    end
  end

  @spec connect_tcp(t(), {:inet.ip_address(), :inet.port_number()}) ::
          {:ok, t(), port(), :inet.port_number()} | {:error, term()}
  defp connect_tcp(state, {ip, port} = destination) do
    case Map.get(state.conns, destination) do
      nil ->
        case :gen_tcp.connect(
               ip,
               port,
               [:binary, active: true, packet: :raw, nodelay: true],
               5_000
             ) do
          {:ok, socket} ->
            {:ok, {_local_ip, local_port}} = :inet.sockname(socket)
            {:ok, %{state | conns: Map.put(state.conns, destination, socket)}, socket, local_port}

          {:error, reason} ->
            {:error, reason}
        end

      socket ->
        {:ok, {_local_ip, local_port}} = :inet.sockname(socket)
        {:ok, state, socket, local_port}
    end
  end

  # Recheck at the write boundary after queueing, connection setup or
  # signing. Timer E and Digest retries must use the original cutoff too.
  # RFC 3261 §10.2. Report committed initial and authenticated sends
  # without copying their Authorization fields or advancing on retransmission.
  @spec write_new_request(t(), map(), Message.t(), port() | nil) :: :ok | {:error, term()}
  defp write_new_request(
         state,
         %{notify_request?: true} = record,
         %{method: "REGISTER"} = message,
         socket
       ) do
    sent = System.monotonic_time(:millisecond)

    with :ok <- write_request(state, record, message, socket) do
      {seq, _} = Message.cseq(message)

      if registration_stream?(state.transport, record) do
        send(record.pid, {:sipper, record.ref, {:register_stream, record.connection}})
      end

      send(record.pid, {:sipper, record.ref, {:register_sent, seq, sent}})
      :ok
    end
  end

  defp write_new_request(state, record, message, socket),
    do: write_request(state, record, message, socket)

  @spec claim_registration(reference() | nil) :: boolean()
  defp claim_registration(nil), do: true
  defp claim_registration(gate), do: :atomics.compare_exchange(gate, 1, 0, 1) == :ok

  @spec registration_stream?(:udp | :tls | :tcp, map()) :: boolean()
  defp registration_stream?(_, %{connection: nil}), do: false
  defp registration_stream?(_, %{outbound_binding?: true}), do: true
  defp registration_stream?(:tls, record), do: is_reference(record.registration_guard)
  defp registration_stream?(_, _), do: false

  @spec registration_open?(map(), :new | :retransmit) :: boolean()
  defp registration_open?(record, kind \\ :new)

  defp registration_open?(%{registration_guard: guard} = record, kind) when is_reference(guard) do
    stopped = :atomics.get(guard, 1) == 1

    live =
      Sipper.RegistrationPolicy.live?(System.monotonic_time(:millisecond), :atomics.get(guard, 2))

    action =
      cond do
        kind == :retransmit -> :retransmit
        is_nil(record.stop_ref) -> :remove
        true -> :positive
      end

    Process.alive?(record.pid) and Sipper.RegistrationPolicy.transmit?(stopped, action, live)
  end

  defp registration_open?(_, _), do: true

  # Timer A belongs to the INVITE transaction. Its pinned socket outlives
  # the registration lease, even if a replacement REGISTER has succeeded.
  @spec check_association(t(), map(), port() | :ssl.sslsocket() | nil, :new | :retransmit) ::
          :ok | {:error, :transport | :flow_lost}
  defp check_association(
         %{transport: :udp} = state,
         %{managed_invite?: true} = record,
         nil,
         :retransmit
       ) do
    if record.original_socket == udp_socket(state, record.request),
      do: :ok,
      else: {:error, :transport}
  end

  defp check_association(state, record, socket, kind) do
    route = record[:registered_route]

    same_socket =
      record.original_socket == state.socket and
        route[:socket] == (socket || state.conns[record[:conn_key]])

    if kind == :new and same_socket and (is_reference(record.probe_ref) or record.managed_invite?) do
      check_flow_before_dial(record.request.method, route)
    else
      Sipper.RegistrationRoute.writable(route, kind, same_socket)
    end
  end

  # Compare the complete binding-owned snapshot after Via construction.
  # A committed Timer E retransmission retains the original wire image.
  @spec check_transfer_write(t(), map(), :new | :retransmit) :: :ok | {:error, :transfer_changed}
  defp check_transfer_write(state, %{transfer?: true, ref: ref}, :new) do
    plan = state.routing.subscriptions[ref].plan
    if Sipper.TransferRoute.current(plan) == plan, do: :ok, else: {:error, :transfer_changed}
  end

  defp check_transfer_write(_, _, _), do: :ok

  @spec write_request(
          t(),
          map(),
          Message.t(),
          port() | :ssl.sslsocket() | nil,
          :new | :retransmit
        ) :: :ok | {:error, term()}
  defp write_request(state, record, message, socket, kind \\ :new) do
    with true <-
           record[:transfer?] != true or
             :atomics.get(state.routing.subscriptions[record.ref].gate, 1) == 0,
         :ok <- check_write(record.options_deadline),
         :ok <- check_transfer_write(state, record, kind),
         :ok <- check_notifier_write(state, record, kind),
         :ok <- check_association(state, record, socket, kind),
         true <- registration_open?(record, kind),
         true <- probe_active?(record[:probe_ref]),
         true <- is_nil(record[:options_owner]) or Process.alive?(record.options_owner) do
      write_checked(state, record, message, socket, kind)
    else
      false -> {:error, :options_deadline}
      error -> error
    end
  end

  # Complete encoding and socket selection before the first-write claim.
  # Retransmission belongs to the committed transaction.
  @spec write_checked(
          t(),
          map(),
          Message.t(),
          port() | :ssl.sslsocket() | nil,
          :new | :retransmit
        ) :: :ok | {:error, term()}
  defp write_checked(
         %{transport: :udp} = state,
         %{managed_invite?: true, submission: submission} = r,
         message,
         nil,
         :new
       ) do
    socket = udp_socket(state, message)
    {ip, port} = r.destination
    wire = Message.encode(message)
    with :ok <- Sipper.Attempt.authorize(submission), do: :gen_udp.send(socket, ip, port, wire)
  end

  defp write_checked(
         state,
         %{managed_invite?: true, submission: submission} = r,
         message,
         override_socket,
         :new
       ) do
    wire = Message.encode(message)

    case override_socket || r.connection do
      nil ->
        {:error, :no_connection}

      socket ->
        with :ok <- Sipper.Attempt.authorize(submission), do: transport_send(state, socket, wire)
    end
  end

  defp write_checked(state, record, message, socket, _) do
    if socket,
      do: transport_send(state, socket, Message.encode(message)),
      else: send_datagram(state, record.conn_key || record.destination, message)
  end

  @spec transport_send(t(), port() | :ssl.sslsocket(), iodata()) :: :ok | {:error, term()}
  defp transport_send(state, socket, data) do
    if MapSet.member?(state.tls_sockets, socket) do
      :ssl.send(socket, data)
    else
      :gen_tcp.send(socket, data)
    end
  end

  @spec build_request(t(), binary(), binary(), keyword()) :: Sipper.Message.t()
  defp build_request(state, method, target, opts) do
    from_uri = opts[:from_uri] || default_contact_uri(state, opts)
    to_uri = opts[:to_uri] || target
    tag = opts[:from_tag] || state.id_source.()
    call_id = opts[:call_id] || "#{state.id_source.()}@#{format_host(state.ip)}"
    cseq = opts[:cseq] || 1

    Message.request(method, target)
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<#{from_uri}>;tag=#{tag}")
    |> Message.add("To", "<#{to_uri}>")
    |> Message.add("Call-ID", call_id)
    |> Message.add("CSeq", "#{cseq} #{method}")
    |> add_contact(state, method, opts)
    |> add_body(opts)
    |> add_extra_headers(opts)
  end

  @spec add_contact(Sipper.Message.t(), t(), binary(), keyword()) :: Sipper.Message.t()
  defp add_contact(request, state, method, opts) do
    if opts[:contact] || method in ["REGISTER", "INVITE"] do
      suffix = Sipper.Outbound.contact_suffix(opts[:outbound_enabled] == true, method)
      base = "<#{opts[:contact] || default_contact_uri(state, opts)}#{suffix}>"
      Message.add(request, "Contact", contact_identity(base, method, opts[:outbound_identity]))
    else
      request
    end
  end

  # RFC 5626 §§4.1–4.2. Identity parameters belong to Contact outside the URI.
  @spec contact_identity(binary(), binary(), {binary(), pos_integer()} | nil) :: binary()
  defp contact_identity(base, "REGISTER", {instance, id}),
    do: "#{base};+sip.instance=\"<#{instance}>\";reg-id=#{id}"

  defp contact_identity(base, _, _), do: base

  @spec add_body(Sipper.Message.t(), keyword()) :: Sipper.Message.t()
  defp add_body(request, opts) do
    case opts[:body] do
      nil -> request
      body -> Message.set_body(request, body, opts[:content_type] || "application/sdp")
    end
  end

  @spec add_extra_headers(Sipper.Message.t(), keyword()) :: Sipper.Message.t()
  defp add_extra_headers(request, opts) do
    Enum.reduce(opts[:headers] || [], request, fn {name, value}, acc ->
      Message.add(acc, name, value)
    end)
  end

  @spec advertised_host(t()) :: binary()
  defp advertised_host(%{advertised: {host, _port}}) do
    if String.contains?(host, ":"), do: "[" <> host <> "]", else: host
  end

  defp advertised_host(%{ip: ip}) when tuple_size(ip) == 8, do: "[" <> format_host(ip) <> "]"
  defp advertised_host(state), do: format_host(state.ip)

  @spec advertised_port(t(), Message.t()) :: :inet.port_number()
  defp advertised_port(%{advertised: nil, transport: :udp} = state, message),
    do: state.routing.udp_dialogs[Message.call_id(message)][:port] || state.port

  defp advertised_port(state, _), do: advertised_port(state)

  @spec advertised_port(t()) :: :inet.port_number()
  defp advertised_port(%{advertised: {_host, port}}), do: port
  defp advertised_port(state), do: state.port

  @spec default_contact_uri(t(), keyword()) :: binary()
  defp default_contact_uri(state, opts) do
    user = opts[:user] || "sipper"

    cond do
      state.transport == :tls and opts[:secure_contact] != false ->
        "sips:#{user}@#{advertised_host(state)}:#{advertised_port(state)}"

      state.transport == :tcp ->
        "sip:#{user}@#{advertised_host(state)}:#{advertised_port(state)};transport=tcp"

      true ->
        "sip:#{user}@#{advertised_host(state)}:#{advertised_port(state)}"
    end
  end

  @spec ensure_via(Sipper.Message.t(), t(), binary()) :: Sipper.Message.t()
  defp ensure_via(message, state, branch) do
    case Message.get(message, "Via") do
      nil ->
        transport = via_transport(state.transport)
        rport = if state.transport in [:tcp, :tls], do: "", else: ";rport"

        Message.add(
          message,
          "Via",
          "SIP/2.0/#{transport} #{advertised_host(state)}:#{advertised_port(state, message)}#{rport};branch=#{branch}"
        )

      _existing ->
        message
    end
  end

  @spec via_transport(atom()) :: binary()
  defp via_transport(:tcp), do: "TCP"
  defp via_transport(:tls), do: "TLS"
  defp via_transport(_transport), do: "UDP"

  @spec ensure_header(Sipper.Message.t(), binary(), binary()) :: Sipper.Message.t()
  defp ensure_header(message, name, value) do
    if Message.get(message, name), do: message, else: Message.add(message, name, value)
  end

  @spec valid_ack(map(), Sipper.Message.t()) :: :ok | {:error, atom()}
  defp valid_ack(record, response) do
    dialog = Dialog.from_response(record.request, response)
    {invite_cseq, _} = Message.cseq(record.request)

    cond do
      not Message.success_response?(response) ->
        {:error, :not_a_success_response}

      Message.cseq(response) != {invite_cseq, "INVITE"} ->
        {:error, :wrong_cseq}

      Message.call_id(response) != Message.call_id(record.request) ->
        {:error, :wrong_call_id}

      Message.from_tag(response) != Message.from_tag(record.request) ->
        {:error, :wrong_from_tag}

      Message.to_tag(response) == nil ->
        {:error, :missing_to_tag}

      dialog.remote_target == nil and is_nil(record[:reinvite]) ->
        {:error, :missing_contact}

      true ->
        :ok
    end
  end

  @spec cancellable(map()) :: :ok | {:error, atom()}
  defp cancellable(%{cancel_ref: ref}) when not is_nil(ref), do: {:error, :cancel_already_sent}

  defp cancellable(%{tx: %Transaction{kind: :client_invite, state: state}})
       when state in [:calling, :proceeding] do
    if state == :calling do
      {:error, :provisional_required}
    else
      :ok
    end
  end

  defp cancellable(%{tx: %Transaction{kind: :client_invite}}),
    do: {:error, :final_response_received}

  defp cancellable(_record), do: {:error, :final_response_received}

  @spec mark_cancel_sent(t(), map(), reference()) :: t()
  defp mark_cancel_sent(state, record, cancel_ref) do
    store_invite(state, %{record | cancel_ref: cancel_ref})
  end

  @spec store_invite(t(), map()) :: t()
  defp store_invite(state, record) do
    key = {record.tx.branch, record.request.method}

    %{
      state
      | transactions: Map.put(state.transactions, key, record),
        by_ref: Map.put(state.by_ref, record.ref, record)
    }
  end

  # -- responses ------------------------------------------------------------

  @typep response_source ::
           port() | :ssl.sslsocket() | {:inet.ip_address(), :inet.port_number()} | nil

  # Account policy adds a peer check for challenges after RFC 3261 §17.1.3
  # transaction matching. A UDP address is not proof of server identity.
  @doc false
  @spec challenge_source?(response_source(), response_source()) :: boolean()
  def challenge_source?(expected, actual), do: expected === actual

  @spec source_allowed?(t(), map(), integer(), response_source()) :: boolean()
  defp source_allowed?(%{handler: {:managed, _}, transport: transport}, record, status, source)
       when status in [401, 407] or record.trunk_bye or record.outbound_binding? or
              record.transfer? or
              record.referral_target or is_integer(record.options_deadline) or
              is_reference(record.notifier) do
    expected = if transport == :udp, do: record.destination, else: record.connection
    challenge_source?(expected, source)
  end

  defp source_allowed?(_, _, _, _), do: true

  @spec handle_response(t(), Sipper.Message.t(), response_source()) :: t()
  defp handle_response(state, response, socket) do
    branch = Message.top_via_branch(response)
    {_number, method} = Message.cseq(response) || {nil, nil}
    key = {branch, method}

    case Map.fetch(state.transactions, key) do
      {:ok, record} ->
        if (is_integer(record.options_deadline) or Message.valid_response?(response)) and
             delivery_allowed?(state, record, socket) and
             source_allowed?(state, record, response.status, socket) do
          handle_matching_response(state, key, record, branch, method, response)
        else
          state
        end

      :error ->
        # RFC 6026 section 6: a response with no matching transaction is dropped.
        state
    end
  end

  # Keep the TLS delivery policy separate from RFC 3261 §17.1.3 matching.
  @spec delivery_allowed?(t(), map(), response_source()) :: boolean()
  defp delivery_allowed?(%{transport: :tls} = state, record, socket) do
    Sipper.SecureRoute.matching_connection?(
      not is_nil(socket) and record.connection == socket,
      Map.get(state.conns, record.conn_key) == socket
    )
  end

  defp delivery_allowed?(_state, _record, _socket), do: true

  # RFC 3261 §§7.3.1, 17.1.3 and 25.1. Validate singleton grammar
  # before authentication or transaction delivery on a matched probe.
  @doc false
  @spec probe_response(boolean(), boolean()) :: :ignore | :accept | :malformed_response
  def probe_response(false, _), do: :ignore
  def probe_response(true, valid), do: if(valid == true, do: :accept, else: :malformed_response)

  @spec response_action(map(), Message.t()) :: :ignore | :accept | :malformed_response
  defp response_action(%{options_deadline: deadline, request: req} = record, response)
       when is_integer(deadline) do
    matched =
      Transaction.matches_client?(record.tx, response) and
        Message.call_id(response) in [nil, Message.call_id(req)] and
        Message.from_tag(response) in [nil, Message.from_tag(req)] and
        Message.cseq(req) == Message.cseq(response)

    valid =
      same_request?(req, response) and response.status in 100..699 and
        probe_address?(Message.get(response, "From")) and
        probe_address?(Message.get(response, "To"))

    probe_response(matched, valid)
  end

  defp response_action(record, response) do
    if Transaction.matches_client?(record.tx, response) and correlated?(record, response),
      do: :accept,
      else: :ignore
  end

  @spec probe_address?(binary() | nil) :: boolean()
  defp probe_address?(field) do
    with %URI{} = uri <- Sipper.Address.header_uri(field),
         true <- Sipper.Credential.strict_host?(uri.host) do
      policy = URI.policy_parameters(uri)
      SecureRoute.valid_parameters?(policy) and SecureRoute.request_parameters?(policy)
    else
      _ -> false
    end
  end

  @spec handle_matching_response(
          t(),
          term(),
          map(),
          binary() | nil,
          binary() | nil,
          Sipper.Message.t()
        ) :: t()
  defp handle_matching_response(state, key, record, branch, method, response) do
    case response_action(record, response) do
      :ignore ->
        state

      :malformed_response ->
        send(record.pid, {:sipper, record.ref, :malformed_response})
        abort_request(state, record.ref)

      :accept ->
        {tx, effects} = Transaction.receive_response_at(record.tx, branch, method, response)

        state =
          if same_generation?(state, record),
            do: track_timer(state, record, response, effects),
            else: state

        state = track_early_dialog(state, record, response, effects)
        finish_response(state, key, mark_provisional(record, tx, response), response, effects)
    end
  end

  # First final only. A replay must not roll back a later inbound refresh.
  @spec track_timer(t(), map(), Message.t(), [Transaction.effect()]) :: t()
  defp track_timer(
         state,
         %{timer_receipt?: true, request: request, pid: flow} = record,
         response,
         [{:deliver, response} | _]
       )
       when record.tx.state != :accepted and response.status >= 200 do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    case state.managed_dialogs[id] do
      %{flow: ^flow, timer: timer, lost: false} ->
        next = Sipper.SessionTimer.outgoing(timer, request, response)

        if request.method == "INVITE" and response.status < 300 do
          grant = Sipper.SessionTimer.grant(timer.config, request, response)
          send(flow, {:timer_final, record.ref, grant, System.monotonic_time(:millisecond)})
        end

        put_in(state.managed_dialogs[id].timer, next)

      _ ->
        state
    end
  end

  defp track_timer(state, _, _, _), do: state

  @spec correlated?(map(), Message.t()) :: boolean()
  defp correlated?(%{trunk_bye: true, request: req}, response),
    do: same_request?(req, response) and Message.to_tag(req) == Message.to_tag(response)

  defp correlated?(%{notifier: channel, request: req}, response) when is_reference(channel) do
    same_request?(req, response) and Message.to_tag(req) == Message.to_tag(response)
  end

  defp correlated?(%{transfer?: true, request: request}, response) do
    same_request?(request, response) and
      (response.status < 200 or is_binary(Message.to_tag(response)))
  end

  defp correlated?(%{outbound_binding?: true, request: request}, response) do
    same_request?(request, response) and
      Enum.all?(["From", "To"], fn field ->
        Sipper.BindingGrant.same_address?(
          Message.get(request, field),
          Message.get(response, field)
        )
      end)
  end

  defp correlated?(%{reinvite: %Dialog{} = dialog, request: request}, response) do
    Sipper.OfferAnswer.same_prack?(
      same_request?(request, response),
      dialog.remote_tag,
      Message.to_tag(response)
    )
  end

  defp correlated?(%{managed_dialog?: true, request: %{method: "INVITE"} = invite}, response),
    do: same_request?(invite, response)

  defp correlated?(%{notify_request?: true, request: %{method: method} = request}, response)
       when method in ["PRACK", "BYE", "UPDATE"] do
    Sipper.OfferAnswer.same_prack?(
      same_request?(request, response),
      Message.to_tag(request),
      Message.to_tag(response)
    )
  end

  defp correlated?(_, _), do: true

  # RFC 3261 §§7.3.1 and 25.1. Reject ambiguous identities before
  # mutating a managed transaction, including duplicate singleton fields.
  @spec same_request?(Message.t(), Message.t()) :: boolean()
  defp same_request?(request, response) do
    with true <- valid_request_identity?(response),
         [cseq] <- Message.get_all(response, "CSeq"),
         true <- Regex.match?(~r/\A[0-9]+[ \t]+[A-Za-z]+\z/, cseq) do
      Sipper.OfferAnswer.same_invite?(
        Message.call_id(request),
        Message.from_tag(request),
        Message.cseq(request),
        Message.call_id(response),
        Message.from_tag(response),
        Message.cseq(response)
      )
    else
      _ -> false
    end
  end

  # First receipt supersedes earlier refreshes. A duplicate cannot
  # roll back a subsequent UPDATE while the ACK answer is pending.
  @spec track_offer(managed_dialog(), Message.t(), Message.t()) :: managed_dialog()
  defp track_offer(%{final: true} = binding, _, _), do: binding

  defp track_offer(binding, request, %{status: status} = response) when status >= 200 do
    next = %{
      binding
      | final: true,
        early_target: nil,
        timer: Sipper.SessionTimer.outgoing(binding.timer, request, response)
    }

    mark_answer_due(next, request, response)
  end

  defp track_offer(%{prack: :due} = binding, _, _), do: binding

  defp track_offer(binding, request, response) do
    n = Sipper.OfferAnswer.rseq(response)

    if Sipper.OfferAnswer.rel_option?(response, "Require") and
         Sipper.OfferAnswer.in_order?(binding.rseq, n || 0) do
      target =
        Sipper.OfferAnswer.early_target(
          SecureRoute.refresh_contact?(response),
          binding.early_target,
          Dialog.remote_target(response)
        )

      mark_answer_due(%{binding | rseq: n, early_target: target}, request, response)
    else
      binding
    end
  end

  @spec mark_answer_due(managed_dialog(), Message.t(), Message.t()) :: managed_dialog()
  defp mark_answer_due(%{prack: nil} = binding, %{body: ""}, response) do
    if Sipper.OfferAnswer.description(response), do: %{binding | prack: :due}, else: binding
  end

  defp mark_answer_due(binding, _, _), do: binding

  @spec admissible_binding?(Message.t(), pos_integer() | nil) :: boolean()
  defp admissible_binding?(%{status: status}, _) when status >= 200, do: true

  defp admissible_binding?(response, previous) do
    not Sipper.OfferAnswer.rel_option?(response, "Require") or
      Sipper.OfferAnswer.in_order?(previous, Sipper.OfferAnswer.rseq(response) || 0)
  end

  # RFC 3261 §13.2.2.4 preserves sequence state across confirmation.
  # A retransmission must never restore a dialog removed after ACK.
  @spec track_early_dialog(t(), map(), Message.t(), [Transaction.effect()]) :: t()
  defp track_early_dialog(state, %{reinvite: %Dialog{}}, _, _), do: state

  defp track_early_dialog(
         state,
         %{managed_dialog?: true, request: %{method: "INVITE"}} = record,
         %{status: status} = response,
         [{:deliver, response}]
       )
       when status in 101..299 do
    id =
      {Message.call_id(record.request), Message.from_tag(record.request),
       Message.to_tag(response)}

    if Message.to_tag(response) && admissible_binding?(response, state.managed_dialogs[id][:rseq]) &&
         !Sipper.Ack.cached(state.acks, response) do
      binding =
        state.managed_dialogs[id] ||
          new_binding(record, match?(%URI{scheme: "sips"}, URI.parse(record.request.request_uri)))

      binding = remember_gruu(binding, Dialog.remote_target(response))
      next = track_offer(binding, record.request, response)
      note_ringing(record, response, binding.rseq != next.rseq)
      put_in(state.managed_dialogs[id], next)
    else
      state
    end
  end

  # RFC 3261 §13.2.2.3 ends early dialogs before an authenticated retry.
  defp track_early_dialog(
         state,
         %{managed_dialog?: true, tx: %{kind: :client_invite, branch: branch}},
         %{status: status},
         effects
       )
       when status in 300..699 and effects != [] do
    retire_dialogs(state, branch, %{})
  end

  defp track_early_dialog(state, _, _, _), do: state

  # A blocked flow cannot shorten an incoming decision timer in time.
  # Only an admitted 180 can start ringing. Later arrivals cannot extend it.
  @spec note_ringing(map(), Message.t(), boolean()) :: :ok
  defp note_ringing(
         %{retry_window: window, ring_timeout: ms, reliable_policy: policy},
         %{status: 180} = response,
         advanced
       )
       when not is_nil(window) and is_integer(ms) do
    mode =
      Sipper.OfferAnswer.provisional(policy, Sipper.OfferAnswer.rel_option?(response, "Require"))

    if mode == :preview or (mode == :reliable and advanced) do
      limit = retry_cutoff(:atomics.get(window, 1), System.monotonic_time(:millisecond) + ms)
      :atomics.put(window, 1, limit)
    end

    :ok
  end

  defp note_ringing(_, _, _), do: :ok

  @doc false
  @spec retry_cutoff(integer(), integer()) :: integer()
  def retry_cutoff(setup, ring), do: if(ring < setup, do: ring, else: setup)

  @spec retry_deadline(map()) :: integer() | nil
  defp retry_deadline(%{retry_window: nil, deadline: deadline}), do: deadline
  defp retry_deadline(%{retry_window: window}), do: :atomics.get(window, 1)

  @spec mark_provisional(map(), Sipper.Transaction.t(), Sipper.Message.t()) :: map()
  defp mark_provisional(record, tx, response) do
    if Message.response?(response) and response.status < 200 and tx.state == :proceeding do
      now = System.monotonic_time(:millisecond)

      %{record | tx: tx, provisional: true}
      |> Map.put(:provisional_at, now)
      |> Map.put(:ring_seen, response.status == 180 or Map.get(record, :ring_seen, false))
    else
      %{record | tx: tx}
    end
  end

  @spec notify_final_receipt(t(), map(), Message.t()) :: :ok
  defp notify_final_receipt(state, record, response) do
    if record.managed_dialog? and (record.managed_invite? or record[:reinvite] != nil) and
         is_nil(Sipper.Ack.cached(state.acks, response)) do
      send(
        record.pid,
        {:sipper, record.ref,
         {:received_final, Message.to_tag(response), System.monotonic_time(:millisecond)}}
      )
    end

    :ok
  end

  @spec finish_response(t(), term(), map(), Sipper.Message.t(), [Sipper.Transaction.effect()]) ::
          t()
  # RFC 6026 §7.2. The transaction delivers each success to the user agent.
  # Start M before sending. For managed offers an ACK needs no application
  # answer, so finish the wire duty here even if CallFlow runs after M.
  defp finish_response(
         state,
         key,
         %{tx: %{kind: :client_invite}} = record,
         %{status: status} = response,
         [{:deliver, response}]
       )
       when status in 200..299 do
    notify_final_receipt(state, record, response)

    if record.defer_ack do
      {state, record} = deferred_success(state, record, response)
      apply_client_effects(state, key, record, [])
    else
      state = apply_client_effects(state, key, record, [])

      offered? =
        (record.managed_invite? or record[:reinvite] != nil) and record.request.body != ""

      cached = Sipper.Ack.cached(state.acks, response)

      case Sipper.Ack.receipt(offered?, cached, response) do
        :delegate ->
          run_client_effect(state, record, {:deliver, response})
          resend_ack(state, response)

        {:ack, success} ->
          record = state.transactions[key]
          ack_key = Sipper.Ack.key(success)
          count = Sipper.Ack.with_duplicate(record.deferred_acks[ack_key])
          {state, record} = accept_invite_target(state, record, success, ack_key)
          original = record.failed_offers[ack_key] || success
          {state, record} = acknowledge_offer(state, record, original, count)
          store_invite(state, record)

        {:replay, ack, destination} ->
          ack_key = Sipper.Ack.key(response)
          count = Sipper.Ack.with_duplicate(record.deferred_acks[ack_key])
          {state, updated} = replay_pending(state, record, ack_key, {ack, destination}, count)
          apply_client_effects(state, key, updated, [])
      end
    end
  end

  # RFC 3261 §17.1.1.2. Complete the old INVITE's ACK independently of
  # whether policy or the holder will allow another transaction.
  defp finish_response(
         state,
         key,
         record,
         %{status: status} = response,
         [{:deliver, _}, {:send_ack, _}] = effects
       )
       when (record.managed_invite? and status in [401, 407, 422, 503]) or
              (record.reinvite != nil and status == 422) do
    accept_challenge(state, key, record, response, effects)
  end

  defp finish_response(
         state,
         key,
         %{request: %{method: "UPDATE"} = request, pid: pid} = record,
         %{status: status} = response,
         [{:deliver, _}] = effects
       )
       when status in 200..299 do
    if record.timer_receipt? do
      send(
        pid,
        {:sipper, record.ref,
         {:received_final, Message.to_tag(response), System.monotonic_time(:millisecond)}}
      )
    end

    state =
      if same_generation?(state, record),
        do: accept_response_target(state, request, response, pid),
        else: state

    apply_client_effects(state, key, record, effects)
  end

  defp finish_response(state, key, record, response, effects) do
    case authenticate_retry(state, key, record, response, effects) do
      {:retried, state} ->
        state

      :no_retry ->
        apply_client_effects(state, key, record, effects)
    end
  end

  @spec accept_challenge(t(), term(), map(), Message.t(), [Transaction.effect()]) :: t()
  defp accept_challenge(state, key, record, %{status: status} = response, effects) do
    if status == 503 do
      delay = Sipper.Retry.delay_seconds(Message.get_all(response, "Retry-After"))
      if delay, do: send(record.pid, {:sipper, record.ref, {:suppress, delay}})
    end

    case acknowledge_challenge(state, record, effects) do
      :ok ->
        state = start_challenge_timer(state, key, record)
        record = Map.fetch!(state.by_ref, record.ref)

        if status in [401, 407] && record[:ring_seen] && record.auth && record.auth.retry_window do
          wait_for_ring(state, record)
        else
          finish_response(state, key, record, response, [{:deliver, response}])
        end

      {:error, _} ->
        # RFC 3261 §17.1.4. A failed ACK write ends the transaction.
        {tx, effects} = Transaction.transport_error(record.tx, :challenge_ack)
        apply_client_effects(state, key, %{record | tx: tx}, effects)
    end
  end

  # RFC 6141 §§4.7–4.8. Commit at receipt once. The ACK can wait for
  # routing while another accepted request changes the target again.
  @spec accept_invite_target(t(), map(), Message.t(), Sipper.Ack.key()) :: {t(), map()}
  defp accept_invite_target(state, record, response, key) do
    if record[:reinvite] && !Map.has_key?(record.deferred_acks, key) do
      state = accept_response_target(state, record.request, response, record.pid)

      target =
        Sipper.OfferAnswer.refresh_target(
          record.reinvite.remote_target,
          Dialog.remote_target(response),
          SecureRoute.refresh_contact?(response)
        )

      {state, put_in(record.reinvite.remote_target, target)}
    else
      {state, record}
    end
  end

  @spec same_generation?(t(), map()) :: boolean()
  defp same_generation?(_, %{early_generation: nil}), do: true

  defp same_generation?(state, record) do
    request = record.request
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}
    state.managed_dialogs[id][:generation] == record[:early_generation]
  end

  @spec remember_local_contact(t(), map()) :: t()
  defp remember_local_contact(state, %{request: %{method: method} = request, pid: pid})
       when method in ["INVITE", "UPDATE"] do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    case state.managed_dialogs[id] do
      %{flow: ^pid} = binding ->
        put_in(state.managed_dialogs[id], remember_gruu(binding, Dialog.remote_target(request)))

      _ ->
        state
    end
  end

  defp remember_local_contact(state, _), do: state

  @spec remember_contacts(t(), dialog_id(), Message.t(), Message.t()) :: t()
  defp remember_contacts(state, id, request, response) do
    update_in(state.managed_dialogs[id], fn binding ->
      binding
      |> remember_gruu(Dialog.remote_target(request))
      |> remember_gruu(Dialog.remote_target(response))
    end)
  end

  @spec accept_response_target(t(), Message.t(), Message.t(), pid()) :: t()
  defp accept_response_target(state, request, response, pid) do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    state =
      if state.managed_dialogs[id][:flow] == pid,
        do: remember_contacts(state, id, request, response),
        else: state

    case {state.managed_dialogs[id], state.dialogs[id]} do
      {%{flow: ^pid}, %Dialog{} = dialog} ->
        target =
          Sipper.OfferAnswer.refresh_target(
            dialog.remote_target,
            Dialog.remote_target(response),
            SecureRoute.refresh_contact?(response)
          )

        state = publish_contact(state, id, request, target)
        put_in(state.dialogs[id].remote_target, target)

      {%{flow: ^pid}, nil} ->
        if SecureRoute.refresh_contact?(response),
          do: put_in(state.managed_dialogs[id].early_target, Dialog.remote_target(response)),
          else: state

      _ ->
        state
    end
  end

  # A prior 180 must pass CallFlow's RSeq check before it can shorten the
  # deadline. Timer D retires the wire transaction independently. Only the
  # operation reference can resume an outstanding retry decision.
  @spec wait_for_ring(t(), map()) :: t()
  defp wait_for_ring(state, record) do
    token = make_ref()

    timer =
      Process.send_after(
        self(),
        {:retry_ready, record.ref, token, false},
        retry_deadline(record.auth),
        abs: true
      )

    send(record.pid, {:retry_ready, self(), record.ref, token})
    waiting = Map.put(record, :retry_wait, {token, timer})

    if record.tx.state == :terminated do
      %{state | by_ref: Map.put(state.by_ref, record.ref, waiting)}
    else
      store_invite(state, waiting)
    end
  end

  @spec start_challenge_timer(t(), term(), map()) :: t()
  defp start_challenge_timer(state, key, %{tx: %{timers: %{d: 0}}} = record),
    do: retire_challenge(state, key, record)

  defp start_challenge_timer(state, _, record), do: store_invite(state, sync_timers(record))

  @spec retire_challenge(t(), term(), map()) :: t()
  defp retire_challenge(state, key, record) do
    {tx, _} = Transaction.timer(record.tx, :d)
    retired = sync_timers(%{record | tx: tx})

    %{
      state
      | transactions: Map.delete(state.transactions, key),
        by_ref: Map.put(state.by_ref, record.ref, retired)
    }
  end

  @doc false
  @spec retry_permission(boolean(), boolean()) :: :retry | :withdrawn | :transport
  def retry_permission(_, false), do: :transport
  def retry_permission(true, true), do: :retry
  def retry_permission(false, true), do: :withdrawn

  @spec resume_challenge(t(), map(), boolean()) :: t()
  defp resume_challenge(state, record, ready) do
    key = {record.tx.branch, "INVITE"}
    response = record.tx.last_response

    live =
      state.transport == :udp or
        (record.connection != nil and state.conns[record.conn_key] == record.connection)

    case retry_permission(ready and Process.alive?(record.pid), live) do
      :retry -> finish_response(state, key, record, response, [{:deliver, response}])
      :withdrawn -> apply_client_effects(state, key, record, [{:deliver, response}])
      :transport -> apply_client_effects(state, key, record, [{:transport_error, :retry_write}])
    end
  end

  # The transaction accepts new receipts only until Timer M.
  # Keep the application exchange private to the first receipt for each leg.
  @spec deferred_success(t(), map(), Message.t()) :: {t(), map()}
  defp deferred_success(state, record, response) do
    key = Sipper.Ack.key(response)
    pending = Map.get(record.deferred_acks, key)

    case Sipper.Ack.deferred_receipt(state.acks[key], pending, response) do
      {:defer, offer, count} ->
        receipt =
          if record.managed_dialog?,
            do: {:deferred, System.monotonic_time(:millisecond)},
            else: :deferred

        send(record.pid, {:sipper, record.ref, {:invite_ack, offer, receipt}})
        {state, put_in(record.deferred_acks[key], {:pending, count})}

      {:queue, count} ->
        if record.managed_dialog?,
          do:
            send(record.pid, {:sipper, record.ref, {:duplicate_final, Message.to_tag(response)}})

        {state, put_in(record.deferred_acks[key], {:pending, count})}

      {:replay, ack, destination} ->
        replay_pending(state, record, key, {ack, destination}, Sipper.Ack.with_duplicate(pending))
    end
  end

  # build_and_send_ack has already written the first ACK. A failed write
  # leaves the count intact so that a retry can still cover every receipt.
  @spec flush_deferred(t(), map(), Sipper.Ack.key(), {:ok, map()} | {:error, term()}) :: t()
  defp flush_deferred(state, %{defer_ack: true} = record, key, {:ok, _}) do
    {:pending, count} = Map.fetch!(record.deferred_acks, key)
    {state, record} = replay_pending(state, record, key, Map.fetch!(state.acks, key), count - 1)

    if Map.has_key?(record, :tx) do
      apply_client_effects(state, {record.tx.branch, "INVITE"}, record, [])
    else
      {state, record} = finish_replay(state, record, key)
      state = forget_ack(state, key)

      if map_size(record.deferred_acks) == 0 do
        clear_answers(state, record.ref)
      else
        put_in(state.owed_answers[record.ref], record)
      end
    end
  end

  defp flush_deferred(state, _, _, _), do: state

  @spec replay_pending(
          t(),
          map(),
          Sipper.Ack.key(),
          {Message.t(), Sipper.AckFields.destination()},
          non_neg_integer()
        ) :: {t(), map()}
  defp replay_pending(state, record, key, _cached, 0),
    do: {state, %{record | deferred_acks: Map.delete(record.deferred_acks, key)}}

  defp replay_pending(state, record, key, {ack, destination} = cached, count) do
    case send_datagram(state, destination, ack) do
      :ok ->
        state = bind_existing(state, Tuple.delete_at(key, 3), state.conns[destination])
        replay_pending(state, record, key, cached, count - 1)

      {:error, _} ->
        {state, put_in(record.deferred_acks[key], {:pending, count})}
    end
  end

  # RFC 3261 §13.2.2.4. Retry any failed cached writes once before
  # discarding the exact ACK. Report failure before notifying retirement.
  @spec finish_replay(t(), map(), Sipper.Ack.key()) :: {t(), map()}
  defp finish_replay(state, record, key) do
    cached = state.acks[key]

    case Sipper.Ack.replay_count(cached, record.deferred_acks[key]) do
      0 ->
        {state, record}

      count ->
        {state, record} = replay_pending(state, record, key, cached, count)

        if Map.has_key?(record.deferred_acks, key) do
          send(record.pid, {:sipper, record.ref, :ack_replay_failed})
        end

        {state, %{record | deferred_acks: Map.delete(record.deferred_acks, key)}}
    end
  end

  @spec finish_replays(t(), map()) :: {t(), map()}
  defp finish_replays(
         state,
         %{managed_dialog?: true, tx: %{state: :terminated}} = record
       ) do
    Enum.reduce(Map.keys(record.deferred_acks), {state, record}, fn key, {state, record} ->
      finish_replay(state, record, key)
    end)
  end

  defp finish_replays(state, record), do: {state, record}

  @spec offer_ack(t(), map(), Message.t()) :: {{:ok, map()} | {:error, term()} | :invalid, t()}
  defp offer_ack(state, record, response) do
    case valid_ack(record, response) do
      :ok ->
        dialog = Dialog.from_response(record.request, response)
        previous = current_target(state, record[:reinvite], record.pid)

        routes =
          Sipper.OfferAnswer.ack_routes(
            previous != nil,
            (previous && previous.route_set) || [],
            dialog.route_set
          )

        dialog =
          if previous,
            do: %{
              previous
              | invite_cseq: dialog.invite_cseq,
                route_set: routes
            },
            else: %{dialog | route_set: routes}

        build_and_send_ack(state, record, dialog, response, [], Sipper.Ack.key(response))

      {:error, :missing_contact} when is_map(record.tls_route) ->
        {{:error, :secure_route_required}, state}

      {:error, _reason} ->
        {:invalid, state}
    end
  end

  @spec acknowledge_offer(t(), map(), Message.t(), pos_integer()) :: {t(), map()}
  defp acknowledge_offer(state, record, response, count) do
    key = Sipper.Ack.key(response)

    if Map.has_key?(state.routing.jobs, {record.ref, key}) do
      {state, put_in(record.deferred_acks[key], {:pending, count})}
    else
      attempt_offer_ack(state, record, response, key, count)
    end
  end

  @spec attempt_offer_ack(t(), map(), Message.t(), Sipper.Ack.key(), pos_integer()) ::
          {t(), map()}
  defp attempt_offer_ack(state, record, response, key, count) do
    {result, state} = offer_ack(state, record, response)

    # Do not let a retransmission change the route of an unacknowledged
    # dialog. Only a successful write creates an ACK cache entry.
    case result do
      :invalid ->
        if not Map.has_key?(record.failed_offers, key),
          do: send(record.pid, {:sipper, record.ref, {:invite_ack, response, :error}})

        {state, put_in(record.failed_offers[key], nil)}

      {:ok, %{dialog: dialog}} ->
        record = %{record | failed_offers: Map.delete(record.failed_offers, key)}

        {state, record} =
          replay_pending(state, record, key, Map.fetch!(state.acks, key), count - 1)

        send(record.pid, {:sipper, record.ref, {:invite_ack, response, {:ok, dialog}}})
        {state, record}

      {:error, {:discover, _, _} = lookup} ->
        state = start_lookup(state, {record.ref, key}, record.pid, lookup, {:offer, response})
        {state, put_in(record.deferred_acks[key], {:pending, count})}

      {:error, reason} ->
        reason =
          SecureRoute.ack_error(
            state.transport,
            match?({_, {:ok, _}}, state.routing.answer),
            reason
          )

        failure = SecureRoute.ack_failure(is_map(record.tls_route), reason)

        if not Map.has_key?(record.failed_offers, key) do
          send(record.pid, {:sipper, record.ref, {:invite_ack, response, failure}})
        end

        record = put_in(record.failed_offers[key], SecureRoute.retry_source(reason, response))
        {state, put_in(record.deferred_acks[key], {:pending, count})}
    end
  end

  @spec finish_offers(t(), map()) :: {t(), map()}
  defp finish_offers(state, %{tx: %{state: :terminated}, failed_offers: _} = record) do
    Enum.reduce(record.failed_offers, {state, record}, fn {key, response}, {acc, entry} ->
      if response do
        {:pending, count} = entry.deferred_acks[key]
        acknowledge_offer(acc, entry, response, count)
      else
        {acc, entry}
      end
    end)
  end

  defp finish_offers(state, record), do: {state, record}

  @spec change_auth(t(), keyword(), pid(), tuple()) :: map() | nil
  defp change_auth(state, opts, pid, destination) do
    opts =
      if match?({:managed, _}, state.handler) or opts[:credential_holder] != nil,
        do: opts,
        else: Keyword.put_new(opts, :auth_profile, :raw)

    case opts[:reinvite] || opts[:update_dialog] do
      nil ->
        auth_context(opts)

      dialog ->
        dialog = current_target(state, dialog, pid)
        next = Dialog.routing(dialog).destination

        opts
        |> Keyword.put(:authorized_hop, opts[:prack_hop])
        |> cleanup_options(dialog, next, destination)
        |> auth_context()
    end
  end

  @spec auth_context(keyword()) :: map() | nil
  defp auth_context(opts) do
    case opts[:credentials] do
      nil ->
        nil

      credentials ->
        {attempts, counts} = Keyword.get(opts, :auth_progress, {0, %{}})

        %{
          credentials: credentials,
          holder: opts[:credential_holder],
          registration_guard: opts[:registration_guard],
          registration_edge: opts[:registration_edge],
          removal: opts[:expires] == 0,
          profile: opts[:auth_profile] || :standard,
          deadline: opts[:options_deadline] || opts[:commit_before],
          retry_window: opts[:retry_window],
          attempts: attempts,
          counts: counts,
          signed: %{},
          dialog: opts[:update_dialog] != nil or opts[:reinvite] != nil,
          rejected: opts[:auth_rejected] || MapSet.new()
        }
    end
  end

  @spec authenticate_retry(t(), term(), map(), Sipper.Message.t(), [Sipper.Transaction.effect()]) ::
          {:retried, t()} | :no_retry
  defp authenticate_retry(state, key, record, response, effects) do
    with %{attempts: attempts} = auth when not is_nil(auth) <- record.auth,
         true <- Sipper.Auth.transport_allowed?(auth.profile, state.transport),
         true <- current_dialog_write?(state, record.change_opts, record.pid),
         :ok <- check_write(record.options_deadline),
         true <- registration_open?(record),
         true <- active_request?(state, record),
         true <- Sipper.Call.may_send?(record[:stop_ref], :retry),
         true <- Enum.any?(effects, &match?({:deliver, ^response}, &1)),
         true <- Message.final_response?(response),
         scope when not is_nil(scope) <- Sipper.Auth.scope(response.status),
         :ok <- check_write(retry_deadline(auth)),
         {:ok, request, counts, challenge} <-
           sign_retry(state, retry_bounds(state, record), response, Map.put(auth, :live, true)),
         :ok <- check_write(retry_deadline(auth)),
         :ok <- check_signed_size(record, request, counts),
         :committed <- commit_retry(state, record, effects, request) do
      challenge_key = {scope, challenge.realm}

      tx =
        Transaction.client(request,
          t1: state.t1,
          t2: state.t2,
          t4: state.t4,
          reliable: reliable_transport?(state.transport)
        )

      new_ref = record.ref
      new_key = {Message.top_via_branch(request), request.method}

      if record.notify_request? and not auth.dialog,
        do: notify_retry(record.pid, new_ref, request)

      rejected = MapSet.put(auth.rejected, challenge_key)

      new_record = %{
        record
        | tx: tx,
          request: request,
          timer_refs: %{},
          auth: %{
            auth
            | attempts: attempts + 1,
              counts: counts,
              rejected: rejected,
              signed: Map.put(auth.signed, scope, challenge)
          }
      }

      new_record = sync_timers(new_record)
      state = remember_local_contact(state, new_record)

      prior = retain_transaction(state.transactions, key, record)
      notify_timer_bounds(new_record)
      notify_signed(new_record)

      state = %{
        state
        | transactions: Map.put(prior, new_key, new_record),
          by_ref: Map.put(state.by_ref, new_ref, new_record),
          nonce_counts: if(auth.holder, do: state.nonce_counts, else: counts)
      }

      {:retried, state}
    else
      :withdrawn ->
        {:retried, apply_client_effects(state, key, record, [{:deliver, response}])}

      failure when failure in [:failed, :challenge_ack] ->
        reason = if failure == :failed, do: :retry_write, else: :challenge_ack
        {:retried, apply_client_effects(state, key, record, [{:transport_error, reason}])}

      {:error, :auth_unavailable} ->
        finish_retry(
          state,
          key,
          record,
          effects,
          signing_failure(record.options_deadline, response.status)
        )

      {:error, reason}
      when reason in [:auth_rejected, :nonce_count_exhausted, :retry_exhausted] and
             is_pid(record.auth.holder) and is_nil(record.options_deadline) ->
        kind = if reason == :auth_rejected, do: :auth_rejected, else: :auth_exhausted
        finish_retry(state, key, record, effects, {kind, response.status})

      {:error, :limit} ->
        finish_retry(state, key, record, effects, :limit)

      {:error, reason}
      when reason in [:nonce_count_exhausted, :retry_exhausted] and
             is_integer(record.options_deadline) ->
        finish_retry(state, key, record, effects, {:auth_exhausted, response.status})

      _ ->
        :no_retry
    end
  end

  @spec signing_failure(integer() | nil, 401 | 407) ::
          :auth_unavailable | {:auth_unavailable, 401 | 407}
  defp signing_failure(nil, _), do: :auth_unavailable
  defp signing_failure(_, status), do: {:auth_unavailable, status}

  @spec retain_transaction(map(), term(), map()) :: map()
  defp retain_transaction(records, _, %{tx: %{state: :terminated}}), do: records
  defp retain_transaction(records, key, record), do: Map.put(records, key, sync_timers(record))

  @doc false
  @spec retry_result(:ok | {:error, term()}) :: :committed | :failed
  def retry_result(:ok), do: :committed
  def retry_result({:error, _}), do: :failed

  # RFC 3261 §§17.1.1.2 and 22.2. Finish the old transaction ACK
  # before starting a new branch. No new timers until its write succeeds.
  @spec commit_retry(t(), map(), [Transaction.effect()], Message.t()) ::
          :committed | :withdrawn | :failed | :challenge_ack
  defp commit_retry(state, record, effects, request) do
    with :ok <- acknowledge_challenge(state, record, effects),
         true <- Sipper.Call.may_send?(record[:stop_ref], :retry),
         deadline = retry_deadline(record.auth),
         retry = %{
           record
           | options_deadline: deadline,
             registered_route: Sipper.RegistrationRoute.retry(record.registered_route)
         },
         result = write_new_request(state, retry, request, nil),
         false <- result == {:error, :options_deadline} do
      retry_result(result)
    else
      {:error, _} -> :challenge_ack
      _ -> :withdrawn
    end
  end

  @spec acknowledge_challenge(t(), map(), [Transaction.effect()]) :: :ok | {:error, term()}
  defp acknowledge_challenge(state, record, effects) do
    Enum.reduce_while(effects, :ok, fn
      {:deliver, _}, _ ->
        {:cont, :ok}

      effect, _ ->
        case run_client_effect(state, record, effect) do
          {:error, _} = failure -> {:halt, failure}
          _ -> {:cont, :ok}
        end
    end)
  end

  # RFC 4028 §7.4. The challenge can follow a newer peer minimum.
  # Keep the original record for transaction ACK and cleanup.
  @spec retry_bounds(t(), map()) :: map()
  defp retry_bounds(state, %{timer_receipt?: true} = record),
    do: %{
      record
      | request:
          Sipper.Gruu.refresh(
            add_session_headers(state, record.request, record.pid),
            record.identity
          )
    }

  defp retry_bounds(_, record),
    do: %{record | request: Sipper.Gruu.refresh(record.request, record.identity)}

  @spec sign_retry(t(), map(), Message.t(), map()) :: Sipper.Auth.retry_result()
  defp sign_retry(state, record, response, %{holder: nil} = auth) do
    counts = Map.merge(auth.counts, state.nonce_counts, fn _key, a, b -> max(a, b) end)

    Sipper.Auth.checked_retry(
      record.request,
      response,
      auth.credentials,
      auth,
      counts,
      new_branch(state)
    )
  end

  defp sign_retry(state, record, response, auth) do
    Sipper.CredentialHolder.sign_request(
      auth.holder,
      record.request,
      response,
      auth,
      new_branch(state),
      retry_deadline(auth)
    )
  end

  @spec finish_retry(
          t(),
          term(),
          map(),
          [Transaction.effect()],
          :limit
          | :auth_unavailable
          | {:auth_exhausted | :auth_rejected | :auth_unavailable, 401 | 407}
        ) :: {:retried, t()}
  defp finish_retry(state, key, record, effects, event) do
    send(record.pid, {:sipper, record.ref, event})
    remaining = Enum.reject(effects, &match?({:deliver, _}, &1))
    {:retried, apply_client_effects(state, key, record, remaining)}
  end

  @spec notify_signed(map()) :: :ok
  defp notify_signed(%{auth: %{dialog: true} = auth} = record) do
    {seq, _} = Message.cseq(record.request)
    send(record.pid, {:dialog_signed, record.ref, seq, auth.attempts, auth.rejected})
    :ok
  end

  defp notify_signed(%{managed_invite?: true} = record) do
    send(
      record.pid,
      {:sipper, record.ref, {:invite_auth, record.auth.attempts, record.auth.counts}}
    )

    :ok
  end

  defp notify_signed(%{registration_guard: guard} = record) when is_reference(guard) do
    send(record.pid, {:sipper, record.ref, {:register_attempts, record.auth.attempts}})
    :ok
  end

  defp notify_signed(%{options_deadline: nil}), do: :ok

  defp notify_signed(record) do
    {cseq, _} = Message.cseq(record.request)
    auth = record.auth

    keys =
      Enum.map(auth.signed, fn {scope, challenge} -> {scope, challenge.realm, challenge.nonce} end)

    counts = Map.take(auth.counts, keys)
    send(record.pid, {:sipper, record.ref, {:signed, cseq, auth.attempts, counts}})
    :ok
  end

  # RFC 3261 §18.1.1. The signed wire image can exceed the initial size.
  @doc false
  @spec signed_fits?(boolean(), integer() | nil, :udp | :tcp | :tls, non_neg_integer()) ::
          boolean()
  def signed_fits?(false, nil, _, _), do: true
  def signed_fits?(_, _, transport, bytes), do: fits_transport?(transport, bytes)

  @spec check_signed_size(map(), Message.t(), Sipper.Auth.counts()) :: :ok | {:error, :limit}
  defp check_signed_size(record, request, counts) do
    bytes = IO.iodata_length(Message.encode(request))

    if signed_fits?(
         record.managed_invite? or record.auth.dialog,
         record.options_deadline,
         record.transport,
         bytes
       ) do
      :ok
    else
      if record.managed_invite? do
        auth = %{record.auth | attempts: record.auth.attempts + 1, counts: counts}
        notify_signed(%{record | auth: auth})
      end

      {:error, :limit}
    end
  end

  @spec active_request?(t(), map()) :: boolean()
  defp active_request?(state, record) do
    case Map.get(state.by_ref, record.ref) do
      nil -> false
      active -> active.request == record.request and active.tx.branch == record.tx.branch
    end
  end

  @spec resend_ack(t(), Sipper.Message.t()) :: t()
  defp resend_ack(state, response) do
    case Sipper.AckFields.choose(Sipper.Ack.cached(state.acks, response), :none) do
      :none ->
        state

      {ack, destination} ->
        send_datagram(state, destination, ack)
        state
    end
  end

  @spec retire_update(t(), map(), [Transaction.effect()]) :: t()
  defp retire_update(
         state,
         %{request: %{method: "UPDATE"} = request, pid: flow} = record,
         effects
       ) do
    id = {Message.call_id(request), Message.from_tag(request), Message.to_tag(request)}

    if state.managed_dialogs[id][:flow] == flow and same_generation?(state, record) and
         Enum.any?(effects, &update_lost?(record, &1)),
       do: put_in(state.managed_dialogs[id].lost, true),
       else: state
  end

  defp retire_update(state, %{reinvite: %Dialog{} = d, pid: flow}, effects) do
    id = {d.call_id, d.local_tag, d.remote_tag}

    if state.managed_dialogs[id][:flow] == flow and Enum.any?(effects, &Sipper.Update.lost?/1) do
      invalidate_refer_dialog(state, flow, id)
      put_in(state.managed_dialogs[id].lost, true)
    else
      state
    end
  end

  defp retire_update(state, _, _), do: state

  @spec update_lost?(map(), Transaction.effect()) :: boolean()
  defp update_lost?(
         %{request: request} = record,
         {:deliver, %{status: status} = response} = effect
       ) do
    invalid =
      record.early_generation != nil and status in 200..299 and
        Sipper.SessionTimer.grant(record.session_timer, request, response) == :invalid

    invalid or Sipper.Update.lost?(effect) or
      Sipper.Update.uncertain?(
        request.body != "",
        Sipper.OfferAnswer.description(response) != nil,
        status in 200..299
      )
  end

  defp update_lost?(_, effect), do: Sipper.Update.lost?(effect)

  # RFC 3261 §17.1.4. A failed Timer E write terminates the transaction.
  @spec retransmit_probe(t(), map(), Transaction.t(), [Transaction.effect()]) ::
          {Transaction.t(), [Transaction.effect()]}
  defp retransmit_probe(state, %{probe_ref: ref} = record, tx, [{:send_request, _} = effect])
       when is_reference(ref) or record.transfer? or is_reference(record.notifier) do
    case run_client_effect(state, record, effect) do
      :ok -> {tx, []}
      {:error, reason} -> Transaction.transport_error(tx, reason)
    end
  end

  defp retransmit_probe(_, _, tx, effects), do: {tx, effects}

  @spec apply_client_effects(t(), term(), map(), [Sipper.Transaction.effect()]) :: t()
  defp apply_client_effects(state, key, record, effects) do
    state = retire_update(state, record, effects)
    state = retire_referral(state, record, effects)
    {state, record} = finish_offers(state, record)

    if is_reference(record[:notifier]) and Map.has_key?(state.by_ref, record.ref) do
      # Locally owned transactions must retire before the next queued request.
      {events, other} =
        Enum.split_with(
          effects,
          &match?({event, _} when event in [:deliver, :timeout, :transport_error], &1)
        )

      next = complete_or_hold(state, key, record, other)

      Enum.reduce(events, next, fn
        {:deliver, response}, acc -> notify_result(acc, record.ref, {:response, response})
        event, acc -> notify_result(acc, record.ref, event)
      end)
    else
      complete_or_hold(state, key, record, effects)
    end
  end

  # RFC 6026 §7.2. Timer M retires matching immediately. Work owed for
  # previously received successes keeps its own bounded resolution budget.
  @doc false
  @spec retain_lookup?(atom(), boolean()) :: boolean()
  def retain_lookup?(_, false), do: false
  def retain_lookup?(:terminated, pending), do: pending
  def retain_lookup?(_, _), do: false

  @spec complete_or_hold(t(), term(), map(), [Transaction.effect()]) :: t()
  defp complete_or_hold(state, key, record, effects) do
    pending =
      Enum.any?(record.deferred_acks, fn {ack, _} ->
        Map.has_key?(state.routing.jobs, {record.ref, ack})
      end)

    if retain_lookup?(record.tx.state, pending) do
      state = %{state | transactions: Map.delete(state.transactions, key)}
      put_in(state.by_ref[record.ref], Map.put(record, :held_effects, effects))
    else
      complete_effects(state, key, record, effects)
    end
  end

  @spec complete_effects(t(), term(), map(), [Transaction.effect()]) :: t()
  defp complete_effects(state, key, record, effects) do
    if record.tx.state == :terminated do
      for ack <- Map.keys(record.failed_offers),
          do: send(record.pid, {:sipper, record.ref, {:offer_ack_failed, ack}})
    end

    {state, record} = finish_replays(state, record)
    Enum.each(effects, fn effect -> run_client_effect(state, record, effect) end)

    case record.tx.state do
      :terminated ->
        Enum.each(record.timer_refs, fn {_name, {_ms, ref}} -> Process.cancel_timer(ref) end)
        state = %{state | transactions: Map.delete(state.transactions, key)}

        if record[:reinvite] && active_request?(state, record),
          do: send(record.pid, {:client_complete, record.ref})

        state = purge_invite_acks(state, record)

        if active_request?(state, record) do
          %{state | by_ref: Map.delete(state.by_ref, record.ref)}
        else
          state
        end

      _ ->
        record = sync_timers(record)

        by_ref =
          if active_request?(state, record),
            do: Map.put(state.by_ref, record.ref, record),
            else: state.by_ref

        %{state | transactions: Map.put(state.transactions, key, record), by_ref: by_ref}
    end
  end

  @spec run_client_effect(t(), map(), Sipper.Transaction.effect()) ::
          :ok | {:error, term()} | {:sipper, reference(), term()}
  defp run_client_effect(state, record, {:send_request, request}) do
    write_request(state, record, request, nil, :retransmit)
  end

  defp run_client_effect(state, record, {:send_ack, ack}) do
    send_datagram(state, record.conn_key || record.destination, ack)
  end

  defp run_client_effect(
         _state,
         %{managed_dialog?: true, tx: %{kind: :client_invite}} = record,
         {:deliver, %{status: status} = message}
       )
       when status in 100..199 do
    send(
      record.pid,
      {:sipper, record.ref, {:provisional, message, record.provisional_at}}
    )
  end

  defp run_client_effect(_state, record, {:deliver, message}) do
    event =
      if Message.response?(message), do: {:response, message}, else: {:ack, message}

    send(record.pid, {:sipper, record.ref, event})
  end

  defp run_client_effect(_state, record, {:timeout, reason}) do
    send(record.pid, {:sipper, record.ref, {:timeout, reason}})
  end

  defp run_client_effect(_state, record, {:transport_error, reason}) do
    send(record.pid, {:sipper, record.ref, {:transport_error, reason}})
  end

  # RFC 6026 §7.2. Only the successful INVITE ends on M. A challenged
  # branch can finish on D with the same operation ref. Send from the
  # endpoint so all earlier per-dialog ACK results precede this notice.
  defp run_client_effect(
         _state,
         %{managed_invite?: true, tx: %{kind: :client_invite, last_response: %{status: status}}} =
           record,
         :terminated
       )
       when status in 200..299 do
    send(record.pid, {:sipper, record.ref, :invite_expired})
  end

  defp run_client_effect(_state, _record, _effect), do: :ok

  @spec sync_timers(map()) :: map()
  defp sync_timers(record) do
    desired = record.tx.timers

    timer_refs =
      Enum.reduce(desired, record.timer_refs, fn {name, milliseconds}, refs ->
        case Map.get(refs, name) do
          {^milliseconds, ref} ->
            Map.put(refs, name, {milliseconds, ref})

          {_old_ms, ref} ->
            Process.cancel_timer(ref)
            Map.put(refs, name, {milliseconds, schedule(record, name, milliseconds)})

          nil ->
            Map.put(refs, name, {milliseconds, schedule(record, name, milliseconds)})
        end
      end)

    timer_refs =
      Enum.reduce(timer_refs, %{}, fn {name, {milliseconds, ref}}, acc ->
        if Map.has_key?(desired, name) do
          Map.put(acc, name, {milliseconds, ref})
        else
          Process.cancel_timer(ref)
          acc
        end
      end)

    %{record | timer_refs: timer_refs}
  end

  @spec schedule(map(), atom(), non_neg_integer()) :: reference()
  defp schedule(record, name, milliseconds) do
    key = {Message.top_via_branch(record.request), record.request.method}
    Process.send_after(self(), {:timer, key, name}, milliseconds)
  end

  # RFC 6026 §§7.2, 8.4. Retire the transaction and cache on M. The
  # transaction user can still owe answers for 2xx already delivered.
  @spec ack_context(t(), reference(), pid()) :: {:ok, map()} | :error
  defp ack_context(state, ref, caller) do
    case state.owed_answers[ref] || state.by_ref[ref] do
      %{managed_dialog?: true, pid: ^caller} = record ->
        if Process.alive?(caller), do: {:ok, record}, else: :error

      %{managed_dialog?: true} ->
        :error

      nil ->
        :error

      record ->
        {:ok, record}
    end
  end

  @spec preserve_answers(t(), map()) :: t()
  defp preserve_answers(state, %{managed_dialog?: true, defer_ack: true} = record) do
    pending =
      Map.filter(record.deferred_acks, fn {key, receipt} ->
        Sipper.Ack.outstanding(state.acks[key], receipt) > 0
      end)

    if map_size(pending) > 0 do
      timer = Process.send_after(self(), {:expire_answers, record.ref}, 31_500)

      context = %{
        ref: record.ref,
        pid: record.pid,
        request: record.request,
        managed_dialog?: true,
        managed_invite?: true,
        answer_timeout: record[:answer_timeout],
        tls_route: record[:tls_route],
        authorized_hop: record[:authorized_hop],
        defer_ack: true,
        deferred_acks: pending,
        timer: timer,
        monitor: Process.monitor(record.pid)
      }

      put_in(state.owed_answers[record.ref], context)
    else
      state
    end
  end

  defp preserve_answers(state, _), do: state

  @spec clear_monitored_answers(t(), reference()) :: t()
  defp clear_monitored_answers(state, monitor) do
    ref =
      Enum.find_value(state.owed_answers, fn {ref, entry} ->
        if entry.monitor == monitor, do: ref
      end)

    clear_answers(state, ref)
  end

  @spec clear_answers(t(), reference() | nil) :: t()
  defp clear_answers(state, ref) do
    case Map.pop(state.owed_answers, ref) do
      {nil, _} ->
        state

      {entry, rest} ->
        Process.cancel_timer(entry.timer)
        Process.demonitor(entry.monitor, [:flush])
        retire_dialogs(%{state | owed_answers: rest}, Message.top_via_branch(entry.request), %{})
    end
  end

  # Replay uses the full dialog key. Retirement uses only Call-ID and
  # INVITE CSeq so unrelated calls do not pay for each other's ACKs.
  @spec cache_ack(t(), Sipper.Ack.key(), {Message.t(), Sipper.AckFields.destination()}) :: t()
  defp cache_ack(state, key, value) do
    group = Sipper.Ack.invite_key(key)
    keys = Map.update(state.routing.ack_keys, group, %{key => true}, &Map.put(&1, key, true))
    %{state | acks: Map.put(state.acks, key, value), routing: %{state.routing | ack_keys: keys}}
  end

  @spec forget_ack(t(), Sipper.Ack.key()) :: t()
  defp forget_ack(state, key) do
    group = Sipper.Ack.invite_key(key)
    remaining = state.routing.ack_keys |> Map.fetch!(group) |> Map.delete(key)

    keys =
      if map_size(remaining) == 0,
        do: Map.delete(state.routing.ack_keys, group),
        else: Map.put(state.routing.ack_keys, group, remaining)

    %{state | acks: Map.delete(state.acks, key), routing: %{state.routing | ack_keys: keys}}
  end

  @spec purge_invite_acks(t(), map()) :: t()
  defp purge_invite_acks(state, %{tx: %Transaction{kind: :client_invite}} = record) do
    state = preserve_answers(state, record)
    call_id = Message.call_id(record.request)
    cseq = elem(Message.cseq(record.request) || {nil, nil}, 0)

    {expired, keys} = Map.pop(state.routing.ack_keys, {call_id, cseq}, %{})
    acks = Map.drop(state.acks, Map.keys(expired))

    pending = get_in(state.owed_answers, [record.ref, :deferred_acks]) || %{}

    retire_dialogs(
      %{state | acks: acks, routing: %{state.routing | ack_keys: keys}},
      record.tx.branch,
      pending
    )
  end

  defp purge_invite_acks(state, _record), do: state

  @spec retire_dialogs(t(), binary() | nil, %{optional(Sipper.Ack.key()) => Sipper.Ack.pending()}) ::
          t()
  defp retire_dialogs(state, branch, pending) do
    protected = MapSet.new(Map.keys(pending), &Tuple.delete_at(&1, 3))

    managed =
      Map.reject(state.managed_dialogs, fn {key, %{branch: owner}} ->
        live = Map.has_key?(state.dialogs, key) or MapSet.member?(protected, key)
        retire_early?(branch, owner, live)
      end)

    %{state | managed_dialogs: managed}
  end

  @doc false
  @spec retire_early?(binary() | nil, binary() | nil, boolean()) :: boolean()
  def retire_early?(branch, branch, false), do: true
  def retire_early?(_, _, _), do: false

  # -- server requests ------------------------------------------------------

  @typep request_source :: {:inet.ip_address(), :inet.port_number()} | {:tls, :ssl.sslsocket()}

  @spec handle_request(t(), Message.t(), request_source()) :: t()
  defp handle_request(state, request, source) do
    branch = Message.top_via_branch(request)
    match = find_server(state, request, branch)

    action =
      if Sipper.Trunk.permits?(state, request, source, match),
        do: incoming_action(state, request, source, match),
        else: :ignore

    case action do
      :deliver ->
        deliver_request(state, request, source, branch, match)

      :ignore ->
        state

      :reject when request.method == "ACK" ->
        state

      :reject ->
        code = if request.method == "REFER" and state.transport == :udp, do: 403, else: 481
        response = Message.response(request, code, Message.reason_phrase(code))

        send_response(
          state,
          source,
          prepare_response(response, request, source, state.id_source.())
        )

        state
    end
  end

  @spec incoming_action(t(), Message.t(), request_source(), {:ok, term(), map()} | :error) ::
          :ignore | :reject | :deliver
  # Reject a different peer before it can create or replay a transaction.
  defp incoming_action(
         %{handler: {:managed, _}},
         %{method: method},
         source,
         {:ok, _, %{source: previous}}
       )
       when method in ["NOTIFY", "SUBSCRIBE", "REFER"] and source != previous, do: :ignore

  defp incoming_action(
         %{handler: {:managed, _}} = state,
         %{method: "NOTIFY"} = req,
         source,
         match
       ) do
    id = Message.call_id(req)

    case Enum.find(state.routing.subscriptions, fn {_, s} -> s.id == id end) do
      nil -> transaction_source(state, req, source, match)
      {_, sub} -> if Subscription.source?(sub, source), do: :deliver, else: :reject
    end
  end

  defp incoming_action(
         %{handler: {:managed, _}} = state,
         %{method: "SUBSCRIBE"} = req,
         source,
         match
       ) do
    id = Message.call_id(req)

    case Enum.find(state.routing.notifiers, fn {_, n} -> n.dialog.call_id == id end) do
      nil -> transaction_source(state, req, source, match)
      {_, n} -> if n.inc.source == source, do: :deliver, else: :reject
    end
  end

  defp incoming_action(
         %{transport: :udp, handler: {:managed, _}} = state,
         %{method: "REFER"} = req,
         source,
         :error
       ) do
    id = IncomingRefer.relation(req)

    case state.managed_dialogs[id] do
      %{transfer_peer: peer} when not is_nil(peer) and peer != source -> :reject
      _ -> :deliver
    end
  end

  defp incoming_action(state, req, source, match),
    do: transaction_source(state, req, source, match)

  @spec transaction_source(t(), Message.t(), request_source(), {:ok, term(), map()} | :error) ::
          :ignore | :reject | :deliver
  defp transaction_source(_, _, {:tls, _} = source, {:ok, _, record}),
    do: SecureRoute.incoming(true, source == record.source)

  defp transaction_source(state, request, {:tls, socket}, :error) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}

    case state.managed_dialogs[id] do
      %{socket: bound} -> SecureRoute.dialog_delivery(true, true, bound == socket)
      nil -> :deliver
    end
  end

  defp transaction_source(_, _, _, _), do: :deliver

  @spec deliver_request(
          t(),
          Message.t(),
          request_source(),
          binary() | nil,
          {:ok, term(), map()} | :error
        ) :: t()
  defp deliver_request(
         state,
         %{method: "ACK"} = request,
         _,
         _,
         {:ok, _, %{change_flow: _, tx: %{state: :accepted}}}
       ),
       do: acknowledge_change(state, request)

  defp deliver_request(state, request, _, _, {:ok, key, record}) do
    {tx, effects} = Transaction.receive_request(record.tx, request)

    if record[:change_flow] && record.tx.state == :completed && tx.state == :confirmed,
      do: send(record.change_flow, {:server_complete, key, false})

    apply_server_effects(state, key, %{record | tx: tx}, effects)
  end

  defp deliver_request(state, request, source, branch, :error),
    do: start_server(state, request, source, branch)

  @spec find_server(t(), Sipper.Message.t(), binary() | nil) :: {:ok, term(), map()} | :error
  defp find_server(state, %Message{method: "ACK"} = request, _branch) do
    Enum.find_value(state.servers, :error, fn {key, record} ->
      if record.tx.kind == :server_invite and Transaction.matches_server?(record.tx, request) do
        {:ok, key, record}
      end
    end)
  end

  defp find_server(state, request, branch) do
    sent_by = Message.top_via_sent_by(request)

    key = {branch, sent_by && sent_by.host, sent_by && sent_by.port, request.method}

    case Map.fetch(state.servers, key) do
      {:ok, record} -> {:ok, key, record}
      :error -> :error
    end
  end

  @spec pin_refer_transaction(t(), Message.t()) :: t()
  defp pin_refer_transaction(
         %{transport: :udp, handler: {:managed, _}} = state,
         %{method: "REFER"} = req
       ) do
    ref = make_ref()
    pin = %{socket: state.socket, port: state.port, monitor: ref, retiring: ref}
    update_in(state.routing.udp_dialogs, &Map.put_new(&1, Message.call_id(req), pin))
  end

  defp pin_refer_transaction(state, _), do: state

  @spec start_server(
          t(),
          Sipper.Message.t(),
          request_source(),
          binary() | nil
        ) :: t()
  defp start_server(state, %Message{method: "ACK"} = request, _source, _branch) do
    case Sipper.TrunkDialog.match_entry(state, request) do
      nil ->
        acknowledge_change(state, request)

      e ->
        if valid_request_identity?(request),
          do: Sipper.TrunkDialog.ack(state, request, e),
          else: state
    end
  end

  defp start_server(state, %Message{method: "CANCEL"} = cancel, source, branch) do
    case find_server(state, %{cancel | method: "INVITE"}, Message.top_via_branch(cancel)) do
      {:ok, _key, invite_record} ->
        respond_to_cancel(state, cancel, source, branch, 200, invite_record.to_tag, invite_record)

      :error ->
        respond_to_cancel(
          state,
          cancel,
          source,
          branch,
          481,
          state.id_source.(),
          nil
        )
    end
  end

  defp start_server(state, request, source, branch) do
    tx =
      Transaction.server(request,
        t1: state.t1,
        t2: state.t2,
        t4: state.t4,
        reliable: state.transport in [:tcp, :tls]
      )

    sent_by = Message.top_via_sent_by(request)
    key = {branch, sent_by && sent_by.host, sent_by && sent_by.port, request.method}

    record = %{
      tx: tx,
      request: request,
      source: source,
      ref: nil,
      pid: nil,
      timer_refs: %{},
      trying_ref: nil,
      started_at: System.monotonic_time(:millisecond),
      to_tag: state.id_source.()
    }

    state = %{state | servers: Map.put(state.servers, key, record)}
    state = pin_refer_transaction(state, request)

    state =
      if request.method == "INVITE" do
        trying =
          prepare_response(
            Message.response(request, 100, "Trying", []),
            request,
            source,
            record.to_tag
          )

        {tx, effects} = Transaction.respond(tx, trying)
        apply_server_effects(state, key, %{record | tx: tx}, effects)
      else
        schedule_trying(state, key, record)
      end

    route_server_request(state, request, key)
  end

  # RFC 3261 §13.3.1.4 and RFC 6026 §8.4. Keep Timer L even after ACK.
  @spec schedule_success(map(), term(), pos_integer()) :: map()
  defp schedule_success(record, key, interval) do
    timer = :erlang.start_timer(interval, self(), {:repeat_success, key})
    Map.put(record, :success, {timer, interval})
  end

  @spec acknowledge_change(t(), Message.t()) :: t()
  defp acknowledge_change(state, request) do
    with true <- valid_request_identity?(request),
         {:ok, n} <- remote_sequence(request),
         {key, %{success: {timer, _}} = record} <-
           Enum.find(state.servers, &success_for?(&1, request, n)) do
      Process.cancel_timer(timer)
      send(record.change_flow, {:server_complete, key, false})
      put_in(state.servers[key], Map.delete(record, :success))
    else
      _ -> notify_handler(state, {:ack, request})
    end
  end

  @spec success_for?({term(), map()}, Message.t(), non_neg_integer()) :: boolean()
  defp success_for?({_, %{success: _, request: invite}}, ack, n) do
    Message.cseq(invite) == {n, "INVITE"} and Message.call_id(invite) == Message.call_id(ack) and
      Message.to_tag(invite) == Message.to_tag(ack) and
      Message.from_tag(invite) == Message.from_tag(ack)
  end

  defp success_for?(_, _, _), do: false

  @spec route_server_request(t(), Message.t(), term()) :: t()
  defp route_server_request(%{handler: {:managed, _}} = state, request, key) do
    if valid_request_identity?(request) do
      route_managed_request(state, request, key)
    else
      dialog_response(state, key, request, 400)
    end
  end

  defp route_server_request(state, request, key),
    do: notify_handler(state, {:request, request, key})

  # RFC 3261 §§7.3.1, 8.2.2 and 25.1. Only a genuinely absent To tag
  # can introduce an initial request. Reject ambiguous singleton fields.
  @spec valid_request_identity?(Message.t()) :: boolean()
  def valid_request_identity?(request) do
    with [_] <- Message.get_all(request, "Call-ID"),
         [from] <- Message.get_all(request, "From"),
         [to] <- Message.get_all(request, "To") do
      Enum.all?([from, to], fn field ->
        match?([_], Sipper.Address.split_list(field)) and
          Sipper.OfferAnswer.valid_tags?(Message.address_tags(field))
      end)
    else
      _ -> false
    end
  end

  @spec subscription_policy(t(), Message.t()) :: :sips | :both
  defp subscription_policy(state, %{method: "NOTIFY"} = req) do
    id = Message.call_id(req)

    if Enum.any?(state.routing.subscriptions, fn {_, s} -> s.id == id and s.plan.secure end),
      do: :sips,
      else: :both
  end

  defp subscription_policy(state, %{method: "SUBSCRIBE"} = req) do
    id = Message.call_id(req)

    if Enum.any?(state.routing.notifiers, fn {_, n} ->
         n.dialog.call_id == id and n.dialog.secure
       end), do: :sips, else: :both
  end

  defp subscription_policy(_, _), do: :both

  @spec route_managed_request(t(), Message.t(), term()) :: t()
  defp route_managed_request(state, request, key) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}

    policy =
      case {state.transport, state.managed_dialogs[id]} do
        {:tls, %{secure: true}} -> :sips
        {:tls, _} -> subscription_policy(state, request)
        _ -> :sip
      end

    case SecureRoute.check_request(policy, request) do
      :allow ->
        notify_handler(state, {:request, request, key})

      400 ->
        dialog_response(state, key, request, 400)

      warning ->
        text = if warning == 380, do: "SIPS Not Allowed", else: "SIPS Required"

        response =
          Message.response(request, 480, "Temporarily Unavailable", [
            {"Warning", ~s(#{warning} Sipper "#{text}")}
          ])

        {_, state} = respond_to_server(state, key, Map.fetch!(state.servers, key), response)
        state
    end
  end

  @spec schedule_trying(t(), term(), map()) :: t()
  @spec respond_to_cancel(
          t(),
          Sipper.Message.t(),
          request_source(),
          term(),
          integer(),
          binary(),
          map() | nil
        ) :: t()
  defp respond_to_cancel(state, cancel, source, branch, status, to_tag, invite_record) do
    tx =
      Transaction.server(cancel,
        t1: state.t1,
        t2: state.t2,
        t4: state.t4,
        reliable: state.transport in [:tcp, :tls]
      )

    sent_by = Message.top_via_sent_by(cancel)
    key = {branch, sent_by && sent_by.host, sent_by && sent_by.port, "CANCEL"}

    record = %{
      tx: tx,
      request: cancel,
      source: source,
      ref: nil,
      pid: nil,
      timer_refs: %{},
      trying_ref: nil,
      started_at: System.monotonic_time(:millisecond),
      to_tag: to_tag
    }

    state = %{state | servers: Map.put(state.servers, key, record)}

    response =
      prepare_response(
        Message.response(cancel, status, Message.reason_phrase(status), []),
        cancel,
        source,
        to_tag
      )

    {tx, effects} = Transaction.respond(tx, response)
    state = apply_server_effects(state, key, %{record | tx: tx}, effects)

    case invite_record do
      %{trunk_ref: ref} ->
        Sipper.Trunk.cancel(state, ref)

      %{change_flow: flow, tx: %{state: :proceeding}, request: invite} ->
        invite_key = put_elem(key, 3, "INVITE")

        {_, state} =
          respond_to_server(
            state,
            invite_key,
            invite_record,
            Message.response(invite, 487, "Request Terminated")
          )

        send(flow, {:change_final, invite_key, 487})
        state

      %{change_flow: _} ->
        state

      nil ->
        state

      _ ->
        notify_handler(state, {:cancel, cancel, invite_record.tx.request})
    end
  end

  defp schedule_trying(state, key, record) do
    deadline = Sipper.Responder.trying_deadline(record.tx.t1, record.tx.t2)
    ref = Process.send_after(self(), {:server_trying, key}, deadline)
    %{state | servers: Map.put(state.servers, key, %{record | trying_ref: ref})}
  end

  @spec respond_to_server(t(), term(), map(), Sipper.Message.t()) ::
          {{:ok, Sipper.Message.t()} | {:error, atom()}, t()}
  defp respond_to_server(
         state,
         _,
         %{change_flow: _, tx: %{state: phase, last_response: final}},
         response
       )
       when phase in [:accepted, :completed, :confirmed] do
    {{:ok, Sipper.OfferAnswer.response_choice({:sent, final}, response)}, state}
  end

  defp respond_to_server(state, key, record, response) do
    case server_response_error(record, response) do
      nil -> do_respond_to_server(state, key, record, response)
      reason -> {{:error, reason}, state}
    end
  end

  defp server_response_error(%{tx: %Transaction{kind: :server_non_invite}}, %Message{
         status: status
       })
       when status in 101..199 do
    if Sipper.Responder.provisional_allowed?(status), do: nil, else: :provisional_not_allowed
  end

  defp server_response_error(%{tx: %Transaction{kind: :server_non_invite}}, %Message{
         status: status
       })
       when status >= 200 do
    if Sipper.Responder.final_status_allowed?(status), do: nil, else: :status_408_not_allowed
  end

  defp server_response_error(record, %Message{status: 100}) do
    if record.tx.kind == :server_non_invite and not trying_time_reached?(record) do
      :trying_too_early
    end
  end

  @spec server_response_error(map(), Sipper.Message.t()) :: atom() | nil
  defp server_response_error(_record, _response), do: nil

  @spec trying_time_reached?(map()) :: boolean()
  defp trying_time_reached?(record) do
    elapsed = System.monotonic_time(:millisecond) - record.started_at
    Sipper.Responder.trying_allowed?(elapsed, record.tx.reliable, record.tx.t1, record.tx.t2)
  end

  @spec refresh_response(t(), map(), Message.t()) :: Message.t()
  defp refresh_response(
         state,
         %{change_flow: flow, request: request},
         %{status: status} = response
       )
       when status in 200..299 do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}

    case state.managed_dialogs[id] do
      %{flow: ^flow, identity: source} -> Sipper.Gruu.refresh(response, source)
      _ -> response
    end
  end

  defp refresh_response(_, _, response), do: response

  @spec do_respond_to_server(t(), term(), map(), Sipper.Message.t()) ::
          {{:ok, Sipper.Message.t()} | {:error, atom()}, t()}
  defp do_respond_to_server(state, key, record, response) do
    response = prepare_response(response, record.request, record.source, record.to_tag)

    case Transaction.respond(record.tx, response) do
      {:error, reason} ->
        {{:error, reason}, state}

      {tx, []} ->
        {{:ok, response}, apply_server_effects(state, key, %{record | tx: tx}, [])}

      {tx, effects} ->
        record = cancel_trying(record)
        state = cache_refer(state, key, record, response)
        {{:ok, response}, apply_server_effects(state, key, %{record | tx: tx}, effects)}
    end
  end

  # Reliable transports retire J immediately. Retain the decision for
  # the UDP equivalent replay interval independently of the transaction.
  @spec cache_refer(t(), term(), map(), Message.t()) :: t()
  defp cache_refer(
         %{transport: :tls, handler: {:managed, _}} = state,
         key,
         %{request: %{method: "REFER"} = req} = record,
         %{status: status} = response
       )
       when status in [200, 603] do
    id = refer_identity(req)
    entry = {key, record.source, response, System.monotonic_time(:millisecond) + 64 * state.t1}
    update_in(state.routing.refer_replays, &Map.put_new(&1, id, entry))
  end

  defp cache_refer(state, _, _, _), do: state

  @spec cancel_trying(map()) :: map()
  defp cancel_trying(%{trying_ref: nil} = record), do: record

  defp cancel_trying(record) do
    Process.cancel_timer(record.trying_ref)
    %{record | trying_ref: nil}
  end

  @spec prepare_response(
          Sipper.Message.t(),
          Sipper.Message.t(),
          request_source(),
          binary() | nil
        ) :: Sipper.Message.t()
  defp prepare_response(response, request, {:tls, socket}, to_tag),
    do: prepare_response(response, request, tcp_peer(socket), to_tag)

  defp prepare_response(response, request, {source_ip, source_port}, to_tag) do
    response
    |> ensure_to_tag(to_tag)
    |> UDPTransport.add_received_rport(request, source_ip, source_port)
  end

  @spec ensure_to_tag(Sipper.Message.t(), binary() | nil) :: Sipper.Message.t()
  defp ensure_to_tag(%Message{status: 100} = response, _to_tag), do: response
  defp ensure_to_tag(response, nil), do: response

  defp ensure_to_tag(response, to_tag) do
    case Message.get_all(response, "To") do
      [to] ->
        # RFC 3261 §8.2.6.2. Only add a tag when one is genuinely absent.
        if Message.address_tags(to) == [] and match?([_], Sipper.Address.split_list(to)) do
          Message.put(response, "To", to <> ";tag=" <> to_tag)
        else
          response
        end

      _ ->
        response
    end
  end

  @spec send_response(t(), request_source(), Sipper.Message.t()) ::
          :ok | {:error, term()}
  defp send_response(state, {:tls, socket}, response) do
    if MapSet.member?(state.tls_sockets, socket),
      do: :ssl.send(socket, Message.encode(response)),
      else: {:error, :no_connection}
  end

  defp send_response(%__MODULE__{transport: :tcp} = state, source, response) do
    case Map.get(state.inbound, source) || Map.get(state.conns, source) do
      nil -> {:error, :no_connection}
      socket -> :gen_tcp.send(socket, Message.encode(response))
    end
  end

  defp send_response(state, {source_ip, source_port}, response) do
    case UDPTransport.response_destination(response, {source_ip, source_port}) do
      {:ok, destination} -> send_datagram(state, destination, response)
      {:error, _} -> {:error, :no_destination}
    end
  end

  # A late NOTIFY may have started its own Timer J after the action
  # ended. Keep the original port until the last such transaction retires.
  @spec release_refer(t(), binary(), reference()) :: t()
  defp release_refer(state, id, ref) do
    if Enum.any?(state.servers, fn {_, r} -> Message.call_id(r.request) == id end) do
      put_in(state.routing.udp_dialogs[id][:retiring], ref)
    else
      update_in(state.routing.udp_dialogs, &Sipper.UdpDialogs.release(&1, id, ref, state.socket))
    end
  end

  @spec release_replay(t(), Message.t()) :: t()
  defp release_replay(state, req) do
    id = Message.call_id(req)

    case state.routing.udp_dialogs[id] do
      %{retiring: ref} -> release_refer(state, id, ref)
      _ -> state
    end
  end

  @spec apply_server_effects(t(), term(), map(), [Sipper.Transaction.effect()]) :: t()
  defp apply_server_effects(state, key, record, effects) do
    Enum.each(effects, &run_server_effect(state, record, &1))

    case record.tx.state do
      :terminated ->
        Enum.each(record.timer_refs, fn {_name, {_ms, ref}} -> Process.cancel_timer(ref) end)
        cancel_trying(record)
        release_replay(%{state | servers: Map.delete(state.servers, key)}, record.request)

      _ ->
        record = sync_server_timers(record, key)
        %{state | servers: Map.put(state.servers, key, record)}
    end
  end

  @spec run_server_effect(t(), map(), Sipper.Transaction.effect()) ::
          :ok | {:error, term()} | {:sipper_server, term(), term()} | nil | t()
  defp run_server_effect(state, record, {:send_response, response}) do
    send_response(state, record.source, response)

    if is_pid(record.pid) do
      send(record.pid, {:sipper_server, record.ref, {:response, response}})
    end
  end

  defp run_server_effect(state, _record, {:deliver, message}) do
    notify_handler(state, {:deliver, message})
  end

  defp run_server_effect(_state, _record, _effect), do: :ok

  @spec sync_server_timers(map(), term()) :: map()
  defp sync_server_timers(record, key) do
    desired = record.tx.timers

    timer_refs =
      Enum.reduce(desired, record.timer_refs, fn {name, milliseconds}, refs ->
        case Map.get(refs, name) do
          {^milliseconds, ref} ->
            Map.put(refs, name, {milliseconds, ref})

          {_old_ms, ref} ->
            Process.cancel_timer(ref)
            Map.put(refs, name, {milliseconds, schedule_server_timer(key, name, milliseconds)})

          nil ->
            Map.put(refs, name, {milliseconds, schedule_server_timer(key, name, milliseconds)})
        end
      end)

    Enum.reduce(timer_refs, %{}, fn {name, {milliseconds, ref}}, acc ->
      if Map.has_key?(desired, name) do
        Map.put(acc, name, {milliseconds, ref})
      else
        Process.cancel_timer(ref)
        acc
      end
    end)
    |> then(&%{record | timer_refs: &1})
  end

  @spec schedule_server_timer(term(), atom(), non_neg_integer()) :: reference()
  defp schedule_server_timer(key, name, milliseconds) do
    Process.send_after(self(), {:server_timer, key, name}, milliseconds)
  end

  @spec notify_handler(t(), term()) :: t()
  # No reliable UAS progress is generated by this profile. Reply on
  # the transport that owns the transaction, including discovered TCP.
  defp notify_handler(
         %{handler: {:managed, _}} = state,
         {:request, %{method: "SUBSCRIBE"} = req, key}
       ),
       do: refresh_subscription(state, req, key)

  defp notify_handler(
         %{handler: {:managed, _}} = state,
         {:request, %{method: "PRACK"} = request, key}
       ) do
    case unsupported_requirements(request) do
      [] ->
        status = Sipper.Responder.prack_status(nil, Sipper.Responder.receipt(request))
        dialog_response(state, key, request, status)

      tags ->
        respond_unsupported(state, request, key, tags)
    end
  end

  defp notify_handler(state, {:request, request, key} = event) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}

    case live_binding(state.managed_dialogs[id]) do
      {:ok, %{update?: false, allow: allow}} when request.method == "UPDATE" ->
        allowed_response(state, key, request, 405, allow)

      {:ok, %{flow: flow, remote_cseq: previous} = binding} ->
        with {:check, seq} <- sequence_state(request.method, previous),
             [] <- dialog_requirements(request, binding.timer.config) do
          managed_request(state, event, id, flow, seq)
        else
          :dispatch -> dispatch_handler(state, event)
          tags -> respond_unsupported(state, request, key, tags)
        end

      :error when elem(state.handler, 0) == :managed ->
        unmatched_managed(state, event)

      :error ->
        dispatch_handler(state, event)
    end
  end

  defp notify_handler(state, event), do: dispatch_handler(state, event)

  # RFC 3261 §§8.2.1, 12.2.2. The account rejects other methods before
  # checking any dialog state.
  @doc false
  @spec sequence_state(binary(), non_neg_integer() | nil) ::
          :dispatch | {:check, non_neg_integer() | nil}
  def sequence_state("INVITE", previous), do: {:check, previous}
  def sequence_state("BYE", previous), do: {:check, previous}
  def sequence_state("UPDATE", previous), do: {:check, previous}
  def sequence_state("OPTIONS", previous), do: {:check, previous}
  def sequence_state("NOTIFY", previous), do: {:check, previous}
  def sequence_state(_, _), do: :dispatch

  @typep dialog_id :: {binary() | nil, binary() | nil, binary() | nil}

  @spec live_binding(managed_dialog() | nil) :: {:ok, managed_dialog()} | :error
  defp live_binding(%{lost: false} = binding), do: {:ok, binding}
  defp live_binding(_), do: :error

  @spec invalidate_refer_dialog(t(), pid(), dialog_id()) :: :ok
  defp invalidate_refer_dialog(%{handler: {:managed, account}} = state, flow, id) do
    send(account, {:committed_contact, state.routing.refer_channel, flow, id, nil, nil})
    :ok
  end

  defp invalidate_refer_dialog(_, _, _), do: :ok

  @spec managed_request(
          t(),
          {:request, Message.t(), term()},
          dialog_id(),
          pid(),
          non_neg_integer() | nil
        ) :: t()
  defp managed_request(state, {:request, request, key} = event, id, flow, previous) do
    with :ok <- check_referral(state, id, request),
         {:ok, n} <- remote_sequence(request),
         false <- stale_request?(previous, n) do
      if request.method == "BYE" and Map.has_key?(state.dialogs, id) do
        invalidate_refer_dialog(state, flow, id)
        status = bye_status(true, {n, request.method})
        state = dialog_response(state, key, request, status)
        send(flow, {:remote_bye, request})
        remove_dialog(state, Map.fetch!(state.dialogs, id))
      else
        accepted = request.method in ["OPTIONS", "NOTIFY", "INVITE", "UPDATE"]
        next = remote_cseq(accepted, previous, n)
        state = put_in(state.managed_dialogs[id].remote_cseq, next)
        deliver_dialog_request(state, flow, event)
      end
    else
      :unmatched -> dialog_response(state, key, request, 481)
      :error -> dialog_response(state, key, request, 400)
      true -> dialog_response(state, key, request, 500)
    end
  end

  @spec unmatched_managed(t(), {:request, Message.t(), term()}) :: t()
  defp unmatched_managed(
         %{routing: %{trunk: trunk}} = state,
         {:request, %{method: method} = request, key} = event
       )
       when not is_nil(trunk) and method in ["BYE", "OPTIONS"] do
    case Sipper.TrunkDialog.match_entry(state, request) do
      nil ->
        unmatched_request(state, event)

      e ->
        case dialog_requirements(request, :disabled) do
          [] -> Sipper.TrunkDialog.remote(state, key, request, e)
          tags -> respond_unsupported(state, request, key, tags)
        end
    end
  end

  defp unmatched_managed(state, {:request, %{method: "REFER"} = req, key}),
    do: receive_refer(state, key, req)

  defp unmatched_managed(state, {:request, %{method: "NOTIFY"} = request, key}),
    do: transfer_notify(state, request, key)

  defp unmatched_managed(state, {:request, %{method: "UPDATE"} = request, key}),
    do: dialog_response(state, key, request, 481)

  defp unmatched_managed(state, event), do: unmatched_request(state, event)

  @spec trunk_options(t(), term(), Message.t()) :: t()
  def trunk_options(state, key, request),
    do: allowed_response(state, key, request, 200, "OPTIONS, INVITE, BYE, PRACK, REFER, NOTIFY")

  @spec unmatched_request(t(), {:request, Message.t(), term()}) :: t()
  defp unmatched_request(state, {:request, request, key} = event) do
    case SecureRoute.unmatched(request.method, Message.to_tag(request) != nil) do
      :reject -> dialog_response(state, key, request, 481)
      :deliver -> dispatch_handler(state, event)
    end
  end

  @spec refresh_subscription(t(), Message.t(), term()) :: t()
  defp refresh_subscription(state, req, key) do
    record = state.servers[key]

    with true <- is_binary(Message.to_tag(req)),
         {_, n} <-
           Enum.find(state.routing.notifiers, fn {_, n} ->
             Notifier.matches?(n, req, record.source)
           end),
         {:ok, seq} <- remote_sequence(req),
         [] <- unsupported_requirements(req),
         {200, next, expires} <- Notifier.refresh(n, req, seq, record.started_at) do
      response =
        Message.response(req, 200, "OK", [
          {"Expires", Integer.to_string(expires)},
          {"Contact", "<#{n.inc.plan.local}>"}
        ])

      {_, updated} = respond_to_server(state, key, record, response)
      updated = put_in(updated.routing.notifiers[n.channel], next)
      send_notify(updated, next, next.latest, Notifier.terminate?(expires))
    else
      false -> dialog_response(state, key, req, 403)
      [_ | _] = tags -> respond_unsupported(state, req, key, tags)
      code when code in [400, 481, 500, 503] -> dialog_response(state, key, req, code)
      _ -> dialog_response(state, key, req, 481)
    end
  end

  @spec transfer_notify(t(), Message.t(), term()) :: t()
  defp transfer_notify(state, request, key) do
    record = state.servers[key]
    id = Message.call_id(request)

    with {_, sub} <- Enum.find(state.routing.subscriptions, fn {_, s} -> s.id == id end),
         true <- Subscription.matches?(sub, request, record.source),
         {:ok, n} <- remote_sequence(request),
         [] <- unsupported_requirements(request) do
      {code, step} = Subscription.notify(sub, request, n, record.started_at)
      state |> dialog_response(key, request, code) |> advance_transfer(step)
    else
      [_ | _] = tags -> respond_unsupported(state, request, key, tags)
      _ -> dialog_response(state, key, request, 481)
    end
  end

  @spec check_referral(t(), dialog_id(), Message.t()) :: :ok | :unmatched
  defp check_referral(state, id, %{method: "NOTIFY"} = request) do
    with [value] <- Message.get_all(request, "Event"),
         [event | params] = Message.split_unquoted(value, ?;),
         "refer" <- Message.trim_ows(event),
         ids = referral_ids(params),
         true <- SecureRoute.refer_matches?(state.managed_dialogs[id].refer_cseq, ids) do
      :ok
    else
      _ -> :unmatched
    end
  end

  defp check_referral(_, _, _), do: :ok

  # RFC 6665 §8.2.1 requires a token. Preserve quotes so a quoted
  # value cannot match a decimal REFER CSeq.
  @spec referral_ids([binary()]) :: [binary()] | :invalid
  defp referral_ids(params) do
    Enum.reduce_while(params, [], fn param, ids ->
      [name | rest] = :binary.split(param, "=")
      token = Message.trim_ows(name)

      cond do
        not Regex.match?(~r/\A[a-zA-Z0-9.!%*_+\x60'~-]+\z/, token) ->
          {:halt, :invalid}

        Message.ascii_downcase(token) == "id" ->
          {:cont, [Message.trim_ows(List.first(rest, "")) | ids]}

        true ->
          {:cont, ids}
      end
    end)
  end

  @spec allowed_response(t(), term(), Message.t(), 200 | 405, binary()) :: t()
  defp allowed_response(state, key, request, status, allow) do
    response =
      Message.response(request, status, Message.reason_phrase(status), [{"Allow", allow}])

    {_, next} = respond_to_server(state, key, state.servers[key], response)
    next
  end

  @spec change_lock(t(), pid(), binary()) :: Sipper.Update.lock()
  defp change_lock(state, flow, leg) do
    incoming =
      Enum.find_value(state.servers, fn {_, r} ->
        if r[:change_flow] == flow and r.tx.state in [:trying, :proceeding] and
             Message.from_tag(r.request) == leg,
           do: incoming_lock(r.request.method)
      end)

    incoming ||
      Enum.find_value(state.transactions, :idle, fn {_, r} ->
        if same_generation?(state, r), do: outgoing_lock(r, flow, leg)
      end)
  end

  @spec incoming_lock(binary()) :: :incoming_update | :incoming_invite
  defp incoming_lock("UPDATE"), do: :incoming_update
  defp incoming_lock("INVITE"), do: :incoming_invite

  @spec outgoing_lock(map(), pid(), binary()) :: :outgoing_update | :outgoing_invite | nil
  defp outgoing_lock(%{pid: flow, tx: %{state: phase}} = r, flow, leg)
       when phase in [:trying, :calling, :proceeding] do
    cond do
      Message.to_tag(r.request) != leg -> nil
      r.request.method == "UPDATE" -> :outgoing_update
      r[:reinvite] != nil -> :outgoing_invite
      true -> nil
    end
  end

  defp outgoing_lock(_, _, _), do: nil

  @spec completed_change(map(), term(), pos_integer()) :: map()
  defp completed_change(%{tx: %{kind: :server_invite}} = record, key, t1),
    do: schedule_success(record, key, t1)

  defp completed_change(record, _, _), do: cancel_trying(record)

  @spec classify_change(binary(), Sipper.Update.lock(), boolean()) ::
          :offer | :refresh | 488 | 491 | 500
  defp classify_change("UPDATE", lock, offered), do: Sipper.Update.incoming(lock, offered)

  defp classify_change("INVITE", lock, offered) do
    direction =
      case lock do
        :idle -> :idle
        incoming when incoming in [:incoming_invite, :incoming_update] -> :incoming
        _ -> :outgoing
      end

    Sipper.OfferAnswer.incoming(direction, offered)
  end

  # Only refresh the target after a successful 2xx write. Timer J
  # retains the final for retransmissions without a second callback.
  @spec current_timer(t(), map()) ::
          {:ok, map()} | {:error, integer(), Sipper.SessionTimer.headers()}
  defp current_timer(state, %{request: req} = record) do
    id = {Message.call_id(req), Message.to_tag(req), Message.from_tag(req)}

    case Sipper.SessionTimer.incoming(state.managed_dialogs[id].timer, req) do
      {:ok, timer, headers} -> {:ok, %{record | timer_state: timer, timer_headers: headers}}
      error -> error
    end
  end

  @spec timer_headers(map(), Message.t()) :: Message.t()
  defp timer_headers(record, response) do
    Enum.reduce(record.timer_headers, response, fn {name, value}, acc ->
      Message.add(acc, name, value)
    end)
  end

  @spec commit_timer(t(), map()) :: t()
  defp commit_timer(state, %{timer_state: %{config: :disabled}}), do: state

  defp commit_timer(state, record) do
    sent = System.monotonic_time(:millisecond)
    req = record.request
    leg = Message.from_tag(req)
    id = {Message.call_id(req), Message.to_tag(req), leg}

    timer = %{
      record.timer_state
      | floor: max(record.timer_state.floor, state.managed_dialogs[id].timer.floor)
    }

    token = make_ref()
    send(record.change_flow, {:timer_granted, leg, timer.active, timer.floor, sent, token})
    update_in(state.managed_dialogs[id], &%{&1 | timer: timer, peer_grant: token})
  end

  @spec refresh_dialog(t(), term(), map(), binary()) :: t()
  defp refresh_dialog(state, key, record, contact) do
    response = Message.response(record.request, 200, "OK", [{"Contact", contact}])
    response = refresh_response(state, record, response)

    final =
      prepare_response(
        timer_headers(record, response),
        record.request,
        record.source,
        record.to_tag
      )

    {tx, [{:send_response, ^final}]} = Transaction.respond(record.tx, final)

    case send_response(state, record.source, final) do
      :ok ->
        state = commit_timer(state, record)
        {state, target} = commit_remote_target(state, record.request, final)
        send(record.change_flow, {:refresh_target, record.request, target})
        apply_server_effects(state, key, cancel_trying(%{record | tx: tx}), [])

      {:error, _} ->
        # RFC 3261 §17.2.4. No response was committed on this transport.
        send(record.change_flow, {:refresh_failed, Message.from_tag(record.request)})
        apply_server_effects(state, key, %{record | tx: %{record.tx | state: :terminated}}, [])
    end
  end

  # The endpoint matched both tags, Call-ID and the TLS generation.
  # Dispatch directly to that owner rather than searching by Call-ID.
  @spec deliver_dialog_request(t(), pid(), {:request, Message.t(), term()}) :: t()
  defp deliver_dialog_request(state, _, {:request, %{method: "OPTIONS"} = request, key}) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}
    allowed_response(state, key, request, 200, state.managed_dialogs[id].allow)
  end

  defp deliver_dialog_request(state, flow, {:request, %{method: method} = request, key})
       when method in ["INVITE", "UPDATE"] do
    content =
      if method == "UPDATE",
        do: Sipper.Update.inbound(request),
        else: {:ok, Sipper.OfferAnswer.description(request)}

    case content do
      {:ok, offer} ->
        receive_change(state, flow, request, key, offer)

      {:error, response} ->
        {_, next} = respond_to_server(state, key, state.servers[key], response)
        next
    end
  end

  defp deliver_dialog_request(state, flow, {:request, %{method: "NOTIFY"} = request, key}) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}
    {status, _} = Message.parameters(Message.get(request, "Subscription-State") || "")
    terminal = status |> Message.trim_ows() |> Message.ascii_downcase() |> SecureRoute.terminal?()

    state =
      if terminal,
        do: clear_referral(state, id),
        else: state

    send(flow, {:notify, request, terminal})
    dialog_response(state, key, request, 200)
  end

  defp deliver_dialog_request(state, _, event), do: dispatch_handler(state, event)

  @spec decision_deadline(managed_dialog(), integer()) :: integer()
  defp decision_deadline(%{retry_window: nil}, deadline), do: deadline

  defp decision_deadline(%{retry_window: window}, deadline),
    do: retry_cutoff(deadline, :atomics.get(window, 1))

  @spec current_change?(t(), map()) :: boolean()
  defp current_change?(state, %{request: request, change_generation: generation}) do
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}
    owner = state.managed_dialogs[id]
    Sipper.Update.live_exchange?(owner[:generation] == generation, owner[:lost] == false)
  end

  @spec receive_change(t(), pid(), Message.t(), term(), Sipper.OfferAnswer.description() | nil) ::
          t()
  defp receive_change(state, flow, request, key, offer) do
    method = request.method
    record = Map.put(state.servers[key], :change_flow, flow)
    if method == "INVITE", do: send(flow, {:server_open, key, Message.cseq(request)})
    id = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}

    # RFC 3261 §14.2. Classify at receipt, before a stalled worker or
    # a later transaction timer can change the collision response.

    # Receipt establishes peer capability even if the offer is declined.
    binding = remember_gruu(state.managed_dialogs[id], Dialog.remote_target(request))
    state = put_in(state.managed_dialogs[id], binding)
    lock = change_lock(state, flow, Message.from_tag(request))
    lock = if lock == :idle and binding.prack == :due, do: :incoming_invite, else: lock

    decision = classify_change(method, lock, offer != nil)
    negotiate_change(state, key, record, binding, offer, decision)
  end

  @spec negotiate_change(
          t(),
          term(),
          map(),
          managed_dialog(),
          Sipper.OfferAnswer.description() | nil,
          :refresh | :offer | integer()
        ) :: t()
  defp negotiate_change(state, key, record, binding, offer, decision) do
    case Sipper.SessionTimer.incoming(binding.timer, record.request) do
      {:ok, timer, headers} ->
        state = remember_floor(state, record, binding, timer.floor)
        record = Map.merge(record, %{timer_state: timer, timer_headers: headers})
        dispatch_change(state, key, record, binding, offer, decision)

      {:error, status, headers} ->
        response =
          Message.response(record.request, status, Message.reason_phrase(status), headers)

        {_, next} = respond_to_server(state, key, record, response)
        next
    end
  end

  @spec remember_floor(t(), map(), managed_dialog(), non_neg_integer()) :: t()
  defp remember_floor(state, record, binding, floor) when floor > binding.timer.floor do
    req = record.request
    leg = Message.from_tag(req)
    id = {Message.call_id(req), Message.to_tag(req), leg}
    send(binding.flow, {:timer_floor, leg, binding.generation, floor})
    put_in(state.managed_dialogs[id].timer.floor, floor)
  end

  defp remember_floor(state, _, _, _), do: state

  @spec dispatch_change(
          t(),
          term(),
          map(),
          managed_dialog(),
          Sipper.OfferAnswer.description() | nil,
          :refresh | :offer | integer()
        ) :: t()
  defp dispatch_change(state, key, record, binding, offer, decision) do
    request = record.request
    flow = record.change_flow

    case decision do
      :refresh ->
        refresh_dialog(state, key, record, binding.contact)

      :offer ->
        send(flow, {:incoming_change, key, request, offer, record.started_at})
        timeout = min(binding.answer_timeout, min(63 * state.t1, 31_500))

        deadline = decision_deadline(binding, record.started_at + timeout)
        timer = :erlang.start_timer(deadline, self(), {:decision, key}, abs: true)

        put_in(
          state.servers[key],
          Map.merge(record, %{
            decision: timer,
            decision_at: deadline,
            change_generation: binding.generation
          })
        )

      status ->
        headers =
          if status == 500, do: [{"Retry-After", Integer.to_string(Enum.random(0..10))}], else: []

        response = Message.response(request, status, Message.reason_phrase(status), headers)
        {_, next} = respond_to_server(state, key, record, response)
        next
    end
  end

  @doc false
  @spec remote_cseq(boolean(), non_neg_integer() | nil, non_neg_integer()) ::
          non_neg_integer() | nil
  def remote_cseq(false, previous, _), do: previous
  def remote_cseq(true, _, incoming), do: incoming

  @spec receive_refer(t(), term(), Message.t()) :: t()
  defp receive_refer(state, key, request) do
    now = System.monotonic_time(:millisecond)

    entries =
      Map.reject(state.routing.refer_replays, fn {_, {_, _, _, until}} -> until <= now end)

    state = put_in(state.routing.refer_replays, entries)
    id = refer_identity(request)
    source = state.servers[key].source

    case entries[id] do
      {^key, ^source, response, _} ->
        {_, next} = respond_to_server(state, key, state.servers[key], response)
        next

      nil ->
        process_refer(state, key, request)

      _ ->
        dialog_response(state, key, request, 482)
    end
  end

  @spec refer_identity(Message.t()) :: tuple()
  defp refer_identity(req), do: {Message.from_tag(req), Message.call_id(req), Message.cseq(req)}

  @spec merged_refer?(t(), term(), Message.t()) :: boolean()
  defp merged_refer?(state, key, request) do
    id = refer_identity(request)

    Enum.any?(state.routing.notifiers, fn {_, n} -> refer_identity(n.inc.request) == id end) or
      Enum.any?(state.servers, fn {other, r} ->
        other != key and r.request.method == "REFER" and refer_identity(r.request) == id
      end)
  end

  @spec process_refer(t(), term(), Message.t()) :: t()
  defp process_refer(%{handler: {:managed, account}} = state, key, request) do
    unsupported =
      Enum.reject(unsupported_requirements(request), &(Message.ascii_downcase(&1) == "tdialog"))

    cond do
      merged_refer?(state, key, request) ->
        dialog_response(state, key, request, 482)

      not Sipper.IncomingRefer.requirements?(request) ->
        dialog_response(state, key, request, 400)

      unsupported != [] ->
        respond_unsupported(state, request, key, unsupported)

      Sipper.IncomingRefer.malformed_relation?(request) ->
        dialog_response(state, key, request, 400)

      map_size(state.routing.refer_replays) >= 512 ->
        dialog_response(state, key, request, 503)

      true ->
        offer_refer(state, key, request, account)
    end
  end

  @spec offer_refer(t(), term(), Message.t(), pid()) :: t()
  defp offer_refer(state, key, request, account) do
    with {:ok, seq} <- remote_sequence(request),
         {:ok, inc} <- Sipper.IncomingRefer.parse(request, key, state.servers[key], state.t1, seq) do
      case {state.dialogs[inc.relation], state.managed_dialogs[inc.relation]} do
        {%Dialog{} = dialog, %{flow: flow, lost: false, transfer_local: local}} ->
          send(
            account,
            {:committed_contact, state.routing.refer_channel, flow, inc.relation, local,
             dialog.remote_target}
          )

          send(account, {:incoming_refer, state.routing.refer_channel, inc})
          state

        _ ->
          dialog_response(state, key, request, 403)
      end
    else
      403 -> dialog_response(state, key, request, 403)
      _ -> dialog_response(state, key, request, 400)
    end
  end

  @spec dialog_response(
          t(),
          term(),
          Message.t(),
          200 | 400 | 403 | 481 | 482 | 500 | 501 | 503 | 603
        ) :: t()
  defp dialog_response(state, key, request, status) do
    reason = Message.reason_phrase(status)
    response = Message.response(request, status, reason)
    {_, state} = respond_to_server(state, key, Map.fetch!(state.servers, key), response)
    state
  end

  # RFC 3261 §§12.2.2, 20.16 and 25.1. Check the original spelling
  # before conversion. Integer.parse alone would also accept a sign.
  @doc false
  @spec remote_sequence(Message.t()) :: {:ok, non_neg_integer()} | :error
  def remote_sequence(%{method: method} = request) do
    with [value] <- Message.get_all(request, "CSeq"),
         [digits, ^method] <-
           Regex.run(~r/\A0*([0-9]{1,10})[ \t]+([^ \t]+)\z/, value, capture: :all_but_first),
         n when n < 2_147_483_648 <- String.to_integer(digits) do
      {:ok, n}
    else
      _ -> :error
    end
  end

  @doc false
  @spec stale_request?(non_neg_integer() | nil, non_neg_integer()) :: boolean()
  def stale_request?(nil, _), do: false
  def stale_request?(previous, incoming), do: incoming < previous

  # RFC 3261 §§8.1.1.5, 12.2.2, 15.1.2. The first accepted BYE consumes
  # its dialog. Exact retransmissions are owned by the server transaction.
  @doc false
  @spec bye_status(boolean(), {integer(), binary()} | nil) :: 200 | 400 | 481
  def bye_status(false, _), do: 481
  def bye_status(true, {n, "BYE"}) when is_integer(n) and n >= 0 and n < 2_147_483_648, do: 200
  def bye_status(true, _), do: 400

  @doc false
  @spec trunk_stream(state(), :ssl.sslsocket()) :: {Sipper.Invitation.peer(), binary()} | nil
  def trunk_stream(state, socket) do
    Enum.find_value(state.conns, fn
      {{peer, {reference, _}}, ^socket} when is_binary(reference) -> {peer, reference}
      _ -> nil
    end)
  end

  @doc false
  @spec trunk_bye(t(), Message.t(), Sipper.Trunk.source()) ::
          {{:ok, reference()} | {:error, term()}, t()}
  def trunk_bye(state, request, {:tls, socket}) do
    case trunk_stream(state, socket) do
      {peer, reference} ->
        do_request_message(
          state,
          request,
          [trunk_bye: true, tls_reference: reference, stream_ready: true],
          self(),
          peer
        )

      nil ->
        {{:error, :no_connection}, state}
    end
  end

  def trunk_bye(state, request, peer),
    do: do_request_message(state, request, [trunk_bye: true], self(), peer)

  @doc false
  @spec repeat_trunk(t(), Message.t(), Sipper.Trunk.source()) :: :ok | {:error, term()}
  def repeat_trunk(state, response, peer), do: send_response(state, peer, response)

  @doc false
  @spec trunk_response(t(), term(), integer(), binary() | nil) ::
          {Sipper.Invitation.result(), t()}
  def trunk_response(state, key, status, body \\ nil) do
    r = Map.fetch!(state.servers, key)

    headers =
      case status do
        415 ->
          accept = if r.request.method == "INVITE", do: "application/sdp", else: ""
          [{"Accept", accept}, {"Accept-Encoding", "identity"}]

        code when code == 180 or is_binary(body) ->
          trunk_dialog_headers(state, r.request)

        _ ->
          []
      end

    response =
      Message.response(r.request, status, Message.reason_phrase(status), headers)
      |> prepare_response(r.request, r.source, r.to_tag)

    response = if body, do: Message.set_body(response, body, "application/sdp"), else: response

    if body && not fits_transport?(state.transport, IO.iodata_length(Message.encode(response))) do
      {{:error, Sipper.Error.new(:limit, :invite)}, state}
    else
      commit_trunk_response(state, key, r, response)
    end
  end

  # RFC 3261 §12.1.1 preserves the original Record-Route field values in order.
  @spec trunk_dialog_headers(t(), Message.t()) :: [Message.header()]
  defp trunk_dialog_headers(state, request) do
    routes = for value <- Message.get_all(request, "Record-Route"), do: {"Record-Route", value}
    [{"Contact", "<sip:#{advertised_host(state)}:#{advertised_port(state)}>"} | routes]
  end

  @spec commit_trunk_response(t(), term(), map(), Message.t()) ::
          {Sipper.Invitation.result(), t()}
  defp commit_trunk_response(state, key, r, response) do
    {tx, [{:send_response, wire}]} = Transaction.respond(r.tx, response)

    result =
      case send_response(state, r.source, wire) do
        :ok -> :ok
        {:error, _} -> {:error, Sipper.Error.new(:transport, :invite)}
      end

    {result, apply_server_effects(state, key, %{r | tx: tx}, [])}
  end

  @spec dispatch_handler(t(), term()) :: t()
  # RFC 3261 §18.2.2. Only the receiving endpoint owns this server
  # transaction and its reply socket, including a dedicated Outbound edge.
  defp dispatch_handler(
         %{handler: {:managed, _}, routing: %{trunk: trunk}} = state,
         {:request, %{method: "INVITE"} = request, key}
       )
       when not is_nil(trunk) do
    case unsupported_requirements(request) do
      [] -> Sipper.Trunk.invite(state, key, request)
      tags -> respond_unsupported(state, request, key, tags)
    end
  end

  defp dispatch_handler(%{handler: {:managed, _}} = state, {:request, request, key}) do
    case request.method do
      "ACK" ->
        state

      "BYE" ->
        dialog_response(state, key, request, bye_status(false, Message.cseq(request)))

      "REFER" ->
        receive_refer(state, key, request)

      "OPTIONS" ->
        trunk_options(state, key, request)

      "INVITE" ->
        allowed_response(state, key, request, 405, "OPTIONS")

      _ ->
        dialog_response(state, key, request, 501)
    end
  end

  defp dispatch_handler(state, event) do
    case state.handler do
      {:managed, account} ->
        send(account, {:sipper_server, event})
        state

      nil ->
        default_handler(state, event)

      pid when is_pid(pid) ->
        send(pid, {:sipper_server, event})
        state

      fun when is_function(fun, 2) ->
        fun.(event, state)
        state
    end
  end

  @spec default_handler(t(), term()) :: t()
  @spec default_supported_handler(t(), {:request, Sipper.Message.t(), term()}) :: t()
  defp default_supported_handler(state, {:request, %Message{method: "OPTIONS"} = request, key}) do
    response = Message.response(request, 200, "OK", [{"Allow", "OPTIONS"}])
    {_reply, state} = respond_to_server(state, key, Map.fetch!(state.servers, key), response)
    state
  end

  defp default_supported_handler(state, {:request, %Message{method: "BYE"} = request, key}) do
    response =
      if related_dialog?(state, request) do
        Message.response(request, 200, "OK", [])
      else
        Message.response(request, 481, "Call/Transaction Does Not Exist", [])
      end

    {_reply, state} = respond_to_server(state, key, Map.fetch!(state.servers, key), response)

    if response.status == 200 do
      dialog_key = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}
      %{state | dialogs: Map.delete(state.dialogs, dialog_key)}
    else
      state
    end
  end

  defp default_supported_handler(state, {:request, %Message{method: "CANCEL"}, _key}) do
    state
  end

  defp default_supported_handler(state, {:request, request, key}) do
    response = Message.response(request, 405, "Method Not Allowed", [{"Allow", "OPTIONS, BYE"}])
    {_reply, state} = respond_to_server(state, key, Map.fetch!(state.servers, key), response)
    state
  end

  defp default_handler(state, {:request, request, key}) do
    case unsupported_requirements(request) do
      [] -> default_supported_handler(state, {:request, request, key})
      tags -> respond_unsupported(state, request, key, tags)
    end
  end

  defp default_handler(state, _event), do: state

  @spec dialog_requirements(Message.t(), Sipper.SessionTimer.config()) :: [binary()]
  defp dialog_requirements(%{method: method} = request, config)
       when method in ["INVITE", "UPDATE"] and config != :disabled do
    Enum.reject(unsupported_requirements(request), &(Message.ascii_downcase(&1) == "timer"))
  end

  defp dialog_requirements(request, _), do: unsupported_requirements(request)

  @spec unsupported_requirements(Sipper.Message.t()) :: [binary()]
  defp unsupported_requirements(request) do
    supported = MapSet.new([])

    Message.get_all(request, "Require")
    |> Enum.flat_map(&Message.split_unquoted(&1, ?,))
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.uniq()
    |> Enum.reject(&MapSet.member?(supported, &1))
  end

  @spec respond_unsupported(t(), Sipper.Message.t(), term(), [binary()]) :: t()
  defp respond_unsupported(state, request, key, tags) do
    response =
      Message.response(request, 420, "Bad Extension", [
        {"Unsupported", Enum.join(tags, ", ")}
      ])

    {_reply, state} = respond_to_server(state, key, Map.fetch!(state.servers, key), response)
    state
  end

  @spec related_dialog?(t(), Sipper.Message.t()) :: boolean()
  defp related_dialog?(state, request) do
    key = {Message.call_id(request), Message.to_tag(request), Message.from_tag(request)}
    Map.has_key?(state.dialogs, key)
  end

  # -- destinations and sockets --------------------------------------------

  @spec hop_supported?(t(), URI.t()) :: boolean()
  defp hop_supported?(%{handler: {:managed, _}} = state, uri),
    do: SecureRoute.supports_hop?(URI.policy_parameters(uri), state.transport)

  defp hop_supported?(_, _), do: true

  @spec destination(t(), binary(), keyword()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}}
          | {:error, atom() | {:learned_transport, term()} | lookup()}
  defp destination(state, target, opts) do
    uri = URI.parse(target)

    cond do
      uri == nil ->
        {:error, :invalid_target}

      uri.scheme == "sips" and state.transport != :tls ->
        {:error, :sips_not_supported}

      not hop_supported?(state, uri) ->
        {:error, :no_route}

      true ->
        select_destination(state, uri, opts)
    end
  end

  # RFC 3263 §§4.2–4.4. A new dialog service needs its own lookup.
  @doc false
  @spec dialog_source(boolean(), boolean(), boolean()) :: :pin | :literal | :discovery | :direct
  def dialog_source(true, _, _), do: :pin
  def dialog_source(false, true, _), do: :literal
  def dialog_source(false, false, true), do: :discovery
  def dialog_source(false, false, false), do: :direct

  @spec select_destination(t(), URI.t(), keyword()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}}
          | {:error, atom() | {:learned_transport, term()} | lookup()}
  defp select_destination(state, uri, opts) do
    ip = URI.ip(uri)

    case dialog_source(opts[:destination] != nil, ip != nil, state.routing.resolver != nil) do
      :pin -> {:ok, opts[:destination]}
      :literal -> {:ok, {ip, URI.effective_port(uri)}}
      :direct -> resolve_hostname(uri)
      :discovery -> learned_destination(state.routing.answer, uri, opts[:commit_before])
    end
  end

  # RFC 3263 §4. A resumed operation can now address a different
  # service. Neither success nor failure applies to the replacement.
  @doc false
  @spec resolved_hop(boolean(), resolution()) :: resolution() | nil
  def resolved_hop(false, _), do: nil
  def resolved_hop(true, result), do: result

  @spec learned_destination({URI.t(), resolution()} | nil, URI.t(), integer() | nil) ::
          resolution() | {:error, lookup()}
  defp learned_destination(receipt, uri, deadline) do
    answer =
      case receipt do
        nil -> nil
        {requested, result} -> resolved_hop(requested == uri, result)
      end

    if commit_allowed?(System.monotonic_time(:millisecond), deadline),
      do: answer || {:error, {:discover, uri, deadline}},
      else: {:error, :expired_exchange}
  end

  @spec dialog_reply(t(), tuple(), GenServer.from(), term()) ::
          {:reply, term(), t()} | {:noreply, t()}
  defp dialog_reply(state, command, {caller, _} = from, {:error, {:discover, _, _} = lookup}) do
    {:noreply, start_lookup(state, make_ref(), caller, lookup, {:reply, from, command})}
  end

  defp dialog_reply(state, _, _, reply), do: {:reply, reply, state}

  # A resolver question may crash or consume its full budget. Keep it
  # outside the signaling loop and correlate the monitor with one operation.
  @spec start_lookup(t(), lookup_key(), pid(), lookup(), continuation()) :: t()
  defp start_lookup(state, key, caller, {:discover, uri, deadline}, continuation) do
    endpoint = self()
    config = {state.routing.resolver, state.transport, state.ip}

    {pid, monitor} =
      :erlang.spawn_opt(
        fn ->
          receive do
            {:protected, _} -> exit({:resolved, discover_destination(config, uri, deadline)})
          end
        end,
        monitor: [tag: {:dialog_dns, key}]
      )

    spawn(fn -> guard_worker(pid, caller, endpoint) end)
    put_in(state.routing.jobs[key], {pid, monitor, continuation, caller, deadline, uri})
  end

  @spec lookup_result(t(), lookup_key(), continuation(), pid(), integer() | nil, resolution()) ::
          t()
  defp lookup_result(
         %{transport: :tcp} = state,
         key,
         continuation,
         caller,
         deadline,
         {:ok, destination} = answer
       ) do
    if Map.has_key?(state.conns, destination) do
      deliver_lookup(state, key, continuation, answer)
    else
      {:reply, {:ok, ref}, next} =
        begin_stream_dial(state, destination, [commit_before: deadline], caller)

      put_in(next.stream_dials[ref][:dialog_job], {key, continuation})
    end
  end

  defp lookup_result(state, key, continuation, _, _, answer),
    do: deliver_lookup(state, key, continuation, answer)

  @spec deliver_lookup(t(), lookup_key(), continuation(), resolution()) :: t()
  defp deliver_lookup(state, key, continuation, answer) do
    {{_, _, _, _, _, uri}, state} = pop_in(state.routing.jobs[key])
    next = resume_lookup(put_in(state.routing.answer, {uri, answer}), key, continuation)
    put_in(next.routing.answer, nil)
  end

  @spec resume_lookup(t(), lookup_key(), continuation()) :: t()
  defp resume_lookup(state, _, {:reply, {caller, _} = from, command}) do
    if Process.alive?(caller) do
      case handle_call(command, from, state) do
        {:reply, result, next} ->
          GenServer.reply(from, result)
          next

        {:noreply, next} ->
          next
      end
    else
      state
    end
  end

  defp resume_lookup(state, {ref, key}, {:offer, response}) do
    case state.by_ref[ref] do
      %{deferred_acks: %{^key => {:pending, count}}} = record ->
        {state, record} = acknowledge_offer(state, record, response, count)

        if Map.has_key?(record, :held_effects) do
          complete_or_hold(state, {record.tx.branch, "INVITE"}, record, record.held_effects)
        else
          store_invite(state, record)
        end

      _ ->
        state
    end
  end

  @spec discover_destination(
          {Sipper.Discovery.resolver(), :udp | :tcp, :inet.ip_address()},
          URI.t(),
          integer() | nil
        ) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, atom()}
  defp discover_destination({resolver, transport, ip}, uri, deadline) do
    case Sipper.Discovery.resolve(URI.to_string(uri),
           resolver: resolver,
           supported: [transport],
           deadline_ms: deadline
         ) do
      {:ok, candidates} ->
        case Enum.find(candidates, &Sipper.Account.bind_allows?(ip, &1.address)) do
          nil -> {:error, :unreachable_bind}
          candidate -> {:ok, {candidate.address, candidate.port}}
        end

      {:error, reason} ->
        {:error, SecureRoute.managed_error(reason)}
    end
  end

  @spec resolve_hostname(URI.t()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()}} | {:error, :unresolvable_target}
  defp resolve_hostname(uri) do
    case :inet.getaddr(String.to_charlist(uri.host), :inet) do
      {:ok, ip} -> {:ok, {ip, URI.effective_port(uri)}}
      {:error, _} -> {:error, :unresolvable_target}
    end
  end

  @spec send_datagram(t(), Sipper.AckFields.destination(), Sipper.Message.t()) ::
          :ok | {:error, term()}
  defp send_datagram(%__MODULE__{transport: :udp} = state, {ip, port}, message) do
    :gen_udp.send(udp_socket(state, message), ip, port, Message.encode(message))
  end

  defp send_datagram(
         %__MODULE__{transport: :tls} = state,
         {{_ip, _port} = destination, reference},
         message
       ) do
    socket = Map.get(state.conns, {destination, reference})

    case socket do
      nil -> {:error, :no_connection}
      socket -> transport_send(state, socket, Message.encode(message))
    end
  end

  defp send_datagram(
         %__MODULE__{transport: transport} = state,
         {_ip, _port} = destination,
         message
       )
       when transport in [:tcp, :tls] do
    socket =
      Map.get(state.conns, destination) ||
        Enum.find_value(state.conns, fn
          {{^destination, _reference}, socket} -> socket
          _other -> nil
        end) || Map.get(state.inbound, destination)

    case socket do
      nil -> {:error, :no_connection}
      socket -> transport_send(state, socket, Message.encode(message))
    end
  end

  @spec probe_outcome(t(), Sipper.StreamProbe.socket(), Sipper.StreamProbe.t() | :failed) :: t()
  defp probe_outcome(state, socket, :failed) do
    close_stream(state.transport, socket)
    fail_tcp_socket(state, socket, :closed)
  end

  defp probe_outcome(state, _, pings), do: put_in(state.routing.pings, pings)

  @spec fail_tcp_socket(t(), port() | :ssl.sslsocket(), term()) :: t()
  defp fail_tcp_socket(state, socket, reason) do
    state = update_in(state.routing.pings, &Sipper.StreamProbe.closed(&1, socket))
    if state.stream_registry, do: :ets.delete(state.stream_registry, socket)

    destination =
      Enum.find_value(state.conns, fn {destination, conn} ->
        if conn == socket, do: destination
      end)

    state = %{
      state
      | conns:
          state.conns |> Enum.reject(fn {_destination, conn} -> conn == socket end) |> Map.new(),
        inbound:
          state.inbound |> Enum.reject(fn {_peer, conn} -> conn == socket end) |> Map.new(),
        buffers: Map.delete(state.buffers, socket),
        tls_sockets: MapSet.delete(state.tls_sockets, socket)
    }

    case destination do
      nil ->
        state

      destination ->
        state.transactions
        |> Enum.filter(fn {_key, record} ->
          (record.conn_key || record.destination) == destination and
            record.transport in [:tcp, :tls] and
            record.tx.state in [:calling, :trying, :proceeding]
        end)
        |> Enum.reduce(state, fn {key, record}, acc ->
          {tx, effects} = Transaction.transport_error(record.tx, reason)
          apply_client_effects(acc, key, %{record | tx: tx}, effects)
        end)
    end
  end

  @spec stream_data(t(), Sipper.StreamProbe.socket(), binary()) :: t()
  defp stream_data(state, socket, data) do
    buffer = Map.get(state.buffers, socket, "")

    case Sipper.StreamProbe.before_read(state.routing.pings, socket, buffer) do
      :failed -> probe_outcome(state, socket, :failed)
      pings -> consume_tcp(put_in(state.routing.pings, pings), socket, buffer <> data)
    end
  end

  @spec consume_tcp(t(), Sipper.StreamProbe.socket(), binary()) :: t()
  defp consume_tcp(state, socket, <<"\r\n", rest::binary>>) do
    state = update_in(state.routing.pings, &Sipper.StreamProbe.pong(&1, socket))
    consume_tcp(state, socket, rest)
  end

  defp consume_tcp(state, socket, buffer) do
    if Sipper.StreamProbe.frame_allowed?(state.routing.pings, socket, buffer),
      do: parse_stream(state, socket, buffer),
      else: probe_outcome(state, socket, :failed)
  end

  @spec parse_stream(t(), Sipper.StreamProbe.socket(), binary()) :: t()
  defp parse_stream(state, socket, buffer) do
    case Message.parse(buffer, framing: :stream) do
      {:ok, message, rest} ->
        state = consume_tcp_message(state, socket, message)

        if Sipper.StreamProbe.finishing?(state.routing.pings, socket) do
          state = update_in(state.routing.pings, &Sipper.StreamProbe.check(&1, socket))
          consume_tcp(state, socket, rest)
        else
          consume_tcp(state, socket, rest)
        end

      {:incomplete, _needed} ->
        %{state | buffers: Map.put(state.buffers, socket, buffer)}

      {:error, _reason} ->
        if Sipper.StreamProbe.finishing?(state.routing.pings, socket),
          do: probe_outcome(state, socket, :failed),
          else: %{state | buffers: Map.delete(state.buffers, socket)}
    end
  end

  @spec consume_tcp_message(t(), port() | :ssl.sslsocket(), Sipper.Message.t()) :: t()
  defp consume_tcp_message(state, socket, message) do
    if Message.response?(message) do
      handle_response(state, message, socket)
    else
      source = if state.transport == :tls, do: {:tls, socket}, else: tcp_peer(socket)
      handle_request(state, message, source)
    end
  end

  @spec tcp_peer(port()) :: {:inet.ip_address(), :inet.port_number()}
  defp tcp_peer(socket) do
    case safe_peername(:inet, socket) do
      {:ok, peer} ->
        peer

      _other ->
        case safe_peername(:ssl, socket) do
          {:ok, peer} -> peer
          _ -> {{127, 0, 0, 1}, 0}
        end
    end
  end

  @spec safe_peername(:inet | :ssl, port() | :ssl.sslsocket()) :: {:ok, term()} | {:error, term()}
  defp safe_peername(mod, socket) do
    mod.peername(socket)
  rescue
    _error -> {:error, :unsupported_socket}
  end

  @spec format_host(:inet.ip_address() | binary()) :: binary()
  defp format_host({a, b, c, d}), do: Enum.join([a, b, c, d], ".")
  defp format_host(ip) when is_tuple(ip), do: ip |> :inet.ntoa() |> to_string()
  defp format_host(host) when is_binary(host), do: host

  @spec new_branch(t()) :: binary()
  defp new_branch(state), do: "z9hG4bK" <> state.id_source.()

  @spec default_id() :: binary()
  defp default_id do
    :crypto.strong_rand_bytes(8) |> Base.encode16(case: :lower)
  end
end
