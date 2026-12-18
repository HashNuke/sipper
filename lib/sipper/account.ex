defmodule Sipper.Account do
  @moduledoc false
  # Managed account process. It owns a set of endpoints, admits operations, tracks
  # owner processes and emits typed events from a single sender.

  use GenServer
  use Sipper.Status

  alias Sipper.Discovery.DNS
  alias Sipper.TLS.{Identity, Policy}

  alias Sipper.{
    Address,
    Attempt,
    Auth,
    Binding,
    BindingFlow,
    Call,
    CallFlow,
    Credential,
    CredentialHolder,
    Discovery,
    Endpoint,
    Error,
    IncomingRefer,
    Invitation,
    Message,
    Outbound,
    Probe,
    Retry,
    SecureRoute,
    URI
  }

  @type transport :: :udp | :tcp | :tls
  @typep tracked_invitation :: :replay | {pid(), Invitation.t(), Invitation.reason() | nil}
  @typep endpoints :: %{(transport() | {:edge, pos_integer()}) => pid()}

  # API-000 default: bind UDP to loopback port 0. Every direct and resolved
  # destination must share this address family before any packet is sent.
  @default_ip {127, 0, 0, 1}
  @default_port 0
  @type routing :: :direct | :rfc3263

  @type t :: %__MODULE__{
          endpoint: pid(),
          endpoints: endpoints(),
          incarnation: reference(),
          aor: binary(),
          user: binary(),
          credentials: list(),
          routing: routing(),
          next_hop: {:inet.ip_address(), :inet.port_number()} | nil,
          resolver: Discovery.resolver() | nil,
          supported: [Discovery.transport()],
          transport: transport(),
          outbound_proxy: URI.t() | nil,
          outbound: keyword() | nil,
          closing: false | %{from: GenServer.from(), deadline: integer(), failed: [reference()]},
          pending: %{reference() => map()},
          calls: %{reference() => map()},
          transfers: %{reference() => map()},
          session_timer: Sipper.SessionTimer.config(),
          bind: %{
            refer_owner: pid() | nil,
            refer_monitor: reference() | nil,
            refer_channel: reference(),
            trunk_channel: :atomics.atomics_ref() | nil,
            trunk_wait: boolean(),
            listener_request: {reference(), GenServer.from()} | nil,
            invitations: %{
              reference() => tracked_invitation()
            },
            incoming: %{reference() => IncomingRefer.t()},
            retired_failures: [reference()],
            profile: Sipper.Auth.managed_profile(),
            local_contact: binary(),
            call_from: binary(),
            edge_contacts: %{pid() => binary()},
            stream_tables: %{pid() => :ets.tid() | nil},
            ip: :inet.ip_address(),
            port: :inet.port_number(),
            advertised: {binary(), :inet.port_number()} | nil,
            observer: pid() | nil,
            observer_monitor: reference() | nil
          }
        }

  defstruct endpoint: nil,
            endpoints: %{},
            incarnation: nil,
            aor: nil,
            user: nil,
            credentials: [],
            holder: nil,
            routing: :direct,
            next_hop: nil,
            outbound_proxy: nil,
            resolver: nil,
            supported: [:udp],
            transport: :udp,
            tls: [],
            tls_reference: nil,
            t1: 500,
            t2: 4_000,
            t4: 5_000,
            session_timer: :disabled,
            bind: %{
              ip: @default_ip,
              port: @default_port,
              advertised: nil,
              observer: nil,
              observer_monitor: nil
            },
            closing: false,
            pending: %{},
            calls: %{},
            transfers: %{},
            bindings: %{},
            registrar: nil,
            outbound: nil,
            suppressed: %{},
            monitors: %{},
            admin: nil,
            max_probes: 128

  @max_probes 128

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: start_link(opts, DNS.resolver(), :public)

  # Injection belongs to the internal account factory, outside Sipper.start_link/1.
  @doc false
  @spec start_link(keyword(), Discovery.resolver()) :: GenServer.on_start()
  def start_link(opts, resolver) when is_function(resolver, 2),
    do: start_link(opts, resolver, :internal)

  @doc false
  @spec start_link(keyword(), Discovery.resolver(), :public | :internal) :: GenServer.on_start()
  def start_link(opts, resolver, mode) when is_function(resolver, 2) do
    with {:ok, config} <- startup_config(opts, resolver, mode) do
      name = Keyword.get(opts, :name)
      server_opts = if name, do: [name: name], else: []
      GenServer.start_link(__MODULE__, {:config, config}, server_opts)
    end
  end

  @doc false
  @spec supervised_start(keyword()) :: (-> GenServer.on_start())
  def supervised_start(opts) do
    case startup_config(opts, DNS.resolver(), :public) do
      {:ok, _} -> fn -> start_link(opts) end
      {:error, _} -> raise ArgumentError, "invalid managed account configuration"
    end
  end

  # A supervisor reports MFA arguments on startup failure and restart.
  # Keep the validated options out of both Elixir and Erlang formatting.
  @doc false
  @spec start_supervised((-> GenServer.on_start())) :: GenServer.on_start()
  def start_supervised(start), do: start.()

  @startup_keys ~w(name admin observer refer_owner ip port advertised)a
  @account_keys ~w(aor tls_source_port calling_number dialog_routing credentials registrar profile outbound outbound_proxy transport next_hop tls routing session_timer)a

  @spec startup_config(keyword(), Discovery.resolver(), :public | :internal) ::
          {:ok, map()} | {:error, Error.t()}
  defp startup_config(opts, resolver, mode) do
    with true <- Keyword.keyword?(opts),
         true <- mode == :internal or startup_keys?(opts),
         admin when is_pid(admin) and node(admin) == node() <- Keyword.get(opts, :admin, self()),
         name when is_atom(name) and name not in [true, false, :undefined] <-
           Keyword.get(opts, :name),
         {:ok, config} <- validate(Keyword.delete(opts, :name), resolver, mode) do
      {:ok, Map.merge(config, %{admin: admin, max_probes: @max_probes})}
    else
      {:error, _} = error -> error
      _ -> {:error, Error.new(:invalid_option, :admit)}
    end
  end

  @spec startup_keys?(keyword()) :: boolean()
  defp startup_keys?(opts) do
    case Keyword.fetch(opts, :account) do
      {:ok, account} ->
        Keyword.keyword?(account) and Keyword.keys(opts) -- [:account | @startup_keys] == [] and
          Keyword.keys(account) -- @account_keys == []

      :error ->
        Keyword.keys(opts) -- (@startup_keys ++ @account_keys) == []
    end
  end

  @spec options(GenServer.server(), binary(), keyword()) ::
          {:ok, Probe.t()} | {:error, Error.t()}
  def options(account, uri, opts \\ []) do
    correlation = make_ref()
    deadline = System.monotonic_time(:millisecond) + 1_000

    case resolve_account(account, correlation) do
      {:ok, pid} ->
        call_options(pid, uri, opts, correlation, deadline)

      {:error, %Error{} = error} ->
        {:error, error}
    end
  end

  # A server can exit with :noproc after receiving the command. Only
  # lookup failure proves that the operation was never submitted.
  @doc false
  @spec admission_loss(:lookup | :submitted) :: :ua_down | :admission_unknown
  def admission_loss(:lookup), do: :ua_down
  def admission_loss(:submitted), do: :admission_unknown

  @spec call_options(pid(), binary(), keyword(), reference(), integer()) ::
          {:ok, Probe.t()} | {:error, Error.t()}
  defp call_options(pid, uri, opts, correlation, deadline) do
    GenServer.call(pid, {:options, uri, opts, self(), correlation, deadline}, 1_000)
  catch
    :exit, _reason ->
      {:error, Error.new(admission_loss(:submitted), :admit, correlation: correlation)}
  end

  @spec resolve_account(GenServer.server(), reference()) ::
          {:ok, pid()} | {:error, Error.t()}
  defp resolve_account(account, correlation) when is_pid(account) and node(account) == node() do
    if Process.alive?(account) do
      {:ok, account}
    else
      {:error, Error.new(admission_loss(:lookup), :admit, correlation: correlation)}
    end
  end

  defp resolve_account(account, correlation) when is_atom(account) do
    case GenServer.whereis(account) do
      nil -> {:error, Error.new(admission_loss(:lookup), :admit, correlation: correlation)}
      pid -> {:ok, pid}
    end
  end

  defp resolve_account(_account, correlation) do
    {:error, Error.new(:invalid_option, :admit, correlation: correlation)}
  end

  @spec call(pid() | atom(), binary(), keyword()) :: Attempt.result()
  def call(account, uri, opts) do
    with {:ok, pid} <- resolve_account(account, make_ref()) do
      Attempt.submit(Attempt.new(pid), uri, opts, :legacy)
    end
  end

  @spec hangup(GenServer.server(), Call.t()) :: :ok | {:error, Error.t()}
  def hangup(account, call), do: stop_call(account, call, :local)

  @doc false
  @spec stop_call(GenServer.server(), Call.t(), Sipper.CallCancellation.intent()) ::
          :ok | {:error, Error.t()}
  def stop_call(account, %Call{account: pinned} = call, cause) when is_pid(pinned) do
    if GenServer.whereis(account) == pinned and Process.alive?(pinned) do
      GenServer.call(pinned, {:stop_call, call, cause})
    else
      {:error, Error.new(:stale_handle, :bye)}
    end
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, :bye)}
  end

  @spec reoffer(GenServer.server(), Call.t(), Sipper.Exchange.body()) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  def reoffer(account, call, body), do: CallFlow.command(account, call, {:reoffer, body})

  @spec update(GenServer.server(), Call.t(), term(), keyword()) ::
          {:ok, reference()} | {:error, Error.t()}
  def update(account, call, leg, opts), do: CallFlow.command(account, call, {:update, leg, opts})

  @spec answer(GenServer.server(), Call.t(), reference(), term()) ::
          Sipper.CallFlow.answer_result()
  def answer(account, %Call{} = call, exchange, body),
    do: CallFlow.command(account, call, {:answer, exchange, body})

  @spec reject(GenServer.server(), Call.t(), reference(), term()) :: :ok | {:error, Error.t()}
  def reject(account, %Call{} = call, exchange, reason),
    do: CallFlow.command(account, call, {:reject, exchange, reason})

  @spec refer(GenServer.server(), Call.t(), binary()) ::
          {:ok, reference()} | {:error, Error.t()}
  def refer(account, call, target), do: CallFlow.command(account, call, {:refer, target})

  @spec register(GenServer.server(), keyword()) :: {:ok, Binding.t()} | {:error, Error.t()}
  def register(account, opts) do
    ref = make_ref()
    deadline = System.monotonic_time(:millisecond) + 1_000

    with {:ok, pid} <- resolve_account(account, ref) do
      try do
        GenServer.call(pid, {:register, opts, ref, deadline}, 1_000)
      catch
        :exit, _ -> {:error, Error.new(admission_loss(:submitted), :admit, correlation: ref)}
      end
    end
  end

  @spec unregister(GenServer.server(), Binding.t()) :: :ok | {:error, Error.t()}
  def unregister(account, binding), do: binding_command(account, binding, :remove)

  @spec refresh(GenServer.server(), Binding.t()) :: :ok | {:error, Error.t()}
  def refresh(account, binding), do: binding_command(account, binding, :register)

  @spec binding_command(GenServer.server(), Binding.t(), :remove | :register) ::
          :ok | {:error, Error.t()}
  defp binding_command(account, binding, stage) do
    with %Binding{account: pinned, ref: ref} <- binding,
         {:ok, ^pinned} <- resolve_account(account, ref) do
      GenServer.call(pinned, {:binding, binding, stage}, 1_000)
    else
      _ -> {:error, Error.new(:stale_handle, stage)}
    end
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, stage)}
  end

  @spec close(GenServer.server(), timeout()) :: :ok | {:error, Error.t()}
  def close(account, timeout) do
    budget = timeout |> max(1) |> min(65_000)
    deadline = System.monotonic_time(:millisecond) + budget
    GenServer.call(account, {:close, deadline}, budget + 1_000)
  catch
    :exit, _reason -> {:error, Error.new(:drain_incomplete, :drain)}
  end

  @spec monitor(GenServer.server() | Probe.t()) :: reference() | nil
  def monitor(%Probe{account: account}) when is_pid(account) do
    Process.monitor(account)
  end

  def monitor(account) do
    case GenServer.whereis(account) do
      nil -> nil
      pid -> Process.monitor(pid)
    end
  end

  @impl true
  @spec init({:config, map()}) :: {:ok, t()} | {:stop, Error.t()} | {:error, Error.t()}
  def init({:config, config}) do
    with {:ok, endpoints} <- start_endpoints(config),
         {:ok, holder} <- start_holder(config, endpoints) do
      endpoint = Map.fetch!(endpoints, config.transport)

      state =
        struct(
          __MODULE__,
          Map.merge(config, %{
            endpoint: endpoint,
            endpoints: endpoints,
            bind:
              config.bind
              |> Map.put(
                :refer_monitor,
                config.bind.refer_owner && Process.monitor(config.bind.refer_owner)
              )
              |> Map.put(:incoming, %{})
              |> Map.put(:retired_failures, [])
              |> Map.put(
                :edge_contacts,
                for(
                  {{:edge, _}, pid} <- endpoints,
                  into: %{},
                  do: {pid, local_contact(pid, config.user)}
                )
              )
              |> Map.put(:local_contact, local_contact(endpoint, config.user))
              |> Map.put(
                :stream_tables,
                Map.new(endpoints, fn {_, pid} -> {pid, Endpoint.stream_registry(pid)} end)
              )
              |> Map.put(
                :observer_monitor,
                config.bind.observer && Process.monitor(config.bind.observer)
              ),
            holder: holder,
            incarnation: make_ref(),
            closing: false,
            pending: %{}
          })
        )

      {:ok, state}
    else
      {:error, %Error{kind: :unreachable_bind} = error} -> {:error, error}
      {:error, %Error{} = error} -> {:stop, error}
    end
  end

  @spec start_holder(map(), endpoints()) :: {:ok, pid() | nil} | {:error, Error.t()}
  defp start_holder(%{credentials: []}, _endpoints), do: {:ok, nil}

  defp start_holder(config, endpoints) do
    proxy = config.outbound_proxy && service_key(URI.to_string(config.outbound_proxy))

    edges = registration_proxies(config, endpoints)

    case CredentialHolder.start(config.credentials, Map.values(endpoints), proxy, edges) do
      {:ok, holder} -> {:ok, holder}
      {:error, _reason} -> {:error, Error.new(:auth_unavailable, :admit)}
    end
  end

  # Only an admitted Outbound REGISTER may select one of these services.
  @spec registration_proxies(map(), endpoints()) :: CredentialHolder.edges()
  defp registration_proxies(config, endpoints) do
    if config.outbound != nil and validate_outbound(config.outbound) == :ok do
      for {id, uri} <- config.outbound[:flows],
          Outbound.valid_reg_id?(id),
          endpoint = Map.get(endpoints, {:edge, id}, Map.fetch!(endpoints, config.transport)),
          key = service_key(uri),
          key != nil,
          into: %{},
          do: {{endpoint, id}, key}
    else
      %{}
    end
  end

  @spec validate(keyword(), Discovery.resolver(), :public | :internal) ::
          {:ok, map()} | {:error, Error.t()}
  defp validate(opts, resolver, mode) do
    account = Keyword.get(opts, :account, opts)

    with :ok <- validate_public_options(opts, mode),
         :ok <- validate_public_options(account, mode),
         :ok <- Sipper.SessionTimer.validate(Keyword.get(account, :session_timer, :disabled)),
         {:ok, ip} <- validate_ip(Keyword.get(opts, :ip, @default_ip)),
         {:ok, profile} <-
           validate_profile(Keyword.get(account, :profile, :standard), ip, account),
         {:ok, port} <- validate_port(Keyword.get(opts, :port, @default_port)),
         {:ok, advertised} <-
           validate_advertised(Keyword.get(opts, :advertised), ip),
         {:ok, observer} <- validate_observer(Keyword.get(opts, :observer)),
         {:ok, refer_owner} <- validate_observer(Keyword.get(opts, :refer_owner)),
         {:ok, aor, uri} <- validate_aor(account),
         :ok <- validate_registration_config(account),
         {:ok, transport} <- validate_transport(account, uri),
         {:ok, routing} <- validate_routing(account),
         :ok <- validate_digest_transport(profile, transport, routing),
         {:ok, call_from} <- validate_calling_number(account, aor, uri, transport, routing),
         {:ok, next_hop} <- validate_next_hop(account),
         {:ok, outbound_proxy} <- validate_outbound_proxy(account),
         {:ok, dialog_routing} <-
           dialog_routing(account, transport, routing, next_hop, outbound_proxy),
         {:ok, credentials} <- validate_credentials(account),
         {:ok, tls} <- validate_tls_profile(account, transport, mode),
         {:ok, tls} <- source_port(account, transport, routing, next_hop, port, advertised, tls),
         :ok <- validate_discovery(account, routing, next_hop) do
      {:ok,
       %{
         aor: aor,
         user: uri.user,
         bind: %{
           ip: ip,
           port: port,
           advertised: advertised,
           observer: observer,
           profile: profile,
           call_from: call_from,
           dialog_routing: dialog_routing,
           refer_owner: refer_owner,
           trunk_channel: nil,
           invitations: %{},
           trunk_wait: false,
           listener_request: nil,
           refer_channel: make_ref()
         },
         credentials: credentials,
         routing: routing,
         next_hop: next_hop,
         outbound_proxy: outbound_proxy,
         registrar: Keyword.get_lazy(account, :registrar, fn -> default_registrar(aor) end),
         outbound: Keyword.get(account, :outbound),
         resolver: if(routing == :rfc3263, do: resolver),
         supported: supported_transports(account, routing, transport),
         transports: supported_transports(account, routing, transport),
         transport: transport,
         tls: tls,
         # This account owns one immutable trust and client-identity profile.
         # Identify its lifetime without keeping PEM paths in connection keys.
         tls_pool_id: if(transport == :tls, do: make_ref()),
         tls_reference: nil,
         tls_listen: Keyword.get(account, :tls_listen),
         session_timer: Keyword.get(account, :session_timer, :disabled),
         t1: Keyword.get(account, :t1, 500),
         t2: Keyword.get(account, :t2, 4_000),
         t4: Keyword.get(account, :t4, 5_000)
       }}
    end
  end

  @spec validate_ip(term()) :: {:ok, :inet.ip_address()} | {:error, Error.t()}
  defp validate_ip(ip) do
    if :inet.is_ip_address(ip) do
      {:ok, ip}
    else
      {:error, Error.new(:invalid_option, :admit, summary: "invalid ip")}
    end
  end

  @spec validate_profile(term(), :inet.ip_address(), keyword()) ::
          {:ok, Sipper.Auth.managed_profile()} | {:error, Error.t()}
  defp validate_profile(profile, _, _)
       when profile in [:standard, :tls_legacy_digest, :digest_md5_tls],
       do: {:ok, profile}

  defp validate_profile(:digest_md5_unencrypted, _, account) do
    if Keyword.get(account, :transport) in [:udp, :tcp] and Keyword.get(account, :next_hop) != nil do
      {:ok, :digest_md5_unencrypted}
    else
      {:error,
       Error.new(:invalid_option, :admit,
         summary: "unencrypted Digest requires explicit UDP or TCP and a fixed next hop"
       )}
    end
  end

  defp validate_profile(:loopback_lab, ip, _) do
    if loopback?(ip), do: {:ok, :loopback_lab}, else: {:error, Error.new(:invalid_option, :admit)}
  end

  defp validate_profile(_, _, _), do: {:error, Error.new(:invalid_option, :admit)}

  # RFC 8760 §§2,4. MD5 compatibility must never change transport or enable discovery.
  @spec validate_digest_transport(Auth.managed_profile(), transport(), routing()) ::
          :ok | {:error, Error.t()}
  defp validate_digest_transport(profile, transport, routing) do
    cond do
      Auth.profile_allowed?(profile, transport, routing) ->
        :ok

      profile == :digest_md5_unencrypted ->
        {:error,
         Error.new(:invalid_option, :admit, summary: "unencrypted Digest requires direct routing")}

      true ->
        {:error, Error.new(:invalid_option, :admit, summary: "legacy Digest requires direct TLS")}
    end
  end

  @spec validate_port(term()) :: {:ok, :inet.port_number()} | {:error, Error.t()}
  defp validate_port(port) when is_integer(port) and port >= 0 and port <= 65_535,
    do: {:ok, port}

  defp validate_port(_port),
    do: {:error, Error.new(:invalid_option, :admit, summary: "invalid port")}

  @spec validate_advertised(term(), :inet.ip_address()) ::
          {:ok, {binary(), :inet.port_number()} | nil} | {:error, Error.t()}
  defp validate_advertised(nil, ip) do
    if wildcard?(ip) do
      {:error, Error.new(:invalid_option, :admit, summary: "advertised is required")}
    else
      {:ok, nil}
    end
  end

  defp validate_advertised({host, port}, _ip) when is_binary(host) and is_integer(port) do
    address = Credential.normalize_host(host)

    if advertised_allowed?(address, port) do
      {:ok, {host, port}}
    else
      {:error, Error.new(:invalid_option, :admit, summary: "invalid advertised")}
    end
  end

  defp validate_advertised(_advertised, _ip),
    do: {:error, Error.new(:invalid_option, :admit, summary: "invalid advertised")}

  @doc false
  @spec advertised_allowed?({:ok, Credential.service_host()} | :error, integer()) :: boolean()
  def advertised_allowed?(:error, _port), do: false
  def advertised_allowed?({:ok, host}, port), do: fixed_socket_allowed?(not wildcard?(host), port)

  @spec validate_observer(term()) :: {:ok, pid() | nil} | {:error, Error.t()}
  defp validate_observer(nil), do: {:ok, nil}
  defp validate_observer(pid) when is_pid(pid) and node(pid) == node(), do: {:ok, pid}

  defp validate_observer(_observer),
    do: {:error, Error.new(:invalid_option, :admit, summary: "invalid observer")}

  @spec wildcard?(Credential.service_host()) :: boolean()
  defp wildcard?({0, 0, 0, 0}), do: true
  defp wildcard?({0, 0, 0, 0, 0, 0, 0, 0}), do: true
  defp wildcard?(_ip), do: false

  @spec validate_registration_config(keyword()) :: :ok | {:error, Error.t()}
  defp validate_registration_config(account) do
    with :ok <- validate_outbound(account[:outbound]),
         {:ok, registrar} <- Keyword.fetch(account, :registrar),
         {:ok, uri} <- parse_registrar(registrar),
         true <- SecureRoute.valid_parameters?(uri) do
      :ok
    else
      :error -> :ok
      _ -> {:error, Error.new(:invalid_option, :admit)}
    end
  end

  # RFC 3261 §12.2.1.1 and RFC 5658 §5. Preserve the route pair
  # while pinning the first interface to a named proxy.
  @spec dialog_routing(keyword(), transport(), routing(), term(), URI.t() | nil) ::
          {:ok, :standard | :pinned_proxy | :private_pbx} | {:error, Error.t()}
  defp dialog_routing(account, transport, routing, socket, proxy) do
    case {Keyword.fetch(account, :dialog_routing), transport, routing, socket, proxy} do
      {:error, _, _, _, _} ->
        {:ok, :standard}

      {{:ok, :private_pbx}, :tls, :direct, {ip, _},
       %URI{scheme: "sip", params: [], user: nil, headers: [], password: nil}} ->
        if is_nil(URI.ip(proxy)) and
             SecureRoute.pinned_pbx_contact?(ip, {:ok, ip}, "transport", "tls"),
           do: {:ok, :private_pbx},
           else: {:error, Error.new(:invalid_option, :admit)}

      {{:ok, :pinned_proxy}, _, :direct, {{_, _, _, _}, _},
       %URI{scheme: "sip", params: [], user: nil, headers: [], password: nil}} ->
        if is_nil(URI.ip(proxy)) and
             proxy_transport?(transport, Keyword.has_key?(account, :transport)),
           do: {:ok, :pinned_proxy},
           else:
             {:error,
              Error.new(:invalid_option, :admit,
                summary:
                  "pinned proxy routing requires direct TLS or explicit UDP, a named proxy and a fixed IPv4 peer"
              )}

      _ ->
        {:error,
         Error.new(:invalid_option, :admit,
           summary:
             "pinned proxy routing requires direct TLS or explicit UDP, a named proxy and a fixed IPv4 peer"
         )}
    end
  end

  @doc false
  @spec proxy_transport?(transport(), boolean()) :: boolean()
  def proxy_transport?(:tls, _), do: true
  def proxy_transport?(:udp, true), do: true
  def proxy_transport?(_, _), do: false

  # RFC 3261 §§8.1.1.3, 8.1.1.8 and 10.2. INVITE identity is independent
  # of the account Contact and the address registered for inbound calls.
  @spec validate_calling_number(keyword(), binary(), URI.t(), transport(), routing()) ::
          {:ok, binary()} | {:error, Error.t()}
  defp validate_calling_number(account, aor, uri, transport, routing) do
    case Keyword.fetch(account, :calling_number) do
      :error ->
        {:ok, aor}

      {:ok, number} ->
        valid = is_binary(number) and Regex.match?(~r/\A\+[1-9][0-9]{1,14}\z/, number)

        if calling_number_allowed?(transport, routing, valid) do
          {:ok, URI.to_string(%URI{scheme: uri.scheme, host: uri.host, user: number})}
        else
          {:error,
           Error.new(:invalid_option, :admit,
             summary: "calling_number requires direct TLS and an E.164 number"
           )}
        end
    end
  end

  @doc false
  @spec calling_number_allowed?(transport(), routing(), boolean()) :: boolean()
  def calling_number_allowed?(:tls, :direct, true), do: true
  def calling_number_allowed?(_, _, _), do: false

  @spec validate_aor(keyword()) :: {:ok, binary(), URI.t()} | {:error, Error.t()}
  defp validate_aor(account) do
    aor = Keyword.get(account, :aor)

    case is_binary(aor) && Address.raw_route?(aor) && URI.parse(aor) do
      %URI{user: user, host: host} = uri
      when is_binary(user) and user != "" and is_binary(host) and host != "" ->
        if Credential.strict_host?(host),
          do: {:ok, aor, uri},
          else: {:error, Error.new(:invalid_option, :admit)}

      _other ->
        {:error, Error.new(:invalid_option, :admit, summary: "account aor is required")}
    end
  end

  @spec validate_transport(keyword(), URI.t()) :: {:ok, transport()} | {:error, Error.t()}
  defp validate_transport(account, uri) do
    transport = Keyword.get(account, :transport, if(uri.scheme == "sips", do: :tls, else: :udp))

    cond do
      Keyword.has_key?(account, :tls_reference) or Keyword.has_key?(account, :tls_listen) ->
        {:error, Error.new(:invalid_option, :admit)}

      transport in [:udp, :tcp, :tls] ->
        {:ok, transport}

      true ->
        {:error, Error.new(:invalid_option, :admit, summary: "unknown transport")}
    end
  end

  @spec supported_transports(keyword(), routing(), transport()) :: [transport()]
  defp supported_transports(account, :rfc3263, transport),
    do: discovery_transports(transport, Keyword.has_key?(account, :transport))

  defp supported_transports(_account, :direct, transport), do: [transport]

  @doc false
  @spec discovery_transports(transport(), boolean()) :: [transport()]
  def discovery_transports(:tls, _explicit?), do: [:tls]
  def discovery_transports(transport, true), do: [transport]
  def discovery_transports(_transport, false), do: [:udp, :tcp]

  @spec source_port(keyword(), transport(), routing(), term(), integer(), term(), keyword()) ::
          {:ok, keyword()} | {:error, Error.t()}
  defp source_port(account, transport, routing, hop, port, advertised, tls) do
    case {Keyword.fetch(account, :tls_source_port), transport, routing, hop, advertised} do
      {:error, _, _, _, _} ->
        {:ok, tls}

      {{:ok, :advertised}, :tls, :direct, {_, _}, {_, ^port}} when port > 0 ->
        {:ok, Keyword.put(tls, :sipper_source_port, port)}

      _ ->
        {:error,
         Error.new(:invalid_option, :admit,
           summary: "TLS source port requires a fixed direct peer and matching advertised port"
         )}
    end
  end

  @spec validate_tls_profile(keyword(), transport(), :public | :internal) ::
          {:ok, keyword()} | {:error, Error.t()}
  defp validate_tls_profile(account, :tls, mode) do
    tls = Keyword.get(account, :tls, [])

    with true <- Keyword.keyword?(tls),
         true <- Enum.uniq_by(tls, &elem(&1, 0)) == tls,
         [] <- Keyword.keys(tls) -- [:trust, :client_identity, :allow_tls_1_2, :post_quantum],
         {:ok, policy} <- Policy.validate(tls),
         {:ok, trust} <- trust_options(Keyword.get(tls, :trust, :system), mode),
         {:ok, client} <- client_options(Keyword.fetch(tls, :client_identity)) do
      {:ok, [sipper_policy: policy] ++ trust ++ client}
    else
      :unavailable ->
        {:error, Error.new(:invalid_option, :admit, summary: "post-quantum TLS unavailable")}

      _invalid ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid TLS profile")}
    end
  end

  defp validate_tls_profile(account, _transport, _mode) do
    if Keyword.has_key?(account, :tls),
      do: {:error, Error.new(:invalid_option, :admit, summary: "TLS requires TLS transport")},
      else: {:ok, []}
  end

  @spec trust_options(term(), :public | :internal) :: {:ok, keyword()} | :error
  defp trust_options(:system, _mode) do
    case :public_key.cacerts_get() do
      [_ | _] = certs -> {:ok, [cacerts: certs]}
      _empty -> :error
    end
  catch
    _kind, _reason -> :error
  end

  defp trust_options({:cacertfile, path}, _mode) when is_binary(path) and path != "",
    do: {:ok, [cacertfile: path]}

  defp trust_options({:cacerts, [_ | _] = certs}, :internal), do: {:ok, [cacerts: certs]}
  defp trust_options(_invalid, _mode), do: :error

  @spec client_options(:error | {:ok, term()}) :: {:ok, keyword()} | :error
  defp client_options(:error), do: {:ok, []}

  defp client_options({:ok, {:pem_files, cert, key}})
       when is_binary(cert) and cert != "" and is_binary(key) and key != "",
       do: {:ok, [certfile: cert, keyfile: key]}

  defp client_options(_invalid), do: :error

  @spec validate_routing(keyword()) :: {:ok, routing()} | {:error, Error.t()}
  defp validate_routing(account) do
    case Keyword.get(account, :routing, :direct) do
      routing when routing in [:direct, :rfc3263] -> {:ok, routing}
      _other -> {:error, Error.new(:invalid_option, :admit, summary: "unknown routing")}
    end
  end

  @doc false
  @spec fixed_socket_allowed?(boolean(), integer()) :: boolean()
  def fixed_socket_allowed?(false, _port), do: false
  def fixed_socket_allowed?(true, port), do: port >= 1 and port <= 65_535

  @spec validate_next_hop(keyword()) ::
          {:ok, {:inet.ip_address(), :inet.port_number()} | nil} | {:error, Error.t()}
  defp validate_next_hop(account) do
    case Keyword.get(account, :next_hop) do
      nil ->
        {:ok, nil}

      {ip, port} when is_integer(port) ->
        if fixed_socket_allowed?(:inet.is_ip_address(ip), port) do
          {:ok, {ip, port}}
        else
          {:error, Error.new(:invalid_option, :admit, summary: "invalid next_hop")}
        end

      _other ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid next_hop")}
    end
  end

  @spec validate_public_options(keyword(), :public | :internal) ::
          :ok | {:error, Error.t()}
  defp validate_public_options(_account, :internal), do: :ok

  defp validate_public_options(options, :public) do
    if Keyword.keyword?(options) and Enum.uniq_by(options, &elem(&1, 0)) == options and
         not Enum.any?([:t1, :t2, :t4], &Keyword.has_key?(options, &1)) do
      :ok
    else
      {:error, Error.new(:invalid_option, :admit, summary: "invalid or duplicate public option")}
    end
  end

  @spec validate_credentials(keyword()) :: {:ok, [Credential.t()]} | {:error, Error.t()}
  defp validate_credentials(account) do
    credentials = Keyword.get(account, :credentials, [])

    valid? =
      match?(list when is_list(list) and length(list) <= 16, credentials) and
        Enum.all?(credentials, &Credential.valid?/1)

    keys =
      if valid? do
        Enum.map(credentials, &{&1.scope, service_key(&1.service), &1.realm})
      else
        []
      end

    if valid? and length(keys) == length(Enum.uniq(keys)) do
      {:ok, credentials}
    else
      {:error, Error.new(:invalid_option, :admit, summary: "invalid managed credentials")}
    end
  end

  @spec validate_outbound_proxy(keyword()) :: {:ok, URI.t() | nil} | {:error, Error.t()}
  defp validate_outbound_proxy(account) do
    case Keyword.get(account, :outbound_proxy) do
      nil ->
        {:ok, nil}

      value ->
        with true <- is_binary(value) and Address.raw_route?(value),
             %URI{password: nil, headers: []} = uri <- URI.parse(value),
             true <- valid_service_host?(Credential.strict_host?(uri.host), uri.user) do
          {:ok, uri}
        else
          _other ->
            {:error, Error.new(:invalid_option, :admit, summary: "invalid outbound_proxy")}
        end
    end
  end

  @doc false
  @spec route_compatible?(routing(), boolean()) :: boolean()
  def route_compatible?(:rfc3263, true), do: false
  def route_compatible?(_routing, _fixed?), do: true

  @spec validate_discovery(keyword(), routing(), {:inet.ip_address(), :inet.port_number()} | nil) ::
          :ok | {:error, Error.t()}
  defp validate_discovery(account, routing, next_hop) do
    private = [:resolver, :draw, :nameservers, :supported]

    if route_compatible?(routing, next_hop != nil) and
         not Enum.any?(private, &Keyword.has_key?(account, &1)) do
      :ok
    else
      {:error, Error.new(:invalid_option, :admit)}
    end
  end

  @spec start_endpoints(map()) ::
          {:ok, endpoints()} | {:error, Error.t()}
  defp start_endpoints(config) do
    keys = config.transports ++ extra_edges(config.outbound, config.transport)

    Enum.reduce_while(keys, {:ok, %{}}, fn key, {:ok, acc} ->
      case open_endpoint(config, key) do
        {:ok, endpoint} ->
          {:cont, {:ok, Map.put(acc, key, endpoint)}}

        {:error, %Error{} = error} ->
          # A failed bind returns normally to the caller. Release earlier listeners explicitly.
          deadline = System.monotonic_time(:millisecond) + 1_000
          Enum.each(Map.values(acc), &stop_endpoint(&1, deadline, nil))
          {:halt, {:error, error}}
      end
    end)
  end

  # RFC 5626 §2.1. Coincident next hops still require distinct associations.
  @spec extra_edges(term(), transport()) :: [{:edge, pos_integer()}]
  defp extra_edges(nil, _), do: []

  defp extra_edges(policy, transport) do
    if validate_outbound(policy) == :ok do
      edges = if transport == :udp, do: policy[:flows], else: tl(policy[:flows])
      for {id, _} <- edges, Outbound.valid_reg_id?(id), uniq: true, do: {:edge, id}
    else
      []
    end
  end

  @spec open_endpoint(map(), transport() | {:edge, pos_integer()}) ::
          {:ok, pid()} | {:error, Error.t()}
  defp open_endpoint(config, {:edge, _}) do
    config
    |> put_in([:bind, :port], 0)
    |> Map.put(:tls_listen, nil)
    |> start_endpoint(config.transport)
  end

  defp open_endpoint(config, transport), do: start_endpoint(config, transport)

  @spec start_endpoint(map(), transport()) ::
          {:ok, pid()} | {:error, Error.t()}
  defp start_endpoint(config, transport) do
    endpoint_opts =
      [
        transport: transport,
        ip: config.bind.ip,
        port: config.bind.port,
        t1: config.t1,
        t2: config.t2,
        t4: config.t4
      ] ++
        (config |> Map.take([:tls, :tls_reference, :tls_listen]) |> Map.to_list()) ++
        [
          handler: {:managed, self()},
          refer_channel: config.bind.refer_channel,
          dialog_resolver: config.resolver,
          advertised: config.bind.advertised,
          tls_pool_id: config.tls_pool_id
        ]

    case Endpoint.start_link(endpoint_opts) do
      {:ok, endpoint} -> {:ok, endpoint}
      {:error, _reason} -> {:error, Error.new(:unreachable_bind, :admit)}
    end
  end

  @doc false
  @spec transfer(Call.t(), Sipper.Dialog.t(), binary() | nil, pid(), binary()) ::
          {:ok, Sipper.Transfer.t()} | {:error, Error.t()}
  def transfer(call, dialog, local, endpoint, target) do
    GenServer.call(call.account, {:transfer, call, dialog, local, endpoint, target}, 4000)
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, :refer)}
  end

  @spec reserve_transfer(t(), map(), Sipper.TransferRoute.t()) ::
          {:reply, {:ok, Sipper.Transfer.t()}, t()}
  defp reserve_transfer(state, call, plan) do
    ref = make_ref()
    handle = %Sipper.Transfer{ref: ref, account: self(), incarnation: state.incarnation}
    gate = :atomics.new(1, [])
    channel = make_ref()
    monitor = Process.monitor(call.owner, tag: {:transfer_owner, ref})

    entry = %{
      handle: handle,
      channel: channel,
      monitor: monitor,
      owner: call.owner,
      endpoint: plan.route.endpoint,
      endpoint_monitor: Process.monitor(plan.route.endpoint, tag: {:transfer_endpoint, ref}),
      call: call.call.ref,
      gate: gate
    }

    GenServer.cast(plan.route.endpoint, {:transfer, handle, channel, call.owner, gate, plan})
    {:reply, {:ok, handle}, put_in(state.transfers[ref], entry)}
  end

  @spec accept_refer(t(), IncomingRefer.t(), term(), pid()) :: {:reply, term(), t()}
  defp accept_refer(state, inc, {:accept, [offer: offer]}, owner) when offer != :delayed do
    with {:ok, current} <- IncomingRefer.authorize(state, inc),
         true <- current.call == inc.call and map_size(state.transfers) < 128,
         {:ok, call, next} <-
           admit_call(
             current.target,
             [offer: offer, setup_timeout: 60_000],
             owner,
             state,
             inc.deadline
           ) do
      {:reply, {:ok, call}, IncomingRefer.accept(next, current, call, owner)}
    else
      {:error, error} -> {:reply, {:error, error}, state}
      _ -> {:reply, {:error, Error.new(:refer_denied, :refer)}, IncomingRefer.decline(state, inc)}
    end
  end

  defp accept_refer(state, _, {:accept, []}, _),
    do: {:reply, {:error, Error.new(:missing_offer, :refer)}, state}

  defp accept_refer(state, _, _, _),
    do: {:reply, {:error, Error.new(:invalid_option, :refer)}, state}

  @spec drop_transfer(t(), reference()) :: t()
  defp drop_transfer(state, ref) do
    case Map.pop(state.transfers, ref) do
      {nil, _} ->
        state

      {entry, remaining} ->
        if entry.monitor, do: Process.demonitor(entry.monitor, [:flush])
        Process.demonitor(entry.endpoint_monitor, [:flush])
        :atomics.put(entry.gate, 1, 1)
        %{state | transfers: remaining}
    end
  end

  @typep listener_peer :: Sipper.Invitation.peer() | [Sipper.trunk_option()]
  @spec listener_binding(t(), listener_peer()) :: {listener_peer(), Sipper.Trunk.lease()} | :error
  defp listener_binding(%{transport: :udp}, peer), do: {peer, nil}

  defp listener_binding(%{transport: :tls} = state, opts) when is_list(opts) do
    with true <- Keyword.keyword?(opts),
         [%Binding{ref: ref} = binding] <- Keyword.get_values(opts, :binding),
         %{binding: ^binding, phase: :active, ingress: table, stop_ref: stop}
         when is_reference(table) <- state.bindings[ref] do
      {Keyword.delete(opts, :binding), {table, stop}}
    else
      _ -> :error
    end
  end

  defp listener_binding(_, _), do: :error

  @impl true
  @spec handle_call(term(), GenServer.from(), t()) ::
          {:reply, term(), t()} | {:noreply, t()}
  def handle_call({:listen, _, _, _}, {caller, _}, state) when caller != state.admin,
    do: {:reply, {:error, Error.new(:not_owner, :admit)}, state}

  def handle_call({:listen, dispatcher, peer, opts}, from, state) do
    listener = listener_binding(state, peer)

    cond do
      state.closing != false ->
        {:reply, {:error, Error.new(:closing, :admit)}, state}

      state.bind.trunk_channel != nil ->
        {:reply, {:error, Error.new(:busy, :admit)}, state}

      listener == :error or state.routing != :direct or state.outbound != nil ->
        {:reply, {:error, Error.new(:unsupported, :admit)}, state}

      true ->
        {peer, lease} = listener
        channel = :atomics.new(1, [])

        # Keep the account responsive to close while the endpoint is busy.
        request =
          :gen_server.send_request(
            state.endpoint,
            {:listen, dispatcher, peer, opts, channel, lease}
          )

        bind = %{state.bind | trunk_channel: channel, listener_request: {request, from}}
        {:noreply, %{state | bind: bind}}
    end
  end

  def handle_call(
        {:options, _uri, _opts, _owner, correlation, _deadline},
        _from,
        %{closing: %{}} = state
      ) do
    {:reply, {:error, Error.new(:closing, :admit, correlation: correlation)}, state}
  end

  def handle_call({:options, uri, opts, owner, correlation, deadline}, _from, state) do
    admission = admit_options(uri, opts, owner, state, correlation, deadline)
    Enum.each(probe_work(admission), &send(self(), &1))

    case admission do
      {:ok, probe, state} -> {:reply, {:ok, probe}, state}
      {:error, %Error{} = error, state} -> {:reply, {:error, error}, state}
    end
  end

  def handle_call({:refer_decision, handle, decision}, {caller, _}, state) do
    case state.bind.incoming[handle.ref] do
      %{handle: ^handle} when caller != state.bind.refer_owner ->
        {:reply, {:error, Error.new(:not_owner, :refer)}, state}

      %{handle: ^handle} = inc when decision == :decline ->
        {:reply, :ok, IncomingRefer.decline(state, inc)}

      %{handle: ^handle} = inc ->
        accept_refer(state, inc, decision, caller)

      _ ->
        {:reply, {:error, Error.new(:stale_handle, :refer)}, state}
    end
  end

  def handle_call({:transfer, call, dialog, local, endpoint, target}, {flow, _}, state) do
    with false <- state.closing != false,
         %{flow: ^flow, call: ^call, ending_delivered?: false, first_cause: nil} = record <-
           state.calls[call.ref],
         false <- Enum.any?(state.transfers, fn {_, t} -> t.call == call.ref end),
         true <- Process.alive?(record.owner) and map_size(state.transfers) < 128,
         {:ok, plan} <- Sipper.TransferRoute.select(state, dialog, local, endpoint, target) do
      reserve_transfer(state, record, plan)
    else
      {:error, kind} -> {:reply, {:error, Error.new(kind, :refer)}, state}
      _ -> {:reply, {:error, Error.new(:refer_denied, :refer)}, state}
    end
  end

  def handle_call({:stop_call, %Call{} = call, cause}, {caller, _}, state)
      when cause in [:local, :media_failed] do
    case state.calls[call.ref] do
      %{ended_delivered?: false} = record ->
        case Call.authorize(record.call, call, caller, record.owner) do
          :ok -> admit_stop(state, record, cause)
          reason -> {:reply, {:error, Error.new(reason, :bye)}, state}
        end

      _ ->
        {:reply, {:error, Error.new(:stale_handle, :bye)}, state}
    end
  end

  def handle_call({:submit_call, {a, _} = submission, uri, opts, deadline}, {owner, _}, state) do
    result =
      cond do
        not Attempt.owned_by?(a, self(), owner) -> {:error, Error.new(:not_owner, :admit)}
        expired?(deadline) or not Attempt.queued?(a) -> {:error, Error.new(:withdrawn, :admit)}
        state.closing != false -> {:error, Error.new(:closing, :admit)}
        true -> admit_call(uri, opts, owner, state, nil, submission)
      end

    case result do
      {:ok, call, next} -> {:reply, {:ok, call}, next}
      {:error, error} -> {:reply, {:error, error}, state}
    end
  end

  def handle_call({:register, opts, ref, deadline}, {owner, _}, state) do
    result =
      cond do
        state.closing != false -> {:error, Error.new(:closing, :admit)}
        expired?(deadline) -> {:error, Error.new(:admission_unknown, :admit)}
        true -> admit_binding(opts, owner, ref, state)
      end

    case result do
      {:ok, binding, state} -> {:reply, {:ok, binding}, state}
      {:error, %Error{} = error} -> {:reply, {:error, %{error | correlation: ref}}, state}
    end
  end

  def handle_call({:binding, binding, stage}, {owner, _}, state) do
    case state.bindings[binding.ref] do
      %{binding: ^binding, owner: ^owner} = record -> binding_intent(state, record, stage)
      %{binding: ^binding} -> {:reply, {:error, Error.new(:not_owner, stage)}, state}
      _ -> {:reply, {:error, Error.new(:stale_handle, stage)}, state}
    end
  end

  def handle_call({:close, _deadline}, {caller, _}, %{admin: admin} = state)
      when caller != admin do
    {:reply, {:error, Error.new(:not_owner, :drain)}, state}
  end

  def handle_call({:close, _deadline}, _from, %{closing: %{}} = state) do
    {:reply, {:error, Error.new(:closing, :drain)}, state}
  end

  def handle_call({:close, deadline}, from, state) do
    state = begin_trunk_drain(state)
    state = IncomingRefer.decline_all(state)
    Process.send_after(self(), :check_drain, deadline, abs: true)

    state = %{
      state
      | closing: %{from: from, deadline: deadline, failed: state.bind.retired_failures}
    }

    state =
      Enum.reduce(state.calls, state, fn
        {_, %{ending_delivered?: true}}, acc ->
          acc

        {ref, record}, acc ->
          :ok = :atomics.put(record.stop_ref, 1, 1)
          send(record.flow, :account_close)
          relay_call_event(acc, ref, {:ending, :closing})
      end)

    state =
      Enum.reduce(state.pending, state, fn {key, pending}, acc ->
        emit(pending, {:error, Error.new(:closing, :options)})
        drop_pending(acc, key)
      end)

    state =
      Enum.reduce(state.transfers, state, fn {ref, entry}, acc ->
        send(
          entry.owner,
          {:sipper_transfer, entry.handle, Sipper.Subscription.failure(:closing, :drain)}
        )

        if entry.monitor, do: Process.demonitor(entry.monitor, [:flush])
        :atomics.put(entry.gate, 1, 1)
        GenServer.cast(entry.endpoint, {:drain_transfer, entry.handle, entry.channel})
        put_in(acc.transfers[ref].monitor, nil)
      end)

    state =
      Enum.reduce(state.bindings, state, fn {_, record}, acc -> begin_removal(acc, record) end)

    send(self(), :check_drain)
    {:noreply, state}
  end

  @doc false
  @spec secure_refusal?(boolean(), boolean()) :: boolean()
  def secure_refusal?(true, true), do: false
  def secure_refusal?(true, false), do: true
  def secure_refusal?(false, _secure_transport?), do: false

  @doc false
  @spec proxy_refusal?(boolean(), boolean()) :: boolean()
  def proxy_refusal?(true, true), do: false
  def proxy_refusal?(true, false), do: true
  def proxy_refusal?(false, _secure_transport?), do: false

  @spec admission_open?(integer(), integer()) :: boolean()
  def admission_open?(now, deadline) when is_integer(now) and is_integer(deadline),
    do: now < deadline

  @spec expired?(integer()) :: boolean()
  defp expired?(deadline),
    do: not admission_open?(System.monotonic_time(:millisecond), deadline)

  @spec probe_options(keyword(), reference()) :: {:ok, keyword()} | {:error, Error.t()}
  defp probe_options(opts, correlation) when is_list(opts) do
    if Keyword.keyword?(opts) and Keyword.keys(opts) -- [:auth, :timeout_ms] == [] do
      checked_probe_options(opts, correlation)
    else
      {:error, Error.new(:invalid_option, :admit, correlation: correlation)}
    end
  end

  defp probe_options(_opts, correlation),
    do: {:error, Error.new(:invalid_option, :admit, correlation: correlation)}

  @spec checked_probe_options(keyword(), reference()) :: {:ok, keyword()} | {:error, Error.t()}
  defp checked_probe_options(opts, correlation) do
    auth = Keyword.get(opts, :auth, :account)
    timeout = Keyword.get(opts, :timeout_ms, 65_000)

    cond do
      auth not in [:account, :none] ->
        {:error, Error.new(:invalid_option, :admit, correlation: correlation)}

      not is_integer(timeout) or timeout < 1 or timeout > 120_000 ->
        {:error, Error.new(:invalid_option, :admit, correlation: correlation)}

      true ->
        {:ok, [auth: auth, timeout_ms: timeout]}
    end
  end

  @spec prepare_options(binary(), keyword(), t(), reference()) ::
          {:ok, {:direct, [map()]} | {:resolve, binary()}} | {:error, Error.t()}
  defp prepare_options(uri, opts, state, correlation) when is_binary(uri) do
    case Address.raw_route?(uri) && URI.parse(uri) do
      %URI{} = parsed -> validate_parsed_options(parsed, uri, opts, state, correlation)
      _ -> {:error, Error.new(:invalid_target, :admit, correlation: correlation)}
    end
  end

  defp prepare_options(_uri, _opts, _state, correlation),
    do: {:error, Error.new(:invalid_target, :admit, correlation: correlation)}

  @spec validate_parsed_options(URI.t(), binary(), keyword(), t(), reference()) ::
          {:ok, {:direct, [map()]} | {:resolve, binary()}} | {:error, Error.t()}
  defp validate_parsed_options(parsed, uri, opts, state, correlation) do
    with :ok <- validate_probe_service(parsed, state),
         :ok <- validate_probe_service(state.outbound_proxy, state) do
      validated_routing(parsed, uri, opts, state, correlation)
    else
      {:error, error} -> {:error, put_correlation(error, correlation)}
    end
  end

  # RFC 3261 §19.1.4. Compare unreserved escapes for policy and
  # discovery while retaining the original Request-URI for the wire.
  @spec validate_probe_service(URI.t() | nil, t()) :: :ok | {:error, Error.t()}
  defp validate_probe_service(nil, _), do: :ok

  defp validate_probe_service(service, state) do
    policy = URI.policy_parameters(service)

    if SecureRoute.request_parameters?(policy),
      do: validate_route_service(policy, state),
      else: {:error, Error.new(:invalid_target, :admit)}
  end

  # Both transport parameters constrain the selected next hop. The
  # logical target and credential services keep their original spelling.
  @doc false
  @spec route_transport(binary() | nil, binary() | nil) :: binary() | nil | :conflict
  def route_transport(target, nil), do: target
  def route_transport(nil, proxy), do: proxy
  def route_transport(same, same), do: same
  def route_transport(_, _), do: :conflict

  @spec discovery_target(URI.t(), URI.t() | nil) ::
          {:ok, {:resolve, binary()}} | {:error, Error.t()}
  defp discovery_target(target, proxy) do
    selected =
      discovery_service(target.raw, proxy && proxy.raw) |> URI.parse() |> URI.policy_parameters()

    constraint = uri_param(URI.policy_parameters(target), "transport")
    configured = uri_param(selected, "transport")

    case route_transport(constraint, configured) do
      :conflict ->
        {:error, Error.new(:invalid_option, :admit)}

      ^configured ->
        {:ok, {:resolve, URI.to_string(selected)}}

      inherited ->
        service = %{selected | params: [{"transport", inherited} | selected.params]}
        {:ok, {:resolve, URI.to_string(service)}}
    end
  end

  @spec validated_routing(URI.t(), binary(), keyword(), t(), reference()) ::
          {:ok, {:direct, [map()]} | {:resolve, binary()}} | {:error, Error.t()}
  defp validated_routing(parsed, uri, opts, state, correlation) do
    cond do
      parsed.scheme not in ["sip", "sips"] ->
        {:error, Error.new(:invalid_target, :admit, correlation: correlation)}

      not valid_service_host?(Credential.strict_host?(parsed.host), parsed.user) ->
        {:error, Error.new(:invalid_target, :admit, correlation: correlation)}

      parsed.password != nil or parsed.headers != [] ->
        {:error, Error.new(:invalid_target, :admit, correlation: correlation)}

      secure_refusal?(parsed.scheme == "sips", state.transport == :tls) ->
        {:error, Error.new(:secure_route_required, :admit, correlation: correlation)}

      state.routing == :direct ->
        with {:ok, candidates} <- direct_candidates(uri, opts, state) do
          {:ok, {:direct, candidates}}
        end

      true ->
        with {:ok, :resolve} <- admit_service(state.outbound_proxy || parsed, state, correlation),
             do: discovery_target(parsed, state.outbound_proxy)
    end
  end

  # RFC 3263 §4.1. Reject a known impossible hop before scheduling DNS.
  # A numeric logical target behind a proxy is not the selected hop.
  @spec admit_service(URI.t(), t(), reference()) :: {:ok, :resolve} | {:error, Error.t()}
  defp admit_service(service, state, correlation) do
    ip = URI.ip(service)

    cond do
      proxy_refusal?(service.scheme == "sips", state.transport == :tls) ->
        {:error, Error.new(:secure_route_required, :admit, correlation: correlation)}

      ip != nil and not bind_allows?(state.bind.ip, ip) ->
        {:error, Error.new(:unreachable_bind, :admit, correlation: correlation)}

      true ->
        {:ok, :resolve}
    end
  end

  # RFC 3261 §19.1.1. An omitted user is legal, an explicit empty one is not.
  @doc false
  @spec valid_service_host?(boolean(), binary() | nil) :: boolean()
  def valid_service_host?(_, ""), do: false
  def valid_service_host?(valid, _), do: valid

  # RFC 5630 §§3.1.4 and 5.1.1. Explicit TCP on SIPS still requires TLS.
  # Select the secure policy error before checking ordinary URI overrides.
  @doc false
  @spec sips_transport_allowed?(transport(), boolean()) :: boolean()
  def sips_transport_allowed?(_transport, true), do: false
  def sips_transport_allowed?(transport, false), do: Identity.secure_route?(true, transport)

  @spec transport_override_error(URI.t(), t()) :: Error.t() | nil
  defp transport_override_error(parsed, state) do
    case uri_param(parsed, "transport") do
      nil ->
        nil

      "tls" ->
        Error.new(:invalid_target, :admit, summary: "transport=tls is not a URI parameter")

      value when parsed.scheme == "sips" and value in ["tcp", "udp"] ->
        if sips_transport_allowed?(state.transport, value == "udp") do
          nil
        else
          Error.new(:secure_route_required, :admit)
        end

      value when value in ["udp", "tcp"] ->
        if String.to_existing_atom(value) in state.supported do
          nil
        else
          Error.new(:invalid_option, :admit, summary: "transport conflicts with the account")
        end

      _other ->
        Error.new(:invalid_option, :admit, summary: "unknown transport parameter")
    end
  end

  @spec uri_param(URI.t(), binary()) :: binary() | nil
  defp uri_param(%URI{params: params}, name) do
    Enum.find_value(params, fn {key, value} ->
      if String.downcase(key) == name, do: String.downcase(value || "")
    end)
  end

  @doc false
  @spec probe_work({:ok, Probe.t(), t()} | {:error, Error.t(), t()}) :: [
          {:start_probe, reference()}
        ]
  def probe_work({:error, _, _}), do: []
  def probe_work({:ok, probe, _}), do: [{:start_probe, Probe.correlation(probe)}]

  @spec admit_options(binary(), keyword(), pid(), t(), reference(), integer()) ::
          {:ok, Probe.t(), t()} | {:error, Error.t(), t()}
  defp admit_options(uri, opts, owner, state, correlation, deadline) do
    cond do
      map_size(state.pending) >= state.max_probes ->
        {:error, Error.new(:limit, :admit, correlation: correlation), state}

      expired?(deadline) ->
        {:error, Error.new(:admission_unknown, :admit, correlation: correlation), state}

      true ->
        do_admit_options(uri, opts, owner, state, correlation)
    end
  end

  @spec do_admit_options(binary(), keyword(), pid(), t(), reference()) ::
          {:ok, Probe.t(), t()} | {:error, Error.t(), t()}
  defp do_admit_options(uri, opts, owner, state, correlation) do
    with {:ok, opts} <- probe_options(opts, correlation),
         {:ok, opts} <- bind_reference(uri, opts, state),
         {:ok, prepared} <- prepare_options(uri, opts, state, correlation) do
      case prepared do
        {:direct, candidates} ->
          admit_direct(uri, candidates, owner, opts, state, correlation)

        {:resolve, service} ->
          admit_resolving(uri, service, owner, opts, state, correlation)
      end
    else
      {:error, %Error{} = error} ->
        {:error, put_correlation(error, correlation), state}
    end
  end

  @spec bind_reference(binary(), keyword(), t()) :: {:ok, keyword()} | {:error, Error.t()}
  defp bind_reference(uri, opts, %{transport: :tls} = state) when is_binary(uri) do
    proxy = state.outbound_proxy && URI.to_string(state.outbound_proxy)
    service = Identity.reference_service(uri, proxy)

    with %URI{} = route <- URI.parse(service),
         {:ok, name} when is_binary(name) <- Credential.normalize_host(route.host) do
      {:ok, Keyword.put(opts, :tls_reference, name)}
    else
      nil -> {:error, Error.new(:invalid_target, :admit)}
      _other -> {:error, Error.new(:secure_route_required, :admit)}
    end
  end

  defp bind_reference(_uri, opts, _state), do: {:ok, opts}

  @spec admit_direct(binary(), [map()], pid(), keyword(), t(), reference()) ::
          {:ok, Probe.t(), t()} | {:error, Error.t(), t()}
  defp admit_direct(uri, candidates, owner, opts, state, correlation) do
    probe = Probe.new(self(), state.incarnation, correlation)

    pending = %{
      probe: probe,
      correlation: correlation,
      owner: owner,
      uri: uri,
      opts: opts,
      carry: [],
      candidates: candidates,
      tried: [],
      seen_response?: false,
      had_credentials: opts[:auth] != :none and state.credentials != [],
      deadline: System.monotonic_time(:millisecond) + timeout_ms(opts),
      ordinal: 1,
      phase: :sending
    }

    state = install_pending(state, correlation, pending)
    {:ok, probe, state}
  end

  @spec admit_resolving(binary(), binary(), pid(), keyword(), t(), reference()) ::
          {:ok, Probe.t(), t()} | {:error, Error.t(), t()}
  defp admit_resolving(uri, service, owner, opts, state, correlation) do
    probe = Probe.new(self(), state.incarnation, correlation)

    pending = %{
      probe: probe,
      correlation: correlation,
      owner: owner,
      uri: uri,
      opts: opts,
      carry: [],
      candidates: [],
      tried: [],
      seen_response?: false,
      had_credentials: state.credentials != [],
      deadline: System.monotonic_time(:millisecond) + timeout_ms(opts),
      ordinal: 1,
      service: service,
      phase: :resolving
    }

    {:ok, probe, install_pending(state, correlation, pending)}
  end

  @spec start_resolver(t(), reference(), map()) :: t()
  defp start_resolver(state, correlation, pending) do
    account = self()

    {:ok, task} =
      Task.start(fn ->
        send(
          account,
          {:probe_resolved, correlation,
           discovery_candidates(pending.service, state, pending.deadline)}
        )
      end)

    update_pending(
      state,
      correlation,
      Map.merge(pending, %{task_pid: task, task_monitor: Process.monitor(task)})
    )
  end

  @doc false
  @spec discovery_service(binary(), binary() | nil) :: binary()
  def discovery_service(target, nil), do: target
  def discovery_service(_target, proxy), do: proxy

  # RFC 3263 §§4.1–4.2. Select the secure DNS service without changing
  # the Request-URI, the account proxy or the identity used for TLS.
  @doc false
  @spec discovery_scheme(binary(), [transport()]) :: binary()
  def discovery_scheme(_, [:tls]), do: "sips"
  def discovery_scheme(scheme, _), do: scheme

  @spec timeout_ms(keyword()) :: pos_integer()
  defp timeout_ms(opts) when is_list(opts), do: Keyword.get(opts, :timeout_ms, 65_000)

  @spec install_pending(t(), term(), map()) :: t()
  defp install_pending(state, key, pending) do
    monitor = Process.monitor(pending.owner)

    timer =
      Process.send_after(
        self(),
        {:probe_deadline, pending.correlation},
        max(pending.deadline - System.monotonic_time(:millisecond), 0)
      )

    pending = Map.merge(pending, %{monitor: monitor, timer: timer})

    %{
      state
      | pending: Map.put(state.pending, key, pending),
        monitors: Map.put(state.monitors, monitor, pending.correlation)
    }
  end

  @spec put_correlation(Error.t(), reference()) :: Error.t()
  defp put_correlation(%Error{} = error, correlation), do: %{error | correlation: correlation}

  @impl true
  @spec handle_info(term(), t()) :: {:noreply, t()} | {:stop, :normal, t()}
  def handle_info(
        {:DOWN, request, :process, _, _} = message,
        %{bind: %{listener_request: {request, from}}} = state
      ) do
    {:error, _} = :gen_server.check_response(message, request)
    reject_listener(state, from, {:error, Error.new(:admission_unknown, :admit)})
  end

  def handle_info({:withdraw_attempt, %Attempt{} = a}, state) do
    case state.calls[Attempt.correlation(a)] do
      %{attempt: ^a, ended_delivered?: false} = record ->
        {:reply, _, next} = admit_stop(state, record, :local)
        {:noreply, next}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info(
        {:trunk_event, channel, owner, event},
        %{bind: %{trunk_channel: channel}} = state
      )
      when is_reference(channel) do
    send(owner, event)
    state = track_invitation(state, owner, event)
    if state.closing, do: send(self(), :check_drain)
    {:noreply, state}
  end

  def handle_info(
        {:trunk_replay, channel, owner, {:sipper_invitation, i, _} = event},
        %{bind: %{trunk_channel: channel}} = state
      )
      when is_reference(channel) do
    send(owner, event)
    {:noreply, put_in(state.bind.invitations[Invitation.correlation(i)], :replay)}
  end

  def handle_info({:trunk_retired, channel, ref}, %{bind: %{trunk_channel: channel}} = state)
      when is_reference(channel) do
    if state.closing, do: send(self(), :check_drain)
    {:noreply, update_in(state.bind.invitations, &Map.delete(&1, ref))}
  end

  def handle_info(
        {:trunk_drained, channel},
        %{bind: %{trunk_channel: channel, trunk_wait: true}} = state
      ) do
    send(self(), :check_drain)
    {:noreply, put_in(state.bind.trunk_wait, false)}
  end

  def handle_info({:timeout, timer, {:binding_cutoff, ref}}, state) do
    case state.bindings[ref] do
      %{timer: ^timer} = record ->
        force_binding(record)
        {:noreply, release_binding(state, record, true)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:binding_event, channel, %Binding{} = binding, event}, state) do
    case state.bindings[binding.ref] do
      %{binding: ^binding, channel: ^channel} = record ->
        {:noreply, relay_binding(state, record, event)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:call_suppression, ref, flow, candidate, seconds}, state)
      when is_integer(seconds) and seconds > 0 do
    case state.calls[ref] do
      %{flow: ^flow} -> {:noreply, suppress_failed(state, %{tried: [candidate]}, seconds)}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:call_retried, ref, flow}, state) do
    case state.calls[ref] do
      %{flow: ^flow} -> {:noreply, put_in(state.calls[ref].retried?, true)}
      _ -> {:noreply, state}
    end
  end

  # Serialize eligibility with Retry-After updates from other operations.
  def handle_info({:call_routes, ref, flow, token, routes}, state) do
    case state.calls[ref] do
      %{flow: ^flow, ending_delivered?: false} when state.closing == false ->
        send(
          flow,
          {:resolved_call, token, available_routes(routes, state, state.calls[ref].tls_reference)}
        )

      %{flow: ^flow} ->
        send(flow, {:resolved_call, token, {:stopped, :closing}})

      _ ->
        :ok
    end

    {:noreply, state}
  end

  def handle_info({:start_probe, correlation}, state) do
    case Map.get(state.pending, correlation) do
      %{phase: :resolving} = pending when not is_map_key(pending, :task_pid) ->
        {:noreply, start_resolver(state, correlation, pending)}

      %{phase: :sending} = pending ->
        {:noreply, continue_resolved(state, correlation, pending, {:ok, pending.candidates})}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:probe_resolved, correlation, result}, state) do
    case find_pending(state, correlation) do
      {:ok, key, pending} ->
        {:noreply, continue_resolved(state, key, pending, result)}

      :error ->
        {:noreply, state}
    end
  end

  def handle_info({:probe_deadline, correlation}, state) do
    case find_pending(state, correlation) do
      {:ok, key, pending} ->
        emit(pending, {:error, Error.new(:options_deadline, :options)})
        {:noreply, drop_pending(state, key)}

      :error ->
        {:noreply, state}
    end
  end

  def handle_info(
        {:committed_contact, channel, flow, id, local, target},
        %{bind: %{refer_channel: channel}} = state
      ) do
    {:noreply, IncomingRefer.commit(state, flow, id, local, target)}
  end

  def handle_info({:refer_dialog, ref, stop, dialog, local, endpoint, physical}, state) do
    case state.calls[ref] do
      %{stop_ref: ^stop} = record ->
        {:noreply,
         put_in(
           state.calls[ref],
           Map.put(record, :refer_dialog, {dialog, local, endpoint, physical})
         )}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:incoming_refer, channel, inc}, %{bind: %{refer_channel: channel}} = state),
    do: {:noreply, IncomingRefer.receive_request(state, inc)}

  def handle_info({:timeout, timer, {:refer_decision, ref}}, state) do
    case state.bind.incoming[ref] do
      %{timer: ^timer} = inc -> {:noreply, IncomingRefer.decline(state, inc)}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:DOWN, ref, :process, _, _}, %{bind: %{refer_monitor: ref}} = state)
      when is_reference(ref) do
    next = IncomingRefer.decline_all(state)
    {:noreply, %{next | bind: %{next.bind | refer_owner: nil, refer_monitor: nil}}}
  end

  def handle_info({{:transfer_endpoint, ref}, monitor, :process, _, _}, state) do
    case state.transfers[ref] do
      %{endpoint_monitor: ^monitor} = entry ->
        if entry.monitor,
          do:
            send(
              entry.owner,
              {:sipper_transfer, entry.handle, Sipper.Subscription.failure(:transport, :refer)}
            )

        send(self(), :check_drain)
        {:noreply, drop_transfer(state, ref)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:transfer_retired, ref, channel}, state) do
    case state.transfers[ref] do
      %{channel: ^channel, monitor: nil} ->
        send(self(), :check_drain)
        {:noreply, drop_transfer(state, ref)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:transfer_event, ref, channel, event}, %{closing: false} = state) do
    case state.transfers[ref] do
      %{channel: ^channel, monitor: monitor} = entry when is_reference(monitor) ->
        send(entry.owner, {:sipper_transfer, entry.handle, event})

        if match?({:ended, _}, event),
          do: {:noreply, drop_transfer(state, ref)},
          else: {:noreply, state}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({{:transfer_owner, ref}, monitor, :process, _, _}, state) do
    case state.transfers[ref] do
      %{monitor: ^monitor, target: _} = entry when is_reference(monitor) ->
        GenServer.cast(entry.endpoint, {:notify_status, entry.channel, 500})
        {:noreply, state}

      %{monitor: ^monitor} = entry when is_reference(monitor) ->
        :atomics.put(entry.gate, 1, 1)
        GenServer.cast(entry.endpoint, {:drain_transfer, entry.handle, entry.channel})
        {:noreply, put_in(state.transfers[ref].monitor, nil)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:sipper, ref, event}, state) do
    case Map.fetch(state.pending, ref) do
      :error ->
        {:noreply, state}

      {:ok, pending} ->
        if expired?(pending.deadline) do
          emit(pending, {:error, Error.new(:options_deadline, :options)})
          {:noreply, drop_pending(state, ref)}
        else
          handle_event(ref, pending, event, state)
        end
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

  def handle_info(
        {:DOWN, ref, :process, _pid, _reason},
        %{bind: %{observer_monitor: ref}} = state
      )
      when is_reference(ref) do
    {:noreply, %{state | bind: %{state.bind | observer: nil, observer_monitor: nil}}}
  end

  def handle_info({{:probe_endpoint, ref}, monitor, :process, pid, _}, state) do
    case state.pending[ref] do
      %{endpoint_monitor: ^monitor, endpoint: ^pid} ->
        handle_info({:sipper, ref, {:transport_error, :closed}}, state)

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:DOWN, monitor, :process, pid, reason}, state) do
    case Enum.find(state.pending, fn {_key, pending} -> pending[:task_monitor] == monitor end) do
      {key, pending} ->
        if pid == pending[:task_pid] do
          failure = {:error, Error.new(:dns_unavailable, :route)}
          {:noreply, continue_resolved(state, key, pending, failure)}
        else
          {:noreply, state}
        end

      nil ->
        down_flow(state, monitor, pid, reason)
    end
  end

  # Recovery is private. Never reissue or overwrite the owner's terminal event.
  def handle_info({:ack_recovered, ref, flow}, state) do
    case state.calls[ref] do
      %{flow: ^flow, cleanup: {:unconfirmed, %Error{stage: stage, kind: kind}}} ->
        recovered = Sipper.SecureRoute.recoverable?(stage, kind)
        {:noreply, put_in(state.calls[ref].ack_recovered?, recovered)}

      _ ->
        {:noreply, state}
    end
  end

  # A write diagnostic becomes an unresolved obligation only if the
  # worker exhausts the ACK window or loses the endpoint.
  def handle_info({:retrying_ack, ref, flow}, state) do
    if match?(%{flow: ^flow}, state.calls[ref]) and is_pid(state.bind.observer) do
      send(
        state.bind.observer,
        {:sipper_account, self(), {:cleanup_failed, ref, Error.new(:ack_failed, :ack)}}
      )
    end

    {:noreply, state}
  end

  def handle_info({:private_failure, ref, flow, stage, kind, status}, state)
      when stage in [:ack, :bye, :prack, :invite] and
             kind in [
               :ack_failed,
               :dns_unavailable,
               :no_route,
               :unreachable_bind,
               :tls_handshake,
               :tls_identity,
               :secure_route_required,
               :prack_failed,
               :answer_unavailable,
               :sip_final,
               :transport,
               :timer_f,
               :timer_b
             ] and
             (is_nil(status) or status in 300..699) do
    case state.calls[ref] do
      %{flow: ^flow} ->
        if state.bind.observer,
          do:
            send(
              state.bind.observer,
              {:sipper_account, self(),
               {:cleanup_failed, ref, Error.new(kind, stage, status: status)}}
            )

        {:noreply, put_in(state.calls[ref].private_failure, {:error, kind})}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:flow_event, ref, stop, event}, state) when is_reference(stop) do
    case state.calls[ref] do
      %{stop_ref: ^stop} -> {:noreply, relay_call_event(state, ref, event)}
      _ -> {:noreply, state}
    end
  end

  def handle_info(:check_drain, %{closing: %{deadline: deadline}} = state) do
    remaining = deadline - System.monotonic_time(:millisecond)

    refs =
      Map.keys(state.calls) ++
        Map.keys(state.bindings) ++ Map.keys(state.transfers) ++ Map.keys(state.bind.invitations)

    case drain_action(refs, remaining) do
      :done when state.bind.trunk_wait and remaining > 0 -> {:noreply, state}
      :wait -> {:noreply, state}
      :done -> finish_drain(state, [])
      {:expired, refs} -> finish_drain(state, refs)
    end
  end

  def handle_info(message, %{bind: %{listener_request: {request, from}}} = state) do
    case :gen_server.check_response(message, request) do
      {:reply, {:ok, _} = ok} ->
        GenServer.reply(from, ok)
        {:noreply, put_in(state.bind.listener_request, nil)}

      {:reply, {:error, _} = error} ->
        reject_listener(state, from, error)

      :no_reply ->
        {:noreply, state}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec reject_listener(t(), GenServer.from(), {:error, Error.t()}) :: {:noreply, t()}
  defp reject_listener(state, from, error) do
    GenServer.reply(from, error)
    if state.closing, do: send(self(), :check_drain)
    bind = %{state.bind | trunk_channel: nil, listener_request: nil, trunk_wait: false}
    {:noreply, %{state | bind: bind}}
  end

  # RFC 6026 §8.4. The flow retires only after Timer M and every
  # outstanding fork BYE. A visible end does not release its reference.
  @doc false
  @spec drain_action([reference()], integer()) :: :done | :wait | {:expired, [reference()]}
  def drain_action([], _remaining), do: :done
  def drain_action(_refs, remaining) when remaining > 0, do: :wait
  def drain_action(refs, _remaining), do: {:expired, refs}

  @spec begin_trunk_drain(t()) :: t()
  defp begin_trunk_drain(%{bind: %{trunk_channel: nil}} = state), do: state

  defp begin_trunk_drain(state) do
    channel = state.bind.trunk_channel
    :atomics.put(channel, 1, 1)
    send(state.endpoint, {:trunk_drain, channel})
    put_in(state.bind.trunk_wait, true)
  end

  @spec track_invitation(t(), pid(), Invitation.message()) :: t()
  defp track_invitation(state, _, {:sipper_invitation, i, {:ended, _, outcome}}) do
    ref = Invitation.correlation(i)
    state = update_in(state.bind.invitations, &Map.delete(&1, ref))

    if state.closing && outcome == :unconfirmed,
      do: update_in(state.closing.failed, &[ref | &1]),
      else: state
  end

  defp track_invitation(state, owner, {:sipper_invitation, i, {:ending, reason}}),
    do: put_in(state.bind.invitations[Invitation.correlation(i)], {owner, i, reason})

  defp track_invitation(state, owner, {_, i, _}),
    do: put_in(state.bind.invitations[Invitation.correlation(i)], {owner, i, nil})

  @spec force_invitation(tracked_invitation()) :: :ok
  defp force_invitation(:replay), do: :ok

  defp force_invitation({owner, i, reason}) do
    if is_nil(reason), do: send(owner, {:sipper_invitation, i, {:ending, :closing}})
    send(owner, {:sipper_invitation, i, {:ended, reason || :closing, :unconfirmed}})
    :ok
  end

  @spec finish_drain(t(), [reference()]) :: {:stop, :normal, t()}
  defp finish_drain(state, refs) do
    Enum.each(Map.values(state.bind.invitations), &force_invitation/1)

    if refs != [],
      do: Enum.each(Map.values(state.bind.stream_tables), &Endpoint.close_transports/1)

    Enum.each(state.calls, fn {_, record} -> Process.exit(record.flow, :kill) end)
    Enum.each(state.bindings, fn {_, record} -> force_binding(record) end)

    shutdown =
      Enum.map(state.endpoints, fn {_, endpoint} ->
        stop_endpoint(endpoint, state.closing.deadline, state.bind.stream_tables[endpoint])
      end)

    result =
      case refs ++ state.closing.failed do
        [] ->
          if state.bind.trunk_wait or :forced in shutdown,
            do: {:error, Error.new(:drain_incomplete, :drain)},
            else: :ok

        outstanding ->
          {:error, Error.new(:drain_incomplete, :drain, incomplete: outstanding)}
      end

    GenServer.reply(state.closing.from, result)
    {:stop, :normal, %{state | calls: %{}}}
  end

  @typep disposition :: Sipper.CallFlow.cleanup() | :recovered | nil

  @doc false
  @spec drain_cleanup(Sipper.CallFlow.cleanup() | nil, boolean()) :: disposition()
  def drain_cleanup({:unconfirmed, _}, true), do: :recovered
  def drain_cleanup(cleanup, _), do: cleanup

  @doc false
  @spec cleanup_complete?(disposition(), nil | {:error, atom()}) :: boolean()
  def cleanup_complete?(_, {:error, _}), do: false
  def cleanup_complete?({:failed, _}, _), do: false
  def cleanup_complete?({:unconfirmed, _}, _), do: false
  def cleanup_complete?(nil, _), do: false
  def cleanup_complete?(_, nil), do: true

  @doc false
  @spec retired_cleanly?(boolean(), disposition(), nil | {:error, atom()}) ::
          boolean()
  def retired_cleanly?(false, _, _), do: false
  def retired_cleanly?(true, cleanup, private), do: cleanup_complete?(cleanup, private)

  @doc false
  @spec retention_clean?(boolean(), boolean(), boolean()) :: boolean()
  def retention_clean?(true, complete, _), do: complete
  def retention_clean?(false, _, private_clean), do: private_clean

  @doc false
  @spec retain_failure(boolean(), reference(), [reference()]) :: [reference()]
  def retain_failure(true, _, previous), do: previous
  def retain_failure(false, ref, previous), do: [ref | previous]

  @spec retire_call(t(), reference(), map(), term()) :: t()
  defp retire_call(state, ref, record, reason) do
    Process.demonitor(record.owner_monitor, [:flush])
    state = %{state | monitors: Map.delete(state.monitors, record.owner_monitor)}

    state =
      if record.ended_delivered? and reason == :normal do
        state
      else
        Enum.each(state.bind.stream_tables, fn {endpoint, table} ->
          Endpoint.abort_flow_write(table, endpoint, record.flow)
        end)

        error = Error.new(:ua_down, :invite)
        relay_call_event(state, ref, {:ended, {:failed, error}, {:unconfirmed, error}})
      end

    cleanup = drain_cleanup(record.cleanup, record.ack_recovered?)
    complete = retired_cleanly?(reason == :normal, cleanup, record.private_failure)

    state =
      if state.closing do
        update_in(state.closing.failed, &retain_failure(complete, ref, &1))
      else
        # Preserve private failures and any unresolved retry sequence
        # after visible retirement. Direct calls retain their prior scope.
        update_in(state.bind.retired_failures, fn previous ->
          clean = retention_clean?(record.retried?, complete, is_nil(record.private_failure))
          retain_failure(clean, ref, previous) |> Enum.take(128)
        end)
      end

    if state.closing, do: send(self(), :check_drain)
    %{state | calls: Map.delete(state.calls, ref)}
  end

  # Account admission stays responsive while the worker is in an endpoint
  # call. Owner events and the first cause are ordered by this same process.
  @spec admit_stop(t(), map(), Sipper.CallCancellation.intent()) :: {:reply, :ok, t()}
  defp admit_stop(state, record, cause) do
    case Call.intent(record.first_cause, cause) do
      :keep ->
        {:reply, :ok, state}

      {:send, reason} ->
        :ok = :atomics.put(record.stop_ref, 1, 1)
        send(record.flow, {:stop_call, record.stop_ref, reason})
        {:reply, :ok, relay_call_event(state, record.call.ref, {:ending, reason})}
    end
  end

  @spec relay_call_event(t(), reference(), term()) :: t()
  defp relay_call_event(state, ref, event) do
    case Map.fetch(state.calls, ref) do
      :error ->
        state

      {:ok, record} ->
        {record, events} = call_events(record, event)

        Enum.each(events, fn payload ->
          send(record.owner, {:sipper_call, record.call, payload})
          IncomingRefer.report(state, record, payload)
        end)

        %{state | calls: Map.put(state.calls, ref, record)}
    end
  end

  @spec call_events(map(), term()) :: {map(), [term()]}
  defp call_events(record, {:ending, cause}) do
    if record.ending_delivered? do
      {record, []}
    else
      record = %{record | first_cause: record.first_cause || cause, ending_delivered?: true}
      {record, [{:ending, record.first_cause}]}
    end
  end

  defp call_events(record, {:ended, cause, cleanup}) do
    if record.ended_delivered? do
      {record, []}
    else
      first = record.first_cause || cause
      events = if record.ending_delivered?, do: [], else: [{:ending, first}]

      record = %{
        record
        | first_cause: first,
          ending_delivered?: true,
          ended_delivered?: true,
          cleanup: cleanup
      }

      {record, events ++ [{:ended, first, cleanup}]}
    end
  end

  defp call_events(%{ending_delivered?: true} = record, _event), do: {record, []}
  defp call_events(record, event), do: {record, [event]}

  @spec retire_monitored_call(t(), reference(), pid(), term()) :: t()
  defp retire_monitored_call(state, monitor, flow, reason) do
    case Enum.find(state.calls, fn {_, call} -> call.monitor == monitor and call.flow == flow end) do
      {ref, record} -> retire_call(state, ref, record, reason)
      nil -> retire_monitored_binding(state, monitor, flow)
    end
  end

  @spec retire_monitored_binding(t(), reference(), pid()) :: t()
  defp retire_monitored_binding(state, monitor, flow) do
    case Enum.find(state.bindings, fn {_, record} ->
           record.monitor == monitor and record.flow == flow
         end) do
      nil ->
        state

      {_ref, record} ->
        cause =
          if record.phase == :removing,
            do: {:removal_unconfirmed, Error.new(:ua_down, :remove)},
            else: {:failed, Error.new(:ua_down, :register)}

        unless record.expired,
          do: send(record.owner, {:sipper_registration, record.binding, {:ended, cause}})

        release_binding(state, record, true)
    end
  end

  @spec down_flow(t(), reference(), pid(), term()) :: {:noreply, t()}
  defp down_flow(state, monitor, flow, reason) do
    case Map.pop(state.monitors, monitor) do
      {nil, _monitors} ->
        {:noreply, retire_monitored_call(state, monitor, flow, reason)}

      {{:binding_owner, ref}, monitors} ->
        state = %{state | monitors: monitors}

        {:noreply, begin_removal(state, state.bindings[ref])}

      {{:call_owner, ref}, monitors} ->
        case Map.fetch(state.calls, ref) do
          {:ok, record} ->
            :ok = :atomics.put(record.stop_ref, 1, 1)
            send(record.flow, :owner_down)
            state = relay_call_event(state, ref, {:ending, :owner_down})
            {:noreply, %{state | monitors: monitors}}

          :error ->
            {:noreply, %{state | monitors: monitors}}
        end

      {correlation, monitors} ->
        state = %{state | monitors: monitors}

        case find_pending(state, correlation) do
          {:ok, key, _pending} -> {:noreply, drop_pending(state, key)}
          :error -> {:noreply, state}
        end
    end
  end

  @spec continue_resolved(t(), term(), map(), term()) :: t()
  defp continue_resolved(state, key, pending, result) do
    if expired?(pending.deadline) do
      emit(pending, {:error, Error.new(:options_deadline, :options)})
      drop_pending(state, key)
    else
      continue_before_deadline(state, key, pending, result)
    end
  end

  @spec continue_before_deadline(t(), term(), map(), term()) :: t()
  defp continue_before_deadline(state, key, pending, {:error, %Error{} = error}) do
    emit(pending, {:error, error})
    drop_pending(state, key)
  end

  defp continue_before_deadline(state, key, pending, {:ok, candidates}) do
    now = System.monotonic_time(:millisecond)
    suppressed = Retry.prune(state.suppressed, now)
    state = %{state | suppressed: suppressed}

    routed = Enum.filter(candidates, &(&1.transport in state.supported))
    bound = Enum.filter(routed, &bind_allows?(state.bind.ip, &1.address))
    supported = Retry.filter(bound, suppressed, now)

    cond do
      routed == [] ->
        emit(pending, {:error, Error.new(:no_route, :route)})
        drop_pending(state, key)

      bound == [] ->
        emit(pending, {:error, Error.new(:unreachable_bind, :route)})
        drop_pending(state, key)

      supported == [] ->
        delay = Retry.wait_seconds(bound, suppressed, now)
        emit(pending, {:error, Error.new(:no_route, :route, retry_after: delay)})
        drop_pending(state, key)

      true ->
        start_pending(state, key, %{pending | candidates: supported, phase: :sending})
    end
  end

  @spec start_pending(t(), term(), map()) :: t()
  defp start_pending(state, key, %{candidates: [candidate | rest]} = pending) do
    opts = Keyword.merge(pending.opts, pending.carry)

    attempt = %{probe: pending.probe, deadline: pending.deadline, ordinal: pending.ordinal}

    case send_options(
           pending.uri,
           [candidate | rest],
           pending.owner,
           opts,
           state,
           pending.correlation,
           attempt
         ) do
      {:ok, ref, next} ->
        replace_pending(state, key, ref, pending, next)

      {:error, %Error{} = error} ->
        emit(pending, {:error, error})
        drop_pending(state, key)
    end
  end

  defp start_pending(state, key, pending) do
    emit(pending, {:error, Error.new(:no_route, :route)})
    drop_pending(state, key)
  end

  @spec replace_pending(t(), term(), reference(), map(), map()) :: t()
  defp replace_pending(state, key, ref, old, next) do
    if old[:endpoint_monitor], do: Process.demonitor(old.endpoint_monitor, [:flush])

    next =
      next
      |> Map.put(:monitor, old.monitor)
      |> Map.put(:timer, old.timer)
      |> Map.put(:last_failure, old[:last_failure])

    %{state | pending: state.pending |> Map.delete(key) |> Map.put(ref, next)}
  end

  @spec handle_event(reference(), map(), term(), t()) :: {:noreply, t()}
  defp handle_event(ref, pending, {:probe_identity, id, tag, seq}, state) do
    carry = [call_id: id, cseq: seq, from_tag: tag, from_uri: state.aor, to_uri: pending.uri]
    {:noreply, update_pending(state, ref, %{pending | carry: carry})}
  end

  defp handle_event(ref, pending, {:submission_error, :limit}, state),
    do: handle_event(ref, pending, :limit, state)

  defp handle_event(ref, pending, {:submission_error, :flow_lost}, state),
    do: handle_event(ref, pending, :reselect, state)

  defp handle_event(ref, pending, {:submission_error, reason}, state) do
    case send_error({:error, reason}) do
      {:error, %Error{kind: :transport}} = result ->
        retry_or_emit(ref, pending, :transport, result, state)

      result ->
        emit(pending, result)
        {:noreply, drop_pending(state, ref)}
    end
  end

  defp handle_event(ref, pending, event, state) when event in [:stream_ready, :reselect] do
    # RFC 3261 §21.5.4. A concurrent 503 can suppress even the
    # unwritten head while a grant changes or a connection opens.
    head = hd(pending.tried)
    frozen = [head | pending.candidates]
    now = System.monotonic_time(:millisecond)

    case Retry.filter(frozen, state.suppressed, now) do
      [] ->
        delay = Retry.wait_seconds(frozen, state.suppressed, now)
        fallback = {:error, Error.new(:no_route, :route, retry_after: delay)}
        emit(pending, Retry.suppressed_result(pending[:last_failure], fallback))
        {:noreply, drop_pending(state, ref)}

      [^head | _] = candidates ->
        resume_options(ref, pending, event, state, candidates)

      alternatives ->
        if Process.alive?(pending.owner),
          do: retry_options(ref, %{pending | candidates: alternatives}, state),
          else: {:noreply, drop_pending(state, ref)}
    end
  end

  defp handle_event(ref, pending, {:tls_error, kind}, state)
       when kind in [:tls_identity, :tls_handshake] do
    emit(pending, {:error, Error.new(kind, :route)})
    {:noreply, drop_pending(state, ref)}
  end

  defp handle_event(ref, pending, {:response, response}, state) do
    cond do
      response.status < 200 ->
        {:noreply, update_pending(state, ref, %{pending | seen_response?: true})}

      response.status in 200..299 ->
        emit(pending, {:ok, response.status})
        {:noreply, drop_pending(state, ref)}

      response.status == 503 ->
        pending = note_signed_response(pending, response)
        delay = Retry.delay_seconds(Message.get_all(response, "Retry-After"))
        state = suppress_failed(state, pending, delay)
        error = Error.new(:sip_final, :options, status: 503, retry_after: delay)

        retry_or_emit(ref, pending, 503, {:error, error}, state)

      response.status in [401, 407] ->
        emit(pending, {:error, auth_error(response, pending, state)})
        {:noreply, drop_pending(state, ref)}

      response.status in 300..399 ->
        emit(pending, {:error, redirect_error(pending.uri, response)})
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

  # Private progress from the active transaction. The new candidate must
  # obtain its own challenge. Never carry the old Authorization header.
  defp handle_event(ref, pending, {:signed, cseq, attempts, counts}, state) do
    {_spent, previous} = Keyword.get(pending.opts, :auth_progress, {0, %{}})
    opts = Keyword.put(pending.opts, :auth_progress, {attempts, Map.merge(previous, counts)})
    carry = Keyword.put(pending.carry, :cseq, cseq)
    next = %{pending | opts: opts, carry: carry, seen_response?: false, signed?: true}
    {:noreply, update_pending(state, ref, next)}
  end

  defp handle_event(ref, pending, {:auth_exhausted, status}, state) do
    emit(pending, {:error, Error.new(:auth_exhausted, :authenticate, status: status)})
    {:noreply, drop_pending(state, ref)}
  end

  defp handle_event(ref, pending, :malformed_response, state) do
    emit(pending, {:error, Error.new(:malformed_response, :options)})
    {:noreply, drop_pending(state, ref)}
  end

  defp handle_event(ref, pending, {:auth_unavailable, status}, state) do
    emit(pending, {:error, Error.new(:auth_unavailable, :authenticate, status: status)})
    {:noreply, drop_pending(state, ref)}
  end

  defp handle_event(ref, pending, :limit, state) do
    routes = size_routes(pending.uri, [hd(pending.tried) | pending.candidates], state)

    if routes == [] do
      emit(pending, {:error, Error.new(:limit, :options)})
      {:noreply, drop_pending(state, ref)}
    else
      retry_options(ref, %{pending | candidates: routes}, state)
    end
  end

  defp handle_event(ref, pending, {:transport_error, _reason}, state) do
    retry_or_emit(ref, pending, :transport, {:error, Error.new(:transport, :options)}, state)
  end

  defp handle_event(ref, _pending, _other, state) do
    {:noreply, drop_pending(state, ref)}
  end

  @spec resume_options(reference(), map(), :stream_ready | :reselect, t(), nonempty_list(map())) ::
          {:noreply, t()}
  defp resume_options(ref, pending, event, state, candidates) do
    # Resume the same attempt, without a second route event or handshake.
    # Account serialization fences an owner DOWN, close or expired deadline.
    attempt = %{
      probe: pending.probe,
      ordinal: pending.ordinal,
      deadline: pending.deadline,
      stream_ready: event == :stream_ready
    }

    opts = Keyword.merge(pending.opts, pending.carry)

    if Process.alive?(pending.owner) do
      case do_send_options(
             pending.uri,
             candidates,
             pending.owner,
             opts,
             state,
             pending.correlation,
             attempt
           ) do
        {:ok, next_ref, next} ->
          {:noreply, replace_pending(state, ref, next_ref, pending, next)}

        {:error, %Error{kind: :transport}} = result ->
          retry_or_emit(ref, pending, :transport, result, state)

        error ->
          emit(pending, error)
          {:noreply, drop_pending(state, ref)}
      end
    else
      {:noreply, drop_pending(state, ref)}
    end
  end

  @spec retry_or_emit(reference(), map(), term(), {:ok, integer()} | {:error, Error.t()}, t()) ::
          {:noreply, t()}
  defp retry_or_emit(ref, pending, reason, result, state) do
    # A different probe can suppress a remaining destination while this
    # transaction is in flight. Preserve the last failure if none can run.
    candidates =
      Retry.filter(pending.candidates, state.suppressed, System.monotonic_time(:millisecond))

    if Discovery.retry_after_failure?(pending.seen_response?, reason) and candidates != [] do
      retry_options(
        ref,
        Map.put(%{pending | candidates: candidates}, :last_failure, result),
        state
      )
    else
      emit(pending, result)
      {:noreply, drop_pending(state, ref)}
    end
  end

  @spec suppress_failed(t(), map(), pos_integer() | nil) :: t()
  defp suppress_failed(state, _pending, nil), do: state

  defp suppress_failed(state, %{tried: [candidate | _]}, seconds) do
    now = System.monotonic_time(:millisecond)
    entries = Retry.suppress(state.suppressed, Retry.key(candidate), now, seconds * 1_000)
    %{state | suppressed: entries}
  end

  @spec retry_options(reference(), map(), t()) :: {:noreply, t()}
  defp retry_options(ref, pending, state) do
    [candidate | rest] = pending.candidates

    opts = Keyword.merge(pending.opts, pending.carry)

    attempt = %{
      probe: pending.probe,
      deadline: pending.deadline,
      ordinal: pending.ordinal + 1
    }

    case send_options(
           pending.uri,
           [candidate | rest],
           pending.owner,
           opts,
           state,
           pending.correlation,
           attempt
         ) do
      {:ok, new_ref, new_pending} ->
        {:noreply, replace_pending(state, ref, new_ref, pending, new_pending)}

      {:error, %Error{} = error} ->
        emit(pending, {:error, error})
        {:noreply, drop_pending(state, ref)}
    end
  end

  @spec send_options(binary(), [map()], pid(), keyword(), t(), reference(), map()) ::
          {:ok, reference(), map()} | {:error, Error.t()}

  @spec filter_credentials([Credential.t()], binary(), t()) :: [Credential.t()]
  defp filter_credentials(credentials, uri, state) do
    origin = service_key(uri)
    proxy = state.outbound_proxy && service_key(URI.to_string(state.outbound_proxy))

    Enum.filter(credentials, fn credential ->
      credential_key = service_key(credential.service)

      case credential.scope do
        :origin -> credential_key == origin
        :proxy -> credential_key == proxy
      end
    end)
  end

  @doc false
  @spec service_key(binary()) :: Credential.service_key() | nil
  def service_key(uri_string) do
    case URI.parse(uri_string) do
      %URI{} = uri ->
        scheme = if uri.scheme == "sips", do: :sips, else: :sip
        Credential.service_key(scheme, Credential.normalize_host(uri.host), uri.port)

      nil ->
        nil
    end
  end

  @spec request_with_credentials(t(), pid(), binary(), keyword(), term()) :: term()
  defp request_with_credentials(_state, _endpoint, _uri, _opts, {:error, :auth_unavailable}) do
    {:error, :auth_unavailable}
  end

  defp request_with_credentials(_state, endpoint, uri, opts, _credentials) do
    Endpoint.submit_options(endpoint, uri, opts)
  end

  defp send_options(_uri, [], _owner, _opts, _state, _correlation, _attempt),
    do: {:error, Error.new(:limit, :options)}

  defp send_options(uri, [candidate | rest], owner, opts, state, correlation, attempt) do
    if expired?(attempt.deadline) do
      {:error, Error.new(:options_deadline, :options)}
    else
      emit_route(state, correlation, candidate, attempt.ordinal)

      next = %{attempt | ordinal: attempt.ordinal + 1}

      case do_send_options(uri, [candidate | rest], owner, opts, state, correlation, attempt) do
        {:error, %Error{kind: :transport}} when rest != [] ->
          send_options(uri, rest, owner, opts, state, correlation, next)

        {:error, %Error{kind: :limit}} ->
          routes = size_routes(uri, [candidate | rest], state)
          send_options(uri, routes, owner, opts, state, correlation, next)

        result ->
          result
      end
    end
  end

  # RFC 3261 §18.1.1 and RFC 3263 §§4.1–4.2. Only literal addresses and
  # explicit ports can change transport in place. Named services use their
  # actual TCP routes, never a UDP SRV port or a fresh DNS lookup.
  @spec size_routes(binary(), [map()], t()) :: [map()]
  defp size_routes(uri, candidates, state) do
    target = URI.policy_parameters(URI.parse(uri))
    service = URI.policy_parameters(state.outbound_proxy || target)

    allowed =
      :tcp in state.supported and service.scheme == "sip" and
        uri_param(target, "transport") != "udp" and is_nil(uri_param(service, "transport")) and
        (not is_nil(URI.ip(service)) or not is_nil(service.port))

    candidates
    |> Enum.flat_map(fn candidate ->
      case size_transport(candidate.transport, allowed) do
        nil -> []
        transport -> [%{candidate | transport: transport}]
      end
    end)
    |> Retry.filter(state.suppressed, System.monotonic_time(:millisecond))
  end

  @doc false
  @spec size_transport(transport(), boolean()) :: :tcp | :tls | nil
  def size_transport(:udp, allowed), do: if(allowed, do: :tcp)
  def size_transport(stream, _allowed), do: stream

  @spec emit_route(t(), reference(), map(), pos_integer()) :: :ok
  defp emit_route(%{bind: %{observer: nil}}, _correlation, _candidate, _ordinal), do: :ok

  defp emit_route(state, correlation, candidate, ordinal) do
    send(state.bind.observer, {:route, correlation, candidate.transport, ordinal})
    :ok
  end

  @spec registered_route(t(), map(), binary() | nil) :: Sipper.RegistrationRoute.t() | nil
  defp registered_route(state, candidate, reference) do
    Enum.find_value(state.bindings, fn {_, record} ->
      Sipper.RegistrationRoute.select(record.routes, candidate, reference)
    end)
  end

  @spec do_send_options(binary(), nonempty_list(map()), pid(), keyword(), t(), reference(), map()) ::
          {:ok, reference(), map()} | {:error, Error.t()}
  defp do_send_options(uri, [candidate | rest], owner, opts, state, correlation, attempt) do
    credentials = probe_credentials(uri, opts, state)
    route = registered_route(state, candidate, opts[:tls_reference])

    endpoint =
      if route,
        do: route.endpoint,
        else: Map.get(state.endpoints, candidate.transport, state.endpoint)

    request_opts =
      [
        registered_route: route,
        headers: Sipper.RegistrationRoute.initial_headers(route, not is_nil(state.outbound), uri),
        options_deadline: attempt.deadline,
        options_owner: owner,
        stream_ready: attempt[:stream_ready]
      ] ++
        request_options(candidate, uri, opts, state, credentials)

    case request_with_credentials(state, endpoint, uri, request_opts, credentials) do
      {:ok, ref} ->
        context = %{
          uri: uri,
          owner: owner,
          opts: opts,
          state: state,
          correlation: correlation,
          probe: attempt.probe,
          endpoint: endpoint,
          deadline: attempt.deadline,
          ordinal: attempt.ordinal,
          authorities: Enum.map(credentials || [], &{&1.scope, &1.realm})
        }

        pending = pending_send(ref, rest, candidate, context)
        {:ok, ref, pending}

      error ->
        send_error(error)
    end
  end

  # Freeze only the eligible descriptors. The holder resolves their secrets
  # when challenged, with one counter owner for every managed transport.
  @spec probe_credentials(binary(), keyword(), t()) ::
          [Credential.t()] | nil | {:error, :auth_unavailable}
  defp probe_credentials(uri, opts, state) do
    cond do
      opts[:auth] == :none or is_nil(state.holder) -> nil
      not Process.alive?(state.holder) -> {:error, :auth_unavailable}
      true -> filter_credentials(state.credentials, uri, state)
    end
  end

  @spec request_options(map(), binary(), keyword(), t(), term()) :: keyword()
  defp request_options(candidate, uri, opts, state, credentials) do
    [
      destination: {candidate.address, candidate.port},
      from_uri: state.aor,
      to_uri: uri,
      user: state.user,
      credentials: credentials,
      credential_holder: state.holder,
      auth_profile: state.bind.profile,
      auth_progress: Keyword.get(opts, :auth_progress, {0, %{}}),
      tls_reference: opts[:tls_reference]
    ] ++ carry(opts)
  end

  @spec pending_send(reference(), [map()], map(), map()) :: map()
  defp pending_send(ref, rest, candidate, context) do
    %{
      uri: uri,
      owner: owner,
      opts: opts,
      state: state,
      correlation: correlation,
      probe: probe,
      endpoint: endpoint,
      deadline: deadline,
      ordinal: ordinal
    } = context

    probe = probe || Probe.new(self(), state.incarnation, correlation)
    carry = carry(opts)

    %{
      probe: probe,
      correlation: correlation,
      tx_ref: ref,
      endpoint_monitor: Process.monitor(endpoint, tag: {:probe_endpoint, ref}),
      owner: owner,
      uri: uri,
      opts: opts,
      carry: carry,
      candidates: rest,
      tried: [candidate],
      seen_response?: false,
      had_credentials: opts[:auth] != :none and state.credentials != [],
      endpoint: endpoint,
      deadline: deadline,
      ordinal: ordinal,
      authorities: context.authorities,
      signed?: false
    }
  end

  @spec send_error(term()) :: {:error, Error.t()}
  defp send_error({:error, :options_deadline}),
    do: {:error, Error.new(:options_deadline, :options)}

  defp send_error({:error, :auth_unavailable}),
    do: {:error, Error.new(:auth_unavailable, :authenticate)}

  defp send_error({:error, {:tls_handshake, _reason}}),
    do: {:error, Error.new(:tls_handshake, :route)}

  defp send_error({:error, {:tls_identity, _reason}}),
    do: {:error, Error.new(:tls_identity, :route)}

  defp send_error({:error, reason}) do
    {:error, Error.new(:transport, :options, summary: "request rejected: #{inspect(reason)}")}
  end

  @spec note_signed_response(map(), Message.t()) :: map()
  defp note_signed_response(pending, response) do
    with true <- pending.had_credentials,
         {response_cseq, _method} when is_integer(response_cseq) <- Message.cseq(response) do
      carry_cseq = Keyword.get(pending.carry, :cseq, 0)
      cseq = max(response_cseq, carry_cseq)

      %{pending | carry: Keyword.put(pending.carry, :cseq, cseq), signed?: true}
    else
      _other -> pending
    end
  end

  @spec carry(keyword()) :: keyword()
  defp carry(opts) do
    Keyword.take(opts, [:call_id, :cseq, :from_tag, :from_uri, :to_uri, :credentials])
  end

  @spec call_route(binary(), keyword(), t()) ::
          {:ok, [map()], CallFlow.lookup() | nil} | {:error, Error.t()}
  defp call_route(uri, opts, %{routing: :direct} = state) do
    with {:ok, {:direct, routes}} <- prepare_options(uri, opts, state, make_ref()),
         do: {:ok, routes, nil}
  end

  defp call_route(uri, opts, state) do
    with {:ok, {:resolve, service}} <- prepare_options(uri, opts, state, make_ref()) do
      config = Map.take(state, [:resolver, :supported])
      ip = state.bind.ip

      lookup = fn deadline ->
        reachable_routes(discovery_candidates(service, config, deadline), ip)
      end

      {:ok, [], lookup}
    end
  end

  @spec available_routes(nonempty_list(map()), t(), binary() | nil) ::
          {:ok, pid(), nonempty_list(map())} | {:error, Error.t()}
  defp available_routes(routes, state, reference) do
    now = System.monotonic_time(:millisecond)

    case Retry.filter(routes, state.suppressed, now) do
      [] ->
        delay = Retry.wait_seconds(routes, state.suppressed, now)
        {:error, Error.new(:no_route, :route, retry_after: delay)}

      [first | _] ->
        # A temporary suppression can expire while this dial is in flight.
        route = registered_route(state, first, reference)

        endpoint =
          if route, do: route.endpoint, else: Map.fetch!(state.endpoints, first.transport)

        {:ok, endpoint, [Map.put(first, :registered_route, route) | List.delete(routes, first)]}
    end
  end

  @spec reachable_routes({:ok, [map()]} | {:error, Error.t()}, :inet.ip_address()) ::
          {:ok, nonempty_list(map())} | {:error, Error.t()}
  defp reachable_routes({:error, _} = error, _), do: error

  defp reachable_routes({:ok, routes}, ip) do
    case Enum.filter(routes, &bind_allows?(ip, &1.address)) do
      [] -> {:error, Error.new(:unreachable_bind, :route)}
      reachable -> {:ok, reachable}
    end
  end

  @spec direct_candidates(binary(), keyword(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp direct_candidates(uri, opts, state) do
    destination = opts[:destination] || state.next_hop

    case URI.parse(uri) do
      %URI{} = parsed -> direct_uri_candidate(parsed, destination, state)
      nil -> {:error, Error.new(:invalid_target, :admit)}
    end
  end

  @spec direct_uri_candidate(URI.t(), tuple() | nil, t()) ::
          {:ok, [map()]} | {:error, Error.t()}
  defp direct_uri_candidate(parsed, destination, state) do
    if secure_refusal?(parsed.scheme == "sips", state.transport == :tls) do
      {:error, Error.new(:secure_route_required, :admit)}
    else
      direct_destination(parsed, destination, state)
    end
  end

  @spec direct_destination(URI.t(), tuple() | nil, t()) ::
          {:ok, [map()]} | {:error, Error.t()}
  defp direct_destination(parsed, destination, state) do
    case route_destination(state, destination) do
      {:ok, {ip, port}, host} -> bound_candidate(state, ip, port, host)
      :none -> literal_or_no_route(parsed, state)
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  @spec bound_candidate(t(), :inet.ip_address(), :inet.port_number(), binary()) ::
          {:ok, [map()]} | {:error, Error.t()}
  defp bound_candidate(state, ip, port, host) do
    if bind_allows?(state.bind.ip, ip) do
      {:ok, [candidate(state, ip, port, host)]}
    else
      {:error, Error.new(:unreachable_bind, :admit)}
    end
  end

  # RFC 3261 §8.1.2 and API-000. Check security before applying a
  # socket pin. The logical proxy remains the authentication authority.
  @typep socket_address :: {:inet.ip_address(), :inet.port_number()}

  @doc false
  @spec bind_compatible?(:inet.ip_address(), :inet.ip_address()) :: boolean()
  def bind_compatible?(bind, destination) do
    tuple_size(bind) == tuple_size(destination)
  end

  @doc false
  @spec bind_allows?(:inet.ip_address(), :inet.ip_address()) :: boolean()
  def bind_allows?(bind, destination) do
    bind_compatible?(bind, destination) and (not loopback?(bind) or loopback?(destination))
  end

  @doc false
  @spec loopback?(:inet.ip_address()) :: boolean()
  def loopback?({127, _a, _b, _c}), do: true
  def loopback?({0, 0, 0, 0, 0, 0, 0, 1}), do: true
  def loopback?(_ip), do: false

  @doc false
  @spec proxy_socket(boolean(), socket_address() | nil) :: :refuse | socket_address() | nil
  def proxy_socket(true, _destination), do: :refuse
  def proxy_socket(false, destination), do: destination

  @spec route_destination(t(), socket_address() | nil) ::
          {:ok, socket_address(), binary()} | :none | {:error, Error.t()}
  defp route_destination(%{outbound_proxy: %URI{} = proxy, transport: transport}, destination) do
    refused? = proxy_refusal?(proxy.scheme == "sips", transport == :tls)

    case proxy_socket(refused?, destination) do
      :refuse ->
        {:error, Error.new(:secure_route_required, :admit)}

      nil ->
        proxy_address(proxy, transport)

      pinned ->
        {:ok, pinned, proxy.host}
    end
  end

  defp route_destination(_state, nil), do: :none

  defp route_destination(_state, {ip, port}) do
    {:ok, {ip, port}, format_ip(ip)}
  end

  @spec proxy_address(URI.t(), transport()) ::
          {:ok, socket_address(), binary()} | {:error, Error.t()}
  defp proxy_address(proxy, transport) do
    case URI.ip(proxy) do
      nil ->
        {:error, Error.new(:no_route, :admit)}

      ip ->
        port = proxy.port || if(transport == :tls, do: 5061, else: 5060)
        {:ok, {ip, port}, proxy.host}
    end
  end

  @spec literal_or_no_route(URI.t(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp literal_or_no_route(parsed, state) do
    if URI.ip(parsed) != nil do
      literal_candidate(parsed, state)
    else
      {:error, Error.new(:no_route, :admit)}
    end
  end

  @spec candidate(t(), :inet.ip_address(), integer(), binary()) :: map()
  defp candidate(state, ip, port, host) do
    %{
      transport: state.transport,
      address: ip,
      port: port,
      host: host,
      secure?: state.transport == :tls
    }
  end

  @spec literal_candidate(URI.t(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp literal_candidate(parsed, state) do
    port = parsed.port || if(state.transport == :tls, do: 5061, else: 5060)
    bound_candidate(state, URI.ip(parsed), port, parsed.host)
  end

  @spec discovery_candidates(
          binary(),
          %{resolver: Discovery.resolver(), supported: [transport()]},
          integer() | nil
        ) ::
          {:ok, [map()]} | {:error, Error.t()}
  defp discovery_candidates(uri, state, deadline) do
    opts = [resolver: state.resolver, supported: state.supported]
    opts = if is_integer(deadline), do: Keyword.put(opts, :deadline_ms, deadline), else: opts

    service = URI.parse(uri)
    scheme = discovery_scheme(service.scheme, state.supported)

    lookup =
      if scheme == service.scheme, do: uri, else: URI.to_string(%{service | scheme: scheme})

    case Discovery.resolve(lookup, opts) do
      {:ok, candidates} ->
        supported = Enum.filter(candidates, &(&1.transport in state.supported))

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

  # RFC 3261 §8.1.3.4 and RFC 5630 §5.1.1. Managed OPTIONS never
  # follows a redirect. Report a downgrade only for an original SIPS
  # target with a nonempty list of exclusively insecure Contacts.
  @typep redirect_contacts :: :insecure_only | :other
  @typep redirect_status :: 300..399

  @spec redirect_error(binary(), Message.t()) :: Error.t()
  defp redirect_error(uri, response) do
    secure? = match?(%URI{scheme: "sips"}, URI.parse(uri))
    contacts = Message.get_all(response, "Contact") |> Enum.flat_map(&Address.parse_list/1)

    class =
      if contacts != [] and Enum.all?(contacts, &insecure_contact?/1),
        do: :insecure_only,
        else: :other

    {kind, stage, status} = redirect_outcome(secure?, class, response.status)
    Error.new(kind, stage, status: status)
  end

  @spec insecure_contact?(Address.t() | nil) :: boolean()
  defp insecure_contact?(%Address{uri: %URI{scheme: "sip"}}), do: true

  defp insecure_contact?(%Address{uri: %URI{scheme: "sips"} = uri}),
    do: uri_param(uri, "transport") == "udp"

  defp insecure_contact?(_unknown), do: false

  @doc false
  @spec redirect_outcome(boolean(), redirect_contacts(), redirect_status()) ::
          {:secure_route_required, :route, redirect_status()}
          | {:sip_final, :options, redirect_status()}
  def redirect_outcome(_secure?, :other, status), do: {:sip_final, :options, status}
  def redirect_outcome(true, :insecure_only, status), do: {:secure_route_required, :route, status}
  def redirect_outcome(false, :insecure_only, status), do: {:sip_final, :options, status}

  @spec sip_error(Sipper.Message.t(), Error.stage()) :: Error.t()
  defp sip_error(response, stage) do
    Error.new(:sip_final, stage, status: response.status)
  end

  # RFC 3261 §§22.1–22.3 and RFC 8760 §2.4. A configured credential for
  # another role or realm does not imply a failed authentication attempt.
  @doc false
  @spec challenge_matches?(Auth.scope(), binary(), Auth.scope(), binary()) :: boolean()
  def challenge_matches?(scope, realm, role, offered), do: scope == role and realm == offered

  @spec eligible_challenge?(Message.t(), [{Auth.scope(), binary()}], Auth.profile()) :: boolean()
  defp eligible_challenge?(response, authorities, profile) do
    role = Auth.scope(response.status)

    Enum.any?(Auth.permitted(response, role, profile), fn challenge ->
      challenge.algorithm in Sipper.Digest.supported_algorithms() and
        Enum.any?(authorities, fn {scope, realm} ->
          challenge_matches?(scope, realm, role, challenge.realm)
        end)
    end)
  end

  @doc false
  @spec auth_outcome(401 | 407, :account | :none, boolean(), boolean(), boolean()) ::
          :auth_required | :auth_scope | :auth_rejected
  def auth_outcome(_status, :none, _proxy?, _filtered?, _had?), do: :auth_required
  def auth_outcome(407, _auth, false, _filtered?, _had?), do: :auth_scope
  def auth_outcome(_status, _auth, _proxy?, true, _had?), do: :auth_scope
  def auth_outcome(_status, _auth, _proxy?, false, true), do: :auth_rejected
  def auth_outcome(_status, _auth, _proxy?, false, false), do: :auth_required

  @spec auth_error(Message.t(), map(), t()) :: Error.t()
  defp auth_error(response, pending, state) do
    filtered? =
      pending.had_credentials and
        not eligible_challenge?(response, pending.authorities, state.bind.profile)

    kind =
      auth_outcome(
        response.status,
        pending.opts[:auth],
        state.outbound_proxy != nil,
        filtered?,
        pending.had_credentials
      )

    Error.new(kind, :authenticate, status: response.status)
  end

  @spec timer_kind(atom(), map()) :: Error.kind()
  defp timer_kind(:timer_b, _pending), do: :timer_b
  defp timer_kind(:timer_f, _pending), do: :timer_f
  defp timer_kind(_reason, _pending), do: :timer_f

  @spec emit(map(), {:ok, integer()} | {:error, Error.t()}) :: :ok
  defp emit(pending, {:error, %Error{} = error}) do
    error = %{error | correlation: pending.correlation}
    send(pending.owner, {:sipper_options, pending.probe, {:error, error}})
    :ok
  end

  defp emit(pending, {:ok, status}) do
    send(pending.owner, {:sipper_options, pending.probe, {:ok, status}})
    :ok
  end

  @spec update_pending(t(), reference(), map()) :: t()
  defp update_pending(state, ref, pending) do
    %{state | pending: Map.put(state.pending, ref, pending)}
  end

  @spec find_pending(t(), reference()) :: {:ok, term(), map()} | :error
  defp find_pending(state, correlation) do
    Enum.find_value(state.pending, :error, fn {key, pending} ->
      if pending.correlation == correlation, do: {:ok, key, pending}
    end)
  end

  @spec drop_pending(t(), term()) :: t()
  defp drop_pending(state, key) do
    case Map.pop(state.pending, key) do
      {nil, _pending} ->
        state

      {pending, pending_map} ->
        if pending[:endpoint_monitor], do: Process.demonitor(pending.endpoint_monitor, [:flush])
        if pending[:timer], do: Process.cancel_timer(pending.timer)
        if pending[:monitor], do: Process.demonitor(pending.monitor, [:flush])
        abort_pending(state, pending)

        %{
          state
          | pending: pending_map,
            monitors: Map.delete(state.monitors, pending[:monitor])
        }
    end
  end

  @spec abort_pending(t(), map()) :: :ok
  defp abort_pending(state, pending) do
    endpoint = pending[:endpoint] || state.endpoint

    if pending[:task_pid] && Process.alive?(pending.task_pid) do
      Process.exit(pending.task_pid, :kill)
    end

    if pending[:task_monitor] do
      Process.demonitor(pending.task_monitor, [:flush])
    end

    if pending[:tx_ref] do
      :atomics.put(pending.tx_ref, 1, 1)
      Endpoint.abort_async(endpoint, pending.tx_ref)
    end

    :ok
  catch
    :exit, _reason -> :ok
  end

  @spec stop_endpoint(pid() | nil, integer(), :ets.tid() | nil) :: :ok | :forced
  defp stop_endpoint(nil, _, _), do: :ok

  defp stop_endpoint(endpoint, deadline, registry) do
    remaining = max(0, deadline - System.monotonic_time(:millisecond))
    if Process.alive?(endpoint), do: GenServer.stop(endpoint, :normal, remaining)
    :ok
  catch
    :exit, _ ->
      Endpoint.close_transports(registry)
      Process.unlink(endpoint)
      Process.exit(endpoint, :kill)
      :forced
  end

  @spec admit_call(binary(), keyword(), pid(), t(), integer() | nil, Attempt.submission() | nil) ::
          {:ok, Call.t(), t()} | {:error, Error.t()}
  defp admit_call(uri, opts, owner, state, decision, submission \\ nil) do
    with :ok <- validate_call_offer(opts, owner),
         :ok <-
           Sipper.SessionTimer.admit(
             Keyword.get(opts, :session_timer, state.session_timer),
             Keyword.get(opts, :update, false)
           ),
         {:ok, opts} <- bind_reference(uri, opts, state),
         {:ok, opts} <- prepare_call_contact(uri, opts, state) do
      start_call(uri, opts, owner, state, decision, submission)
    end
  end

  @spec prepare_call_contact(binary(), keyword(), t()) :: {:ok, keyword()} | {:error, Error.t()}
  defp prepare_call_contact(_, _, %{transport: :tls, bind: %{advertised: nil}}),
    do: {:error, Error.new(:invalid_option, :admit, summary: "advertised is required")}

  defp prepare_call_contact(uri, opts, state)
       when state.transport == :tls or state.bind.dialog_routing == :pinned_proxy do
    target = URI.parse(uri)

    with {:ok, _} <- prepare_options(uri, opts, state, make_ref()) do
      secure = SecureRoute.secure_contact?(target.scheme == "sips", false)

      policy = %{
        origin: target,
        dialog_routing: state.bind.dialog_routing,
        transport: state.transport,
        proxy: state.outbound_proxy,
        socket: state.next_hop,
        resolver: state.resolver
      }

      {:ok, Keyword.merge(opts, secure_contact: secure, tls_route: policy)}
    end
  end

  defp prepare_call_contact(_, opts, _), do: {:ok, opts}

  @spec validate_route_service(URI.t() | nil, t()) :: :ok | {:error, Error.t()}
  defp validate_route_service(nil, _state), do: :ok

  defp validate_route_service(uri, state) do
    if SecureRoute.valid_parameters?(uri) do
      case transport_override_error(uri, state) do
        nil -> :ok
        error -> {:error, error}
      end
    else
      {:error, Error.new(:invalid_target, :admit)}
    end
  end

  @allowed_call_options [
    :auth,
    :offer,
    :content_type,
    :setup_timeout,
    :ring_timeout,
    :answer_timeout,
    :reliable,
    :update,
    :transfer,
    :responder,
    :fallback,
    :session_timer
  ]

  @spec validate_call_offer(keyword(), pid()) :: :ok | {:error, Error.t()}
  defp validate_call_offer(opts, owner) do
    with :ok <- validate_call_keys(opts),
         :ok <- Sipper.SessionTimer.validate(Keyword.get(opts, :session_timer, :disabled)),
         :ok <- validate_offer(opts[:offer], opts, owner) do
      validate_call_timers(opts)
    end
  end

  @spec validate_call_keys(term()) :: :ok | {:error, Error.t()}
  defp validate_call_keys(opts) do
    if Keyword.keyword?(opts) and Enum.all?(Keyword.keys(opts), &(&1 in @allowed_call_options)) and
         Enum.uniq_by(opts, &elem(&1, 0)) == opts and
         Keyword.get(opts, :auth, :account) in [:none, :account] and
         is_boolean(Keyword.get(opts, :update, false)) and
         is_boolean(Keyword.get(opts, :transfer, false)) and
         Keyword.get(opts, :reliable, :disabled) in [:disabled, :supported, :required] and
         Sipper.CallContentType.valid?(Keyword.get(opts, :content_type, "application/sdp")) do
      :ok
    else
      {:error, Error.new(:invalid_option, :admit, summary: "invalid call option")}
    end
  end

  @spec validate_offer(term(), keyword(), pid()) :: :ok | {:error, Error.t()}
  defp validate_offer(:delayed, opts, owner) do
    responder = opts[:responder]
    fallback = opts[:fallback]

    if is_pid(responder) and is_pid(fallback) and responder != fallback and
         responder != owner and fallback != owner and Process.alive?(responder) and
         Process.alive?(fallback) do
      :ok
    else
      {:error,
       Error.new(:invalid_option, :admit,
         summary: "delayed offer requires responder and fallback"
       )}
    end
  end

  defp validate_offer({type, body}, opts, owner) do
    if not Keyword.has_key?(opts, :content_type) and Sipper.CallContentType.valid?(type) and
         is_binary(body),
       do: validate_offer(body, opts, owner),
       else: {:error, Error.new(:invalid_option, :admit)}
  end

  defp validate_offer(offer, opts, _owner) when is_binary(offer) and offer != "" do
    case Keyword.fetch(opts, :responder) do
      :error ->
        :ok

      {:ok, pid} when is_pid(pid) and node(pid) == node() ->
        if Process.alive?(pid), do: :ok, else: {:error, Error.new(:invalid_option, :admit)}

      _ ->
        {:error, Error.new(:invalid_option, :admit)}
    end
  end

  defp validate_offer(_offer, _opts, _owner), do: {:error, Error.new(:missing_offer, :admit)}

  @spec validate_call_timers(keyword()) :: :ok | {:error, Error.t()}
  defp validate_call_timers(opts) do
    setup = Keyword.get(opts, :setup_timeout, 60_000)
    ring = Keyword.get(opts, :ring_timeout, :infinity)
    answer = Keyword.get(opts, :answer_timeout, 5000)

    cond do
      not is_integer(answer) or answer < 1 ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid answer_timeout")}

      not is_integer(setup) or setup < 1 ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid setup_timeout")}

      ring != :infinity and (not is_integer(ring) or ring < 1) ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid ring_timeout")}

      true ->
        :ok
    end
  end

  # Freeze account descriptors at admission. Only the holder resolves
  # their environment locators when a matching challenge arrives.
  @spec managed_credentials(binary(), keyword(), t()) :: [Credential.t()] | nil
  defp managed_credentials(uri, opts, state) do
    unless opts[:auth] == :none or is_nil(state.holder),
      do: filter_credentials(state.credentials, uri, state)
  end

  # A proxy can legitimately route to a different origin behind it.
  # Only proxy credentials may accompany these dialogs, never origin auth.
  @spec call_credentials(binary(), keyword(), t()) :: [Credential.t()] | nil
  defp call_credentials(uri, opts, state) do
    case {state.bind.dialog_routing, managed_credentials(uri, opts, state)} do
      {:pinned_proxy, entries} when is_list(entries) ->
        Enum.filter(entries, &(&1.scope == :proxy))

      {_, entries} ->
        entries
    end
  end

  @spec call_identity(Attempt.submission() | nil) :: {Attempt.t() | nil, reference(), reference()}
  defp call_identity(nil), do: {nil, make_ref(), :atomics.new(1, [])}
  defp call_identity({a, _}), do: {a, Attempt.correlation(a), Attempt.stop_ref(a)}

  @spec start_call(binary(), keyword(), pid(), t(), integer() | nil, Attempt.submission() | nil) ::
          {:ok, Call.t(), t()} | {:error, Error.t()}
  defp start_call(uri, opts, owner, state, decision, submission) do
    with {:ok, candidates, lookup} <- call_route(uri, opts, state) do
      {attempt, ref, stop} = call_identity(submission)

      call = %Call{
        account: self(),
        incarnation: state.incarnation,
        ref: ref,
        account_aor: state.aor
      }

      call_opts =
        opts
        |> Keyword.put(:submission, submission)
        |> Keyword.put(:refer_deadline, decision)
        |> Keyword.put(:t1, state.t1)
        |> Keyword.put(:auth_profile, state.bind.profile)
        |> Keyword.put(:outbound_enabled, not is_nil(state.outbound))
        |> Keyword.put(:proxy_configured, state.outbound_proxy != nil)
        |> Keyword.put(
          :route_service,
          service_key(
            if(state.outbound_proxy, do: URI.to_string(state.outbound_proxy), else: uri)
          )
        )
        |> Keyword.put(:credentials, call_credentials(uri, opts, state))
        |> Keyword.put(:credential_holder, unless(opts[:auth] == :none, do: state.holder))
        |> Keyword.put(:from_uri, state.bind.call_from)
        |> Keyword.put_new(:user, state.user)
        |> Keyword.put_new(:contact, state.bind.local_contact)

      config = %{
        stop_ref: stop,
        endpoint: state.endpoint,
        call: call,
        owner: owner,
        uri: uri,
        offer: Sipper.CallContentType.offer(opts[:offer], opts[:content_type]),
        opts: call_opts,
        candidates: candidates,
        lookup: lookup,
        reliable: opts[:reliable] || :disabled,
        session_timer: opts[:session_timer] || state.session_timer,
        deadlines: %{
          setup_timeout: Keyword.get(opts, :setup_timeout, 60_000),
          ring_timeout: Keyword.get(opts, :ring_timeout, :infinity),
          setup_timer: nil,
          ring_timer: nil,
          limit: nil,
          inbound: %{},
          server_windows: %{},
          client_windows: MapSet.new(),
          latest_invite: nil,
          glare_until: nil,
          ring_started?: false
        },
        tls_reference: opts[:tls_reference],
        account: self()
      }

      case CallFlow.start(config) do
        {:ok, flow} ->
          call = %{call | flow: flow}
          monitor = Process.monitor(flow)

          owner_monitor = Process.monitor(owner)

          record = %{
            tls_reference: config.tls_reference,
            attempt: attempt,
            stop_ref: config.stop_ref,
            flow: flow,
            owner: owner,
            call: call,
            call_id: nil,
            monitor: monitor,
            owner_monitor: owner_monitor,
            first_cause: nil,
            ending_delivered?: false,
            ended_delivered?: false,
            private_failure: nil,
            retried?: false,
            ack_recovered?: false,
            cleanup: nil
          }

          calls = Map.put(state.calls, call.ref, record)
          monitors = Map.put(state.monitors, owner_monitor, {:call_owner, call.ref})
          {:ok, call, %{state | calls: calls, monitors: monitors}}

        {:error, reason} ->
          {:error, Error.new(:protocol, :admit, summary: inspect(reason))}
      end
    end
  end

  @impl true
  @spec format_status(map()) :: map()
  def format_status(status), do: Sipper.Status.redact(status)

  @spec format_ip(:inet.ip_address()) :: binary()
  defp format_ip(ip), do: ip |> :inet.ntoa() |> to_string()

  @spec force_binding(map()) :: :ok
  defp force_binding(record) do
    :atomics.put(record.stop_ref, 2, -9_223_372_036_854_775_808)
    Process.exit(record.flow, :kill)
    error = Error.new(:timer_f, :remove)

    unless record.expired,
      do:
        send(
          record.owner,
          {:sipper_registration, record.binding, {:ended, {:removal_unconfirmed, error}}}
        )

    :ok
  end

  @spec recheck_notifiers(t(), map()) :: :ok
  defp recheck_notifiers(state, record) do
    for {_, %{binding_stop: stop} = entry} <- state.transfers, stop == record.stop_ref do
      GenServer.cast(entry.endpoint, {:recheck_notifier, entry.channel})
    end

    :ok
  end

  @spec release_binding(t(), map(), boolean()) :: t()
  defp release_binding(state, record, failed) do
    :atomics.put(record.stop_ref, 2, -9_223_372_036_854_775_808)

    recheck_notifiers(state, record)

    Enum.each(state.endpoints, fn {_, endpoint} ->
      Endpoint.abort_registration(endpoint, record.stop_ref)
    end)

    if record.timer, do: Process.cancel_timer(record.timer)
    Process.demonitor(record.monitor, [:flush])
    Process.demonitor(record.owner_monitor, [:flush])
    ref = record.binding.ref

    state = %{
      state
      | bindings: Map.delete(state.bindings, ref),
        monitors: Map.delete(state.monitors, record.owner_monitor)
    }

    if state.closing do
      send(self(), :check_drain)
      update_in(state.closing.failed, &retain_failure(not failed, ref, &1))
    else
      update_in(state.bind.retired_failures, &Enum.take(retain_failure(not failed, ref, &1), 128))
    end
  end

  @spec relay_binding(t(), map(), term()) :: t()
  defp relay_binding(state, %{phase: :removing}, {:ended, {:failed, _}}), do: state

  defp relay_binding(state, record, {:failed_cleanup, error}) do
    cause =
      if record.phase == :removing,
        do: {:removal_unconfirmed, Error.new(:flow_failed, :remove)},
        else: {:failed, error}

    send(record.owner, {:sipper_registration, record.binding, {:ended, cause}})
    BindingFlow.command(record.flow, record.channel, :retire)
    release_binding(state, record, true)
  end

  defp relay_binding(state, record, {:ended, cause} = event) do
    unless record.expired, do: send(record.owner, {:sipper_registration, record.binding, event})
    BindingFlow.command(record.flow, record.channel, :retire)
    release_binding(state, record, match?({:removal_unconfirmed, _}, cause))
  end

  defp relay_binding(state, %{phase: :removing} = record, {:flow, _, _, :removed} = event) do
    send(record.owner, {:sipper_registration, record.binding, event})
    state
  end

  defp relay_binding(state, %{phase: :removing}, _), do: state

  defp relay_binding(state, record, {:ingress, table}),
    do: put_in(state.bindings[record.binding.ref].ingress, table)

  # Serialize renewal with route selection. Keep the published grant usable
  # until its replacement is available. Loss has its own immediate guard.
  defp relay_binding(state, record, {:routes, routes}) do
    current = MapSet.new(routes, & &1.guard)

    for old <- record.routes, not MapSet.member?(current, old.guard) do
      :atomics.put(old.guard, 1, 1)
    end

    recheck_notifiers(state, record)
    put_in(state.bindings[record.binding.ref].routes, routes)
  end

  defp relay_binding(state, record, {:expired, pending}) do
    send(record.owner, {:sipper_registration, record.binding, {:lost, :expired}})
    send(record.owner, {:sipper_registration, record.binding, {:ended, :expired}})

    if pending do
      begin_removal(state, %{record | expired: true})
    else
      BindingFlow.command(record.flow, record.channel, :retire)
      release_binding(state, record, false)
    end
  end

  defp relay_binding(state, record, event) do
    send(record.owner, {:sipper_registration, record.binding, event})

    if elem(event, 0) in [:registered, :refreshed, :refresh_failed],
      do: put_in(state.bindings[record.binding.ref].phase, :active),
      else: state
  end

  @spec begin_removal(t(), map() | nil) :: t()
  defp begin_removal(state, nil), do: state

  defp begin_removal(state, %{phase: :removing} = record) do
    if state.closing do
      current = :atomics.get(record.stop_ref, 2)
      :atomics.put(record.stop_ref, 2, min(current, state.closing.deadline))
    end

    state
  end

  defp begin_removal(state, record) do
    :atomics.put(record.stop_ref, 1, 1)
    ref = record.binding.ref
    cutoff = System.monotonic_time(:millisecond) + 65_000
    deadline = if state.closing, do: min(cutoff, state.closing.deadline), else: cutoff
    :atomics.put(record.stop_ref, 2, deadline)
    timer = :erlang.start_timer(deadline, self(), {:binding_cutoff, ref}, abs: true)

    unless record.expired,
      do: send(record.owner, {:sipper_registration, record.binding, {:ending, :remove}})

    recheck_notifiers(state, record)
    BindingFlow.command(record.flow, record.channel, :unregister)
    routes = Enum.map(record.routes, &%{&1 | gruu: nil})
    put_in(state.bindings[ref], %{record | phase: :removing, timer: timer, routes: routes})
  end

  @spec binding_intent(t(), map(), :remove | :register) ::
          {:reply, :ok | {:error, Error.t()}, t()}
  defp binding_intent(state, %{expired: true}, stage),
    do: {:reply, {:error, Error.new(:stale_handle, stage)}, state}

  defp binding_intent(state, record, :remove), do: {:reply, :ok, begin_removal(state, record)}

  defp binding_intent(
         %{closing: false} = state,
         %{phase: :active, refresh: :manual} = record,
         :register
       ) do
    BindingFlow.command(record.flow, record.channel, :refresh)
    {:reply, :ok, put_in(state.bindings[record.binding.ref].phase, :refreshing)}
  end

  defp binding_intent(state, _, :register),
    do: {:reply, {:error, Error.new(:busy, :register)}, state}

  @spec binding_options(keyword(), t()) :: :ok | {:error, Error.t()}
  defp binding_options(opts, state) do
    registrar = state.registrar
    allowed = [:registrar, :outbound, :auth, :expires, :refresh, :contact_profile, :keepalive]

    cond do
      not Keyword.keyword?(opts) or Keyword.keys(opts) -- allowed != [] ->
        {:error, Error.new(:invalid_option, :admit)}

      Keyword.fetch(opts, :contact_profile) not in [
        :error,
        {:ok, :legacy_tls},
        {:ok, :explicit_tls_transport}
      ] ->
        {:error, Error.new(:invalid_option, :admit)}

      Keyword.get(opts, :registrar, registrar) != registrar ->
        {:error, Error.new(:invalid_target, :admit)}

      Keyword.get(opts, :auth, :account) not in [:account, :none] or
          not valid_timers?(opts, state) ->
        {:error, Error.new(:invalid_option, :admit)}

      not Sipper.RegistrationPolicy.valid_expiry?(Keyword.get(opts, :expires, 60)) ->
        {:error, Error.new(:invalid_expiry, :admit)}

      true ->
        :ok
    end
  end

  @spec valid_timers?(keyword(), t()) :: boolean()
  defp valid_timers?(opts, state) do
    valid_refresh?(Keyword.get(opts, :refresh, :manual), state.outbound) and
      keepalive_allowed?(opts, state)
  end

  @spec valid_refresh?(term(), keyword() | nil) :: boolean()
  defp valid_refresh?({:percent, n}, nil), do: n in 1..99
  defp valid_refresh?(mode, _), do: mode in [:manual, :auto]

  @spec keepalive_allowed?(keyword(), t()) :: boolean()
  defp keepalive_allowed?(opts, state) do
    case Keyword.fetch(opts, :keepalive) do
      :error ->
        true

      {:ok, {:crlf, seconds}} ->
        Sipper.RegistrationPolicy.crlf_allowed?(
          state.transport == :tls,
          state.routing == :direct and is_nil(state.outbound),
          seconds
        )

      _ ->
        false
    end
  end

  @spec admit_binding(keyword(), pid(), reference(), t()) ::
          {:ok, Binding.t(), t()} | {:error, Error.t()}
  defp admit_binding(opts, owner, ref, state) do
    registrar = state.registrar

    with :ok <- binding_options(opts, state),
         outbound = Keyword.get(opts, :outbound, state.outbound),
         :ok <- validate_outbound(state.outbound),
         :ok <- validate_outbound(outbound),
         {:ok, opts} <- select_outbound(opts, state.outbound, outbound),
         {:ok, uri} <- parse_registrar(registrar),
         {:ok, opts} <- registration_reference(registrar, outbound, opts, state),
         :ok <- registration_security(uri, state, outbound),
         {:ok, opts} <- registration_identity(state, uri, opts, outbound),
         {:ok, destinations} <- registration_hops(state, uri, outbound) do
      if map_size(state.bindings) == 0 do
        start_binding(
          state,
          Binding.new(self(), state.incarnation, ref, nil),
          owner,
          opts,
          {registrar, outbound, destinations}
        )
      else
        {:error, Error.new(:busy, :admit)}
      end
    end
  end

  @spec registration_reference(binary(), keyword() | nil, keyword(), t()) ::
          {:ok, keyword()} | {:error, Error.t()}
  defp registration_reference(registrar, nil, opts, state),
    do: bind_reference(registrar, opts, state)

  defp registration_reference(_, outbound, opts, state) do
    [{_, edge} | _] = outbound[:flows]
    bind_reference(edge, opts, state)
  end

  @spec registration_identity(t(), URI.t(), keyword(), keyword() | nil) ::
          {:ok, keyword()} | {:error, Error.t()}
  defp registration_identity(state, service, opts, outbound) do
    aor = URI.parse(state.aor)
    reachable = state.transport != :tls or state.bind.advertised != nil

    case Sipper.RegistrationPolicy.profile(
           aor.scheme == "sips",
           service.scheme == "sips",
           reachable
         ) do
      scheme when scheme in [:sip, :sips] ->
        identity = URI.to_string(%{aor | scheme: Atom.to_string(scheme)})
        {profile, opts} = Keyword.pop(opts, :contact_profile)

        with {:ok, params} <- contact_parameters(profile, state, outbound, scheme) do
          contact = registration_contact(state, Atom.to_string(scheme), params)
          {:ok, Keyword.merge(opts, binding_aor: identity, binding_contact: contact)}
        end

      kind ->
        {:error, Error.new(kind, :admit)}
    end
  end

  # RFC 5630 §5.1.1.1 forbids generating this marker. Remove this
  # REGISTER-only exception when affected registrars route ordinary
  # SIP Contacts over the registering TLS connection.
  @spec contact_parameters(
          nil | :legacy_tls | :explicit_tls_transport,
          t(),
          keyword() | nil,
          :sip | :sips
        ) ::
          {:ok, [{binary(), binary()}]} | {:error, Error.t()}
  defp contact_parameters(nil, _, _, _), do: {:ok, []}

  defp contact_parameters(profile, state, outbound, scheme)
       when profile in [:legacy_tls, :explicit_tls_transport] do
    direct = state.routing == :direct and is_nil(outbound) and state.bind.advertised != nil

    if legacy_contact_allowed?(state.transport, direct, scheme == :sip) do
      {:ok, [{"transport", "tls"}]}
    else
      {:error, Error.new(:invalid_option, :admit)}
    end
  end

  @doc false
  @spec legacy_contact_allowed?(transport(), boolean(), boolean()) :: boolean()
  def legacy_contact_allowed?(:tls, true, true), do: true
  def legacy_contact_allowed?(_, _, _), do: false

  @spec edge_endpoints(t(), keyword()) :: %{pos_integer() => {pid(), binary()}}
  defp edge_endpoints(state, opts) do
    for {{:edge, id}, pid} <- state.endpoints, into: %{} do
      contact =
        if state.bind.advertised,
          do: opts[:binding_contact],
          else: Map.fetch!(state.bind.edge_contacts, pid)

      {id, {pid, contact}}
    end
  end

  @spec fallback_route(t(), binary(), keyword() | nil) ::
          {registration_routes(), binary() | nil} | nil
  defp fallback_route(_, _, nil), do: nil

  defp fallback_route(state, registrar, outbound) do
    with :preferred <- outbound[:mode],
         {:ok, opts} <- bind_reference(registrar, [], state),
         {:ok, routes} <- registrar_destination(state, URI.parse(registrar)) do
      {routes, opts[:tls_reference]}
    else
      _ -> nil
    end
  end

  @spec registration_contact(t(), binary(), [{binary(), binary()}]) :: binary()
  defp registration_contact(%{bind: %{advertised: {host, port}}} = state, scheme, params) do
    URI.to_string(%URI{scheme: scheme, user: state.user, host: host, port: port, params: params})
  end

  defp registration_contact(state, _, []), do: state.bind.local_contact

  @spec registration_credentials(binary(), keyword(), t(), keyword() | nil) ::
          [Credential.t()] | nil
  defp registration_credentials(registrar, opts, state, outbound) do
    case managed_credentials(registrar, opts, state) do
      nil ->
        nil

      ordinary when is_nil(outbound) ->
        ordinary

      ordinary ->
        edges = for {_, uri} <- outbound[:flows], do: service_key(uri)

        Enum.filter(state.credentials, fn credential ->
          credential in ordinary or
            (credential.scope == :proxy and service_key(credential.service) in edges)
        end)
    end
  end

  @spec start_binding(
          t(),
          Binding.t(),
          pid(),
          keyword(),
          {binary(), keyword() | nil, registration_routes()}
        ) :: {:ok, Binding.t(), t()} | {:error, Error.t()}
  defp start_binding(state, binding, owner, opts, {registrar, outbound, destinations}) do
    # Slot one withdraws positive requests. Slot two bounds all writes,
    # including retransmissions and authenticated zero-expiry requests.
    guard = :atomics.new(2, [])
    :atomics.put(guard, 2, 9_223_372_036_854_775_807)

    {refresh, percent} =
      case Keyword.get(opts, :refresh, :manual) do
        {:percent, percent} -> {:auto, percent}
        mode -> {mode, 50}
      end

    config = %{
      endpoint: state.endpoint,
      binding: binding,
      channel: make_ref(),
      stop_ref: guard,
      local_contact: opts[:binding_contact],
      aor: opts[:binding_aor],
      registrar: registrar,
      destinations: destinations,
      user: state.user,
      credentials: registration_credentials(registrar, opts, state, outbound),
      credential_holder: unless(opts[:auth] == :none, do: state.holder),
      auth: opts[:auth] || :account,
      proxy_configured: state.outbound_proxy != nil,
      auth_profile: state.bind.profile,
      outbound: outbound,
      fallback_route: fallback_route(state, registrar, outbound),
      transport: state.transport,
      edge_endpoints: edge_endpoints(state, opts),
      expires: opts[:expires] || 60,
      timers: %{refresh: refresh, percent: percent, keepalive: opts[:keepalive]},
      tls_reference: opts[:tls_reference]
    }

    case BindingFlow.start(config) do
      {:ok, flow} ->
        monitor = Process.monitor(flow)
        binding = %{binding | flow: flow}

        record = %{
          flow: flow,
          owner: owner,
          binding: binding,
          monitor: monitor,
          channel: config.channel,
          owner_monitor: Process.monitor(owner),
          expired: false,
          stop_ref: config.stop_ref,
          timer: nil,
          routes: [],
          ingress: nil,
          phase: :registering,
          refresh: config.timers.refresh
        }

        monitors = Map.put(state.monitors, record.owner_monitor, {:binding_owner, binding.ref})

        {:ok, binding,
         %{state | monitors: monitors, bindings: Map.put(state.bindings, binding.ref, record)}}

      {:error, _reason} ->
        {:error, Error.new(:protocol, :admit, summary: "binding admission failed")}
    end
  end

  # The endpoint and its bound socket live for the account incarnation.
  @spec local_contact(pid(), binary()) :: binary()
  defp local_contact(endpoint, user) do
    ip = endpoint |> Endpoint.local_ip() |> :inet.ntoa() |> to_string()
    port = Endpoint.local_port(endpoint)
    Sipper.URI.to_string(%Sipper.URI{user: user, host: ip, port: port})
  end

  # RFC 3261 §§10.2.6–7. Check literal next hops before publishing
  # a binding. Resolved destinations are checked by the endpoint too.
  @typep registration_routes :: %{pos_integer() => BindingFlow.route()}
  @spec parse_registrar(binary()) :: {:ok, URI.t()} | {:error, Error.t()}
  defp parse_registrar(registrar) do
    with true <- is_binary(registrar),
         true <- Address.raw_route?(registrar),
         %URI{user: nil, password: nil, headers: []} = uri <- URI.parse(registrar),
         true <- Credential.strict_host?(uri.host) do
      {:ok, uri}
    else
      _ -> {:error, Error.new(:invalid_target, :admit)}
    end
  end

  @spec registration_hops(t(), URI.t(), keyword() | nil) ::
          {:ok, registration_routes()} | {:error, Error.t()}
  defp registration_hops(state, uri, outbound) do
    with :ok <- validate_route_service(uri, state),
         :ok <- registration_policy(false, SecureRoute.supports_hop?(uri, state.transport)) do
      case outbound && outbound[:flows] do
        [_ | _] = flows -> registration_edges(state, flows)
        _ -> registrar_destination(state, uri)
      end
    else
      :invalid_option -> {:error, Error.new(:invalid_option, :admit)}
      {:error, _} = failure -> failure
    end
  end

  @doc false
  @spec registration_policy(boolean(), boolean()) ::
          :ok | :secure_route_required | :invalid_option
  def registration_policy(true, _), do: :secure_route_required
  def registration_policy(false, false), do: :invalid_option
  def registration_policy(false, true), do: :ok

  # RFC 5630 §5.1.1.1. Check every service before Contact and hop selection.
  @doc false
  @spec refuse_service?(binary(), transport(), boolean()) :: boolean()
  def refuse_service?("sips", _, true), do: true
  def refuse_service?("sips", transport, false), do: transport != :tls
  def refuse_service?(_, _, _), do: false

  @spec registration_security(URI.t(), t(), keyword() | nil) :: :ok | {:error, Error.t()}
  defp registration_security(uri, state, outbound) do
    edges =
      for {_, hop} <- outbound[:flows] || [],
          %URI{} = edge <- [URI.parse(hop)],
          do: URI.policy_parameters(edge)

    refusal =
      Enum.any?([uri, state.outbound_proxy | edges], fn
        %URI{scheme: scheme} = service ->
          refuse_service?(scheme, state.transport, uri_param(service, "transport") == "udp")

        _ ->
          false
      end)

    case registration_policy(refusal, true) do
      :ok -> :ok
      kind -> {:error, Error.new(kind, :admit)}
    end
  end

  @spec registrar_destination(t(), URI.t()) :: {:ok, registration_routes()} | {:error, Error.t()}
  defp registrar_destination(state, uri) do
    service = state.outbound_proxy || uri

    with :ok <- validate_route_service(service, state),
         true <- SecureRoute.supports_hop?(service, state.transport),
         {:ok, [candidate]} <- direct_uri_candidate(uri, state.next_hop, state) do
      {:ok, %{1 => {candidate.address, candidate.port}}}
    else
      false -> {:error, Error.new(:invalid_option, :admit)}
      {:error, _} = failure -> failure
    end
  end

  @doc false
  @spec registration_pin?(socket_address() | nil, socket_address()) :: boolean()
  def registration_pin?(nil, _), do: true
  def registration_pin?({ip, port}, {ip, other}), do: port === other
  def registration_pin?(_, _), do: false

  # RFC 5626 §§4.2.1–2. Select each explicit edge independently and
  # retain its destination for refresh and removal.
  @spec registration_edges(t(), [{pos_integer(), binary()}]) ::
          {:ok, registration_routes()} | {:error, Error.t()}
  defp registration_edges(state, flows) do
    if length(flows) > 1 and (state.next_hop != nil or state.outbound_proxy != nil) do
      {:error, Error.new(:invalid_option, :admit)}
    else
      collect_edges(state, flows)
    end
  end

  @spec collect_edges(t(), [{pos_integer(), binary()}]) ::
          {:ok, registration_routes()} | {:error, Error.t()}
  defp collect_edges(state, flows) do
    Enum.reduce_while(flows, {:ok, %{}}, fn {id, hop}, {:ok, routes} ->
      with true <- Outbound.admit_reg_id?(id, Map.has_key?(routes, id)),
           {:ok, socket} <- registration_edge(state, hop) do
        {:cont, {:ok, Map.put(routes, id, socket)}}
      else
        false -> {:halt, {:error, Error.new(:invalid_option, :admit)}}
        {:error, _} = failure -> {:halt, failure}
      end
    end)
  end

  @spec registration_edge(t(), binary()) :: {:ok, BindingFlow.route()} | {:error, Error.t()}
  defp registration_edge(state, hop) do
    with %URI{password: nil, headers: []} = parsed <- URI.parse(hop),
         true <- valid_service_host?(Credential.strict_host?(parsed.host), parsed.user),
         uri = URI.policy_parameters(parsed),
         true <- uri_param(uri, "ttl") == nil,
         :ok <- validate_route_service(uri, state),
         {:ok, :resolve} <- admit_service(uri, state, make_ref()),
         true <- state.outbound_proxy in [nil, parsed],
         true <- SecureRoute.supports_hop?(uri, state.transport) do
      registration_route(uri, state)
    else
      {:error, %Error{kind: :invalid_target}} -> {:error, Error.new(:invalid_option, :admit)}
      {:error, _} = failure -> failure
      _ -> {:error, Error.new(:invalid_option, :admit)}
    end
  end

  @spec registration_route(URI.t(), t()) :: {:ok, BindingFlow.route()} | {:error, Error.t()}
  defp registration_route(uri, state) do
    case Outbound.edge_route(state.transport, URI.ip(uri) != nil, state.next_hop != nil) do
      :refuse -> {:error, Error.new(:secure_route_required, :admit)}
      :literal -> edge_socket(literal_candidate(uri, state), state.next_hop)
      :pinned -> edge_socket(pinned_edge(uri, state), state.next_hop)
      :resolve when state.routing == :rfc3263 -> {:ok, edge_lookup(uri, state)}
      :resolve -> {:error, Error.new(:no_route, :admit)}
    end
  end

  @spec edge_socket({:ok, [map()]} | {:error, Error.t()}, socket_address() | nil) ::
          {:ok, socket_address()} | {:error, Error.t()}
  defp edge_socket({:error, _} = failure, _), do: failure

  defp edge_socket({:ok, [candidate]}, pin) do
    socket = {candidate.address, candidate.port}

    if registration_pin?(pin, socket),
      do: {:ok, socket},
      else: {:error, Error.new(:invalid_option, :admit)}
  end

  # RFC 3263 §§4.1–4.2 and RFC 5626 §4.5. Freeze the service and
  # transport, then resolve outside admission for each new association.
  @spec edge_lookup(URI.t(), t()) :: BindingFlow.lookup()
  defp edge_lookup(uri, state) do
    service = URI.to_string(uri)
    resolver = state.resolver

    safe = fn name, type ->
      try do
        resolver.(name, type)
      catch
        _, _ -> {:error, :temporary}
      end
    end

    config = %{resolver: safe, supported: [state.transport]}
    ip = state.bind.ip

    fn deadline ->
      with {:ok, [first | _]} <-
             reachable_routes(discovery_candidates(service, config, deadline), ip) do
        {:ok, {first.address, first.port}}
      end
    end
  end

  @spec pinned_edge(URI.t(), t()) :: {:ok, [map()]} | {:error, Error.t()}
  defp pinned_edge(uri, state) do
    port = uri.port || if(state.transport == :tls, do: 5061, else: 5060)

    if Outbound.same_port?(port, elem(state.next_hop, 1)),
      do: direct_uri_candidate(uri, state.next_hop, state),
      else: {:error, Error.new(:invalid_option, :admit)}
  end

  @spec default_registrar(binary()) :: binary()
  defp default_registrar(aor) do
    case URI.parse(aor) do
      %URI{} = uri -> URI.to_string(%URI{scheme: uri.scheme, host: uri.host, port: uri.port})
      nil -> aor
    end
  end

  @spec select_outbound(keyword(), keyword() | nil, keyword() | nil) ::
          {:ok, keyword()} | {:error, Error.t()}
  defp select_outbound(opts, nil, nil), do: {:ok, opts}

  defp select_outbound(opts, configured, selected) do
    approved = Enum.sort(configured || []) === Enum.sort(selected || [])

    case Outbound.admission(approved, Keyword.get(opts, :refresh, :auto)) do
      :auto -> {:ok, Keyword.put(opts, :refresh, :auto)}
      :reject -> {:error, Error.new(:invalid_option, :admit)}
    end
  end

  @spec validate_outbound(term()) :: :ok | {:error, Error.t()}
  defp validate_outbound(nil), do: :ok

  defp validate_outbound(outbound) do
    if Keyword.keyword?(outbound),
      do: validate_binding_flows(outbound),
      else: {:error, Error.new(:invalid_option, :admit)}
  end

  @spec validate_binding_flows(keyword()) :: :ok | {:error, Error.t()}
  defp validate_binding_flows(outbound) do
    instance = outbound[:instance]
    flows = outbound[:flows] || []

    cond do
      Keyword.keys(outbound) -- [:instance, :flows, :mode] != [] or
        outbound[:mode] not in [:required, :preferred] or flows == [] ->
        {:error, Error.new(:invalid_option, :admit)}

      not Outbound.valid_instance_id?(instance) ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid outbound instance")}

      not proper_flows?(flows) ->
        {:error, Error.new(:invalid_option, :admit, summary: "invalid outbound flow")}

      true ->
        :ok
    end
  end

  @spec proper_flows?(term()) :: boolean()
  defp proper_flows?([]), do: true

  defp proper_flows?([{id, uri} | rest]) when is_binary(uri),
    do:
      Outbound.valid_reg_id?(id) and String.valid?(uri) and Address.raw_route?(uri) and
        proper_flows?(rest)

  defp proper_flows?(_), do: false

  @impl true
  @spec handle_cast(term(), t()) :: {:stop, :unexpected_cast, t()}
  def handle_cast(_, state), do: {:stop, :unexpected_cast, state}
end
