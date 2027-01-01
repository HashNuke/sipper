defmodule Sipper do
  @moduledoc """
  A pure Elixir SIP signaling library for building SIP clients and servers,
  independent of the underlying media stack.

  The managed API supervises one account process per identity. Applications
  monitor the account, own their calls and receive typed events from a single
  sender. Applications provide and interpret all SDP bytes and keep media
  processing outside Sipper.

  For supervised outbound calls, use `Sipper.CallOwner.start_call/4` from
  a long-lived controller. Use `call/3` for direct ownership.
  """

  alias Sipper.{Account, Attempt, Binding, Call, Error, Invitation, Probe}

  @type ua :: GenServer.server()
  @type answer_result ::
          {:ok, :connected | :answered | :declined | :reserved} | {:error, Error.t()}
  @type session_timer ::
          :disabled
          | [
              mode: :supported | :required,
              interval: pos_integer(),
              min_se: pos_integer(),
              refresher: :local | :negotiate,
              reuse_local_offer: boolean()
            ]

  @type outbound :: [
          instance: binary(),
          flows: nonempty_list({1..2_147_483_647, binary()}),
          mode: :preferred | :required
        ]
  @type account_option ::
          {:aor | :registrar | :outbound_proxy, binary()}
          | {:calling_number, binary()}
          | {:dialog_routing, :pinned_proxy | :private_pbx}
          | {:tls_source_port, :advertised}
          | {:credentials, [Sipper.Credential.t()]}
          | {:profile, Sipper.Auth.managed_profile()}
          | {:outbound, outbound()}
          | {:routing, :direct | :rfc3263}
          | {:transport, :udp | :tcp | :tls}
          | {:next_hop, {:inet.ip_address(), 1..65_535}}
          | {:tls,
             [
               allow_tls_1_2: boolean(),
               post_quantum: :required,
               trust: :system | {:cacertfile, binary()},
               client_identity: {:pem_files, binary(), binary()}
             ]}
          | {:session_timer, session_timer()}
  @type listen_option ::
          {:entry_limit, 1..1024} | {:pending_limit, 1..128} | {:decision_timeout, 1..30_000}
  @type trunk_option ::
          listen_option()
          | {:binding, Binding.t()}
          | {:peers, nonempty_list(Invitation.peer())}
          | {:peer_limit, 1..1024}
          | {:routing, :direct | :loose_proxy}
  @type auth_option :: {:auth, :account | :none}
  @type probe_option :: auth_option() | {:timeout_ms, 1..120_000}
  @type register_option ::
          auth_option()
          | {:expires, 1..4_294_967_295}
          | {:refresh, :auto | :manual | {:percent, 1..99}}
          | {:keepalive, {:crlf, 1..4_294_967_295}}
          | {:contact_profile, :explicit_tls_transport | :legacy_tls}
          | {:registrar, binary()}
          | {:outbound, outbound()}
  @type call_option ::
          auth_option()
          | {:offer, Sipper.Exchange.body() | :delayed}
          | {:content_type, binary()}
          | {:setup_timeout | :answer_timeout, pos_integer()}
          | {:ring_timeout, pos_integer() | :infinity}
          | {:reliable, :disabled | :supported | :required}
          | {:update | :transfer, boolean()}
          | {:responder | :fallback, pid()}
          | {:session_timer, session_timer()}
  @type update_option :: {:offer, :none | Sipper.Exchange.body()}
  @type start_option ::
          account_option()
          | {:name, atom()}
          | {:account, [account_option()]}
          | {:admin, pid()}
          | {:observer, pid()}
          | {:refer_owner, pid()}
          | {:ip, :inet.ip_address()}
          | {:port, :inet.port_number()}
          | {:advertised, {binary(), 1..65_535}}

  @doc """
  Starts a supervised managed account.

  The `:account` keyword requires `:aor` and may set `:credentials`,
  `:routing`, `:next_hop` and `:transport`. Pass `:ip`, `:port`, `:observer` and
  `:advertised` at the top level. A wildcard bind requires an advertised
  host and port. Each UDP endpoint needs its own local binding. Use port
  zero for automatic allocation. Supply an IPv6 host without brackets. Discovery uses
  the built-in resolver.
  """
  @spec start_link([start_option()]) :: GenServer.on_start()
  def start_link(opts) do
    Account.start_link(opts)
  end

  @doc """
  Returns a child specification for `start_link/1`.

  A supervised account requires an explicit local `:admin` process so that
  shutdown authority never follows a supervisor or script caller implicitly.
  """
  @spec child_spec([start_option()]) :: Supervisor.child_spec()
  def child_spec(opts) do
    unless Keyword.keyword?(opts) and Keyword.has_key?(opts, :admin) do
      raise ArgumentError, "managed child_spec requires an explicit :admin PID"
    end

    %{
      id: Keyword.get(opts, :name, __MODULE__),
      start: {Account, :start_supervised, [Account.supervised_start(opts)]},
      type: :worker,
      restart: :transient,
      shutdown: 70_000
    }
  end

  @doc """
  Enable incoming INVITEs from pinned IPv4 or IPv6 peers.

  For TLS, pass `binding: binding` alongside `:peers` after receiving
  `:registered`. Only the verified connection carrying the current grant
  may start a call. Removing the binding stops new admissions. Existing
  dialogs stay on their original stream. This opens no listening socket.

  Use `listen(account, dispatcher, peers: [peer], routing: :loose_proxy)`
  for a trusted loose router recording one or both interfaces.
  The default `:direct` requires a matching Contact.
  The original positional peer form remains loopback-only.
  Pass all keyword options together in the third argument when using `:peers`.
  Only the account administrator may install a dispatcher. The result
  is the local port at installation. Set `:entry_limit` to 1..1024 (default 128)
  to bound all incoming invitations retained by this listener, including
  connected calls. Set `:pending_limit` to 1..128 (default 16) for invitations
  awaiting a decision and `:decision_timeout` to 1..30_000 ms (default 15_000).

  The dispatcher receives `{:sipper_incoming, invitation, admission}`.
  The current owner receives `{:sipper_invitation, invitation, event}`.
  Monitor the account before listening. If it goes down before an
  `:ended` event, cleanup is unconfirmed. An `:admission_unknown` error
  means installation may still succeed.
  """
  @spec listen(pid(), pid(), Invitation.peer() | [trunk_option()]) ::
          {:ok, 1..65_535} | {:error, Error.t()}
  def listen(ua, dispatcher, options) when is_list(options),
    do: install_listener(ua, dispatcher, options, [])

  def listen(ua, dispatcher, peer), do: listen(ua, dispatcher, peer, [])

  @doc "Enable direct loopback calls from a single peer with listener options."
  @spec listen(pid(), pid(), Invitation.peer(), [listen_option()]) ::
          {:ok, 1..65_535} | {:error, Error.t()}
  @spec listen(pid(), pid(), [trunk_option()], keyword()) :: {:error, Error.t()}
  def listen(_ua, _dispatcher, options, _extra) when is_list(options) do
    {:error,
     Error.new(:invalid_option, :admit,
       summary: "pass peers and listener options in one keyword list"
     )}
  end

  def listen(ua, dispatcher, peer, opts), do: install_listener(ua, dispatcher, peer, opts)

  @spec install_listener(pid(), pid(), Invitation.peer() | [trunk_option()], [listen_option()]) ::
          {:ok, 1..65_535} | {:error, Error.t()}
  defp install_listener(ua, dispatcher, peer, opts) when is_pid(ua) do
    cond do
      node(ua) != node() -> {:error, Error.new(:invalid_option, :admit)}
      Process.alive?(ua) -> GenServer.call(ua, {:listen, dispatcher, peer, opts}, 1000)
      true -> {:error, Error.new(:ua_down, :admit)}
    end
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, :admit)}
  end

  @doc "Prepare a one-use outbound attempt before sending anything."
  @spec prepare_call(pid()) :: Attempt.t()
  def prepare_call(ua) when is_pid(ua), do: Attempt.new(ua)

  @doc "Bound admission and first INVITE write authorization in milliseconds."
  @spec submit_call(Attempt.t(), binary(), [call_option()], 1..60_000) :: Attempt.result()
  def submit_call(a, uri, opts, budget) when is_integer(budget),
    do: Attempt.submit(a, uri, opts, budget)

  @doc """
  Return `:withdrawn` if no first write can occur. After authorization,
  request cancellation and return an `:admission_unknown` error. Continue
  receiving call events and avoid redialing the uncertain attempt.
  """
  @spec withdraw(Attempt.t()) :: Attempt.withdrawal()
  def withdraw(a), do: Attempt.withdraw(a)

  @doc "Local reference shared by a prepared attempt and its admitted call, or an invitation."
  @spec correlation(Invitation.t() | Attempt.t() | Call.t()) :: reference()
  def correlation(%Attempt{} = attempt), do: Attempt.correlation(attempt)
  def correlation(%Call{ref: ref}), do: ref
  def correlation(%Invitation{} = invitation), do: Invitation.correlation(invitation)

  @doc "Send ringing without extending the decision deadline."
  @spec ring(Invitation.t()) :: Invitation.result()
  def ring(invitation), do: Invitation.command(invitation, :ring)

  @doc "Assign an invitation once. Only its new owner may accept it."
  @spec assign(Invitation.t(), pid()) :: Invitation.result()
  def assign(i, pid), do: Invitation.command(i, {:assign, pid})

  @doc "Accept with application SDP. Wait for :connected before treating ACK as received."
  @spec accept(Invitation.t(), binary()) :: Invitation.result()
  def accept(i, body), do: Invitation.command(i, {:accept, body})

  @doc "Refuse a pending INVITE with busy (486) or decline (603)."
  @spec decline(Invitation.t(), :busy | :declined) :: Invitation.result()
  def decline(invitation, reason) when reason in [:busy, :declined],
    do: Invitation.command(invitation, reason)

  def decline(_, _), do: {:error, Error.new(:invalid_option, :invite)}

  @doc """
  Sends an OPTIONS probe and returns an opaque handle.

  Exactly one `{:sipper_options, probe, {:ok, status} | {:error, error}}`
  arrives at the calling owner. Only 2xx is success. Local admission errors are
  returned synchronously; network and peer failures arrive on the operation.
  """
  @spec options(ua(), binary(), [probe_option()]) :: {:ok, Probe.t()} | {:error, Error.t()}
  def options(ua, uri, opts \\ []) do
    Account.options(ua, uri, opts)
  end

  @doc """
  Starts a managed outbound call with an application-supplied offer.

  Pass a local account PID or registered atom. The calling process owns
  the call and receives `t:Sipper.Call.message/0` events. Admission waits up
  to one second. Wait for `{:connected, leg}` before starting media.
  A separate responder can receive offers. Fallback requests use
  `t:Sipper.Call.fallback_event/0`.

  A `:withdrawn` error proves no INVITE was authorized.
  With `:admission_unknown` an INVITE may have been sent. Do not retry
  automatically. Use `prepare_call/1` for correlation before submission.
  """
  @spec call(pid() | atom(), binary(), [call_option()]) :: {:ok, Call.t()} | {:error, Error.t()}
  def call(ua, uri, opts) do
    Account.call(ua, uri, opts)
  end

  @doc """
  Supplies an application answer on the account pinned by the call.

  For a reliable provisional offer, `{:ok, :answered}` means the PRACK was
  sent. Wait for the connected event after the successful INVITE and ACK.
  """
  @spec answer(Call.t(), Sipper.Exchange.t(), Sipper.Exchange.answer()) :: answer_result()
  def answer(%Call{account: ua} = call, exchange, body), do: answer(ua, call, exchange, body)

  @doc "Requests rejection without replacing a mandatory answer."
  @spec reject(Call.t(), reference(), term()) :: :ok | {:error, Error.t()}
  def reject(%Call{account: ua} = call, exchange, reason), do: reject(ua, call, exchange, reason)

  @doc "Requests termination when the application cannot use its media."
  @spec media_failed(Call.t()) :: :ok | {:error, Error.t()}
  def media_failed(%Call{account: ua} = call),
    do: Account.stop_call(ua, call, :media_failed)

  @doc "Requests termination on the account pinned by the call."
  @spec hangup(Call.t() | Invitation.t()) :: :ok | {:error, Error.t()}
  def hangup(%Invitation{} = i), do: Invitation.command(i, :hangup)
  def hangup(%Call{account: ua} = call), do: hangup(ua, call)

  @doc "Supplies the application answer required in ACK or PRACK."
  @spec answer(ua(), Call.t(), Sipper.Exchange.t(), Sipper.Exchange.answer()) ::
          answer_result()
  def answer(ua, call, exchange, body), do: Account.answer(ua, call, exchange, body)

  @doc "Rejects a pending application offer where a negative final is allowed."
  @spec reject(ua(), Call.t(), reference(), term()) :: :ok | {:error, Error.t()}
  def reject(ua, call, exchange, reason), do: Account.reject(ua, call, exchange, reason)

  @doc "Latches call termination. A repeated request is idempotent."
  @spec hangup(ua(), Call.t()) :: :ok | {:error, Error.t()}
  def hangup(ua, call), do: Account.hangup(ua, call)

  @doc "Sends a re-INVITE with an application offer on a confirmed call."
  @spec reoffer(Call.t(), Sipper.Exchange.body()) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  def reoffer(%Call{account: ua} = call, body), do: reoffer(ua, call, body)

  @doc "Sends a re-INVITE after checking that the account owns the call."
  @spec reoffer(ua(), Call.t(), Sipper.Exchange.body()) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  def reoffer(ua, call, body), do: Account.reoffer(ua, call, body)

  @doc """
  Sends an UPDATE on a call started with `update: true`. Supply `offer: bytes`
  or `offer: :none`. Omitting the offer on an eligible leg returns an error
  without sending an UPDATE, including with `update(account, call, leg)`.
  """
  @spec update(Call.t(), binary(), [update_option()]) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  @spec update(ua(), Call.t(), term()) :: {:error, Error.t()}
  def update(%Call{account: ua} = call, leg, opts), do: update(ua, call, leg, opts)
  def update(ua, %Call{} = call, leg), do: update(ua, call, leg, [])

  @doc "Sends an UPDATE with one offer option, using :none for a bodyless request."
  @spec update(ua(), Call.t(), term(), [update_option()]) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  def update(ua, call, leg, opts), do: Account.update(ua, call, leg, opts)

  @doc """
  Requests a blind transfer on a participating call. The owner receives
  `{:sipper_transfer, transfer, event}`. See `t:Sipper.Transfer.event/0`.
  """
  @spec refer(Call.t(), binary()) :: {:ok, Sipper.Transfer.t()} | {:error, Error.t()}
  def refer(%Call{} = call, target), do: refer(call, target, [])

  @doc "Requests blind transfer with an empty options list, or sends a legacy account-first REFER."
  @spec refer(Call.t(), binary(), []) :: {:ok, Sipper.Transfer.t()} | {:error, Error.t()}
  @spec refer(ua(), Call.t(), binary()) :: {:ok, reference()} | {:error, Error.t()}
  def refer(%Call{} = call, target, opts),
    do: Sipper.CallFlow.command(call.account, call, {:transfer, target, opts})

  def refer(ua, call, target), do: Account.refer(ua, call, target)

  @doc "Accepts a pending REFER and reserves a separate call with the owner's offer."
  @spec accept_refer(Sipper.Transfer.t(), offer: Sipper.Exchange.body()) ::
          {:ok, Call.t()} | {:error, Error.t()}
  def accept_refer(%Sipper.Transfer{} = handle, opts) do
    GenServer.call(handle.account, {:refer_decision, handle, {:accept, opts}})
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, :refer)}
  end

  @doc "Declines an inbound transfer as the configured decision owner."
  @spec decline_refer(Sipper.Transfer.t()) :: :ok | {:error, Error.t()}
  def decline_refer(%Sipper.Transfer{} = handle) do
    GenServer.call(handle.account, {:refer_decision, handle, :decline})
  catch
    :exit, _ -> {:error, Error.new(:admission_unknown, :refer)}
  end

  @doc """
  Starts a managed registration binding. The owner receives
  `{:sipper_registration, binding, event}`. See `t:Sipper.Binding.event/0`.
  """
  @spec register(ua(), [register_option()]) :: {:ok, Binding.t()} | {:error, Error.t()}
  def register(ua, opts \\ []), do: Account.register(ua, opts)

  @doc "Queues removal on the account that owns this binding."
  @spec unregister(Binding.t()) :: :ok | {:error, Error.t()}
  def unregister(%Binding{account: ua} = binding), do: unregister(ua, binding)

  @doc "Removes the managed binding."
  @spec unregister(ua(), Binding.t()) :: :ok | {:error, Error.t()}
  def unregister(ua, binding), do: Account.unregister(ua, binding)

  @doc "Requests a manual refresh on the original account."
  @spec refresh(Binding.t()) :: :ok | {:error, Error.t()}
  def refresh(%Binding{account: ua} = binding), do: refresh(ua, binding)

  @doc "Refreshes the managed binding once."
  @spec refresh(ua(), Binding.t()) :: :ok | {:error, Error.t()}
  def refresh(ua, binding), do: Account.refresh(ua, binding)

  @doc "Monitors the exact account process."
  @spec monitor(Invitation.t() | ua() | Call.t() | Probe.t() | Binding.t() | Sipper.Transfer.t()) ::
          reference() | nil
  def monitor(%Invitation{} = invitation), do: Process.monitor(Invitation.account(invitation))
  def monitor(%Sipper.Transfer{account: pid}), do: Process.monitor(pid)
  def monitor(%Binding{account: pid}), do: Process.monitor(pid)
  def monitor(%Call{account: pid}), do: Process.monitor(pid)
  def monitor(ua), do: Account.monitor(ua)

  @doc """
  Stops admissions, releases the transport and stops the account.

  Pending operations receive no new events after the stop. The caller must use
  its monitor for the terminal fallback.
  """
  @spec close(ua(), timeout()) :: :ok | {:error, Error.t()}
  def close(ua, timeout \\ 65_000) do
    Account.close(ua, timeout)
  end
end
