defmodule Sipper do
  @moduledoc """
  A pure Elixir SIP signaling library for building SIP clients and servers,
  independent of the underlying media stack.

  The managed API supervises one account process per identity. Applications
  monitor the account, own their calls and receive typed events from a single
  sender. Applications provide and interpret all SDP bytes and keep media
  processing outside Sipper.
  """

  alias Sipper.{Account, Attempt, Binding, Call, Error, Invitation, Probe}

  @type ua :: GenServer.server()
  @type answer_result ::
          {:ok, :connected | :answered | :declined | :reserved} | {:error, Error.t()}
  @type start_option ::
          {:name, atom()}
          | {:account, keyword()}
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
  host and port. Supply an IPv6 host without brackets. Discovery uses
  the built-in resolver.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    Account.start_link(opts)
  end

  @doc """
  Returns a child specification for `start_link/1`.

  A supervised account requires an explicit local `:admin` process so that
  shutdown authority never follows a supervisor or script caller implicitly.
  """
  @spec child_spec(keyword()) :: Supervisor.child_spec()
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
  Enable incoming INVITEs from one pinned loopback UDP peer.
  Only the account administrator may install a dispatcher. The result
  is the existing UDP port. Set `:pending_limit` to 1..128 (default 16)
  and `:decision_timeout` to 1..30_000 ms (default 15_000).

  The dispatcher receives `{:sipper_incoming, invitation, admission}`.
  The current owner receives `{:sipper_invitation, invitation, event}`.
  Monitor the account before listening. If it goes down before an
  `:ended` event, cleanup is unconfirmed. An `:admission_unknown` error
  means installation may still succeed.
  """
  @spec listen(pid(), pid(), Invitation.peer(), keyword()) ::
          {:ok, 1..65_535} | {:error, Error.t()}
  def listen(ua, dispatcher, peer, opts \\ []) when is_pid(ua) do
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
  @spec submit_call(Attempt.t(), binary(), keyword(), 1..60_000) :: Attempt.result()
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
  @spec options(ua(), binary(), keyword()) :: {:ok, Probe.t()} | {:error, Error.t()}
  def options(ua, uri, opts \\ []) do
    Account.options(ua, uri, opts)
  end

  @doc """
  Starts a managed outbound call with an application-supplied offer.

  Pass a local account PID or registered atom. Events arrive as
  `{:sipper_call, call, event}` at the calling owner. Admission waits up to
  one second. A `:withdrawn` error proves no INVITE was authorized.
  With `:admission_unknown` an INVITE may have been sent. Do not retry
  automatically. Use `prepare_call/1` for correlation before submission.
  """
  @spec call(pid() | atom(), binary(), keyword()) :: {:ok, Call.t()} | {:error, Error.t()}
  def call(ua, uri, opts) do
    Account.call(ua, uri, opts)
  end

  @doc """
  Supplies an application answer on the account pinned by the call.

  For a reliable provisional offer, `{:ok, :answered}` means the PRACK was
  sent. Wait for the connected event after the successful INVITE and ACK.
  """
  @spec answer(Call.t(), reference(), term()) :: answer_result()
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
  @spec answer(ua(), Call.t(), reference(), term()) ::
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

  @doc "Sends an UPDATE on the named leg of a call started with update: true."
  @spec update(Call.t(), binary(), keyword()) :: {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  @spec update(ua(), Call.t(), term()) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  def update(%Call{account: ua} = call, leg, opts), do: update(ua, call, leg, opts)
  def update(ua, %Call{} = call, leg), do: update(ua, call, leg, [])

  @doc "Sends an UPDATE with one offer option, using :none for a bodyless request."
  @spec update(ua(), Call.t(), term(), keyword()) ::
          {:ok, Sipper.Exchange.t()} | {:error, Error.t()}
  def update(ua, call, leg, opts), do: Account.update(ua, call, leg, opts)

  @doc "Requests a blind transfer on a participating call. Acceptance and action outcome arrive separately."
  @spec refer(Call.t(), binary()) :: {:ok, Sipper.Transfer.t()} | {:error, Error.t()}
  def refer(%Call{} = call, target), do: refer(call, target, [])

  @doc "Requests blind transfer with an empty options list, or sends a legacy account-first REFER."
  @spec refer(Call.t(), binary(), keyword()) :: {:ok, Sipper.Transfer.t()} | {:error, Error.t()}
  @spec refer(ua(), Call.t(), binary()) :: {:ok, reference()} | {:error, Error.t()}
  def refer(%Call{} = call, target, opts),
    do: Sipper.CallFlow.command(call.account, call, {:transfer, target, opts})

  def refer(ua, call, target), do: Account.refer(ua, call, target)

  @doc "Accepts a pending REFER and reserves a separate call with the owner's offer."
  @spec accept_refer(Sipper.Transfer.t(), keyword()) :: {:ok, Call.t()} | {:error, Error.t()}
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

  @doc "Starts a managed registration binding."
  @spec register(ua(), keyword()) :: {:ok, Binding.t()} | {:error, Error.t()}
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
