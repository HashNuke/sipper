defmodule Sipper.Trunk do
  @moduledoc false
  alias Sipper.{Address, Endpoint, Error, Invitation, Message, OfferAnswer, URI}
  alias Sipper.Transport.UDP
  alias Sipper.TrunkDialog
  alias Sipper.TrunkRoute
  @type source :: Invitation.peer() | {:tls, :ssl.sslsocket()}
  @type lease :: {:ets.tid(), :atomics.atomics_ref()} | nil
  @type phase :: :new | :pending | :accepted | :ended
  @type event :: :invite | :ring | :accept | :decline | :expire | :cancel
  @type entry :: pending() | accepted() | replay()
  @typep dialog_id :: {binary(), binary(), binary()}
  @type pending :: %{
          peer: source(),
          handle: Invitation.t(),
          owner: pid(),
          key: term(),
          timer: reference(),
          deadline: integer(),
          expiry: 480 | 487,
          monitor: reference() | nil,
          life: nil,
          dialog_id: dialog_id() | nil,
          remote_seq: non_neg_integer(),
          phase: :pending
        }
  @type accepted :: %{
          peer: source(),
          handle: Invitation.t(),
          owner: pid(),
          key: term(),
          timer: reference(),
          deadline: integer(),
          expiry: 480 | 487,
          monitor: reference(),
          life: TrunkDialog.t(),
          dialog_id: dialog_id(),
          remote_seq: non_neg_integer(),
          phase: :accepted
        }
  @type replay :: %{
          peer: source(),
          handle: Invitation.t(),
          owner: pid(),
          key: term(),
          timer: reference(),
          deadline: integer(),
          expiry: 480 | 487,
          monitor: nil,
          life: TrunkDialog.t(),
          dialog_id: dialog_id(),
          remote_seq: non_neg_integer(),
          phase: :replay
        }
  @type t :: %{
          lease: lease(),
          peers: MapSet.t(Invitation.peer()),
          mode: TrunkRoute.mode(),
          dispatcher: pid() | nil,
          monitor: reference(),
          channel: :atomics.atomics_ref(),
          entry_limit: 1..1024,
          pending_limit: 1..128,
          timeout: pos_integer(),
          entries: %{reference() => entry()}
        }
  @type listen_result :: {:ok, 1..65_535} | {:error, Error.t()}

  # RFC 3261 §§9.2, 13.3.1 and RFC 6026 §7.1. Only a new transaction
  # can enter pending. CANCEL cannot reverse a committed final response.
  @spec transition(phase(), event()) :: phase()
  def transition(:new, :invite), do: :pending
  def transition(:pending, :accept), do: :accepted
  def transition(:pending, :cancel), do: :ended
  def transition(:pending, :decline), do: :ended
  def transition(:pending, :expire), do: :ended
  def transition(phase, _), do: phase

  # RFC 3261 §§13.3.1.4 and 15.1.2, RFC 5407 §3.2.1.
  @spec remote_end(phase(), boolean(), boolean()) :: :refuse | :wait_local | :replay | :finish
  def remote_end(:pending, _, _), do: :refuse
  def remote_end(:accepted, true, _), do: :wait_local
  def remote_end(:accepted, false, false), do: :replay
  def remote_end(_, _, _), do: :finish

  @spec early_bye(Endpoint.state(), entry()) :: Endpoint.state()
  def early_bye(state, entry), do: finish_state(state, entry, :cancel, :remote, 487)

  @spec after_ack(boolean(), boolean()) :: :bye | :connect
  def after_ack(false, true), do: :connect
  def after_ack(_, _), do: :bye

  @spec install(
          Endpoint.state(),
          pid(),
          Invitation.peer() | [Sipper.trunk_option()],
          keyword(),
          :atomics.atomics_ref(),
          lease()
        ) ::
          {listen_result(), Endpoint.state()}
  def install(
        %{routing: %{trunk: nil}} = state,
        dispatcher,
        peer,
        opts,
        channel,
        lease
      )
      when is_pid(dispatcher) and node(dispatcher) == node() and
             is_list(opts) do
    with {:ok, peers, mode, opts} <- TrunkRoute.policy(state.ip, peer, opts),
         {:ok, port} <- listener_port(state, lease, peers),
         true <- Process.alive?(dispatcher) and Keyword.keyword?(opts),
         [] <- Keyword.keys(opts) -- [:entry_limit, :pending_limit, :decision_timeout],
         entry_limit when entry_limit in 1..1024 <- Keyword.get(opts, :entry_limit, 128),
         pending_limit when pending_limit in 1..128 <- Keyword.get(opts, :pending_limit, 16),
         timeout when timeout in 1..30_000 <- Keyword.get(opts, :decision_timeout, 15_000) do
      monitor = Process.monitor(dispatcher, tag: :trunk_down)

      trunk = %{
        lease: lease,
        peers: MapSet.new(peers),
        mode: mode,
        dispatcher: dispatcher,
        monitor: monitor,
        channel: channel,
        entry_limit: entry_limit,
        pending_limit: pending_limit,
        timeout: timeout,
        entries: %{}
      }

      {{:ok, port}, put_in(state.routing.trunk, trunk)}
    else
      _ -> {{:error, Error.new(:invalid_option, :admit)}, state}
    end
  end

  def install(state, _, _, _, _, _), do: {{:error, Error.new(:invalid_option, :admit)}, state}

  @spec listener_port(Endpoint.state(), lease(), TrunkRoute.peers()) :: {:ok, 1..65_535} | :error
  defp listener_port(%{transport: :udp} = state, nil, _), do: {:ok, state.port}

  defp listener_port(%{transport: :tls} = state, lease, peers) do
    with {:ok, socket} <- registered_stream(lease),
         {peer, _} <- Endpoint.trunk_stream(state, socket),
         true <- peer in peers,
         {:ok, {_, port}} <- :ssl.sockname(socket) do
      {:ok, port}
    else
      _ -> :error
    end
  end

  defp listener_port(_, _, _), do: :error

  @spec registered_stream(lease()) :: {:ok, :ssl.sslsocket()} | :error
  defp registered_stream(nil), do: :error

  defp registered_stream({table, stop}) do
    with [{:ingress, socket, deadline}] <- :ets.lookup(table, :ingress),
         true <- is_integer(deadline) and now() < deadline and :atomics.get(stop, 1) == 0 do
      {:ok, socket}
    else
      _ -> :error
    end
  rescue
    ArgumentError -> :error
  end

  @spec stream_allowed?(boolean(), boolean(), boolean()) :: boolean()
  def stream_allowed?(true, true, _), do: true
  def stream_allowed?(true, _, true), do: true
  def stream_allowed?(_, _, _), do: false

  @spec allowed?(Endpoint.state(), source() | nil, term()) :: boolean()
  defp allowed?(state, pinned, {:tls, socket} = source) do
    trunk = state.routing.trunk

    case Endpoint.trunk_stream(state, socket) do
      {peer, _} ->
        listed = peer_allowed?(peer in trunk.peers, pinned, source)
        stream_allowed?(listed, pinned != nil, registered_stream(trunk.lease) == {:ok, socket})

      nil ->
        false
    end
  end

  defp allowed?(state, pinned, source),
    do: peer_allowed?(source in state.routing.trunk.peers, pinned, source)

  @spec permits?(Endpoint.state(), Message.t(), term(), term()) :: boolean()
  def permits?(%{routing: %{trunk: nil}}, _, _, _), do: true

  def permits?(state, req, source, match) do
    fresh = req.method == "INVITE" and Message.to_tag(req) == nil
    bound = match?({:ok, _, %{trunk_ref: _}}, match)

    entry = TrunkDialog.match_entry(state, req)
    pinned = fresh or bound or trunk_cancel?(state, req) or entry != nil
    peer = pinned_source(state, req, match, entry)
    allowed = allowed?(state, peer, source)

    authorized?(pinned, allowed) and
      valid_delivery?(pinned, req, source, match, state)
  end

  @spec pinned_source(Endpoint.state(), Message.t(), term(), entry() | nil) ::
          source() | nil
  defp pinned_source(_, _, _, %{peer: peer}), do: peer
  defp pinned_source(_, _, {:ok, _, %{source: peer}}, _), do: peer

  defp pinned_source(state, %{method: "CANCEL"} = req, _, _) do
    case original(state, req) do
      %{trunk_ref: _, source: peer} -> peer
      _ -> nil
    end
  end

  defp pinned_source(_, _, _, _), do: nil

  @spec peer_allowed?(boolean(), source() | nil, term()) :: boolean()
  def peer_allowed?(true, nil, _), do: true
  def peer_allowed?(true, peer, peer), do: true
  def peer_allowed?(_, _, _), do: false

  @spec authorized?(boolean(), boolean()) :: boolean()
  def authorized?(true, same), do: same
  def authorized?(false, _), do: true

  @spec valid_delivery?(boolean(), Message.t(), term(), term(), Endpoint.state()) :: boolean()
  defp valid_delivery?(false, _, _, _, _), do: true

  defp valid_delivery?(true, req, source, match, state) do
    cancel = cancellation(state, req)
    reserved = cancel == :matched or TrunkDialog.reserved?(state, req)

    TrunkRoute.via?(req, state.routing.trunk.mode) and safe_via?(req, source) and
      cancel != :invalid and
      capacity?(match != :error, reserved, map_size(state.servers) < 512)
  end

  # RFC 3261 §9.2. Each admitted INVITE can add at most one CANCEL
  # transaction, keyed by its branch and sent-by, even at capacity.
  @spec capacity?(boolean(), boolean(), boolean()) :: boolean()
  def capacity?(true, _, _), do: true
  def capacity?(_, true, _), do: true
  def capacity?(_, _, room), do: room

  @spec cancellation(Endpoint.state(), Message.t()) :: :matched | :invalid | :ordinary
  defp cancellation(state, %{method: "CANCEL"} = req) do
    with true <- Endpoint.valid_request_identity?(req),
         {:ok, n} <- Endpoint.remote_sequence(req) do
      match_cancel(original(state, req), req, n)
    else
      _ -> :invalid
    end
  end

  defp cancellation(_, _), do: :ordinary

  @spec match_cancel(map() | nil, Message.t(), non_neg_integer()) ::
          :matched | :invalid | :ordinary
  defp match_cancel(%{trunk_ref: _, request: invite}, req, n) do
    if Endpoint.remote_sequence(invite) == {:ok, n} and
         same_uri?(req.request_uri, invite.request_uri) and
         Message.call_id(req) == Message.call_id(invite) and
         Enum.all?(["From", "To"], &party?(Message.get(req, &1), Message.get(invite, &1))),
       do: :matched,
       else: :invalid
  end

  defp match_cancel(_, _, _), do: :ordinary

  # RFC 3261 §§19.1.4, 20.20 and 20.39. Display names, brackets
  # and extension parameters present on only one side do not identify a party.
  @spec party?(binary(), binary()) :: boolean()
  defp party?(a, b) do
    with %Address{} = left <- Address.parse(a), %Address{} = right <- Address.parse(b) do
      same_party?(
        same_uri?(Address.uri_string(left), Address.uri_string(right)),
        Message.address_tags(a) == Message.address_tags(b),
        compatible?(left.params, right.params)
      )
    else
      _ -> false
    end
  end

  @spec same_party?(boolean(), boolean(), boolean()) :: boolean()
  def same_party?(_, false, _), do: false
  def same_party?(true, true, true), do: true
  def same_party?(_, _, _), do: false

  @spec same_uri?(binary(), binary()) :: boolean()
  defp same_uri?(a, b), do: a == b or Sipper.BindingGrant.matches?(a, b)

  @typep params :: [{binary(), binary() | nil}]
  @spec compatible?(params(), params()) :: boolean()
  defp compatible?(left, right) do
    fold = fn {k, v} -> {String.downcase(k, :ascii), v && String.downcase(v, :ascii)} end
    shared = Map.new(right, fold)
    Enum.all?(Map.new(left, fold), fn {k, v} -> Map.get(shared, k, v) == v end)
  end

  @spec original(Endpoint.state(), Message.t()) :: map() | nil
  defp original(state, req) do
    via = Message.top_via_sent_by(req)
    state.servers[{Message.top_via_branch(req), via && via.host, via && via.port, "INVITE"}]
  end

  @spec trunk_cancel?(Endpoint.state(), Message.t()) :: boolean()
  defp trunk_cancel?(state, %{method: "CANCEL"} = req) do
    is_nil(Message.to_tag(req)) or match?(%{trunk_ref: _}, original(state, req))
  end

  defp trunk_cancel?(_, _), do: false

  @spec safe_via?(Message.t(), source()) :: boolean()
  defp safe_via?(request, peer) do
    with value when is_binary(value) <- Message.top_via_value(request),
         [_ | params] <- Message.split_unquoted(value, ?;),
         [branch] <-
           Enum.filter(params, &Regex.match?(~r/\A[ \t]*branch(?:[ \t]*=|[ \t]*\z)/i, &1)),
         true <-
           Regex.match?(
             ~r/\A[ \t]*(?i:branch)[ \t]*=[ \t]*z9hG4bK[a-zA-Z0-9.!%*_+'~\x60-]+[ \t]*\z/,
             branch
           ),
         %{transport: transport} <- Message.parse_via(value) do
      return_path?(request, peer, transport)
    else
      _ -> false
    end
  end

  @spec return_path?(Message.t(), source(), binary()) :: boolean()
  defp return_path?(_, {:tls, _}, "TLS"), do: true
  defp return_path?(_, {:tls, _}, _), do: false

  defp return_path?(request, {ip, port} = peer, "UDP") do
    response =
      UDP.add_received_rport(Message.response(request, 100, "Trying"), request, ip, port)

    UDP.response_destination(response, peer) == {:ok, peer}
  end

  defp return_path?(_, _, _), do: false

  @typep origin :: {Invitation.peer(), binary() | nil}
  @spec origin(Endpoint.state(), source()) :: origin() | nil
  defp origin(state, {:tls, socket}), do: Endpoint.trunk_stream(state, socket)
  defp origin(_, peer), do: {peer, nil}

  @spec invite(Endpoint.state(), term(), Message.t()) :: Endpoint.state()
  def invite(state, key, req) do
    record = state.servers[key]
    trunk = state.routing.trunk
    offer = OfferAnswer.description(req)
    sequence = Endpoint.remote_sequence(req)
    expires = expiry(req, record.started_at, trunk.timeout)
    sender = origin(state, record.source)

    cond do
      is_nil(sender) ->
        refuse(state, key, 503)

      sequence == :error or not valid?(req) or expires == :error ->
        refuse(state, key, 400)

      merged?(state, key, req) ->
        refuse(state, key, 482)

      rejected =
          refusal(req, offer, trunk, elem(sender, 0), state.transport) ->
        refuse(state, key, rejected)

      true ->
        {:ok, number} = sequence
        dispatch(state, key, req, offer, expires, number, sender)
    end
  end

  @spec refusal(Message.t(), OfferAnswer.description() | nil, t(), Invitation.peer(), :udp | :tls) ::
          integer() | nil
  defp refusal(req, offer, trunk, source, transport) do
    supported = offer != nil and Message.get(req, "Content-Encoding") == nil
    body = body_status(req.body != "", supported, optional?(req))

    cond do
      status = TrunkRoute.refusal(req, source, trunk.mode, transport) -> status
      body != nil -> body
      not available?(trunk) -> 503
      true -> nil
    end
  end

  # RFC 3261 §8.2.3 and RFC 5621 §9.3
  @spec body_status(boolean(), boolean(), boolean()) :: 415 | 488 | nil
  def body_status(_, false, true), do: 488
  def body_status(false, _, _), do: 488
  def body_status(_, false, _), do: 415
  def body_status(_, _, _), do: nil

  # RFC 5621 §§8.4 and 9.3. Neither BYE nor OPTIONS consumes a body
  # in this profile. Ignore only content marked optional.
  @spec dialog_body?(Message.t()) :: boolean()
  def dialog_body?(req), do: dialog_body?(req.body != "", optional?(req))

  @spec dialog_body?(boolean(), boolean()) :: boolean()
  def dialog_body?(_, true), do: true
  def dialog_body?(present, false), do: not present

  @spec optional?(Message.t()) :: boolean()
  defp optional?(req) do
    with [value] <- Message.get_all(req, "Content-Disposition"),
         handling when is_binary(handling) <- Message.parameter(value, "handling") do
      String.downcase(handling) == "optional"
    else
      _ -> false
    end
  end

  @doc false
  @spec entry_available?(non_neg_integer(), 1..1024) :: boolean()
  def entry_available?(count, limit), do: count < limit

  @spec available?(t()) :: boolean()
  defp available?(t),
    do:
      :atomics.get(t.channel, 1) == 0 and is_pid(t.dispatcher) and Process.alive?(t.dispatcher) and
        entry_available?(map_size(t.entries), t.entry_limit) and
        Enum.count(t.entries, fn {_, entry} -> entry.phase == :pending end) < t.pending_limit

  @spec valid?(Message.t()) :: boolean()
  defp valid?(req) do
    Message.call_id(req) not in [nil, ""] and Message.from_tag(req) not in [nil, ""] and
      match?(%URI{scheme: "sip", password: nil}, URI.parse(req.request_uri)) and
      Enum.all?(["From", "To"], fn h -> Address.parse(Message.get(req, h)) != nil end)
  end

  @spec merged?(Endpoint.state(), term(), Message.t()) :: boolean()
  defp merged?(state, key, req) do
    Enum.any?(state.servers, fn {k, record} ->
      k != key and record.request.method == "INVITE" and Message.to_tag(record.request) == nil and
        Message.call_id(req) == Message.call_id(record.request) and
        Message.from_tag(req) == Message.from_tag(record.request) and
        Message.cseq(req) == Message.cseq(record.request)
    end)
  end

  @spec expiry(Message.t(), integer(), pos_integer()) :: {integer(), 480 | 487} | :error
  defp expiry(req, start, timeout) do
    case Message.get_all(req, "Expires") do
      [] ->
        {start + timeout, 480}

      [raw] ->
        if Regex.match?(~r/\A[0-9]{1,10}\z/, raw) do
          lifetime(start, String.to_integer(raw) * 1000, timeout)
        else
          :error
        end

      _ ->
        :error
    end
  end

  @spec lifetime(integer(), non_neg_integer(), pos_integer()) :: {integer(), 480 | 487}
  defp lifetime(start, duration, timeout) when duration <= timeout, do: {start + duration, 487}
  defp lifetime(start, _, timeout), do: {start + timeout, 480}

  @spec dispatch(
          Endpoint.state(),
          term(),
          Message.t(),
          {binary(), binary()},
          {integer(), 480 | 487},
          non_neg_integer(),
          origin()
        ) ::
          Endpoint.state()
  defp dispatch(state, key, req, offer, {deadline, status}, number, {peer, identity}) do
    record = state.servers[key]
    phase = Map.get(record, :phase, :new)

    cond do
      transition(phase, :invite) == phase ->
        state

      now() >= deadline ->
        refuse(state, key, status)

      true ->
        {:managed, account} = state.handler
        invitation = Invitation.new(account, self())
        ref = Invitation.correlation(invitation)
        timer = :erlang.start_timer(deadline, self(), {:invitation, ref}, abs: true)

        entry = %{
          peer: record.source,
          handle: invitation,
          owner: state.routing.trunk.dispatcher,
          key: key,
          timer: timer,
          deadline: deadline,
          expiry: status,
          monitor: nil,
          life: nil,
          dialog_id: nil,
          remote_seq: number,
          phase: :pending
        }

        meta = %{
          attempt: ref,
          target: req.request_uri,
          reported_from: Message.get(req, "From"),
          reported_to: Message.get(req, "To"),
          peer: peer,
          transport: state.transport,
          verified_identity: identity,
          offer: offer,
          deadline: deadline
        }

        notify(state, entry, {:sipper_incoming, invitation, meta})
        state = put_in(state.servers[key], Map.merge(record, %{trunk_ref: ref, phase: :pending}))
        put_in(state.routing.trunk.entries[ref], entry)
    end
  end

  @spec command(Endpoint.state(), Invitation.t(), Invitation.action(), pid()) ::
          {Invitation.result(), Endpoint.state()}
  def command(state, invitation, action, caller) do
    case get_in(state.routing.trunk, [:entries, Invitation.correlation(invitation)]) do
      %{phase: :replay} -> error(state, :stale_handle)
      %{handle: ^invitation, owner: ^caller} = entry -> decide(state, entry, action)
      %{handle: ^invitation} -> {{:error, Error.new(:not_owner, :invite)}, state}
      _ -> {{:error, Error.new(:stale_handle, :invite)}, state}
    end
  end

  @spec decide(Endpoint.state(), entry(), Invitation.action()) ::
          {Invitation.result(), Endpoint.state()}
  defp decide(state, %{phase: :accepted} = entry, :hangup),
    do: {:ok, TrunkDialog.stop(state, entry, :local)}

  defp decide(state, %{phase: :accepted}, _), do: error(state, :stale_handle)

  defp decide(state, entry, action) do
    cond do
      :atomics.get(state.routing.trunk.channel, 1) != 0 ->
        error(state, :closing)

      now() >= entry.deadline ->
        error(expire(state, entry), :expired_exchange)

      not Process.alive?(entry.owner) ->
        error(finish_state(state, entry, :decline, :owner_down, 480), :stale_handle)

      true ->
        pending(state, entry, action)
    end
  end

  @spec pending(Endpoint.state(), entry(), Invitation.action()) ::
          {Invitation.result(), Endpoint.state()}
  defp pending(state, entry, :ring) do
    {result, state} = Endpoint.trunk_response(state, entry.key, 180)
    record = state.servers[entry.key]
    id = {Message.call_id(record.request), record.to_tag, Message.from_tag(record.request)}

    {result,
     put_in(state.routing.trunk.entries[Invitation.correlation(entry.handle)].dialog_id, id)}
  end

  defp pending(state, entry, action) when action in [:busy, :declined],
    do: finish(state, entry, :decline, action, if(action == :busy, do: 486, else: 603))

  defp pending(state, %{monitor: nil} = entry, {:assign, pid})
       when is_pid(pid) and node(pid) == node() do
    if Process.alive?(pid) do
      entry = %{entry | owner: pid, monitor: Process.monitor(pid, tag: :trunk_down)}
      notify(state, entry, {:sipper_invitation, entry.handle, :assigned})
      {:ok, put_in(state.routing.trunk.entries[Invitation.correlation(entry.handle)], entry)}
    else
      error(state, :invalid_option)
    end
  end

  defp pending(state, %{monitor: m}, {:assign, _}) when is_reference(m),
    do: error(state, :stale_handle)

  defp pending(state, %{monitor: nil}, {:accept, _}), do: error(state, :not_owner)

  defp pending(state, entry, {:accept, b}) when is_binary(b) and b != "",
    do: TrunkDialog.accept(state, entry, b)

  defp pending(state, _, _), do: error(state, :invalid_option)

  @spec error(Endpoint.state(), Error.kind()) :: {Invitation.result(), Endpoint.state()}
  defp error(state, kind), do: {{:error, Error.new(kind, :invite)}, state}

  @spec cancel(Endpoint.state(), reference()) :: Endpoint.state()
  def cancel(state, ref) do
    case state.routing.trunk.entries[ref] do
      nil -> state
      entry -> finish_state(state, entry, :cancel, :cancelled, 487)
    end
  end

  @spec timeout(Endpoint.state(), reference(), reference()) :: Endpoint.state()
  def timeout(state, ref, timer) do
    case get_in(state.routing.trunk, [:entries, ref]) do
      %{timer: ^timer, phase: phase} = entry when phase in [:accepted, :replay] ->
        TrunkDialog.tick(state, entry)

      %{timer: ^timer} = entry ->
        expire(state, entry)

      _ ->
        state
    end
  end

  @spec expire(Endpoint.state(), entry()) :: Endpoint.state()
  defp expire(state, entry), do: finish_state(state, entry, :expire, :expired, entry.expiry)

  @spec down(Endpoint.state(), reference()) :: Endpoint.state()
  def down(%{routing: %{trunk: nil}} = state, _), do: state

  def down(state, monitor) do
    t = state.routing.trunk

    if t.monitor == monitor do
      state = put_in(state.routing.trunk.dispatcher, nil)
      retire(state, nil, :owner_down)
    else
      retire(state, monitor, :owner_down)
    end
  end

  @spec drain(Endpoint.state()) :: Endpoint.state()
  def drain(state), do: retire(put_in(state.routing.trunk.dispatcher, nil), :all, :closing)

  @spec retire(Endpoint.state(), :all | reference() | nil, Invitation.reason()) ::
          Endpoint.state()
  defp retire(state, monitor, reason) do
    Enum.reduce(state.routing.trunk.entries, state, fn {_, entry}, acc ->
      cond do
        entry.phase == :replay or (monitor != :all and monitor != entry.monitor) -> acc
        entry.phase == :pending -> finish_state(acc, entry, :decline, reason, 480)
        true -> TrunkDialog.stop(acc, entry, reason)
      end
    end)
  end

  @spec finish_state(Endpoint.state(), entry(), event(), Invitation.reason(), integer()) ::
          Endpoint.state()
  defp finish_state(state, entry, event, reason, status) do
    {_result, state} = finish(state, entry, event, reason, status)
    state
  end

  @spec finish(Endpoint.state(), entry(), event(), Invitation.reason(), integer()) ::
          {Invitation.result(), Endpoint.state()}
  defp finish(state, entry, event, reason, status) do
    if entry.phase == :pending and transition(entry.phase, event) == :ended do
      if entry.monitor, do: Process.demonitor(entry.monitor, [:flush])
      Process.cancel_timer(entry.timer)
      {result, state} = Endpoint.trunk_response(state, entry.key, status)
      notify(state, entry, {:sipper_invitation, entry.handle, {:ending, reason}})
      cleanup = if result == :ok, do: :final_sent, else: :unconfirmed
      notify(state, entry, {:sipper_invitation, entry.handle, {:ended, reason, cleanup}})
      state = put_in(state.servers[entry.key].phase, :ended)

      {result,
       update_in(
         state.routing.trunk.entries,
         &Map.delete(&1, Invitation.correlation(entry.handle))
       )}
    else
      {{:error, Error.new(:stale_handle, :invite)}, state}
    end
  end

  @spec notify(Endpoint.state(), entry(), Invitation.message()) :: :ok
  def notify(state, entry, message) do
    send(
      Invitation.account(entry.handle),
      {:trunk_event, state.routing.trunk.channel, entry.owner, message}
    )

    :ok
  end

  @spec refuse(Endpoint.state(), term(), integer()) :: Endpoint.state()
  defp refuse(state, key, status), do: elem(Endpoint.trunk_response(state, key, status), 1)

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
