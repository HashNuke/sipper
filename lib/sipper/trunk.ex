defmodule Sipper.Trunk do
  @moduledoc false
  alias Sipper.{Address, Dialog, Endpoint, Error, Invitation, Message, OfferAnswer, URI}
  alias Sipper.Transport.UDP
  alias Sipper.TrunkDialog
  @ip {127, 0, 0, 1}
  @type phase :: :new | :pending | :accepted | :ended
  @type event :: :invite | :ring | :accept | :decline | :expire | :cancel
  @type entry :: %{
          handle: Invitation.t(),
          owner: pid(),
          key: term(),
          timer: reference(),
          deadline: integer(),
          expiry: 480 | 487,
          monitor: reference() | nil,
          life: TrunkDialog.t() | nil,
          dialog_id: {binary(), binary(), binary()} | nil,
          remote_seq: non_neg_integer(),
          phase: phase()
        }
  @type t :: %{
          peer: Invitation.peer(),
          dispatcher: pid() | nil,
          monitor: reference(),
          channel: reference(),
          limit: pos_integer(),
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

  @spec early_bye(Endpoint.t(), entry()) :: Endpoint.t()
  def early_bye(state, e), do: elem(finish(state, e, :cancel, :remote, 487), 1)

  @spec after_ack(boolean(), boolean()) :: :bye | :connect
  def after_ack(false, true), do: :connect
  def after_ack(_, _), do: :bye

  @spec install(Endpoint.t(), pid(), Invitation.peer(), keyword(), reference()) ::
          {listen_result(), Endpoint.t()}
  def install(
        %{routing: %{trunk: nil}, transport: :udp, ip: @ip} = state,
        dispatcher,
        {@ip, port} = peer,
        opts,
        channel
      )
      when is_pid(dispatcher) and node(dispatcher) == node() and port in 1..65_535 and
             is_list(opts) do
    with true <- Process.alive?(dispatcher) and Keyword.keyword?(opts),
         [] <- Keyword.keys(opts) -- [:pending_limit, :decision_timeout],
         limit when limit in 1..128 <- Keyword.get(opts, :pending_limit, 16),
         timeout when timeout in 1..30_000 <- Keyword.get(opts, :decision_timeout, 15_000) do
      monitor = Process.monitor(dispatcher, tag: :trunk_down)

      trunk = %{
        peer: peer,
        dispatcher: dispatcher,
        monitor: monitor,
        channel: channel,
        limit: limit,
        timeout: timeout,
        entries: %{}
      }

      {{:ok, state.port}, put_in(state.routing.trunk, trunk)}
    else
      _ -> {{:error, Error.new(:invalid_option, :admit)}, state}
    end
  end

  def install(state, _, _, _, _), do: {{:error, Error.new(:invalid_option, :admit)}, state}

  @spec permits?(Endpoint.t(), Message.t(), term(), term()) :: boolean()
  def permits?(%{routing: %{trunk: nil}}, _, _, _), do: true

  def permits?(state, req, source, match) do
    fresh = req.method == "INVITE" and Message.to_tag(req) == nil
    bound = match?({:ok, _, %{trunk_ref: _}}, match)

    pinned =
      fresh or bound or trunk_cancel?(state, req) or TrunkDialog.match_entry(state, req) != nil

    authorized?(pinned, source == state.routing.trunk.peer) and
      valid_delivery?(pinned, req, source, match, state)
  end

  @spec authorized?(boolean(), boolean()) :: boolean()
  def authorized?(true, same), do: same
  def authorized?(false, _), do: true

  @spec valid_delivery?(boolean(), Message.t(), term(), term(), Endpoint.t()) :: boolean()
  defp valid_delivery?(false, _, _, _, _), do: true

  defp valid_delivery?(true, req, source, match, state) do
    cancel = cancellation(state, req)
    reserved = cancel == :matched or TrunkDialog.reserved?(state, req)

    safe_via?(req, source) and cancel != :invalid and
      capacity?(match != :error, reserved, map_size(state.servers) < 512)
  end

  # RFC 3261 §9.2. Each admitted INVITE can add at most one CANCEL
  # transaction, keyed by its branch and sent-by, even at capacity.
  @spec capacity?(boolean(), boolean(), boolean()) :: boolean()
  def capacity?(true, _, _), do: true
  def capacity?(_, true, _), do: true
  def capacity?(_, _, room), do: room

  @spec cancellation(Endpoint.t(), Message.t()) :: :matched | :invalid | :ordinary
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

  @spec original(Endpoint.t(), Message.t()) :: map() | nil
  defp original(state, req) do
    via = Message.top_via_sent_by(req)
    state.servers[{Message.top_via_branch(req), via && via.host, via && via.port, "INVITE"}]
  end

  @spec trunk_cancel?(Endpoint.t(), Message.t()) :: boolean()
  defp trunk_cancel?(state, %{method: "CANCEL"} = req) do
    is_nil(Message.to_tag(req)) or match?(%{trunk_ref: _}, original(state, req))
  end

  defp trunk_cancel?(_, _), do: false

  @spec safe_via?(Message.t(), Invitation.peer()) :: boolean()
  defp safe_via?(request, {ip, port} = peer) do
    with [value] <- Message.get_all(request, "Via"),
         [_] <- Message.split_unquoted(value, ?,),
         [_ | params] <- Message.split_unquoted(value, ?;),
         [branch] <-
           Enum.filter(params, &Regex.match?(~r/\A[ \t]*branch(?:[ \t]*=|[ \t]*\z)/i, &1)),
         true <-
           Regex.match?(
             ~r/\A[ \t]*(?i:branch)[ \t]*=[ \t]*z9hG4bK[a-zA-Z0-9.!%*_+'~\x60-]+[ \t]*\z/,
             branch
           ),
         %{transport: "UDP"} <- Message.parse_via(Message.top_via_value(request)) do
      response =
        UDP.add_received_rport(Message.response(request, 100, "Trying"), request, ip, port)

      UDP.response_destination(response, peer) == {:ok, peer}
    else
      _ -> false
    end
  end

  @spec invite(Endpoint.t(), term(), Message.t()) :: Endpoint.t()
  def invite(state, key, req) do
    record = state.servers[key]
    trunk = state.routing.trunk
    offer = OfferAnswer.description(req)
    expires = expiry(req, record.started_at, trunk.timeout)

    cond do
      not valid?(req) or expires == :error ->
        refuse(state, key, 400)

      merged?(state, key, req) ->
        refuse(state, key, 482)

      rejected = refusal(req, offer, trunk) ->
        refuse(state, key, rejected)

      true ->
        dispatch(state, key, req, offer, expires)
    end
  end

  @spec refusal(Message.t(), OfferAnswer.description() | nil, t()) :: integer() | nil
  defp refusal(req, offer, trunk) do
    supported = offer != nil and Message.get(req, "Content-Encoding") == nil
    body = body_status(req.body != "", supported, optional?(req))

    cond do
      Message.get(req, "Record-Route") != nil or Message.get(req, "Route") != nil -> 403
      body != nil -> body
      not contact?(req, trunk.peer) -> 400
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

  @spec available?(t()) :: boolean()
  defp available?(t),
    do:
      :atomics.get(t.channel, 1) == 0 and is_pid(t.dispatcher) and Process.alive?(t.dispatcher) and
        map_size(t.entries) < 128 and
        Enum.count(t.entries, fn {_, e} -> e.phase == :pending end) < t.limit

  @spec valid?(Message.t()) :: boolean()
  defp valid?(req) do
    match?({:ok, _}, Endpoint.remote_sequence(req)) and
      Message.call_id(req) not in [nil, ""] and Message.from_tag(req) not in [nil, ""] and
      match?(%URI{scheme: "sip", password: nil}, URI.parse(req.request_uri)) and
      Enum.all?(["From", "To"], fn h -> Address.parse(Message.get(req, h)) != nil end)
  end

  @spec merged?(Endpoint.t(), term(), Message.t()) :: boolean()
  defp merged?(state, key, req) do
    Enum.any?(state.servers, fn {k, r} ->
      k != key and r.request.method == "INVITE" and Message.to_tag(r.request) == nil and
        Message.call_id(req) == Message.call_id(r.request) and
        Message.from_tag(req) == Message.from_tag(r.request) and
        Message.cseq(req) == Message.cseq(r.request)
    end)
  end

  @spec contact?(Message.t(), Invitation.peer()) :: boolean()
  defp contact?(req, {@ip, port}) do
    with [c] <- Message.get_all(req, "Contact"),
         [_] <- Address.split_list(c),
         target when is_binary(target) <- Dialog.remote_target(req),
         %URI{
           scheme: "sip",
           host: "127.0.0.1",
           port: ^port,
           password: nil,
           headers: [],
           params: params
         } <- URI.parse(target) do
      case params do
        [] ->
          true

        [{name, v}] when is_binary(v) ->
          String.downcase(name) == "transport" and String.downcase(v) == "udp"

        _ ->
          false
      end
    else
      _ -> false
    end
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

  @spec dispatch(Endpoint.t(), term(), Message.t(), {binary(), binary()}, {integer(), 480 | 487}) ::
          Endpoint.t()
  defp dispatch(state, key, req, offer, {deadline, status}) do
    record = state.servers[key]
    phase = Map.get(record, :phase, :new)

    cond do
      transition(phase, :invite) == phase ->
        state

      now() >= deadline ->
        refuse(state, key, status)

      true ->
        {:managed, account} = state.handler
        ref = make_ref()
        i = %Invitation{account: account, endpoint: self(), ref: ref}
        timer = :erlang.start_timer(deadline, self(), {:invitation, ref}, abs: true)

        entry = %{
          handle: i,
          owner: state.routing.trunk.dispatcher,
          key: key,
          timer: timer,
          deadline: deadline,
          expiry: status,
          monitor: nil,
          life: nil,
          dialog_id: nil,
          remote_seq: elem(Endpoint.remote_sequence(req), 1),
          phase: :pending
        }

        meta = %{
          attempt: ref,
          target: req.request_uri,
          reported_from: Message.get(req, "From"),
          peer: record.source,
          transport: :udp,
          verified_identity: nil,
          offer: offer,
          deadline: deadline
        }

        notify(state, entry, {:sipper_incoming, i, meta})
        state = put_in(state.servers[key], Map.merge(record, %{trunk_ref: ref, phase: :pending}))
        put_in(state.routing.trunk.entries[ref], entry)
    end
  end

  @spec command(Endpoint.t(), Invitation.t(), Invitation.action(), pid()) ::
          {Invitation.result(), Endpoint.t()}
  def command(state, i, action, caller) do
    case get_in(state.routing.trunk, [:entries, i.ref]) do
      %{phase: :ended} -> error(state, :stale_handle)
      %{handle: ^i, owner: ^caller} = e -> decide(state, e, action)
      %{handle: ^i} -> {{:error, Error.new(:not_owner, :invite)}, state}
      _ -> {{:error, Error.new(:stale_handle, :invite)}, state}
    end
  end

  @spec decide(Endpoint.t(), entry(), Invitation.action()) :: {Invitation.result(), Endpoint.t()}
  defp decide(state, %{phase: :accepted} = e, :hangup),
    do: {:ok, TrunkDialog.stop(state, e, :local)}

  defp decide(state, %{phase: :accepted}, _), do: error(state, :stale_handle)

  defp decide(state, e, action) do
    cond do
      :atomics.get(state.routing.trunk.channel, 1) != 0 ->
        error(state, :closing)

      now() >= e.deadline ->
        error(expire(state, e), :expired_exchange)

      not Process.alive?(e.owner) ->
        error(elem(finish(state, e, :decline, :owner_down, 480), 1), :stale_handle)

      true ->
        pending(state, e, action)
    end
  end

  @spec pending(Endpoint.t(), entry(), Invitation.action()) :: {Invitation.result(), Endpoint.t()}
  defp pending(state, e, :ring) do
    {result, state} = Endpoint.trunk_response(state, e.key, 180)
    record = state.servers[e.key]
    id = {Message.call_id(record.request), record.to_tag, Message.from_tag(record.request)}
    {result, put_in(state.routing.trunk.entries[e.handle.ref].dialog_id, id)}
  end

  defp pending(state, e, action) when action in [:busy, :declined],
    do: finish(state, e, :decline, action, if(action == :busy, do: 486, else: 603))

  defp pending(state, %{monitor: nil} = e, {:assign, pid})
       when is_pid(pid) and node(pid) == node() do
    if Process.alive?(pid) do
      e = %{e | owner: pid, monitor: Process.monitor(pid, tag: :trunk_down)}
      notify(state, e, {:sipper_invitation, e.handle, :assigned})
      {:ok, put_in(state.routing.trunk.entries[e.handle.ref], e)}
    else
      error(state, :invalid_option)
    end
  end

  defp pending(state, %{monitor: m}, {:assign, _}) when is_reference(m),
    do: error(state, :stale_handle)

  defp pending(state, %{monitor: nil}, {:accept, _}), do: error(state, :not_owner)

  defp pending(state, e, {:accept, b}) when is_binary(b) and b != "",
    do: TrunkDialog.accept(state, e, b)

  defp pending(state, _, _), do: error(state, :invalid_option)

  @spec error(Endpoint.t(), Error.kind()) :: {Invitation.result(), Endpoint.t()}
  defp error(state, kind), do: {{:error, Error.new(kind, :invite)}, state}

  @spec cancel(Endpoint.t(), reference()) :: Endpoint.t()
  def cancel(state, ref) do
    case state.routing.trunk.entries[ref] do
      nil -> state
      e -> elem(finish(state, e, :cancel, :cancelled, 487), 1)
    end
  end

  @spec timeout(Endpoint.t(), reference(), reference()) :: Endpoint.t()
  def timeout(state, ref, timer) do
    case get_in(state.routing.trunk, [:entries, ref]) do
      %{timer: ^timer, phase: phase} = e when phase in [:accepted, :ended] ->
        TrunkDialog.tick(state, e)

      %{timer: ^timer} = e ->
        expire(state, e)

      _ ->
        state
    end
  end

  @spec expire(Endpoint.t(), entry()) :: Endpoint.t()
  defp expire(state, e), do: elem(finish(state, e, :expire, :expired, e.expiry), 1)

  @spec down(Endpoint.t(), reference()) :: Endpoint.t()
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

  @spec drain(Endpoint.t()) :: Endpoint.t()
  def drain(state), do: retire(put_in(state.routing.trunk.dispatcher, nil), :all, :closing)

  @spec retire(Endpoint.t(), :all | reference() | nil, Invitation.reason()) :: Endpoint.t()
  defp retire(state, monitor, reason) do
    Enum.reduce(state.routing.trunk.entries, state, fn {_, e}, acc ->
      cond do
        e.phase == :ended or (monitor != :all and monitor != e.monitor) -> acc
        e.phase == :pending -> elem(finish(acc, e, :decline, reason, 480), 1)
        true -> TrunkDialog.stop(acc, e, reason)
      end
    end)
  end

  @spec finish(Endpoint.t(), entry(), event(), Invitation.reason(), integer()) ::
          {Invitation.result(), Endpoint.t()}
  defp finish(state, e, event, reason, status) do
    if transition(e.phase, event) == :ended and e.phase == :pending do
      if e.monitor, do: Process.demonitor(e.monitor, [:flush])
      Process.cancel_timer(e.timer)
      {result, state} = Endpoint.trunk_response(state, e.key, status)
      notify(state, e, {:sipper_invitation, e.handle, {:ending, reason}})
      cleanup = if result == :ok, do: :final_sent, else: :unconfirmed
      notify(state, e, {:sipper_invitation, e.handle, {:ended, reason, cleanup}})
      state = put_in(state.servers[e.key].phase, :ended)
      {result, update_in(state.routing.trunk.entries, &Map.delete(&1, e.handle.ref))}
    else
      {{:error, Error.new(:stale_handle, :invite)}, state}
    end
  end

  @spec notify(Endpoint.t(), entry(), Invitation.message()) :: :ok
  def notify(state, e, message) do
    send(e.handle.account, {:trunk_event, state.routing.trunk.channel, e.owner, message})
    :ok
  end

  @spec refuse(Endpoint.t(), term(), integer()) :: Endpoint.t()
  defp refuse(state, key, status), do: elem(Endpoint.trunk_response(state, key, status), 1)

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
