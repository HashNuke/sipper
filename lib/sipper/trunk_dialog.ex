defmodule Sipper.TrunkDialog do
  @moduledoc false
  alias Sipper.{Address, Dialog, Endpoint, Error, Invitation, Message, Trunk}

  @type t :: %{
          dialog: Dialog.t(),
          final: Message.t(),
          until: integer(),
          interval: pos_integer(),
          acked: boolean(),
          remote_closed?: boolean(),
          ending: Invitation.reason() | nil,
          bye: reference() | nil
        }

  @spec accept(Endpoint.state(), Trunk.pending(), binary()) ::
          {Invitation.result(), Endpoint.state()}
  def accept(state, entry, body) do
    {result, state} = Endpoint.trunk_response(state, entry.key, 200, body)

    case result do
      :ok ->
        Process.cancel_timer(entry.timer)
        record = state.servers[entry.key]
        {n, _} = Message.cseq(record.request)

        dialog = %Dialog{
          call_id: Message.call_id(record.request),
          local_tag: record.to_tag,
          remote_tag: Message.from_tag(record.request),
          local_uri: Address.uri_string(Address.parse(Message.get(record.request, "To"))),
          remote_uri: Address.uri_string(Address.parse(Message.get(record.request, "From"))),
          remote_target: Dialog.remote_target(record.request),
          route_set: Sipper.TrunkRoute.routes(record.request),
          invite_cseq: n,
          state: :confirmed
        }

        life = %{
          dialog: dialog,
          final: record.tx.last_response,
          until: now() + 64 * state.t1,
          interval: state.t1,
          acked: false,
          remote_closed?: false,
          ending: nil,
          bye: nil
        }

        entry = %{
          entry
          | phase: Trunk.transition(entry.phase, :accept),
            life: life,
            dialog_id: {dialog.call_id, dialog.local_tag, dialog.remote_tag}
        }

        emit(state, entry, :accepted)
        state = put_in(state.servers[entry.key].phase, :accepted)
        {:ok, schedule(state, entry)}

      {:error, %Error{kind: :limit}} ->
        {result, state}

      {:error, error} ->
        Process.cancel_timer(entry.timer)
        {result, finish(state, entry, {:failed, error}, :unconfirmed)}
    end
  end

  @spec schedule(Endpoint.state(), Trunk.accepted() | Trunk.replay()) :: Endpoint.state()
  defp schedule(state, entry) do
    at = min(now() + entry.life.interval, entry.life.until)

    timer =
      :erlang.start_timer(at, self(), {:invitation, Invitation.correlation(entry.handle)},
        abs: true
      )

    store(state, %{entry | timer: timer})
  end

  # RFC 3261 §13.3.1.4. The UAS, independently of transaction Timer L,
  # retransmits the same response until ACK or the absolute 64*T1 cutoff.
  @spec tick(Endpoint.state(), Trunk.accepted() | Trunk.replay()) :: Endpoint.state()
  def tick(state, %{life: %{acked: true}}), do: state
  def tick(state, %{life: %{bye: ref}}) when is_reference(ref), do: state

  def tick(state, entry) do
    if now() >= entry.life.until do
      settle_ack(state, entry, false)
    else
      Endpoint.repeat_trunk(state, entry.life.final, entry.peer)
      schedule(state, put_in(entry.life.interval, min(2 * entry.life.interval, state.t2)))
    end
  end

  @spec reserved?(Endpoint.state(), Message.t()) :: boolean()
  def reserved?(_, %{method: "ACK"}), do: true

  def reserved?(state, %{method: "BYE"} = req) do
    with %{remote_seq: seq} <- match_entry(state, req),
         [] <- Message.get_all(req, "Require"),
         true <- Trunk.dialog_body?(req),
         true <- Endpoint.valid_request_identity?(req),
         {:ok, n} <- Endpoint.remote_sequence(req) do
      n > seq
    else
      _ -> false
    end
  end

  def reserved?(_, _), do: false

  @spec match_entry(Endpoint.state(), Message.t()) :: Trunk.entry() | nil
  def match_entry(%{routing: %{trunk: nil}}, _), do: nil

  def match_entry(state, req) do
    id = {Message.call_id(req), Message.to_tag(req), Message.from_tag(req)}

    Enum.find_value(state.routing.trunk.entries, fn
      {_, %{dialog_id: ^id, phase: :replay} = entry} -> if req.method == "ACK", do: entry
      {_, %{dialog_id: ^id, life: %{remote_closed?: true}}} -> nil
      {_, %{dialog_id: ^id} = entry} -> entry
      _ -> nil
    end)
  end

  @spec ack(Endpoint.state(), Message.t(), Trunk.entry()) :: Endpoint.state()
  def ack(state, _, %{phase: :pending}), do: state

  def ack(state, req, entry) do
    cond do
      entry.life.acked or entry.life.bye != nil ->
        state

      Endpoint.remote_sequence(req) != {:ok, entry.life.dialog.invite_cseq} ->
        state

      now() >= entry.life.until ->
        settle_ack(state, entry, false)

      true ->
        settle_ack(state, entry, true)
    end
  end

  @spec settle_ack(Endpoint.state(), Trunk.entry(), boolean()) :: Endpoint.state()
  defp settle_ack(state, %{phase: :replay} = entry, _) do
    Process.cancel_timer(entry.timer)

    send(
      Invitation.account(entry.handle),
      {:trunk_retired, state.routing.trunk.channel, Invitation.correlation(entry.handle)}
    )

    update_in(state.routing.trunk.entries, &Map.delete(&1, Invitation.correlation(entry.handle)))
  end

  defp settle_ack(state, entry, acked) do
    Process.cancel_timer(entry.timer)
    entry = put_in(entry.life.acked, acked)

    entry =
      cond do
        :atomics.get(state.routing.trunk.channel, 1) != 0 -> ending(state, entry, :closing)
        not Process.alive?(entry.owner) -> ending(state, entry, :owner_down)
        not acked -> ending(state, entry, :ack_timeout)
        true -> entry
      end

    case Trunk.after_ack(entry.life.ending != nil, acked) do
      :connect ->
        emit(state, entry, :connected)
        store(state, entry)

      :bye ->
        send_bye(state, entry)
    end
  end

  @spec stop(Endpoint.state(), Trunk.accepted(), Invitation.reason()) :: Endpoint.state()
  def stop(state, entry, reason) do
    entry = ending(state, entry, reason)

    cond do
      entry.life.bye != nil -> state
      entry.life.acked -> send_bye(state, entry)
      true -> store(state, entry)
    end
  end

  # RFC 3261 §§12.2.1, 15.1.1. BYE may only follow ACK or timeout.
  @spec send_bye(Endpoint.state(), Trunk.accepted()) :: Endpoint.state()
  defp send_bye(state, entry) do
    msg = Dialog.request(entry.life.dialog, "BYE")

    case Endpoint.trunk_bye(state, msg, entry.peer) do
      {{:ok, ref}, state} -> store(state, put_in(entry.life.bye, ref))
      {{:error, _}, state} -> finish(state, entry, entry.life.ending, :unconfirmed)
    end
  end

  @spec result(Endpoint.state(), reference(), term()) :: Endpoint.state() | nil
  def result(%{routing: %{trunk: nil}}, _, _), do: nil

  def result(state, ref, event) do
    entry =
      Enum.find_value(state.routing.trunk.entries, fn
        {_, %{life: %{bye: ^ref}} = entry} -> entry
        _ -> nil
      end)

    if entry do
      case event do
        {:response, %{status: status}} when status in 200..299 ->
          finish(state, entry, entry.life.ending, :bye_confirmed)

        {:response, %{status: status}} when status >= 300 ->
          finish(state, entry, entry.life.ending, :unconfirmed)

        {kind, _} when kind in [:transport_error, :timeout] ->
          finish(state, entry, entry.life.ending, :unconfirmed)

        _ ->
          state
      end
    end
  end

  @spec remote(Endpoint.state(), term(), Message.t(), Trunk.entry()) :: Endpoint.state()
  def remote(state, key, req, entry) do
    state =
      put_in(
        state.servers[key],
        Map.put(state.servers[key], :trunk_ref, Invitation.correlation(entry.handle))
      )

    if Trunk.dialog_body?(req) do
      process_request(state, key, req, entry)
    else
      elem(Endpoint.trunk_response(state, key, 415), 1)
    end
  end

  @spec process_request(Endpoint.state(), term(), Message.t(), Trunk.entry()) :: Endpoint.state()
  defp process_request(state, key, req, entry) do
    case Endpoint.remote_sequence(req) do
      {:ok, n} when n > entry.remote_seq and req.method == "OPTIONS" ->
        Endpoint.trunk_options(store(state, %{entry | remote_seq: n}), key, req)

      {:ok, n} when n > entry.remote_seq ->
        {result, state} = Endpoint.trunk_response(state, key, 200)

        remote_bye(
          state,
          %{entry | remote_seq: n},
          if(result == :ok, do: :remote_bye, else: :unconfirmed)
        )

      {:ok, _} ->
        elem(Endpoint.trunk_response(state, key, 500), 1)

      _ ->
        elem(Endpoint.trunk_response(state, key, 400), 1)
    end
  end

  @spec remote_bye(Endpoint.state(), Trunk.entry(), Invitation.outcome()) :: Endpoint.state()
  defp remote_bye(state, entry, outcome) do
    case Trunk.remote_end(
           entry.phase,
           match?(%{bye: ref} when is_reference(ref), entry.life),
           match?(%{acked: true}, entry.life)
         ) do
      :refuse ->
        Trunk.early_bye(state, entry)

      :wait_local ->
        store(state, put_in(entry.life.remote_closed?, true))

      :finish ->
        finish(state, entry, :remote, outcome)

      :replay ->
        Process.demonitor(entry.monitor, [:flush])
        entry = ending(state, entry, :remote)
        event = {:sipper_invitation, entry.handle, {:ended, entry.life.ending, outcome}}

        send(
          Invitation.account(entry.handle),
          {:trunk_replay, state.routing.trunk.channel, entry.owner, event}
        )

        store(state, %{entry | phase: :replay, monitor: nil})
    end
  end

  @spec ending(Endpoint.state(), Trunk.entry(), Invitation.reason()) :: Trunk.entry()
  defp ending(_, %{life: %{ending: reason}} = entry, _) when not is_nil(reason), do: entry

  defp ending(state, entry, reason) do
    emit(state, entry, {:ending, reason})
    if entry.life, do: put_in(entry.life.ending, reason), else: entry
  end

  @spec finish(Endpoint.state(), Trunk.entry(), Invitation.reason(), Invitation.outcome()) ::
          Endpoint.state()
  defp finish(state, entry, reason, outcome) do
    Process.cancel_timer(entry.timer)
    Process.demonitor(entry.monitor, [:flush])
    entry = ending(state, entry, reason)
    emit(state, entry, {:ended, if(entry.life, do: entry.life.ending, else: reason), outcome})
    update_in(state.routing.trunk.entries, &Map.delete(&1, Invitation.correlation(entry.handle)))
  end

  @spec emit(Endpoint.state(), Trunk.entry(), Invitation.event()) :: :ok
  defp emit(state, entry, event),
    do: Trunk.notify(state, entry, {:sipper_invitation, entry.handle, event})

  @spec store(Endpoint.state(), Trunk.entry()) :: Endpoint.state()
  defp store(state, entry),
    do: put_in(state.routing.trunk.entries[Invitation.correlation(entry.handle)], entry)

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
