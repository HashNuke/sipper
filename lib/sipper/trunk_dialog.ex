defmodule Sipper.TrunkDialog do
  @moduledoc false
  alias Sipper.{Address, Dialog, Endpoint, Error, Invitation, Message, Trunk}

  @type t :: %{
          dialog: Dialog.t(),
          final: Message.t(),
          until: integer(),
          interval: pos_integer(),
          acked: boolean(),
          ending: Invitation.reason() | nil,
          bye: reference() | nil
        }

  @spec accept(Endpoint.t(), Trunk.entry(), binary()) :: {Invitation.result(), Endpoint.t()}
  def accept(state, e, body) do
    {result, state} = Endpoint.trunk_response(state, e.key, 200, body)

    case result do
      :ok ->
        Process.cancel_timer(e.timer)
        r = state.servers[e.key]
        {n, _} = Message.cseq(r.request)

        dialog = %Dialog{
          call_id: Message.call_id(r.request),
          local_tag: r.to_tag,
          remote_tag: Message.from_tag(r.request),
          local_uri: Address.uri_string(Address.parse(Message.get(r.request, "To"))),
          remote_uri: Address.uri_string(Address.parse(Message.get(r.request, "From"))),
          remote_target: Dialog.remote_target(r.request),
          invite_cseq: n,
          state: :confirmed
        }

        life = %{
          dialog: dialog,
          final: r.tx.last_response,
          until: now() + 64 * state.t1,
          interval: state.t1,
          acked: false,
          ending: nil,
          bye: nil
        }

        e = %{
          e
          | phase: Trunk.transition(e.phase, :accept),
            life: life,
            dialog_id: {dialog.call_id, dialog.local_tag, dialog.remote_tag}
        }

        emit(state, e, :accepted)
        state = put_in(state.servers[e.key].phase, :accepted)
        {:ok, schedule(state, e)}

      {:error, %Error{kind: :limit}} ->
        {result, state}

      {:error, error} ->
        Process.cancel_timer(e.timer)
        {result, finish(state, e, {:failed, error}, :unconfirmed)}
    end
  end

  @spec schedule(Endpoint.t(), Trunk.entry()) :: Endpoint.t()
  defp schedule(state, e) do
    at = min(now() + e.life.interval, e.life.until)
    timer = :erlang.start_timer(at, self(), {:invitation, e.handle.ref}, abs: true)
    store(state, %{e | timer: timer})
  end

  # RFC 3261 §13.3.1.4. The UAS, independently of transaction Timer L,
  # retransmits the same response until ACK or the absolute 64*T1 cutoff.
  @spec tick(Endpoint.t(), Trunk.entry()) :: Endpoint.t()
  def tick(state, %{life: %{acked: true}}), do: state
  def tick(state, %{life: %{bye: ref}}) when is_reference(ref), do: state

  def tick(state, e) do
    if now() >= e.life.until do
      settle_ack(state, e, false)
    else
      Endpoint.repeat_trunk(state, e.life.final)
      schedule(state, put_in(e.life.interval, min(2 * e.life.interval, state.t2)))
    end
  end

  @spec reserved?(Endpoint.t(), Message.t()) :: boolean()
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

  @spec match_entry(Endpoint.t(), Message.t()) :: Trunk.entry() | nil
  def match_entry(%{routing: %{trunk: nil}}, _), do: nil

  def match_entry(state, req) do
    id = {Message.call_id(req), Message.to_tag(req), Message.from_tag(req)}

    Enum.find_value(state.routing.trunk.entries, fn
      {_, %{dialog_id: ^id, phase: :ended} = e} -> if req.method == "ACK", do: e
      {_, %{dialog_id: ^id} = e} -> e
      _ -> nil
    end)
  end

  @spec ack(Endpoint.t(), Message.t(), Trunk.entry()) :: Endpoint.t()
  def ack(state, _, %{phase: :pending}), do: state

  def ack(state, req, e) do
    cond do
      e.life.acked or e.life.bye != nil ->
        state

      Endpoint.remote_sequence(req) != {:ok, e.life.dialog.invite_cseq} ->
        state

      now() >= e.life.until ->
        settle_ack(state, e, false)

      true ->
        settle_ack(state, e, true)
    end
  end

  @spec settle_ack(Endpoint.t(), Trunk.entry(), boolean()) :: Endpoint.t()
  defp settle_ack(state, %{phase: :ended} = e, _) do
    Process.cancel_timer(e.timer)
    send(e.handle.account, {:trunk_retired, state.routing.trunk.channel, e.handle.ref})
    update_in(state.routing.trunk.entries, &Map.delete(&1, e.handle.ref))
  end

  defp settle_ack(state, e, acked) do
    Process.cancel_timer(e.timer)
    e = put_in(e.life.acked, acked)

    e =
      cond do
        :atomics.get(state.routing.trunk.channel, 1) != 0 -> ending(state, e, :closing)
        not Process.alive?(e.owner) -> ending(state, e, :owner_down)
        not acked -> ending(state, e, :ack_timeout)
        true -> e
      end

    case Trunk.after_ack(e.life.ending != nil, acked) do
      :connect ->
        emit(state, e, :connected)
        store(state, e)

      :bye ->
        send_bye(state, e)
    end
  end

  @spec stop(Endpoint.t(), Trunk.entry(), Invitation.reason()) :: Endpoint.t()
  def stop(state, e, reason) do
    e = ending(state, e, reason)

    cond do
      e.life.bye != nil -> state
      e.life.acked -> send_bye(state, e)
      true -> store(state, e)
    end
  end

  # RFC 3261 §§12.2.1, 15.1.1. BYE may only follow ACK or timeout.
  @spec send_bye(Endpoint.t(), Trunk.entry()) :: Endpoint.t()
  defp send_bye(state, e) do
    msg = Dialog.request(e.life.dialog, "BYE")

    case Endpoint.trunk_bye(state, msg) do
      {{:ok, ref}, state} -> store(state, put_in(e.life.bye, ref))
      {{:error, _}, state} -> finish(state, e, e.life.ending, :unconfirmed)
    end
  end

  @spec result(Endpoint.t(), reference(), term()) :: Endpoint.t() | nil
  def result(%{routing: %{trunk: nil}}, _, _), do: nil

  def result(state, ref, event) do
    e =
      Enum.find_value(state.routing.trunk.entries, fn
        {_, %{life: %{bye: ^ref}} = e} -> e
        _ -> nil
      end)

    if e do
      case event do
        {:response, %{status: status}} when status in 200..299 ->
          finish(state, e, e.life.ending, :bye_confirmed)

        {:response, %{status: status}} when status >= 300 ->
          finish(state, e, e.life.ending, :unconfirmed)

        {kind, _} when kind in [:transport_error, :timeout] ->
          finish(state, e, e.life.ending, :unconfirmed)

        _ ->
          state
      end
    end
  end

  @spec remote(Endpoint.t(), term(), Message.t(), Trunk.entry()) :: Endpoint.t()
  def remote(state, key, req, e) do
    state = put_in(state.servers[key], Map.put(state.servers[key], :trunk_ref, e.handle.ref))

    if Trunk.dialog_body?(req) do
      process_request(state, key, req, e)
    else
      elem(Endpoint.trunk_response(state, key, 415), 1)
    end
  end

  @spec process_request(Endpoint.t(), term(), Message.t(), Trunk.entry()) :: Endpoint.t()
  defp process_request(state, key, req, e) do
    case Endpoint.remote_sequence(req) do
      {:ok, n} when n > e.remote_seq and req.method == "OPTIONS" ->
        Endpoint.trunk_options(store(state, %{e | remote_seq: n}), key, req)

      {:ok, n} when n > e.remote_seq ->
        {result, state} = Endpoint.trunk_response(state, key, 200)

        remote_bye(
          state,
          %{e | remote_seq: n},
          if(result == :ok, do: :remote_bye, else: :unconfirmed)
        )

      {:ok, _} ->
        elem(Endpoint.trunk_response(state, key, 500), 1)

      _ ->
        elem(Endpoint.trunk_response(state, key, 400), 1)
    end
  end

  @spec remote_bye(Endpoint.t(), Trunk.entry(), Invitation.outcome()) :: Endpoint.t()
  defp remote_bye(state, e, outcome) do
    case Trunk.remote_end(
           e.phase,
           match?(%{bye: ref} when is_reference(ref), e.life),
           match?(%{acked: true}, e.life)
         ) do
      :refuse ->
        Trunk.early_bye(state, e)

      :wait_local ->
        store(state, %{e | dialog_id: nil})

      :finish ->
        finish(state, e, :remote, outcome)

      :replay ->
        Process.demonitor(e.monitor, [:flush])
        e = ending(state, e, :remote)
        event = {:sipper_invitation, e.handle, {:ended, e.life.ending, outcome}}
        send(e.handle.account, {:trunk_replay, state.routing.trunk.channel, e.owner, event})
        store(state, %{e | phase: :ended, monitor: nil})
    end
  end

  @spec ending(Endpoint.t(), Trunk.entry(), Invitation.reason()) :: Trunk.entry()
  defp ending(_, %{life: %{ending: reason}} = e, _) when not is_nil(reason), do: e

  defp ending(state, e, reason) do
    emit(state, e, {:ending, reason})
    if e.life, do: put_in(e.life.ending, reason), else: e
  end

  @spec finish(Endpoint.t(), Trunk.entry(), Invitation.reason(), Invitation.outcome()) ::
          Endpoint.t()
  defp finish(state, e, reason, outcome) do
    Process.cancel_timer(e.timer)
    Process.demonitor(e.monitor, [:flush])
    e = ending(state, e, reason)
    emit(state, e, {:ended, if(e.life, do: e.life.ending, else: reason), outcome})
    update_in(state.routing.trunk.entries, &Map.delete(&1, e.handle.ref))
  end

  @spec emit(Endpoint.t(), Trunk.entry(), Invitation.event()) :: :ok
  defp emit(state, e, event), do: Trunk.notify(state, e, {:sipper_invitation, e.handle, event})
  @spec store(Endpoint.t(), Trunk.entry()) :: Endpoint.t()
  defp store(state, e), do: put_in(state.routing.trunk.entries[e.handle.ref], e)
  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
