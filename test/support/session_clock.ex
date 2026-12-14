defmodule Sipper.TestSessionClock do
  @moduledoc false

  @spec advance_early(Sipper.Call.t(), binary(), non_neg_integer()) :: :ok
  def advance_early(call, leg, elapsed) do
    state =
      :sys.replace_state(call.flow, fn state ->
        session = state.early[leg].session
        time = session.expires_at - session.interval * 1000 + elapsed
        put_in(state.early[leg][:session][:clock], fn -> time end)
      end)

    timer = state.early[leg].session

    event =
      if timer.role == :local and elapsed < timer.interval * 1000,
        do: :refresh,
        else: :session_expiry

    send(call.flow, {:early_tick, leg, event, timer.generation})
    :ok
  end

  @spec advance(Sipper.Call.t(), non_neg_integer()) :: :ok
  def advance(call, elapsed) do
    state =
      :sys.replace_state(call.flow, fn state ->
        session = state.session
        time = session.expires_at - session.interval * 1000 + elapsed
        %{state | session: Map.put(session, :clock, fn -> time end)}
      end)

    timer = state.session

    kind =
      if timer.role == :local and elapsed < timer.interval * 1000,
        do: :refresh,
        else: :session_expiry

    send(call.flow, {kind, timer.generation})
    :ok
  end
end
