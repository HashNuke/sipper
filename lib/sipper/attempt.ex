defmodule Sipper.Attempt do
  @moduledoc """
  A one-use outbound attempt, pinned to its creator and account PID.
  Keep the handle to withdraw the call if admission becomes uncertain.
  """
  alias Sipper.{Call, Error}
  @derive {Inspect, only: [:ref]}
  @enforce_keys [:account, :owner, :ref, :gate, :stop]
  defstruct @enforce_keys

  @opaque t :: %__MODULE__{
            account: pid(),
            owner: pid(),
            ref: reference(),
            gate: :atomics.atomics_ref(),
            stop: :atomics.atomics_ref()
          }
  @type result :: {:ok, Call.t()} | {:error, Error.t()}
  @type withdrawal :: :withdrawn | {:error, Error.t()}
  @type guard_state :: :queued | :authorized | :withdrawn | :cancelling
  @type submission :: {t(), integer() | nil}
  @fresh 0
  @queued 1
  @authorized 2
  @withdrawn 3
  @cancelling 4

  @doc false
  @spec new(pid()) :: t()
  def new(account) do
    %__MODULE__{
      account: account,
      owner: self(),
      ref: make_ref(),
      gate: :atomics.new(1, []),
      stop: :atomics.new(1, [])
    }
  end

  @doc false
  @spec correlation(t()) :: reference()
  def correlation(%__MODULE__{ref: ref}), do: ref

  @doc false
  @spec stop_ref(t()) :: :atomics.atomics_ref()
  def stop_ref(%__MODULE__{stop: stop}), do: stop

  @doc false
  @spec owned_by?(t(), pid(), pid()) :: boolean()
  def owned_by?(%__MODULE__{account: account, owner: owner}, account, owner), do: true
  def owned_by?(_, _, _), do: false

  @doc false
  @spec submit(t(), binary(), keyword(), integer() | :legacy) :: result()
  def submit(attempt, uri, opts, budget) do
    now = System.monotonic_time(:millisecond)

    cond do
      attempt.owner != self() ->
        error(attempt, :not_owner)

      :atomics.compare_exchange(attempt.gate, 1, @fresh, @queued) != :ok ->
        error(attempt, :stale_handle)

      budget != :legacy and budget not in 1..60_000 ->
        reject(attempt, :invalid_option)

      node(attempt.account) != node() ->
        reject(attempt, :invalid_option)

      not Process.alive?(attempt.account) ->
        reject(attempt, :ua_down)

      true ->
        {admit, write} = deadlines(now, budget)
        submit_before({attempt, write}, uri, opts, admit)
    end
  end

  @spec deadlines(integer(), integer() | :legacy) :: {integer(), integer() | nil}
  defp deadlines(now, :legacy), do: {now + 1000, nil}
  defp deadlines(now, budget), do: {now + budget, now + budget}

  @spec submit_before(submission(), binary(), keyword(), integer()) :: result()
  defp submit_before({attempt, _} = submission, uri, opts, deadline) do
    remaining = max(0, deadline - System.monotonic_time(:millisecond))

    case GenServer.call(
           attempt.account,
           {:submit_call, submission, uri, opts, deadline},
           remaining
         ) do
      {:ok, call} ->
        {:ok, call}

      {:error, %Error{} = error} ->
        :atomics.compare_exchange(attempt.gate, 1, @queued, @withdrawn)
        {:error, %{error | correlation: attempt.ref}}
    end
  catch
    :exit, _ ->
      case withdraw(attempt) do
        :withdrawn -> error(attempt, :withdrawn)
        unknown -> unknown
      end
  end

  @spec reject(t(), Error.kind()) :: {:error, Error.t()}
  defp reject(attempt, kind) do
    :atomics.compare_exchange(attempt.gate, 1, @queued, @withdrawn)
    error(attempt, kind)
  end

  @spec error(t(), Error.kind()) :: {:error, Error.t()}
  defp error(attempt, kind), do: {:error, Error.new(kind, :admit, correlation: attempt.ref)}

  @doc false
  @spec withdraw(t()) :: withdrawal()
  def withdraw(%{owner: owner} = attempt) when owner != self(), do: error(attempt, :not_owner)

  def withdraw(attempt) do
    case :atomics.get(attempt.gate, 1) do
      @withdrawn -> :withdrawn
      @cancelling -> error(attempt, :admission_unknown)
      @authorized -> close_gate(attempt, @authorized, @cancelling)
      previous -> close_gate(attempt, previous, @withdrawn)
    end
  end

  @spec close_gate(t(), integer(), integer()) :: withdrawal()
  defp close_gate(attempt, previous, next) do
    if :atomics.compare_exchange(attempt.gate, 1, previous, next) == :ok and previous != @fresh do
      :atomics.put(attempt.stop, 1, 1)
      send(attempt.account, {:withdraw_attempt, attempt})
    end

    withdraw(attempt)
  end

  @doc false
  @spec cancelling?(submission() | nil) :: boolean()
  def cancelling?(nil), do: false
  def cancelling?({attempt, _}), do: :atomics.get(attempt.gate, 1) == @cancelling

  @doc false
  @spec cancellation(Sipper.CallCancellation.cause() | nil, boolean()) ::
          Sipper.CallCancellation.cause() | nil
  def cancellation(nil, true), do: :local
  def cancellation(reason, _), do: reason

  @doc false
  @spec queued?(t()) :: boolean()
  def queued?(attempt),
    do: :atomics.get(attempt.gate, 1) == @queued and Process.alive?(attempt.owner)

  # RFC 3261 §§9.1, 13.2.2.4. Once attempt transport write may have happened,
  # cancellation must retain the transaction to handle crossing success.
  @doc false
  @spec permission(guard_state(), boolean(), boolean()) :: :claim | :allow | :deny | :cancel
  def permission(:authorized, true, _), do: :allow
  def permission(:authorized, false, _), do: :cancel
  def permission(:cancelling, _, _), do: :cancel
  def permission(:queued, true, true), do: :claim
  def permission(_, _, _), do: :deny

  @doc false
  @spec authorize(submission() | nil) :: :ok | {:error, :withdrawn | :attempt_cancelled}
  def authorize(nil), do: :ok

  def authorize({attempt, deadline}) do
    live = Process.alive?(attempt.owner) and Process.alive?(attempt.account)
    before_deadline = is_nil(deadline) or System.monotonic_time(:millisecond) < deadline
    state = gate_state(:atomics.get(attempt.gate, 1))

    case permission(state, live, before_deadline) do
      :cancel ->
        {:error, :attempt_cancelled}

      :allow ->
        :ok

      :claim ->
        claim(attempt)

      :deny ->
        :atomics.compare_exchange(attempt.gate, 1, @queued, @withdrawn)
        {:error, :withdrawn}
    end
  end

  @spec gate_state(integer()) :: guard_state()
  defp gate_state(@queued), do: :queued
  defp gate_state(@authorized), do: :authorized
  defp gate_state(@cancelling), do: :cancelling
  defp gate_state(_), do: :withdrawn

  @spec claim(t()) :: :ok | {:error, :withdrawn | :attempt_cancelled}
  defp claim(attempt) do
    case :atomics.compare_exchange(attempt.gate, 1, @queued, @authorized) do
      :ok -> :ok
      @authorized -> :ok
      @cancelling -> {:error, :attempt_cancelled}
      _ -> {:error, :withdrawn}
    end
  end
end
