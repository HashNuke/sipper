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
            gate: reference(),
            stop: reference()
          }
  @type result :: {:ok, Call.t()} | {:error, Error.t()}
  @type withdrawal :: :withdrawn | {:error, Error.t()}
  @type guard_state :: :queued | :authorized | :withdrawn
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
  @spec submit(t(), binary(), keyword(), integer() | :legacy) :: result()
  def submit(a, uri, opts, budget) do
    now = System.monotonic_time(:millisecond)

    cond do
      a.owner != self() ->
        error(a, :not_owner)

      :atomics.compare_exchange(a.gate, 1, @fresh, @queued) != :ok ->
        error(a, :stale_handle)

      budget != :legacy and budget not in 1..60_000 ->
        reject(a, :invalid_option)

      node(a.account) != node() ->
        reject(a, :invalid_option)

      not Process.alive?(a.account) ->
        reject(a, :ua_down)

      true ->
        {admit, write} = deadlines(now, budget)
        submit_before({a, write}, uri, opts, admit)
    end
  end

  @spec deadlines(integer(), integer() | :legacy) :: {integer(), integer() | nil}
  defp deadlines(now, :legacy), do: {now + 1000, nil}
  defp deadlines(now, budget), do: {now + budget, now + budget}

  @spec submit_before(submission(), binary(), keyword(), integer()) :: result()
  defp submit_before({a, _} = submission, uri, opts, deadline) do
    remaining = max(0, deadline - System.monotonic_time(:millisecond))

    case GenServer.call(a.account, {:submit_call, submission, uri, opts, deadline}, remaining) do
      {:ok, call} ->
        {:ok, call}

      {:error, %Error{} = error} ->
        :atomics.compare_exchange(a.gate, 1, @queued, @withdrawn)
        {:error, %{error | correlation: a.ref}}
    end
  catch
    :exit, _ ->
      case withdraw(a) do
        :withdrawn -> error(a, :withdrawn)
        unknown -> unknown
      end
  end

  @spec reject(t(), Error.kind()) :: {:error, Error.t()}
  defp reject(a, kind) do
    :atomics.compare_exchange(a.gate, 1, @queued, @withdrawn)
    error(a, kind)
  end

  @spec error(t(), Error.kind()) :: {:error, Error.t()}
  defp error(a, kind), do: {:error, Error.new(kind, :admit, correlation: a.ref)}

  @doc false
  @spec withdraw(t()) :: withdrawal()
  def withdraw(%{owner: owner} = a) when owner != self(), do: error(a, :not_owner)

  def withdraw(a) do
    case :atomics.get(a.gate, 1) do
      @withdrawn -> :withdrawn
      @cancelling -> error(a, :admission_unknown)
      @authorized -> close_gate(a, @authorized, @cancelling)
      previous -> close_gate(a, previous, @withdrawn)
    end
  end

  @spec close_gate(t(), integer(), integer()) :: withdrawal()
  defp close_gate(a, previous, next) do
    if :atomics.compare_exchange(a.gate, 1, previous, next) == :ok and previous != @fresh do
      :atomics.put(a.stop, 1, 1)
      send(a.account, {:withdraw_attempt, a})
    end

    withdraw(a)
  end

  @doc false
  @spec cancelling?(submission() | nil) :: boolean()
  def cancelling?(nil), do: false
  def cancelling?({a, _}), do: :atomics.get(a.gate, 1) == @cancelling

  @doc false
  @spec cancellation(Sipper.CallCancellation.cause() | nil, boolean()) ::
          Sipper.CallCancellation.cause() | nil
  def cancellation(nil, true), do: :local
  def cancellation(reason, _), do: reason

  @doc false
  @spec queued?(t()) :: boolean()
  def queued?(a), do: :atomics.get(a.gate, 1) == @queued and Process.alive?(a.owner)

  # RFC 3261 §§9.1, 13.2.2.4. Once a transport write may have happened,
  # cancellation must retain the transaction to handle crossing success.
  @doc false
  @spec permission(guard_state(), boolean()) :: :claim | :allow | :deny
  def permission(:authorized, _), do: :allow
  def permission(:queued, true), do: :claim
  def permission(_, _), do: :deny

  @doc false
  @spec authorize(submission() | nil) :: :ok | {:error, :withdrawn}
  def authorize(nil), do: :ok

  def authorize({a, deadline}) do
    state = gate_state(:atomics.get(a.gate, 1))

    live =
      Process.alive?(a.owner) and Process.alive?(a.account) and
        (is_nil(deadline) or System.monotonic_time(:millisecond) < deadline)

    case permission(state, live) do
      :allow ->
        :ok

      :claim ->
        claim(a)

      :deny ->
        :atomics.compare_exchange(a.gate, 1, @queued, @withdrawn)
        {:error, :withdrawn}
    end
  end

  @spec gate_state(integer()) :: guard_state()
  defp gate_state(@queued), do: :queued
  defp gate_state(@authorized), do: :authorized
  defp gate_state(_), do: :withdrawn

  @spec claim(t()) :: :ok | {:error, :withdrawn}
  defp claim(a) do
    case :atomics.compare_exchange(a.gate, 1, @queued, @authorized) do
      :ok -> :ok
      @authorized -> :ok
      _ -> {:error, :withdrawn}
    end
  end
end
