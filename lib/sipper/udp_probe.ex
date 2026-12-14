defmodule Sipper.UdpProbe do
  @moduledoc false
  alias Sipper.{Outbound, Stun}
  @type key :: reference()
  @type spec :: %{
          owner: pid(),
          guard: reference(),
          generation: key(),
          id: pos_integer(),
          peer: {:inet.ip_address(), :inet.port_number()},
          interval: pos_integer() | nil,
          expires: integer()
        }
  @typep probe :: %{
           spec: spec(),
           timer: reference(),
           start: integer(),
           attempt: 0..7,
           mapping: Stun.mapping() | nil,
           transaction: {Stun.id(), binary()} | nil
         }
  @type t :: %{optional(key()) => probe()}

  @spec enable(t(), spec()) :: t()
  def enable(probes, spec) do
    case probes[spec.generation] do
      nil ->
        schedule(probes, spec, nil, now())

      %{transaction: nil} = p ->
        cancel(p)
        schedule(probes, spec, p.mapping, p.start)

      p ->
        Map.put(probes, spec.generation, %{p | spec: spec})
    end
  end

  @spec remove(t(), reference()) :: t()
  def remove(probes, ref) do
    Map.reject(probes, fn {key, p} ->
      if key == ref or p.spec.guard == ref do
        cancel(p)
        true
      else
        false
      end
    end)
  end

  @spec cancel(probe()) :: :ok
  defp cancel(p) do
    Process.cancel_timer(p.timer)
    :ok
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)

  @spec schedule(t(), spec(), Stun.mapping() | nil, integer()) :: t()
  defp schedule(probes, spec, mapping, start) do
    {:stun, delay} = Outbound.keepalive(:udp, spec.interval, &draw/1)

    timer =
      :erlang.start_timer(max(now(), start + delay), self(), {:stun, spec.generation}, abs: true)

    Map.put(probes, spec.generation, %{
      spec: spec,
      timer: timer,
      start: start,
      attempt: 0,
      mapping: mapping,
      transaction: nil
    })
  end

  @spec draw(non_neg_integer()) :: non_neg_integer()
  def draw(high), do: :rand.uniform(high + 1) - 1

  @spec active?(spec()) :: boolean()
  defp active?(spec),
    do: :atomics.get(spec.guard, 1) == 0 and now() < spec.expires and Process.alive?(spec.owner)

  @spec tick(t(), :gen_udp.socket(), key(), reference()) :: t()
  def tick(probes, socket, key, timer) do
    case probes[key] do
      %{timer: ^timer} = p -> advance(probes, socket, p)
      _ -> probes
    end
  end

  @spec advance(t(), :gen_udp.socket(), probe()) :: t()
  defp advance(probes, socket, p) do
    cond do
      not active?(p.spec) ->
        remove(probes, p.spec.generation)

      p.transaction == nil ->
        transmit(probes, socket, %{p | start: now(), transaction: Stun.request()})

      p.attempt == 7 or not timely?(p) ->
        fail(probes, p)

      true ->
        transmit(probes, socket, %{p | attempt: p.attempt + 1})
    end
  end

  @spec transmit(t(), :gen_udp.socket(), probe()) :: t()
  defp transmit(probes, socket, p) do
    {_, bytes} = p.transaction
    {ip, port} = p.spec.peer

    case :gen_udp.send(socket, ip, port, bytes) do
      :ok ->
        timer = :erlang.start_timer(Stun.delay(p.attempt), self(), {:stun, p.spec.generation})
        Map.put(probes, p.spec.generation, %{p | timer: timer})

      {:error, _} ->
        fail(probes, p)
    end
  end

  @spec receive_packet(t(), {:inet.ip_address(), :inet.port_number()}, binary()) :: t()
  def receive_packet(probes, peer, bytes) do
    Enum.reduce(probes, probes, fn
      {_, %{spec: %{peer: ^peer}, transaction: {id, _}} = p}, acc ->
        result(acc, p, Stun.response(bytes, id))

      _, acc ->
        acc
    end)
  end

  @spec result(t(), probe(), Stun.result()) :: t()
  defp result(probes, _, :discard), do: probes

  defp result(probes, p, {:ok, mapping}) when p.mapping == nil or p.mapping == mapping do
    if timely?(p) do
      cancel(p)
      notify(p.spec, :ok)
      schedule(probes, p.spec, mapping, p.start)
    else
      fail(probes, p)
    end
  end

  defp result(probes, p, _), do: fail(probes, p)

  # RFC 5626 §4.4.2. Seven retransmissions plus the final 16 RTO wait.
  @spec timely?(probe()) :: boolean()
  defp timely?(p), do: Sipper.RegistrationPolicy.live?(now(), p.start + 71_500)

  @spec socket_error(t()) :: t()
  def socket_error(probes) do
    Enum.reduce(probes, probes, fn
      {_, %{transaction: nil}}, acc -> acc
      {_, p}, acc -> fail(acc, p)
    end)
  end

  @spec fail(t(), probe()) :: t()
  defp fail(probes, p) do
    notify(p.spec, :failed)
    remove(probes, p.spec.generation)
  end

  @spec notify(spec(), :ok | :failed) :: :ok
  defp notify(spec, result) do
    if active?(spec), do: send(spec.owner, {:probe, self(), spec.id, spec.generation, result})
    :ok
  end
end
