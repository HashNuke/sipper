defmodule Sipper.UdpProbe do
  @moduledoc false
  alias Sipper.{Outbound, Stun}
  @type key :: reference()
  @type spec :: %{
          owner: pid(),
          guard: reference(),
          physical_guard: reference(),
          generation: key(),
          id: pos_integer(),
          peer: {:inet.ip_address(), :inet.port_number()},
          interval: pos_integer() | {:crlf, pos_integer()} | nil,
          expires: integer()
        }
  @typep request :: %{start: integer(), timer: reference(), attempt: 0..7, bytes: binary()}
  @typep probe :: %{
           spec: spec(),
           timer: reference(),
           start: integer(),
           mapping: Stun.mapping() | nil,
           requests: %{optional(Stun.id()) => request()}
         }
  @type t :: %{optional(key()) => probe()}

  @spec enable(t(), spec()) :: t()
  def enable(probes, spec) do
    probe =
      case probes[spec.generation] do
        nil -> %{spec: spec, start: now(), mapping: nil, requests: %{}, timer: make_ref()}
        p -> %{p | spec: spec}
      end

    Map.put(probes, spec.generation, schedule(probe))
  end

  @spec remove(t(), reference()) :: t()
  def remove(probes, ref) do
    Map.reject(probes, fn {key, p} ->
      if key == ref or p.spec.guard == ref do
        Process.cancel_timer(p.timer)
        Enum.each(p.requests, &cancel/1)
        true
      else
        false
      end
    end)
  end

  @spec cancel({Stun.id(), request()}) :: non_neg_integer() | false
  defp cancel({_, r}), do: Process.cancel_timer(r.timer)

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)

  # A short Flow-Timer can overlap multiple independent STUN transactions.
  # At the one second minimum, the 71.5 second cutoff bounds the set at 90.
  @spec schedule(probe()) :: probe()
  defp schedule(p) do
    Process.cancel_timer(p.timer)
    {:stun, delay} = Outbound.keepalive(:udp, p.spec.interval, &draw/1)

    timer =
      :erlang.start_timer(max(now(), p.start + delay), self(), {:stun, p.spec.generation},
        abs: true
      )

    %{p | timer: timer}
  end

  @spec draw(non_neg_integer()) :: non_neg_integer()
  def draw(high), do: :rand.uniform(high + 1) - 1

  @spec active?(spec()) :: boolean()
  def active?(spec),
    do: :atomics.get(spec.guard, 1) == 0 and now() < spec.expires and Process.alive?(spec.owner)

  @spec tick(t(), :gen_udp.socket(), key(), reference()) :: t()
  def tick(probes, socket, key, timer) do
    case probes[key] do
      nil -> probes
      p -> advance(probes, socket, p, timer)
    end
  end

  @spec advance(t(), :gen_udp.socket(), probe(), reference()) :: t()
  defp advance(probes, socket, p, timer) do
    cond do
      not active?(p.spec) ->
        remove(probes, p.spec.generation)

      Enum.any?(p.requests, &expired?/1) ->
        fail(probes, p)

      p.timer == timer ->
        {id, bytes} = Stun.request()
        start = now()
        request = %{start: start, timer: timer, attempt: 0, bytes: bytes}
        transmit(probes, socket, schedule(%{p | start: start}), id, request)

      true ->
        retry(probes, socket, p, timer)
    end
  end

  @spec expired?({Stun.id(), request()}) :: boolean()
  defp expired?({_, r}), do: not Sipper.RegistrationPolicy.live?(now(), r.start + 71_500)

  @spec retry(t(), :gen_udp.socket(), probe(), reference()) :: t()
  defp retry(probes, socket, p, timer) do
    case Enum.find(p.requests, fn {_, r} -> r.timer == timer end) do
      nil -> probes
      {_, %{attempt: 7}} -> fail(probes, p)
      {id, r} -> transmit(probes, socket, p, id, %{r | attempt: r.attempt + 1})
    end
  end

  @spec transmit(t(), :gen_udp.socket(), probe(), Stun.id(), request()) :: t()
  defp transmit(probes, socket, p, id, r) do
    {ip, port} = p.spec.peer

    case :gen_udp.send(socket, ip, port, r.bytes) do
      :ok ->
        delay = min(Stun.delay(r.attempt), max(0, r.start + 71_500 - now()))
        timer = :erlang.start_timer(delay, self(), {:stun, p.spec.generation})
        Map.put(probes, p.spec.generation, put_in(p.requests[id], %{r | timer: timer}))

      {:error, _} ->
        fail(probes, p)
    end
  end

  @spec receive_packet(t(), {:inet.ip_address(), :inet.port_number()}, binary()) :: t()
  def receive_packet(probes, peer, <<_::64, id::binary-size(12), _::binary>> = bytes) do
    Enum.reduce(probes, probes, fn
      {_, %{spec: %{peer: ^peer}, requests: %{^id => r}} = p}, acc ->
        result(acc, p, {id, r}, Stun.response(bytes, id))

      _, acc ->
        acc
    end)
  end

  def receive_packet(probes, _, _), do: probes

  @spec result(t(), probe(), {Stun.id(), request()}, Stun.result()) :: t()
  defp result(probes, _, _, :discard), do: probes

  defp result(probes, p, {id, _} = pair, {:ok, mapping})
       when p.mapping == nil or p.mapping == mapping do
    if Enum.any?(p.requests, &expired?/1) do
      fail(probes, p)
    else
      cancel(pair)
      notify(p.spec, :ok)

      Map.put(probes, p.spec.generation, %{
        p
        | mapping: mapping,
          requests: Map.delete(p.requests, id)
      })
    end
  end

  defp result(probes, p, _, _), do: fail(probes, p)

  @spec socket_error(t()) :: t()
  def socket_error(probes) do
    Enum.reduce(probes, probes, fn
      {_, %{requests: requests}}, acc when map_size(requests) == 0 -> acc
      {_, p}, acc -> fail(acc, p)
    end)
  end

  @spec fail(t(), probe()) :: t()
  defp fail(probes, p) do
    notify(p.spec, :failed)
    remove(probes, p.spec.generation)
  end

  @spec notify(spec(), :ok | :failed) :: :ok
  def notify(spec, result) do
    if result == :failed, do: :atomics.put(spec.physical_guard, 1, 1)
    if active?(spec), do: send(spec.owner, {:probe, self(), spec.id, spec.generation, result})
    :ok
  end
end
