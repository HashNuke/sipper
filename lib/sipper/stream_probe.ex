defmodule Sipper.StreamProbe do
  @moduledoc false
  alias Sipper.{Outbound, UdpProbe}
  @type socket :: :gen_tcp.socket() | :ssl.sslsocket()
  @typep ping :: %{
           spec: UdpProbe.spec(),
           start: integer(),
           timer: reference(),
           phase: :idle | :pending | :finishing | :partial
         }
  @type t :: %{optional(socket()) => ping()}

  @spec enable(t(), socket(), UdpProbe.spec(), boolean()) :: t()
  def enable(pings, socket, spec, false) do
    notify(spec, :failed)
    Map.delete(pings, socket)
  end

  def enable(pings, socket, %{generation: token} = spec, true) do
    case pings[socket] do
      %{spec: %{generation: ^token}, phase: phase} = p when phase != :idle ->
        Map.put(pings, socket, %{p | spec: spec})

      %{spec: %{generation: ^token}} = p ->
        Process.cancel_timer(p.timer)
        schedule(pings, socket, spec, p.start)

      _ ->
        schedule(pings, socket, spec, now())
    end
  end

  @spec schedule(t(), socket(), UdpProbe.spec(), integer()) :: t()
  defp schedule(pings, socket, spec, start) do
    {:crlf, delay} = Outbound.keepalive(:tcp, spec.interval, &UdpProbe.draw/1)

    timer =
      :erlang.start_timer(max(now(), start + delay), self(), {:ping, socket, spec.generation},
        abs: true
      )

    Map.put(pings, socket, %{spec: spec, start: start, phase: :idle, timer: timer})
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)

  @spec remove(t(), reference()) :: t()
  def remove(pings, key) do
    Map.reject(pings, fn {_, p} ->
      if key in [p.spec.generation, p.spec.guard] do
        Process.cancel_timer(p.timer)
        true
      else
        false
      end
    end)
  end

  @spec closed(t(), socket()) :: t()
  def closed(pings, socket) do
    case Map.pop(pings, socket) do
      {nil, _} ->
        pings

      {p, rest} ->
        Process.cancel_timer(p.timer)
        notify(p.spec, :failed)
        rest
    end
  end

  @spec tick(t(), socket(), reference(), reference(), boolean(), (-> :ok | {:error, term()})) ::
          t() | :failed
  def tick(pings, socket, g, timer, partial, write) do
    case pings[socket] do
      %{spec: %{generation: ^g}, timer: ^timer, phase: :idle} = p ->
        if UdpProbe.active?(p.spec),
          do: ping(pings, socket, p, partial, write),
          else: remove(pings, g)

      _ ->
        pings
    end
  end

  @spec ping(t(), socket(), ping(), boolean(), (-> :ok | {:error, term()})) :: t() | :failed
  defp ping(pings, socket, p, partial, write) do
    case write.() do
      :ok ->
        timer = :erlang.start_timer(10_000, self(), {:pong, socket, p.spec.generation})

        Map.put(pings, socket, %{
          p
          | timer: timer,
            phase: if(partial, do: :partial, else: :pending),
            start: now()
        })

      {:error, _} ->
        :failed
    end
  end

  @spec timeout(t(), socket(), reference(), reference(), binary()) :: t() | :failed
  def timeout(pings, socket, g, timer, buffer) do
    current =
      match?(
        %{spec: %{generation: ^g}, timer: ^timer, phase: phase}
        when phase in [:pending, :partial],
        pings[socket]
      )

    case Outbound.pong_deadline(current, buffer not in ["", "\r"]) do
      :ignore -> pings
      :finish -> put_in(pings[socket].phase, :finishing)
      :fail -> :failed
    end
  end

  @spec before_read(t(), socket(), binary()) :: t() | :failed
  def before_read(pings, socket, buffer) do
    case pings[socket] do
      %{phase: phase} = p when phase in [:pending, :partial] ->
        if Sipper.RegistrationPolicy.live?(now(), p.start + 10_000),
          do: pings,
          else: timeout(pings, socket, p.spec.generation, p.timer, buffer)

      _ ->
        pings
    end
  end

  @spec pong(t(), socket()) :: t()
  def pong(pings, socket) do
    case pings[socket] do
      %{phase: :partial} ->
        put_in(pings[socket].phase, :pending)

      %{phase: phase} = p when phase in [:pending, :finishing] ->
        Process.cancel_timer(p.timer)
        notify(p.spec, :ok)
        schedule(pings, socket, p.spec, p.start)

      _ ->
        pings
    end
  end

  @spec finishing?(t(), socket()) :: boolean()
  def finishing?(pings, socket), do: match?(%{phase: :finishing}, pings[socket])

  @spec notify(UdpProbe.spec(), :ok | :failed) :: :ok
  defp notify(spec, result) do
    if UdpProbe.active?(spec),
      do: send(spec.owner, {:probe, self(), spec.id, spec.generation, result})

    :ok
  end
end
