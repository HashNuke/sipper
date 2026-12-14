defmodule Sipper.StreamProbe do
  @moduledoc false
  alias Sipper.{Outbound, UdpProbe}
  @type socket :: :gen_tcp.socket() | :ssl.sslsocket()
  @typep ping :: %{
           spec: UdpProbe.spec(),
           start: integer(),
           timer: reference(),
           cadence: reference(),
           last: integer(),
           queued: [integer()],
           phase: :idle | :pending | :finishing | :partial | :checking
         }
  @type t :: %{optional(socket()) => ping()}

  @spec enable(t(), socket(), UdpProbe.spec(), boolean()) :: t()
  def enable(pings, socket, spec, false) do
    notify(spec, :failed)
    Map.delete(pings, socket)
  end

  def enable(pings, socket, %{generation: token} = spec, true) do
    p =
      case pings[socket] do
        %{spec: %{generation: ^token}} = current ->
          %{current | spec: spec}

        _ ->
          %{
            spec: spec,
            start: now(),
            last: now(),
            timer: make_ref(),
            cadence: make_ref(),
            phase: :idle,
            queued: []
          }
      end

    Map.put(pings, socket, schedule(p, socket))
  end

  @spec schedule(ping(), socket()) :: ping()
  defp schedule(p, socket) do
    Process.cancel_timer(p.cadence)
    {:crlf, delay} = Outbound.keepalive(:tcp, p.spec.interval, &UdpProbe.draw/1)

    timer =
      :erlang.start_timer(max(now(), p.last + delay), self(), {:ping, socket, p.spec.generation},
        abs: true
      )

    %{p | cadence: timer}
  end

  @spec cancel(ping()) :: :ok
  defp cancel(p) do
    Process.cancel_timer(p.timer)
    Process.cancel_timer(p.cadence)
    :ok
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)

  @spec remove(t(), reference()) :: t()
  def remove(pings, key) do
    Map.reject(pings, fn {_, p} ->
      if key in [p.spec.generation, p.spec.guard] do
        cancel(p)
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
        cancel(p)
        notify(p.spec, :failed)
        rest
    end
  end

  @spec tick(t(), socket(), reference(), reference(), boolean(), (-> :ok | {:error, term()})) ::
          t() | :failed
  def tick(pings, socket, g, timer, partial, write) do
    case pings[socket] do
      %{spec: %{generation: ^g}, cadence: cadence, phase: phase} = p ->
        cond do
          not Outbound.ping_due?(cadence == timer, phase) -> pings
          UdpProbe.active?(p.spec) -> ping(pings, socket, p, partial, write)
          true -> remove(pings, g)
        end

      _ ->
        pings
    end
  end

  @spec ping(t(), socket(), ping(), boolean(), (-> :ok | {:error, term()})) :: t() | :failed
  defp ping(pings, socket, p, partial, write) do
    case write.() do
      :ok ->
        sent = now()

        next =
          if p.phase == :idle do
            arm(p, socket, sent, partial)
          else
            %{p | queued: p.queued ++ [sent]}
          end

        Map.put(pings, socket, schedule(%{next | last: sent}, socket))

      {:error, _} ->
        :failed
    end
  end

  @spec arm(ping(), socket(), integer(), boolean()) :: ping()
  defp arm(p, socket, sent, partial) do
    timer =
      :erlang.start_timer(max(now(), sent + 10_000), self(), {:pong, socket, p.spec.generation},
        abs: true
      )

    %{p | timer: timer, phase: if(partial, do: :partial, else: :pending), start: sent}
  end

  @spec timeout(t(), socket(), reference(), reference(), binary()) :: t() | :failed
  def timeout(pings, socket, g, timer, buffer) do
    current =
      match?(
        %{spec: %{generation: ^g}, timer: ^timer, phase: phase}
        when phase in [:pending, :partial],
        pings[socket]
      )

    active = current and UdpProbe.active?(pings[socket].spec)

    case Outbound.pong_deadline(current, sip_prefix?(buffer), active) do
      :ignore -> pings
      :finish -> put_in(pings[socket].phase, :finishing)
      :fail -> :failed
    end
  end

  # RFC 3261 §§7.1–7.2. A trailing CR may only split a complete line.
  # RFC 3261 §25.1. Only a fragment may end inside an escape or UTF8 sequence.
  @uric ~S"[a-zA-Z0-9.!~*'();/?:@&=+$,_-]|%[0-9a-fA-F]{2}"
  @reason ~S"[ \t\x80-\xbf]|[\xc0-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf7][\x80-\xbf]{3}|[\xf8-\xfb][\x80-\xbf]{4}|[\xfc-\xfd][\x80-\xbf]{5}"
  @split_utf ~S"[\xc0-\xdf]|[\xe0-\xef][\x80-\xbf]?|[\xf0-\xf7][\x80-\xbf]{0,2}|[\xf8-\xfb][\x80-\xbf]{0,3}|[\xfc-\xfd][\x80-\xbf]{0,4}"
  @response ~r/\ASIP\/2\.0 [1-6][0-9]{2} (?:#{@uric}|#{@reason})*\z/
  @partial_status ~r/\A(?:[1-6][0-9]{0,2})?\z/
  @partial_reason ~r/\A[1-6][0-9]{2} (?:#{@uric}|#{@reason})*(?:%[0-9a-fA-F]?|#{@split_utf})?\z/
  @scheme ~r/\A[A-Za-z][A-Za-z0-9+.\-]*\z/
  @absolute ~r/\A(?:#{@uric})+\z/
  @sip_target ~r/\A(?:#{@uric}|[\[\]])+\z/
  @target_fragment ~r/\A(?:#{@uric}|[\[\]])*(?:%[0-9a-fA-F]?)?\z/
  @method ~r/\A[A-Za-z][a-zA-Z0-9.!%*_+`'~-]*\z/
  @spec sip_prefix?(binary()) :: boolean()
  defp sip_prefix?(""), do: false

  defp sip_prefix?(buffer) do
    case :binary.split(buffer, "\r\n") do
      [line, _] ->
        complete_line?(line)

      [line] ->
        if String.ends_with?(line, "\r"),
          do: complete_line?(binary_part(line, 0, byte_size(line) - 1)),
          else: partial_line?(line)
    end
  end

  @spec complete_line?(binary()) :: boolean()
  defp complete_line?("SIP/2.0 " <> _ = line), do: Regex.match?(@response, line)

  defp complete_line?(line) do
    case String.split(line, " ", parts: 3) do
      [method, uri, "SIP/2.0"] -> Regex.match?(@method, method) and target?(uri, false)
      _ -> false
    end
  end

  @spec partial_line?(binary()) :: boolean()
  defp partial_line?("SIP/2.0 " <> status),
    do: Regex.match?(@partial_status, status) or Regex.match?(@partial_reason, status)

  defp partial_line?(line) do
    case String.split(line, " ", parts: 3) do
      [method] ->
        String.starts_with?("SIP/2.0", method) or Regex.match?(@method, method)

      [method, uri] ->
        Regex.match?(@method, method) and target?(uri, true)

      [method, uri, version] ->
        Regex.match?(@method, method) and target?(uri, false) and
          String.starts_with?("SIP/2.0", version)
    end
  end

  @spec target?(binary(), boolean()) :: boolean()
  defp target?(uri, partial) do
    case :binary.split(uri, ":") do
      [scheme] ->
        partial and (scheme == "" or Regex.match?(@scheme, scheme))

      [scheme, rest] ->
        Regex.match?(@scheme, scheme) and address?(String.downcase(scheme), rest, partial)
    end
  end

  @spec address?(binary(), binary(), boolean()) :: boolean()
  defp address?(scheme, rest, partial) do
    pattern = if partial, do: @target_fragment, else: @sip_target

    Regex.match?(pattern, rest) and
      valid_address?(scheme, complete_escape(rest, partial), partial)
  end

  @spec complete_escape(binary(), boolean()) :: binary()
  defp complete_escape(rest, false), do: rest

  defp complete_escape(rest, true) do
    cond do
      String.ends_with?(rest, "%") -> rest <> "00"
      Regex.match?(~r/%[0-9a-fA-F]\z/, rest) -> rest <> "0"
      true -> rest
    end
  end

  @spec valid_address?(binary(), binary(), boolean()) :: boolean()
  defp valid_address?(scheme, rest, partial) when scheme in ["sip", "sips"],
    do: Sipper.TargetPrefix.sip?(rest, partial)

  defp valid_address?(_, "", partial), do: partial

  defp valid_address?(_, rest, partial),
    do: Regex.match?(@absolute, rest) or Sipper.TargetPrefix.absolute_ip?(rest, partial)

  @spec frame_allowed?(t(), socket(), binary()) :: boolean()
  def frame_allowed?(pings, socket, buffer) do
    case pings[socket] do
      %{phase: :finishing} ->
        Outbound.frame_allowed?(finishing?(pings, socket), sip_prefix?(buffer))

      %{phase: :checking} ->
        Outbound.frame_allowed?(finishing?(pings, socket), buffer in ["", "\r"])

      _ ->
        true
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

      %{phase: phase} = p when phase in [:pending, :finishing, :checking] ->
        Process.cancel_timer(p.timer)
        notify(p.spec, :ok)

        next =
          case p.queued do
            [] -> %{p | phase: :idle}
            [sent | rest] -> arm(%{p | queued: rest}, socket, sent, false)
          end

        next =
          if Process.read_timer(next.cadence) == false, do: schedule(next, socket), else: next

        Map.put(pings, socket, next)

      _ ->
        pings
    end
  end

  @spec finishing?(t(), socket()) :: boolean()
  def finishing?(pings, socket) do
    case pings[socket] do
      %{phase: phase, spec: spec} when phase in [:finishing, :checking] -> UdpProbe.active?(spec)
      _ -> false
    end
  end

  @spec check(t(), socket()) :: t()
  def check(pings, socket) do
    p = pings[socket]
    send(self(), {:check_pong, socket, p.timer})
    put_in(pings[socket].phase, :checking)
  end

  @spec missing?(t(), socket(), reference()) :: boolean()
  def missing?(pings, socket, timer),
    do: match?(%{phase: :checking, timer: ^timer}, pings[socket]) and finishing?(pings, socket)

  @spec notify(UdpProbe.spec(), :ok | :failed) :: :ok
  defp notify(spec, result) do
    if UdpProbe.active?(spec),
      do: send(spec.owner, {:probe, self(), spec.id, spec.generation, result})

    :ok
  end
end
