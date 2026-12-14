defmodule Morse.Managed do
  @moduledoc "Application-owned loopback PCMU source for the Asterisk lab."
  alias Membrane.RTP.{Header, Packet}

  @ip {127, 0, 0, 1}
  @peer "127.0.0.1:15060"
  @typep source :: (:gen_udp.socket(), :inet.port_number() -> term())
  @typep seed :: {non_neg_integer(), non_neg_integer(), non_neg_integer()}

  @spec with_offer((:gen_udp.socket(), binary() -> result)) :: result when result: term()
  def with_offer(consume) do
    {:ok, socket} = :gen_udp.open(0, [:binary, ip: @ip, active: false])

    try do
      {:ok, port} = :inet.port(socket)
      audio = ExSDP.Media.new(:audio, port, "RTP/AVP", [0]) |> ExSDP.add_attribute(:sendonly)

      session = %{
        ExSDP.new(address: @ip)
        | timing: %ExSDP.Timing{start_time: 0, stop_time: 0},
          connection_data: %ExSDP.ConnectionData{address: @ip}
      }

      consume.(socket, session |> ExSDP.add_media(audio) |> to_string())
    after
      :gen_udp.close(socket)
    end
  end

  @spec run(binary(), source()) :: {term(), term()}
  def run(ext, source) do
    user = System.fetch_env!("SIPPER_ASTERISK_USER")

    cred =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "asterisk",
        service: "sip:#{@peer}",
        username: user,
        source: {:env, "SIPPER_ASTERISK_PASSWORD"}
      )

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:#{user}@#{@peer}",
          next_hop: {@ip, 15_060},
          profile: :loopback_lab,
          credentials: [cred]
        ]
      )

    try do
      call =
        with_offer(fn socket, offer ->
          {:ok, call} = Sipper.call(ua, "sip:#{ext}@#{@peer}", offer: offer)
          monitor = Sipper.monitor(call)

          try do
            connect(call, monitor, socket, source, %{})
          after
            Process.demonitor(monitor, [:flush])
          end

          call
        end)

      receive do
        {:sipper_call, ^call, {:ended, cause, cleanup}} -> {cause, cleanup}
      after
        35_000 -> raise "missing terminal event"
      end
    after
      :ok = Sipper.close(ua)
    end
  end

  @spec connect(Sipper.Call.t(), reference(), :gen_udp.socket(), source(), %{binary() => binary()}) ::
          :ok
  defp connect(call, monitor, socket, source, answers) do
    receive do
      {:sipper_call, ^call, {:answer, leg, _, _, {_, bytes}}} ->
        connect(call, monitor, socket, source, Map.put(answers, leg, bytes))

      {:sipper_call, ^call, {:connected, leg}} ->
        answer = Map.fetch!(answers, leg)
        {:ok, supervisor} = Task.Supervisor.start_link()

        try do
          task =
            Task.Supervisor.async_nolink(supervisor, fn ->
              try do
                source.(socket, media_port(answer))
                :sent
              rescue
                _ -> :failed
              end
            end)

          await_end(call, monitor, task.ref)
        after
          Supervisor.stop(supervisor)
        end

      {:sipper_call, ^call, {:ending, _}} ->
        :ok

      {:DOWN, ^monitor, _, _, _} ->
        raise "account stopped"
    after
      12_000 -> raise "call setup timeout"
    end
  end

  @spec await_end(Sipper.Call.t(), reference(), reference() | nil) :: :ok
  defp await_end(call, monitor, worker) do
    receive do
      {^worker, :sent} ->
        Sipper.hangup(call)
        await_end(call, monitor, nil)

      {^worker, :failed} ->
        Sipper.media_failed(call)
        await_end(call, monitor, nil)

      {:DOWN, ^worker, _, _, _} ->
        Sipper.media_failed(call)
        await_end(call, monitor, nil)

      {:DOWN, ^monitor, _, _, _} ->
        raise "account stopped"

      {:sipper_call, ^call, {:ending, _}} ->
        :ok
    after
      45_000 -> raise "media timeout"
    end
  end

  @spec media_port(binary()) :: :inet.port_number()
  def media_port(answer) do
    session = ExSDP.parse!(answer)
    [%{type: :audio, protocol: "RTP/AVP", port: port} = audio] = session.media

    address =
      case List.wrap(audio.connection_data) do
        [] -> session.connection_data
        [one] -> one
      end

    %{address: @ip} = address
    true = port in 18_000..18_100 and 0 in audio.fmt
    # RFC 8866 §6.7. This send-only lab source requires a receive-only answer.
    session_direction = direction(session.attributes)
    :recvonly = direction(audio.attributes) || session_direction
    port
  end

  @spec direction(list()) :: :recvonly | :sendonly | :sendrecv | :inactive | nil
  defp direction(attributes) do
    case Enum.filter(attributes, &(&1 in [:recvonly, :sendonly, :sendrecv, :inactive])) do
      [] -> nil
      [one] -> one
      _ -> raise ArgumentError, "multiple directions at one SDP level"
    end
  end

  @spec packet(binary(), seed(), non_neg_integer()) :: binary()
  def packet(frame, {seq, time, ssrc}, i) do
    header = %Header{
      ssrc: ssrc,
      payload_type: 0,
      marker: i == 0,
      sequence_number: rem(seq + i, 65_536),
      timestamp: rem(time + i * 160, 4_294_967_296)
    }

    Packet.serialize(%Packet{header: header, payload: frame})
  end

  @spec play(binary()) :: {term(), term()}
  def play(audio) do
    run("602", fn socket, port ->
      <<seq::16, time::32, ssrc::32>> = :crypto.strong_rand_bytes(10)
      start = System.monotonic_time(:millisecond)

      for <<frame::binary-size(160) <- audio>>, reduce: 0 do
        i ->
          Process.sleep(max(0, start + 20 * i - System.monotonic_time(:millisecond)))
          :ok = :gen_udp.send(socket, @ip, port, packet(frame, {seq, time, ssrc}, i))
          i + 1
      end
    end)
  end
end
