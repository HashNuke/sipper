defmodule MorseCall do
  alias Sipper.Client

  @loopback {127, 0, 0, 1}
  @peer "127.0.0.1:15060"

  def run(path) do
    audio = File.read!(Path.join(path, "tone.ulaw"))
    user = System.fetch_env!("SIPPER_ASTERISK_USER")
    password = System.fetch_env!("SIPPER_ASTERISK_PASSWORD")
    {:ok, socket} = :gen_udp.open(0, [:binary, ip: @loopback, active: false])
    {:ok, local_port} = :inet.port(socket)
    {:ok, client} = Client.start_link(ip: @loopback)

    try do
      {:ok, ref} =
        Client.request(client, "INVITE", "sip:602@#{@peer}",
          from_uri: "sip:#{user}@#{@peer}",
          user: user,
          credentials: [username: user, password: password],
          content_type: "application/sdp",
          body: offer(local_port)
        )

      answer = final(ref, "INVITE")
      {:ok, %{dialog: dialog}} = Client.ack(client, ref, answer)

      try do
        send_audio(socket, media_port(answer.body), audio)
      after
        {:ok, bye} = Client.bye(client, dialog)
        final(bye, "BYE")
      end
    after
      :gen_udp.close(socket)
      GenServer.stop(client)
    end
  end

  defp final(ref, method) do
    case Client.await(ref, 8_000) do
      {:ok, %{status: status}} when status in 100..199 -> final(ref, method)
      {:ok, %{status: 200} = response} -> response
      {:ok, %{status: status}} -> raise "#{method} received SIP #{status}, expected 200"
      _ -> raise "#{method} did not complete"
    end
  end

  defp offer(port) do
    Enum.join(
      [
        "v=0",
        "o=- 1 1 IN IP4 127.0.0.1",
        "s=Morse",
        "c=IN IP4 127.0.0.1",
        "t=0 0",
        "m=audio #{port} RTP/AVP 0",
        "a=rtpmap:0 PCMU/8000",
        "a=sendonly",
        ""
      ],
      "\r\n"
    )
  end

  # This fixture only permits the single loopback PCMU stream from the lab PBX.
  defp media_port(answer) do
    lines = String.split(answer, "\r\n")
    ["c=IN IP4 127.0.0.1"] = Enum.filter(lines, &String.starts_with?(&1, "c="))
    [audio] = Enum.filter(lines, &String.starts_with?(&1, "m="))
    ["m=audio", port, "RTP/AVP", "0" | _] = String.split(audio)
    port = String.to_integer(port)
    true = port in 18000..18100
    port
  end

  defp send_audio(socket, port, audio) do
    <<seq::16, timestamp::32, ssrc::32>> = :crypto.strong_rand_bytes(10)
    start = System.monotonic_time(:millisecond)
    # One 20 ms G.711 PCMU frame per packet. Pace against an absolute clock.
    for <<frame::binary-size(160) <- audio>>, reduce: 0 do
      i ->
        Process.sleep(max(0, start + i * 20 - System.monotonic_time(:millisecond)))
        marker = if i == 0, do: 1, else: 0

        data =
          <<2::2, 0::6, marker::1, 0::7, seq + i::16, timestamp + i * 160::32, ssrc::32,
            frame::binary>>

        :ok = :gen_udp.send(socket, @loopback, port, data)
        i + 1
    end
  end
end

[path] = System.argv()
MorseCall.run(path)
