defmodule SipperBench.Control do
  @moduledoc false
  @ip {127, 0, 0, 1}
  @host "127.0.0.1"
  @port 5068

  @spec matches?(binary(), binary(), binary()) :: boolean()
  def matches?(wire, token, cseq) do
    case :binary.split(wire, "\r\n\r\n") do
      [headers, body] ->
        lines = :binary.split(headers, "\r\n", [:global])
        expected = if cseq == "1 INVITE", do: "v=0\r\ns=#{token}\r\n", else: ""

        required = [
          "From: <sip:600@#{@host}>;tag=local#{token}",
          "To: <sip:#{token}@#{@host}:#{@port}>;tag=#{token}",
          "Call-ID: #{token}@bench",
          "CSeq: #{cseq}"
        ]

        hd(lines) == "SIP/2.0 200 OK" and body == expected and Enum.all?(required, &(&1 in lines))

      _ ->
        false
    end
  end

  @spec call(binary(), non_neg_integer(), integer()) :: %{atom() => non_neg_integer()}
  def call(token, hold, due) do
    start = now()
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, local} = :inet.port(socket)
    request(socket, token, local, "INVITE")
    expect(socket, token, "1 INVITE")
    request(socket, token, local, "ACK")
    connected = now()
    Process.sleep(hold)
    ending = now()
    request(socket, token, local, "BYE")
    expect(socket, token, "2 BYE")
    :ok = :gen_udp.close(socket)
    %{scheduled: connected - due, setup: connected - start, teardown: now() - ending}
  end

  @spec expect(:gen_udp.socket(), binary(), binary()) :: :ok
  defp expect(socket, token, cseq) do
    {:ok, {@ip, @port, wire}} = :gen_udp.recv(socket, 0, 5000)
    true = matches?(wire, token, cseq)
    :ok
  end

  @spec request(:gen_udp.socket(), binary(), :inet.port_number(), binary()) :: :ok
  defp request(socket, token, local, method) do
    invite = method == "INVITE"
    uri = "sip:#{token}@#{@host}:#{@port}"
    target = if invite, do: uri, else: "sip:trunk@#{@host}:#{@port}"
    tag = if invite, do: "", else: ";tag=#{token}"
    seq = if method == "BYE", do: 2, else: 1
    body = if invite, do: "v=0\r\ns=offer\r\n", else: ""
    type = if invite, do: "Content-Type: application/sdp\r\n", else: ""

    wire = [
      "#{method} #{target} SIP/2.0\r\n",
      "Via: SIP/2.0/UDP #{@host}:#{local};branch=z9hG4bK#{token}#{method};rport\r\n",
      "From: <sip:600@#{@host}>;tag=local#{token}\r\nTo: <#{uri}>#{tag}\r\n",
      "Call-ID: #{token}@bench\r\nCSeq: #{seq} #{method}\r\n",
      "Contact: <sip:600@#{@host}:#{local}>\r\nMax-Forwards: 70\r\n",
      type,
      "Content-Length: #{byte_size(body)}\r\n\r\n",
      body
    ]

    :ok = :gen_udp.send(socket, @ip, @port, wire)
  end

  @spec now() :: integer()
  defp now, do: System.monotonic_time(:millisecond)
end
