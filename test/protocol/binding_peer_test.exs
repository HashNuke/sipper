defmodule Sipper.Protocol.BindingPeerTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer
  @ip {127, 0, 0, 1}

  test "registration permits OPTIONS but never authorizes an unsolicited INVITE" do
    owner = self()

    peer =
      Peer.start(fn
        %{method: "REGISTER"} = req ->
          response(req, Message.get(req, "Expires"))

        reply ->
          send(owner, {:reply, reply})
          nil
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:127.0.0.1:#{peer.port}"]
      )

    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, info}}, 500

    invite =
      Message.request("INVITE", info.contact)
      |> Message.add(
        "Via",
        "SIP/2.0/UDP 127.0.0.1:#{peer.port};rport;branch=z9hG4bK-registered-inbound"
      )
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", "<sip:peer@127.0.0.1>;tag=remote")
      |> Message.add("To", "<sip:600@127.0.0.1>")
      |> Message.add("Contact", "<sip:peer@127.0.0.1:#{peer.port}>")
      |> Message.add("Call-ID", "initial-after-register")
      |> Message.add("CSeq", "1 INVITE")
      |> Message.set_body("")

    :ok = Peer.send_message(peer, invite)
    assert_receive {:reply, %Message{status: 405} = refused}, 500
    assert Message.get(refused, "Allow") == "OPTIONS"

    ack =
      %{invite | method: "ACK"}
      |> Message.put("CSeq", "1 ACK")
      |> Message.put("To", Message.get(refused, "To"))

    :ok = Peer.send_message(peer, ack)
    refute_received {:sipper_call, _, _}
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua, 500)
  end

  test "a direct TCP account retries MD5 only with explicit permission" do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(listener)
    service = "sip:127.0.0.1:#{port}"
    var = "SIPPER_TEST_TCP_#{System.unique_integer([:positive])}"
    System.put_env(var, "fixture")
    on_exit(fn -> System.delete_env(var) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: service,
        source: {:env, var}
      )

    base = [
      aor: "sip:600@127.0.0.1",
      registrar: service,
      credentials: [credential],
      transport: :tcp,
      next_hop: {@ip, port}
    ]

    for opts <- [[], [profile: :digest_md5_unencrypted]] do
      {:ok, ua} = Sipper.start_link(account: base ++ opts)
      {:ok, binding} = Sipper.register(ua)
      {:ok, socket} = :gen_tcp.accept(listener, 1500)
      initial = read(socket, "")
      assert is_nil(Message.get(initial, "Authorization"))
      challenge = ~s(Digest realm="lab",nonce="n",algorithm=MD5)
      reply = Message.response(initial, 401, "Unauthorized", [{"WWW-Authenticate", challenge}])
      :ok = :gen_tcp.send(socket, Message.encode(reply))

      if opts == [] do
        assert_receive {:sipper_registration, ^binding,
                        {:ended, {:failed, %Sipper.Error{status: 401}}}},
                       1500
      else
        signed = read(socket, "")
        assert Message.get(signed, "Authorization") =~ "algorithm=MD5"
        send_grant(socket, signed, "60")
        assert_receive {:sipper_registration, ^binding, {:registered, _}}, 1500
        :ok = Sipper.unregister(binding)
        send_grant(socket, read(socket, ""), "0")
        assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 1500
      end

      :ok = Sipper.close(ua)
      :gen_tcp.close(socket)
    end
  end

  test "a disconnected TCP refresh backs off and resumes on the same binding" do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(listener)

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", transport: :tcp, registrar: "sip:127.0.0.1:#{port}"]
      )

    endpoint = :sys.get_state(ua).endpoint
    trace = :trace.session_create(__MODULE__, self(), [])

    {b, next, initial} =
      try do
        assert 1 =
                 :trace.function(
                   trace,
                   {:gen_tcp, :connect, 4},
                   [{:_, [], [{:return_trace}]}],
                   []
                 )

        assert 1 =
                 :trace.process(trace, endpoint, true, [
                   :call,
                   :set_on_spawn,
                   :monotonic_timestamp
                 ])

        {:ok, b} = Sipper.register(ua, refresh: :auto)
        {socket, _} = accept_dial(listener, port, 1000)
        initial = read(socket, "")
        send_grant(socket, initial, "5")
        assert_receive {:sipper_registration, ^b, {:registered, first}}, 500
        refresh = read(socket, "")
        assert Message.cseq(refresh) == {2, "REGISTER"}
        flow = b.flow
        assert 1 = :trace.process(trace, flow, true, [:send, :monotonic_timestamp])
        :gen_tcp.close(socket)

        assert_receive {:sipper_registration, ^b, {:refresh_failed, %{kind: :transport}, ^first}},
                       500

        # Trace the worker and the actual dial. The observer may be scheduled
        # after the listener already has the retry in its accept queue.
        assert_receive {:trace_ts, ^flow, :send, {:binding_event, _, _, {:refresh_failed, _, _}},
                        ^ua, failed},
                       500

        {next, dialed} = accept_dial(listener, port, 1450)

        elapsed =
          System.convert_time_unit(dialed, :native, :millisecond) -
            System.convert_time_unit(failed, :native, :millisecond)

        assert elapsed in 1000..1450
        {b, next, initial}
      after
        :trace.session_destroy(trace)
      end

    retry = read(next, "")
    assert Message.call_id(initial) == Message.call_id(retry)
    assert Message.cseq(retry) == {3, "REGISTER"}
    send_grant(next, retry, "60")
    assert_receive {:sipper_registration, ^b, {:refreshed, %{generation: 2}}}, 500
    :ok = Sipper.unregister(b)
    zero = read(next, "")
    send_grant(next, zero, "0")
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua, 500)
    :gen_tcp.close(next)
    :gen_tcp.close(listener)
  end

  # Only parse the socket paired with the endpoint's first dial. A second
  # loopback client can connect to the ephemeral listener during backoff.
  @spec accept_dial(:gen_tcp.socket(), :inet.port_number(), pos_integer()) ::
          {:gen_tcp.socket(), integer()}
  defp accept_dial(listener, port, timeout) do
    assert_receive {:trace_ts, worker, :call, {:gen_tcp, :connect, [@ip, ^port, _, _]}, dialed},
                   timeout

    assert_receive {:trace_ts, ^worker, :return_from, {:gen_tcp, :connect, 4}, {:ok, client}, _},
                   500

    {:ok, source} = :inet.sockname(client)
    {accept_source(listener, source, System.monotonic_time(:millisecond) + 500), dialed}
  end

  @spec accept_source(:gen_tcp.socket(), {:inet.ip_address(), :inet.port_number()}, integer()) ::
          :gen_tcp.socket()
  defp accept_source(listener, source, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)
    assert remaining > 0
    {:ok, socket} = :gen_tcp.accept(listener, remaining)

    if :inet.peername(socket) == {:ok, source} do
      socket
    else
      # An unrelated client may already have reset its connection.
      :ok = :gen_tcp.close(socket)
      accept_source(listener, source, deadline)
    end
  end

  @spec read(:gen_tcp.socket(), binary()) :: Message.t()
  defp read(socket, buffer) do
    {:ok, bytes} = :gen_tcp.recv(socket, 0, 3500)
    data = buffer <> bytes

    case Message.parse(data, framing: :stream) do
      {:ok, req, ""} -> req
      {:incomplete, _} -> read(socket, data)
    end
  end

  @spec send_grant(:gen_tcp.socket(), Message.t(), binary()) :: :ok
  defp send_grant(socket, req, expires) do
    :ok = :gen_tcp.send(socket, Message.encode(response(req, expires)))
  end

  @spec response(Message.t(), binary()) :: Message.t()
  defp response(req, expires) do
    Message.response(req, 200, "OK", [
      {"Contact", Message.get(req, "Contact")},
      {"Expires", expires}
    ])
  end
end
