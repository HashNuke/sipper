defmodule Sipper.Protocol.ManagedTCPSubmissionTest do
  use ExUnit.Case, async: false

  alias Sipper.{Account, Endpoint, Message}

  setup do
    ip = {127, 0, 0, 1}
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
    {:ok, port} = :inet.port(listener)

    resolver = fn
      _, :a -> {:ok, [%{type: :a, address: ip, ttl: 30}]}
      _, _ -> {:error, :nodata}
    end

    account = [aor: "sip:600@voice.example.test", routing: :rfc3263, transport: :tcp]
    {:ok, ua} = Account.start_link([account: account], resolver)

    %{
      listener: listener,
      ua: ua,
      endpoint: :sys.get_state(ua).endpoint,
      target: "sip:601@voice.example.test:#{port}",
      destination: {ip, port}
    }
  end

  @tag :invite_retry
  test "a stream lost after ringing advances and keeps the first cleanup uncertain", ctx do
    {ip, port} = ctx.destination
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
    {:ok, first} = :inet.port(listener)
    {:ok, ua} = two_routes(ip, first, port)
    target = "sip:601@voice.example.test;transport=tcp"
    {:ok, call} = Sipper.call(ua, target, offer: "local", setup_timeout: 3000)
    {:ok, primary} = :gen_tcp.accept(listener, 1000)
    {:ok, raw} = :gen_tcp.recv(primary, 0, 1000)
    invite = Message.parse!(raw)

    ringing =
      Message.response(invite, 180, "Ringing")
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=a")

    :ok = :gen_tcp.send(primary, Message.encode(ringing))
    assert_receive {:sipper_call, ^call, {:progress, "a", 180}}, 500
    :ok = :gen_tcp.close(primary)
    assert {:ok, backup} = :gen_tcp.accept(ctx.listener, 1000)
    {:ok, raw} = :gen_tcp.recv(backup, 0, 1000)
    second = Message.parse!(raw)
    assert Message.call_id(second) == Message.call_id(invite)
    assert Message.cseq(second) == Message.cseq(invite)
    refute Message.top_via_branch(invite) == Message.top_via_branch(second)
    :ok = :gen_tcp.send(backup, Message.encode(Message.response(second, 486, "Busy")))
    assert {:ok, "ACK " <> _} = :gen_tcp.recv(backup, 0, 1000)

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{status: 486}}, {:unconfirmed, %{kind: :transport}}}},
                   500
  end

  @tag :invite_dial
  test "a refused TCP dial consumes one destination before sending to the next", ctx do
    {ip, port} = ctx.destination
    {:ok, closed} = :gen_tcp.listen(0, [:binary, ip: ip])
    {:ok, first} = :inet.port(closed)
    :gen_tcp.close(closed)

    {:ok, ua} = two_routes(ip, first, port)
    target = "sip:601@voice.example.test;transport=tcp"
    {:ok, call} = Sipper.call(ua, target, offer: "local", setup_timeout: 2000)
    assert {:ok, peer} = :gen_tcp.accept(ctx.listener, 1000)
    assert {:ok, raw} = :gen_tcp.recv(peer, 0, 1000)
    invite = Message.parse!(raw)
    assert invite.request_uri == target
    assert invite.body == "local"

    response =
      Message.response(invite, 486, "Busy")
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=busy")

    :ok = :gen_tcp.send(peer, Message.encode(response))
    assert {:ok, "ACK " <> _} = :gen_tcp.recv(peer, 0, 1000)
    assert_receive {:sipper_call, ^call, {:ended, _, :final_acked}}, 1000
    :ok = Sipper.close(ua)
  end

  @spec two_routes(:inet.ip_address(), :inet.port_number(), :inet.port_number()) ::
          GenServer.on_start()
  defp two_routes(ip, first, port) do
    resolver = fn
      "_sip._tcp.voice.example.test", :srv ->
        {:ok,
         [
           %{type: :srv, priority: 0, weight: 0, port: first, target: "first.test", ttl: 30},
           %{type: :srv, priority: 1, weight: 0, port: port, target: "second.test", ttl: 30}
         ]}

      _, :a ->
        {:ok, [%{type: :a, address: ip, ttl: 30}]}

      _, _ ->
        {:error, :nodata}
    end

    account = [aor: "sip:600@voice.example.test", routing: :rfc3263, transport: :tcp]
    Account.start_link([account: account], resolver)
  end

  for scenario <- [:expired_backup, :lost_ready] do
    @tag :prewrite
    @tag scenario: scenario
    test "a prepared TCP attempt retries after #{scenario}", ctx do
      {ip, port} = ctx.destination
      {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
      {:ok, first} = :inet.port(listener)
      {:ok, ua} = two_routes(ip, first, port)
      endpoint = :sys.get_state(ua).endpoint

      if ctx.scenario == :expired_backup do
        :gen_tcp.close(listener)

        :sys.replace_state(ua, fn state ->
          %{state | suppressed: %{{:tcp, ip, port} => System.monotonic_time(:millisecond) + 5000}}
        end)
      end

      :sys.suspend(endpoint)
      target = "sip:601@voice.example.test;transport=tcp"
      {:ok, call} = Sipper.call(ua, target, offer: "local", setup_timeout: 3500)

      assert Enum.any?(1..100, fn _ ->
               Process.sleep(5)
               {:messages, msgs} = Process.info(endpoint, :messages)
               Enum.any?(msgs, &match?({:"$gen_cast", {:prepare_invite, _, _, _, _}}, &1))
             end)

      :erlang.suspend_process(call.flow)

      try do
        if ctx.scenario == :expired_backup do
          :sys.replace_state(ua, fn state -> %{state | suppressed: %{}} end)
        end

        :sys.resume(endpoint)

        if ctx.scenario == :lost_ready do
          {:ok, primary} = :gen_tcp.accept(listener, 1000)

          assert Enum.any?(1..100, fn _ ->
                   Process.sleep(5)
                   {:messages, msgs} = Process.info(call.flow, :messages)
                   Enum.any?(msgs, &match?({:sipper, _, :stream_ready}, &1))
                 end)

          :gen_tcp.close(primary)

          assert Enum.any?(1..100, fn _ ->
                   Process.sleep(5)
                   :sys.get_state(endpoint).conns == %{}
                 end)
        end
      after
        :erlang.resume_process(call.flow)
      end

      assert {:ok, backup} = :gen_tcp.accept(ctx.listener, 1000)
      assert {:ok, "INVITE " <> _} = :gen_tcp.recv(backup, 0, 500)
      :gen_tcp.close(backup)
      assert_receive {:sipper_call, ^call, {:ended, _, _}}, 1000
    end
  end

  test "a short account drain releases a backpressured managed stream", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    {:ok, peer} = :gen_tcp.accept(ctx.listener, 1000)
    assert {:ok, "INVITE " <> _} = :gen_tcp.recv(peer, 0, 1000)
    socket = :sys.get_state(ctx.endpoint).conns[ctx.destination]
    :ok = :inet.setopts(socket, sndbuf: 4096)
    :ok = :inet.setopts(peer, recbuf: 4096)
    :ok = :gen_tcp.send(socket, :binary.copy("x", 1_000_000))
    {:ok, [send_pend: pending]} = :inet.getstat(socket, [:send_pend])
    assert pending > 0
    monitor = Process.monitor(ctx.ua)
    before = System.monotonic_time(:millisecond)

    assert {:error, %Sipper.Error{kind: :drain_incomplete, incomplete: refs}} =
             Sipper.close(ctx.ua, 75)

    assert call.ref in refs
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 250
    assert System.monotonic_time(:millisecond) - before < 500
    assert {:error, _} = :inet.sockname(socket)
  end

  test "forced retirement aborts queued output without waiting for the peer", ctx do
    {ip, port} = ctx.destination
    {:ok, socket} = :gen_tcp.connect(ip, port, [:binary, active: false, sndbuf: 4096])
    {:ok, peer} = :gen_tcp.accept(ctx.listener)
    :ok = :inet.setopts(peer, recbuf: 4096)
    :ok = :gen_tcp.send(socket, :binary.copy("x", 1_000_000))
    {:ok, [send_pend: pending]} = :inet.getstat(socket, [:send_pend])
    assert pending > 0
    parent = self()

    spawn(fn ->
      send(parent, {:retired, Endpoint.retire_stream(ctx.endpoint, socket, socket)})
    end)

    assert_receive {:retired, :ok}, 250
    assert {:error, _} = :inet.sockname(socket)
    :ok = Sipper.close(ctx.ua)
  end

  test "an abandoned socket-backend TCP handoff is closed as TCP", ctx do
    {ip, port} = ctx.destination
    {:ok, socket} = :gen_tcp.connect(ip, port, inet_backend: :socket, active: false)
    {:ok, peer} = :gen_tcp.accept(ctx.listener)
    state = :sys.get_state(ctx.endpoint)
    assert {:noreply, ^state} = Endpoint.handle_info({:stream_handoff, make_ref(), socket}, state)
    assert {:error, :closed} = :gen_tcp.recv(peer, 0, 250)
    :ok = Sipper.close(ctx.ua)
  end

  test "a TCP worker exit reports a transport error", ctx do
    monitor = make_ref()
    ref = make_ref()
    dial = %{account: self(), monitor: monitor, socket: nil}
    state = %{:sys.get_state(ctx.endpoint) | stream_dials: %{ref => dial}}

    assert {:noreply, %{stream_dials: %{}}} =
             Endpoint.handle_info({:DOWN, monitor, :process, self(), :killed}, state)

    assert_receive {:sipper, ^ref, {:transport_error, :closed}}
    :ok = Sipper.close(ctx.ua)
  end

  test "an expired or stopped worker cannot start TCP setup", ctx do
    stop = :atomics.new(1, [])
    now = System.monotonic_time(:millisecond)

    assert {:error, :expired_exchange} =
             Endpoint.prepare_stream_dial(ctx.destination, {{127, 0, 0, 1}, [], now, stop})

    :atomics.put(stop, 1, 1)

    assert {:error, :expired_exchange} =
             Endpoint.prepare_stream_dial(ctx.destination, {{127, 0, 0, 1}, [], now + 5000, stop})

    assert {:error, :timeout} = :gen_tcp.accept(ctx.listener, 100)
    :ok = Sipper.close(ctx.ua)
  end

  test "direct calls validate the target before using a fixed hop", ctx do
    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@voice.example.test", next_hop: ctx.destination])

    assert {:error, %Sipper.Error{kind: :invalid_target}} =
             Sipper.call(ua, ctx.target <> ";maddr=other.test", offer: "local")

    :ok = Sipper.close(ua)
  end

  test "a discovered proxy with conflicting transports fails at admission", ctx do
    account = [
      aor: "sip:600@voice.example.test",
      routing: :rfc3263,
      outbound_proxy: "sip:proxy.test;transport=tcp;Transport=udp"
    ]

    {:ok, ua} = Account.start_link([account: account], fn _, _ -> {:error, :nodata} end)

    assert {:error, %Sipper.Error{kind: :invalid_target}} =
             Sipper.call(ua, ctx.target, offer: "local")

    :ok = Sipper.close(ua)
  end

  test "managed TCP hands the connection to the transaction through a non-2xx ACK", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")
    assert {:ok, peer} = :gen_tcp.accept(ctx.listener, 1000)
    assert {:ok, raw} = :gen_tcp.recv(peer, 0, 1000)
    invite = Message.parse!(raw)
    assert invite.method == "INVITE"
    assert invite.body == "local"

    response =
      Message.response(invite, 486, "Busy Here")
      |> Message.put_first("To", Message.get(invite, "To") <> ";tag=busy")

    :ok = :gen_tcp.send(peer, Message.encode(response))
    assert {:ok, "ACK " <> _} = :gen_tcp.recv(peer, 0, 1000)
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 1000
    assert :sys.get_state(ctx.endpoint).stream_dials == %{}
    :ok = Sipper.close(ctx.ua)
  end

  test "withdrawal before dispatch prevents even a TCP connection", ctx do
    :ok = :sys.suspend(ctx.endpoint)

    try do
      {:ok, call} = Sipper.call(ctx.ua, ctx.target, offer: "local")

      assert Enum.any?(1..50, fn _ ->
               Process.sleep(5)
               {:message_queue_len, count} = Process.info(ctx.endpoint, :message_queue_len)
               count > 0
             end)

      :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ended, :local, :no_request}}, 850
    after
      :ok = :sys.resume(ctx.endpoint)
    end

    assert {:error, :timeout} = :gen_tcp.accept(ctx.listener, 250)
    assert :sys.get_state(ctx.endpoint).conns == %{}
    :ok = Sipper.close(ctx.ua)
  end

  test "TCP publishes the exact write socket before reporting a claimed INVITE", ctx do
    opts = [destination: ctx.destination, managed_invite: true]
    gate = Endpoint.queue_invite(ctx.endpoint, ctx.target, opts)
    assert {:ok, peer} = :gen_tcp.accept(ctx.listener, 1000)
    assert_receive {:writing_invite, ^gate, socket, socket}, 500
    assert_receive {:invite_submission, ^gate, {:ok, _}}, 500
    assert socket == :sys.get_state(ctx.endpoint).conns[ctx.destination]
    assert {:ok, "INVITE " <> _} = :gen_tcp.recv(peer, 0, 500)
    Endpoint.retire_stream(ctx.endpoint, socket, socket)
    assert {:error, :closed} = :gen_tcp.recv(peer, 0, 500)
    assert :sys.get_state(ctx.endpoint).conns == %{}
    :ok = Sipper.close(ctx.ua)
  end
end
