defmodule Sipper.Protocol.ManagedAccountTest do
  use ExUnit.Case, async: false

  alias Sipper.{Account, Discovery, Error, Message}
  alias Sipper.Discovery.DNS
  alias Sipper.Test.DNS, as: Zone
  alias Sipper.TestLoopbackPeer, as: Peer

  for {target, proxy, expected} <- [
        {"sip:601@[::1]:5066", nil, :unreachable_bind},
        {"sip:@127.0.0.1:5066", nil, :invalid_target},
        {"sip:601@127.0.0.1", "sip:127.0.0.1;transport=tcp", :invalid_option},
        {"sip:601@127.0.0.1", "sip:127.0.0.1;transport=tls", :invalid_target}
      ],
      method <- [:options, :call] do
    @tag :route_admission
    @tag target: target, proxy: proxy, expected: expected, method: method
    test "#{method} validates #{target} through #{inspect(proxy)} before sending", ctx do
      {:ok, listener} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(listener)
      account = [aor: "sip:600@127.0.0.1"]

      opts =
        if ctx.proxy, do: [outbound_proxy: ctx.proxy, next_hop: {{127, 0, 0, 1}, port}], else: []

      {:ok, ua} = Sipper.start_link(account: account ++ opts)

      socket = :sys.get_state(:sys.get_state(ua).endpoint).socket

      result =
        case ctx.method do
          :call -> Sipper.call(ua, ctx.target, offer: "local")
          :options -> Sipper.options(ua, ctx.target)
        end

      assert {:error, %Error{kind: kind, stage: :admit}} = result
      assert kind == ctx.expected
      assert {:ok, [send_cnt: 0]} = :inet.getstat(socket, [:send_cnt])
      if ctx.proxy, do: assert({:error, :timeout} = :gen_udp.recv(listener, 0, 50))
      :ok = Sipper.close(ua)
    end
  end

  @tag :route_admission
  test "host-only proxies are valid but explicit empty users are not" do
    account = [aor: "sip:600@127.0.0.1"]

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.start_link(account: account ++ [outbound_proxy: "sip:@127.0.0.1"])

    assert {:ok, ua} = Sipper.start_link(account: account ++ [outbound_proxy: "sip:127.0.0.1"])
    :ok = Sipper.close(ua)
  end

  for {target, proxy, expected} <- [
        {"sip:601@[::1]:5066", nil, :unreachable_bind},
        {"sip:601@voice.example.test", "sip:[::1]:5066", :unreachable_bind},
        {"sip:601@voice.example.test", "sips:edge.example.test", :secure_route_required}
      ],
      method <- [:options, :call] do
    @tag :route_admission
    @tag target: target, proxy: proxy, expected: expected, method: method
    test "discovery rejects #{method} to #{target} through #{inspect(proxy)} without a handle",
         ctx do
      parent = self()

      resolver = fn name, _ ->
        send(parent, {:lookup, name})
        {:error, :nodata}
      end

      opts = if ctx.proxy, do: [outbound_proxy: ctx.proxy], else: []
      {:ok, ua} = start_discovery(resolver, opts)
      socket = :sys.get_state(:sys.get_state(ua).endpoint).socket

      result =
        case ctx.method do
          :call -> Sipper.call(ua, ctx.target, offer: "local")
          :options -> Sipper.options(ua, ctx.target)
        end

      assert {:error, %Error{kind: kind, stage: :admit}} = result
      assert kind == ctx.expected
      assert {:ok, [send_cnt: 0]} = :inet.getstat(socket, [:send_cnt])
      refute_received {:lookup, _}
      :ok = Sipper.close(ua)
    end
  end

  @tag :proxy_policy
  test "a proxy cannot hide unsupported target parameters" do
    parent = self()

    resolver = fn name, _ ->
      send(parent, {:lookup, name})
      {:error, :nodata}
    end

    {:ok, ua} =
      start_discovery(resolver, transport: :udp, outbound_proxy: "sip:proxy.example.test")

    target = "sip:600@voice.example.test;Maddr=other.example.test"

    assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
             Sipper.call(ua, target, offer: "local")

    assert {:error, %Error{kind: :invalid_target, stage: :admit}} = Sipper.options(ua, target)
    refute_received {:lookup, _}
    :ok = Sipper.close(ua)
  end

  for stop <- [:local, :owner_down, :closing, :setup_timeout] do
    @tag stop: stop
    test "call admission precedes blocked DNS and #{stop} stops resolution", %{stop: stop} do
      parent = self()

      resolver = fn name, _ ->
        send(parent, {:resolving, self(), name})
        Process.sleep(:infinity)
      end

      {:ok, ua} = start_discovery(resolver, transport: :udp)

      owner =
        spawn(fn ->
          timeout = if stop == :setup_timeout, do: 400, else: 5000

          result =
            Sipper.call(ua, "sip:600@voice.example.test", offer: "local", setup_timeout: timeout)

          send(parent, {:admitted, result})

          receive do
            {:stop, call} -> send(parent, {:stop_result, Sipper.hangup(call)})
            :watch -> :ok
          end

          for _ <- 1..2 do
            receive do
              {:sipper_call, _, event} -> send(parent, {:event, event})
            end
          end
        end)

      on_exit(fn -> Process.exit(owner, :kill) end)
      assert_receive {:resolving, worker, "voice.example.test"}, 1000
      monitor = Process.monitor(worker)
      assert_receive {:admitted, {:ok, call}}, 200
      flow_monitor = Process.monitor(call.flow)

      case stop do
        :owner_down ->
          Process.exit(owner, :kill)

        :local ->
          send(owner, {:stop, call})
          assert_receive {:stop_result, :ok}

        :closing ->
          send(owner, :watch)
          assert :ok = Sipper.close(ua, 500)

        :setup_timeout ->
          send(owner, :watch)
      end

      assert_receive {:DOWN, ^monitor, :process, ^worker, _}, 800
      assert_receive {:DOWN, ^flow_monitor, :process, _, :normal}, 500

      unless stop == :owner_down do
        assert_receive {:event, {:ending, ^stop}}
        assert_receive {:event, {:ended, ^stop, :no_request}}
      end

      unless stop == :closing, do: assert(:ok == Sipper.close(ua))
    end
  end

  @tag :refresh_loss
  test "TCP loss after a reoffer fails the exchange before unconfirmed cleanup" do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)
    {:ok, ua} = start_discovery(fn _, _ -> {:error, :nodata} end, transport: :tcp)
    target = "sip:600@127.0.0.1:#{port};transport=tcp"
    {:ok, call} = Sipper.call(ua, target, offer: "local")
    {:ok, stream} = :gen_tcp.accept(listener, 1000)
    {inv, ""} = read_frame(stream, "")

    final =
      Message.response(inv, 200, "OK", [{"Contact", "<#{target}>"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=winner")
      |> Message.set_body("answer", "application/sdp")

    :ok = :gen_tcp.send(stream, Message.encode(final))
    {%{method: "ACK"}, ""} = read_frame(stream, "")
    assert_receive {:sipper_call, ^call, {:answer, _, _, _, _}}, 500
    assert_receive {:sipper_call, ^call, {:connected, _}}, 500
    {:ok, x} = Sipper.reoffer(call, "another")
    {%{method: "INVITE"}, ""} = read_frame(stream, "")
    :gen_tcp.close(stream)
    assert_receive {:sipper_call, ^call, event}, 1000
    assert {:change, "winner", ^x, {:failed, %Sipper.Error{kind: :transport} = error}} = event
    assert_receive {:sipper_call, ^call, {:ended, {:failed, ^error}, {:unconfirmed, ^error}}}, 500
  end

  @tag :review
  test "an unmatched PRACK uses the discovered TCP endpoint" do
    ip = {127, 0, 0, 1}
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
    {:ok, port} = :inet.port(listener)

    zone =
      start_supervised!(
        {Zone,
         %{
           {"_sip._tcp.voice.example.test", :srv} => [{:srv, 0, 1, port, "edge.example.test"}],
           {"edge.example.test", :a} => [{:a, ip}]
         }}
      )

    resolver = DNS.resolver(nameservers: [Zone.address(zone)], timeout: 500)
    {:ok, ua} = start_discovery(resolver, [])
    {:ok, _} = Sipper.call(ua, "sip:600@voice.example.test;transport=tcp", offer: "local")
    {:ok, stream} = :gen_tcp.accept(listener, 1500)
    {inv, ""} = read_frame(stream, "")
    to = Message.get(inv, "To") <> ";tag=early"

    msg =
      Message.response(inv, 180, "Ringing", [
        {"Contact", "<sip:b@127.0.0.1:#{port};transport=tcp>"}
      ])
      |> Message.put_first("To", to)

    :ok = :gen_tcp.send(stream, Message.encode(msg))
    assert_receive {:sipper_call, _, {:progress, "early", 180}}, 1000

    req =
      Message.request("PRACK", "sip:600@127.0.0.1;transport=tcp")
      |> Message.add("Via", "SIP/2.0/TCP 127.0.0.1:#{port};branch=z9hG4bKpeer")
      |> Message.add("To", Message.get(inv, "From"))
      |> Message.add("From", to)
      |> Message.add("Call-ID", Message.call_id(inv))
      |> Message.add("CSeq", "1 PRACK")
      |> Message.add("RAck", "1 1 INVITE")
      |> Message.add("Max-Forwards", "70")

    :ok = :gen_tcp.send(stream, Message.encode(req))
    assert {%Message{status: 481}, ""} = read_frame(stream, "")
  end

  @tag :learned_service
  test "a private fork keeps duplicate receipts through M and releases its dialog" do
    owner = self()

    peer =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          send(owner, {:inv, inv})
          nil

        %{method: "ACK"} = ack ->
          send(owner, {:wire, ack})
          nil

        %{method: "BYE"} = bye ->
          send(owner, {:wire, bye})
          Message.response(bye, 200, "OK")
      end)

    resolver = fn
      "late.example.test", :a ->
        send(owner, {:waiting, self()})

        receive do
          :release -> {:ok, [%{type: :a, address: peer.ip, ttl: 30}]}
        end

      _, _ ->
        {:error, :nodata}
    end

    {:ok, ua} = start_discovery(resolver, transport: :udp)
    target = "sip:600@127.0.0.1:#{peer.port}"
    {:ok, call} = Sipper.call(ua, target, offer: "local")
    assert_receive {:inv, inv}, 1500

    final = fn tag, contact ->
      Message.response(inv, 200, "OK", [{"Contact", "<#{contact}>"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=" <> tag)
      |> Message.set_body("answer", "application/sdp")
    end

    :ok = Peer.send_message(peer, final.("winner", target))
    assert_receive {:wire, %{method: "ACK"}}, 500
    assert_receive {:sipper_call, ^call, {:connected, "winner"}}, 500
    late = "sip:600@late.example.test:#{peer.port}"
    for _ <- 1..2, do: Peer.send_message(peer, final.("late", late))
    assert_receive {:waiting, worker}, 500
    endpoint = :sys.get_state(ua).endpoint
    key = Sipper.Ack.key(final.("late", late))
    Process.sleep(60)

    assert Enum.any?(:sys.get_state(endpoint).by_ref, fn {_, r} ->
             r.deferred_acks[key] == {:pending, 2}
           end)

    Sipper.TestInviteTimers.expire_accepted(ua)
    assert :sys.get_state(endpoint).transactions == %{}
    send(worker, :release)
    assert_receive {:wire, %{method: "ACK", request_uri: ^late} = ack}, 500
    assert_receive {:wire, ^ack}, 500
    assert_receive {:waiting, cleanup}, 500
    send(cleanup, :release)
    assert_receive {:wire, %{method: "BYE", request_uri: ^late}}, 500
    :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE", request_uri: ^target}}, 500
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
    assert :ok = Sipper.close(ua)
    refute_received {:wire, _}
  end

  for failure <- [:refusal, :closed_before_write] do
    @tag learned_service: true, failure: failure
    test "TCP ACK #{failure} leaves a healthy sibling eligible", %{failure: failure} do
      ip = {127, 0, 0, 1}
      {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
      {:ok, port} = :inet.port(listener)
      {:ok, closed} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
      {:ok, bad} = :inet.port(closed)
      :gen_tcp.close(closed)

      resolver = fn
        "_sip._tcp.lost.example.test", :srv ->
          {:ok,
           [%{type: :srv, priority: 0, weight: 1, port: bad, target: "lost.example.test", ttl: 1}]}

        "lost.example.test", :a ->
          {:ok, [%{type: :a, address: ip, ttl: 1}]}

        _, _ ->
          {:error, :nodata}
      end

      {:ok, ua} = start_discovery(resolver, transport: :tcp, t1: 20)
      target = "sip:600@127.0.0.1:#{port};transport=tcp"
      {:ok, call} = Sipper.call(ua, target, offer: "local")
      {:ok, stream} = :gen_tcp.accept(listener, 1000)
      {inv, ""} = read_frame(stream, "")

      final = fn tag, contact ->
        Message.response(inv, 200, "OK", [{"Contact", "<#{contact}>"}])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=" <> tag)
        |> Message.set_body("answer", "application/sdp")
        |> Message.encode()
      end

      if failure == :closed_before_write do
        # Reproduce the mailbox interval before tcp_closed removes a pooled socket.
        endpoint = :sys.get_state(ua).endpoint
        :sys.replace_state(endpoint, fn state -> put_in(state.conns[{ip, bad}], closed) end)
      end

      :ok = :gen_tcp.send(stream, final.("lost", "sip:600@lost.example.test;transport=tcp"))
      refute_receive {:sipper_call, ^call, {:ended, _, _}}, 200
      :ok = :gen_tcp.send(stream, final.("winner", target))
      assert {%Message{method: "ACK", request_uri: ^target}, ""} = read_frame(stream, "")
      assert_receive {:sipper_call, ^call, {:connected, "winner"}}, 500
      :ok = Sipper.hangup(call)
      {bye, ""} = read_frame(stream, "")
      :ok = :gen_tcp.send(stream, Message.encode(Message.response(bye, 200, "OK")))
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
      ref = call.ref

      assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} =
               Sipper.close(ua, 3000)
    end
  end

  @tag :learned_service
  test "ordinary in-dialog requests propagate learned hostname resolution" do
    peer = Peer.start(fn req -> Message.response(req, 200, "OK") end)

    resolver = fn
      "dialog.example.test", :a -> {:ok, [%{type: :a, address: peer.ip, ttl: 1}]}
      _, _ -> {:error, :nodata}
    end

    {:ok, ua} = start_discovery(resolver, transport: :udp)
    endpoint = :sys.get_state(ua).endpoint
    target = "sip:600@dialog.example.test:#{peer.port}"

    request =
      Message.request("UPDATE", target)
      |> Message.add("Call-ID", "local-test")
      |> Message.add("From", "<sip:601@127.0.0.1>;tag=local")
      |> Message.add("To", "<#{target}>;tag=winner")
      |> Message.add("CSeq", "2 UPDATE")

    assert {:ok, ref} = Sipper.Endpoint.request_message(endpoint, request, [])
    assert_receive {:sipper, ^ref, {:response, %{status: 200}}}, 500
    :ok = Sipper.close(ua)
  end

  @tag :learned_service
  test "a PRACK service lookup stops at commit_before without writing" do
    owner = self()

    resolver = fn _, _ ->
      send(owner, {:waiting, self()})
      Process.sleep(:infinity)
      {:error, :temporary}
    end

    {:ok, ua} = start_discovery(resolver, transport: :udp)
    endpoint = :sys.get_state(ua).endpoint
    target = "sip:600@lost.example.test;transport=udp"
    request = Message.request("PRACK", target)
    deadline = System.monotonic_time(:millisecond) + 250

    result =
      Task.async(fn ->
        Sipper.Endpoint.request_message(endpoint, request,
          dialog_target: target,
          commit_before: deadline
        )
      end)

    assert_receive {:waiting, worker}, 200
    monitor = Process.monitor(worker)
    assert_receive {:DOWN, ^monitor, :process, ^worker, _}, 500
    assert {:error, :expired_exchange} = Task.await(result, 500)
    socket = :sys.get_state(endpoint).socket
    assert {:ok, [send_cnt: 0]} = :inet.getstat(socket, [:send_cnt])
    :ok = Sipper.close(ua)
  end

  @tag :learned_service
  test "duplicate successes share one lookup and replay both ACKs to the original target" do
    owner = self()

    peer =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          send(owner, {:invite, inv})
          nil

        %{method: "ACK"} = ack ->
          send(owner, {:wire_ack, ack})
          nil

        %{method: "BYE"} = bye ->
          Message.response(bye, 200, "OK")
      end)

    resolver = fn
      "dialog.example.test", :a ->
        send(owner, {:waiting, self()})

        receive do
          :release -> {:ok, [%{type: :a, address: peer.ip, ttl: 20}]}
        end

      _, _ ->
        {:error, :nodata}
    end

    {:ok, ua} = start_discovery(resolver, transport: :udp, t1: 30)
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1:#{peer.port}", offer: "local")
    assert_receive {:invite, inv}, 500
    target = "sip:600@dialog.example.test:#{peer.port}"

    final =
      Message.response(inv, 200, "OK", [{"Contact", "<#{target}>"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=winner")
      |> Message.set_body("answer", "application/sdp")

    :ok = Peer.send_message(peer, final)
    assert_receive {:waiting, worker}, 500
    :ok = Peer.send_message(peer, Message.put_first(final, "Contact", "<sip:wrong@127.0.0.1:9>"))
    refute_receive {:sipper_call, ^call, {:connected, _}}, 100
    send(worker, :release)
    assert_receive {:wire_ack, %{request_uri: ^target} = ack}, 500
    assert_receive {:wire_ack, ^ack}, 500
    assert_receive {:sipper_call, ^call, {:connected, "winner"}}, 500
    refute_received {:waiting, _}
    :ok = Sipper.hangup(call)
    assert_receive {:waiting, cleanup}, 500
    send(cleanup, :release)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
    :ok = Sipper.close(ua)
  end

  @tag :learned_service
  test "an unresolved ACK keeps its bounded DNS budget beyond Timer M" do
    owner = self()

    peer =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          Message.response(inv, 200, "OK", [
            {"Contact", "<sip:600@lost.example.test;transport=udp>"}
          ])
          |> Message.put_first("To", Message.get(inv, "To") <> ";tag=lost")
          |> Message.set_body("answer", "application/sdp")

        _ ->
          nil
      end)

    resolver = fn _, _ ->
      send(owner, {:waiting, self()})
      Process.sleep(:infinity)
      {:error, :temporary}
    end

    {:ok, ua} = start_discovery(resolver, transport: :udp, t1: 10)
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1:#{peer.port}", offer: "local")
    assert_receive {:waiting, worker}, 500
    monitor = Process.monitor(worker)
    refute_receive {:DOWN, ^monitor, :process, ^worker, _}, 1200
    assert_receive {:DOWN, ^monitor, :process, ^worker, _}, 1500

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :dns_unavailable}},
                     {:unconfirmed, %Error{stage: :ack}}}},
                   500

    ref = call.ref
    assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua, 1000)
  end

  for fault <- [:temporary, :crash, :stall] do
    @tag :learned_service
    @tag fault: fault
    test "a learned service #{fault} cannot block a sibling or another probe", %{fault: fault} do
      owner = self()

      peer =
        Peer.start(fn
          %{method: "INVITE"} = inv ->
            send(owner, {:inv, inv})
            nil

          %{method: "OPTIONS"} = req ->
            Message.response(req, 200, "OK")

          %{method: "ACK"} = ack ->
            send(owner, {:ack, Message.to_tag(ack)})
            nil

          %{method: "BYE"} = bye ->
            Message.response(bye, 200, "OK")
        end)

      resolver = fn
        "_sip._udp.lost.example.test", :srv ->
          send(owner, {:looking, self()})

          case fault do
            :temporary ->
              {:error, :temporary}

            :crash ->
              Process.exit(self(), :kill)

            :stall ->
              receive do
                :release -> {:error, :temporary}
              end
          end

        _, _ ->
          {:error, :nodata}
      end

      {:ok, ua} = start_discovery(resolver, transport: :udp, t1: 40)
      Process.unlink(ua)
      on_exit(fn -> if Process.alive?(ua), do: Process.exit(ua, :kill) end)
      target = "sip:600@127.0.0.1:#{peer.port}"
      {:ok, call} = Sipper.call(ua, target, offer: "local")
      assert_receive {:inv, inv}, 500

      final = fn tag, contact ->
        Message.response(inv, 200, "OK", [{"Contact", "<#{contact}>"}])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=" <> tag)
        |> Message.set_body("answer", "application/sdp")
      end

      :ok = Peer.send_message(peer, final.("lost", "sip:600@lost.example.test;transport=udp"))
      assert_receive {:looking, worker}, 500

      if fault != :stall do
        monitor = Process.monitor(worker)
        assert_receive {:DOWN, ^monitor, :process, ^worker, _}, 500
        Process.sleep(50)
      end

      assert Process.alive?(ua)
      {:ok, probe} = Sipper.options(ua, target, timeout_ms: 400)
      assert_receive {:sipper_options, ^probe, {:ok, 200}}, 500
      :ok = Peer.send_message(peer, final.("winner", target))
      assert_receive {:ack, "winner"}, 500
      assert_receive {:sipper_call, ^call, {:connected, "winner"}}, 500
      send(worker, :release)
      :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
      ref = call.ref

      assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} =
               Sipper.close(ua, 4000)
    end
  end

  @tag :learned_service
  test "a successful INVITE routes ACK and BYE to the learned SRV service after failover" do
    ip = {127, 0, 0, 1}

    [{primary, p1}, {winner, p2}, {backup, p3}, {dialog, p4}] =
      for _ <- 1..4 do
        {:ok, socket} = :gen_tcp.listen(0, [:binary, active: false, ip: ip])
        {:ok, port} = :inet.port(socket)
        {socket, port}
      end

    srv = "_sip._tcp.voice.example.test"
    learned = "_sip._tcp.dialog.example.test"

    zone =
      start_supervised!(
        {Zone,
         %{
           {srv, :srv} => [
             {:srv, 0, 1, p1, "edge.example.test"},
             {:srv, 1, 1, p2, "edge.example.test"},
             {:srv, 2, 1, p3, "edge.example.test"}
           ],
           {learned, :srv} => [{:srv, 0, 1, p4, "edge.example.test"}],
           {"edge.example.test", :a} => [{:a, ip}]
         }}
      )

    resolver = DNS.resolver(nameservers: [Zone.address(zone)], timeout: 500)
    {:ok, ua} = start_discovery(resolver, transport: :tcp, t1: 20)
    {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test;transport=tcp", offer: "local")
    assert {:ok, first} = :gen_tcp.accept(primary, 1500)
    {inv, ""} = read_frame(first, "")
    :ok = :gen_tcp.send(first, Message.encode(Message.response(inv, 503, "Busy")))
    assert {%Message{method: "ACK"}, ""} = read_frame(first, "")
    assert {:ok, second} = :gen_tcp.accept(winner, 1500)
    {retry, ""} = read_frame(second, "")
    target = "sip:callee@dialog.example.test;transport=tcp"

    accepted =
      Message.response(retry, 200, "OK", [{"Contact", "<#{target}>"}])
      |> Message.put_first("To", Message.get(retry, "To") <> ";tag=winner")
      |> Message.set_body("answer", "application/sdp")

    :ok = :gen_tcp.send(second, Message.encode(accepted))
    assert {:ok, stream} = :gen_tcp.accept(dialog, 1500)
    assert {%Message{method: "ACK", request_uri: ^target} = ack, ""} = read_frame(stream, "")
    assert Message.call_id(ack) == Message.call_id(inv)
    assert {learned, :srv} in Zone.queries(zone)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 1000
    :ok = :gen_tcp.close(second)
    assert {:error, :timeout} = :gen_tcp.accept(backup, 300)
    :ok = Sipper.hangup(call)
    assert {%Message{method: "BYE", request_uri: ^target} = bye, ""} = read_frame(stream, "")
    :ok = :gen_tcp.send(stream, Message.encode(Message.response(bye, 200, "OK")))
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
    assert :ok = Sipper.close(ua)
    assert {:error, :timeout} = :gen_tcp.accept(backup, 100)
  end

  test "a managed INVITE resolves its proxy and preserves the logical request URI" do
    parent = self()

    peer =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          Message.response(inv, 486, "Busy")

        %{method: "ACK"} ->
          send(parent, :proxy_ack)
          nil
      end)

    target = "sip:600@origin.example.test"
    host = "proxy.example.test"
    {:ok, zone} = Zone.start_link(%{{host, :a} => [{:a, peer.ip}]})
    resolver = DNS.resolver(nameservers: [Zone.address(zone)], timeout: 500)

    {:ok, ua} =
      start_discovery(resolver, transport: :udp, outbound_proxy: "sip:#{host}:#{peer.port}")

    assert {:ok, call} = Sipper.call(ua, target, offer: "local")
    assert_receive {:sipper_call, ^call, {:ended, _, :final_acked}}, 1500
    assert Zone.queries(zone) == [{host, :a}, {host, :aaaa}]
    assert_receive :proxy_ack, 1000
    assert [%{method: "INVITE", request_uri: ^target}, %{method: "ACK"}] = Peer.requests(peer)
    assert :ok = Sipper.close(ua)
  end

  test "call resolution refuses an incompatible address family after admission" do
    resolver = fn
      _, :aaaa -> {:ok, [%{type: :aaaa, address: {0, 0, 0, 0, 0, 0, 0, 1}, ttl: 30}]}
      _, _ -> {:error, :nodata}
    end

    {:ok, ua} = start_discovery(resolver, transport: :udp)
    {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test:5060", offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :unreachable_bind, stage: :route}},
                     :no_request}},
                   1000

    assert :ok = Sipper.close(ua)
  end

  for intent <- [:local, :setup_timeout] do
    @tag intent: intent
    test "a discovered UDP INVITE queued at the endpoint cannot escape #{intent}", %{
      intent: intent
    } do
      parent = self()

      peer =
        Peer.start(fn req ->
          send(parent, {:late_wire, req.method})
          nil
        end)

      resolver = fn
        _, :a -> {:ok, [%{type: :a, address: peer.ip, ttl: 30}]}
        _, _ -> {:error, :nodata}
      end

      {:ok, ua} = start_discovery(resolver, transport: :udp)
      endpoint = :sys.get_state(ua).endpoint
      :ok = :sys.suspend(endpoint)
      target = "sip:600@voice.example.test:#{peer.port}"
      {:ok, call} = Sipper.call(ua, target, offer: "local", setup_timeout: 450)

      try do
        assert Enum.any?(1..50, fn _ ->
                 Process.sleep(5)
                 {:message_queue_len, count} = Process.info(endpoint, :message_queue_len)
                 count > 0
               end)

        if intent == :local, do: assert(:ok == Sipper.hangup(call))
        assert_receive {:sipper_call, ^call, {:ended, ^intent, :no_request}}, 850
      after
        :ok = :sys.resume(endpoint)
      end

      refute_receive {:late_wire, _}, 200
      :ok = Sipper.close(ua)
    end
  end

  test "discovery supplies the resolver and sends numeric OPTIONS via the logical proxy" do
    origin = Peer.start(fn request -> Message.response(request, 404, "Unexpected") end)
    proxy = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    target = "sip:600@127.0.0.1:#{origin.port}"

    account = [
      aor: "sip:600@voice.example.test",
      routing: :rfc3263,
      outbound_proxy: "sip:127.0.0.1:#{proxy.port}"
    ]

    assert {:ok, ua} = Sipper.start_link(account: account)
    assert {:ok, probe} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    assert [%Message{request_uri: ^target}] = Peer.requests(proxy)
    assert Peer.requests(origin) == []
    assert :ok = Sipper.close(ua)
  end

  test "a public account cannot replace the DNS policy or pin a discovery socket" do
    for override <- [
          [resolver: fn _, _ -> {:error, :nodata} end],
          [draw: fn _ -> 0 end],
          [supported: [:udp]],
          [nameservers: [{{127, 0, 0, 1}, 53}]],
          [next_hop: {{127, 0, 0, 1}, 5060}]
        ] do
      account = [aor: "sip:600@voice.example.test", routing: :rfc3263] ++ override

      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: account)
    end
  end

  test "a top-level bind is used for the socket, Contact and route event" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    {:ok, ua} =
      Sipper.start_link(
        account: direct_account(peer),
        ip: {127, 0, 0, 2},
        observer: self()
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert_receive {:route, _correlation, :udp, 1}, 2_000
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    assert [request] = Peer.requests(peer)
    assert Message.get(request, "Via") =~ "127.0.0.2"

    assert :ok = Sipper.close(ua)
  end

  test "public accounts reject timer overrides while the internal factory accepts them" do
    account = [aor: "sip:600@127.0.0.1", t1: 10]

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.start_link(account: account)

    assert {:ok, ua} = internal_start(account)
    assert :ok = Sipper.close(ua)
  end

  test "an advertised host and port replace the bind in Via" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    {:ok, ua} =
      Sipper.start_link(
        account: direct_account(peer),
        advertised: {"edge.example.test", 5099}
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    assert [request] = Peer.requests(peer)
    assert Message.get(request, "Via") =~ "edge.example.test:5099"

    assert :ok = Sipper.close(ua)
  end

  test "top-level bind, port, advertised and observer options are validated" do
    base = [aor: "sip:600@127.0.0.1"]

    for opts <- [
          [ip: :bad],
          [port: 65_536],
          [ip: {0, 0, 0, 0}],
          [observer: :bad],
          [advertised: {"host", 0}]
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link([account: base] ++ opts)
    end

    assert {:ok, ua} =
             Sipper.start_link(
               account: base,
               ip: {0, 0, 0, 0},
               advertised: {"example.test", 5060}
             )

    assert :ok = Sipper.close(ua)
  end

  test "only a valid reachable advertised host can become a SIP sent-by" do
    for host <- ["0.0.0.0", "::", "example.test:5060", "bad host", "edge.test\r\nX-Test: value"] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: [aor: "sip:600@127.0.0.1"], advertised: {host, 5060})
    end
  end

  test "an advertised IPv6 address has brackets on the wire" do
    peer = Peer.start(fn req -> Message.response(req, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer), advertised: {"::1", 5099})
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1_000
    assert Message.get(hd(Peer.requests(peer)), "Via") =~ "SIP/2.0/UDP [::1]:5099"
    assert :ok = Sipper.close(ua)
  end

  test "top-level public timers and conflicting duplicate binds are rejected" do
    for extra <- [[t1: 10], [t2: 15], [t4: 20], [port: 0, port: 5060]] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link([account: [aor: "sip:600@127.0.0.1"]] ++ extra)
    end
  end

  test "observer death clears only the monitored route feed" do
    peer = Peer.start(fn req -> Message.response(req, 200, "OK") end)
    observer = spawn(fn -> Process.sleep(:infinity) end)
    on_exit(fn -> Process.exit(observer, :kill) end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer), observer: observer)
    assert {:process, observer} in elem(Process.info(ua, :monitors), 1)
    monitor = Process.monitor(observer)
    Process.exit(observer, :kill)
    assert_receive {:DOWN, ^monitor, :process, ^observer, _reason}
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1_000
    assert is_nil(:sys.get_state(ua).bind.observer)
    assert :ok = Sipper.close(ua)
  end

  test "an oversized OPTIONS is refused before a UDP write" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    target =
      "sip:600@127.0.0.1:" <>
        Integer.to_string(peer.port) <> ";pad=" <> String.duplicate("a", 2_000)

    assert {:ok, probe} = Sipper.options(ua, target)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :limit, stage: :options}}},
                   2_000

    assert Peer.requests(peer) == []
    assert :ok = Sipper.close(ua)
  end

  test "signing can exceed the UDP budget even when the initial OPTIONS fits" do
    variable = "SIPPER_TEST_LIMIT_#{System.unique_integer([:positive])}"
    System.put_env(variable, "test-secret")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    peer =
      Peer.start(fn request ->
        if Message.get(request, "Authorization") do
          Message.response(request, 200, "Unexpected")
        else
          Message.response(request, 401, "Unauthorized", [
            {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
          ])
        end
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])
    uri = "sip:600@127.0.0.1;pad=" <> String.duplicate("a", 390)
    assert {:ok, probe} = Sipper.options(ua, uri)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :limit, stage: :options}}},
                   2_000

    refute_receive {:sipper_options, ^probe, _duplicate}, 50
    assert length(Peer.requests(peer)) == 1
    assert :ok = Sipper.close(ua)
  end

  test "a loopback bind refuses an off-host numeric destination" do
    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {{192, 0, 2, 1}, 5060}])

    assert {:error, %Error{kind: :unreachable_bind, stage: :admit}} =
             Sipper.options(ua, "sip:600@origin.example.test")

    assert :ok = Sipper.close(ua)
  end

  test "the OTP adapter resolves only the configured proxy through a private zone" do
    proxy = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    target = "sip:600@origin.example.test"
    host = "proxy.example.test"
    {:ok, zone} = Zone.start_link(%{{host, :a} => [{:a, proxy.ip}]})
    resolver = DNS.resolver(nameservers: [Zone.address(zone)], timeout: 500)

    {:ok, ua} = start_discovery(resolver, outbound_proxy: "sip:#{host}:#{proxy.port}")
    assert {:ok, probe} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    assert Zone.queries(zone) == [{host, :a}, {host, :aaaa}]
    assert [%Message{request_uri: ^target}] = Peer.requests(proxy)
    assert :ok = Sipper.close(ua)
  end

  test "OPTIONS 200 is delivered to the owner once" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 200, "OK")
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    refute_receive {:sipper_options, ^probe, _other}, 100
    assert [%Message{method: "OPTIONS"}] = Peer.requests(peer)
  end

  test "a 404 final is a typed sip_final error" do
    peer = Peer.start(fn request -> Message.response(request, 404, "Not Found") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 404}}},
                   2_000
  end

  test "a 401 without account credentials is auth_required" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 401, "Unauthorized", [
          {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\""}
        ])
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :auth_required, status: 401}}},
                   2_000
  end

  test "a silent peer ends the probe with timer_f" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = internal_start(direct_account(peer, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :timer_f}}}, 2_000
  end

  test "rfc3263 uses the OTP resolver by default" do
    assert {:ok, ua} =
             Sipper.start_link(account: [aor: "sip:600@voice.example.test", routing: :rfc3263])

    assert is_pid(ua)
  end

  test "invalid fixed sockets are rejected before formatting or binding" do
    for socket <- [
          {{127, 0, 0}, 5060},
          {{127, 0, 0, 256}, 5060},
          {{-1, 0, 0, 1}, 5060},
          {{0, 0, 0, 0, 0, 0, 0, 65_536}, 5060},
          {{127, 0, 0, 1}, 0},
          {{127, 0, 0, 1}, 65_536}
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: [aor: "sip:600@voice.example.test", next_hop: socket])
    end
  end

  test "invalid account configuration is rejected before binding" do
    assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(account: [])
  end

  test "a managed child spec requires an explicit admin" do
    assert_raise ArgumentError, ~r/explicit :admin PID/, fn ->
      Sipper.child_spec(account: [aor: "sip:600@127.0.0.1"])
    end

    spec = Sipper.child_spec(account: [aor: "sip:600@127.0.0.1"], admin: self())
    assert spec.shutdown == 70_000
  end

  test "a registered name addresses the account" do
    name = :"sipper_account_#{System.unique_integer([:positive])}"
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    {:ok, _ua} = Sipper.start_link(account: direct_account(peer), name: name)
    assert {:ok, probe} = Sipper.options(name, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
  end

  test "the account monitor reports close" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    ref = Sipper.monitor(ua)
    assert is_reference(ref)
    assert :ok = Sipper.close(ua)
    assert_receive {:DOWN, ^ref, :process, ^ua, :normal}, 2_000
  end

  test "a rejected admission sends no request" do
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@voice.example.test"])

    assert {:error, %Error{kind: :no_route}} =
             Sipper.options(ua, "sip:600@other.example.test")
  end

  for scenario <- [:initial, :signed, :udp_only, :body_limit] do
    @tag :invite_size
    @tag scenario: scenario
    test "an oversized #{scenario} INVITE never goes over UDP", ctx do
      variable = "SIPPER_TEST_SIZE_#{System.unique_integer([:positive])}"
      System.put_env(variable, "fixture")
      on_exit(fn -> System.delete_env(variable) end)

      credential =
        Sipper.Credential.new!(
          scope: :origin,
          realm: "lab",
          username: "600",
          service: "sip:voice.example.test",
          source: {:env, variable}
        )

      challenge = fn req ->
        Message.response(req, 401, "Challenge", [
          {"WWW-Authenticate",
           ~s(Digest realm="lab", nonce="same", algorithm=SHA-256, qop="auth")}
        ])
      end

      owner = self()

      udp =
        Peer.start(fn
          %{method: "INVITE"} = inv ->
            send(owner, {:udp, inv})

            if Message.get(inv, "Authorization"),
              do: Message.response(inv, 486, "Busy"),
              else: challenge.(inv)

          %{method: "ACK"} = ack ->
            send(owner, {:ack, ack})
            nil
        end)

      {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: udp.ip])
      {:ok, port} = :inet.port(listener)

      srv = fn n ->
        {:ok, [%{type: :srv, priority: 0, weight: 0, port: n, target: "edge.test", ttl: 30}]}
      end

      resolver = fn
        "_sip._udp.voice.example.test", :srv -> srv.(udp.port)
        "_sip._tcp.voice.example.test", :srv when ctx.scenario != :udp_only -> srv.(port)
        _, :a -> {:ok, [%{type: :a, address: udp.ip, ttl: 30}]}
        _, _ -> {:error, :nodata}
      end

      {:ok, ua} = start_discovery(resolver, credentials: [credential])
      size = %{initial: 1400, signed: 750, udp_only: 750, body_limit: 1_048_577}
      body = String.duplicate("x", Map.fetch!(size, ctx.scenario))
      Process.unlink(ua)
      on_exit(fn -> if Process.alive?(ua), do: Process.exit(ua, :kill) end)
      {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test", offer: body)

      original =
        if ctx.scenario in [:signed, :udp_only] do
          assert_receive {:udp, first}, 500
          assert_receive {:ack, ack}, 500
          assert Message.top_via_branch(ack) == Message.top_via_branch(first)
          first
        end

      refute_receive {:udp, _}, 100

      cond do
        ctx.scenario == :body_limit ->
          assert_receive {:sipper_call, ^call,
                          {:ended, {:failed, %Error{kind: :limit, stage: :invite}}, :no_request}},
                         1000

          assert Process.alive?(ua)
          assert {:error, :timeout} = :gen_tcp.accept(listener, 100)

        ctx.scenario == :udp_only ->
          assert_receive {:sipper_call, ^call,
                          {:ended, {:failed, %Error{kind: :limit, stage: :invite}}, :final_acked}},
                         500

        true ->
          assert {:ok, stream} = :gen_tcp.accept(listener, 1000)
          {next, ""} = read_frame(stream, "")
          assert next.body == body
          assert Message.get(next, "Via") =~ "SIP/2.0/TCP"
          refute Message.get(next, "Authorization")

          final =
            if original do
              assert Message.call_id(next) == Message.call_id(original)
              assert Message.cseq(next) == Message.cseq(original)
              refute Message.top_via_branch(next) == Message.top_via_branch(original)
              :ok = :gen_tcp.send(stream, Message.encode(challenge.(next)))
              {%Message{method: "ACK"}, rest} = read_frame(stream, "")
              {signed, ""} = read_frame(stream, rest)
              assert Message.cseq(signed) == {2, "INVITE"}
              assert Message.get(signed, "Authorization") =~ "nc=00000002"
              signed
            else
              next
            end

          :ok = :gen_tcp.send(stream, Message.encode(Message.response(final, 486, "Busy")))
          assert {%Message{method: "ACK"}, ""} = read_frame(stream, "")

          assert_receive {:sipper_call, ^call,
                          {:ended, {:failed, %Error{status: 486}}, :final_acked}},
                         500
      end

      :ok = Sipper.close(ua)
    end
  end

  @spec read_frame(port(), binary()) :: {Message.t(), binary()}
  defp read_frame(socket, buffer) do
    case Message.parse(buffer, framing: :stream) do
      {:ok, message, rest} ->
        {message, rest}

      {:incomplete, _} ->
        {:ok, bytes} = :gen_tcp.recv(socket, 0, 1000)
        read_frame(socket, buffer <> bytes)
    end
  end

  for scenario <- [
        :stalled_backup,
        :refused_backup,
        :lost_responder,
        :claimed_write,
        :stalled_prack,
        :prack_first
      ] do
    @tag :retry_review
    @tag scenario: scenario
    test "PRACK remains private and live during #{scenario}", ctx do
      owner = self()

      first =
        Peer.start(fn req ->
          send(owner, {:primary_request, req})
          nil
        end)

      {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: first.ip])
      {:ok, port} = :inet.port(listener)
      :ok = :gen_tcp.close(listener)

      srv = fn n ->
        {:ok, [%{type: :srv, priority: 0, weight: 0, port: n, target: "edge.test", ttl: 30}]}
      end

      resolver = fn
        "_sip._udp.voice.example.test", :srv -> srv.(first.port)
        "_sip._tcp.voice.example.test", :srv -> srv.(port)
        _, :a -> {:ok, [%{type: :a, address: first.ip, ttl: 30}]}
        _, _ -> {:error, :nodata}
      end

      {:ok, ua} = start_discovery(resolver, [])
      tcp = :sys.get_state(ua).endpoints.tcp
      responder = spawn_link(fn -> Process.sleep(:infinity) end)

      fallback =
        spawn_link(fn ->
          receive do
            {:sipper_fallback, call, {:decline_needed, _, x, _, _}} ->
              send(owner, :requested)

              receive do
                :release ->
                  send(owner, {:decline, Sipper.answer(ua, call, x, {:decline, "decline"})})
              end
          end

          Process.sleep(:infinity)
        end)

      on_exit(fn ->
        Process.exit(responder, :kill)
        Process.exit(fallback, :kill)
      end)

      {:ok, call} =
        Sipper.call(ua, "sip:600@voice.example.test",
          offer: :delayed,
          reliable: :supported,
          responder: responder,
          fallback: fallback,
          answer_timeout: 1500
        )

      assert_receive {:primary_request, %{method: "INVITE"} = inv}, 500

      offer =
        Message.response(inv, 183, "Progress", [
          {"Contact", "<sip:a@127.0.0.1:#{first.port}>"},
          {"Require", "100rel"},
          {"RSeq", "15"}
        ])
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")
        |> Message.set_body("offer", "application/sdp")

      :ok = Peer.send_message(first, offer)
      assert_receive :requested, 500

      case ctx.scenario do
        :refused_backup ->
          send(fallback, :release)
          assert_receive {:decline, {:ok, :reserved}}, 500

        scenario when scenario in [:claimed_write, :stalled_prack, :prack_first] ->
          :sys.replace_state(ua, &put_in(&1.endpoints.tcp, owner))

        _ ->
          :sys.suspend(tcp)
      end

      failed =
        Message.response(inv, 503, "Busy")
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

      :ok = Peer.send_message(first, failed)
      assert_receive {:primary_request, %{method: "ACK"}}, 500

      case ctx.scenario do
        scenario when scenario in [:claimed_write, :stalled_prack, :prack_first] ->
          assert_receive {:"$gen_cast", {:prepare_invite, dial, _, _, flow}}, 500
          send(flow, {:sipper, dial, :stream_ready})
          assert_receive {:"$gen_cast", {:queue_invite, gate, _, opts, ^flow}}, 500
          {:ok, write_listener} = :gen_tcp.listen(0, [:binary, active: false, ip: first.ip])
          {:ok, write_port} = :inet.port(write_listener)
          {:ok, socket} = :gen_tcp.connect(first.ip, write_port, [:binary, active: false])
          {:ok, remote} = :gen_tcp.accept(write_listener, 500)
          send(opts[:write_guard] || flow, {:writing_invite, gate, socket, socket})
          :ok = :atomics.compare_exchange(gate, 1, 0, 1)
          :sys.replace_state(ua, &put_in(&1.endpoints.tcp, tcp))

          unless scenario == :prack_first do
            :ok = Sipper.hangup(call)
            assert_receive {:sipper_call, ^call, {:ending, :local}}, 500
          end

          if scenario in [:stalled_prack, :prack_first] do
            udp = :sys.get_state(ua).endpoint
            :sys.suspend(udp)

            try do
              send(fallback, :release)

              if scenario == :prack_first do
                assert Enum.any?(1..50, fn _ ->
                         Process.sleep(5)
                         {:messages, messages} = Process.info(udp, :messages)

                         Enum.any?(
                           messages,
                           &match?(
                             {:"$gen_call", _, {:request_message, %{method: "PRACK"}, _, _}},
                             &1
                           )
                         )
                       end)

                :ok = Sipper.hangup(call)
                assert_receive {:sipper_call, ^call, {:ending, :local}}, 500
              end

              assert {:error, :closed} = :gen_tcp.recv(remote, 0, 800)
            after
              :sys.resume(udp)
            end

            assert_receive {:decline, {:ok, :declined}}, 500
          else
            send(fallback, :release)
            assert_receive {:decline, {:ok, :declined}}, 250
            send(flow, {:invite_submission, gate, {:error, :send_failed}})
          end

        :refused_backup ->
          :ok

        other ->
          try do
            if other == :lost_responder do
              monitor = Process.monitor(responder)
              Process.unlink(responder)
              Process.exit(responder, :kill)
              assert_receive {:DOWN, ^monitor, :process, _, _}
            end

            send(fallback, :release)
            assert_receive {:decline, {:ok, :declined}}, 500
          after
            :sys.resume(tcp)
          end
      end

      assert_receive {:primary_request, %{method: "PRACK", body: "decline"} = prack}, 500
      assert_receive {:sipper_call, ^call, {:ended, cause, cleanup}}, 1000

      case ctx.scenario do
        scenario when scenario in [:claimed_write, :stalled_prack, :prack_first] ->
          assert {:local, {:unconfirmed, _}} = {cause, cleanup}

        :lost_responder ->
          assert {:media_failed, :final_acked} = {cause, cleanup}

        _ ->
          assert {{:failed, %{kind: :transport}}, :final_acked} = {cause, cleanup}
      end

      assert Process.alive?(call.flow)
      monitor = Process.monitor(call.flow)
      :ok = Peer.send_message(first, Message.response(prack, 481, "Gone"))
      assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
      ref = call.ref
      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua)
    end
  end

  for cancel <- [true, false] do
    @tag cancel_backup: cancel
    @tag :retry_review
    test "an ACKed 503 followed by a silent backup survives retirement with cancel=#{cancel}",
         ctx do
      first =
        Peer.start(fn
          %{method: "INVITE"} = inv -> Message.response(inv, 503, "Busy")
          _ -> nil
        end)

      owner = self()

      silent =
        Peer.start(fn _ ->
          send(owner, :backup_sent)
          nil
        end)

      {:ok, ua} = start_discovery(two_candidate_resolver([first, silent]), t1: 10)
      {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test", offer: "local")
      monitor = Process.monitor(call.flow)

      assert_receive :backup_sent, 500
      if ctx.cancel_backup, do: Sipper.hangup(call)

      assert_receive {:sipper_call, ^call, {:ended, cause, {:unconfirmed, %{kind: :timer_b}}}},
                     2000

      if ctx.cancel_backup,
        do: assert(cause == :local),
        else: assert({:failed, %{kind: :timer_b}} = cause)

      assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
      ref = call.ref
      assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua)
    end
  end

  @tag :retry_review
  test "an earlier 180 does not prevent silent B on the authenticated transaction" do
    variable = "SIPPER_TEST_TIMER_#{System.unique_integer([:positive])}"
    System.put_env(variable, "fixture")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:voice.example.test",
        source: {:env, variable}
      )

    owner = self()

    first =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          unless Message.get(inv, "Authorization") do
            ringing =
              Message.response(inv, 180, "Ringing")
              |> Message.put_first("To", Message.get(inv, "To") <> ";tag=ring")

            challenge =
              Message.response(inv, 401, "Challenge", [
                {"WWW-Authenticate",
                 ~s(Digest realm="lab", nonce="same", algorithm=SHA-256, qop="auth")}
              ])

            {:replies, [ringing, challenge]}
          end

        _ ->
          nil
      end)

    second =
      Peer.start(fn
        %{method: "INVITE"} = req ->
          send(owner, {:backup, req})
          Message.response(req, 486, "Busy")

        _ ->
          nil
      end)

    {:ok, ua} =
      start_discovery(two_candidate_resolver([first, second]), credentials: [credential], t1: 15)

    {:ok, call} =
      Sipper.call(ua, "sip:600@voice.example.test", offer: "local", ring_timeout: 3500)

    assert_receive {:sipper_call, ^call, {:progress, "ring", 180}}, 500
    assert_receive {:backup, req}, 2000
    assert Message.cseq(req) == {2, "INVITE"}
    refute Message.get(req, "Authorization")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{status: 486}}, {:unconfirmed, %{kind: :timer_b}}}},
                   500
  end

  @tag :retry_review
  test "a 503 crossing CANCEL suppresses the next probe" do
    parent = self()

    first =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          send(parent, {:initial, inv})

          Message.response(inv, 180, "Ringing")
          |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

        %{method: "CANCEL"} = cancel ->
          send(parent, :cancel)
          Message.response(cancel, 200, "OK")

        %{method: "OPTIONS"} = req ->
          Message.response(req, 404, "Wrong")

        _ ->
          nil
      end)

    second = Peer.start(fn req -> Message.response(req, 200, "OK") end)
    {:ok, ua} = start_discovery(two_candidate_resolver([first, second]), [])
    target = "sip:600@voice.example.test"
    {:ok, call} = Sipper.call(ua, target, offer: "local")
    assert_receive {:initial, inv}, 500
    assert_receive {:sipper_call, ^call, {:progress, "a", 180}}, 500
    :ok = Sipper.hangup(call)
    assert_receive :cancel, 500

    final =
      Message.response(inv, 503, "Busy", [{"Retry-After", "30"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

    :ok = Peer.send_message(first, final)
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 500
    {:ok, probe} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 500
  end

  @tag :invite_retry
  test "private PRACK failure after 503 cannot cancel a reused tag on the next branch" do
    owner = self()

    [first, second] =
      peers =
      for name <- [:first, :second] do
        Peer.start(fn req ->
          send(owner, {name, req})
          nil
        end)
      end

    {:ok, ua} = start_discovery(two_candidate_resolver(peers), [])

    responder =
      spawn_link(fn ->
        relay = fn next ->
          receive do
            {:answer, call, x, body} -> send(owner, {:answered, Sipper.answer(ua, call, x, body)})
            event -> send(owner, event)
          end

          next.(next)
        end

        relay.(relay)
      end)

    on_exit(fn -> Process.exit(responder, :kill) end)

    fallback =
      spawn_link(fn ->
        receive do
          {:sipper_fallback, call, {:decline_needed, _, x, _, _}} ->
            receive do
              :release -> send(owner, {:reserve, Sipper.answer(ua, call, x, {:decline, "no"})})
            end
        end

        Process.sleep(:infinity)
      end)

    on_exit(fn -> Process.exit(fallback, :kill) end)

    {:ok, call} =
      Sipper.call(ua, "sip:600@voice.example.test",
        offer: :delayed,
        responder: responder,
        fallback: fallback,
        reliable: :supported
      )

    assert_receive {:first, %{method: "INVITE"} = inv}, 500

    offer = fn req, port ->
      Message.response(req, 183, "Progress", [
        {"Contact", "<sip:a@127.0.0.1:#{port}>"},
        {"Require", "100rel"},
        {"RSeq", "15"}
      ])
      |> Message.put_first("To", Message.get(req, "To") <> ";tag=a")
      |> Message.set_body("offer", "application/sdp")
    end

    :ok = Peer.send_message(first, offer.(inv, first.port))
    assert_receive {:sipper_call, ^call, {:offer, "a", old, :prack, _, _}}, 500

    failed =
      Message.response(inv, 503, "Busy")
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

    :ok = Peer.send_message(first, failed)
    assert_receive {:first, %{method: "ACK"}}, 500
    assert_receive {:second, %{method: "INVITE"} = retry}, 500
    :ok = Peer.send_message(second, offer.(retry, second.port))
    assert_receive {:sipper_call, ^call, {:offer, "a", new, :prack, _, _}}, 500
    refute old == new
    send(responder, {:answer, call, old, "late"})
    assert_receive {:answered, {:error, %Error{kind: :expired_exchange}}}
    send(fallback, :release)
    assert_receive {:reserve, {:ok, :declined}}, 500
    assert_receive {:first, %{method: "PRACK", body: "no"} = decline}, 500
    :ok = Peer.send_message(first, Message.response(decline, 481, "Gone"))
    refute_receive {:second, %{method: "CANCEL"}}, 150
    send(responder, {:answer, call, new, "yes"})
    assert_receive {:answered, {:ok, :answered}}
    assert_receive {:second, %{method: "PRACK", body: "yes"} = accepted}, 500
    assert Message.cseq(accepted) == Message.cseq(decline)
    :ok = Peer.send_message(second, Message.response(accepted, 200, "OK"))
    :ok = Peer.send_message(second, Message.response(retry, 486, "Busy"))
    assert_receive {:sipper_call, ^call, {:ended, {:failed, %{status: 486}}, :final_acked}}, 500
  end

  @tag :invite_retry
  test "an authenticated 503 keeps CSeq but the new destination must challenge afresh" do
    variable = "SIPPER_TEST_CARRY_#{System.unique_integer([:positive])}"
    System.put_env(variable, "fixture")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:voice.example.test",
        source: {:env, variable}
      )

    owner = self()

    peers =
      for status <- [503, 486] do
        Peer.start(fn
          %{method: "INVITE"} = inv ->
            send(owner, {status, inv})

            if Message.get(inv, "Authorization") do
              Message.response(inv, status, "Busy")
            else
              Message.response(inv, 401, "Challenge", [
                {"WWW-Authenticate",
                 ~s(Digest realm="lab", nonce="same", algorithm=SHA-256, qop="auth")}
              ])
            end

          _ ->
            nil
        end)
      end

    {:ok, ua} = start_discovery(two_candidate_resolver(peers), credentials: [credential])
    {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test", offer: "local")
    assert_receive {503, original}, 1000
    assert_receive {503, signed}, 1000
    assert Message.cseq(signed) == {2, "INVITE"}
    assert_receive {486, fresh}, 1000
    assert Message.cseq(fresh) == {2, "INVITE"}
    refute Message.get(fresh, "Authorization")
    assert Message.call_id(fresh) == Message.call_id(original)
    assert_receive {486, second}, 1000
    assert Message.cseq(second) == {3, "INVITE"}
    assert Message.get(second, "Authorization") =~ "nc=00000002"

    assert_receive {:sipper_call, ^call, {:ended, {:failed, %Error{status: 486}}, :final_acked}},
                   500

    :ok = Sipper.close(ua)
  end

  @tag :invite_retry
  test "503 after ringing pins ACK to the old branch and suppresses it across operations" do
    owner = self()

    first =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          send(owner, {:primary, inv})

          ringing =
            Message.response(inv, 180, "Ringing")
            |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

          failed =
            Message.response(inv, 503, "Busy", [{"Retry-After", "30"}])
            |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

          {:replies, [ringing, failed, failed]}

        req ->
          send(owner, {:primary, req})
          nil
      end)

    second =
      Peer.start(fn
        %{method: "INVITE"} = inv ->
          send(owner, {:backup, inv})
          Message.response(inv, 486, "Busy")

        %{method: "ACK"} = ack ->
          send(owner, {:backup, ack})
          nil

        %{method: "OPTIONS"} = probe ->
          Message.response(probe, 200, "OK")
      end)

    {:ok, ua} = start_discovery(two_candidate_resolver([first, second]), [])
    target = "sip:600@voice.example.test"
    {:ok, call} = Sipper.call(ua, target, offer: "local", ring_timeout: 3000)
    assert_receive {:primary, %{method: "INVITE"} = original}, 500
    assert_receive {:sipper_call, ^call, {:progress, "early", 180}}, 500
    assert_receive {:primary, %{method: "ACK"} = ack}, 500
    assert_receive {:primary, ^ack}, 500
    assert Message.top_via_branch(ack) == Message.top_via_branch(original)
    assert_receive {:backup, %{method: "INVITE"} = retry}, 1000
    assert retry.request_uri == target
    assert retry.body == original.body

    for name <- ["Call-ID", "From", "To", "CSeq"],
        do: assert(Message.get(retry, name) == Message.get(original, name))

    refute Message.top_via_branch(retry) == Message.top_via_branch(original)
    assert_receive {:backup, %{method: "ACK"} = last}, 500
    assert Message.top_via_branch(last) == Message.top_via_branch(retry)

    assert_receive {:sipper_call, ^call, {:ended, {:failed, %Error{status: 486}}, :final_acked}},
                   500

    {:ok, probe} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1000
    refute_received {:primary, _}
    :ok = Sipper.close(ua)
  end

  @tag :invite_retry
  test "a last 503 reports its delay and suppresses a subsequent direct call" do
    peer =
      Peer.start(fn
        %{method: "INVITE"} = inv -> Message.response(inv, 503, "Busy", [{"Retry-After", "60"}])
        _ -> nil
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    target = "sip:600@127.0.0.1"
    {:ok, call} = Sipper.call(ua, target, offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{status: 503, retry_after: 60}}, :final_acked}},
                   1000

    {:ok, next} = Sipper.call(ua, target, offer: "local")

    assert_receive {:sipper_call, ^next,
                    {:ended, {:failed, %Error{kind: :no_route, retry_after: 60}}, :no_request}},
                   500

    :ok = Sipper.close(ua)
  end

  @tag :invite_retry
  @tag :retry_review
  test "silent B advances but leaves unconfirmed cleanup after the backup final" do
    silent = Peer.start(fn _ -> nil end)

    backup =
      Peer.start(fn
        %{method: "INVITE"} = inv -> Message.response(inv, 503, "Busy")
        _ -> nil
      end)

    {:ok, ua} = start_discovery(two_candidate_resolver([silent, backup]), t1: 10)
    {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test", offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{status: 503}},
                     {:unconfirmed, %Error{kind: :timer_b}}}},
                   2000

    assert Message.call_id(hd(Peer.requests(silent))) ==
             Message.call_id(hd(Peer.requests(backup)))

    monitor = Process.monitor(call.flow)
    assert_receive {:DOWN, ^monitor, :process, _, _}, 500
    ref = call.ref
    assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua)
  end

  test "timer F advances to the next candidate with a fresh branch" do
    silent = Peer.start(fn _request -> nil end)
    second = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    resolver = two_candidate_resolver([silent, second])
    {:ok, ua} = start_discovery(resolver, t1: 10)

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    first_requests = Peer.requests(silent)
    second_requests = Peer.requests(second)
    assert first_requests != []
    assert second_requests != []

    first_request = hd(first_requests)
    second_request = hd(second_requests)

    assert Message.call_id(first_request) == Message.call_id(second_request)
    assert Message.cseq(first_request) == Message.cseq(second_request)
    refute Message.top_via_branch(first_request) == Message.top_via_branch(second_request)

    first_branch = Message.top_via_branch(first_request)
    assert Enum.all?(first_requests, &(Message.top_via_branch(&1) == first_branch))
  end

  @tag :retry_contract
  test "a candidate change drops both signatures while preserving challenge increments" do
    variable = "SIPPER_TEST_CHANGE_#{System.unique_integer([:positive])}"
    System.put_env(variable, "fixture")
    on_exit(fn -> System.delete_env(variable) end)

    credentials =
      for {role, host} <- [origin: "origin.example.test", proxy: "voice.example.test"] do
        Sipper.Credential.new!(
          scope: role,
          realm: "lab",
          username: "600",
          service: "sip:" <> host,
          source: {:env, variable}
        )
      end

    one =
      Peer.start(fn req ->
        cond do
          !Message.get(req, "Proxy-Authorization") ->
            Message.response(req, 407, "Challenge", [
              {"Proxy-Authenticate", ~s(Digest realm="lab", nonce="p", qop="auth")}
            ])

          !Message.get(req, "Authorization") ->
            Message.response(req, 401, "Challenge", [
              {"WWW-Authenticate", ~s(Digest realm="lab", nonce="o", qop="auth")}
            ])

          true ->
            Message.response(req, 503, "Busy")
        end
      end)

    two = Peer.start(fn req -> Message.response(req, 200, "OK") end)

    account = [
      aor: "sip:600@origin.example.test",
      profile: :loopback_lab,
      routing: :rfc3263,
      outbound_proxy: "sip:voice.example.test",
      credentials: credentials
    ]

    {:ok, ua} =
      Account.start_link([account: account, observer: self()], two_candidate_resolver([one, two]))

    assert {:ok, probe} = Sipper.options(ua, "sip:601@origin.example.test")
    ref = Sipper.Probe.correlation(probe)

    for ordinal <- 1..2 do
      assert_receive event, 1000
      assert event == {:route, ref, :udp, ordinal}
    end

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1000
    :ok = Sipper.close(ua)
    refute_received {:route, ^ref, _, _}
    refute_received {:sipper_options, ^probe, _}
    assert [first, second, signed] = Peer.requests(one)
    assert [fresh] = Peer.requests(two)
    assert Message.get(signed, "Authorization")
    assert Message.get(signed, "Proxy-Authorization")
    refute Message.get(fresh, "Authorization")
    refute Message.get(fresh, "Proxy-Authorization")
    requests = [first, second, signed, fresh]
    assert length(Enum.uniq_by(requests, &Message.top_via_branch/1)) == 4

    assert length(
             Enum.uniq_by(
               requests,
               &{&1.request_uri, &1.body, Message.get(&1, "From"), Message.get(&1, "To"),
                Message.call_id(&1)}
             )
           ) == 1

    {initial, "OPTIONS"} = Message.cseq(first)
    assert Message.cseq(second) == {initial + 1, "OPTIONS"}
    assert Message.cseq(signed) == {initial + 2, "OPTIONS"}
    assert Message.cseq(fresh) == Message.cseq(signed)
  end

  @tag :retry_contract
  test "one OPTIONS deadline covers a delayed 503 and the silent second peer" do
    one =
      Peer.start(fn req ->
        Process.sleep(300)
        Message.response(req, 503, "Busy")
      end)

    two = Peer.start(fn _ -> nil end)
    account = [aor: "sip:600@voice.example.test", routing: :rfc3263, t1: 1000]

    {:ok, ua} =
      Account.start_link([account: account, observer: self()], two_candidate_resolver([one, two]))

    assert {:ok, probe} = Sipper.options(ua, "sip:601@voice.example.test", timeout_ms: 650)
    ref = Sipper.Probe.correlation(probe)

    for ordinal <- 1..2 do
      assert_receive event, 1000
      assert event == {:route, ref, :udp, ordinal}
    end

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :options_deadline, status: nil}}},
                   530

    :ok = Sipper.close(ua)
    assert [_] = Peer.requests(one)
    assert [_] = Peer.requests(two)
    refute_received {:route, ^ref, _, _}
    refute_received {:sipper_options, ^probe, _}
  end

  test "a 503 advances to the next candidate" do
    refusing = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    accepting = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    resolver = two_candidate_resolver([refusing, accepting])
    {:ok, ua} = start_discovery(resolver, t1: 10)

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    refusing_requests = Peer.requests(refusing)
    accepting_requests = Peer.requests(accepting)
    assert refusing_requests != []
    assert [_request] = accepting_requests

    assert Enum.all?(
             refusing_requests,
             &(Message.call_id(&1) == Message.call_id(hd(accepting_requests)))
           )
  end

  test "a 503 Retry-After suppresses the destination for the next probe" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 503, "Service Unavailable", [{"Retry-After", "60"}])
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@127.0.0.1",
          next_hop: {peer.ip, peer.port}
        ]
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :sip_final, status: 503, retry_after: 60}}},
                   2_000

    before = length(Peer.requests(peer))
    assert before > 0

    assert {:ok, probe2} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe2,
                    {:error, %Error{kind: :no_route, stage: :route, status: nil, retry_after: 60}}},
                   2_000

    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :no_route, retry_after: 60}}, :no_request}},
                   1000

    assert length(Peer.requests(peer)) == before
    assert :ok = Sipper.close(ua)
  end

  test "a 503 without a valid positive Retry-After leaves the next operation eligible" do
    for fields <- [[], ["0"], ["bad"], ["+60"], ["60 ("], ["60;duration=x"], ["60", "30"]] do
      headers = Enum.map(fields, &{"Retry-After", &1})
      peer = Peer.start(fn request -> Message.response(request, 503, "Busy", headers) end)
      {:ok, ua} = Sipper.start_link(account: direct_account(peer))

      for _ <- 1..2 do
        assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

        assert_receive {:sipper_options, ^probe,
                        {:error, %Error{kind: :sip_final, status: 503, retry_after: nil}}},
                       500
      end

      assert length(Peer.requests(peer)) == 2
      assert :ok = Sipper.close(ua)
      assert :ok = Peer.stop(peer)
    end
  end

  test "a suppressed DNS set returns the earliest eligible delay without a new transaction" do
    peers =
      for delay <- ["30 (busy);duration=5", "90"] do
        Peer.start(fn request ->
          Message.response(request, 503, "Busy", [{"Retry-After", delay}])
        end)
      end

    {:ok, ua} = start_discovery(two_candidate_resolver(peers), [])
    uri = "sip:600@voice.example.test"
    assert {:ok, first} = Sipper.options(ua, uri)

    assert_receive {:sipper_options, ^first,
                    {:error, %Error{kind: :sip_final, status: 503, retry_after: 90}}},
                   1_000

    assert {:ok, second} = Sipper.options(ua, uri)

    assert_receive {:sipper_options, ^second,
                    {:error, %Error{kind: :no_route, stage: :route, status: nil, retry_after: 30}}},
                   1_000

    assert {:ok, call} = Sipper.call(ua, uri, offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended,
                     {:failed,
                      %Error{kind: :no_route, stage: :route, status: nil, retry_after: 30}},
                     :no_request}},
                   1000

    assert Enum.map(peers, &length(Peer.requests(&1))) == [1, 1]
    assert :ok = Sipper.close(ua)
  end

  test "an IPv6 numeric destination on the IPv4 bind fails locally" do
    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@127.0.0.1",
          next_hop: {{0, 0, 0, 0, 0, 0, 0, 1}, 5060}
        ]
      )

    assert {:error, %Error{kind: :unreachable_bind, stage: :admit, correlation: correlation}} =
             Sipper.options(ua, "sip:600@origin.example.test")

    assert is_reference(correlation)
    assert :ok = Sipper.close(ua)
  end

  test "a resolved IPv6-only destination on the IPv4 bind fails locally" do
    {:ok, zone} =
      Sipper.Test.DNS.start_link(%{
        {"voice.example.test", :naptr} => [
          {:naptr, 10, 10, "s", "SIP+D2U", "", "_sip._udp.voice.example.test"}
        ],
        {"_sip._udp.voice.example.test", :srv} => [
          {:srv, 0, 1, 5060, "edge.example.test"}
        ],
        {"edge.example.test", :aaaa} => [{:aaaa, {0, 0, 0, 0, 0, 0, 0, 1}}]
      })

    resolver = DNS.resolver(nameservers: [Sipper.Test.DNS.address(zone)], timeout: 500)
    {:ok, ua} = start_discovery(resolver, [])

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :unreachable_bind, stage: :route}}},
                   2_000

    assert :ok = Sipper.close(ua)
  end

  @tag :resolver_contract
  test "managed NXDOMAIN stops at the original name while NODATA follows SRV" do
    peer = Peer.start(fn req -> Message.response(req, 200, "OK") end)
    service = "_sip._udp.voice.example.test"

    zone =
      start_supervised!(
        {Zone,
         %{
           {service, :srv} => [{:srv, 0, 1, peer.port, "edge.example.test"}],
           {"edge.example.test", :a} => [{:a, peer.ip}]
         }}
      )

    resolver = DNS.resolver(nameservers: [Zone.address(zone)], timeout: 500)
    {:ok, ua} = start_discovery(resolver, [])
    assert {:ok, absent} = Sipper.options(ua, "sip:600@absent.example.test")

    assert_receive {:sipper_options, ^absent, {:error, %Error{kind: :no_route, stage: :route}}},
                   1500

    assert Zone.queries(zone) == [{"absent.example.test", :naptr}]
    assert Peer.requests(peer) == []
    assert {:ok, present} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^present, {:ok, 200}}, 1500
    queries = Zone.queries(zone)
    assert [{"absent.example.test", :naptr}, {"voice.example.test", :naptr} | _] = queries
    assert {service, :srv} in queries
    assert {"edge.example.test", :a} in queries
    assert [%{method: "OPTIONS"}] = Peer.requests(peer)
    :ok = Sipper.close(ua)
  end

  for mode <- [:temporary, :crash, :owner_down, :close] do
    @tag :resolver_contract
    @tag mode: mode
    test "managed DNS handles #{mode} and retires the question", %{mode: mode} do
      parent = self()

      resolver = fn name, type ->
        send(parent, {:query, self(), name, type})

        receive do
          :temporary -> {:error, :temporary}
          :crash -> Process.exit(self(), :kill)
        end
      end

      {:ok, ua} = start_discovery(resolver, [])
      submit = fn -> Sipper.options(ua, "sip:600@voice.example.test") end

      {probe, owner} =
        if mode == :owner_down do
          owner =
            spawn(fn ->
              send(parent, {:submitted, submit.()})

              receive do
                :stop -> :ok
              end
            end)

          assert_receive {:submitted, {:ok, probe}}, 1000
          {probe, owner}
        else
          {:ok, probe} = submit.()
          {probe, nil}
        end

      assert_receive {:query, pid, "voice.example.test", :naptr}, 1000
      monitor = Process.monitor(pid)

      case mode do
        :close ->
          assert :ok = Sipper.close(ua)
          assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :closing}}}

        :owner_down ->
          send(owner, :stop)

        _ ->
          send(pid, mode)

          assert_receive {:sipper_options, ^probe,
                          {:error, %Error{kind: :dns_unavailable, stage: :route}}},
                         1000
      end

      assert_receive {:DOWN, ^monitor, :process, ^pid, _}, 1000

      unless mode == :close do
        send(
          ua,
          {:probe_resolved, Sipper.Probe.correlation(probe),
           {:error, Error.new(:no_route, :route)}}
        )

        assert :sys.get_state(ua).pending == %{}
        refute_received {:sipper_options, ^probe, _}
        :ok = Sipper.close(ua)
      end

      refute_received {:query, _, _, _}
    end
  end

  test "an options deadline kills the resolver worker" do
    parent = self()

    resolver = fn _name, _type ->
      send(parent, {:resolver_pid, self()})
      Process.sleep(5_000)
      {:error, :nodata}
    end

    {:ok, ua} =
      Account.start_link(
        [account: [aor: "sip:600@voice.example.test", routing: :rfc3263]],
        resolver
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test", timeout_ms: 50)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :options_deadline}}}, 2_000
    assert_receive {:resolver_pid, pid}, 1_000
    Process.sleep(50)
    refute Process.alive?(pid)
  end

  test "the last 503 is reported when no candidate remains" do
    refusing = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    resolver = two_candidate_resolver([refusing])

    {:ok, ua} = start_discovery(resolver, t1: 10)
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 503}}},
                   2_000
  end

  test "a post-delivery noproc exit is uncertain and preserves the submitted correlation" do
    caller = self()

    account =
      spawn(fn ->
        receive do
          {:"$gen_call", _from, {:options, _uri, _opts, ^caller, ref, _expiry}} ->
            send(caller, {:received_options, ref})
            exit(:noproc)
        after
          2_000 -> :ok
        end
      end)

    result = Sipper.options(account, "sip:600@127.0.0.1")
    assert_received {:received_options, correlation}
    assert is_reference(correlation)

    assert {:error, %Error{kind: :admission_unknown, stage: :admit, correlation: ^correlation}} =
             result
  end

  test "a dead account PID returns ua_down with a local correlation" do
    pid = spawn(fn -> :ok end)
    monitor = Process.monitor(pid)
    assert_receive {:DOWN, ^monitor, :process, ^pid, _reason}

    assert {:error, %Error{kind: :ua_down, stage: :admit, correlation: correlation}} =
             Sipper.options(pid, "sip:600@127.0.0.1")

    assert is_reference(correlation)
  end

  test "admission returns before resolver work finishes" do
    parent = self()

    resolver = fn _name, _type ->
      send(parent, :resolver_started)
      Process.sleep(300)
      {:error, :nodata}
    end

    {:ok, ua} = start_discovery(resolver, [])

    started = System.monotonic_time(:millisecond)
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert System.monotonic_time(:millisecond) - started < 100
    assert_receive :resolver_started, 1_000
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :no_route}}}, 2_000
  end

  test "a fixed insecure hop cannot carry a sips request" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@127.0.0.1",
          next_hop: {peer.ip, peer.port}
        ]
      )

    assert {:error, %Error{kind: :secure_route_required, stage: :admit}} =
             Sipper.options(ua, "sips:600@voice.example.test")

    assert Peer.requests(peer) == []
  end

  test "a probe error carries the handle correlation" do
    peer = Peer.start(fn request -> Message.response(request, 404, "Not Found") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{correlation: correlation}}},
                   2_000

    assert correlation == Sipper.Probe.correlation(probe)
  end

  test "timeout_ms bounds the whole operation" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = internal_start(direct_account(peer, t1: 60_000))

    assert {:ok, probe} =
             Sipper.options(ua, "sip:600@127.0.0.1", timeout_ms: 50)

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :options_deadline, stage: :options}}},
                   2_000
  end

  test "invalid probe options are rejected before sending" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.options(ua, "sip:600@127.0.0.1", timeout_ms: 0)

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.options(ua, "sip:600@127.0.0.1", destination: {127, 0, 0, 1})

    assert Peer.requests(peer) == []
  end

  test "auth none refuses a challenge without using account credentials" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 401, "Unauthorized", [
          {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\""}
        ])
      end)

    variable = "SIPPER_TEST_AUTH_NONE_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    account =
      direct_account(peer) ++
        [
          credentials: [
            Sipper.Credential.new!(
              scope: :origin,
              realm: "lab",
              username: "600",
              service: "sip:127.0.0.1",
              source: {:env, variable}
            )
          ]
        ]

    {:ok, ua} = Sipper.start_link(account: account)

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1", auth: :none)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :auth_required}}},
                   2_000
  end

  test "owner death drops its probe and keeps the account alive" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = internal_start(direct_account(peer, t1: 60_000))
    monitor = Process.monitor(ua)

    owner =
      spawn(fn ->
        {:ok, _probe} = Sipper.options(ua, "sip:600@127.0.0.1", timeout_ms: 60_000)
        :ok
      end)

    owner_monitor = Process.monitor(owner)
    assert_receive {:DOWN, ^owner_monitor, :process, ^owner, _reason}, 1_000

    assert {:ok, _probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    refute_receive {:DOWN, ^monitor, :process, ^ua, _reason}, 100
    assert :ok = Sipper.close(ua)
  end

  test "only the configured admin may close the account" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    parent = self()

    spawn(fn ->
      send(parent, {:close_result, Sipper.close(ua, 1_000)})
    end)

    assert_receive {:close_result, {:error, %Error{kind: :not_owner, stage: :drain}}}, 1_000
    refute_received {:close_result, :ok}
    assert :ok = Sipper.close(ua)
  end

  for param <- ["transport=tcp", "%74ransport=tcp", "transport=%74cp"],
      proxy <- [:none, :explicit, :implicit, :matching] do
    @tag :probe_service
    @tag param: param, proxy: proxy
    test "OPTIONS selects TCP for #{param} with proxy #{proxy}", ctx do
      {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(listener)
      {:ok, udp} = :gen_udp.open(port, [:binary, active: false, ip: {127, 0, 0, 1}])
      service = "127.0.0.1:#{port};#{ctx.param}"

      target =
        case ctx.proxy do
          :none -> "sip:600@" <> service
          :explicit -> "sip:600@voice.example.test"
          _ -> "sip:600@voice.example.test;" <> ctx.param
        end

      account = [aor: "sip:600@127.0.0.1", routing: :rfc3263]

      opts =
        case ctx.proxy do
          :none -> []
          :implicit -> [outbound_proxy: "sip:127.0.0.1:#{port}"]
          _ -> [outbound_proxy: "sip:" <> service]
        end

      {:ok, ua} = Sipper.start_link(account: account ++ opts)
      {:ok, probe} = Sipper.options(ua, target)
      assert {:error, :timeout} = :gen_udp.recv(udp, 0, 50)
      assert {:ok, socket} = :gen_tcp.accept(listener, 1000)
      {:ok, raw} = :gen_tcp.recv(socket, 0, 1000)
      req = Message.parse!(raw, framing: :stream)
      assert req.request_uri == target
      :ok = :gen_tcp.send(socket, Message.encode(Message.response(req, 200, "OK")))
      assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1000
      :ok = Sipper.close(ua)
    end
  end

  for {target, proxy} <- [{"tcp", "udp"}, {"udp", "tcp"}, {"%74cp", "udp"}] do
    @tag :probe_service
    @tag target: target, proxy: proxy
    test "refuse #{target} through a #{proxy} proxy before scheduling a route", ctx do
      peer = Peer.start(fn _ -> nil end)

      account = [
        aor: "sip:600@127.0.0.1",
        routing: :rfc3263,
        outbound_proxy: "sip:127.0.0.1:#{peer.port};transport=#{ctx.proxy}"
      ]

      {:ok, ua} = Sipper.start_link(account: account, observer: self())
      uri = "sip:test@voice.example.test;transport=" <> ctx.target

      assert {:error, %Error{kind: :invalid_option, stage: :admit, correlation: ref}} =
               Sipper.options(ua, uri)

      assert is_reference(ref)

      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.call(ua, uri, offer: "local")

      refute_receive {:route, _, _, _}, 50
      assert Peer.requests(peer) == []
      :ok = Sipper.close(ua)
    end
  end

  for {param, kind} <- [
        {"%74ransport=tcp", :invalid_option},
        {"%6daddr=127.0.0.1", :invalid_target},
        {"ttl=3", :invalid_target},
        {"method=OPTIONS", :invalid_target}
      ] do
    @tag :probe_service
    @tag param: param, kind: kind
    test "OPTIONS applies policy to proxy #{param}", %{param: param, kind: kind} do
      peer = Peer.start(fn _ -> nil end)

      {:ok, ua} =
        Sipper.start_link(
          account: direct_account(peer, outbound_proxy: "sip:127.0.0.1;" <> param)
        )

      assert {:error, %Error{kind: ^kind, stage: :admit}} =
               Sipper.options(ua, "sip:test@127.0.0.1")

      :ok = Sipper.close(ua)
      assert Peer.requests(peer) == []
    end
  end

  for {address, valid} <- [
        {~s(sip:peer@127.0.0.1;tag=t;other="<"), true},
        {~s(sip:peer@127.0.0.1;tag=t;other="x;ttl=foo"), true},
        {~s(<sip:peer@127.0.0.1>;tag=t;other="x;ttl=foo"), true},
        {~s(sip:peer@127.0.0.1;tag=t;method=INVITE), true},
        {~s(sip:peer@127.0.0.1;tag=t;user="extension value"), true},
        {~s(sip:peer@127.0.0.1;tag=t;user="unclosed), false},
        {~s(sip:peer@127.0.0.1;tag=t;other=a;OTHER=b), false},
        {~s(sip:pe?er@127.0.0.1;tag=t), false},
        {~s(<sip:pe?er@127.0.0.1>;tag=t), true},
        {~s(<sip:peer@127.0.0.1>;tag=t;other="<"), true},
        {"<sip:peer@127.0.0.1;user=bad:token>;tag=t", false},
        {"<sip:peer@127.0.0.1;%75ser=bad:token>;tag=t", false},
        {"<sip:peer@127.0.0.1;transport=bad:token>;tag=t", false},
        {"<sip:peer@127.0.0.1;ttl=foo>;tag=t", false},
        {"<sip:peer@127.0.0.1;method=INVITE>;tag=t", false},
        {"<sip:peer@127.0.0.1;user=phone;user=phone>;tag=t", false},
        {"<sip:peer@127.0.0.1;user=phone;%75ser=phone>;tag=t", false}
      ] do
    @tag :probe_service
    @tag address: address, valid: valid
    test "OPTIONS response checks address #{address}", ctx do
      peer =
        Peer.start(fn req ->
          Message.response(req, 200, "OK") |> Message.put("To", ctx.address)
        end)

      {:ok, ua} = Sipper.start_link(account: direct_account(peer))
      {:ok, probe} = Sipper.options(ua, "sip:test@127.0.0.1")
      assert_receive {:sipper_options, ^probe, result}, 1000

      if ctx.valid,
        do: assert(result == {:ok, 200}),
        else: assert({:error, %Error{kind: :malformed_response, stage: :options}} = result)

      :ok = Sipper.close(ua)
    end
  end

  test "an explicit TCP target is admitted under default discovery" do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        active: false,
        packet: :raw,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listener)

    spawn_link(fn ->
      {:ok, socket} = :gen_tcp.accept(listener, 2_000)
      {:ok, raw} = :gen_tcp.recv(socket, 0, 2_000)
      request = Message.parse!(raw, framing: :stream)
      response = Message.response(request, 200, "OK", [])
      :gen_tcp.send(socket, Message.encode(response))
      Process.sleep(500)
      :gen_tcp.close(socket)
    end)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@voice.example.test", routing: :rfc3263])

    assert {:ok, probe} =
             Sipper.options(ua, "sip:600@127.0.0.1:#{port};transport=tcp")

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    assert :ok = Sipper.close(ua)
  end

  test "a TCP connect failure returns the handle before the transport error" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listen)
    :gen_tcp.close(listen)

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@127.0.0.1",
          transport: :tcp,
          next_hop: {{127, 0, 0, 1}, port}
        ]
      )

    started = System.monotonic_time(:millisecond)
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert System.monotonic_time(:millisecond) - started < 100
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :transport}}}, 2_000
  end

  @tag :probe_fix
  test "malformed option tails and URI octets cannot send or stop an account" do
    peer = Peer.start(fn _ -> nil end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    Process.unlink(ua)

    for {target, opts, kind} <- [
          {"sip:test%z@127.0.0.1", [], :invalid_target},
          {"sip:test@127.0.0.1:+5060", [], :invalid_target},
          {"sip:test@127.0.0.1", [{:auth, :none} | :bad], :invalid_option}
        ] do
      assert {:error, %Error{stage: :admit, kind: ^kind, correlation: id}} =
               Sipper.options(ua, target, opts)

      assert is_reference(id)
    end

    assert :ok = Sipper.close(ua)
    assert [] == Peer.requests(peer)
  end

  @tag :probe_guard
  test "an Outbound reg-id cannot retain a function in a managed restart" do
    outbound = [
      instance: "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab",
      mode: :required,
      flows: [{fn -> :secret end, "sip:127.0.0.1"}]
    ]

    opts = [admin: self(), account: [aor: "sip:600@127.0.0.1", outbound: outbound]]

    assert_raise ArgumentError, "invalid managed account configuration", fn ->
      Sipper.child_spec(opts)
    end

    assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(opts)
  end

  @tag :probe_guard
  test "a signed service port cannot authorize a credential" do
    meta = [
      scope: :origin,
      realm: "lab",
      username: "600",
      service: "sip:127.0.0.1:+5060",
      source: {:env, "SECRET"}
    ]

    assert {:error, :invalid_credential} = Sipper.Credential.new(meta)

    opts = [
      admin: self(),
      account: [aor: "sip:600@127.0.0.1", credentials: [struct!(Sipper.Credential, meta)]]
    ]

    assert_raise ArgumentError, "invalid managed account configuration", fn ->
      Sipper.child_spec(opts)
    end

    assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(opts)
  end

  for suffix <- [
        "ttl=foo",
        "ttl=1",
        "method=INVITE",
        "%6dethod=OPTIONS",
        "%74TL=0",
        "user",
        "user=bad:token",
        "%6daddr=127.0.0.1"
      ] do
    @tag :probe_guard
    @tag suffix: suffix
    test "OPTIONS refuses #{suffix} before sending", %{suffix: suffix} do
      peer = Peer.start(fn _ -> nil end)
      {:ok, ua} = Sipper.start_link(account: direct_account(peer))

      assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
               Sipper.options(ua, "sip:test@127.0.0.1;" <> suffix)

      :ok = Sipper.close(ua)
      assert Peer.requests(peer) == []
    end
  end

  @tag :probe_guard
  test "OPTIONS preserves extension URI parameters" do
    peer = Peer.start(fn req -> Message.response(req, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    target = "sip:test@127.0.0.1;user=custom;vendor=ttl;lr"
    {:ok, probe} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 1000
    assert [%{request_uri: ^target}] = Peer.requests(peer)
    :ok = Sipper.close(ua)
  end

  for fault <- [
        "Call-ID",
        "CSeq",
        "signed sequence",
        "missing To",
        "empty To",
        "bad To",
        "empty From"
      ] do
    @tag :probe_guard
    @tag :probe_fix
    @tag fault: fault
    test "a matched OPTIONS response rejects #{fault} ambiguity", %{fault: fault} do
      peer =
        Peer.start(fn req ->
          response = Message.response(req, 200, "OK")

          case fault do
            "empty To" -> Message.put(response, "To", "<>")
            "bad To" -> Message.put(response, "To", "<not a URI>;tag=t")
            "empty From" -> Message.put(response, "From", "<>;tag=" <> Message.from_tag(req))
            "missing To" -> Message.delete(response, "To")
            "signed sequence" -> Message.put(response, "CSeq", "+" <> Message.get(req, "CSeq"))
            field -> Message.add(response, field, Message.get(req, field))
          end
        end)

      {:ok, ua} = Sipper.start_link(account: direct_account(peer))
      {:ok, probe} = Sipper.options(ua, "sip:test@127.0.0.1")

      assert_receive {:sipper_options, ^probe,
                      {:error, %Error{kind: :malformed_response, stage: :options}}},
                     1000

      :ok = Sipper.close(ua)
    end
  end

  @tag :probe_fix
  test "an unrelated OPTIONS response cannot complete a matching branch" do
    parent = self()

    peer =
      Peer.start(fn req ->
        send(parent, {:probe_request, req})
        nil
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    {:ok, probe} = Sipper.options(ua, "sip:test@127.0.0.1")
    assert_receive {:probe_request, req}, 1000
    response = Message.response(req, 200, "OK")
    Peer.send_message(peer, Message.put(response, "Call-ID", "another"))
    Peer.send_message(peer, Message.put(response, "CSeq", "99 OPTIONS"))
    Peer.send_message(peer, Message.response(req, 404, "Not Found"))

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 404}}},
                   1000

    :ok = Sipper.close(ua)
  end

  @tag :probe_fix
  test "a missing proxy signing secret retains 407" do
    peer =
      Peer.start(fn req ->
        Message.response(req, 407, "Challenge", [
          {"Proxy-Authenticate", ~s(Digest realm="lab", nonce="challenge", qop="auth")}
        ])
      end)

    service = "sip:127.0.0.1"

    credential =
      Sipper.Credential.new!(
        scope: :proxy,
        realm: "lab",
        username: "600",
        service: service,
        source: {:env, "SIPPER_MISSING_#{System.unique_integer([:positive])}"}
      )

    {:ok, ua} =
      Sipper.start_link(
        account: direct_account(peer, outbound_proxy: service, credentials: [credential])
      )

    {:ok, probe} = Sipper.options(ua, "sip:test@127.0.0.1")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_unavailable, stage: :authenticate, status: 407}}},
                   1000

    :ok = Sipper.close(ua)
  end

  @tag :probe_fix
  test "discovery work starts after the probe reply" do
    {:ok, ua} = internal_start(aor: "sip:600@127.0.0.1", routing: :rfc3263)
    session = :trace.session_create(:probe_order, self(), [])

    try do
      :trace.process(session, ua, true, [:send, :procs])
      {:ok, probe} = Sipper.options(ua, "sip:600@example.test")

      receive do
        {:trace, ^ua, :spawn, _, _} -> flunk("resolver spawned before admission reply")
        {:trace, ^ua, :send, {_, {:ok, ^probe}}, _} -> :ok
      after
        1000 -> flunk("missing admission reply")
      end

      receive do
        {:trace, ^ua, :spawn, _, _} -> :ok
      after
        1000 -> flunk("discovery never started")
      end
    after
      :trace.session_destroy(session)
      Sipper.close(ua)
    end
  end

  @tag :probe_fix
  test "a late probe result correlates with the timed-out admission exactly once" do
    ua =
      spawn(fn ->
        receive do
          {:"$gen_call", from, {:options, _, _, owner, id, _}} ->
            probe = Sipper.Probe.new(self(), make_ref(), id)

            receive do
              :release ->
                GenServer.reply(from, {:ok, probe})
                send(owner, {:sipper_options, probe, {:ok, 200}})
            end
        end
      end)

    assert {:error, %Error{kind: :admission_unknown, correlation: id}} =
             Sipper.options(ua, "sip:600@example.test")

    send(ua, :release)
    assert_receive {:sipper_options, probe, {:ok, 200}}
    assert Sipper.Probe.correlation(probe) == id
    refute_receive {_, {:ok, ^probe}}
  end

  @tag :account_shape
  test "a supervisor never retains malformed credentials or unknown managed options" do
    account = [aor: "sip:600@127.0.0.1"]

    for invalid <- [
          [account: account ++ [credentials: [%{password: "sensitive-value"}]]],
          [account: account ++ [password: "sensitive-value"]],
          [account: account, password: "sensitive-value"],
          [account: account, admin: self()],
          [account: account, name: "private-name"],
          [account: [aor: "sip:600:secret@127.0.0.1"]],
          [account: account, name: :undefined],
          [account: account ++ [outbound: [password: "example"]]],
          [account: account ++ [registrar: fn -> :bad end]],
          [
            account:
              account ++
                [
                  credentials: [
                    %Sipper.Credential{
                      scope: :origin,
                      username: "600",
                      realm: "lab",
                      service: "sip:127.0.0.1",
                      source: {:env, "SECRET"}
                    }
                    | :bad
                  ]
                ]
          ]
        ] do
      opts = [admin: self()] ++ invalid

      assert_raise ArgumentError, "invalid managed account configuration", fn ->
        Sipper.child_spec(opts)
      end

      assert {:error, %Error{kind: :invalid_option, stage: :admit}} = Sipper.start_link(opts)
    end
  end

  @tag :account_shape
  test "child start failures conceal private identity in Elixir and Erlang reports" do
    {:ok, sup} = Supervisor.start_link([], strategy: :one_for_one)
    {:ok, listener} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)
    marker = "privateidentity123"

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: marker,
        service: "sip:127.0.0.1",
        source: {:env, "SIPPER_TEST_LOCATOR"}
      )

    account = [aor: "sip:#{marker}@127.0.0.1", credentials: [credential]]
    spec = Sipper.child_spec(admin: self(), account: account, port: port)
    {result, log} = ExUnit.CaptureLog.with_log(fn -> Supervisor.start_child(sup, spec) end)
    assert {:error, _} = result

    for data <- [spec, result, log] do
      refute inspect(data, limit: :infinity) =~ marker
      refute IO.iodata_to_binary(:io_lib.format(~c"~p", [data])) =~ marker
    end

    refute inspect(credential) =~ marker
    :ok = Supervisor.stop(sup)
  end

  for process <- [:endpoint, :account], depth <- [:unlimited, 30] do
    @tag account_report: process, depth: depth
    test "a signed probe stays private across #{process} termination at depth #{depth}",
         ctx do
      variable = "SIPPER_TEST_REPORT_#{System.unique_integer([:positive])}"
      System.put_env(variable, "synthetic-password-report")
      on_exit(fn -> System.delete_env(variable) end)

      credential =
        Sipper.Credential.new!(
          scope: :origin,
          realm: "lab",
          username: "privatecaller",
          service: "sip:127.0.0.1",
          source: {:env, variable}
        )

      parent = self()

      peer =
        Peer.start(fn request ->
          case Message.get(request, "Authorization") do
            nil ->
              Message.response(request, 401, "Unauthorized", [
                {"WWW-Authenticate", ~s(Digest realm="lab", nonce="privatechallenge", qop="auth")}
              ])

            auth ->
              {:ok, params} = Sipper.Digest.parse_authorization_result(auth)
              send(parent, {:signed, params["response"]})
              nil
          end
        end)

      name = :sipper_report_account

      account =
        Keyword.merge(direct_account(peer),
          aor: "sip:privatecaller@127.0.0.1",
          credentials: [credential]
        )

      {:ok, sup} =
        Supervisor.start_link([{Sipper, [admin: self(), name: name, account: account]}],
          strategy: :one_for_one
        )

      ua = Process.whereis(name)
      monitor = Process.monitor(ua)
      assert {:ok, probe} = Sipper.options(name, "sip:privaterecipient@127.0.0.1")
      assert_receive {:signed, digest}, 1000
      assert is_binary(digest)
      %{endpoint: endpoint, holder: holder} = :sys.get_state(ua)
      reports = for pid <- [ua, endpoint, holder], do: :sys.get_status(pid)
      victim = if ctx.account_report == :endpoint, do: endpoint, else: ua

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          previous = Application.get_env(:kernel, :error_logger_format_depth, :unlimited)
          :application.set_env(:kernel, :error_logger_format_depth, ctx.depth)
          on_exit(fn -> :application.set_env(:kernel, :error_logger_format_depth, previous) end)
          :ok = :logger.add_primary_filter(:sipper_crash_test, {&capture_crash/2, self()})
          on_exit(fn -> :logger.remove_primary_filter(:sipper_crash_test) end)
          :ok = :sys.suspend(victim)
          GenServer.cast(victim, :unexpected_report_probe)

          send(
            victim,
            {:"$gen_call", {self(), make_ref()},
             {:options, "sip:privaterecipient@127.0.0.1", [], self(), make_ref(), 0}}
          )

          send(victim, {:offer, "synthetic-private-body"})
          :ok = :sys.resume(victim)
          assert_receive {:otp_report, ^victim, report}, 2000
          refute inspect(report, limit: :infinity) =~ "privaterecipient"
          refute inspect(report, limit: :infinity) =~ "synthetic-private-body"
          refute inspect(report, limit: :infinity) =~ "late-private-marker"
          assert_receive {:DOWN, ^monitor, :process, ^ua, _}, 2000
          assert [{^name, replacement, :worker, _}] = Supervisor.which_children(sup)
          assert is_pid(replacement) and replacement != ua
          assert :ok = Sipper.close(replacement)
          Supervisor.stop(sup)
        end)

      assert log =~ "terminating"

      for data <- [reports, log, probe],
          marker <- [
            digest,
            "privatecaller",
            "privaterecipient",
            "privatechallenge",
            "synthetic-password-report"
          ] do
        refute inspect(data, limit: :infinity) =~ marker
        refute IO.iodata_to_binary(:io_lib.format(~c"~p", [data])) =~ marker
      end
    end
  end

  @tag :account_boundary
  test "the 129th probe is rejected before a write and every admitted owner event precedes DOWN" do
    parent = self()

    peer =
      Peer.start(fn request ->
        send(parent, {:observed, Message.call_id(request)})
        nil
      end)

    {:ok, ua} = internal_start(direct_account(peer, t1: 60_000))
    monitor = Process.monitor(ua)

    probes =
      for _ <- 1..128 do
        {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
        probe
      end

    assert {:error, %Error{kind: :limit, stage: :admit, correlation: id}} =
             Sipper.options(ua, "sip:601@127.0.0.1")

    assert is_reference(id)

    seen =
      for _ <- probes do
        assert_receive {:observed, call_id}, 1000
        call_id
      end

    assert length(Enum.uniq(seen)) == 128
    assert :ok = Sipper.close(ua)

    ended =
      for _ <- probes do
        receive do
          {:sipper_options, probe, {:error, %Error{kind: :closing, stage: :options}}} ->
            probe

          {:DOWN, ^monitor, :process, ^ua, _} ->
            flunk("account stopped before closing every probe")
        after
          1000 -> flunk("missing closing event")
        end
      end

    assert MapSet.new(ended) == MapSet.new(probes)
    assert_receive {:DOWN, ^monitor, :process, ^ua, :normal}, 1000
    refute_receive {:observed, _}, 50
    refute_received {:sipper_options, _, _}
  end

  @tag :account_boundary
  test "a suspended signer cannot delay admission of another probe" do
    variable = "SIPPER_TEST_SIGNER_#{System.unique_integer([:positive])}"
    System.put_env(variable, "synthetic")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    peer =
      Peer.start(fn request ->
        if request.request_uri == "sip:600@127.0.0.1" and
             not is_binary(Message.get(request, "Authorization")) do
          Message.response(request, 401, "Unauthorized", [
            {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
          ])
        else
          Message.response(request, 200, "OK")
        end
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])
    holder = :sys.get_state(ua).holder
    :sys.suspend(holder)
    assert {:ok, first} = Sipper.options(ua, "sip:600@127.0.0.1")

    second =
      try do
        for _ <- 1..100,
            Process.info(holder, :message_queue_len) == {:message_queue_len, 0},
            do: Process.sleep(2)

        assert {:message_queue_len, n} = Process.info(holder, :message_queue_len)
        assert n > 0
        assert {:ok, next} = Sipper.options(ua, "sip:601@127.0.0.1", auth: :none)
        next
      after
        :sys.resume(holder)
      end

    for p <- [first, second], do: assert_receive({:sipper_options, ^p, {:ok, 200}}, 2000)
    assert :ok = Sipper.close(ua)
  end

  test "close reports closing to a live probe before the account stops" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = internal_start(direct_account(peer, t1: 60_000))
    monitor = Process.monitor(ua)
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1", timeout_ms: 60_000)

    assert :ok = Sipper.close(ua)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :closing, stage: :options}}},
                   1_000

    assert_receive {:DOWN, ^monitor, :process, ^ua, :normal}, 1_000
  end

  test "a non-keyword option list returns invalid_option without killing the account" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.options(ua, "sip:600@127.0.0.1", [:bad])

    assert Process.alive?(ua)
  end

  test "monitor accepts a probe handle" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert is_reference(Sipper.monitor(probe))
    assert :ok = Sipper.close(ua)
  end

  test "a direct fixed socket replaces only the address of the configured proxy" do
    logical = Peer.start(fn request -> Message.response(request, 404, "Unexpected") end)
    pinned = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    target = "sip:600@origin.example.test"
    proxy = "sip:127.0.0.1:#{logical.port}"

    {:ok, ua} = Sipper.start_link(account: direct_account(pinned, outbound_proxy: proxy))
    assert {:ok, probe} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^probe, result}, 2_000
    assert result == {:ok, 200}
    assert [%Message{request_uri: ^target}] = Peer.requests(pinned)
    assert Peer.requests(logical) == []
    assert :ok = Sipper.close(ua)
  end

  test "a pinned UDP hop cannot bypass a secure proxy" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    account = direct_account(peer, outbound_proxy: "sips:edge.example.test")
    {:ok, ua} = Sipper.start_link(account: account)

    assert {:error, %Error{kind: :secure_route_required, stage: :admit}} =
             Sipper.options(ua, "sip:600@origin.example.test")

    assert Peer.requests(peer) == []
    assert :ok = Sipper.close(ua)
  end

  test "a configured outbound proxy receives the request instead of the target hop" do
    proxy = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    target = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    target_uri = "sip:600@127.0.0.1:#{target.port}"

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@127.0.0.1",
          outbound_proxy: "sip:127.0.0.1:#{proxy.port}"
        ]
      )

    assert {:ok, probe} = Sipper.options(ua, target_uri)
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    assert [%Message{request_uri: ^target_uri}] = Peer.requests(proxy)
    assert Peer.requests(target) == []
  end

  test "a transport=tls URI parameter is refused with zero packets" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
             Sipper.options(ua, "sip:600@127.0.0.1;transport=tls")

    assert Peer.requests(peer) == []
  end

  test "owner death stops OPTIONS retransmissions" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = internal_start(direct_account(peer, t1: 40))

    owner =
      spawn(fn ->
        {:ok, _probe} = Sipper.options(ua, "sip:600@127.0.0.1", timeout_ms: 5_000)
      end)

    owner_monitor = Process.monitor(owner)
    assert_receive {:DOWN, ^owner_monitor, :process, ^owner, _reason}, 1_000
    Process.sleep(120)
    first_count = length(Peer.requests(peer))
    Process.sleep(200)
    assert length(Peer.requests(peer)) == first_count
    assert :ok = Sipper.close(ua)
  end

  test "a 407 without a configured proxy is an auth_scope error" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 407, "Proxy Authentication Required", [
          {"Proxy-Authenticate", "Digest realm=\"lab\", nonce=\"abc\""}
        ])
      end)

    variable = "SIPPER_TEST_PROXY_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    account =
      direct_account(peer) ++
        [
          credentials: [
            Sipper.Credential.new!(
              scope: :proxy,
              realm: "lab",
              username: "600",
              service: "sip:127.0.0.1",
              source: {:env, variable}
            )
          ]
        ]

    {:ok, ua} = Sipper.start_link(account: account)
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_scope, stage: :authenticate, status: 407}}},
                   2_000

    assert Enum.all?(Peer.requests(peer), fn request ->
             Message.get(request, "Authorization") == nil and
               Message.get(request, "Proxy-Authorization") == nil
           end)
  end

  test "managed credential locators keep secrets out of state and fail closed" do
    variable = "SIPPER_TEST_CANARY_#{System.unique_integer([:positive])}"
    canary = "canary-#{System.unique_integer([:positive])}"
    System.put_env(variable, canary)
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    spec =
      Sipper.child_spec(
        account: [aor: "sip:600@127.0.0.1", credentials: [credential]],
        admin: self()
      )

    refute inspect(spec) =~ canary

    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])
    refute inspect(:sys.get_state(ua)) =~ canary

    holder = :sys.get_state(ua).holder
    Process.exit(holder, :kill)
    Process.sleep(20)

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_unavailable, stage: :authenticate}}},
                   2_000

    assert Peer.requests(peer) == []
  end

  test "credential holders are isolated per account" do
    variable1 = "SIPPER_TEST_ISO_1_#{System.unique_integer([:positive])}"
    variable2 = "SIPPER_TEST_ISO_2_#{System.unique_integer([:positive])}"
    System.put_env(variable1, "secret-one")
    System.put_env(variable2, "secret-two")

    on_exit(fn ->
      System.delete_env(variable1)
      System.delete_env(variable2)
    end)

    credential = fn variable, username ->
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: username,
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )
    end

    peer1 = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    peer2 =
      Peer.start(fn request ->
        case Message.get(request, "Authorization") do
          nil ->
            Message.response(request, 401, "Unauthorized", [
              {"WWW-Authenticate", ~s(Digest realm="lab", nonce="isolated", qop="auth")}
            ])

          value ->
            credential = %{username: "601", password: "secret-two", realm: "lab"}

            if Sipper.Digest.verify(value, credential, "OPTIONS", request.request_uri),
              do: Message.response(request, 200, "OK"),
              else: Message.response(request, 403, "Forbidden")
        end
      end)

    {:ok, ua1} =
      Sipper.start_link(
        account: direct_account(peer1) ++ [credentials: [credential.(variable1, "600")]]
      )

    {:ok, ua2} =
      Sipper.start_link(
        account: direct_account(peer2) ++ [credentials: [credential.(variable2, "601")]]
      )

    holder1 = :sys.get_state(ua1).holder
    holder2 = :sys.get_state(ua2).holder
    assert is_pid(holder1) and is_pid(holder2)
    assert holder1 != holder2

    ref = Process.monitor(holder1)
    Process.exit(holder1, :kill)
    assert_receive {:DOWN, ^ref, :process, ^holder1, _}

    assert {:ok, probe} = Sipper.options(ua2, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    assert Process.alive?(holder2)
    assert length(Peer.requests(peer2)) == 2

    assert :ok = Sipper.close(ua1)
    assert :ok = Sipper.close(ua2)
  end

  test "a raw managed credential is rejected before binding" do
    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.start_link(
               account: [
                 aor: "sip:600@127.0.0.1",
                 credentials: [%{scope: :origin, realm: "lab", username: "600", password: "x"}]
               ]
             )
  end

  test "a credential for another service is not used for this origin" do
    variable = "SIPPER_TEST_SCOPE_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:other.example.test:5060",
        source: {:env, variable}
      )

    peer =
      Peer.start(fn request ->
        Message.response(request, 401, "Unauthorized", [
          {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\""}
        ])
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_scope, stage: :authenticate, status: 401}}},
                   2_000
  end

  @tag :route_transport
  test "public registration refuses a literal registrar incompatible with the bind" do
    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:[::1]:5099", profile: :loopback_lab]
      )

    assert {:error, %Error{kind: :unreachable_bind, stage: :admit}} =
             Sipper.register(ua, expires: 60)

    assert :sys.get_state(ua).bindings == %{}
    :ok = Sipper.close(ua)
  end

  @tag :cleanup_scope
  test "a managed endpoint checks the bind before sending REGISTER to a different address family" do
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1", profile: :loopback_lab])
    endpoint = :sys.get_state(ua).endpoint

    assert {:error, :unreachable_bind} =
             Sipper.Endpoint.request(endpoint, "REGISTER", "sip:[::1]:5099", [])

    :ok = Sipper.close(ua)
  end

  @tag :peer_policy
  test "the lab profile requires a loopback bind and a recognized profile name" do
    for {profile, bind} <- [{:loopback_lab, {0, 0, 0, 0}}, {:unknown, {127, 0, 0, 1}}] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(
                 account: [aor: "sip:600@127.0.0.1", profile: profile],
                 ip: bind,
                 advertised: {"ua.example.test", 5060}
               )
    end
  end

  test "an unsigned challenge outside the role, realm or algorithm is a scope error" do
    variable = "SIPPER_TEST_SCOPE_#{System.unique_integer([:positive])}"
    System.put_env(variable, "test-only")
    on_exit(fn -> System.delete_env(variable) end)

    for {role, realm, algorithm, expected, signed?} <- [
          {:origin, "LAB", "MD5", :auth_scope, false},
          {:proxy, "lab", "MD5", :auth_scope, false},
          {:origin, "lab", "unsupported", :auth_scope, false},
          {:origin, "lab", "MD5", :auth_rejected, true}
        ] do
      credential =
        Sipper.Credential.new!(
          scope: role,
          realm: realm,
          username: "600",
          service: "sip:127.0.0.1",
          source: {:env, variable}
        )

      peer =
        Peer.start(fn request ->
          Message.response(request, 401, "Unauthorized", [
            {"WWW-Authenticate", ~s(Digest realm="lab", nonce="test", algorithm=#{algorithm})}
          ])
        end)

      {:ok, ua} = Sipper.start_link(account: direct_account(peer, credentials: [credential]))
      assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
      assert_receive {:sipper_options, ^probe, {:error, %Error{} = error}}, 2_000
      assert {error.kind, error.stage, error.status} == {expected, :authenticate, 401}

      assert Enum.any?(Peer.requests(peer), &is_binary(Message.get(&1, "Authorization"))) ==
               signed?

      assert :ok = Sipper.close(ua)
    end
  end

  test "a 503 with credentials is a probe error, not an account crash" do
    variable = "SIPPER_TEST_503_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    peer = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 503}}},
                   2_000

    assert Process.alive?(ua)
  end

  test "account-wide nonce counts advance across probes" do
    variable = "SIPPER_TEST_NC_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    parent = self()

    peer =
      Peer.start(fn request ->
        case Message.get(request, "Authorization") do
          nil ->
            Message.response(request, 401, "Unauthorized", [
              {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\", qop=\"auth\""}
            ])

          authorization ->
            {:ok, params} = Sipper.Digest.parse_authorization_result(authorization)
            send(parent, {:nonce_count, params["nc"]})
            Message.response(request, 200, "OK")
        end
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])

    for expected <- ["00000001", "00000002"] do
      assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
      assert_receive {:nonce_count, ^expected}, 2_000
      assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    end

    assert :ok = Sipper.close(ua)
  end

  test "a challenged then 503 exchange keeps the account alive" do
    variable = "SIPPER_TEST_401_503_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    peer =
      Peer.start(fn request ->
        if Message.get(request, "Authorization") do
          Message.response(request, 503, "Service Unavailable")
        else
          Message.response(request, 401, "Unauthorized", [
            {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\", qop=\"auth\""}
          ])
        end
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 503}}},
                   2_000

    assert Process.alive?(ua)
  end

  test "a malformed credential service is rejected" do
    assert {:error, :invalid_credential} =
             Sipper.Credential.new(
               scope: :origin,
               realm: "lab",
               username: "600",
               service: "malformed",
               source: {:env, "SIPPER_TEST_NONE"}
             )
  end

  test "a queued admission past one second is rejected before allocation" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    parent = self()

    :ok = :sys.suspend(ua)

    caller =
      spawn(fn ->
        send(parent, {:suspended_result, Sipper.options(ua, "sip:600@127.0.0.1")})

        receive do
          :stop -> :ok
        end
      end)

    caller_monitor = Process.monitor(caller)
    Process.sleep(1_150)
    :ok = :sys.resume(ua)

    assert_receive {:suspended_result,
                    {:error, %Error{kind: :admission_unknown, correlation: correlation}}},
                   2_000

    assert is_reference(correlation)
    assert Process.alive?(caller)
    Process.sleep(100)
    assert Peer.requests(peer) == []

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    send(caller, :stop)
    assert_receive {:DOWN, ^caller_monitor, :process, ^caller, _reason}, 1_000
  end

  test "startup rejects unsafe, duplicate or excessive credentials" do
    base = [aor: "sip:600@127.0.0.1"]

    make = fn service, realm ->
      Sipper.Credential.new!(
        scope: :origin,
        realm: realm,
        username: "600",
        service: service,
        source: {:env, "SIPPER_TEST_NONE"}
      )
    end

    for service <- ["sip:600@voice.example.test", "sip:voice.example.test;lr"] do
      credential = %Sipper.Credential{
        scope: :origin,
        realm: "lab",
        username: "600",
        service: service,
        source: {:env, "SIPPER_TEST_NONE"}
      }

      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.start_link(account: base ++ [credentials: [credential]])
    end

    credential = make.("sip:voice.example.test", "lab")

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.start_link(account: base ++ [credentials: [credential, credential]])

    many = for index <- 1..17, do: make.("sip:h#{index}.example.test", "lab")

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.start_link(account: base ++ [credentials: many])
  end

  test "auth none takes precedence over the no-proxy 407 rule" do
    variable = "SIPPER_TEST_407_NONE_#{System.unique_integer([:positive])}"
    System.put_env(variable, "secret-canary")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :proxy,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    peer =
      Peer.start(fn request ->
        Message.response(request, 407, "Proxy Authentication Required", [
          {"Proxy-Authenticate", "Digest realm=\"lab\", nonce=\"abc\""}
        ])
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer) ++ [credentials: [credential]])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1", auth: :none)

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_required, stage: :authenticate, status: 407}}},
                   2_000

    assert Enum.all?(Peer.requests(peer), fn request ->
             Message.get(request, "Authorization") == nil and
               Message.get(request, "Proxy-Authorization") == nil
           end)
  end

  test "a hand-built malformed credential struct is rejected before binding" do
    credential = %Sipper.Credential{
      scope: :proxy,
      realm: "lab",
      username: "600",
      service: "malformed",
      source: {:env, "SIPPER_TEST_NONE"}
    }

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.start_link(account: [aor: "sip:600@127.0.0.1", credentials: [credential]])
  end

  test "ambiguous service and target hosts are rejected" do
    for host <- ["127.1", "0177.0.0.1", "127.0.0.1.."] do
      assert {:error, :invalid_credential} =
               Sipper.Credential.new(
                 scope: :origin,
                 realm: "lab",
                 username: "600",
                 service: "sip:#{host}",
                 source: {:env, "SIPPER_TEST_NONE"}
               )

      credential = %Sipper.Credential{
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:#{host}",
        source: {:env, "SIPPER_TEST_NONE"}
      }

      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.start_link(account: [aor: "sip:600@127.0.0.1", credentials: [credential]])
    end

    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
             Sipper.options(ua, "sip:600@127.1")

    assert Peer.requests(peer) == []

    assert Sipper.Credential.strict_host?("127.0.0.1")
    assert Sipper.Credential.strict_host?("voice.example.test.")
    refute Sipper.Credential.strict_host?("voice..example.test")
  end

  test "malformed DNS names cannot select credentials or a pinned socket" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    for host <- ["voice.example.test..", "voice.123", "0x7f000001", "voice.test\n"] do
      assert {:error, :invalid_credential} =
               Sipper.Credential.new(
                 scope: :origin,
                 realm: "lab",
                 username: "600",
                 service: "sip:#{host}",
                 source: {:env, "SIPPER_TEST_NONE"}
               )

      assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
               Sipper.options(ua, "sip:600@#{host}")

      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: direct_account(peer, outbound_proxy: "sip:#{host}"))
    end

    assert Peer.requests(peer) == []
    assert :ok = Sipper.close(ua)
  end

  test "equivalent IP literals share a service key and an explicit port stays distinct" do
    credential = fn host ->
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:#{host}",
        source: {:env, "SIPPER_TEST_NONE"}
      )
    end

    for {left, right} <- [
          {"[2001:db8::1]", "[2001:0db8:0:0:0:0:0:1]"},
          {"[::ffff:192.0.2.128]", "[::FFFF:c000:280]"},
          {"Voice.Example.test.", "voice.example.test"}
        ] do
      account = [aor: "sip:600@127.0.0.1", credentials: [credential.(left), credential.(right)]]
      assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(account: account)

      separate = [credential.(left), credential.(right <> ":5060")]
      assert {:ok, ua} = Sipper.start_link(account: Keyword.put(account, :credentials, separate))
      assert :ok = Sipper.close(ua)
    end
  end

  test "managed TLS rejects public cacerts and min_version before binding" do
    base = [aor: "sips:600@voice.example.test", transport: :tls]

    for tls <- [[trust: {:cacerts, []}], [min_version: :tlsv1_3], [verify: :verify_none]] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: base ++ [tls: tls])
    end
  end

  test "managed TLS system trust loads the actual system roots" do
    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sips:600@voice.example.test", transport: :tls, tls: [trust: :system]]
      )

    state = :sys.get_state(ua)
    assert is_list(state.tls[:cacerts])
    assert state.tls[:cacerts] != []
    assert :ok = Sipper.close(ua)
  end

  @spec direct_account(Peer.t(), keyword()) :: keyword()
  defp direct_account(peer, opts \\ []) do
    [
      profile: :loopback_lab,
      aor: "sip:600@127.0.0.1",
      next_hop: {peer.ip, peer.port}
    ] ++ opts
  end

  @spec internal_start(keyword()) :: GenServer.on_start()
  defp internal_start(account) do
    Account.start_link([account: account], fn _name, _type -> {:error, :nodata} end)
  end

  @spec start_discovery(Discovery.resolver(), keyword()) :: GenServer.on_start()
  defp start_discovery(resolver, opts) do
    account = [aor: "sip:600@voice.example.test", routing: :rfc3263] ++ opts
    Account.start_link([account: account], resolver)
  end

  @spec two_candidate_resolver([Peer.t()]) :: (binary(), atom() -> term())
  defp two_candidate_resolver(peers) do
    srv =
      peers
      |> Enum.with_index()
      |> Enum.map(fn {peer, index} ->
        %{
          type: :srv,
          priority: index * 10,
          weight: 1,
          port: peer.port,
          target: "edge#{index}.example.test",
          ttl: 60
        }
      end)

    addresses =
      peers
      |> Enum.with_index()
      |> Enum.map(fn {_peer, index} ->
        {{"edge#{index}.example.test", :a}, [%{type: :a, address: {127, 0, 0, 1}, ttl: 60}]}
      end)

    records =
      Map.merge(
        %{
          {"voice.example.test", :naptr} => [
            %{
              type: :naptr,
              order: 10,
              preference: 10,
              flags: "s",
              services: "SIP+D2U",
              regexp: "",
              replacement: "_sip._udp.voice.example.test",
              ttl: 60
            }
          ],
          {"_sip._udp.voice.example.test", :srv} => srv
        },
        Map.new(addresses)
      )

    fn name, type ->
      case Map.fetch(records, {name, type}) do
        {:ok, result} -> {:ok, result}
        :error -> {:error, :nodata}
      end
    end
  end

  @spec capture_crash(map(), pid()) :: :ignore
  defp capture_crash(%{meta: %{pid: pid}, msg: {:report, %{label: {:gen_server, :terminate}}}}, _) do
    send(pid, {:offer, "late-private-marker"})
    :ignore
  end

  defp capture_crash(
         %{meta: %{pid: pid}, msg: {:report, %{label: {:proc_lib, :crash}} = report}},
         owner
       ) do
    send(owner, {:otp_report, pid, report})
    :ignore
  end

  defp capture_crash(_, _), do: :ignore
end
