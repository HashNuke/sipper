defmodule Sipper.Protocol.BindingRetirementTest do
  use ExUnit.Case, async: false
  alias Sipper.{Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer
  @ip {127, 0, 0, 1}

  setup do
    owner = self()

    peer =
      Peer.start(fn req ->
        send(owner, {:request, req})
        nil
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:127.0.0.1:#{peer.port}"]
      )

    %{peer: peer, ua: ua}
  end

  for status <- [200, 403, 423] do
    @tag status: status
    test "queue removal behind a pending REGISTER with #{status}", ctx do
      {:ok, b} = Sipper.register(ctx.ua)
      assert_receive {:request, req}, 500
      :ok = Sipper.unregister(b)
      :ok = Sipper.unregister(b)
      refute_receive {:request, _}, 75
      assert {:error, %Error{kind: :busy}} = Sipper.register(ctx.ua)
      reply(ctx, req, ctx.status)

      if ctx.status == 200 do
        assert_receive {:request, zero}, 500
        assert Message.cseq(zero) == {2, "REGISTER"}
        assert Message.get(zero, "Expires") == "0"
        assert Message.get(req, "Contact") == Message.get(zero, "Contact")
        reply(ctx, zero, 200)
        assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      else
        assert_receive {:sipper_registration, ^b, {:ended, :cancelled}}, 500
        refute_receive {:request, _}, 80
      end

      refute_received {:sipper_registration, ^b, {:registered, _}}
      refute_received {:sipper_registration, ^b, {:ended, _}}
    end
  end

  test "owner loss while registering consumes a crossing grant", ctx do
    parent = self()

    owner =
      spawn(fn ->
        {:ok, b} = Sipper.register(ctx.ua)
        send(parent, {:binding, b})

        receive do
          :release -> :ok
        end
      end)

    assert_receive {:binding, b}, 500
    assert_receive {:request, req}, 500
    mon = Process.monitor(b.flow)
    send(owner, :release)
    refute_receive {:request, _}, 70
    reply(ctx, req, 200)
    assert_receive {:request, zero}, 400
    assert Message.get(zero, "Expires") == "0"
    reply(ctx, zero, 200)
    assert_receive {:DOWN, ^mon, :process, _, :normal}, 500
    assert :ok = Sipper.close(ctx.ua, 500)
  end

  test "a close budget expiring on pending registration identifies the binding", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, _}, 500
    ref = b.ref

    assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} =
             Sipper.close(ctx.ua, 100)

    assert_received {:sipper_registration, ^b, {:ended, {:removal_unconfirmed, _}}}
  end

  test "a failed targeted removal survives into a later drain", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, req}, 500
    reply(ctx, req, 200)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    :ok = Sipper.unregister(b)
    assert_receive {:request, zero}, 500
    reply(ctx, zero, 403)
    assert_receive {:sipper_registration, ^b, {:ended, {:removal_unconfirmed, _}}}, 500
    ref = b.ref

    assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} =
             Sipper.close(ctx.ua, 500)
  end

  test "refused TCP removal retires with unconfirmed cleanup" do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(listener)

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", transport: :tcp, registrar: "sip:127.0.0.1:#{port}"]
      )

    {:ok, b} = Sipper.register(ua)
    {:ok, s} = :gen_tcp.accept(listener, 1000)
    req = read_request(s, "")
    :ok = :gen_tcp.send(s, Message.encode(response(req, 200)))
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    :gen_tcp.close(listener)
    :gen_tcp.close(s)
    Process.sleep(100)
    assert :ok = Sipper.unregister(b)

    assert_receive {:sipper_registration, ^b,
                    {:ended, {:removal_unconfirmed, %{stage: :remove}}}},
                   1000

    assert {:error, %Error{kind: :stale_handle}} = Sipper.unregister(b)
  end

  test "retirement before a queued initial write cancels locally", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    :sys.suspend(ep)

    try do
      {:ok, b} = Sipper.register(ctx.ua)
      :ok = Sipper.unregister(b)
      assert_receive {:sipper_registration, ^b, {:ended, :cancelled}}, 5500
    after
      :sys.resume(ep)
    end

    refute_receive {:request, _}, 120
  end

  test "cutoff aborts outstanding removal retransmissions", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, req}, 500
    reply(ctx, req, 200)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    :ok = Sipper.unregister(b)
    assert_receive {:request, zero}, 500
    assert Message.get(zero, "Expires") == "0"
    record = :sys.get_state(ctx.ua).bindings[b.ref]
    send(ctx.ua, {:timeout, record.timer, {:binding_cutoff, b.ref}})
    assert_receive {:sipper_registration, ^b, {:ended, {:removal_unconfirmed, _}}}, 500
    refute_receive {:request, _}, 700
    ep = :sys.get_state(ctx.ua).endpoint

    refute Map.has_key?(
             :sys.get_state(ep).transactions,
             {Message.top_via_branch(zero), "REGISTER"}
           )
  end

  test "a refresh failure queued after close cannot settle an active grant", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, req}, 500
    reply(ctx, req, 200)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    :ok = Sipper.refresh(b)
    assert_receive {:request, refresh}, 500
    :sys.suspend(ctx.ua)
    admin = self()
    deadline = System.monotonic_time(:millisecond) + 1000
    ref = make_ref()
    send(ctx.ua, {:"$gen_call", {admin, ref}, {:close, deadline}})
    reply(ctx, refresh, 403)
    Process.sleep(80)
    :sys.resume(ctx.ua)
    assert_receive {:request, zero}, 500
    assert Message.get(zero, "Expires") == "0"
    refute_receive {^ref, _}, 60
    reply(ctx, zero, 200)
    assert_receive {^ref, :ok}, 500
    assert_received {:sipper_registration, ^b, {:ended, :removed}}
    refute_received {:sipper_registration, ^b, {:refresh_failed, _, _}}
  end

  test "a queued renewal timer cannot repeat confirmed removal", ctx do
    {:ok, b} = Sipper.register(ctx.ua, refresh: :auto)
    assert_receive {:request, req}, 500
    reply(ctx, req, 200)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    [flow] = :sys.get_state(b.flow).flows
    :ok = Sipper.unregister(b)
    assert_receive {:request, zero}, 500
    :sys.suspend(b.flow)
    send(b.flow, {:timeout, flow[:renew_timer], {:lease, :renew, flow.id, flow.generation}})
    send(b.flow, {:refresh, flow.id, flow.generation})
    reply(ctx, zero, 200)
    Process.sleep(80)
    :sys.resume(b.flow)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    refute_receive {:request, _}, 150
  end

  for result <- [:timeout, :reject] do
    @tag result: result
    test "close before queued initial #{result} preserves the actual grant uncertainty", ctx do
      {:ok, b} = Sipper.register(ctx.ua)
      assert_receive {:request, req}, 500
      ep = :sys.get_state(ctx.ua).endpoint
      ref = make_ref()
      :sys.suspend(ctx.ua)

      try do
        send(
          ctx.ua,
          {:"$gen_call", {self(), ref}, {:close, System.monotonic_time(:millisecond) + 1600}}
        )

        if ctx.result == :timeout do
          send(ep, {:timer, {Message.top_via_branch(req), "REGISTER"}, :f})
          :sys.get_state(ep)
        else
          reply(ctx, req, 403)
        end

        Process.sleep(75)
        assert :sys.get_state(b.flow).pending == %{}
      after
        :sys.resume(ctx.ua)
      end

      if ctx.result == :timeout do
        assert_receive {:request, zero}, 500
        assert Message.get(zero, "Expires") == "0"
        assert Message.cseq(zero) == {2, "REGISTER"}
        reply(ctx, zero, 200)
        assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      else
        assert_receive {:sipper_registration, ^b, {:ended, :cancelled}}, 500
        refute_received {:request, _}
      end

      assert_receive {^ref, :ok}, 500
    end
  end

  test "retirement allows Timer E to repeat an outstanding positive REGISTER", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, req}, 500
    reply(ctx, req, 100)
    :ok = Sipper.unregister(b)
    ep = :sys.get_state(ctx.ua).endpoint
    key = {Message.top_via_branch(req), "REGISTER"}
    Process.sleep(75)
    assert :sys.get_state(ep).transactions[key].tx.state == :proceeding
    send(ep, {:timer, key, :e})
    assert_receive {:request, ^req}, 300
    reply(ctx, req, 200)
    assert_receive {:request, zero}, 500
    assert Message.get(zero, "Expires") == "0"
    reply(ctx, zero, 200)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
  end

  @spec read_request(:gen_tcp.socket(), binary()) :: Message.t()
  defp read_request(socket, buffer) do
    {:ok, bytes} = :gen_tcp.recv(socket, 0, 1000)
    data = buffer <> bytes

    case Message.parse(data, framing: :stream) do
      {:incomplete, _} -> read_request(socket, data)
      {:ok, req, ""} -> req
    end
  end

  @spec reply(map(), Message.t(), integer()) :: :ok
  defp reply(ctx, req, status), do: Peer.send_message(ctx.peer, response(req, status))

  @spec response(Message.t(), integer()) :: Message.t()
  defp response(req, status) do
    Message.response(req, status, "Final", [
      {"Contact", Message.get(req, "Contact")},
      {"Expires", Message.get(req, "Expires")},
      {"Min-Expires", "90"}
    ])
  end
end
