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
