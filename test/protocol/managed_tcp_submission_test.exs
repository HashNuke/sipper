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
