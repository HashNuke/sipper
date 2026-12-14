defmodule Sipper.Integration.AsteriskDeferredAckTest do
  use ExUnit.Case, async: false

  @moduletag :asterisk
  @moduletag capture_log: true

  setup ctx do
    host = System.fetch_env!("SIPPER_ASTERISK_HOST")
    port = System.fetch_env!("SIPPER_ASTERISK_PORT")
    user = System.fetch_env!("SIPPER_ASTERISK_USER")
    {:ok, ip} = :inet.parse_address(String.to_charlist(host))
    service = "sip:#{host}:#{port}"

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "asterisk",
        service: service,
        username: user,
        source: {:env, "SIPPER_ASTERISK_PASSWORD"}
      )

    account = [
      aor: "sip:#{user}@#{host}:#{port}",
      registrar: service,
      next_hop: {ip, String.to_integer(port)},
      profile: :loopback_lab,
      credentials: [credential]
    ]

    {:ok, ua} = Sipper.start_link(account: account)
    parent = self()
    responder = spawn_link(fn -> respond(parent, ua) end)
    fallback = spawn_link(fn -> respond(parent, ua) end)

    on_exit(fn ->
      Process.exit(responder, :kill)
      Process.exit(fallback, :kill)
    end)

    {extension, opts} =
      if ctx[:reliable_offer],
        do: {"601", [reliable: :required] ++ (ctx[:timers] || [])},
        else: {"600", ctx[:timers] || []}

    start_call = fn ->
      Sipper.call(
        ua,
        "sip:#{extension}@#{host}:#{port}",
        opts ++
          [
            offer: :delayed,
            responder: responder,
            fallback: fallback
          ]
      )
    end

    owner =
      if ctx[:separate_owner] do
        spawn_link(fn ->
          send(parent, start_call.())
          Process.sleep(:infinity)
        end)
      else
        send(parent, start_call.())
        parent
      end

    assert_receive {:ok, call}, 5000

    exchange =
      unless ctx[:reliable_offer] do
        assert_receive {:answer_needed, exchange}, 5_000
        exchange
      end

    %{
      ua: ua,
      call: call,
      responder: responder,
      exchange: exchange,
      owner: owner,
      fallback: fallback
    }
  end

  @tag reliable_offer: true
  test "601 missing offer in the first reliable 180 is acknowledged and cancelled", c do
    assert_receive {:sipper_call, _, {:reliable, _, _}}, 3000

    assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :missing_offer}}, :cancelled}},
                   3000

    assert :ok = Sipper.close(c.ua)
  end

  @tag reliable_offer: true, timers: [session_timer: []]
  test "601 advertises timer on PRACK and CANCEL", c do
    assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :missing_offer}}, :cancelled}},
                   3000

    endpoint = :sys.get_state(c.ua).endpoint

    for method <- ["PRACK", "CANCEL"] do
      assert [req] =
               for(
                 {_, %{request: %{method: ^method} = req}} <-
                   :sys.get_state(endpoint).transactions,
                 do: req
               )

      assert Sipper.SessionTimer.tagged?(req, "Supported")
    end

    assert :ok = Sipper.close(c.ua)
  end

  @tag separate_owner: true
  test "600 owner loss fences an accepting ACK queued at the endpoint", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 500
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(ep)

    try do
      send(c.responder, {:answer, c.call, c.exchange})
      Process.sleep(60)
      Process.unlink(c.owner)
      Process.exit(c.owner, :kill)
      Process.sleep(60)
    after
      :sys.resume(ep)
    end

    assert_receive {:answer_result, {:error, %{kind: :expired_exchange}}}, 500
    assert {:owner_down, {:bye, :confirmed, _}} = cleanup(c.ua, c.call.ref, 100)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @tag separate_owner: true
  test "600 retains owner loss while the decline reservation waits", c do
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(ep)

    try do
      send(c.fallback, {:reserve, c.call, c.exchange})
      Process.sleep(60)
      Process.unlink(c.owner)
      Process.exit(c.owner, :kill)
      Process.sleep(60)
    after
      :sys.resume(ep)
    end

    assert_receive {:reserved, {:ok, :reserved}}, 500
    assert {:owner_down, {:bye, :confirmed, _}} = cleanup(c.ua, c.call.ref, 100)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  test "600 endpoint loss during ACK replay retention prevents clean drain", c do
    send(c.responder, {:answer, c.call, c.exchange})
    assert_receive {:answer_result, {:ok, :connected}}, 1500
    :ok = Sipper.hangup(c.call)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    ep = :sys.get_state(c.ua).endpoint

    task =
      Task.async(fn ->
        Process.sleep(100)
        GenServer.stop(ep)
      end)

    ref = c.call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(c.ua, 1500)
    Task.await(task)
  end

  test "600 cannot commit a queued primary after hangup while reserving", c do
    ep = :sys.get_state(c.ua).endpoint
    :ok = :sys.suspend(ep)
    send(c.fallback, {:reserve, c.call, c.exchange})
    Process.sleep(60)
    send(c.responder, {:answer, c.call, c.exchange})
    Process.sleep(60)
    assert :ok = Sipper.hangup(c.call)
    assert_receive {:sipper_call, _, {:ending, :local}}
    :ok = :sys.resume(ep)
    assert_receive {:reserved, {:ok, :reserved}}, 500
    assert_receive {:answer_result, {:error, %{kind: :expired_exchange}}}, 500
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  test "600 admits repeated stops while a fallback reservation waits on the endpoint", c do
    ep = :sys.get_state(c.ua).endpoint
    :ok = :sys.suspend(ep)
    send(c.fallback, {:reserve, c.call, c.exchange})

    task =
      Task.async(fn ->
        Process.sleep(500)
        :sys.resume(ep)
      end)

    Process.sleep(60)
    start = System.monotonic_time(:millisecond)
    assert :ok = Sipper.media_failed(c.call)
    assert :ok = Sipper.hangup(c.call)
    assert System.monotonic_time(:millisecond) - start < 200
    assert_receive {:sipper_call, _, {:ending, :media_failed}}
    :ok = Task.await(task)
    assert_receive {:reserved, {:ok, :reserved}}, 500
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 2000
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  for intent <- [:media_failed, :hangup] do
    @intent intent
    @cause if(intent == :hangup, do: :local, else: :media_failed)
    test "600 #{@intent} leaves time for a fresh fallback decline", c do
      assert :ok = apply(Sipper, @intent, [c.call])
      assert_receive {:sipper_call, _, {:ending, @cause}}
      send(c.responder, {:answer, c.call, c.exchange})
      assert_receive {:answer_result, {:error, %{kind: :expired_exchange}}}
      send(c.fallback, {:reserve, c.call, c.exchange})
      assert_receive {:reserved, {:ok, :declined}}, 500
      assert_receive {:sipper_call, _, {:ended, @cause, {:bye, :confirmed, _}}}, 2000
      :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
      assert :ok = Sipper.close(c.ua)
    end
  end

  @tag timers: [setup_timeout: 2200]
  test "600 advertises the remaining setup window for the ACK", c do
    assert_receive {:deadline, deadline}
    assert deadline - System.monotonic_time(:millisecond) <= 2200
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 500
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 2200
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  test "600 accepts a fallback during the final T1 after rejecting the primary", c do
    assert_receive {:deadline, deadline}
    Process.sleep(max(0, deadline - System.monotonic_time(:millisecond) - 350))
    send(c.responder, {:answer, c.call, c.exchange})
    assert_receive {:answer_result, {:error, %{kind: :expired_exchange}}}, 300
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 300
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 1500
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @tag timers: [answer_timeout: 1500]
  test "600 cannot commit a primary stalled inside the endpoint past cutoff", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 500
    ep = :sys.get_state(c.ua).endpoint
    :ok = :sys.suspend(ep)

    try do
      send(c.responder, {:answer, c.call, c.exchange})
      Process.sleep(1150)
    after
      :sys.resume(ep)
    end

    assert_receive {:answer_result, {:error, %{kind: :expired_exchange}}}, 500
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 2000
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  test "600 drain sends the reserved decline immediately and waits for BYE", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 500
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua, 1500)
    assert_receive {:sipper_call, _, {:ended, :closing, {:bye, :confirmed, _}}}, 500
    refute_received {:sipper_call, _, {:connected, _}}
  end

  @tag timers: [answer_timeout: 7000]
  test "600 delayed decision survives an endpoint stall exceeding five seconds", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 500
    ep = :sys.get_state(c.ua).endpoint
    :ok = :sys.suspend(ep)

    try do
      send(c.responder, {:answer, c.call, c.exchange})
      Process.sleep(5150)
    after
      :sys.resume(ep)
    end

    assert_receive {:answer_result, {:ok, :connected}}, 700
    assert_receive {:sipper_call, _, {:connected, _}}, 500
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @tag separate_owner: true
  test "600 owner death while answering consumes the reserved decline and confirms BYE", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 1000
    Process.unlink(c.owner)
    Process.exit(c.owner, :kill)
    assert {:owner_down, {:bye, :confirmed, _}} = cleanup(c.ua, c.call.ref, 100)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  test "600 rejects an oversized reserve and accepts a corrected decline", c do
    send(c.fallback, {:oversized_reserve, c.call, c.exchange})
    assert_receive {:reserved, {:error, %{kind: :ack_failed}}}, 1000
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 1000
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 2000
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @tag separate_owner: true
  test "600 cannot connect while the account has yet to relay owner death", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 1000
    :ok = :sys.suspend(c.ua)

    try do
      Process.unlink(c.owner)
      ref = Process.monitor(c.owner)
      Process.exit(c.owner, :kill)
      assert_receive {:DOWN, ^ref, :process, _, :killed}
      send(c.responder, {:answer, c.call, c.exchange})
      assert_receive {:answer_result, {:error, %{kind: :expired_exchange}}}, 1000
    after
      :sys.resume(c.ua)
    end

    assert {:owner_down, {:bye, :confirmed, _}} = cleanup(c.ua, c.call.ref, 100)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  test "600 responder death uses the decline without waiting for the cutoff", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 1000
    Process.unlink(c.responder)
    Process.exit(c.responder, :kill)
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 1500
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @tag separate_owner: true
  test "600 fallback uses the decline when owner death is queued", c do
    :ok = :sys.suspend(c.ua)

    try do
      Process.unlink(c.owner)
      ref = Process.monitor(c.owner)
      Process.exit(c.owner, :kill)
      assert_receive {:DOWN, ^ref, :process, _, :killed}
      send(c.fallback, {:reserve, c.call, c.exchange})
      assert_receive {:reserved, {:ok, :declined}}, 1000
    after
      :sys.resume(c.ua)
    end

    assert {:owner_down, {:bye, :confirmed, _}} = cleanup(c.ua, c.call.ref, 100)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @tag separate_owner: true
  test "600 responder loss cannot override queued owner death", c do
    send(c.fallback, {:reserve, c.call, c.exchange})
    assert_receive {:reserved, {:ok, :reserved}}, 1000
    :ok = :sys.suspend(c.ua)

    try do
      Process.unlink(c.owner)
      ref = Process.monitor(c.owner)
      Process.exit(c.owner, :kill)
      assert_receive {:DOWN, ^ref, :process, _, :killed}
      Process.unlink(c.responder)
      Process.exit(c.responder, :kill)
      Process.sleep(100)
    after
      :sys.resume(c.ua)
    end

    assert {:owner_down, {:bye, :confirmed, _}} = cleanup(c.ua, c.call.ref, 100)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua)
  end

  @spec cleanup(pid(), reference(), non_neg_integer()) :: {atom(), term()} | :missing
  defp cleanup(ua, ref, attempts) do
    case :sys.get_state(ua).calls[ref] do
      %{ended_delivered?: true, first_cause: cause, cleanup: result} ->
        {cause, result}

      nil ->
        :missing

      _ when attempts == 0 ->
        :missing

      _ ->
        Process.sleep(10)
        cleanup(ua, ref, attempts - 1)
    end
  end

  test "managed 600 without an answer remains unconfirmed after BYE", %{ua: ua, call: call} do
    assert_receive {:sipper_call, ^call, {:ending, {:failed, %{kind: :answer_unavailable}}}},
                   8_000

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{kind: :answer_unavailable}}, cleanup}},
                   5_000

    assert {:unconfirmed, %{kind: :answer_unavailable, stage: :ack}} = cleanup
    refute_receive {:sipper_call, ^call, {:connected, _}}
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    Sipper.close(ua)
  end

  test "managed 600 retransmits the delayed success without replacing the exchange",
       %{ua: ua, call: call, responder: responder, exchange: exchange} do
    # Leave the first 200 unacknowledged past the peer's T1. Only pass
    # exchange IDs to the test process, never packets or credentials.
    refute_receive {:answer_needed, _}, 1_100
    send(responder, {:answer, call, exchange})
    assert_receive {:sipper_call, ^call, {:connected, _}}, 3_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5_000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "managed 600 failed answer write retains the deadline",
       %{call: call, responder: responder, exchange: exchange, ua: ua} do
    send(responder, {:oversized, call, exchange})
    assert_receive {:write_result, {:error, %{kind: :ack_failed}}}, 1_000

    assert_receive {:sipper_call, ^call, {:ending, {:failed, %{kind: :answer_unavailable}}}},
                   7_000

    assert_receive {:sipper_call, ^call,
                    {:ended, _, {:unconfirmed, %{kind: :answer_unavailable}}}},
                   5_000

    refute_receive {:sipper_call, ^call, {:connected, _}}
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    Sipper.close(ua)
  end

  @spec answer() :: binary()
  defp answer do
    "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=Test\r\nc=IN IP4 127.0.0.1\r\n" <>
      "t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
  end

  @spec respond(pid(), pid()) :: no_return()
  defp respond(parent, ua) do
    receive do
      {:sipper_call, _, {:offer, _, exchange, :ack, _, deadline}} ->
        send(parent, {:deadline, deadline})
        send(parent, {:answer_needed, exchange})
        respond(parent, ua)

      {:oversized_reserve, call, exchange} ->
        body = :binary.copy("x", 66_000)
        send(parent, {:reserved, Sipper.answer(ua, call, exchange, {:decline, body})})
        respond(parent, ua)

      {:reserve, call, exchange} ->
        decline =
          "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=Test\r\nc=IN IP4 127.0.0.1\r\n" <>
            "t=0 0\r\nm=audio 0 RTP/AVP 0\r\n"

        send(parent, {:reserved, Sipper.answer(ua, call, exchange, {:decline, decline})})
        respond(parent, ua)

      {:oversized, call, exchange} ->
        result = Sipper.answer(ua, call, exchange, :binary.copy("x", 66_000))
        send(parent, {:write_result, result})
        respond(parent, ua)

      {:answer, call, exchange} ->
        send(parent, {:answer_result, Sipper.answer(ua, call, exchange, answer())})
        respond(parent, ua)
    end
  end
end
