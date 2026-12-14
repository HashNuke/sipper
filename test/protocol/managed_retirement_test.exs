defmodule Sipper.Protocol.ManagedRetirementTest do
  use ExUnit.Case, async: false

  alias Sipper.Message

  @ip {127, 0, 0, 1}
  @type peer :: {:gen_udp.socket(), :inet.port_number(), :inet.port_number()}

  setup ctx do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)

    {ua, call} =
      if ctx[:retry] do
        start_retry(port)
      else
        {:ok, ua} =
          Sipper.start_link(
            observer: self(),
            account: [aor: "sip:600@127.0.0.1", next_hop: {@ip, port}]
          )

        {:ok, call} =
          Sipper.call(ua, "sip:600@127.0.0.1", [offer: "local-offer"] ++ (ctx[:timers] || []))

        {ua, call}
      end

    {:ok, {@ip, source, raw}} = :gen_udp.recv(socket, 0, 1_000)
    invite = Message.parse!(raw, framing: :datagram)
    assert invite.method == "INVITE"
    %{peer: {socket, port, source}, ua: ua, call: call, invite: invite}
  end

  @tag capture_log: true
  test "endpoint exit between ACK and private BYE is a sanitized cleanup failure", ctx do
    {monitor, ep, _} = confirm(ctx)
    :sys.suspend(ctx.call.flow)
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b"))
    expect_packet(ctx.peer, "ACK", "b")
    GenServer.stop(ep)
    :sys.resume(ctx.call.flow)

    assert_receive {:sipper_account, _, {:cleanup_failed, _, %{stage: :bye, kind: :transport}}},
                   500

    assert_receive {:sipper_call, _, {:ended, _, {:unconfirmed, %{stage: :bye}}}}
    assert_receive {:DOWN, ^monitor, :process, _, :normal}
  end

  @spec confirm(map()) :: {reference(), pid(), {binary(), binary()}}
  defp confirm(%{peer: peer, invite: invite, call: call, ua: ua}) do
    monitor = Process.monitor(call.flow)
    send_packet(peer, success(peer, invite, "a"))
    expect_packet(peer, "ACK", "a")
    assert_receive {:sipper_call, ^call, {:answer, "a", _, :final, _}}, 1000
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 1000
    ep = :sys.get_state(ua).endpoint
    key = {Message.top_via_branch(invite), "INVITE"}
    assert Map.has_key?(:sys.get_state(ep).transactions[key].timer_refs, :m)
    {monitor, ep, key}
  end

  @spec end_winner(map()) :: :ok
  defp end_winner(%{peer: peer, call: call, ua: ua}) do
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 1000
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
    :ok
  end

  @spec expire(pid(), {binary(), binary()}) :: :ok
  defp expire(ep, key) do
    send(ep, {:timer, key, :m})
    refute Map.has_key?(:sys.get_state(ep).transactions, key)
    :ok
  end

  for restored <- [true, false] do
    @restored restored
    test "local offer losing fork replays twice at M with recovery #{@restored}", ctx do
      {watch, ep, key} = confirm(ctx)
      end_winner(ctx)
      second = success(ctx.peer, ctx.invite, "b")
      send_packet(ctx.peer, second)
      {_, raw} = expect_packet(ctx.peer, "ACK", "b")
      accept_bye(ctx.peer, "b")
      ack_key = Sipper.Ack.key(second)
      {msg, _} = cached = :sys.get_state(ep).acks[ack_key]
      :sys.replace_state(ep, &put_in(&1.acks[ack_key], {msg, {@ip, 0}}))
      send_packet(ctx.peer, second)
      send_packet(ctx.peer, second)
      assert_quiet(ctx.peer)
      if @restored, do: :sys.replace_state(ep, &put_in(&1.acks[ack_key], cached))
      expire(ep, key)

      if @restored do
        assert {_, ^raw} = expect_packet(ctx.peer, "ACK", "b")
        assert {_, ^raw} = expect_packet(ctx.peer, "ACK", "b")
      else
        assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :ack_failed}}}, 500
      end

      assert_receive {:DOWN, ^watch, _, _, :normal}, 500
      assert_quiet(ctx.peer)
    end
  end

  test "end before M retains the flow until endpoint M, then retires", ctx do
    {monitor, ep, key} = confirm(ctx)
    end_winner(ctx)
    refute_receive {:DOWN, ^monitor, :process, _, _}, 70
    assert Map.has_key?(:sys.get_state(ep).transactions[key].timer_refs, :m)
    expire(ep, key)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
  end

  for mode <- [:connected, :cancelled] do
    @mode mode
    test "a late fork after #{mode} needs BYE and its final even across M", ctx do
      {monitor, ep, key} = end_call(ctx, @mode)
      assert_quiet(ctx.peer)
      assert Map.has_key?(:sys.get_state(ep).transactions[key].timer_refs, :m)
      second = success(ctx.peer, ctx.invite, "b")
      send_packet(ctx.peer, second)
      {_, raw} = expect_packet(ctx.peer, "ACK", "b")
      {bye, _} = expect_packet(ctx.peer, "BYE", "b")
      send_packet(ctx.peer, second)
      assert {_, ^raw} = expect_packet(ctx.peer, "ACK", "b")
      expire(ep, key)
      send_packet(ctx.peer, Message.response(bye, 100, "Trying"))
      refute_receive {:DOWN, ^monitor, :process, _, _}, 50
      send_packet(ctx.peer, Message.response(bye, 200, "OK"))
      assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
      refute_receive {:sipper_call, _, _}, 50
      assert_quiet(ctx.peer)
    end
  end

  @spec end_call(map(), :connected | :cancelled) :: {reference(), pid(), {binary(), binary()}}
  defp end_call(ctx, :connected) do
    window = confirm(ctx)
    end_winner(ctx)
    window
  end

  defp end_call(%{call: call, peer: peer, invite: invite, ua: ua}, :cancelled) do
    monitor = Process.monitor(call.flow)
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 500
    send_packet(peer, success(peer, invite, "a"))
    expect_packet(peer, "ACK", "a")
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 500
    {monitor, :sys.get_state(ua).endpoint, {Message.top_via_branch(invite), "INVITE"}}
  end

  test "M before hangup leaves winner live and does not start another M at end", ctx do
    {monitor, ep, key} = confirm(ctx)
    expire(ep, key)
    refute_receive {:DOWN, ^monitor, :process, _, _}, 50
    end_winner(ctx)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
  end

  @tag timers: [ring_timeout: 150]
  test "a local offer cannot connect after ringing expired behind a suspended flow", ctx do
    :sys.suspend(ctx.call.flow)

    try do
      progress =
        Message.response(ctx.invite, 180, "Ringing")
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

      send_packet(ctx.peer, progress)
      Process.sleep(280)
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
      expect_packet(ctx.peer, "ACK", "a")
    after
      :sys.resume(ctx.call.flow)
    end

    accept_bye(ctx.peer, "a")
    assert_receive {:sipper_call, _, {:ended, :ring_timeout, {:bye, :confirmed, _}}}, 500
    refute_received {:sipper_call, _, {:connected, _}}
  end

  test "drain releases an unresponsive endpoint within the administrative budget", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    watch = Process.monitor(ep)
    :ok = :sys.suspend(ep)
    ref = ctx.call.ref

    try do
      start = System.monotonic_time(:millisecond)
      result = Sipper.close(ctx.ua, 120)
      assert System.monotonic_time(:millisecond) - start < 600
      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      assert_receive {:DOWN, ^watch, _, _, _}, 300
    after
      if Process.alive?(ep), do: :sys.resume(ep)
    end
  end

  test "an active probe cannot delay release of a blocked INVITE", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    assert {:ok, probe} = Sipper.options(ctx.ua, "sip:600@127.0.0.1")
    expect_packet(ctx.peer, "OPTIONS", nil)
    watch = Process.monitor(ep)
    :ok = :sys.suspend(ep)
    ref = ctx.call.ref

    try do
      start = System.monotonic_time(:millisecond)
      result = Sipper.close(ctx.ua, 120)
      assert System.monotonic_time(:millisecond) - start < 600
      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      assert_receive {:sipper_options, ^probe, {:error, %{kind: :closing}}}, 300
      assert_receive {:DOWN, ^watch, _, _, _}, 300
    after
      if Process.alive?(ep), do: :sys.resume(ep)
    end
  end

  @tag capture_log: true
  test "pre-provisional close survives a five-second endpoint stall within budget", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    :sys.suspend(ep)

    peer =
      Task.async(fn ->
        Process.sleep(5150)
        :ok = :sys.resume(ep)
        assert Process.alive?(ctx.call.flow)
        # Timer A became due while the endpoint was suspended.
        expect_packet(ctx.peer, "INVITE", nil)
        send_packet(ctx.peer, Message.response(ctx.invite, 100, "Trying"))
        {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
        send_packet(ctx.peer, Message.response(cancel, 200, "OK"))

        final =
          Message.response(ctx.invite, 487, "Request Terminated")
          |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

        send_packet(ctx.peer, final)
        expect_packet(ctx.peer, "ACK", "a")
      end)

    assert :ok = Sipper.close(ctx.ua, 6700)
    Task.await(peer)
    assert_receive {:sipper_call, _, {:ended, :closing, :cancelled}}, 500
  end

  for trigger <- [:duplicate, :expiry] do
    @trigger trigger
    test "#{@trigger} recovers private receipts after an initial write failure", ctx do
      {_, ep, key} = end_call(ctx, :connected)
      second = success(ctx.peer, ctx.invite, "b")
      original = :sys.get_state(ep).socket
      {:ok, closed} = :gen_udp.open(0, ip: @ip)
      :gen_udp.close(closed)
      :sys.replace_state(ep, &%{&1 | socket: closed})

      try do
        send(
          ep,
          {:udp, closed, @ip, elem(ctx.peer, 1), IO.iodata_to_binary(Message.encode(second))}
        )

        assert :sys.get_state(ep).acks[Sipper.Ack.key(second)] == nil
      after
        :sys.replace_state(ep, &%{&1 | socket: original})
      end

      if @trigger == :expiry, do: expire(ep, key), else: send_packet(ctx.peer, second)
      {_, raw} = expect_packet(ctx.peer, "ACK", "b")
      if @trigger == :duplicate, do: assert({_, ^raw} = expect_packet(ctx.peer, "ACK", "b"))
      accept_bye(ctx.peer, "b")
      if @trigger == :duplicate, do: expire(ep, key)
      refute_receive {:sipper_account, _, {:cleanup_failed, _, _}}
    end
  end

  for leg <- [:first, :private] do
    @leg leg
    test "unrecoverable #{@leg} ACK blocks successful drain", ctx do
      ep = :sys.get_state(ctx.ua).endpoint
      key = {Message.top_via_branch(ctx.invite), "INVITE"}
      if @leg == :private, do: end_call(ctx, :connected)

      failure =
        success(ctx.peer, ctx.invite, "b")
        |> Message.put_first("Contact", "<sips:b@127.0.0.1:5061>")

      send_packet(ctx.peer, failure)
      assert_quiet(ctx.peer)
      assert :sys.get_state(ep).transactions[key].tx.state == :accepted
      ref = ctx.call.ref

      task =
        Task.async(fn ->
          Process.sleep(100)
          expire(ep, key)
        end)

      result = Sipper.close(ctx.ua, 900)
      Task.await(task)
      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result

      if @leg == :private do
        assert_receive {:sipper_account, _, {:cleanup_failed, ^ref, %{kind: :ack_failed}}}
      else
        assert_receive {:sipper_call, _,
                        {:ended, {:failed, %{kind: :ack_failed}},
                         {:unconfirmed, %{kind: :ack_failed}}}}
      end
    end
  end

  test "a blocked endpoint callback cannot delay forced release", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    {:ok, _} = Sipper.options(ctx.ua, "sip:600@127.0.0.1")
    expect_packet(ctx.peer, "OPTIONS", nil)
    parent = self()
    watch = Process.monitor(ep)

    spawn(fn ->
      :sys.replace_state(ep, fn state ->
        send(parent, :blocked)
        Process.sleep(1600)
        state
      end)
    end)

    assert_receive :blocked, 500
    ref = ctx.call.ref
    start = System.monotonic_time(:millisecond)
    result = Sipper.close(ctx.ua, 120)
    assert System.monotonic_time(:millisecond) - start < 600
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
    assert_receive {:DOWN, ^watch, _, _, _}, 300
  end

  test "a missing Contact cannot poison a valid private retransmission", ctx do
    {_, ep, key} = end_call(ctx, :connected)

    bad =
      Message.response(ctx.invite, 200, "OK")
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=b")

    send_packet(ctx.peer, bad)
    assert_quiet(ctx.peer)
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b"))
    expect_packet(ctx.peer, "ACK", "b")
    accept_bye(ctx.peer, "b")
    expire(ep, key)
    refute_receive {:sipper_account, _, {:cleanup_failed, _, _}}
  end

  @spec start_retry(:inet.port_number()) :: {pid(), Sipper.Call.t()}
  defp start_retry(port) do
    {:ok, first} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, initial} = :inet.port(first)

    resolver = fn
      _, :srv ->
        {:ok,
         for(
           {p, i} <- Enum.with_index([initial, port]),
           do: %{
             type: :srv,
             priority: i,
             weight: 1,
             port: p,
             target: "edge#{i}.example.test",
             ttl: 30
           }
         )}

      _, :a ->
        {:ok, [%{type: :a, address: @ip, ttl: 30}]}

      _, _ ->
        {:error, :nodata}
    end

    {:ok, ua} =
      Sipper.Account.start_link(
        [
          observer: self(),
          account: [aor: "sip:600@voice.example.test", routing: :rfc3263, transport: :udp]
        ],
        resolver
      )

    {:ok, call} = Sipper.call(ua, "sip:600@voice.example.test", offer: "local-offer")
    {:ok, {@ip, src, raw}} = :gen_udp.recv(first, 0, 1000)
    inv = Message.parse!(raw, framing: :datagram)
    send_packet({first, initial, src}, Message.response(inv, 503, "Unavailable"))
    assert {:ok, _} = :gen_udp.recv(first, 0, 500)
    {ua, call}
  end

  @tag retry: true
  test "retired backup with CANCEL accepted but no INVITE final stays incomplete", ctx do
    mon = Process.monitor(ctx.call.flow)

    send_packet(
      ctx.peer,
      Message.response(ctx.invite, 180, "Ringing")
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")
    )

    assert :ok = Sipper.hangup(ctx.ua, ctx.call)
    {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
    send_packet(ctx.peer, Message.response(cancel, 200, "OK"))
    Process.sleep(30)
    send(ctx.call.flow, {:timeout, :sys.get_state(ctx.call.flow).cancel_timer, :cancel_bound})
    assert_receive {:sipper_call, _, {:ended, _, {:unconfirmed, %{stage: :cancel}}}}, 500
    assert_receive {:DOWN, ^mon, :process, _, :normal}, 1000
    ref = ctx.call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ctx.ua, 1200)
  end

  for status <- [200, 403, 481], retry <- [false, true] do
    @retry retry
    @tag retry: retry
    @status status
    test "retry #{@retry} first ACK recovered at M with BYE #{@status} determines drain without a new owner event",
         ctx do
      ep = :sys.get_state(ctx.ua).endpoint
      key = {Message.top_via_branch(ctx.invite), "INVITE"}
      original = :sys.get_state(ep).socket
      {:ok, closed} = :gen_udp.open(0, ip: @ip)
      :gen_udp.close(closed)
      :sys.replace_state(ep, &%{&1 | socket: closed})

      try do
        packet = success(ctx.peer, ctx.invite, "a") |> Message.encode() |> IO.iodata_to_binary()
        send(ep, {:udp, closed, @ip, elem(ctx.peer, 1), packet})

        assert_receive {:sipper_call, _,
                        {:ended, {:failed, %{kind: :ack_failed}}, {:unconfirmed, _}}},
                       500
      after
        :sys.replace_state(ep, &%{&1 | socket: original})
      end

      peer =
        Task.async(fn ->
          Process.sleep(100)
          expire(ep, key)
          expect_packet(ctx.peer, "ACK", "a")
          {bye, _} = expect_packet(ctx.peer, "BYE", "a")
          send_packet(ctx.peer, Message.response(bye, @status, "Final"))
        end)

      result = Sipper.close(ctx.ua, 1200)
      Task.await(peer)
      ref = ctx.call.ref

      if @status == 403 do
        assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      else
        assert :ok = result
      end

      refute_received {:sipper_call, _, {:ended, _, _}}
    end
  end

  test "drain latches cancellation until the first provisional", ctx do
    peer =
      Task.async(fn ->
        assert_quiet(ctx.peer)
        send_packet(ctx.peer, Message.response(ctx.invite, 100, "Trying"))
        {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
        assert Message.top_via_branch(cancel) == Message.top_via_branch(ctx.invite)
        send_packet(ctx.peer, Message.response(cancel, 200, "OK"))
        assert_quiet(ctx.peer)

        final =
          Message.response(ctx.invite, 487, "Request Terminated")
          |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

        send_packet(ctx.peer, final)
        expect_packet(ctx.peer, "ACK", "a")
      end)

    assert :ok = Sipper.close(ctx.ua, 1200)
    Task.await(peer)
    assert_receive {:sipper_call, _, {:ended, :closing, :cancelled}}, 500
  end

  for leg <- [:winner, :private], outcome <- [:refusal, :timeout] do
    @leg leg
    @outcome outcome
    test "drain reports #{@leg} BYE #{@outcome} after retirement", ctx do
      {_, ep, key} = confirm(ctx)

      peer =
        Task.async(fn ->
          {bye, _} = expect_packet(ctx.peer, "BYE", "a")

          req =
            if @leg == :private do
              send_packet(ctx.peer, Message.response(bye, 200, "OK"))
              send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b"))
              expect_packet(ctx.peer, "ACK", "b")
              {private, _} = expect_packet(ctx.peer, "BYE", "b")
              private
            else
              bye
            end

          expire(ep, key)

          case @outcome do
            :refusal -> send_packet(ctx.peer, Message.response(req, 403, "Forbidden"))
            :timeout -> send(ep, {:timer, {Message.top_via_branch(req), "BYE"}, :f})
          end
        end)

      ref = ctx.call.ref
      result = Sipper.close(ctx.ua, 1000)
      Task.await(peer)
      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      assert_receive {:sipper_call, _, {:ended, :closing, _}}, 500
    end
  end

  for budget <- [100, 1_100] do
    @budget budget
    test "close at #{budget} ms reports the remaining ACK window after visible end", ctx do
      {monitor, _ep, _key} = end_call(ctx, :connected)
      ref = ctx.call.ref
      start = System.monotonic_time(:millisecond)

      assert {:error, %Sipper.Error{kind: :drain_incomplete, stage: :drain, incomplete: [^ref]}} =
               Sipper.close(ctx.ua, @budget)

      assert System.monotonic_time(:millisecond) - start >= @budget - 1
      assert_receive {:DOWN, ^monitor, :process, _, _}, 500
      refute_receive {:sipper_call, _, _}, 50
    end
  end

  test "close after M settles a live winner without reporting a stale window", ctx do
    {_monitor, ep, key} = confirm(ctx)
    expire(ep, key)
    peer = Task.async(fn -> accept_bye(ctx.peer, "a") end)
    assert :ok = Sipper.close(ctx.ua, 900)
    assert :ok = Task.await(peer)
    assert_receive {:sipper_call, _, {:ended, :closing, {:bye, :confirmed, _}}}, 500
  end

  test "close continues ACK replay and fork cleanup until the actual M and BYE final", ctx do
    {monitor, ep, key} = confirm(ctx)

    peer =
      Task.async(fn ->
        # The winner BYE proves that administrative close has started.
        accept_bye(ctx.peer, "a")
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
        expect_packet(ctx.peer, "ACK", "a")
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b"))
        expect_packet(ctx.peer, "ACK", "b")
        {bye, _} = expect_packet(ctx.peer, "BYE", "b")
        expire(ep, key)
        assert Process.alive?(ctx.call.flow)
        send_packet(ctx.peer, Message.response(bye, 200, "OK"))
      end)

    assert :ok = Sipper.close(ctx.ua, 990)
    assert :ok = Task.await(peer)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
    assert_receive {:sipper_call, _, {:ended, :closing, {:bye, :confirmed, _}}}, 500
    refute_receive {:sipper_call, _, {:connected, _}}, 50
  end

  test "close includes both a pending BYE and an ended call with M open", ctx do
    end_call(ctx, :connected)
    {:ok, other} = Sipper.call(ctx.ua, "sip:600@127.0.0.1", offer: "local-offer")
    {socket, _, _} = ctx.peer
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(socket, 0, 500)
    confirm(%{ctx | call: other, invite: Message.parse!(raw, framing: :datagram)})

    assert {:error, %Sipper.Error{kind: :drain_incomplete, stage: :drain, incomplete: refs}} =
             Sipper.close(ctx.ua, 150)

    assert Enum.sort(refs) == Enum.sort([other.ref, ctx.call.ref])
    expect_packet(ctx.peer, "BYE", "a")
  end

  test "an unavailable drain report returns a typed error", ctx do
    end_call(ctx, :connected)
    :ok = :sys.suspend(ctx.ua)

    try do
      assert {:error, %Sipper.Error{kind: :drain_incomplete, stage: :drain}} =
               Sipper.close(ctx.ua, 20)
    after
      :ok = :sys.resume(ctx.ua)
    end
  end

  test "a second caller cannot admit work during an administrative drain", ctx do
    {_monitor, ep, key} = confirm(ctx)

    peer =
      Task.async(fn ->
        {bye, _} = expect_packet(ctx.peer, "BYE", "a")

        admission =
          try do
            Sipper.call(ctx.ua, "sip:600@127.0.0.1", offer: "local-offer")
          catch
            :exit, _ -> :lost_account
          end

        send_packet(ctx.peer, Message.response(bye, 200, "OK"))
        send(ep, {:timer, key, :m})
        admission
      end)

    result = Sipper.close(ctx.ua, 900)
    assert {:error, %Sipper.Error{kind: :closing, stage: :admit}} = Task.await(peer)
    assert :ok = result
  end

  test "a second private BYE can outlive the first until its own Timer F", ctx do
    {monitor, ep, key} = end_call(ctx, :connected)
    assert_quiet(ctx.peer)

    byes =
      for tag <- ["b", "c"] do
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, tag))
        expect_packet(ctx.peer, "ACK", tag)
        {bye, _} = expect_packet(ctx.peer, "BYE", tag)
        bye
      end

    [first, second] = byes
    expire(ep, key)
    send_packet(ctx.peer, Message.response(first, 481, "Gone"))
    refute_receive {:DOWN, ^monitor, :process, _, _}, 80
    send(ep, {:timer, {Message.top_via_branch(second), "BYE"}, :f})
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
    refute_receive {:sipper_call, _, _}, 50
  end

  @spec accept_bye(peer(), binary()) :: :ok
  defp accept_bye(peer, tag) do
    {bye, _} = expect_packet(peer, "BYE", tag)
    assert bye.request_uri == target(peer, tag)
    send_packet(peer, Message.response(bye, 200, "OK"))
  end

  @spec target(peer(), binary()) :: binary()
  defp target({_, port, _}, tag), do: "sip:#{tag}@127.0.0.1:#{port}"

  @spec success(peer(), Message.t(), binary()) :: Message.t()
  defp success(peer, invite, tag) do
    Message.response(invite, 200, "OK", [{"Contact", "<#{target(peer, tag)}>"}])
    |> Message.put_first("To", Message.get(invite, "To") <> ";tag=" <> tag)
    |> Message.set_body("answer-" <> tag, "application/sdp")
  end

  @spec send_packet(peer(), Message.t()) :: :ok
  defp send_packet({socket, _, source}, message) do
    :ok = :gen_udp.send(socket, @ip, source, Message.encode(message))
  end

  @spec expect_packet(peer(), binary(), binary() | nil) :: {Message.t(), binary()}
  defp expect_packet({socket, _, source}, method, tag) do
    assert {:ok, {@ip, ^source, bytes}} = :gen_udp.recv(socket, 0, 400)
    packet = Message.parse!(bytes, framing: :datagram)
    assert {packet.method, Message.to_tag(packet)} == {method, tag}
    {packet, bytes}
  end

  @spec assert_quiet(peer()) :: :ok
  defp assert_quiet({socket, _, _}) do
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 70)
    :ok
  end
end
