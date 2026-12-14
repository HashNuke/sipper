defmodule Sipper.Protocol.EarlySessionUpdatesTest do
  # These wire deadlines need isolation from concurrent Lean runners.
  use ExUnit.Case, async: false
  alias Sipper.{Error, Message}
  @ip {127, 0, 0, 1}
  @mime "application/sdp;profile=opaque"
  @bytes <<0, 255, 1, 13, 10>>

  test "a rejected replacement retains the exact accepted local body on its leg" do
    accepted = Sipper.Update.local_body(nil, {:answered, {@mime, @bytes}})
    assert Sipper.Update.local_body(accepted, :rejected) == {@mime, @bytes}
    assert Sipper.Update.local_body(nil, :rejected) == nil
  end

  setup context do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, port} = :inet.port(s)

    {:ok, ua} =
      if context[:dns_change] do
        owner = self()

        resolver = fn
          "first.example.test", :a ->
            send(owner, {:waiting, self()})

            receive do
              :release -> {:ok, [%{type: :a, address: @ip, ttl: 1}]}
            end

          "new.example.test", :a ->
            send(owner, :resolved_new)
            {:ok, [%{type: :a, address: @ip, ttl: 1}]}

          _, _ ->
            {:error, :nodata}
        end

        Sipper.Account.start_link(
          [account: [aor: "sip:caller@127.0.0.1", routing: :rfc3263, transport: :udp]],
          resolver
        )
      else
        Sipper.start_link(account: [aor: "sip:caller@127.0.0.1", next_hop: {@ip, port}])
      end

    target = "sip:callee@127.0.0.1:#{port}"

    opts =
      if context[:disabled],
        do: [],
        else: [update: true, answer_timeout: context[:timeout_ms] || 5000]

    opts = if context[:early], do: [reliable: :supported] ++ opts, else: opts
    opts = Keyword.merge(opts, context[:extra] || [])
    primary = context[:delayed] && answerer(self(), :primary)
    fallback = context[:delayed] && answerer(self(), :fallback)

    initial =
      if primary,
        do: [offer: :delayed, responder: primary, fallback: fallback],
        else: [offer: "initial"]

    assert {:ok, call} = Sipper.call(ua, target, initial ++ opts)
    {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 1000)
    inv = Message.parse!(raw)

    ctx = %{
      primary: primary,
      fallback: fallback,
      ua: ua,
      call: call,
      inv: inv,
      s: s,
      src: src,
      target: target
    }

    headers =
      for allow <- Map.get(context, :allow, ["INVITE, BYE", "UPDATE"]), do: {"Allow", allow}

    final =
      Message.response(inv, 200, "OK", [{"Contact", "<#{target}>"} | headers])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")
      |> Message.set_body("answer", "application/sdp")

    unless context[:early] do
      wire(ctx, final)
      assert %{method: "ACK"} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500
    end

    Map.put(ctx, :final, final)
  end

  @tag early: true, retired_target: true
  test "a successor above the initial RSeq ceiling refreshes PRACK and UPDATE", ctx do
    wire(ctx, Message.put_first(reliable(ctx, "a", true), "RSeq", "2147483647"))
    wire(ctx, Message.response(packet(ctx), 200, "OK"))
    wait_pracks(ctx, 100)
    uri = String.replace(ctx.target, "callee", "changed")

    second =
      Message.response(ctx.inv, 180, "Ringing", [
        {"Require", "100rel"},
        {"RSeq", "2147483648"},
        {"Contact", "<#{uri}>"}
      ])
      |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")

    wire(ctx, second)
    assert %{method: "PRACK", request_uri: ^uri} = req = packet(ctx)
    assert Message.get(req, "RAck") == "2147483648 1 INVITE"
    wire(ctx, Message.response(req, 200, "OK"))
    wait_pracks(ctx, 100)
    assert {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    assert %{method: "UPDATE", request_uri: ^uri} = packet(ctx)
  end

  @tag early: true, receipt: true
  test "an UPDATE success missing its answer retires the leg before worker delivery", ctx do
    ready_leg(ctx)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: "outgoing")
    req = packet(ctx)
    :sys.suspend(ctx.call.flow)

    try do
      fail_update(ctx, req, :missing)
      wire(ctx, incoming(ctx, 1, :none))
      assert %{status: 481} = packet(ctx)
    after
      :sys.resume(ctx.call.flow)
    end

    assert_receive {:sipper_call, _,
                    {:change, "a", ^x, {:failed, %Error{kind: :missing_answer}}}},
                   500
  end

  @tag early: true, receipt: true, extra: [ring_timeout: 460, answer_timeout: 1650]
  test "first ringing bounds a subsequent UPDATE while the worker is suspended", ctx do
    ready_leg(ctx)

    ringing =
      Message.response(ctx.inv, 180, "Ringing", [{"Contact", "<#{ctx.target}>"}])
      |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")

    ep = :sys.get_state(ctx.ua).endpoint
    trace = :trace.session_create(__MODULE__, self(), [])
    :sys.suspend(ctx.call.flow)

    try do
      assert 1 = :trace.function(trace, {:gen_udp, :send, 4}, [{:_, [], [{:return_trace}]}], [])

      assert 1 =
               :trace.function(
                 trace,
                 {Sipper.Endpoint, :note_ringing, 3},
                 [{:_, [], [{:return_trace}]}],
                 [:local]
               )

      assert 1 = :trace.process(trace, ep, true, [:call, :monotonic_timestamp])
      # Simulate a queued 180 before the endpoint can start its ringing clock.
      :sys.suspend(ep)

      try do
        wire(ctx, ringing)
        Process.sleep(187)
      after
        :sys.resume(ep)
      end

      wire(ctx, incoming(ctx, 1, "peer"))
      assert %{status: 504} = packet(ctx)
      # Measure the completed UDP write independently of observer scheduling.
      assert_receive {:trace_ts, ^ep, :call, {:gen_udp, :send, [_, _, _, raw]}, _}, 500
      assert %{status: 504} = Message.parse!(IO.iodata_to_binary(raw))
      assert_receive {:trace_ts, ^ep, :return_from, {:gen_udp, :send, 4}, :ok, sent}, 500
      written = System.convert_time_unit(sent, :native, :millisecond)
      state = :sys.get_state(ep)
      [record] = for {_, %{request: %{method: "UPDATE"}} = r} <- state.servers, do: r
      [dialog] = Map.values(state.managed_dialogs)
      assert record.decision_at == :atomics.get(dialog.retry_window, 1)
      # Bound the 460 ms deadline by the actual 180 processing interval.
      assert_receive {:trace_ts, ^ep, :call,
                      {Sipper.Endpoint, :note_ringing, [_, %{status: 180}, _]}, entered},
                     500

      assert_receive {:trace_ts, ^ep, :return_from, {Sipper.Endpoint, :note_ringing, 3}, :ok,
                      returned},
                     500

      first = System.convert_time_unit(entered, :native, :millisecond)
      last = System.convert_time_unit(returned, :native, :millisecond)
      assert record.decision_at in (first + 460)..(last + 460)
      assert last <= record.started_at
      assert written >= record.decision_at
      assert_in_delta written, record.decision_at, 150
    after
      :trace.session_destroy(trace)
      :sys.resume(ctx.call.flow)
    end

    assert %{method: "CANCEL"} = cancel = packet(ctx)
    wire(ctx, Message.response(cancel, 200, "OK"))

    wire(
      ctx,
      Message.response(ctx.inv, 487, "Terminated")
      |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")
    )

    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:ended, :ring_timeout, :cancelled}}, 500
  end

  for status <- [408, 481, :timeout] do
    @tag early: true, endpoint_order: true, failure: status
    test "a refresh after #{status} cannot race a stalled worker", ctx do
      ready_leg(ctx)
      {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
      req = packet(ctx)
      :sys.suspend(ctx.call.flow)

      try do
        fail_update(ctx, req, ctx.failure)
        wire(ctx, incoming(ctx, 1, :none))
        assert %{status: 481} = packet(ctx)
      after
        :sys.resume(ctx.call.flow)
      end

      assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, error}}}, 500

      case ctx.failure do
        :timeout -> assert %Error{kind: :timer_f} = error
        status -> assert %Error{kind: :change_rejected, status: ^status} = error
      end
    end
  end

  @tag early: true, endpoint_order: true, extra: [setup_timeout: 550, answer_timeout: 2200]
  test "the endpoint bounds the early decision before the worker can publish it", ctx do
    ready_leg(ctx)
    {limit, _} = :sys.get_state(ctx.call.flow).deadlines.limit
    :sys.suspend(ctx.call.flow)

    try do
      wire(ctx, incoming(ctx, 1, "peer"))
      assert %{status: 504} = packet(ctx)
      assert_in_delta System.monotonic_time(:millisecond), limit, 150
    after
      :sys.resume(ctx.call.flow)
    end

    assert %{method: "CANCEL"} = cancel = packet(ctx)
    wire(ctx, Message.response(cancel, 200, "OK"))

    wire(
      ctx,
      Message.response(ctx.inv, 487, "Terminated")
      |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")
    )

    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:ended, :setup_timeout, :cancelled}}, 500
  end

  @tag early: true, hold: true
  test "a repeated reliable response cannot revive an UPDATE-lost leg", ctx do
    ready_leg(ctx)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
    fail_update(ctx, packet(ctx), 481)
    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
    wire(ctx, reliable(ctx, "a", true))
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 481} = packet(ctx)
  end

  @tag early: true, hold: true
  test "the local 491 guard leaves a fresh peer offer eligible", ctx do
    ready_leg(ctx)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: "local")
    fail_update(ctx, packet(ctx), 491)
    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.update(ctx.call, "a", offer: "local")
    wire(ctx, incoming(ctx, 1, "peer"))
    assert_receive {:sipper_call, _, {:offer, "a", y, :update_response, _, _}}, 300
    assert {:ok, :answered} = Sipper.answer(ctx.call, y, "yes")
    assert %{status: 200} = packet(ctx)
  end

  @tag early: true, hold: true, extra: [setup_timeout: 550, answer_timeout: 2200]
  test "confirmation preserves the published early UPDATE decision deadline", ctx do
    ready_leg(ctx)
    wire(ctx, incoming(ctx, 1, "peer"))
    assert_receive {:sipper_call, _, {:offer, "a", _, :update_response, _, deadline}}, 500
    wire(ctx, ctx.final)
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    # Check the scheduled deadline independently of when this process runs after receipt.
    endpoint = :sys.get_state(ctx.ua).endpoint
    servers = :sys.get_state(endpoint).servers

    assert [timer] =
             for({_, %{decision: timer, request: %{method: "UPDATE"}}} <- servers, do: timer)

    before_read = System.monotonic_time(:millisecond)
    remaining = Process.read_timer(timer)
    after_read = System.monotonic_time(:millisecond)
    assert is_integer(remaining)
    assert deadline in (before_read + remaining - 1)..(after_read + remaining + 1)
    assert %{status: 504} = packet(ctx)
    assert System.monotonic_time(:millisecond) >= deadline
  end

  @tag early: true, defer_budget: true, extra: [session_timer: [interval: 120]]
  test "untimed incoming early UPDATE permits confirmed midpoint refresh", ctx do
    ready_leg(ctx)
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 200} = packet(ctx)
    wire(ctx, Message.add(ctx.final, "Session-Expires", "120;refresher=uac"))
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:session, :local, 120, _}}, 500
    Sipper.TestSessionClock.advance(ctx.call, 60_000)
    assert %{method: "UPDATE"} = packet(ctx)

    assert Enum.any?(:sys.get_state(ctx.call.flow).pending, fn {_, op} ->
             op.kind == :update and Map.has_key?(op, :refresh)
           end)
  end

  for method <- ["PRACK", "CANCEL", "REFER", "BYE"] do
    @tag early: true, option_timer: method, extra: [session_timer: []]
    test "enabled call advertises timer on #{method} without requesting an interval", ctx do
      prack = progress(ctx, "a")
      wire(ctx, Message.response(prack, 200, "OK"))
      wait_pracks(ctx, 100)

      if ctx.option_timer in ["BYE", "REFER"] do
        wire(ctx, ctx.final)
        assert %{method: "ACK"} = ack = packet(ctx)
        refute Sipper.SessionTimer.tagged?(ack, "Supported")
        assert_receive {:sipper_call, _, {:connected, "a"}}, 500
      end

      req =
        case ctx.option_timer do
          "PRACK" ->
            prack

          "REFER" ->
            {:ok, _} = Sipper.refer(ctx.ua, ctx.call, "sip:elsewhere@127.0.0.1")
            packet(ctx)

          _ ->
            :ok = Sipper.hangup(ctx.call)
            packet(ctx)
        end

      assert req.method == ctx.option_timer
      assert Sipper.SessionTimer.tagged?(req, "Supported")
      refute Message.get(req, "Session-Expires")
      refute Sipper.SessionTimer.tagged?(req, "Require")

      if ctx.option_timer == "CANCEL",
        do: assert(is_reference(:sys.get_state(ctx.call.flow).cancel_timer))
    end
  end

  @tag early: true, early_timer: true, extra: [session_timer: [interval: 180, min_se: 100]]
  test "early UPDATE learns its own grant and retries without changing the sibling", ctx do
    ready_leg(ctx)
    prack = progress(ctx, "b")
    wire(ctx, Message.response(prack, 200, "OK"))
    wait_pracks(ctx, 100)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
    first = packet(ctx)
    assert Message.get(first, "Session-Expires") == "180"
    assert Message.get(first, "Min-SE") == "100"
    wire(ctx, Message.response(first, 422, "Interval Too Small", [{"Min-SE", "210"}]))
    retry = packet(ctx)
    assert Message.get(retry, "Session-Expires") == "210"
    assert Message.get(retry, "Min-SE") == "210"
    assert Message.to_tag(retry) == "a"
    assert Message.cseq(retry) == {elem(Message.cseq(first), 0) + 1, "UPDATE"}
    wire(ctx, Message.response(retry, 200, "OK", [{"Session-Expires", "210;refresher=uas"}]))
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    refute_received {:sipper_call, _, {:session, _, _, _}}

    for {leg, value} <- [{"a", "210;refresher=uas"}, {"b", "180"}] do
      {:ok, _} = Sipper.update(ctx.call, leg, offer: :none)
      req = packet(ctx)
      assert Message.get(req, "Session-Expires") == value
      wire(ctx, Message.response(req, 488, "Refused"))
    end
  end

  @tag early: true, early_timer: true, extra: [session_timer: [interval: 180]]
  test "an unusable UPDATE grant retires only that early dialog", ctx do
    ready_leg(ctx)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)

    wire(
      ctx,
      Message.response(packet(ctx), 200, "OK", [{"Session-Expires", "240;refresher=uac"}])
    )

    assert_receive {:sipper_call, _,
                    {:change, "a", ^x, {:failed, %Error{kind: :interval_refused}}}},
                   500

    assert {:error, %Error{kind: :update_disallowed}} = Sipper.update(ctx.call, "a", offer: :none)
    wire(ctx, Message.put_first(ctx.final, "To", Message.get(ctx.inv, "To") <> ";tag=b"))
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
  end

  for origin <- [:incoming, :outgoing], outcome <- [:expire, :renew, :refuse, :select] do
    @tag early: true,
         early_clock: true,
         origin: origin,
         outcome: outcome,
         extra: [session_timer: [interval: 180, reuse_local_offer: true]]
    test "early #{origin} grant can #{outcome} independently", ctx do
      ready_leg(ctx)
      local = ctx.outcome != :expire

      if ctx.origin == :incoming do
        role = if local, do: "uas", else: "uac"

        req =
          incoming(ctx, 1, :none)
          |> Message.add("Supported", "timer")
          |> Message.add("Session-Expires", "120;refresher=#{role}")

        wire(ctx, req)
        assert %{status: 200} = packet(ctx)
        assert_receive {:sipper_call, _, {:target_changed, "a", _}}, 300
      else
        role = if local, do: "uac", else: "uas"
        {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)

        wire(
          ctx,
          Message.response(packet(ctx), 200, "OK", [{"Session-Expires", "120;refresher=#{role}"}])
        )

        assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
      end

      refute_received {:sipper_call, _, {:session, _, _, _}}
      session = :sys.get_state(ctx.call.flow).early["a"][:session]
      assert %{interval: 120} = session

      if ctx.outcome == :select do
        wire(ctx, Message.add(ctx.final, "Session-Expires", "150;refresher=uas"))
        assert %{method: "ACK"} = packet(ctx)
        assert_receive {:sipper_call, _, {:session, :remote, 150, _}}, 500
        send(ctx.call.flow, {:early_tick, "a", :session_expiry, session.generation})
        assert Enum.all?(session.timers, fn {_, timer} -> Process.read_timer(timer) == false end)
        assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 60)
      else
        Sipper.TestSessionClock.advance_early(ctx.call, "a", if(local, do: 60_000, else: 88_000))

        if local do
          assert %{method: "UPDATE", body: ""} = req = packet(ctx)
          assert Message.get(req, "Session-Expires") == "120;refresher=uac"

          if ctx.outcome == :renew do
            wire(
              ctx,
              Message.response(req, 200, "OK", [{"Session-Expires", "110;refresher=uas"}])
            )

            wait_early(ctx, :remote, 100)
            Sipper.TestSessionClock.advance_early(ctx.call, "a", 78_000)
          else
            wire(ctx, Message.response(req, 405, "Unavailable"))
          end
        end

        wait_early(ctx, :lost, 100)
        refute_received {:sipper_call, _, {:session, _, _, _}}
        wire(ctx, ctx.final)
        assert %{method: "ACK"} = packet(ctx)
        assert %{method: "BYE"} = bye = packet(ctx)
        wire(ctx, Message.response(bye, 200, "OK"))
        wire(ctx, Message.put_first(ctx.final, "To", Message.get(ctx.inv, "To") <> ";tag=b"))
        assert %{method: "ACK"} = packet(ctx)
        assert_receive {:sipper_call, _, {:connected, "b"}}, 500
      end
    end
  end

  @spec wait_early(map(), :lost | :remote, non_neg_integer()) :: :ok
  defp wait_early(_, _, 0), do: flunk("early timer did not transition")

  defp wait_early(ctx, target, left) do
    entry = :sys.get_state(ctx.call.flow).early["a"]

    if (target == :lost and entry[:lost] == true) or entry[:session][:role] == target do
      :ok
    else
      Process.sleep(5)
      wait_early(ctx, target, left - 1)
    end
  end

  @spec activate_timer(map(), binary()) :: :ok
  defp activate_timer(ctx, role) do
    ready_leg(ctx)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)

    wire(
      ctx,
      Message.response(packet(ctx), 200, "OK", [{"Session-Expires", "120;refresher=#{role}"}])
    )

    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    :ok
  end

  @tag early: true, automatic_glare: true, extra: [session_timer: [interval: 180]]
  test "early automatic refresh retries glare once", ctx do
    activate_timer(ctx, "uac")
    Sipper.TestSessionClock.advance_early(ctx.call, "a", 60_000)
    assert %{method: "UPDATE"} = first = packet(ctx)
    start = System.monotonic_time(:millisecond)
    wire(ctx, Message.response(first, 491, "Pending"))
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 4800)
    assert %{method: "UPDATE"} = retry = Message.parse!(raw)
    assert (System.monotonic_time(:millisecond) - start) in 2100..4750
    wire(ctx, Message.response(retry, 491, "Pending"))
    wait_early(ctx, :lost, 100)
  end

  for status <- [405, 501], grant <- [:off, :remote] do
    @tag early: true,
         second_hold: true,
         status: status,
         grant: grant,
         extra: [session_timer: [interval: 180, reuse_local_offer: true]]
    test "superseded early #{status} cannot start fallback after #{grant}", ctx do
      activate_timer(ctx, "uac")
      Sipper.TestSessionClock.advance_early(ctx.call, "a", 60_000)
      assert %{method: "UPDATE"} = req = packet(ctx)

      wire(
        ctx,
        if(ctx.grant == :off,
          do: ctx.final,
          else: Message.add(ctx.final, "Session-Expires", "150;refresher=uas")
        )
      )

      assert %{method: "ACK"} = packet(ctx)
      assert_receive {:sipper_call, _, {:connected, "a"}}, 500
      wire(ctx, Message.response(req, ctx.status, "Unsupported"))
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 120)
      assert :sys.get_state(ctx.call.flow).phase == :confirmed
    end
  end

  @tag early: true, second_hold: true, extra: [session_timer: [interval: 180]]
  test "local PRACK submission failure on an expired leg leaves the sibling viable", ctx do
    activate_timer(ctx, "uas")
    wire(ctx, Message.response(progress(ctx, "b"), 200, "OK"))
    Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
    wait_early(ctx, :lost, 100)

    wire(
      ctx,
      reliable(ctx, "a", true)
      |> Message.put_first("RSeq", "2")
      |> Message.put_first("Contact", "<sips:callee@127.0.0.1>")
      |> Message.set_body("")
    )

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    wire(ctx, Message.put_first(ctx.final, "To", Message.get(ctx.inv, "To") <> ";tag=b"))
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
  end

  @tag early: true, second_hold: true, extra: [session_timer: [interval: 180]]
  test "first timer failure survives later expiry on a lexically earlier tag", ctx do
    activate_timer(ctx, "uas")
    wire(ctx, Message.response(progress(ctx, "b"), 200, "OK"))
    wait_pracks(ctx, 100)
    {:ok, x} = Sipper.update(ctx.call, "b", offer: :none)

    wire(
      ctx,
      Message.response(packet(ctx), 200, "OK", [{"Session-Expires", "240;refresher=uac"}])
    )

    assert_receive {:sipper_call, _, {:change, "b", ^x, {:failed, _}}}, 500
    Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
    wait_early(ctx, :lost, 100)

    for leg <- ["a", "b"] do
      wire(ctx, Message.put_first(ctx.final, "To", Message.get(ctx.inv, "To") <> ";tag=" <> leg))
      assert %{method: "ACK"} = packet(ctx)
      assert %{method: "BYE"} = bye = packet(ctx)
      wire(ctx, Message.response(bye, 200, "OK"))
    end

    :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
    assert_receive {:sipper_call, _, {:ended, cause, _}}, 500
    assert {:failed, %{kind: :interval_refused}} = cause
  end

  for scenario <- [:expired, :newer, :queued] do
    @tag early: true,
         second_hold: true,
         delayed: true,
         scenario: scenario,
         extra: [session_timer: [interval: 180]]
    test "delayed ACK honors #{scenario} peer grant", ctx do
      wire(
        ctx,
        Message.response(ctx.inv, 180, "Ringing", [
          {"Contact", "<#{ctx.target}>"},
          {"Allow", "UPDATE"}
        ])
        |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")
      )

      update =
        incoming(ctx, 1, :none)
        |> Message.add("Supported", "timer")
        |> Message.add("Session-Expires", "120;refresher=uac")

      if ctx.scenario == :expired do
        wire(ctx, update)
        assert %{status: 200} = packet(ctx)
        wait_early(ctx, :remote, 100)
        Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
        wait_early(ctx, :lost, 100)
      end

      wire(ctx, Message.add(ctx.final, "Session-Expires", "150;refresher=uac"))
      assert_receive {:fallback, x}, 500

      if ctx.scenario == :expired do
        refute_receive {:primary, ^x}, 100
        send(ctx.fallback, {:answer, {:decline, "private"}})
        assert %{method: "ACK", body: "private"} = packet(ctx)
        assert %{method: "BYE"} = packet(ctx)
      else
        assert_receive {:primary, ^x}, 500

        if ctx.scenario == :queued do
          :sys.suspend(ctx.call.flow)

          try do
            send(ctx.primary, {:answer, "chosen"})
            wait_answer_command(ctx.call.flow, 100)
            wire(ctx, update)
            assert %{status: 200} = packet(ctx)
          after
            :sys.resume(ctx.call.flow)
          end
        else
          wire(ctx, update)
          assert %{status: 200} = packet(ctx)
          send(ctx.primary, {:answer, "chosen"})
        end

        assert %{method: "ACK", body: "chosen"} = packet(ctx)
        assert_receive {:sipper_call, _, {:session, role, interval, _}}, 500
        assert {role, interval} == {:remote, 120}
      end
    end
  end

  @spec wait_answer_command(pid(), non_neg_integer()) :: :ok
  defp wait_answer_command(_, 0), do: flunk("answer did not queue")

  defp wait_answer_command(flow, left) do
    {:messages, messages} = Process.info(flow, :messages)

    if Enum.any?(messages, &match?({:"$gen_call", _, {:command, _, {:answer, _, _}}}, &1)) do
      :ok
    else
      Process.sleep(1)
      wait_answer_command(flow, left - 1)
    end
  end

  @spec answerer(pid(), :primary | :fallback) :: pid()
  defp answerer(owner, role) do
    pid =
      spawn(fn ->
        receive do
          {_, call, {_, _, x, _, _, _}} -> respond(owner, role, call, x)
          {_, call, {_, _, x, _, _}} -> respond(owner, role, call, x)
        end
      end)

    on_exit(fn -> Process.exit(pid, :kill) end)
    pid
  end

  @spec respond(pid(), :primary | :fallback, Sipper.Call.t(), reference()) :: no_return()
  defp respond(owner, role, call, x) do
    send(owner, {role, x})

    receive do
      {:answer, body} -> Sipper.answer(call, x, body)
    end

    Process.sleep(:infinity)
  end

  for first <- [:initial, :expiry], cutoff <- [:m, :setup, :ring] do
    @tag early: true,
         third_hold: true,
         first: first,
         cutoff: cutoff,
         extra: [
           session_timer: [interval: 180],
           setup_timeout: if(cutoff == :setup, do: 750, else: 6000),
           ring_timeout: if(cutoff == :ring, do: 650, else: :infinity)
         ]
    test "first failure between initial refusal and expiry at #{cutoff} is #{first}", ctx do
      activate_timer(ctx, "uas")

      if ctx.cutoff == :ring do
        wire(
          ctx,
          Message.response(ctx.inv, 180, "Ringing", [{"Contact", "<#{ctx.target}>"}])
          |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")
        )
      end

      expire = fn ->
        Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
        wait_early(ctx, :lost, 100)
      end

      if ctx.first == :expiry, do: expire.()

      wire(
        ctx,
        ctx.final
        |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=b")
        |> Message.add("Session-Expires", "240;refresher=uac")
      )

      assert %{method: "ACK"} = packet(ctx)
      assert %{method: "BYE"} = bye = packet(ctx)
      wire(ctx, Message.response(bye, 200, "OK"))
      if ctx.first == :initial, do: expire.()
      wire(ctx, ctx.final)
      assert %{method: "ACK"} = packet(ctx)
      assert %{method: "BYE"} = bye = packet(ctx)
      wire(ctx, Message.response(bye, 200, "OK"))
      if ctx.cutoff == :m, do: Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert_receive {:sipper_call, _, {:ended, cause, _}}, 1500

      if ctx.first == :initial,
        do: assert({:failed, %{kind: :interval_refused}} = cause),
        else: assert(cause == :session_expired)
    end
  end

  for status <- [200, 481] do
    @tag early: true, third_hold: true, status: status, extra: [session_timer: [interval: 180]]
    test "selection retains through 100 an automatic UPDATE through #{status}", ctx do
      activate_timer(ctx, "uac")
      Sipper.TestSessionClock.advance_early(ctx.call, "a", 60_000)
      assert %{method: "UPDATE"} = req = packet(ctx)
      wire(ctx, Message.add(ctx.final, "Session-Expires", "150;refresher=uas"))
      assert %{method: "ACK"} = packet(ctx)
      assert_receive {:sipper_call, _, {:session, :remote, 150, _}}, 500

      wire(ctx, Message.response(req, 100, "Trying"))

      wire(
        ctx,
        Message.response(req, ctx.status, "Final", [{"Session-Expires", "110;refresher=uac"}])
      )

      if ctx.status == 200 do
        assert_receive {:sipper_call, _, {:session, :local, 110, _}}, 500
      else
        assert %{method: "BYE"} = packet(ctx)
      end
    end
  end

  for status <- [200, 481] do
    @tag early: true, early_hold: true, status: status, extra: [session_timer: [interval: 180]]
    test "selection retains an automatic UPDATE through #{status}", ctx do
      activate_timer(ctx, "uac")
      Sipper.TestSessionClock.advance_early(ctx.call, "a", 60_000)
      assert %{method: "UPDATE"} = req = packet(ctx)
      wire(ctx, Message.add(ctx.final, "Session-Expires", "150;refresher=uas"))
      assert %{method: "ACK"} = packet(ctx)
      assert_receive {:sipper_call, _, {:session, :remote, 150, _}}, 500

      wire(
        ctx,
        Message.response(req, ctx.status, "Final", [{"Session-Expires", "110;refresher=uac"}])
      )

      if ctx.status == 200 do
        assert_receive {:sipper_call, _, {:session, :local, 110, _}}, 500
      else
        assert %{method: "BYE"} = packet(ctx)
      end
    end
  end

  for status <- [200, 422] do
    @tag early: true, early_hold: true, status: status, extra: [session_timer: [interval: 180]]
    test "expired leg suppresses pending application UPDATE #{status}", ctx do
      activate_timer(ctx, "uas")
      {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
      req = packet(ctx)
      Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
      wait_early(ctx, :lost, 100)
      wire(ctx, Message.response(req, ctx.status, "Final", [{"Min-SE", "250"}]))
      refute_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 80
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
      assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
    end
  end

  @tag early: true, early_hold: true, extra: [session_timer: [interval: 180]]
  test "a retired PRACK failure leaves a sibling viable", ctx do
    activate_timer(ctx, "uas")
    b = progress(ctx, "b")
    wire(ctx, Message.response(b, 200, "OK"))
    wire(ctx, reliable(ctx, "a", true) |> Message.put_first("RSeq", "2") |> Message.set_body(""))
    assert %{method: "PRACK"} = req = packet(ctx)
    Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
    wait_early(ctx, :lost, 100)
    wire(ctx, Message.response(req, 481, "Gone"))
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    wire(ctx, Message.put_first(ctx.final, "To", Message.get(ctx.inv, "To") <> ";tag=b"))
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
  end

  @tag early: true,
       early_hold: true,
       extra: [session_timer: [interval: 180], setup_timeout: 3500, ring_timeout: 260]
  test "the latest ring deadline bounds an early 422", ctx do
    ready_leg(ctx)
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    :sys.suspend(ctx.call.flow)

    try do
      wire(
        ctx,
        Message.response(ctx.inv, 180, "Ringing", [{"Contact", "<#{ctx.target}>"}])
        |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")
      )

      wire(ctx, Message.response(req, 422, "Small", [{"Min-SE", "250"}]))
      Process.sleep(330)
    after
      :sys.resume(ctx.call.flow)
    end

    assert %{method: "CANCEL"} = packet(ctx)
    assert is_reference(:sys.get_state(ctx.call.flow).cancel_timer)
  end

  @tag early: true, early_hold: true, extra: [session_timer: [interval: 180]]
  test "an invalid early grant closes admission at receipt", ctx do
    ready_leg(ctx)
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    :sys.suspend(ctx.call.flow)

    try do
      wire(ctx, Message.response(req, 200, "OK", [{"Session-Expires", "240;refresher=uac"}]))
      wire(ctx, incoming(ctx, 1, :none))
      assert %{status: 481} = packet(ctx)
    after
      :sys.resume(ctx.call.flow)
    end

    wait_early(ctx, :lost, 100)
  end

  @tag early: true, early_hold: true, extra: [session_timer: [interval: 180]]
  test "an UPDATE received after hard expiry cannot commit while the callback waits", ctx do
    activate_timer(ctx, "uac")
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)

    :sys.replace_state(ctx.call.flow, fn state ->
      put_in(state.early["a"][:session][:expires_at], System.monotonic_time(:millisecond) - 1)
    end)

    wire(ctx, Message.response(req, 200, "OK", [{"Session-Expires", "120;refresher=uac"}]))
    assert_receive {:sipper_call, _, {:change, "a", ^x, result}}, 500
    assert {:failed, _} = result
  end

  for reason <- [:late, :invalid, :remote, :refused] do
    @tag early: true, early_hold: true, reason: reason, extra: [session_timer: [interval: 180]]
    test "timer retirement #{reason} survives selection exhaustion", ctx do
      cause =
        case ctx.reason do
          :late ->
            activate_timer(ctx, "uac")

            :sys.replace_state(ctx.call.flow, fn state ->
              put_in(
                state.early["a"][:session][:expires_at],
                System.monotonic_time(:millisecond) - 1
              )
            end)

            {:failed, %{kind: :refresh_failed}}

          :invalid ->
            ready_leg(ctx)
            {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)

            wire(
              ctx,
              Message.response(packet(ctx), 200, "OK", [{"Session-Expires", "240;refresher=uac"}])
            )

            wait_early(ctx, :lost, 100)
            {:failed, %{kind: :interval_refused}}

          :remote ->
            activate_timer(ctx, "uas")
            Sipper.TestSessionClock.advance_early(ctx.call, "a", 88_000)
            wait_early(ctx, :lost, 100)
            :session_expired

          :refused ->
            activate_timer(ctx, "uac")
            Sipper.TestSessionClock.advance_early(ctx.call, "a", 60_000)
            wire(ctx, Message.response(packet(ctx), 405, "Unavailable"))
            wait_early(ctx, :lost, 100)
            {:failed, %{kind: :refresh_failed}}
        end

      wire(ctx, ctx.final)
      assert %{method: "ACK"} = packet(ctx)
      refute_receive {:sipper_call, _, {:connected, _}}, 50
      assert %{method: "BYE"} = bye = packet(ctx)
      wire(ctx, Message.response(bye, 200, "OK"))
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert_receive {:sipper_call, _, {:ended, actual, _}}, 500

      case cause do
        :session_expired -> assert actual == cause
        {:failed, %{kind: kind}} -> assert {:failed, %{kind: ^kind}} = actual
      end
    end
  end

  for status <- [200, 422] do
    @tag early_backup: status
    test "a late #{status} cannot modify the replacement attempt with the same tag", %{
      early_backup: status
    } do
      {:ok, first} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
      {:ok, second} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
      {:ok, p1} = :inet.port(first)
      {:ok, p2} = :inet.port(second)

      resolver = fn
        _, :srv ->
          {:ok,
           for(
             {port, n} <- Enum.with_index([p1, p2]),
             do: %{
               type: :srv,
               priority: n,
               weight: 1,
               port: port,
               target: "edge#{n}.example.test",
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
          [account: [aor: "sip:caller@voice.example.test", routing: :rfc3263, transport: :udp]],
          resolver
        )

      {:ok, call} =
        Sipper.call(ua, "sip:callee@voice.example.test",
          offer: "opaque",
          reliable: :supported,
          update: true,
          session_timer: [interval: 180]
        )

      attempt = fn socket, port ->
        {:ok, {@ip, src, raw}} = :gen_udp.recv(socket, 0, 1000)

        ctx = %{
          call: call,
          s: socket,
          src: src,
          inv: Message.parse!(raw),
          target: "sip:callee@127.0.0.1:#{port}"
        }

        ready_leg(ctx)
        ctx
      end

      one = attempt.(first, p1)
      {:ok, _} = Sipper.update(call, "a", offer: :none)
      old = packet(one)
      wire(one, Message.response(one.inv, 503, "Unavailable"))
      assert %{method: "ACK"} = packet(one)
      two = attempt.(second, p2)

      wire(
        one,
        Message.response(old, status, "Final", [
          {"Min-SE", "250"},
          {"Session-Expires", "120;refresher=uac"}
        ])
      )

      wire(
        two,
        incoming(two, 1, :none)
        |> Map.put(:method, "OPTIONS")
        |> Message.put_first("CSeq", "1 OPTIONS")
      )

      assert %{status: 200} = packet(two)
      {:ok, _} = Sipper.update(call, "a", offer: :none)
      assert Message.get(packet(two), "Session-Expires") == "180"
    end
  end

  @spec ready_leg(map()) :: :ok
  defp ready_leg(ctx) do
    prack = progress(ctx, "a")
    wire(ctx, Message.response(prack, 200, "OK"))
    wait_pracks(ctx, 100)
  end

  @tag early: true, advanced: true
  test "reliable progress advances the refreshed target generation only on changes", ctx do
    prack = progress(ctx, "a")
    wire(ctx, Message.response(prack, 200, "OK"))
    wait_pracks(ctx, 100)
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    changed = String.replace(ctx.target, "callee", "changed")
    wire(ctx, Message.response(packet(ctx), 200, "OK", [{"Contact", "<#{changed}>"}]))
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500

    for seq <- ["2", "3"] do
      ringing =
        Message.response(ctx.inv, 180, "Ringing", [
          {"Contact", "<#{ctx.target}>"},
          {"Require", "100rel"},
          {"RSeq", seq}
        ])
        |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")

      wire(ctx, ringing)
      assert %{method: "PRACK", request_uri: target} = req = packet(ctx)
      assert target == ctx.target
      wire(ctx, Message.response(req, 200, "OK"))
      wait_pracks(ctx, 100)
    end

    assert_receive {:sipper_call, _, {:target_changed, "a", 2}}, 500
    wire(ctx, ctx.final)
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    assert :sys.get_state(ctx.call.flow).target_generation == 2
    refute_received {:sipper_call, _, {:target_changed, _, _}}
  end

  for where <- [:ringing, :reliable] do
    @tag early: true, generation: where
    test "an omitted Allow preserves the #{where} advertisement", ctx do
      ringing =
        Message.response(ctx.inv, 180, "Ringing", [{"Contact", "<#{ctx.target}>"}])
        |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=a")

      if ctx.generation == :ringing do
        wire(ctx, Message.add(ringing, "Allow", "UPDATE"))

        wire(
          ctx,
          %{ringing | status: 183}
          |> Message.add("Require", "100rel")
          |> Message.add("RSeq", "1")
          |> Message.set_body("answer", "application/sdp")
        )
      else
        prack = progress(ctx, "a")
        wire(ctx, Message.response(prack, 200, "OK"))
        wire(ctx, ringing |> Message.add("Require", "100rel") |> Message.add("RSeq", "2"))
      end

      assert %{method: "PRACK"} = prack = packet(ctx)
      wire(ctx, Message.response(prack, 200, "OK"))
      wait_pracks(ctx, 100)
      assert {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
      assert %{method: "UPDATE"} = packet(ctx)
    end
  end

  @tag early: true, generation: :private
  test "a private final leaves an early sibling eligible through M", ctx do
    for leg <- ["a", "b"] do
      prack = progress(ctx, leg)
      wire(ctx, Message.response(prack, 200, "OK"))
    end

    wait_pracks(ctx, 100)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
    fail_update(ctx, packet(ctx), 481)
    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
    wire(ctx, ctx.final)
    assert %{method: "ACK"} = packet(ctx)
    assert %{method: "BYE"} = bye = packet(ctx)
    wire(ctx, Message.response(bye, 200, "OK"))
    assert {:ok, _} = Sipper.update(ctx.call, "b", offer: :none)
    assert %{method: "UPDATE"} = packet(ctx)
  end

  @tag early: true, early_in: true
  test "an early offer waits for the PRACK final but a bodyless request refreshes immediately",
       ctx do
    prack = progress(ctx, "a")
    wire(ctx, incoming(ctx, 1, "conflict"))
    assert %{status: 491} = packet(ctx)
    refresh(ctx, 2)
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    wire(ctx, Message.response(prack, 200, "OK"))
    wait_pracks(ctx, 100)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    assert req.request_uri == String.replace(ctx.target, "callee", "changed2")
    wire(ctx, Message.response(req, 200, "OK"))
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    wire(ctx, incoming(ctx, 3, "peer"))
    assert_receive {:sipper_call, _, {:offer, "a", y, :update_response, {@mime, "peer"}, _}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.update(ctx.call, "a", offer: :none)
    assert {:ok, :answered} = Sipper.answer(ctx.call, y, {@mime, @bytes})
    assert %{status: 200, body: @bytes} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "a", ^y, :committed}}, 500
    wire(ctx, ctx.final)
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    assert :sys.get_state(ctx.call.flow).committed == {@mime, @bytes}
  end

  @tag early: true, early_in: true
  test "forked inbound UPDATE decisions stay independent until selection", ctx do
    for leg <- ["a", "b"] do
      prack = progress(ctx, leg, false)
      wire(ctx, Message.response(prack, 200, "OK"))
    end

    wait_pracks(ctx, 100)
    wire(ctx, incoming(ctx, 1, "peer"))
    assert_receive {:sipper_call, _, {:offer, "a", x, :update_response, _, _}}, 500

    b =
      Message.put_first(incoming(ctx, 2, "other"), "From", Message.get(ctx.inv, "To") <> ";tag=b")

    wire(ctx, b)
    assert_receive {:sipper_call, _, {:offer, "b", y, :update_response, _, _}}, 500
    :ok = Sipper.reject(ctx.call, y, :unacceptable)
    assert %{status: 488} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "b", ^y, {:failed, %{status: 488}}}}, 500
    wire(ctx, ctx.final)
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    assert {:ok, :answered} = Sipper.answer(ctx.call, x, "answer")
    assert %{status: 200, body: "answer"} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    assert :sys.get_state(ctx.call.flow).committed == {"application/sdp", "answer"}
  end

  @tag early: true, early_in: true
  test "a lost early leg cannot accept a refresh while a sibling is pending", ctx do
    prack = progress(ctx, "a")
    wire(ctx, Message.response(prack, 200, "OK"))
    wait_pracks(ctx, 100)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: :none)
    fail_update(ctx, packet(ctx), 481)
    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 481} = packet(ctx)
  end

  @tag :early
  test "only a completed reliable exchange with UPDATE permission opens the early leg", ctx do
    assert {:error, %Error{kind: :update_disallowed}} = Sipper.update(ctx.call, "a", offer: :none)
    a = progress(ctx, "a")
    assert {:error, %Error{kind: :busy}} = Sipper.update(ctx.call, "a", offer: "change")
    wire(ctx, Message.response(a, 200, "OK"))
    wait_pracks(ctx, 100)
    b = progress(ctx, "b", false)
    wire(ctx, Message.response(b, 200, "OK"))
    wait_pracks(ctx, 100)
    assert {:error, %Error{kind: :update_disallowed}} = Sipper.update(ctx.call, "b", offer: :none)
    {:ok, x} = Sipper.update(ctx.call, "a", offer: {@mime, @bytes})
    assert %{method: "UPDATE", body: @bytes} = update = packet(ctx)
    assert Message.cseq(update) == {3, "UPDATE"}
    assert {:error, %Error{kind: :busy}} = Sipper.update(ctx.call, "a", offer: :none)
    changed = String.replace(ctx.target, "callee", "changed")

    wire(
      ctx,
      Message.response(update, 200, "OK", [{"Contact", "<#{changed}>"}])
      |> Message.set_body("accepted", "application/sdp")
    )

    assert_receive {:sipper_call, _, {:answer, "a", ^x, :final, {"application/sdp", "accepted"}}},
                   500

    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    {:ok, y} = Sipper.update(ctx.call, "a", offer: :none)
    assert %{method: "UPDATE", request_uri: ^changed} = refresh = packet(ctx)
    assert Message.cseq(refresh) == {4, "UPDATE"}
    wire(ctx, Message.response(refresh, 488, "Refused"))
    assert_receive {:sipper_call, _, {:change, "a", ^y, {:failed, %Error{status: 488}}}}, 500
    wire(ctx, Message.put_first(ctx.final, "Contact", "<#{changed}>"))
    assert %{method: "ACK"} = packet(ctx)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    assert :sys.get_state(ctx.call.flow).committed == {@mime, @bytes}
    :ok = Sipper.hangup(ctx.call)
    assert %{method: "BYE", request_uri: ^changed} = bye = packet(ctx)
    assert Message.cseq(bye) == {5, "BYE"}
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  for outcome <- [408, 481, :timeout, :missing, 491, :late] do
    @tag early: true, outcome: outcome
    test "early UPDATE #{outcome} leaves the sibling independent", ctx do
      for leg <- ["a", "b"] do
        prack = progress(ctx, leg)
        wire(ctx, Message.response(prack, 200, "OK"))
      end

      wait_pracks(ctx, 100)
      {:ok, x} = Sipper.update(ctx.call, "a", offer: "new")
      req = packet(ctx)
      assert Message.cseq(req) == {3, "UPDATE"}

      if ctx.outcome != :late do
        fail_update(ctx, req, ctx.outcome)
        assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
      end

      {:ok, y} = Sipper.update(ctx.call, "b", offer: :none)
      b = packet(ctx)
      assert Message.to_tag(b) == "b"
      assert Message.cseq(b) == {3, "UPDATE"}
      wire(ctx, Message.response(b, 200, "OK"))
      assert_receive {:sipper_call, _, {:change, "b", ^y, :committed}}, 500

      if ctx.outcome not in [:late, 491] do
        wire(ctx, ctx.final)
        assert %{method: "ACK"} = packet(ctx)
        assert %{method: "BYE"} = bye = packet(ctx)
        assert Message.cseq(bye) == {4, "BYE"}
        wire(ctx, Message.response(bye, 200, "OK"))
      end

      wire(ctx, Message.put_first(ctx.final, "To", Message.get(ctx.inv, "To") <> ";tag=b"))
      assert %{method: "ACK"} = packet(ctx)
      assert_receive {:sipper_call, _, {:connected, "b"}}, 500

      if ctx.outcome == :late do
        fail_update(ctx, req, 481)
        assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, _}}}, 500
      end

      assert :sys.get_state(ctx.call.flow).committed == {"application/sdp", "initial"}
      :ok = Sipper.hangup(ctx.call)
      assert %{method: "BYE"} = bye = packet(ctx)
      assert Message.to_tag(bye) == "b"
      assert Message.cseq(bye) == {4, "BYE"}
      wire(ctx, Message.response(bye, 200, "OK"))
    end
  end

  @spec fail_update(map(), Message.t(), :timeout | :missing | integer()) :: term()
  defp fail_update(ctx, req, :timeout),
    do:
      send(:sys.get_state(ctx.ua).endpoint, {:timer, {Message.top_via_branch(req), "UPDATE"}, :f})

  defp fail_update(ctx, req, :missing), do: wire(ctx, Message.response(req, 200, "OK"))
  defp fail_update(ctx, req, status), do: wire(ctx, Message.response(req, status, "Failure"))

  @spec progress(map(), binary(), boolean()) :: Message.t()
  defp progress(ctx, leg, allowed \\ true) do
    provisional = reliable(ctx, leg, allowed)
    wire(ctx, provisional)
    assert %{method: "PRACK"} = prack = packet(ctx)
    assert_receive {:sipper_call, _, {:answer, ^leg, _, :reliable, _}}, 500
    prack
  end

  @spec reliable(map(), binary(), boolean()) :: Message.t()
  defp reliable(ctx, leg, allowed) do
    allow = if allowed, do: "INVITE, UPDATE", else: "INVITE"

    Message.response(ctx.inv, 183, "Progress", [
      {"Contact", "<#{ctx.target}>"},
      {"Require", "100rel"},
      {"RSeq", "1"},
      {"Allow", allow}
    ])
    |> Message.put_first("To", Message.get(ctx.inv, "To") <> ";tag=" <> leg)
    |> Message.set_body("answer", "application/sdp")
  end

  @spec wait_pracks(map(), non_neg_integer()) :: :ok
  defp wait_pracks(ctx, left) do
    if Enum.any?(:sys.get_state(ctx.call.flow).pending, fn {_, op} -> op.kind == :prack end) do
      assert left > 0
      Process.sleep(5)
      wait_pracks(ctx, left - 1)
    else
      :ok
    end
  end

  @tag :disabled
  test "UPDATE is opt-in even if the peer advertises it", ctx do
    refute Enum.any?(Message.get_all(ctx.inv, "Allow"), &String.contains?(&1, "UPDATE"))

    assert {:error, %Error{kind: :update_disallowed}} =
             Sipper.update(ctx.ua, ctx.call, "a", offer: :none)
  end

  for allow <- [[], ["XUPDATE, update"], ["UPDATE2"]] do
    @tag allow: allow
    test "requires an exact UPDATE method token in #{inspect(allow)}", ctx do
      assert {:error, %Error{kind: :update_disallowed}} =
               Sipper.update(ctx.ua, ctx.call, "a", offer: :none)
    end
  end

  test "require an exact leg and one valid offer option", ctx do
    for leg <- [nil, "b"] do
      assert {:error, %Error{kind: :update_disallowed}} =
               Sipper.update(ctx.ua, ctx.call, leg, offer: :none)
    end

    for opts <- [[], [offer: ""], [offer: :none, offer: "x"], [other: "x"], [offer: {"bad", "x"}]] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.update(ctx.call, "a", opts)
    end

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 80)
  end

  test "offer UPDATE preserves opaque bytes, consumes CSeq and commits after the answer",
       %{call: call} = ctx do
    assert {:ok, x} = Sipper.update(call, "a", offer: {@mime, @bytes})
    assert %{method: "UPDATE", body: @bytes} = req = packet(ctx)
    assert Message.get(req, "Content-Type") == @mime
    assert Message.get(req, "Contact") == Message.get(ctx.inv, "Contact")
    assert Message.cseq(req) == {2, "UPDATE"}
    assert {:error, %Error{kind: :busy}} = Sipper.reoffer(call, "blocked")
    wire(ctx, Message.response(req, 100, "Trying"))
    wire(ctx, Message.response(req, 200, "OK") |> Message.set_body(@bytes, @mime))
    assert_receive {:sipper_call, ^call, {:answer, "a", ^x, :final, {@mime, @bytes}}}, 500
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
    assert {:ok, y} = Sipper.update(ctx.ua, call, "a", offer: :none)
    assert %{method: "UPDATE", body: ""} = refresh = packet(ctx)
    assert Message.cseq(refresh) == {3, "UPDATE"}
    assert Message.get(refresh, "Contact") == Message.get(ctx.inv, "Contact")
    wire(ctx, Message.response(refresh, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:change, "a", ^y, :committed}}, 500
    refute_received {:sipper_call, ^call, {:answer, _, ^y, _, _}}
    :ok = Sipper.hangup(call)
    assert %{method: "BYE"} = bye = packet(ctx)
    assert Message.cseq(bye) == {4, "BYE"}
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  test "a refusal cannot replace the target or consume another exchange", %{call: call} = ctx do
    {:ok, x} = Sipper.update(call, "a", offer: "new")
    req = packet(ctx)
    wire(ctx, Message.response(req, 488, "Rejected", [{"Contact", "<sip:wrong@127.0.0.1:1>"}]))

    assert_receive {:sipper_call, ^call,
                    {:change, "a", ^x, {:failed, %Error{kind: :change_rejected, status: 488}}}},
                   500

    assert :sys.get_state(call.flow).committed == {"application/sdp", "initial"}
    {:ok, y} = Sipper.update(call, "a", offer: :none)
    refresh = packet(ctx)
    assert refresh.request_uri == ctx.target
    assert Message.cseq(refresh) == {3, "UPDATE"}
    wire(ctx, Message.response(refresh, 491, "Pending"))
    assert_receive {:sipper_call, ^call, {:change, "a", ^y, {:failed, %Error{kind: :glare}}}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.update(call, "a", offer: :none)
  end

  test "an unanswered accepted change ends on the refreshed target", %{call: call} = ctx do
    {:ok, x} = Sipper.update(call, "a", offer: "new")
    req = packet(ctx)
    target = String.replace(ctx.target, "callee", "changed")
    wire(ctx, Message.response(req, 200, "OK", [{"Contact", "<#{target}>"}]))

    assert_receive {:sipper_call, ^call,
                    {:change, "a", ^x, {:failed, %Error{kind: :missing_answer}}}},
                   500

    assert %{method: "BYE", request_uri: ^target} = bye = packet(ctx)
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  test "a different leg cannot resolve an UPDATE and a 481 ends the dialog",
       %{call: call} = ctx do
    {:ok, x} = Sipper.update(call, "a", offer: :none)
    req = packet(ctx)

    wire(
      ctx,
      Message.response(req, 200, "OK") |> Message.put_first("To", "<#{ctx.target}>;tag=b")
    )

    refute_receive {:sipper_call, ^call, {:change, _, ^x, _}}, 80
    wire(ctx, Message.response(req, 481, "Gone"))
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, {:failed, %Error{status: 481}}}}, 500
    assert_receive {:sipper_call, ^call, {:ended, {:failed, %Error{status: 481}}, _}}, 500
  end

  @tag disabled: true, inbound: true
  test "OPTIONS advertises only the enabled methods and untagged UPDATE lacks a dialog", ctx do
    req = incoming(ctx, 1, :none) |> Message.put_first("CSeq", "1 OPTIONS")
    wire(ctx, %{req | method: "OPTIONS"})
    assert %{status: 200} = allowed = packet(ctx)
    refute Message.get(allowed, "Allow") =~ "UPDATE"
    untagged = incoming(ctx, 2, :none) |> Message.put_first("To", "<sip:caller@127.0.0.1>")
    wire(ctx, untagged)
    assert %{status: 481} = packet(ctx)
  end

  @tag disabled: true, inbound: true
  test "disabled dialog replies 405 and excludes UPDATE from Allow", ctx do
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 405} = response = packet(ctx)
    assert Message.get(response, "Allow") == Message.get(ctx.inv, "Allow")
  end

  @tag :inbound
  test "bodyless UPDATE refreshes target without changing media and replays success", ctx do
    req = incoming(ctx, 1, :none)
    wire(ctx, req)
    assert %{status: 200, body: ""} = accepted = packet(ctx)
    assert Message.get(accepted, "Contact") == Message.get(ctx.inv, "Contact")
    wire(ctx, req)
    assert ^accepted = packet(ctx)
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    refute_received {:sipper_call, _, {:offer, _, _, _, _, _}}
    :ok = Sipper.hangup(ctx.call)
    bye = packet(ctx)
    assert bye.request_uri == String.replace(ctx.target, "callee", "changed1")
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  @tag :inbound
  test "incoming offers serialize, preserve bytes and release the lock on the final",
       %{call: call} = ctx do
    wire(ctx, incoming(ctx, 1, @bytes))

    assert_receive {:sipper_call, ^call,
                    {:offer, "a", x, :update_response, {@mime, @bytes}, deadline}},
                   500

    assert deadline > System.monotonic_time(:millisecond)
    assert {:error, %Error{kind: :busy}} = Sipper.update(call, "a", offer: :none)
    wire(ctx, incoming(ctx, 2, :none))
    assert %{status: 500} = conflict = packet(ctx)
    assert [retry] = Message.get_all(conflict, "Retry-After")
    assert String.to_integer(retry) in 0..10
    assert {:ok, :answered} = Sipper.answer(call, x, {@mime, @bytes})
    assert %{status: 200, body: @bytes} = answer = packet(ctx)
    assert Message.get(answer, "Content-Type") == @mime
    assert Message.get(answer, "Contact") == Message.get(ctx.inv, "Contact")
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
    wire(ctx, incoming(ctx, 3, "second"))
    assert_receive {:sipper_call, ^call, {:offer, "a", y, :update_response, _, _}}, 500
    :ok = Sipper.reject(call, y, :unacceptable)
    assert %{status: 488} = packet(ctx)

    assert_receive {:sipper_call, ^call,
                    {:change, "a", ^y, {:failed, %Error{stage: :update, status: 488}}}},
                   500

    assert :sys.get_state(call.flow).committed == {@mime, @bytes}
    :ok = Sipper.hangup(call)
    bye = packet(ctx)
    assert bye.request_uri == String.replace(ctx.target, "callee", "changed1")
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  @tag inbound: true, timeout_ms: 150
  test "a suspended responder cannot extend UPDATE beyond 504", ctx do
    wire(ctx, incoming(ctx, 1, "new"))
    assert_receive {:sipper_call, _, {:offer, _, x, :update_response, _, _}}, 500
    :sys.suspend(ctx.call.flow)

    try do
      assert %{status: 504} = packet(ctx)
    after
      :sys.resume(ctx.call.flow)
    end

    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, %Error{status: 504}}}}, 500
    assert {:error, %Error{kind: :expired_exchange}} = Sipper.answer(ctx.call, x, "late")
  end

  @tag :inbound
  test "crossing a bodyless client UPDATE gets 491 and no Retry-After", ctx do
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    wire(ctx, incoming(ctx, 1, :none))
    assert %{status: 491} = conflict = packet(ctx)
    assert Message.get_all(conflict, "Retry-After") == []
    wire(ctx, Message.response(req, 200, "OK"))
    wire(ctx, incoming(ctx, 2, :none))
    assert %{status: 200} = packet(ctx)
  end

  @tag :inbound
  test "only an offered UPDATE collides with an outgoing re-INVITE", ctx do
    {:ok, _} = Sipper.reoffer(ctx.call, "outgoing")
    inv = packet(ctx)
    wire(ctx, incoming(ctx, 1, "crossed"))
    assert %{status: 491} = packet(ctx)
    wire(ctx, incoming(ctx, 2, :none))
    assert %{status: 200} = packet(ctx)
    wire(ctx, Message.response(inv, 488, "Refused"))
    assert %{method: "ACK"} = packet(ctx)
    :ok = Sipper.hangup(ctx.call)
    bye = packet(ctx)
    assert bye.request_uri == String.replace(ctx.target, "callee", "changed2")
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  @tag :inbound
  test "an UPDATE awaiting its decision excludes a peer re-INVITE", ctx do
    wire(ctx, incoming(ctx, 1, "first"))
    assert_receive {:sipper_call, _, {:offer, _, x, :update_response, _, _}}, 500
    req = incoming(ctx, 2, "second") |> Message.put_first("CSeq", "2 INVITE")
    wire(ctx, %{req | method: "INVITE"})
    assert %{status: 100} = packet(ctx)
    assert %{status: 500} = failure = packet(ctx)
    assert [_] = Message.get_all(failure, "Retry-After")
    :ok = Sipper.reject(ctx.call, x, :unacceptable)
    assert %{status: 488} = packet(ctx)
  end

  for failure <- [408, 481, :timeout] do
    @tag fix_update: true, failure: failure
    test "UPDATE #{failure} removes the dialog independently of INVITE replay",
         %{call: call} = ctx do
      {:ok, x} = Sipper.update(call, "a", offer: :none)
      req = packet(ctx)
      ep = :sys.get_state(ctx.ua).endpoint

      if ctx.failure == :timeout do
        send(ep, {:timer, {Message.top_via_branch(req), "UPDATE"}, :f})
      else
        wire(ctx, Message.response(req, ctx.failure, "Gone"))
      end

      assert_receive {:sipper_call, ^call, {:change, "a", ^x, {:failed, _}}}, 500
      assert_receive {:sipper_call, ^call, {:ended, _, cleanup}}, 500
      bye = incoming(ctx, 1, :none) |> Message.put_first("CSeq", "1 BYE")
      wire(ctx, %{bye | method: "BYE"})
      assert %{status: 481} = packet(ctx)
      assert cleanup != :no_request
      assert %{} == :sys.get_state(ep).managed_dialogs
      assert %{} == :sys.get_state(ep).dialogs
    end
  end

  @tag :fix_update
  test "a bodyless UPDATE blocks even an offerless re-INVITE", ctx do
    {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    req = packet(ctx)
    crossed = incoming(ctx, 1, :none) |> Message.put_first("CSeq", "1 INVITE")
    wire(ctx, %{crossed | method: "INVITE"})
    assert %{status: 100} = packet(ctx)
    assert %{status: 491} = packet(ctx)
    wire(ctx, Message.response(req, 200, "OK"))
  end

  @tag :fix_update
  test "a queued UPDATE loses to an already received re-INVITE", ctx do
    :sys.suspend(ctx.call.flow)

    cmd =
      :gen_server.send_request(ctx.call.flow, {:command, ctx.call, {:update, "a", [offer: "x"]}})

    try do
      crossed = incoming(ctx, 1, "peer") |> Message.put_first("CSeq", "1 INVITE")
      wire(ctx, %{crossed | method: "INVITE"})
      assert %{status: 100} = packet(ctx)
      _ = :sys.get_state(:sys.get_state(ctx.ua).endpoint)
    after
      :sys.resume(ctx.call.flow)
    end

    assert {:reply, {:error, %Error{kind: :busy}}} = :gen_server.receive_response(cmd, 1000)
    assert_receive {:sipper_call, _, {:offer, "a", x, :invite_response, _, _}}, 500
    :ok = Sipper.reject(ctx.call, x, :unacceptable)
    assert %{status: 488} = packet(ctx)
  end

  @tag :fix_update
  test "a queued UPDATE cannot write after owner termination", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    :sys.suspend(ep)

    cmd =
      :gen_server.send_request(
        ctx.call.flow,
        {:command, ctx.call, {:update, "a", [offer: :none]}}
      )

    try do
      Process.sleep(40)
      assert {:messages, [_ | _]} = Process.info(ep, :messages)
      :ok = Sipper.hangup(ctx.call)
      assert_receive {:sipper_call, _, {:ending, :local}}, 500
    after
      :sys.resume(ep)
    end

    assert {:reply, {:error, _}} = :gen_server.receive_response(cmd, 1000)
    assert %{method: "BYE"} = bye = packet(ctx)
    assert Message.cseq(bye) == {2, "BYE"}
    wire(ctx, Message.response(bye, 200, "OK"))
  end

  for {header, value, accept} <- [
        {"Content-Type", "application/x-unhandled", "Accept"},
        {"Content-Encoding", "x-unhandled", "Accept-Encoding"}
      ] do
    @tag required_content: {header, value, accept}, confirmed_fix: true
    test "unsupported required #{header} gets 415 without a target change", ctx do
      {name, value, accept} = ctx.required_content

      req =
        incoming(ctx, 1, "opaque")
        |> Message.put_first(name, value)
        |> Message.add("Content-Disposition", "session;handling=required")

      wire(ctx, req)
      assert %{status: 415} = failure = packet(ctx)
      assert [allowed] = Message.get_all(failure, accept)
      assert allowed in ["application/sdp", "identity"]
      refute_received {:sipper_call, _, {:offer, _, _, _, _, _}}
      :ok = Sipper.hangup(ctx.call)
      assert packet(ctx).request_uri == ctx.target
    end
  end

  @tag :confirmed_fix
  test "an unsupported optional body can be ignored without decoding it", ctx do
    req =
      incoming(ctx, 1, "opaque")
      |> Message.add("Content-Encoding", "x-optional")
      |> Message.add("Content-Disposition", "session;handling=optional")

    wire(ctx, req)
    assert %{status: 200, body: ""} = packet(ctx)
    refute_received {:sipper_call, _, {:offer, _, _, _, _, _}}
  end

  @tag :confirmed_fix
  test "an older incoming change cannot restore the first Contact", ctx do
    req = incoming(ctx, 1, "offer") |> Message.put_first("CSeq", "1 INVITE")
    wire(ctx, %{req | method: "INVITE"})
    assert %{status: 100} = packet(ctx)
    assert_receive {:sipper_call, _, {:offer, "a", x, :invite_response, _, _}}, 500
    refresh(ctx, 2)
    assert {:ok, :answered} = Sipper.answer(ctx.call, x, "answer")
    assert %{status: 200} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    :ok = Sipper.hangup(ctx.call)
    assert packet(ctx).request_uri == String.replace(ctx.target, "callee", "changed2")
  end

  @tag :confirmed_fix
  test "a re-INVITE response without Contact uses the latest target for ACK and BYE", ctx do
    {:ok, x} = Sipper.reoffer(ctx.call, "outgoing")
    inv = packet(ctx)
    refresh(ctx, 1)
    wire(ctx, Message.response(inv, 200, "OK") |> Message.set_body("answer", "application/sdp"))
    target = String.replace(ctx.target, "callee", "changed1")
    assert %{method: "ACK", request_uri: ^target} = packet(ctx)
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    :ok = Sipper.hangup(ctx.call)
    assert packet(ctx).request_uri == target
  end

  for action <- [:hangup, :update] do
    @tag action: action, confirmed_fix: true
    test "a queued #{action} honors an already accepted bodyless UPDATE", ctx do
      :sys.suspend(ctx.call.flow)

      cmd =
        try do
          cmd =
            case ctx.action do
              :hangup ->
                :ok = Sipper.hangup(ctx.call)

              :update ->
                :gen_server.send_request(
                  ctx.call.flow,
                  {:command, ctx.call, {:update, "a", [offer: :none]}}
                )
            end

          refresh(ctx, 1)
          cmd
        after
          :sys.resume(ctx.call.flow)
        end

      if ctx.action == :update,
        do: assert({:reply, {:ok, _}} = :gen_server.receive_response(cmd, 1000))

      req = packet(ctx)
      assert req.request_uri == String.replace(ctx.target, "callee", "changed1")
      wire(ctx, Message.response(req, 200, "OK"))
    end
  end

  @tag :confirmed_fix
  test "a failed bodyless 200 write releases the transaction and preserves target", ctx do
    req = incoming(ctx, 1, :none)
    wire(ctx, Message.put_first(req, "Via", Message.get(req, "Via") <> ";maddr=224.0.0.1"))
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    ep = :sys.get_state(ctx.ua).endpoint
    assert :sys.get_state(ep).servers == %{}

    assert_receive {:sipper_call, _,
                    {:change, "a", _, {:failed, %Error{stage: :update, kind: :transport}}}},
                   500

    :ok = Sipper.hangup(ctx.call)
    assert packet(ctx).request_uri == ctx.target
  end

  @spec refresh(map(), pos_integer()) :: :ok
  defp refresh(ctx, n) do
    wire(ctx, incoming(ctx, n, :none))
    assert %{status: 200} = packet(ctx)
    :ok
  end

  @tag dns_change: :cross, hold2: true
  test "a peer BYE retires a stalled local BYE without replacing the retained ACK route", ctx do
    {:ok, second} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(second)
    old = "sip:a@first.example.test:#{elem(:inet.port(ctx.s), 1)}"
    target = "sip:b@127.0.0.1:#{p}"
    {:ok, _} = Sipper.reoffer(ctx.call, "outgoing")
    inv = packet(ctx)
    remote_target(ctx, 1, old)
    :ok = Sipper.hangup(ctx.call)
    assert_receive {:waiting, worker}, 500
    remote_target(ctx, 2, target)
    request = incoming(ctx, 3, :none) |> Message.put_first("CSeq", "3 BYE")
    wire(ctx, %{request | method: "BYE"})
    assert %{status: 200} = packet(ctx)
    send(worker, :release)
    final = Message.response(inv, 200, "OK") |> Message.set_body("answer", "application/sdp")
    wire(ctx, final)
    assert %{method: "ACK", request_uri: ^target} = ack = packet(%{ctx | s: second})
    wire(ctx, final)
    assert ^ack = packet(%{ctx | s: second})
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    assert_receive {:sipper_call, _, {:ended, :local, :remote_bye}}, 500
  end

  for ordering <- [:after_bye, :pending_ack, :without_contact] do
    @tag dns_change: ordering, after_bye: true
    test "a re-INVITE ACK #{ordering} retains its route without reopening the dialog", ctx do
      {:ok, second} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
      {:ok, p} = :inet.port(second)
      old = "sip:a@first.example.test:#{elem(:inet.port(ctx.s), 1)}"
      target = "sip:b@127.0.0.1:#{p}"
      {:ok, _} = Sipper.reoffer(ctx.call, "outgoing")
      inv = packet(ctx)

      contact =
        case ctx.dns_change do
          :pending_ack -> [{"Contact", "<#{old}>"}]
          :after_bye -> [{"Contact", "<#{target}>"}]
          :without_contact -> []
        end

      final =
        Message.response(inv, 200, "OK", contact) |> Message.set_body("answer", "application/sdp")

      worker =
        if ctx.dns_change == :pending_ack do
          wire(ctx, final)
          assert_receive {:waiting, pid}, 500
          pid
        end

      remote_target(ctx, 1, target)
      :ok = Sipper.hangup(ctx.call)
      other = %{ctx | s: second}
      assert %{method: "BYE", request_uri: ^target} = bye = packet(other)
      wire(other, Message.response(bye, 200, "OK"))
      assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500
      if worker, do: send(worker, :release), else: wire(ctx, final)
      assert %{method: "ACK", request_uri: ^target} = ack = packet(other)
      wire(ctx, final)
      assert ^ack = packet(other)
      wire(ctx, incoming(ctx, 2, :none))
      assert %{status: 481} = packet(ctx)
      ep = :sys.get_state(ctx.ua).endpoint
      assert :sys.get_state(ep).dialogs == %{}
      assert :sys.get_state(ep).managed_dialogs == %{}
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert :ok = Sipper.close(ctx.ua, 1000)
    end
  end

  for operation <- [:update, :reinvite, :ack] do
    @tag dns_change: operation,
         grant_race: true,
         extra: [session_timer: [interval: 180, min_se: 100]]
    test "timer history survives delayed #{operation} resolution",
         %{dns_change: operation} = ctx do
      {:ok, second} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
      {:ok, p} = :inet.port(second)
      old = "sip:a@first.example.test:#{elem(:inet.port(ctx.s), 1)}"
      target = "sip:b@new.example.test:#{p}"
      unless operation == :ack, do: remote_target(ctx, 1, old)
      command = begin_pending(ctx, operation, old)
      assert_receive {:waiting, worker}, 500

      refresh =
        incoming(ctx, 2, :none)
        |> Message.put_first("Contact", "<#{target}>")
        |> Message.add("Supported", "timer")
        |> Message.add("Session-Expires", "250;refresher=uac")
        |> Message.add("Min-SE", "210")

      wire(ctx, refresh)
      assert %{status: 200} = packet(ctx)
      send(worker, :release)
      assert_receive :resolved_new, 800
      req = packet(%{ctx | s: second})
      assert_receive {:sipper_call, _, {:session, :remote, 250, _}}, 500

      if operation == :ack do
        assert req.method == "ACK"
        {x, _} = command
        assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
        assert %{role: :remote, interval: 250} = :sys.get_state(ctx.call.flow).session
        refute_received {:sipper_call, _, {:session, :disabled}}
      else
        assert Message.get(req, "Min-SE") == "210"
        assert Message.get(req, "Session-Expires") == "250;refresher=uas"

        final =
          Message.response(req, 200, "OK", [
            {"Contact", "<#{target}>"},
            {"Session-Expires", "250;refresher=uas"}
          ])

        final =
          if operation == :reinvite,
            do: Message.set_body(final, "answer", "application/sdp"),
            else: final

        wire(ctx, final)
        assert_receive {:sipper_call, _, {:change, "a", _, :committed}}, 1000
      end
    end
  end

  for operation <- [:update, :reinvite, :bye, :ack, :contact_ack] do
    @tag dns_change: operation
    test "a refresh replaces the lookup for #{operation} already in flight",
         %{dns_change: operation} = ctx do
      {:ok, second} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
      {:ok, p} = :inet.port(second)
      old = "sip:a@first.example.test:#{elem(:inet.port(ctx.s), 1)}"
      target = "sip:b@new.example.test:#{p}"
      unless operation in [:ack, :contact_ack], do: remote_target(ctx, 1, old)
      command = begin_pending(ctx, operation, old)
      assert_receive {:waiting, worker}, 500
      remote_target(ctx, 2, target)
      send(worker, :release)
      assert_receive :resolved_new, 800
      req = packet(%{ctx | s: second})
      assert req.request_uri == target
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
      finish_pending(ctx, operation, command, req, second, target)
    end
  end

  @spec remote_target(map(), pos_integer(), binary()) :: :ok
  defp remote_target(ctx, n, target) do
    wire(ctx, Message.put_first(incoming(ctx, n, :none), "Contact", "<#{target}>"))
    assert %{status: 200} = packet(ctx)
    :ok
  end

  @spec begin_pending(map(), atom(), binary()) :: term()
  defp begin_pending(ctx, :bye, _), do: Sipper.hangup(ctx.call)

  defp begin_pending(ctx, op, _) when op in [:update, :reinvite] do
    action = if op == :update, do: {:update, "a", [offer: :none]}, else: {:reoffer, "local"}
    :gen_server.send_request(ctx.call.flow, {:command, ctx.call, action})
  end

  defp begin_pending(ctx, op, old) do
    {:ok, x} = Sipper.reoffer(ctx.call, "local")
    req = packet(ctx)
    headers = if op == :ack, do: [], else: [{"Contact", "<#{old}>"}]
    if op == :ack, do: remote_target(ctx, 1, old)

    final =
      Message.response(req, 200, "OK", headers) |> Message.set_body("answer", "application/sdp")

    wire(ctx, final)
    {x, final}
  end

  @spec finish_pending(map(), atom(), term(), Message.t(), port(), binary()) :: term()
  defp finish_pending(ctx, op, {x, final}, req, second, target) when op in [:ack, :contact_ack] do
    assert req.method == "ACK"
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    wire(ctx, final)
    assert ^req = packet(%{ctx | s: second})
    :ok = Sipper.hangup(ctx.call)
    assert %{method: "BYE", request_uri: ^target} = bye = packet(%{ctx | s: second})
    wire(%{ctx | s: second}, Message.response(bye, 200, "OK"))
  end

  defp finish_pending(ctx, op, command, req, second, _) do
    if op != :bye, do: assert({:reply, {:ok, _}} = :gen_server.receive_response(command, 1000))

    wire(
      %{ctx | s: second},
      Message.response(req, 200, "OK") |> Message.set_body("answer", "application/sdp")
    )
  end

  @spec incoming(map(), pos_integer(), :none | binary()) :: Message.t()
  defp incoming(ctx, n, body) do
    target = String.replace(ctx.target, "callee", "changed#{n}")

    req =
      Message.request("UPDATE", "sip:caller@127.0.0.1:#{ctx.src}")
      |> Message.add(
        "Via",
        "SIP/2.0/UDP 127.0.0.1:#{elem(:inet.port(ctx.s), 1)};branch=z9hG4bKpeer#{n};rport"
      )
      |> Message.add("To", Message.get(ctx.inv, "From"))
      |> Message.add("From", Message.get(ctx.inv, "To") <> ";tag=a")
      |> Message.add("Call-ID", Message.call_id(ctx.inv))
      |> Message.add("CSeq", "#{n} UPDATE")
      |> Message.add("Contact", "<#{target}>")
      |> Message.add("Max-Forwards", "70")

    if body == :none, do: req, else: Message.set_body(req, body, @mime)
  end

  @spec packet(map()) :: Message.t()
  defp packet(ctx) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    Message.parse!(raw)
  end

  @spec wire(map(), Message.t()) :: :ok
  defp wire(ctx, msg), do: :ok = :gen_udp.send(ctx.s, @ip, ctx.src, Message.encode(msg))

  for origin <- [:application, :automatic], interval <- [130, :off] do
    @tag early: true,
         delayed: true,
         queued_grants: true,
         origin: origin,
         interval: interval,
         extra: [session_timer: [interval: 180]]
    test "peer grant follows queued #{origin} UPDATE with #{interval} through ACK", ctx do
      wire(ctx, reliable(ctx, "a", true))
      assert_receive {:primary, _x}, 500
      send(ctx.primary, {:answer, "chosen"})
      assert %{method: "PRACK"} = prack = packet(ctx)
      wire(ctx, Message.response(prack, 200, "OK"))
      wait_pracks(ctx, 100)

      if ctx.origin == :automatic do
        wire(
          ctx,
          incoming(ctx, 1, :none)
          |> Message.add("Supported", "timer")
          |> Message.add("Session-Expires", "160;refresher=uas")
        )

        assert %{status: 200} = packet(ctx)
        wait_early(ctx, :local, 100)
        Sipper.TestSessionClock.advance_early(ctx.call, "a", 80_000)
      else
        assert {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
      end

      assert %{method: "UPDATE"} = outbound = packet(ctx)
      fields = if ctx.interval == :off, do: [], else: [{"Session-Expires", "130;refresher=uac"}]
      :sys.suspend(ctx.call.flow)

      try do
        wire(ctx, Message.add(ctx.final, "Session-Expires", "150;refresher=uac"))
        wire(ctx, Message.response(outbound, 200, "OK", fields))

        wire(
          ctx,
          incoming(ctx, 2, :none)
          |> Message.add("Supported", "timer")
          |> Message.add("Session-Expires", "120;refresher=uac")
        )

        assert %{status: 200} = packet(ctx)
      after
        :sys.resume(ctx.call.flow)
      end

      assert %{method: "ACK"} = packet(ctx)
      assert_receive {:sipper_call, _, {:session, :remote, 120, _}}, 500
      assert %{role: :remote, interval: 120} = :sys.get_state(ctx.call.flow).session
      refute_receive {:sipper_call, _, {:session, _, _, _}}, 80
      refute_received {:sipper_call, _, {:session, :disabled}}
    end
  end

  @tag early: true
  test "eligible UPDATE requires explicit intent before sending", ctx do
    ready_leg(ctx)

    assert {:error, %Error{kind: :invalid_option, stage: :update}} =
             Sipper.update(ctx.ua, ctx.call, "a")

    for opts <- [[], [offer: nil], [offer: :none, other: true]] do
      assert {:error, %Error{kind: :invalid_option, stage: :update}} =
               Sipper.update(ctx.call, "a", opts)

      assert {:error, %Error{kind: :invalid_option, stage: :update}} =
               Sipper.update(ctx.ua, ctx.call, "a", opts)
    end

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 40)
    assert {:ok, x} = Sipper.update(ctx.ua, ctx.call, "a", offer: :none)
    assert %{method: "UPDATE"} = req = packet(ctx)
    assert Message.body(req) in [nil, ""]
    wire(ctx, Message.response(req, 200, "OK"))
    call = ctx.call
    assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
    assert {:ok, _} = Sipper.update(call, "a", offer: {@mime, @bytes})
    assert %{method: "UPDATE"} = req = packet(ctx)
    assert Message.body(req) == @bytes
    assert Message.get(req, "Content-Type") == @mime
  end
end
