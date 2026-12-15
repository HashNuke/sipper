defmodule Sipper.Protocol.SessionRefreshTimersTest do
  use ExUnit.Case, async: true
  alias Sipper.{Error, Message}
  @ip {127, 0, 0, 1}

  setup do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, port} = :inet.port(s)
    account = [aor: "sip:caller@127.0.0.1", next_hop: {@ip, port}]
    {:ok, ua} = Sipper.start_link(account: account)
    %{ua: ua, s: s, account: account, uri: "sip:callee@127.0.0.1:#{port}"}
  end

  for invalid <- [
        false,
        nil,
        :required,
        [mode: :invalid],
        [min_se: 89],
        [interval: 90, min_se: 91],
        [interval: 90.0],
        [refresher: :remote],
        [interval: 100, interval: 200],
        [reuse_local_offer: :yes],
        [other: true]
      ] do
    @tag invalid: invalid
    test "rejects #{inspect(invalid)} before transmission", ctx do
      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: ctx.invalid)

      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.start_link(account: Keyword.put(ctx.account, :session_timer, ctx.invalid))

      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 30)
    end
  end

  test "disabled calls omit timer negotiation even with an enabled account", ctx do
    {:ok, ua} = Sipper.start_link(account: Keyword.put(ctx.account, :session_timer, []))

    for {ua, opts} <- [{ctx.ua, []}, {ua, [session_timer: :disabled]}] do
      {:ok, _} = Sipper.call(ua, ctx.uri, [offer: "opaque"] ++ opts)
      {req, _} = packet(ctx)

      for field <- ["Session-Expires", "Min-SE", "Supported", "Require"],
          do: assert(Message.get_all(req, field) == [])
    end
  end

  test "supported account defaults permit an untimed dialog", ctx do
    {:ok, ua} = Sipper.start_link(account: Keyword.put(ctx.account, :session_timer, []))
    {:ok, call} = Sipper.call(ua, ctx.uri, offer: "opaque")
    {inv, src} = packet(ctx)
    assert Message.get(inv, "Session-Expires") == "1800"
    assert Message.get(inv, "Min-SE") == "90"
    assert Message.get(inv, "Supported") == "timer"
    refute Message.get(inv, "Require")
    wire(ctx, src, success(ctx, inv, []))
    assert {%{method: "ACK"}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500
    assert :sys.get_state(call.flow).session == nil
  end

  test "required timer coexists with required reliable progress", ctx do
    {:ok, _} =
      Sipper.call(ctx.ua, ctx.uri,
        offer: "opaque",
        reliable: :required,
        update: true,
        session_timer: [mode: :required, interval: 120, min_se: 100, refresher: :local]
      )

    {inv, _} = packet(ctx)
    assert Message.get(inv, "Session-Expires") == "120;refresher=uac"
    assert Message.get(inv, "Min-SE") == "100"

    for field <- ["Require", "Supported"],
        do: assert(Enum.sort(Message.get_all(inv, field)) == ["100rel", "timer"])
  end

  @tag :retry
  test "422 changes the initial transaction and raises the minimum twice", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [interval: 90])
    {inv, src} = packet(ctx)
    deadline = :sys.get_state(call.flow).deadlines.limit

    last =
      Enum.reduce([120, 180], inv, fn n, req ->
        challenge(ctx, src, req, [Integer.to_string(n)])
        {next, ^src} = packet(ctx)
        assert next.method == "INVITE"
        assert Message.call_id(next) == Message.call_id(req)
        refute Message.to_tag(next)
        refute Message.from_tag(next) == Message.from_tag(req)
        refute Message.top_via_branch(next) == Message.top_via_branch(req)
        assert Message.cseq(next) == {elem(Message.cseq(req), 0) + 1, "INVITE"}
        assert Message.get(next, "Min-SE") == Integer.to_string(n)
        assert Message.get(next, "Session-Expires") == Integer.to_string(n)
        assert next.body == "opaque"
        assert :sys.get_state(call.flow).deadlines.limit == deadline
        next
      end)

    challenge(ctx, src, last, ["240"])

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :interval_refused}}, :final_acked}},
                   500

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
  end

  @invalid_params ["[1]", "[127.0.0.1]", "[fe80::a%eth0]", <<34, 127, 34>>, <<34, 255, 34>>]
  for minima <-
        Enum.map(@invalid_params, &["120;x=" <> &1]) ++
          [
            [],
            ["90"],
            ["91", "100"],
            ["120x"],
            ["-1"],
            ["120;"],
            ["120;bad="],
            ["120;x=1;X=2"],
            ["120;y=\"open"],
            ["120;a=bad space"]
          ] do
    @tag minima: minima, retry: true
    test "422 refuses unusable minima #{inspect(minima)}", ctx do
      {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [interval: 90])
      {inv, src} = packet(ctx)
      challenge(ctx, src, inv, ctx.minima)

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %Error{kind: :interval_refused}}, :final_acked}},
                     500

      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
    end
  end

  @spec challenge(map(), :inet.port_number(), Message.t(), [binary()]) :: :ok
  defp challenge(ctx, src, inv, values) do
    response =
      Message.response(inv, 422, "Session Interval Too Small", Enum.map(values, &{"Min-SE", &1}))
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

    wire(ctx, src, response)
    assert {%{method: "ACK"} = ack, ^src} = packet(ctx)
    assert Message.top_via_branch(ack) == Message.top_via_branch(inv)
    :ok
  end

  @tag :retry
  test "a failed 422 ACK cannot authorize an INVITE retry", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [interval: 90])
    {inv, _} = packet(ctx)
    ep = :sys.get_state(ctx.ua).endpoint
    socket = :sys.get_state(ep).socket
    {:ok, port} = :inet.port(ctx.s)

    failure =
      Message.response(inv, 422, "Session Interval Too Small", [{"Min-SE", "120"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

    :sys.suspend(ep)

    try do
      send(ep, {:udp, socket, @ip, port, IO.iodata_to_binary(Message.encode(failure))})
      :gen_udp.close(socket)
    after
      :sys.resume(ep)
    end

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :transport}},
                     {:unconfirmed, %{kind: :ack_failed}}}},
                   500

    assert :sys.get_state(ep).transactions == %{}
  end

  @tag :timer_hold
  test "required local preference must have a usable refresh method at admission", ctx do
    required = [mode: :required, refresher: :local]
    {:ok, ua} = Sipper.start_link(account: Keyword.put(ctx.account, :session_timer, required))

    for {ua, opts} <- [{ctx.ua, [session_timer: required]}, {ua, []}] do
      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.call(ua, ctx.uri, [offer: "opaque"] ++ opts)
    end

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
    assert {:ok, _} = Sipper.call(ua, ctx.uri, offer: "opaque", update: true)
  end

  @tag :timer_hold
  test "a 420 refusing required timer carries the interval failure", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [mode: :required])
    {inv, src} = packet(ctx)

    final =
      Message.response(inv, 420, "Bad Extension", [{"Unsupported", "other, TiMeR"}])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")

    wire(ctx, src, final)
    assert {%{method: "ACK"}, _} = packet(ctx)

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :interval_refused, status: 420}},
                     :final_acked}},
                   500
  end

  @tag :timer_hold
  test "session intervals and quoted Min-SE extensions are independent of registration bounds",
       ctx do
    {:ok, _} =
      Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [interval: 4_294_967_296])

    {inv, src} = packet(ctx)
    assert Message.get(inv, "Session-Expires") == "4294967296"
    challenge(ctx, src, inv, ["4294967297;test=\"a;b\""])
    {retry, _} = packet(ctx)
    assert Message.get(retry, "Min-SE") == "4294967297"
  end

  for fields <-
        Enum.map(@invalid_params, &[{"Session-Expires", "120;refresher=uas;x=" <> &1}]) ++
          [
            [],
            [{"Require", "timer"}],
            [{"Session-Expires", "90"}],
            [{"Session-Expires", "89;refresher=uac"}],
            [{"Session-Expires", "181;refresher=uas"}],
            [{"Session-Expires", "120;refresher=uac;REFRESHER=uas"}],
            [{"Session-Expires", "120;refresher=uac"}, {"x", "120;refresher=uac"}],
            [{"Session-Expires", "120;refresher=unknown"}],
            [{"Session-Expires", "120;refresher=\"uas\""}],
            [{"Session-Expires", "bad;refresher=uac"}],
            [{"Session-Expires", "120;refresher=uac;bad="}]
          ] do
    @tag grant: true, fields: fields
    test "an unusable required grant #{inspect(fields)} retires after ACK", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: "opaque",
          session_timer: [mode: :required, interval: 180]
        )

      {inv, src} = packet(ctx)
      wire(ctx, src, success(ctx, inv, ctx.fields))
      assert {%{method: "ACK"}, _} = packet(ctx)
      assert {%{method: "BYE"} = bye, _} = packet(ctx)
      wire(ctx, src, Message.response(bye, 200, "OK"))

      refute_receive {:sipper_call, ^call, {:ended, _, _}}, 40
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %Error{kind: :interval_refused}}, {:bye, :confirmed, _}}},
                     500

      refute_received {:sipper_call, ^call, {:connected, _}}
      refute_received {:sipper_call, ^call, {:session, _, _, _}}
    end
  end

  for prior <- [:none, :prack, :ringing] do
    @tag prior: prior, timer_fork: true
    test "a refused timer permits a sibling after #{prior}", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: "opaque",
          reliable: :supported,
          session_timer: [mode: :required]
        )

      {inv, src} = packet(ctx)
      final = success(ctx, inv, [])

      if ctx.prior != :none do
        wire(
          ctx,
          src,
          %{final | status: 180, reason: "Ringing"}
          |> Message.put_first("To", Message.get(inv, "To") <> ";tag=b")
          |> Message.set_body("", "application/sdp")
        )
      end

      prack =
        if ctx.prior == :prack do
          wire(
            ctx,
            src,
            %{final | status: 183, reason: "Progress"}
            |> Message.put_first("Require", "100rel")
            |> Message.put_first("RSeq", "1")
          )

          assert {%{method: "PRACK"} = request, _} = packet(ctx)
          request
        end

      wire(ctx, src, final)
      assert {%{method: "ACK"}, _} = packet(ctx)
      assert {%{method: "BYE"} = bye, _} = packet(ctx)
      wire(ctx, src, Message.response(bye, 200, "OK"))
      if prack, do: wire(ctx, src, Message.response(prack, 481, "Gone"))

      if ctx.prior == :ringing do
        refute_receive {:sipper_call, ^call, {:ended, _, _}}, 40
        :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)

        assert_receive {:sipper_call, ^call,
                        {:ended, {:failed, %Error{kind: :interval_refused}},
                         {:bye, :confirmed, _}}},
                       500
      else
        sibling =
          success(ctx, inv, [{"Session-Expires", "120;refresher=uas"}])
          |> Message.put_first("To", Message.get(inv, "To") <> ";tag=b")

        wire(ctx, src, sibling)
        assert {%{method: "ACK"}, _} = packet(ctx)
        assert_receive {:sipper_call, ^call, {:connected, "b"}}, 500
        assert_receive {:sipper_call, ^call, {:session, :remote, 120, _}}, 500
      end
    end
  end

  @tag :grant
  test "a compact remote grant starts at receipt despite a stalled flow", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [interval: 180])
    {inv, src} = packet(ctx)
    final = success(ctx, inv, [{"X", "00120;ext=\"a;b\";ReFresher = UAS"}])
    :sys.suspend(call.flow)
    before = System.monotonic_time(:millisecond)

    after_ack =
      try do
        wire(ctx, src, final)
        assert {%{method: "ACK"}, _} = packet(ctx)
        System.monotonic_time(:millisecond)
      after
        Process.sleep(100)
        :sys.resume(call.flow)
      end

    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500
    assert_receive {:sipper_call, ^call, {:session, :remote, 120, expires}}, 500
    assert expires in (before + 120_000)..(after_ack + 120_000)
    wire(ctx, src, final)
    assert {%{method: "ACK"}, _} = packet(ctx)
    refute_receive {:sipper_call, ^call, {:session, _, _, _}}, 50
  end

  for method <- ["UPDATE", "INVITE"], grant <- [:off, :local, :invalid] do
    @tag dialog_timer: true, method: method, grant: grant
    test "#{method} processes #{grant} grant from endpoint receipt", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: "opaque",
          update: true,
          session_timer: [interval: 180, min_se: 100]
        )

      {inv, src} = packet(ctx)

      wire(
        ctx,
        src,
        success(ctx, inv, [{"Allow", "UPDATE, INVITE"}, {"Session-Expires", "150;refresher=uas"}])
      )

      assert {%{method: "ACK"}, _} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:session, :remote, 150, _}}, 500
      old = :sys.get_state(call.flow).session

      {:ok, x} =
        if ctx.method == "UPDATE",
          do: Sipper.update(call, "a", offer: :none),
          else: Sipper.reoffer(call, "second")

      {request, _} = packet(ctx)
      assert request.method == ctx.method
      assert Message.get(request, "Session-Expires") == "150;refresher=uas"
      assert Message.get(request, "Min-SE") == "100"
      assert "timer" in Message.get_all(request, "Supported")

      fields =
        case ctx.grant do
          :off -> []
          :local -> [{"Session-Expires", "120;refresher=uac"}]
          :invalid -> [{"Session-Expires", "151;refresher=uas"}]
        end

      response = Message.response(request, 200, "OK", [{"Contact", "<#{ctx.uri}>"} | fields])

      response =
        if ctx.method == "INVITE",
          do: Message.set_body(response, "answer2", "application/sdp"),
          else: response

      :sys.suspend(call.flow)
      before = System.monotonic_time(:millisecond)

      resumed =
        try do
          wire(ctx, src, response)
          if ctx.method == "INVITE", do: assert({%{method: "ACK"}, _} = packet(ctx))
          Process.sleep(100)
          System.monotonic_time(:millisecond)
        after
          :sys.resume(call.flow)
        end

      case ctx.grant do
        :invalid ->
          assert_receive {:sipper_call, ^call,
                          {:change, "a", ^x, {:failed, %Error{kind: :interval_refused}}}},
                         500

          assert {%{method: "BYE"} = bye, _} = packet(ctx)
          wire(ctx, src, Message.response(bye, 200, "OK"))

          assert_receive {:sipper_call, ^call,
                          {:ended, {:failed, %Error{kind: :interval_refused}},
                           {:bye, :confirmed, _}}},
                         500

        _ ->
          assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500

          if ctx.grant == :off do
            assert_receive {:sipper_call, ^call, {:session, :disabled}}, 500
            assert :sys.get_state(call.flow).session == nil
          else
            assert_receive {:sipper_call, ^call, {:session, :local, 120, expires}}, 500
            assert expires >= before + 120_000 and expires < resumed + 120_000
          end

          send(call.flow, {:session_expiry, old.generation})
          refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
      end
    end
  end

  for method <- [:invite, :offered, :bodyless, :preview] do
    @tag retry_race: true, method: method
    test "422 retry preserves #{method} exchange ownership and delivery", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: "opaque",
          update: true,
          session_timer: [interval: 120]
        )

      {inv, src} = packet(ctx)

      wire(
        ctx,
        src,
        success(ctx, inv, [{"Allow", "UPDATE, INVITE"}, {"Session-Expires", "120;refresher=uas"}])
      )

      assert {%{method: "ACK"}, _} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500

      {:ok, x} =
        case ctx.method do
          :bodyless -> Sipper.update(call, "a", offer: :none)
          :offered -> Sipper.update(call, "a", offer: "next")
          _ -> Sipper.reoffer(call, "next")
        end

      {req, _} = packet(ctx)

      if ctx.method == :preview do
        preview =
          Message.response(req, 183, "Progress") |> Message.set_body("same", "application/sdp")

        wire(ctx, src, preview)
        assert_receive {:sipper_call, ^call, {:answer, "a", ^x, :preview, _}}, 500
        reject_interval(ctx, src, req, 150)
        {retry, _} = packet(ctx)

        final =
          Message.response(retry, 200, "OK", [
            {"Contact", "<#{ctx.uri}>"},
            {"Session-Expires", "150;refresher=uas"}
          ])
          |> Message.set_body("same", "application/sdp")

        wire(ctx, src, final)
        assert {%{method: "ACK"}, _} = packet(ctx)
        assert_receive {:sipper_call, ^call, {:answer_confirmed, "a", ^x, :final}}, 500
        refute_received {:sipper_call, ^call, {:answer, "a", ^x, :final, _}}
      else
        {:ok, port} = :inet.port(ctx.s)

        bye =
          Message.request("BYE", "sip:caller@127.0.0.1:#{src}")
          |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{port};branch=z9hG4bKbye;rport")
          |> Message.add("To", Message.get(req, "From"))
          |> Message.add("From", Message.get(req, "To"))
          |> Message.add("Call-ID", Message.call_id(req))
          |> Message.add("CSeq", "1 BYE")
          |> Message.add("Max-Forwards", "70")

        :sys.suspend(call.flow)

        try do
          reject_interval(ctx, src, req, 150)
          wire(ctx, src, bye)
          assert {%{status: 200}, _} = packet(ctx)
        after
          :sys.resume(call.flow)
        end

        assert_receive {:sipper_call, ^call, {:ended, :remote, :remote_bye}}, 500
        assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
      end
    end
  end

  @tag :dialog_ack
  test "a failed re-INVITE 422 ACK ends the operation before retry", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", session_timer: [interval: 120])
    {inv, src} = packet(ctx)
    wire(ctx, src, success(ctx, inv, [{"Session-Expires", "120;refresher=uas"}]))
    assert {%{method: "ACK"}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:session, :remote, 120, _}}, 500
    {:ok, _} = Sipper.reoffer(call, "next")
    {request, _} = packet(ctx)
    ep = :sys.get_state(ctx.ua).endpoint
    socket = :sys.get_state(ep).socket
    {:ok, port} = :inet.port(ctx.s)
    failure = Message.response(request, 422, "Interval Too Small", [{"Min-SE", "150"}])
    :sys.suspend(ep)

    try do
      send(ep, {:udp, socket, @ip, port, IO.iodata_to_binary(Message.encode(failure))})
      :gen_udp.close(socket)
    after
      :sys.resume(ep)
    end

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :transport}},
                     {:unconfirmed, %Error{kind: :ack_failed}}}},
                   500
  end

  for method <- ["UPDATE", "INVITE"], outcome <- [:success, :exhausted] do
    @tag dialog_retry: true, method: method, outcome: outcome
    test "#{method} retries 422 with both tags and one application exchange until #{outcome}",
         ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: "opaque",
          update: true,
          session_timer: [interval: 120]
        )

      {inv, src} = packet(ctx)

      wire(
        ctx,
        src,
        success(ctx, inv, [{"Allow", "UPDATE, INVITE"}, {"Session-Expires", "120;refresher=uas"}])
      )

      assert {%{method: "ACK"}, _} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:session, :remote, 120, _}}, 500
      old = :sys.get_state(call.flow).session

      {:ok, x} =
        if ctx.method == "UPDATE",
          do: Sipper.update(call, "a", offer: "next"),
          else: Sipper.reoffer(call, "next")

      {first, _} = packet(ctx)

      last =
        Enum.reduce([150, 180], first, fn min, req ->
          reject_interval(ctx, src, req, min)
          {retry, _} = packet(ctx)
          assert Message.top_via_branch(req) != Message.top_via_branch(retry)
          assert Message.cseq(retry) == {elem(Message.cseq(req), 0) + 1, ctx.method}
          assert Message.get(retry, "Session-Expires") == "#{min};refresher=uas"
          assert Message.get(retry, "Min-SE") == "#{min}"
          assert Message.from_tag(retry) == Message.from_tag(first)
          assert Message.to_tag(retry) == "a"
          assert Message.call_id(retry) == Message.call_id(first)
          assert retry.body == "next"
          assert :sys.get_state(call.flow).session == old
          refute_received {:sipper_call, ^call, {:change, _, ^x, _}}
          retry
        end)

      if ctx.outcome == :success do
        final =
          Message.response(last, 200, "OK", [
            {"Contact", "<#{ctx.uri}>"},
            {"Session-Expires", "180;refresher=uac"}
          ])
          |> Message.set_body("answer2", "application/sdp")

        wire(ctx, src, final)
        if ctx.method == "INVITE", do: assert({%{method: "ACK"}, _} = packet(ctx))
        assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
        assert_receive {:sipper_call, ^call, {:session, :local, 180, _}}, 500
      else
        reject_interval(ctx, src, last, 210)

        assert_receive {:sipper_call, ^call,
                        {:change, "a", ^x, {:failed, %Error{kind: :interval_refused}}}},
                       500

        assert :sys.get_state(call.flow).session == old
      end

      {:ok, _} = Sipper.update(call, "a", offer: :none)
      {next, _} = packet(ctx)
      assert Message.cseq(next) == {5, "UPDATE"}
      assert Message.get(next, "Min-SE") == if(ctx.outcome == :success, do: "180", else: "210")
    end
  end

  @spec reject_interval(map(), :inet.port_number(), Message.t(), pos_integer()) :: :ok
  defp reject_interval(ctx, src, request, min) do
    wire(
      ctx,
      src,
      Message.response(request, 422, "Interval Too Small", [{"Min-SE", Integer.to_string(min)}])
    )

    if request.method == "INVITE" do
      assert {%{method: "ACK"} = ack, _} = packet(ctx)
      assert Message.top_via_branch(request) == Message.top_via_branch(ack)
    end

    :ok
  end

  for {fields, expected} <- [
        {[{"Require", "TiMeR"}, {"k", "timer"}, {"x", "120;refresher=UAC"}], {:remote, 120}},
        {[{"Supported", "timer"}, {"Session-Expires", "130;refresher=uas"}], {:local, 130}},
        {[{"Supported", "timer"}, {"Session-Expires", "140"}], {:remote, 140}},
        {[{"Session-Expires", "130"}], {:local, 130}},
        {[{"Supported", "timer"}, {"Session-Expires", "95"}], 422},
        {[{"Session-Expires", "95"}], 488},
        {[{"Min-SE", "150"}, {"Session-Expires", "130"}], 400},
        {[{"Min-SE", "bad"}], 400},
        {[{"Supported", "timer"}, {"Session-Expires", "100;refresher=x"}], 400},
        {[{"Session-Expires", "130;refresher=uas"}], 400},
        {[{"Supported", "timer"}, {"Session-Expires", "130"}, {"x", "150"}], 400},
        {[{"Supported", "timer"}], :off}
      ] do
    @tag incoming_timer: true, fields: fields, expected: expected
    test "incoming UPDATE #{inspect(fields)} negotiates #{inspect(expected)}", ctx do
      {call, inv, src} = established(ctx, [])
      update = incoming(ctx, inv, src, 1, ctx.fields)
      wire(ctx, src, update)
      {response, _} = packet(ctx)

      case ctx.expected do
        {role, n} ->
          assert response.status == 200
          token = if role == :remote, do: "uac", else: "uas"
          assert Message.get(response, "Session-Expires") == "#{n};refresher=#{token}"

          if Sipper.SessionTimer.tagged?(update, "Supported"),
            do: assert(Message.get(response, "Require") == "timer")

          assert_receive {:sipper_call, ^call, {:session, ^role, ^n, _}}, 500

        :off ->
          assert response.status == 200
          assert Message.get(response, "Session-Expires") == nil

        status ->
          assert response.status == status
          if status == 422, do: assert(Message.get(response, "Min-SE") == "100")
      end

      wire(ctx, src, update)
      assert {^response, _} = packet(ctx)
      refute_receive {:sipper_call, ^call, {:session, _, _, _}}, 40
    end
  end

  @tag :incoming_timer
  test "incoming UPDATE retains the active role and learns the floor while the flow is stalled",
       ctx do
    {call, inv, src} = established(ctx, [{"Session-Expires", "110;refresher=uas"}])
    assert_receive {:sipper_call, ^call, {:session, :remote, 110, _}}, 500
    req = incoming(ctx, inv, src, 1, [{"Supported", "timer"}, {"Min-SE", "150"}])
    endpoint = :sys.get_state(ctx.ua).endpoint
    flow = call.flow
    session = :trace.session_create(:grant, self(), [])
    on_exit(fn -> :trace.session_destroy(session) end)
    assert 1 = :trace.process(session, endpoint, true, [:send])
    :sys.suspend(flow)

    sent =
      try do
        before = System.monotonic_time(:millisecond)
        wire(ctx, src, req)
        {response, _} = packet(ctx)
        assert Message.get(response, "Session-Expires") == "150;refresher=uac"

        # UDP receipt can precede the endpoint recording the successful write.
        assert_receive {:trace, ^endpoint, :send,
                        {:timer_granted, "a", {150, :remote}, 150, at, _}, ^flow},
                       500

        assert at >= before and at <= System.monotonic_time(:millisecond)
        Process.sleep(100)
        at
      after
        :sys.resume(flow)
      end

    assert_receive {:sipper_call, ^call, {:session, :remote, 150, expires}}, 500
    assert expires == sent + 150_000
    {:ok, _} = Sipper.update(call, "a", offer: :none)
    {next, _} = packet(ctx)
    assert Message.get(next, "Min-SE") == "150"
  end

  for method <- ["UPDATE", "INVITE"] do
    @tag incoming_timer: true, method: method
    test "offered incoming #{method} activates only on acceptance", ctx do
      {call, inv, src} = established(ctx, [])

      req =
        incoming(ctx, inv, src, 1, [
          {"Supported", "timer"},
          {"Session-Expires", "140;refresher=uac"}
        ])

      req =
        %{req | method: ctx.method}
        |> Message.put_first("CSeq", "1 #{ctx.method}")
        |> Message.set_body("offer", "application/sdp")

      wire(ctx, src, req)
      if ctx.method == "INVITE", do: assert({%{status: 100}, _} = packet(ctx))
      assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
      refute_received {:sipper_call, ^call, {:session, _, _, _}}
      assert {:ok, :answered} = Sipper.answer(call, x, "accepted")
      {response, _} = packet(ctx)
      assert response.status == 200
      assert response.body == "accepted"
      assert Message.get(response, "Session-Expires") == "140;refresher=uac"
      assert Message.get(response, "Require") == "timer"
      assert_receive {:sipper_call, ^call, {:session, :remote, 140, _}}, 500
    end
  end

  for method <- [:update, :reinvite, :refused] do
    @tag incoming_history: true, method: method
    test "subsequent incoming timer honors prior #{method} history", ctx do
      {call, inv, src} = established(ctx, [{"Session-Expires", "170;refresher=uas"}])
      assert_receive {:sipper_call, ^call, {:session, :remote, 170, _}}, 500

      if ctx.method == :refused do
        offer =
          incoming(ctx, inv, src, 1, [{"Supported", "timer"}, {"Min-SE", "190"}])
          |> Message.set_body("offer", "application/sdp")

        wire(ctx, src, offer)
        assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
        :ok = Sipper.reject(call, x, :unacceptable)
        assert {%{status: 488}, _} = packet(ctx)
        refute_received {:sipper_call, ^call, {:session, _, _, _}}
      else
        {:ok, _} =
          if ctx.method == :update,
            do: Sipper.update(call, "a", offer: :none),
            else: Sipper.reoffer(call, "next")

        {request, _} = packet(ctx)

        final =
          Message.response(request, 200, "OK", [
            {"Contact", "<#{ctx.uri}>"},
            {"Session-Expires", "130;refresher=uac"}
          ])

        final =
          if ctx.method == :reinvite,
            do: Message.set_body(final, "answer", "application/sdp"),
            else: final

        wire(ctx, src, final)
        if ctx.method == :reinvite, do: assert({%{method: "ACK"}, _} = packet(ctx))
        assert_receive {:sipper_call, ^call, {:session, :local, 130, _}}, 500
      end

      wire(ctx, src, incoming(ctx, inv, src, 2, [{"Supported", "timer"}]))
      {resp, _} = packet(ctx)

      assert Message.get(resp, "Session-Expires") ==
               if(ctx.method == :refused, do: "190;refresher=uac", else: "130;refresher=uas")
    end
  end

  @tag :incoming_timer
  test "disabled timer rejects required extension without invoking application", ctx do
    {:ok, call} = Sipper.call(ctx.ua, ctx.uri, offer: "opaque", update: true)
    {inv, src} = packet(ctx)
    wire(ctx, src, success(ctx, inv, [{"Allow", "UPDATE, INVITE"}]))
    assert {%{method: "ACK"}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500

    req =
      incoming(ctx, inv, src, 1, [
        {"Require", "timer"},
        {"Supported", "timer"},
        {"Session-Expires", "120"}
      ])

    wire(ctx, src, Message.set_body(req, "request", "application/sdp"))
    assert {%{status: 420} = response, _} = packet(ctx)
    assert Message.get(response, "Unsupported") == "timer"
    refute_receive {:sipper_call, ^call, {:offer, _, _, _, _, _}}, 50
  end

  @tag :clock
  test "remote expiry waits for the lead time and emits exactly one BYE", ctx do
    {call, _, src} = established(ctx, [{"Session-Expires", "120;refresher=uas"}])
    assert_receive {:sipper_call, ^call, {:session, :remote, 120, _}}, 500
    Sipper.TestSessionClock.advance(call, 87_999)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 40)
    refute_received {:sipper_call, ^call, {:ended, _, _}}
    Sipper.TestSessionClock.advance(call, 88_000)
    assert {%{method: "BYE"} = bye, _} = packet(ctx)
    wire(ctx, src, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, :session_expired, {:bye, :confirmed, _}}}, 500
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 60)
  end

  @tag :clock
  test "midpoint sends one bodyless UPDATE and replaces only on final success", ctx do
    {call, _, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
    assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500
    old = :sys.get_state(call.flow).session.generation
    Sipper.TestSessionClock.advance(call, 59_999)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 40)
    Sipper.TestSessionClock.advance(call, 60_000)
    assert {%{method: "UPDATE", body: ""} = req, _} = packet(ctx)
    assert Message.get(req, "Session-Expires") == "120;refresher=uac"
    assert Message.get(req, "Contact") != nil
    Sipper.TestSessionClock.advance(call, 60_001)
    wire(ctx, src, Message.response(req, 100, "Trying"))
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
    assert map_size(:sys.get_state(call.flow).pending) == 1
    reject_interval(ctx, src, req, 150)
    assert {%{method: "UPDATE"} = retry, _} = packet(ctx)
    assert Message.get(retry, "Session-Expires") == "150;refresher=uac"
    assert :sys.get_state(call.flow).session.generation == old
    wire(ctx, src, Message.response(retry, 200, "OK", [{"Session-Expires", "150;refresher=uas"}]))
    assert_receive {:sipper_call, ^call, {:session, :remote, 150, _}}, 500
    send(call.flow, {:session_expiry, old})
    send(call.flow, {:refresh, old})
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 60)
    assert :sys.get_state(call.flow).pending == %{}
    refute_received {:sipper_call, ^call, {:change, _, _, _}}
  end

  for failure <- [408, 481, :timeout, :expiry, :unavailable] do
    @tag clock: true, failure: failure
    test "local timer failure #{failure} ends with one BYE and no invented offer", ctx do
      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: "opaque",
          update: ctx.failure != :unavailable,
          session_timer: [interval: 120]
        )

      {inv, src} = packet(ctx)

      wire(
        ctx,
        src,
        success(ctx, inv, [{"Allow", "UPDATE, INVITE"}, {"Session-Expires", "120;refresher=uac"}])
      )

      assert {%{method: "ACK"}, _} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500
      Sipper.TestSessionClock.advance(call, 60_000)

      unless ctx.failure == :unavailable do
        assert {%{method: "UPDATE"} = req, _} = packet(ctx)

        case ctx.failure do
          :expiry ->
            Sipper.TestSessionClock.advance(call, 120_000)

          :timeout ->
            send(
              :sys.get_state(ctx.ua).endpoint,
              {:timer, {Message.top_via_branch(req), "UPDATE"}, :f}
            )

          status ->
            wire(ctx, src, Message.response(req, status, "Failure"))
        end
      end

      assert {%{method: "BYE"} = bye, _} = packet(ctx)
      wire(ctx, src, Message.response(bye, 200, "OK"))

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %Error{kind: :refresh_failed}}, {:bye, :confirmed, _}}},
                     500

      refute_received {:sipper_call, ^call, {:change, _, _, _}}
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 80)
    end
  end

  @tag :grant_race
  test "incoming re-INVITE without timer uses the active grant at answer", ctx do
    {call, inv, src} = established(ctx, [])
    req = incoming(ctx, inv, src, 1, [{"Supported", "timer"}])

    req =
      %{req | method: "INVITE"}
      |> Message.put_first("CSeq", "1 INVITE")
      |> Message.set_body("offer", "application/sdp")

    wire(ctx, src, req)
    assert {%{status: 100}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500

    wire(
      ctx,
      src,
      incoming(ctx, inv, src, 2, [
        {"Supported", "timer"},
        {"Session-Expires", "250;refresher=uac"},
        {"Min-SE", "210"}
      ])
    )

    assert {%{status: 200}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:session, :remote, 250, _}}, 500
    assert {:ok, :answered} = Sipper.answer(call, x, "accepted")
    {response, _} = packet(ctx)
    assert Message.get(response, "Session-Expires") == "250;refresher=uac"
    assert_receive {:sipper_call, ^call, {:session, :remote, 250, _}}, 500
  end

  for minimum <- ["0", "89"], method <- ["UPDATE", "INVITE"] do
    @tag grant_race: true, minimum: minimum, method: method
    test "#{method} cannot propose Min-SE #{minimum}", ctx do
      {_call, inv, src} = established(ctx, [])

      req =
        incoming(ctx, inv, src, 1, [
          {"Supported", "timer"},
          {"Session-Expires", "130"},
          {"Min-SE", ctx.minimum}
        ])

      req =
        %{req | method: ctx.method}
        |> Message.put_first("CSeq", "1 #{ctx.method}")
        |> Message.set_body("offer", "application/sdp")

      wire(ctx, src, req)
      if ctx.method == "INVITE", do: assert({%{status: 100}, _} = packet(ctx))
      refute_receive {:sipper_call, _, {:offer, _, _, _, _, _}}, 50
      assert {%{status: 400}, _} = packet(ctx)
    end
  end

  for stage <- [:midpoint, :retry], peer <- [:grant, :bye] do
    @tag refresh_race: true, stage: stage, peer: peer
    test "#{stage} respects peer #{peer} already committed at endpoint", ctx do
      {call, inv, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
      assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500

      req =
        if ctx.stage == :retry do
          Sipper.TestSessionClock.advance(call, 60_000)
          {req, _} = packet(ctx)
          req
        end

      session = :sys.get_state(call.flow).session

      :sys.replace_state(call.flow, fn state ->
        put_in(state.session.clock, fn -> session.expires_at - 60_000 end)
      end)

      :sys.suspend(call.flow)

      try do
        if req,
          do: reject_interval(ctx, src, req, 150),
          else: send(call.flow, {:refresh, session.generation})

        request = incoming(ctx, inv, src, 1, [])

        peer =
          case ctx.peer do
            :grant ->
              request
              |> Message.add("Supported", "timer")
              |> Message.add("Session-Expires", "180;refresher=uac")

            :bye ->
              %{request | method: "BYE"} |> Message.put_first("CSeq", "1 BYE")
          end

        wire(ctx, src, peer)
        assert {%{status: 200}, _} = packet(ctx)
      after
        :sys.resume(call.flow)
      end

      if ctx.peer == :bye do
        assert_receive {:sipper_call, ^call, {:ending, cause}}, 500
        assert cause == :remote
        assert_receive {:sipper_call, ^call, {:ended, :remote, :remote_bye}}, 500
      else
        assert_receive {:sipper_call, ^call, {:session, :remote, 180, _}}, 500
        refute_received {:sipper_call, ^call, {:ending, _}}
      end

      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 150)
    end
  end

  @tag :refresh_race
  test "a refresh success received after expiry cannot renew", ctx do
    {call, _, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
    Sipper.TestSessionClock.advance(call, 60_000)
    {req, _} = packet(ctx)

    :sys.replace_state(call.flow, fn state ->
      put_in(state.session.expires_at, System.monotonic_time(:millisecond) - 1)
    end)

    wire(ctx, src, Message.response(req, 200, "OK", [{"Session-Expires", "120;refresher=uas"}]))
    refute_receive {:sipper_call, ^call, {:session, :remote, _, _}}, 100
    assert {%{method: "BYE"}, _} = packet(ctx)
  end

  @tag :refresh_race
  test "midpoint defers until a rejected re-INVITE has its ACK", ctx do
    {call, inv, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
    req = incoming(ctx, inv, src, 1, [])

    wire(
      ctx,
      src,
      %{req | method: "INVITE"}
      |> Message.put_first("CSeq", "1 INVITE")
      |> Message.set_body("offer", "application/sdp")
    )

    assert {%{status: 100}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
    :ok = Sipper.reject(call, x, :unacceptable)
    assert {:ok, {@ip, ^src, rejection}} = :gen_udp.recv(ctx.s, 0, 1000)
    assert %{status: 488} = Message.parse!(rejection, framing: :datagram)
    Sipper.TestSessionClock.advance(call, 60_000)

    assert {:error, :timeout} =
             next_after_rejection(
               ctx.s,
               src,
               rejection,
               System.monotonic_time(:millisecond) + 120,
               :pre_ack
             )

    wire(ctx, src, %{req | method: "ACK"} |> Message.put_first("CSeq", "1 ACK"))

    assert {:ok, update} =
             next_after_rejection(
               ctx.s,
               src,
               rejection,
               System.monotonic_time(:millisecond) + 1000,
               :post_ack
             )

    assert %{method: "UPDATE"} = Message.parse!(update, framing: :datagram)

    assert Enum.any?(:sys.get_state(call.flow).pending, fn {_, op} ->
             op.kind == :update and Map.has_key?(op, :refresh)
           end)
  end

  test "only the pre-ACK check drains repeats at expiry to expose a queued UPDATE", ctx do
    {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, dst} = :inet.port(ctx.s)
    {:ok, src} = :inet.port(other)
    :ok = :gen_udp.send(other, @ip, dst, "488")
    :ok = :gen_udp.send(other, @ip, dst, "UPDATE")
    expired = System.monotonic_time(:millisecond) - 1
    assert {:error, :timeout} = next_after_rejection(ctx.s, src, "488", expired, :post_ack)
    assert {:ok, "UPDATE"} = next_after_rejection(ctx.s, src, "488", expired, :pre_ack)
  end

  # RFC 3261 §17.2.1. Timer G can repeat the rejection before the ACK reaches the endpoint.
  @spec next_after_rejection(
          :gen_udp.socket(),
          :inet.port_number(),
          binary(),
          integer(),
          :pre_ack | :post_ack
        ) ::
          {:ok, binary()} | {:error, :timeout}
  defp next_after_rejection(socket, src, rejection, deadline, phase) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 and phase == :post_ack do
      {:error, :timeout}
    else
      case :gen_udp.recv(socket, 0, max(remaining, 0)) do
        {:ok, {@ip, ^src, ^rejection}} ->
          next_after_rejection(socket, src, rejection, deadline, phase)

        {:ok, {@ip, ^src, raw}} ->
          {:ok, raw}

        {:error, :timeout} ->
          {:error, :timeout}
      end
    end
  end

  for reason <- [
        :unavailable,
        405,
        501,
        :rejected,
        :missing,
        :retry,
        :crossed,
        :preview_missing,
        :cross180,
        :cross481,
        :cross_invalid
      ] do
    @tag fallback: reason
    test "automatic re-INVITE uses only the approved pair for #{reason}", ctx do
      body = {"application/sdp;profile=opaque", <<0, 255, 1, 13, 10>>}

      {:ok, call} =
        Sipper.call(ctx.ua, ctx.uri,
          offer: body,
          update: ctx.fallback != :unavailable,
          session_timer: [interval: 120, reuse_local_offer: true]
        )

      {inv, src} = packet(ctx)

      wire(
        ctx,
        src,
        success(ctx, inv, [{"Allow", "INVITE, UPDATE"}, {"Session-Expires", "120;refresher=uac"}])
      )

      assert {%{method: "ACK"}, _} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500
      Sipper.TestSessionClock.advance(call, 60_000)

      if ctx.fallback != :unavailable do
        assert {%{method: "UPDATE"} = update, _} = packet(ctx)
        status = if is_integer(ctx.fallback), do: ctx.fallback, else: 405
        wire(ctx, src, Message.response(update, status, "Unavailable"))
      end

      assert {%{method: "INVITE"} = req, _} = packet(ctx)
      assert {Message.get(req, "Content-Type"), req.body} == body
      assert Message.get(req, "Session-Expires") == "120;refresher=uac"

      req =
        if ctx.fallback == :retry do
          reject_interval(ctx, src, req, 150)
          assert {%{method: "INVITE"} = retry, _} = packet(ctx)
          assert {Message.get(retry, "Content-Type"), retry.body} == body
          assert Message.get(retry, "Min-SE") == "150"
          retry
        else
          req
        end

      if ctx.fallback in [:crossed, :cross180, :cross481, :cross_invalid] do
        wire(
          ctx,
          src,
          incoming(ctx, inv, src, 1, [
            {"Supported", "timer"},
            {"Session-Expires", "180;refresher=uac"}
          ])
        )

        assert {%{status: 200}, _} = packet(ctx)
        assert_receive {:sipper_call, ^call, {:session, :remote, 180, _}}, 500
      end

      if ctx.fallback == :cross180 do
        wire(ctx, src, Message.response(req, 180, "Ringing"))
      end

      if ctx.fallback == :preview_missing do
        wire(
          ctx,
          src,
          Message.response(req, 183, "Progress") |> Message.set_body("preview", "application/sdp")
        )

        assert_receive {:sipper_call, ^call, {:answer, "a", _, :preview, _}}, 500
      end

      interval = if ctx.fallback == :retry, do: 150, else: 120

      final =
        Message.response(req, 200, "OK", [
          {"Contact", "<#{ctx.uri}>"},
          {"Session-Expires", "#{interval};refresher=uas"}
        ])

      case ctx.fallback do
        :cross481 ->
          wire(ctx, src, Message.response(req, 481, "Gone"))

        :cross_invalid ->
          wire(
            ctx,
            src,
            final
            |> Message.put_first("Session-Expires", "240;refresher=uas")
            |> Message.set_body("new", "application/sdp")
          )

        :rejected ->
          wire(ctx, src, Message.response(req, 405, "Unavailable"))

        kind when kind in [:missing, :preview_missing] ->
          wire(ctx, src, final)

        _ ->
          wire(ctx, src, Message.set_body(final, "new", "application/sdp"))
      end

      assert {%{method: "ACK"}, _} = packet(ctx)

      if ctx.fallback in [:missing, :rejected, :preview_missing, :cross481, :cross_invalid] do
        assert {%{method: "BYE"} = bye, _} = packet(ctx)
        refute_receive {:sipper_call, ^call, {:ended, _, _}}, 60
        wire(ctx, src, Message.response(bye, 200, "OK"))

        assert_receive {:sipper_call, ^call,
                        {:ended, {:failed, %Error{kind: :refresh_failed}}, {:bye, :confirmed, _}}},
                       500
      else
        assert_receive {:sipper_call, ^call, {:session, :remote, ^interval, _}}, 500

        assert_receive {:sipper_call, ^call,
                        {:answer, "a", x, :final, {"application/sdp", "new"}}},
                       500

        assert_receive {:sipper_call, ^call, {:change, "a", ^x, :committed}}, 500
      end

      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    end
  end

  for method <- ["INVITE", "UPDATE"] do
    @tag automatic_glare: true, method: method
    test "automatic #{method} retries glare once within the same grant", ctx do
      {_, src, first, _} = automatic(ctx, ctx.method)
      start = System.monotonic_time(:millisecond)
      wire(ctx, src, Message.response(first, 491, "Pending"))
      if ctx.method == "INVITE", do: assert({%{method: "ACK"}, _} = packet(ctx))
      assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 4800)
      retry = Message.parse!(raw)
      assert retry.method == ctx.method
      assert (System.monotonic_time(:millisecond) - start) in 2100..4750
      assert first.body == retry.body
      wire(ctx, src, Message.response(retry, 491, "Pending"))
      if ctx.method == "INVITE", do: assert({%{method: "ACK"}, _} = packet(ctx))
      assert {%{method: "BYE"}, _} = packet(ctx)
    end
  end

  @spec automatic(map(), binary()) ::
          {Sipper.Call.t(), :inet.port_number(), Message.t(), Message.t()}
  defp automatic(ctx, method) do
    {:ok, call} =
      Sipper.call(ctx.ua, ctx.uri,
        offer: "approved",
        update: method == "UPDATE",
        session_timer: [interval: 120, reuse_local_offer: true]
      )

    {inv, src} = packet(ctx)

    wire(
      ctx,
      src,
      success(ctx, inv, [{"Allow", "INVITE, UPDATE"}, {"Session-Expires", "120;refresher=uac"}])
    )

    assert {%{method: "ACK"}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500
    Sipper.TestSessionClock.advance(call, 60_000)
    assert {%{method: ^method} = req, _} = packet(ctx)
    {call, src, req, inv}
  end

  @tag :automatic_glare
  test "a deferred automatic re-INVITE preserves its preview exchange", ctx do
    {call, src, first, inv} = automatic(ctx, "INVITE")

    wire(
      ctx,
      src,
      Message.response(first, 183, "Progress") |> Message.set_body("preview", "application/sdp")
    )

    assert_receive {:sipper_call, ^call, {:answer, "a", exchange, :preview, _}}, 500
    req = incoming(ctx, inv, src, 1, [])
    :sys.suspend(call.flow)

    try do
      reject_interval(ctx, src, first, 150)

      wire(
        ctx,
        src,
        %{req | method: "INVITE"}
        |> Message.put_first("CSeq", "1 INVITE")
        |> Message.set_body("offer", "application/sdp")
      )

      assert {%{status: 100}, _} = packet(ctx)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
    :ok = Sipper.reject(call, x, :unacceptable)
    assert {%{status: 488}, _} = packet(ctx)
    wire(ctx, src, %{req | method: "ACK"} |> Message.put_first("CSeq", "1 ACK"))

    assert {%{method: "INVITE"} = retry, _} = packet(ctx)

    wire(
      ctx,
      src,
      Message.response(retry, 200, "OK", [
        {"Contact", "<#{ctx.uri}>"},
        {"Session-Expires", "150;refresher=uas"}
      ])
      |> Message.set_body("preview", "application/sdp")
    )

    assert {%{method: "ACK"}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:answer_confirmed, "a", ^exchange, :final}}, 500
  end

  @tag :defer_budget
  test "a 422 retry waiting for a peer ACK retains its budget", ctx do
    {call, inv, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
    Sipper.TestSessionClock.advance(call, 60_000)
    assert {%{method: "UPDATE"} = first, _} = packet(ctx)
    req = incoming(ctx, inv, src, 1, [])
    :sys.suspend(call.flow)

    try do
      reject_interval(ctx, src, first, 150)

      wire(
        ctx,
        src,
        %{req | method: "INVITE"}
        |> Message.put_first("CSeq", "1 INVITE")
        |> Message.set_body("offer", "application/sdp")
      )

      assert {%{status: 100}, _} = packet(ctx)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
    :ok = Sipper.reject(call, x, :unacceptable)
    assert {%{status: 488}, _} = packet(ctx)
    wire(ctx, src, %{req | method: "ACK"} |> Message.put_first("CSeq", "1 ACK"))

    for minimum <- [180, 210] do
      assert {%{method: "UPDATE"} = retry, _} = packet(ctx)
      reject_interval(ctx, src, retry, minimum)
    end

    assert {%{method: "BYE"}, _} = packet(ctx)
  end

  for origin <- [:incoming, :reinvite, :update] do
    @tag defer_budget: true, origin: origin
    test "#{origin} cannot renew an expired local grant", ctx do
      {call, inv, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
      assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500

      req =
        case ctx.origin do
          :incoming ->
            incoming(ctx, inv, src, 1, [
              {"Supported", "timer"},
              {"Session-Expires", "120;refresher=uac"}
            ])

          :reinvite ->
            {:ok, _} = Sipper.reoffer(call, "more")
            elem(packet(ctx), 0)

          :update ->
            {:ok, _} = Sipper.update(call, "a", offer: :none)
            elem(packet(ctx), 0)
        end

      :sys.replace_state(call.flow, fn state ->
        put_in(state.session.expires_at, System.monotonic_time(:millisecond) - 1)
      end)

      if ctx.origin == :incoming do
        wire(ctx, src, req)
        assert {%{status: 200}, _} = packet(ctx)
      else
        response =
          Message.response(req, 200, "OK", [
            {"Contact", "<#{ctx.uri}>"},
            {"Session-Expires", "120;refresher=uas"}
          ])

        if ctx.origin == :reinvite do
          wire(ctx, src, Message.set_body(response, "answer", "application/sdp"))
          assert {%{method: "ACK"}, _} = packet(ctx)
        else
          wire(ctx, src, response)
        end
      end

      refute_receive {:sipper_call, ^call, {:session, :remote, _, _}}, 100
      assert {%{method: "BYE"}, _} = packet(ctx)
    end
  end

  @tag :cross_auto
  test "an automatic UPDATE retains its grant through a rejected crossed UPDATE", ctx do
    {call, inv, src} = established(ctx, [{"Session-Expires", "120;refresher=uac"}])
    assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500
    Sipper.TestSessionClock.advance(call, 60_000)
    assert {%{method: "UPDATE"} = req, _} = packet(ctx)

    wire(
      ctx,
      src,
      incoming(ctx, inv, src, 1, [
        {"Supported", "timer"},
        {"Session-Expires", "180;refresher=uac"}
      ])
    )

    assert {%{status: 491}, _} = packet(ctx)
    refute_received {:sipper_call, ^call, {:session, :remote, 180, _}}
    wire(ctx, src, Message.response(req, 200, "OK", [{"Session-Expires", "120;refresher=uac"}]))
    assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500
  end

  for method <- [:update, :reinvite, :refresh] do
    @tag timer_auth: method
    test "#{method} retains sequence and scoped challenge budget across 422", ctx do
      ua = timer_account(ctx)

      {call, _, src} = established(%{ctx | ua: ua}, [{"Session-Expires", "120;refresher=uac"}])
      assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500

      case ctx.timer_auth do
        :update -> {:ok, _} = Sipper.update(call, "a", offer: :none)
        :reinvite -> {:ok, _} = Sipper.reoffer(call, "approved")
        :refresh -> Sipper.TestSessionClock.advance(call, 60_000)
      end

      {req, _} = packet(ctx)

      wire(
        ctx,
        src,
        Message.response(req, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab", nonce="test1", qop="auth")}
        ])
      )

      if ctx.timer_auth == :reinvite, do: assert({%{method: "ACK"}, _} = packet(ctx))
      {signed, _} = packet(ctx)
      assert signed.method == req.method
      assert Message.get(signed, "Authorization") =~ "Digest"
      assert Message.cseq(signed) == {3, req.method}
      assert signed.body == req.body
      reject_interval(ctx, src, signed, 150)
      {retry, _} = packet(ctx)
      assert Message.cseq(retry) == {4, req.method}
      refute Message.get(retry, "Authorization")
      assert Message.get(retry, "Min-SE") == "150"

      wire(
        ctx,
        src,
        Message.response(retry, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab", nonce="test2", stale=true, qop="auth")}
        ])
      )

      if ctx.timer_auth == :reinvite, do: assert({%{method: "ACK"}, _} = packet(ctx))
      {last, _} = packet(ctx)
      assert Message.cseq(last) == {5, req.method}
      assert Message.get(last, "Authorization") =~ "test2"

      response =
        Message.response(last, 200, "OK", [
          {"Contact", "<#{ctx.uri}>"},
          {"Session-Expires", "150;refresher=uas"}
        ])

      if ctx.timer_auth == :reinvite do
        wire(ctx, src, Message.set_body(response, "answer", "application/sdp"))
        assert {%{method: "ACK"}, _} = packet(ctx)
      else
        wire(ctx, src, response)
      end

      assert_receive {:sipper_call, ^call, {:session, :remote, 150, _}}, 500
      :ok = Sipper.hangup(call)
      assert {%{method: "BYE"} = bye, _} = packet(ctx)
      assert Message.cseq(bye) == {6, "BYE"}
    end
  end

  @tag :defer_auth
  test "a deferred 422 cannot reopen a rejected challenge", ctx do
    {call, inv, src} =
      established(%{ctx | ua: timer_account(ctx)}, [{"Session-Expires", "120;refresher=uac"}])

    Sipper.TestSessionClock.advance(call, 60_000)
    assert {%{method: "UPDATE"} = first, _} = packet(ctx)
    wire(ctx, src, timer_challenge(first))
    assert {%{method: "UPDATE"} = signed, _} = packet(ctx)
    assert Message.get(signed, "Authorization") =~ "Digest"
    req = incoming(ctx, inv, src, 1, [])
    :sys.suspend(call.flow)

    try do
      reject_interval(ctx, src, signed, 150)

      wire(
        ctx,
        src,
        %{req | method: "INVITE"}
        |> Message.put_first("CSeq", "1 INVITE")
        |> Message.set_body("offer", "application/sdp")
      )

      assert {%{status: 100}, _} = packet(ctx)
    after
      :sys.resume(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
    :ok = Sipper.reject(call, x, :unacceptable)
    assert {%{status: 488}, _} = packet(ctx)
    wire(ctx, src, %{req | method: "ACK"} |> Message.put_first("CSeq", "1 ACK"))

    assert {%{method: "UPDATE"} = retry, _} = packet(ctx)
    wire(ctx, src, timer_challenge(retry))
    assert {%{method: "BYE"}, _} = packet(ctx)
  end

  for method <- [:update, :reinvite], setup <- [:none, :missing, :proxy, :unknown] do
    @tag auth_hold: true, operation: method, setup_auth: setup
    test "#{method} reports #{setup} challenge disposition", ctx do
      ua = if ctx.setup_auth == :missing, do: ctx.ua, else: timer_account(ctx)
      auth = if ctx.setup_auth == :none, do: :none, else: :account

      {:ok, call} =
        Sipper.call(ua, ctx.uri,
          offer: "opaque",
          auth: auth,
          update: true,
          session_timer: [interval: 180]
        )

      {inv, src} = packet(ctx)
      wire(ctx, src, success(ctx, inv, [{"Allow", "UPDATE, INVITE"}]))
      assert {%{method: "ACK"}, _} = packet(ctx)
      assert_receive {:sipper_call, ^call, {:connected, _}}, 500

      {:ok, x} =
        if ctx.operation == :update,
          do: Sipper.update(call, "a", offer: :none),
          else: Sipper.reoffer(call, "new")

      {req, _} = packet(ctx)

      {response, kind} =
        case ctx.setup_auth do
          :proxy ->
            {Message.response(req, 407, "Proxy", [
               {"Proxy-Authenticate", ~s(Digest realm="lab", nonce="test", qop="auth")}
             ]), :auth_scope}

          :unknown ->
            {Message.response(req, 401, "Unauthorized", [
               {"WWW-Authenticate", ~s(Digest realm="other", nonce="test", qop="auth")}
             ]), :auth_scope}

          _ ->
            {timer_challenge(req), :auth_required}
        end

      wire(ctx, src, response)
      if ctx.operation == :reinvite, do: assert({%{method: "ACK"}, _} = packet(ctx))
      assert_receive {:sipper_call, ^call, {:change, "a", ^x, {:failed, error}}}, 500
      assert {error.kind, error.stage, error.status} == {kind, :authenticate, response.status}
    end
  end

  for method <- [:update, :reinvite, :refresh] do
    @tag auth_hold: true, operation: method
    test "signed #{method} observes the newest dialog floor and role", ctx do
      {call, inv, src} =
        established(%{ctx | ua: timer_account(ctx)}, [{"Session-Expires", "120;refresher=uac"}])

      assert_receive {:sipper_call, ^call, {:session, :local, 120, _}}, 500

      case ctx.operation do
        :update -> {:ok, _} = Sipper.update(call, "a", offer: :none)
        :reinvite -> {:ok, _} = Sipper.reoffer(call, "approved")
        :refresh -> Sipper.TestSessionClock.advance(call, 60_000)
      end

      {first, _} = packet(ctx)
      reject_interval(ctx, src, first, 150)
      {req, _} = packet(ctx)

      wire(
        ctx,
        src,
        incoming(ctx, inv, src, 1, [
          {"Supported", "timer"},
          {"Session-Expires", "200;refresher=uac"},
          {"Min-SE", "180"}
        ])
      )

      {peer, _} = packet(ctx)
      assert peer.status == if(ctx.operation == :reinvite, do: 200, else: 491)
      wire(ctx, src, timer_challenge(req))
      if ctx.operation == :reinvite, do: assert({%{method: "ACK"}, _} = packet(ctx))
      {signed, _} = packet(ctx)
      assert Message.get(signed, "Min-SE") == "180"
      expected = if ctx.operation == :reinvite, do: "200;refresher=uas", else: "180;refresher=uac"
      assert Message.get(signed, "Session-Expires") == expected
      assert Message.get(signed, "Authorization") =~ "Digest"

      response =
        Message.response(signed, 200, "OK", [
          {"Contact", "<#{ctx.uri}>"},
          {"Session-Expires", "180;refresher=uas"}
        ])

      if ctx.operation == :reinvite do
        wire(ctx, src, Message.set_body(response, "reply", "application/sdp"))
        assert {%{method: "ACK"}, _} = packet(ctx)
      else
        wire(ctx, src, response)
      end

      assert_receive {:sipper_call, ^call, {:session, :remote, 180, _}}, 500
    end
  end

  @spec timer_challenge(Message.t()) :: Message.t()
  defp timer_challenge(req) do
    Message.response(req, 401, "Unauthorized", [
      {"WWW-Authenticate", ~s(Digest realm="lab", nonce="test1", qop="auth")}
    ])
  end

  @spec timer_account(map()) :: pid()
  defp timer_account(ctx) do
    variable = "SIPPER_TEST_TIMER_#{System.unique_integer([:positive])}"
    System.put_env(variable, "lab-only")
    on_exit(fn -> System.delete_env(variable) end)
    {:ok, port} = :inet.port(ctx.s)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "caller",
        service: "sip:127.0.0.1:#{port}",
        source: {:env, variable}
      )

    {:ok, ua} =
      Sipper.start_link(
        account: Keyword.merge(ctx.account, credentials: [credential], profile: :loopback_lab)
      )

    ua
  end

  @spec established(map(), [{binary(), binary()}]) ::
          {Sipper.Call.t(), Message.t(), :inet.port_number()}
  defp established(ctx, fields) do
    {:ok, call} =
      Sipper.call(ctx.ua, ctx.uri,
        offer: "opaque",
        update: true,
        session_timer: [interval: 180, min_se: 100]
      )

    {inv, src} = packet(ctx)
    wire(ctx, src, success(ctx, inv, [{"Allow", "UPDATE, INVITE"} | fields]))
    assert {%{method: "ACK"}, _} = packet(ctx)
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500
    {call, inv, src}
  end

  @spec incoming(map(), Message.t(), :inet.port_number(), pos_integer(), [{binary(), binary()}]) ::
          Message.t()
  defp incoming(ctx, inv, src, n, fields) do
    {:ok, port} = :inet.port(ctx.s)

    request =
      Message.request("UPDATE", "sip:caller@127.0.0.1:#{src}")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{port};branch=z9hG4bKtim#{n};rport")
      |> Message.add("To", Message.get(inv, "From"))
      |> Message.add("From", Message.get(inv, "To") <> ";tag=a")
      |> Message.add("Call-ID", Message.call_id(inv))
      |> Message.add("CSeq", "#{n} UPDATE")
      |> Message.add("Contact", "<#{ctx.uri}>")
      |> Message.add("Max-Forwards", "70")

    Enum.reduce(fields, request, fn {name, value}, req -> Message.add(req, name, value) end)
  end

  @spec packet(map()) :: {Message.t(), :inet.port_number()}
  defp packet(ctx) do
    assert {:ok, {@ip, src, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    {Message.parse!(raw, framing: :datagram), src}
  end

  @spec wire(map(), :inet.port_number(), Message.t()) :: :ok
  defp wire(ctx, src, msg), do: :ok = :gen_udp.send(ctx.s, @ip, src, Message.encode(msg))

  @spec success(map(), Message.t(), [{binary(), binary()}]) :: Message.t()
  defp success(ctx, inv, headers) do
    Message.response(inv, 200, "OK", [{"Contact", "<#{ctx.uri}>"} | headers])
    |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")
    |> Message.set_body("answer", "application/sdp")
  end
end
