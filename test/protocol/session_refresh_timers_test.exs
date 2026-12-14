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
