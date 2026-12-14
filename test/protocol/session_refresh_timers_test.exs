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

  for minima <- [[], ["90"], ["91", "100"], ["120x"], ["-1"]] do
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
