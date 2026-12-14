defmodule Sipper.Protocol.ManagedTransferTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  @ip {127, 0, 0, 1}
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"
  @target "sip:target@elsewhere.test"

  setup ctx do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    service = "sip:127.0.0.1:#{port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]

    config = [
      aor: "sip:600@127.0.0.1",
      registrar: service,
      outbound: policy,
      profile: :loopback_lab,
      t1: ctx[:t1] || 500,
      next_hop: {@ip, port}
    ]

    parent = self()

    receiver =
      if ctx[:receiver] == :worker,
        do:
          spawn_link(fn ->
            receive do
              msg -> send(parent, msg)
            end
          end),
        else: if(ctx[:receiver], do: self())

    {:ok, ua} =
      Sipper.Account.start_link(
        [account: config, refer_owner: receiver],
        fn _, _ -> {:error, :nodata} end
      )

    {:ok, b} = Sipper.register(ua)
    {src, reg} = packet(s)
    local = "sip:local@127.0.0.1:#{port};gr=local"
    peer = "sip:peer@127.0.0.1:#{port}"
    remote = if ctx[:plain], do: peer, else: peer <> ";gr=peer"
    grant = if ctx[:no_local], do: "", else: ~s(;pub-gruu="#{local}")

    headers = [
      {"Contact", Message.get(reg, "Contact") <> grant},
      {"Expires", "120"},
      {"Require", "outbound"}
    ]

    wire(s, src, Message.response(reg, 200, "OK", headers))
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    parent = self()

    owner =
      if ctx[:secondary],
        do:
          spawn_link(fn ->
            {:ok, call} = Sipper.call(ua, peer, offer: "first", transfer: true)
            send(parent, {:call, call})

            receive do
              {:sipper_call, ^call, {:connected, "leg"}} ->
                send(parent, {:sipper_call, call, {:connected, "leg"}})
                send(parent, Sipper.refer(call, @target))

                receive do
                  :stop -> :ok
                end
            end
          end)

    call =
      if owner do
        assert_receive {:call, call}, 500
        call
      else
        {:ok, call} = Sipper.call(ua, peer, offer: "first", transfer: !ctx[:disabled])
        call
      end

    {^src, inv} = packet(s)

    response =
      Message.response(inv, 200, "OK", [
        {"Contact", "<#{remote}>"},
        {"Supported", if(ctx[:unsupported], do: "gruu", else: "gruu, tdialog")}
      ])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=leg")
      |> Message.set_body("answer", "application/sdp")

    wire(s, src, response)
    {^src, %{method: "ACK"}} = packet(s)
    assert_receive {:sipper_call, ^call, {:connected, "leg"}}, 500

    %{
      owner: owner,
      s: s,
      src: src,
      port: port,
      ua: ua,
      call: call,
      inv: inv,
      local: local,
      remote: remote,
      b: b
    }
  end

  @spec packet(port()) :: {:inet.port_number(), Message.t()}
  defp packet(s) do
    assert {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 1000)
    {src, Message.parse!(raw)}
  end

  @spec wire(port(), :inet.port_number(), Message.t()) :: :ok
  defp wire(s, src, message), do: :ok = :gen_udp.send(s, @ip, src, Message.encode(message))

  for {mode, kind} <- [
        disabled: :refer_denied,
        unsupported: :refer_denied,
        no_local: :no_gruu,
        plain: :no_gruu
      ] do
    @tag [{mode, true}, {:kind, kind}]
    test "decline #{mode} without a write", ctx do
      assert {:error, %{kind: kind}} = Sipper.refer(ctx.call, @target)
      assert kind == ctx.kind
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
    end
  end

  test "reject a different owner, unapproved options, URI headers and passwords", ctx do
    assert {:error, %{kind: :not_owner}} =
             Task.async(fn -> Sipper.refer(ctx.call, @target) end) |> Task.await()

    assert {:error, %{kind: :invalid_option}} =
             Sipper.refer(ctx.call, @target, replaces: ctx.call)

    for bad <- [
          @target <> "?Replaces=one",
          "sip:a:b@host",
          @target <> ";method=BYE",
          @target <> "\r\nX: bad"
        ] do
      assert {:error, %{kind: :invalid_target}} = Sipper.refer(ctx.call, bad)
    end

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
  end

  @spec refer(map()) :: {term(), Message.t()}
  defp refer(ctx) do
    assert {:ok, t} = Sipper.refer(ctx.call, @target)
    refute inspect(t) =~ "peer"
    {src, req} = packet(ctx.s)
    assert src == ctx.src
    assert req.method == "REFER"
    assert req.request_uri == ctx.remote
    assert Message.get_all(req, "Refer-To") == ["<#{@target}>"]
    assert Message.get(req, "Contact") == "<#{ctx.local}>"
    assert Message.get(req, "Require") == "tdialog"
    refute Message.get(req, "Authorization")
    refute Message.get(req, "Refer-Sub")
    refute Message.to_tag(req)
    refute Message.call_id(req) == Message.call_id(ctx.inv)
    refute Message.from_tag(req) == Message.from_tag(ctx.inv)

    assert Message.get(req, "Target-Dialog") ==
             "#{Message.call_id(ctx.inv)};local-tag=leg;remote-tag=#{Message.from_tag(ctx.inv)}"

    {t, req}
  end

  @spec final(map(), Message.t(), pos_integer()) :: :ok
  defp final(ctx, req, code) do
    response =
      Message.response(req, code, "Final")
      |> Message.put_first("To", Message.get(req, "To") <> ";tag=sub")

    wire(ctx.s, ctx.src, response)
  end

  @spec notify(map(), Message.t(), pos_integer(), pos_integer()) :: Message.t()
  defp notify(ctx, req, n, status) do
    state = if status < 200, do: "active;expires=60", else: "terminated;reason=noresource"

    Message.request("NOTIFY", ctx.local)
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{ctx.port};branch=z9hG4bK-n#{n};rport")
    |> Message.add("From", Message.get(req, "To") <> ";tag=sub")
    |> Message.add("To", Message.get(req, "From"))
    |> Message.add("Call-ID", Message.call_id(req))
    |> Message.add("CSeq", "#{n} NOTIFY")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("Event", "refer;id=1")
    |> Message.add("Subscription-State", state)
    |> Message.add("Contact", "<#{ctx.remote}>")
    |> Message.set_body("SIP/2.0 #{status} Action\r\n", "message/sipfrag")
  end

  @spec deliver(map(), Message.t(), pos_integer()) :: :ok
  defp deliver(ctx, msg, code) do
    wire(ctx.s, ctx.src, msg)
    {src, %{status: ^code}} = packet(ctx.s)
    assert src == ctx.src
    :ok
  end

  for status <- [200, 202] do
    @tag status: status
    test "early NOTIFY and duplicate before #{status}, then failed target", ctx do
      {t, req} = refer(ctx)
      assert {:error, %{kind: :refer_denied}} = Sipper.refer(ctx.call, @target)
      progress = notify(ctx, req, 1, 180)
      deliver(ctx, progress, 200)
      deliver(ctx, progress, 200)
      refute_received {:sipper_transfer, ^t, _}
      final(ctx, req, ctx.status)
      assert_receive {:sipper_transfer, ^t, :accepted}, 500
      assert_receive {:sipper_transfer, ^t, {:progress, 180}}, 500
      deliver(ctx, notify(ctx, req, 2, 486), 200)

      assert_receive {:sipper_transfer, ^t,
                      {:ended, {:failed, %{kind: :sip_final, status: 486}}}},
                     500

      refute_received {:sipper_transfer, ^t, _}
      refute_received {:sipper_call, _, {:ending, _}}
    end
  end

  test "a rejection supersedes an early success", ctx do
    {t, req} = refer(ctx)
    deliver(ctx, notify(ctx, req, 1, 200), 200)
    final(ctx, req, 403)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 403}}}}, 500
    refute_received {:sipper_transfer, ^t, _}
  end

  test "wrong id and tag cannot consume the transfer after acceptance", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    deliver(ctx, notify(ctx, req, 1, 200) |> Message.put("Event", "refer;id=9"), 481)

    deliver(
      ctx,
      notify(ctx, req, 2, 200) |> Message.put("From", Message.get(req, "To") <> ";tag=other"),
      481
    )

    refute_received {:sipper_transfer, ^t, _}
    ok = notify(ctx, req, 3, 200)
    deliver(ctx, ok, 200)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
    deliver(ctx, ok, 200)
    refute_received {:sipper_transfer, ^t, _}
  end

  test "a different source cannot reserve a matching transaction", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    ok = notify(ctx, req, 1, 200)
    {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    deliver(%{ctx | s: other}, ok, 481)
    refute_received {:sipper_transfer, ^t, _}
    deliver(ctx, ok, 200)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
  end

  test "expiry before acceptance cannot outrank a rejection", ctx do
    {t, req} = refer(ctx)

    deliver(
      ctx,
      notify(ctx, req, 1, 100) |> Message.put("Subscription-State", "pending;expires=0"),
      200
    )

    refute_receive {:sipper_transfer, ^t, _}, 50
    final(ctx, req, 403)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 403}}}}, 500
  end

  test "an accepted transfer survives the original BYE and ignores stale CSeq", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    :ok = Sipper.hangup(ctx.call)
    {_, %{method: "BYE"} = bye} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(bye, 200, "OK"))
    deliver(ctx, notify(ctx, req, 3, 180), 200)
    assert_receive {:sipper_transfer, ^t, {:progress, 180}}, 500
    deliver(ctx, notify(ctx, req, 2, 200), 500)
    deliver(ctx, notify(ctx, req, 4, 200) |> Message.put("Event", "refer"), 200)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
  end

  @tag t1: 10
  test "Timer N ends an accepted transfer without NOTIFY", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 202)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :notify_timeout}}}}, 1500
  end

  test "progress overflow fails once after acceptance", ctx do
    {t, req} = refer(ctx)
    for n <- 1..33, do: deliver(ctx, notify(ctx, req, n, 100 + n), 200)
    refute_received {:sipper_transfer, ^t, _}
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :invalid_notify}}}}, 500
    refute_received {:sipper_transfer, ^t, _}
  end

  test "malformed matched evidence is pending until acceptance", ctx do
    {t, req} = refer(ctx)
    deliver(ctx, notify(ctx, req, 1, 180) |> Message.put("Subscription-State", "terminated"), 400)
    refute_received {:sipper_transfer, ^t, _}
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :invalid_notify}}}}, 500
  end

  test "a public transfer reference cannot supply endpoint acceptance", ctx do
    {t, req} = refer(ctx)
    entry = :sys.get_state(ctx.ua).transfers[t.ref]
    send(entry.endpoint, {:sipper, t.ref, {:response, Message.response(req, 200, "OK")}})
    refute_receive {:sipper_transfer, ^t, _}, 50
    final(ctx, req, 403)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 403}}}}, 500
  end

  test "account close includes a transfer pending endpoint retirement", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    entry = :sys.get_state(ctx.ua).transfers[t.ref]
    :ok = :sys.suspend(entry.endpoint)
    assert {:error, %{kind: :drain_incomplete, incomplete: refs}} = Sipper.close(ctx.ua, 100)
    assert t.ref in refs
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :closing}}}}, 500
    refute_received {:sipper_transfer, ^t, _}
  end

  test "the account monitor is available on the transfer handle", ctx do
    {t, _req} = refer(ctx)
    assert is_reference(Sipper.monitor(t))
  end

  @tag t1: 10
  test "unanswered REFER takes precedence over an early success", ctx do
    {t, req} = refer(ctx)
    deliver(ctx, notify(ctx, req, 1, 200), 200)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :timer_f}}}}, 1500
    refute_received {:sipper_transfer, ^t, _}
  end

  @tag :secondary
  test "owner loss retires the subscription before a late success", ctx do
    assert_receive {:ok, %Sipper.Transfer{} = transfer}, 500
    {_, %{method: "REFER"} = req} = packet(ctx.s)
    entry = :sys.get_state(ctx.ua).transfers[transfer.ref]
    final(ctx, req, 200)
    send(ctx.owner, :stop)
    {_, %{method: "BYE"} = bye} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(bye, 200, "OK"))
    assert :sys.get_state(ctx.ua).transfers == %{}
    assert :sys.get_state(entry.endpoint).routing.subscriptions == %{}
    deliver(ctx, notify(ctx, req, 1, 200), 481)
  end

  test "a notification pins its tag before a different accepting response", ctx do
    {t, req} = refer(ctx)
    first = Message.put(notify(ctx, req, 1, 100), "From", Message.get(req, "To") <> ";tag=first")
    deliver(ctx, first, 200)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    assert_receive {:sipper_transfer, ^t, {:progress, 100}}, 500
    deliver(ctx, notify(ctx, req, 2, 200), 481)
    deliver(ctx, Message.put(notify(ctx, req, 3, 200), "From", Message.get(first, "From")), 200)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
  end

  @spec incoming(map()) :: Message.t()
  defp incoming(ctx) do
    Message.request("REFER", ctx.local)
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{ctx.port};branch=z9hG4bK-inc;rport")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", Message.get(ctx.inv, "To") <> ";tag=initiator")
    |> Message.add("To", "<#{ctx.local}>")
    |> Message.add("Call-ID", "incoming@example.test")
    |> Message.add("CSeq", "7 REFER")
    |> Message.add("Contact", "<#{ctx.remote}>")
    |> Message.add(
      "Target-Dialog",
      "#{Message.call_id(ctx.inv)};local-tag=#{Message.from_tag(ctx.inv)};remote-tag=leg"
    )
    |> Message.add("Require", "tdialog")
    |> Message.add("Refer-To", "<sip:other@127.0.0.1>")
  end

  test "inbound transfer is off by default", ctx do
    deliver(ctx, incoming(ctx), 403)
    refute_received {:sipper_refer, _, _}
  end

  for {field, value, status} <- [
        {"Refer-To", nil, 400},
        {"r", "<sip:other@127.0.0.1>", 400},
        {"Refer-To", "<sip:other@elsewhere.test>", 403},
        {"Refer-To", "<sip:other@127.0.0.1?Replaces=unrelated>", 403},
        {"Refer-Sub", "false", 403},
        {"Target-Dialog", "other;local-tag=tag;remote-tag=leg", 403},
        {"From", "<sip:someone@127.0.0.1>;tag=initiator", 403},
        {"To", "<sip:someone@127.0.0.1>", 403}
      ] do
    @tag receiver: true, field: field, value: value, status: status
    test "deny #{field} #{inspect(value)} without an application decision", ctx do
      req =
        case ctx.field do
          "r" -> Message.add(incoming(ctx), "r", ctx.value)
          _ when is_nil(ctx.value) -> Message.delete(incoming(ctx), ctx.field)
          _ -> Message.put(incoming(ctx), ctx.field, ctx.value)
        end

      deliver(ctx, req, ctx.status)
      refute_received {:sipper_refer, _, _}
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 30)
    end
  end

  @tag :receiver
  test "only the designated owner can decline a compact REFER and duplicates replay", ctx do
    req = incoming(ctx) |> Message.delete("Refer-To") |> Message.add("r", "<sip:other@127.0.0.1>")
    wire(ctx.s, ctx.src, req)
    assert_receive {:sipper_refer, t, {:requested, related, target, deadline}}, 500
    assert related == ctx.call
    assert Sipper.Target.uri(target) == "sip:other@127.0.0.1"
    refute inspect(target) =~ "other"
    assert deadline > System.monotonic_time(:millisecond)

    assert {:error, %{kind: :not_owner}} =
             Task.async(fn -> Sipper.decline_refer(t) end) |> Task.await()

    assert :ok = Sipper.decline_refer(t)
    assert {_, %{status: 603}} = packet(ctx.s)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :refer_denied}}}}, 500
    deliver(ctx, req, 603)
    refute_received {:sipper_refer, _, _}
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 30)
  end

  @tag receiver: :worker
  test "a decision owner exiting before approval creates no call", ctx do
    wire(ctx.s, ctx.src, incoming(ctx))
    assert_receive {:sipper_refer, _, {:requested, _, _, _}}, 500
    assert {_, %{status: 603}} = packet(ctx.s)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
  end

  @tag receiver: true, t1: 5
  test "an unanswered decision expires within the transaction budget", ctx do
    wire(ctx.s, ctx.src, incoming(ctx))
    assert_receive {:sipper_refer, t, {:requested, _, _, deadline}}, 500
    assert deadline <= System.monotonic_time(:millisecond) + 320
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :refer_denied}}}}, 1000
    {_, response} = packet(ctx.s)

    if response.status == 100 do
      assert {_, %{status: 603}} = packet(ctx.s)
    else
      assert response.status == 603
    end

    assert {:error, %{kind: :stale_handle}} = Sipper.decline_refer(t)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 30)
  end

  @tag :receiver
  test "the exact registered Contact can receive a retargeted request", ctx do
    [route] = :sys.get_state(ctx.ua).bindings[ctx.b.ref].routes
    wire(ctx.s, ctx.src, %{incoming(ctx) | request_uri: route.registered_contact})
    assert_receive {:sipper_refer, t, {:requested, _, _, _}}, 500
    assert :ok = Sipper.decline_refer(t)
    assert {_, %{status: 603}} = packet(ctx.s)
  end
end
