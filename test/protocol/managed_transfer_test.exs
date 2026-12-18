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
      if ctx[:receiver] in [:worker, :acceptor],
        do:
          spawn_link(fn ->
            receive do
              {:sipper_refer, t, _} when ctx.receiver == :acceptor ->
                send(parent, {:admitted, self(), Sipper.accept_refer(t, offer: "other")})

                receive do
                  :exit -> :ok
                end

              msg ->
                send(parent, msg)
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
        {:ok, call} =
          Sipper.call(ua, peer, offer: "first", update: true, transfer: !ctx[:disabled])

        call
      end

    {^src, inv} = packet(s)

    response =
      Message.response(inv, 200, "OK", [
        {"Contact", "<#{remote}>"},
        {"Allow", "UPDATE"},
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
    deliver(ctx, notify(ctx, req, 0, 100), 200)
    assert_receive {:sipper_transfer, ^t, {:progress, 100}}, 500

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

  test "a first notification may select a tag different from REFER acceptance", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    other = Message.put(notify(ctx, req, 1, 200), "From", Message.get(req, "To") <> ";tag=first")
    deliver(ctx, other, 200)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
  end

  test "an active notification cannot extend a pending one second lease", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500

    deliver(
      ctx,
      Message.put(notify(ctx, req, 1, 100), "Subscription-State", "pending;expires=1"),
      200
    )

    deliver(ctx, notify(ctx, req, 2, 180), 200)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :notify_timeout}}}}, 1600
  end

  test "unsupported extensions and malformed routes cannot confirm an action", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    deliver(ctx, Message.add(notify(ctx, req, 1, 200), "Require", "unknown"), 420)
    refute_received {:sipper_transfer, ^t, _}
    deliver(ctx, Message.add(notify(ctx, req, 2, 200), "Record-Route", "<>"), 400)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :invalid_notify}}}}, 500
  end

  test "terminal replay is restricted to the original source", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    msg = notify(ctx, req, 1, 200)
    deliver(ctx, msg, 200)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
    {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    wire(other, ctx.src, msg)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
    deliver(ctx, msg, 200)
  end

  @spec grant(map(), Message.t(), :inet.port_number(), binary()) :: :ok
  defp grant(ctx, reg, src, local) do
    wire(
      ctx.s,
      src,
      Message.response(reg, 200, "OK", [
        {"Contact", Message.get(reg, "Contact") <> ~s(;pub-gruu="#{local}")},
        {"Expires", "120"},
        {"Service-Route", "<sip:new.example.test;lr>"},
        {"Require", "outbound"}
      ])
    )
  end

  @spec loss(map()) :: map()
  defp loss(ctx) do
    b = ctx.b
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:probe, f.endpoint, 1, f.physical, :failed})
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    f
  end

  @spec rotate(map()) :: pos_integer()
  defp rotate(ctx) do
    b = ctx.b
    f = loss(ctx)
    [down] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, down.recovery, {:recover, 1, f.physical}})
    {fresh, %{method: "REGISTER"} = reg} = packet(ctx.s)
    refute fresh == ctx.src
    grant(ctx, reg, fresh, ctx.local)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    fresh
  end

  for step <- [:response, :notify, :replay] do
    @tag rotate: step
    test "pin UDP through replacement before #{step}", ctx do
      {t, req} = refer(ctx)
      msg = notify(ctx, req, 1, 200)

      if ctx.rotate != :response do
        final(ctx, req, 200)
        assert_receive {:sipper_transfer, ^t, :accepted}, 500
      end

      if ctx.rotate == :replay do
        deliver(ctx, msg, 200)
        assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
      end

      fresh = rotate(ctx)

      if ctx.rotate == :response do
        final(%{ctx | src: fresh}, req, 200)
        refute_receive {:sipper_transfer, ^t, :accepted}, 50
        final(ctx, req, 200)
        assert_receive {:sipper_transfer, ^t, :accepted}, 300
      end

      wire(ctx.s, fresh, msg)
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
      deliver(ctx, msg, 200)

      unless ctx.rotate == :replay,
        do: assert_receive({:sipper_transfer, ^t, {:ended, :succeeded}}, 500)
    end
  end

  @tag t1: 50
  test "a failed Timer E write ends the operation promptly", ctx do
    {t, _} = refer(ctx)
    loss(ctx)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :transport}}}}, 500
  end

  test "endpoint exit ends an accepted subscription", ctx do
    {t, req} = refer(ctx)
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    GenServer.stop(:sys.get_state(ctx.ua).transfers[t.ref].endpoint)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :transport}}}}, 500
  end

  test "successful UPDATE commits the new local GRUU for REFER", ctx do
    b = ctx.b
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    {src, reg} = packet(ctx.s)
    fresh = ctx.local <> "s"
    grant(ctx, reg, src, fresh)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    assert {:ok, x} = Sipper.update(ctx.call, "leg", offer: :none)
    {^src, %{method: "UPDATE"} = up} = packet(ctx.s)
    assert Message.get(up, "Contact") == "<#{fresh}>"
    wire(ctx.s, src, Message.response(up, 200, "OK", [{"Contact", "<#{ctx.remote}>"}]))
    assert_receive {:sipper_call, _, {:change, "leg", ^x, :committed}}, 500
    refer(%{ctx | local: fresh})
  end

  test "renewal of the same identity permits the queued write", ctx do
    b = ctx.b
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    {src, reg} = packet(ctx.s)
    :sys.suspend(b.flow)
    grant(ctx, reg, src, ctx.local)
    wait_for_response(b.flow, 100)
    :sys.suspend(f.endpoint)

    try do
      assert {:ok, _} = Sipper.refer(ctx.call, @target)
      :sys.resume(b.flow)
      assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
      :sys.resume(f.endpoint)
      assert {^src, %{method: "REFER"} = sent} = packet(ctx.s)
      assert Message.get(sent, "Route") == "<sip:new.example.test;lr>"
    after
      :sys.resume(b.flow)
      :sys.resume(f.endpoint)
    end
  end

  @spec wait_for_response(pid(), non_neg_integer()) :: :ok
  defp wait_for_response(_, 0), do: flunk("missing REGISTER response")

  defp wait_for_response(pid, n) do
    {:messages, msgs} = Process.info(pid, :messages)

    unless Enum.any?(msgs, &match?({:sipper, _, {:response, _}}, &1)) do
      Process.sleep(5)
      wait_for_response(pid, n - 1)
    end

    :ok
  end

  @tag :secondary
  test "owner loss keeps retirement visible through a suspended endpoint drain", ctx do
    assert_receive {:ok, %Sipper.Transfer{} = t}, 500
    {_, %{method: "REFER"}} = packet(ctx.s)
    entry = :sys.get_state(ctx.ua).transfers[t.ref]
    :sys.suspend(entry.endpoint)
    monitor = Process.monitor(ctx.owner)
    send(ctx.owner, :stop)
    assert_receive {:DOWN, ^monitor, :process, _, _}, 500
    for _ <- 1..100, :atomics.get(entry.gate, 1) == 0, do: Process.sleep(2)
    assert :atomics.get(entry.gate, 1) == 1
    assert {:error, %{kind: :drain_incomplete, incomplete: refs}} = Sipper.close(ctx.ua, 100)
    assert t.ref in refs
  end

  for {name, value} <- [
        {"Call-ID", "bad id"},
        {"Max-Forwards", "-1"},
        {"Refer-To", "<>"},
        {"Refer-To", "noURI"},
        {"Via", "SIP/2.0/UDP 127.0.0.1;branch=bad:branch;rport"},
        {"Contact", :bare},
        {"From", :malformed},
        {"To", :bare},
        {"Target-Dialog", :quoted}
      ] do
    @tag receiver: true, field: name, bad: value
    test "reject invalid incoming #{name} #{inspect(value)}", ctx do
      req = incoming(ctx)
      raw = Message.get(req, ctx.field)

      bad =
        case ctx.bad do
          :malformed -> raw <> ";bad==x"
          :bare -> String.slice(raw, 1..-2//1)
          :quoted -> String.replace(raw, "remote-tag=leg", ~s(remote-tag="leg"))
          value -> value
        end

      deliver(ctx, Message.put(req, ctx.field, bad), 400)
      refute_received {:sipper_refer, _, _}
    end
  end

  @tag :receiver
  test "reject an unknown required extension before approval", ctx do
    wire(ctx.s, ctx.src, Message.put(incoming(ctx), "Require", "tdialog, unavailable"))
    {_, %{status: 420} = resp} = packet(ctx.s)
    assert Message.get(resp, "Unsupported") == "unavailable"
    refute_received {:sipper_refer, _, _}
  end

  @tag :receiver
  test "escaped transport spelling obeys the same service policy", ctx do
    deliver(
      ctx,
      Message.put(incoming(ctx), "Refer-To", "<sip:other@127.0.0.1;%74ransport=tcp>"),
      403
    )

    refute_received {:sipper_refer, _, _}
  end

  @tag :receiver
  test "allow equivalent escaped UDP transport", ctx do
    wire(
      ctx.s,
      ctx.src,
      Message.put(incoming(ctx), "Refer-To", "<sip:other@127.0.0.1;transport=%75dp>")
    )

    assert_receive {:sipper_refer, t, _}, 500
    assert :ok = Sipper.decline_refer(t)
  end

  @tag :receiver
  test "deny a request from a replacement association", ctx do
    fresh = rotate(ctx)
    deliver(%{ctx | src: fresh}, incoming(ctx), 403)
    refute_received {:sipper_refer, _, _}
  end

  @tag :receiver
  test "a merged REFER does not create another decision", ctx do
    req = incoming(ctx)
    wire(ctx.s, ctx.src, req)
    assert_receive {:sipper_refer, t, _}, 500
    assert :ok = Sipper.decline_refer(t)
    {_, %{status: 603}} = packet(ctx.s)

    deliver(
      ctx,
      Message.put(req, "Via", String.replace(Message.get(req, "Via"), "inc", "inc2")),
      482
    )

    refute_received {:sipper_refer, _, _}
  end

  @tag :receiver
  test "committed remote refresh changes inbound authorization", ctx do
    assert {:ok, x} = Sipper.update(ctx.call, "leg", offer: :none)
    {_, up} = packet(ctx.s)
    fresh = ctx.remote <> "s"
    wire(ctx.s, ctx.src, Message.response(up, 200, "OK", [{"Contact", "<#{fresh}>"}]))
    assert_receive {:sipper_call, _, {:change, "leg", ^x, :committed}}, 500
    wire(ctx.s, ctx.src, incoming(%{ctx | remote: fresh}))
    assert_receive {:sipper_refer, t, _}, 500
    assert :ok = Sipper.decline_refer(t)
  end

  for route <- [
        "<sip:bad..host;lr>",
        "<sip:one.test;lr;lr>",
        "<sip:one.test;lr;transport=udp;TRANSPORT=tcp>"
      ] do
    @tag route: route
    test "do not trust a terminal fragment with #{route}", ctx do
      {t, req} = refer(ctx)
      final(ctx, req, 200)
      assert_receive {:sipper_transfer, ^t, :accepted}, 500
      deliver(ctx, Message.add(notify(ctx, req, 1, 200), "Record-Route", ctx.route), 400)
      assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :invalid_notify}}}}, 500
    end
  end

  @tag t1: 20
  test "a late transaction keeps its receiving port until its own Timer J", ctx do
    endpoint = Sipper.TestUDPTrace.start(:sys.get_state(ctx.call.flow).endpoint)
    {t, req} = refer(ctx)
    first = Sipper.TestUDPTrace.sent_at(endpoint, req)
    # Force Timer E before the final. Only this transaction may repeat.
    {src, repeat} = packet(ctx.s)
    assert src == ctx.src
    assert repeat == req
    assert Sipper.TestUDPTrace.sent_at(endpoint, repeat) > first
    final(ctx, req, 200)
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    check_notify(ctx, notify(ctx, req, 1, 200), 200, req)
    assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
    fresh = rotate(ctx)
    Process.sleep(620)
    late = notify(ctx, req, 2, 200)
    response = check_notify(ctx, late, 481)
    Process.sleep(780)
    wire(ctx.s, fresh, late)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
    assert check_notify(ctx, late, 481) == response
  end

  # Only the first response can race a queued retransmission. Both late
  # 481 checks must consume the very next packet on the original port.
  @spec check_notify(map(), Message.t(), pos_integer(), Message.t() | nil) :: Message.t()
  defp check_notify(ctx, notification, status, queued_refer \\ nil) do
    wire(ctx.s, ctx.src, notification)
    response = notify_reply(ctx, queued_refer, System.monotonic_time(:millisecond) + 1000)
    assert response.status == status
    assert Message.cseq(response) == Message.cseq(notification)
    assert Message.call_id(response) == Message.call_id(notification)
    assert Message.top_via_branch(response) == Message.top_via_branch(notification)
    response
  end

  @spec notify_reply(map(), Message.t() | nil, integer()) :: Message.t()
  defp notify_reply(ctx, refer, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)
    assert remaining > 0
    assert {:ok, {@ip, src, raw}} = :gen_udp.recv(ctx.s, 0, remaining)
    assert src == ctx.src

    case Message.parse!(raw) do
      ^refer -> notify_reply(ctx, refer, deadline)
      response -> response
    end
  end

  for {name, value} <- [{"Contact", "; gr=peer"}, {"To", ";gr = local"}, {"Require", ""}] do
    @tag receiver: true, name: name, value: value
    test "deny malformed #{name} before authorizing a transfer", ctx do
      base =
        case ctx.name do
          "Contact" -> hd(String.split(ctx.remote, ";"))
          "To" -> hd(String.split(ctx.local, ";"))
          _ -> ""
        end

      deliver(ctx, Message.put(incoming(ctx), ctx.name, base <> ctx.value), 400)
      refute_received {:sipper_refer, _, _}
    end
  end

  @tag :receiver
  test "an ACKed re-INVITE updates both transfer identities before CallFlow resumes", ctx do
    b = ctx.b
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    {src, reg} = packet(ctx.s)
    fresh = %{ctx | local: ctx.local <> "s", remote: ctx.remote <> "s"}
    grant(ctx, reg, src, fresh.local)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    assert {:ok, x} = Sipper.reoffer(ctx.call, "second")
    {^src, %{method: "INVITE"} = up} = packet(ctx.s)
    assert Message.get(up, "Contact") == "<#{fresh.local}>"
    :sys.suspend(ctx.call.flow)

    try do
      response =
        Message.response(up, 200, "OK", [{"Contact", "<#{fresh.remote}>"}])
        |> Message.set_body("second answer", "application/sdp")

      wire(ctx.s, src, response)
      {^src, %{method: "ACK"}} = packet(ctx.s)
      wire(ctx.s, src, incoming(fresh))
      assert_receive {:sipper_refer, t, _}, 500
      assert :ok = Sipper.decline_refer(t)
      {^src, %{status: 603}} = packet(ctx.s)
    after
      :sys.resume(ctx.call.flow)
    end

    assert_receive {:sipper_call, _, {:change, "leg", ^x, :committed}}, 500
    refer(fresh)
  end

  for change <- [:route, :identity, :unpublished, :slow, :delayed] do
    @tag first_write: change, t1: if(change in [:slow, :delayed], do: 10, else: 500)
    test "renewal during REFER Via construction checks #{change} before sending", ctx do
      b = ctx.b
      [f] = :sys.get_state(b.flow).flows
      [initial] = :sys.get_state(ctx.ua).bindings[b.ref].routes
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
      {src, reg} = packet(ctx.s)
      :sys.suspend(b.flow)

      local =
        if ctx.first_write in [:route, :slow, :delayed], do: ctx.local, else: ctx.local <> "s"

      grant(ctx, reg, src, local)
      wait_for_response(b.flow, 100)
      parent = self()
      count = :atomics.new(1, [])

      :sys.replace_state(f.endpoint, fn state ->
        %{
          state
          | id_source: fn ->
              if :atomics.add_get(count, 1, 1) == 3 do
                send(parent, :building)

                receive do
                  :proceed -> :ok
                after
                  2000 -> :ok
                end
              end

              state.id_source.()
            end
        }
      end)

      try do
        assert {:ok, t} = Sipper.refer(ctx.call, @target)
        assert_receive :building, 500
        if ctx.first_write == :slow, do: Process.sleep(740)
        if ctx.first_write == :delayed, do: Process.sleep(450)
        if ctx.first_write == :unpublished, do: :sys.suspend(ctx.ua)
        :sys.resume(b.flow)

        if ctx.first_write == :unpublished do
          for _ <- 1..100,
              Sipper.Gruu.contact(Sipper.RegistrationRoute.retry(initial), false) != local,
              do: Process.sleep(5)

          assert Sipper.Gruu.contact(Sipper.RegistrationRoute.retry(initial), false) == local
        else
          assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
        end

        send(f.endpoint, :proceed)

        if ctx.first_write in [:route, :slow, :delayed] do
          assert {^src, %{method: "REFER"} = sent} = packet(ctx.s)
          assert Message.get(sent, "Route") == "<sip:new.example.test;lr>"
          final(ctx, sent, 200)
          assert_receive {:sipper_transfer, ^t, :accepted}, 500
          if ctx.first_write == :delayed, do: Process.sleep(300)
          deliver(ctx, notify(ctx, sent, 1, 200), 200)
          assert_receive {:sipper_transfer, ^t, {:ended, :succeeded}}, 500
        else
          assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 100)
          :sys.resume(ctx.ua)
          assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :no_gruu}}}}, 500
        end
      after
        send(f.endpoint, :proceed)
        :sys.resume(b.flow)
        :sys.resume(ctx.ua)
      end
    end
  end

  @spec request_decision(map()) :: Sipper.Transfer.t()
  defp request_decision(ctx) do
    wire(ctx.s, ctx.src, incoming(ctx))
    assert_receive {:sipper_refer, t, {:requested, _, _, _}}, 500
    t
  end

  @tag :receiver
  test "acceptance revalidates the live call and decision owner", ctx do
    t = request_decision(ctx)

    assert {:error, %{kind: :not_owner}} =
             Task.async(fn -> Sipper.accept_refer(t, offer: "other") end) |> Task.await()

    assert {:error, %{kind: :missing_offer}} = Sipper.accept_refer(t, [])
    assert :ok = Sipper.hangup(ctx.call)
    assert {_, %{method: "BYE"}} = packet(ctx.s)
    assert {:error, %{kind: :refer_denied}} = Sipper.accept_refer(t, offer: "other")
    assert {_, %{status: 603}} = packet(ctx.s)
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
  end

  @spec accept_transfer(map()) :: {Sipper.Transfer.t(), Sipper.Call.t(), Message.t(), Message.t()}
  defp accept_transfer(ctx) do
    t = request_decision(ctx)
    assert {:ok, call} = Sipper.accept_refer(t, offer: "other")
    refute call == ctx.call
    assert_receive {:sipper_transfer, ^t, :accepted}, 500
    msgs = for _ <- 1..3, do: elem(packet(ctx.s), 1)
    assert %{status: 200} = ok = Enum.find(msgs, &(&1.status == 200))
    assert Message.get(ok, "Contact") == "<#{ctx.local}>"

    assert %{body: "other", request_uri: "sip:other@127.0.0.1"} =
             inv = Enum.find(msgs, &(&1.method == "INVITE"))

    refute Message.get(inv, "Authorization")
    refute Message.call_id(inv) == Message.call_id(ctx.inv)
    assert %{body: "SIP/2.0 100 Trying\r\n"} = first = Enum.find(msgs, &(&1.method == "NOTIFY"))
    assert first.request_uri == ctx.remote
    assert Message.get(first, "Event") == "refer;id=7"
    assert Message.get(first, "Subscription-State") =~ ~r/^active;expires=1(19|20)$/
    assert Message.get(first, "Content-Type") == "message/sipfrag"
    assert Message.call_id(first) == "incoming@example.test"
    assert Message.to_tag(first) == "initiator"
    assert Message.from_tag(first) == Message.to_tag(ok)
    assert Message.get(first, "Contact") == "<#{ctx.local}>"
    {t, call, inv, first}
  end

  @tag :receiver
  test "acceptance sends initial state and sanitized ringing and failed action", ctx do
    {t, _, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    final(ctx, inv, 180)
    assert {_, %{method: "NOTIFY", body: "SIP/2.0 180 Ringing\r\n"} = ring} = packet(ctx.s)
    assert Message.cseq(ring) == {2, "NOTIFY"}
    wire(ctx.s, ctx.src, Message.response(ring, 200, "OK"))
    final(ctx, inv, 486)
    assert {_, %{method: "ACK"}} = packet(ctx.s)
    assert {_, %{method: "NOTIFY", body: "SIP/2.0 486 Busy Here\r\n"} = last} = packet(ctx.s)
    assert Message.get(last, "Subscription-State") == "terminated;reason=noresource"
    wire(ctx.s, ctx.src, Message.response(last, 200, "OK"))

    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :sip_final, status: 486}}}},
                   500

    original = ctx.call
    refute_received {:sipper_call, ^original, {:ending, _}}
  end

  @tag :receiver
  test "a fatal NOTIFY response retires only the subscription", ctx do
    {t, call, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 481, "No such dialog"))
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 481}}}}, 500
    final(ctx, inv, 486)
    {_, %{method: "ACK"}} = packet(ctx.s)
    assert_receive {:sipper_call, ^call, {:ending, _}}, 500
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
  end

  test "the notifier treats exactly the RFC 6665 fatal responses as removal" do
    for status <- 200..699 do
      expected = status in [404, 405, 410, 416, 480, 481, 482, 483, 484, 485, 489, 501, 604]
      assert Sipper.Notifier.fatal?(status) == expected
    end
  end

  @spec subscribe(map(), Message.t(), pos_integer(), non_neg_integer()) :: Message.t()
  defp subscribe(ctx, first, seq, expires) do
    Message.request("SUBSCRIBE", ctx.local)
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{ctx.port};branch=z9hG4bK-sub#{seq};rport")
    |> Message.add("From", Message.get(first, "To"))
    |> Message.add("To", Message.get(first, "From"))
    |> Message.add("Call-ID", Message.call_id(first))
    |> Message.add("CSeq", "#{seq} SUBSCRIBE")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("Event", "refer;id=7")
    |> Message.add("Contact", "<#{ctx.remote}>")
    |> Message.add("Expires", Integer.to_string(expires))
  end

  @tag :receiver
  test "a refresh can only shorten the lease and zero removes the subscription", ctx do
    {_t, call, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    deliver(ctx, Message.put(subscribe(ctx, first, 8, 2), "Event", "refer;id=9"), 481)

    for {seq, seconds} <- [{9, 10}, {10, 80}, {11, 0}] do
      req = subscribe(ctx, first, seq, seconds)
      wire(ctx.s, ctx.src, req)
      {_, %{status: 200} = ok} = packet(ctx.s)
      assert String.to_integer(Message.get(ok, "Expires")) in 0..10
      {_, %{method: "NOTIFY", body: "SIP/2.0 100 Trying\r\n"} = current} = packet(ctx.s)

      if seconds == 0 do
        assert Message.get(ok, "Expires") == "0"
        assert Message.get(current, "Subscription-State") == "terminated;reason=timeout"
      else
        assert Message.get(current, "Subscription-State") in [
                 "active;expires=9",
                 "active;expires=10"
               ]
      end

      wire(ctx.s, ctx.src, Message.response(current, 200, "OK"))
      deliver(ctx, req, 200)
    end

    final(ctx, inv, 486)
    {_, %{method: "ACK"}} = packet(ctx.s)
    assert_receive {:sipper_call, ^call, {:ending, _}}, 500
    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 50)
  end

  @tag :receiver
  test "a nonfatal response preserves the lease until automatic timeout", ctx do
    {t, _, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 500, "Error"))
    deliver(ctx, subscribe(ctx, first, 8, 1), 200)
    {_, %{method: "NOTIFY"} = next} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(next, 200, "OK"))
    final(ctx, inv, 180)
    {_, %{method: "NOTIFY"} = ring} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(ring, 200, "OK"))
    assert {:ok, {_, _, raw}} = :gen_udp.recv(ctx.s, 0, 1800)
    last = Message.parse!(raw)
    assert Message.get(last, "Subscription-State") == "terminated;reason=timeout"
    assert last.body == "SIP/2.0 180 Ringing\r\n"
    wire(ctx.s, ctx.src, Message.response(last, 200, "OK"))
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :notify_timeout}}}}, 500
  end

  test "a new refer subscription cannot be created by SUBSCRIBE", ctx do
    req =
      %{incoming(ctx) | method: "SUBSCRIBE"}
      |> Message.put("CSeq", "1 SUBSCRIBE")
      |> Message.add("Event", "refer")
      |> Message.add("Expires", "60")

    deliver(ctx, req, 403)
  end

  @tag :receiver
  test "public call events cannot manufacture a successful action", ctx do
    {t, call, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    send(call.account, {:sipper_call, call, {:connected, "fake"}})
    refute_receive {:sipper_call, ^call, {:connected, "fake"}}, 80
    final(ctx, inv, 486)
    {_, %{method: "ACK"}} = packet(ctx.s)
    {_, %{body: "SIP/2.0 486 Busy Here\r\n"} = last} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(last, 200, "OK"))
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 486}}}}, 500
  end

  for reason <- [:renewal, :withdrawal] do
    @tag receiver: true, loss: reason
    test "an idle notifier retires on identity loss by #{reason}", ctx do
      {t, call, inv, first} = accept_transfer(ctx)
      wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
      b = ctx.b

      if ctx.loss == :renewal do
        [f] = :sys.get_state(b.flow).flows
        send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
        {src, reg} = packet(ctx.s)
        grant(ctx, reg, src, ctx.local <> "s")
        assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
      else
        assert :ok = Sipper.unregister(b)
        {_, %{method: "REGISTER"}} = packet(ctx.s)
      end

      assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :no_gruu}}}}, 300
      final(ctx, inv, 486)
      {_, %{method: "ACK"}} = packet(ctx.s)
      assert_receive {:sipper_call, ^call, {:ending, _}}, 500
      assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 40)
    end
  end

  @tag receiver: :acceptor
  test "loss of the accepting owner fails the action and cancels only its target", ctx do
    wire(ctx.s, ctx.src, incoming(ctx))
    assert_receive {:admitted, owner, {:ok, _}}, 500
    msgs = for _ <- 1..3, do: elem(packet(ctx.s), 1)
    first = Enum.find(msgs, &(&1.method == "NOTIFY"))
    inv = Enum.find(msgs, &(&1.method == "INVITE"))
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    final(ctx, inv, 180)
    {_, %{method: "NOTIFY"} = ring} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(ring, 200, "OK"))
    send(owner, :exit)
    last = for _ <- 1..2, do: elem(packet(ctx.s), 1)

    assert %{body: "SIP/2.0 500 Server Internal Error\r\n"} =
             failure = Enum.find(last, &(&1.method == "NOTIFY"))

    assert Message.get(failure, "Subscription-State") == "terminated;reason=noresource"
    assert Message.call_id(Enum.find(last, &(&1.method == "CANCEL"))) == Message.call_id(inv)
    wire(ctx.s, ctx.src, Message.response(failure, 200, "OK"))
    original = ctx.call
    refute_received {:sipper_call, ^original, {:ending, _}}
  end

  @tag receiver: true, t1: 15
  test "Timer F retires the notifier while the independent target is ringing", ctx do
    {t, call, inv, first} = accept_transfer(ctx)
    final(ctx, inv, 180)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :timer_f}}}}, 1600
    final(ctx, inv, 486)
    assert_receive {:sipper_call, ^call, {:ending, _}}, 500

    acknowledged? =
      for _ <- 1..30, reduce: false do
        true ->
          true

        false ->
          {_, msg} = packet(ctx.s)
          if msg.method == "NOTIFY", do: assert(Message.call_id(msg) == Message.call_id(first))
          msg.method == "ACK"
      end

    assert acknowledged?

    assert {:error, :timeout} = :gen_udp.recv(ctx.s, 0, 60)
  end

  @tag review_cases: true, receiver: true
  test "queued fatal response precedes refresh", ctx do
    {t, _, _, first} = accept_transfer(ctx)
    entry = :sys.get_state(ctx.ua).transfers[t.ref]
    :sys.suspend(entry.endpoint)

    try do
      wire(ctx.s, ctx.src, Message.response(first, 481, "No such dialog"))
      wire(ctx.s, ctx.src, subscribe(ctx, first, 8, 90))
      Process.sleep(25)
    after
      :sys.resume(entry.endpoint)
    end

    {_, response} = packet(ctx.s)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 481}}}}, 500

    extra =
      case :gen_udp.recv(ctx.s, 0, 50) do
        {:ok, {_, _, raw}} -> {Message.parse!(raw).method, Message.parse!(raw).body}
        {:error, :timeout} -> nil
      end

    assert {response.status, extra} == {481, nil}
  end

  @tag review_cases: true, receiver: true
  test "accepted REFER and refresh replays stay on original registered UDP association", ctx do
    {t, _, _, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    refresh = subscribe(ctx, first, 8, 60)
    deliver(ctx, refresh, 200)
    {_, current} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(current, 200, "OK"))
    fresh = rotate(ctx)
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :no_gruu}}}}, 500

    replays =
      for req <- [incoming(ctx), refresh], port <- [fresh, ctx.src] do
        wire(ctx.s, port, req)
        tag = if port == fresh, do: :new, else: :original

        case :gen_udp.recv(ctx.s, 0, 35) do
          {:ok, {_, reply_from, raw}} ->
            {req.method, tag, Message.parse!(raw).status, reply_from == ctx.src}

          {:error, :timeout} ->
            {req.method, tag, :timeout}
        end
      end

    assert replays == [
             {"REFER", :new, :timeout},
             {"REFER", :original, 200, true},
             {"SUBSCRIBE", :new, :timeout},
             {"SUBSCRIBE", :original, 200, true}
           ]
  end

  @tag review_cases: true, receiver: true
  test "source of target final must match configured UDP peer", ctx do
    {_, _, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    final(%{ctx | s: other}, inv, 486)

    events =
      for _ <- 1..2 do
        case :gen_udp.recv(ctx.s, 0, 40) do
          {:ok, {_, _, raw}} -> {Message.parse!(raw).method, Message.parse!(raw).body}
          {:error, :timeout} -> nil
        end
      end

    assert events == [nil, nil]
  end

  @tag review_cases: true, receiver: true
  test "queued acceptance after grant loss must not produce both error and target INVITE", ctx do
    b = ctx.b
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    {src, reg} = packet(ctx.s)
    t = request_decision(ctx)
    :sys.suspend(b.flow)
    grant(ctx, reg, src, ctx.local <> "s")
    wait_for_response(b.flow, 100)
    :sys.suspend(f.endpoint)

    try do
      assert {:ok, _} = Sipper.accept_refer(t, offer: "other")
      :sys.resume(b.flow)
      assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    after
      :sys.resume(b.flow)
      :sys.resume(f.endpoint)
    end

    events =
      for _ <- 1..3 do
        case :gen_udp.recv(ctx.s, 0, 100) do
          {:ok, {_, _, raw}} ->
            m = Message.parse!(raw)
            {m.method || m.status, Message.cseq(m), m.body}

          {:error, :timeout} ->
            nil
        end
      end

    assert [{403, {7, "REFER"}, _}, nil, nil] = events
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{kind: :no_gruu}}}}, 500

    assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :refer_denied}}, :no_request}},
                   500
  end

  @tag review_cases: true, receiver: true
  test "refresh with less than one second remaining cannot grant zero while issuing active",
       ctx do
    {_, _, _, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    deliver(ctx, subscribe(ctx, first, 8, 1), 200)
    {_, current} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(current, 200, "OK"))
    Process.sleep(50)
    wire(ctx.s, ctx.src, subscribe(ctx, first, 9, 90))
    {_, response} = packet(ctx.s)
    {_, update} = packet(ctx.s)

    assert {response.status, Message.get(response, "Expires"),
            Message.get(update, "Subscription-State")} == {200, "0", "terminated;reason=timeout"}
  end

  @tag review_cases: true, receiver: true
  test "BYE committed before owner decision makes handle ineligible even while flow is busy",
       ctx do
    t = request_decision(ctx)

    bye =
      Message.request("BYE", ctx.local)
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{ctx.port};branch=z9hG4bK-remote;rport")
      |> Message.add("From", Message.get(ctx.inv, "To") <> ";tag=leg")
      |> Message.add("To", Message.get(ctx.inv, "From"))
      |> Message.add("Call-ID", Message.call_id(ctx.inv))
      |> Message.add("CSeq", "8 BYE")
      |> Message.add("Max-Forwards", "70")

    :sys.suspend(ctx.call.flow)

    try do
      deliver(ctx, bye, 200)
      result = Sipper.accept_refer(t, offer: "other")

      events =
        for _ <- 1..3 do
          case :gen_udp.recv(ctx.s, 0, 50) do
            {:ok, {_, _, raw}} ->
              m = Message.parse!(raw)
              {m.method || m.status, Message.cseq(m), m.body}

            {:error, :timeout} ->
              nil
          end
        end

      assert {{:error, _}, [{603, _, _}, nil, nil]} = {result, events}
    after
      :sys.resume(ctx.call.flow)
    end
  end

  @tag review_cases: true, receiver: true, t1: 1500
  test "notification subscriptions with 32 outstanding transactions cannot acknowledge then skip refresh",
       ctx do
    {t, _, inv, first} = accept_transfer(ctx)

    for seq <- 8..38 do
      deliver(ctx, subscribe(ctx, first, seq, 60), 200)
      assert {_, %{method: "NOTIFY"}} = packet(ctx.s)
    end

    deliver(ctx, subscribe(ctx, first, 39, 60), 503)
    final(ctx, inv, 486)
    {_, %{method: "ACK"}} = packet(ctx.s)
    {_, %{method: "NOTIFY", body: "SIP/2.0 486 Busy Here\r\n"} = last} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(last, 200, "OK"))
    assert_receive {:sipper_transfer, ^t, {:ended, {:failed, %{status: 486}}}}, 500
  end

  @tag review_cases: true, receiver: true
  test "unrelated subscription with original dialog is rejected 481", ctx do
    {_, _, _, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))

    bad =
      subscribe(ctx, first, 8, 90)
      |> Message.put("Call-ID", Message.call_id(ctx.inv))
      |> Message.put("From", Message.get(ctx.inv, "To") <> ";tag=leg")
      |> Message.put("To", Message.get(ctx.inv, "From"))

    wire(ctx.s, ctx.src, bad)
    {_, response} = packet(ctx.s)
    assert response.status == 481
  end

  @tag review_cases: true, receiver: true
  test "different UDP source cannot consume a matching refresh before it arrives on approved peer",
       ctx do
    {_, _, _, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    req = subscribe(ctx, first, 8, 90)
    wire(other, ctx.src, req)
    {_, %{status: 481}} = packet(other)
    wire(ctx.s, ctx.src, req)
    assert {:ok, {_, _, raw}} = :gen_udp.recv(ctx.s, 0, 80)
    assert Message.parse!(raw).status == 200
  end

  @tag review_cases: true, receiver: true, t1: 20
  test "an active subscription still recognizes the original request after Timer J", ctx do
    {_, _, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    final(ctx, inv, 180)
    {_, %{method: "NOTIFY"} = progress} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(progress, 200, "OK"))
    Process.sleep(1350)
    wire(ctx.s, ctx.src, incoming(ctx))
    refute_receive {:sipper_refer, _, {:requested, _, _, _}}, 100
  end

  @tag review_cases: true, receiver: true, t1: 20
  test "decision cannot be committed after the server-side transaction deadline has elapsed",
       ctx do
    t = request_decision(ctx)
    inc = :sys.get_state(ctx.ua).bind.incoming[t.ref]
    :sys.suspend(inc.endpoint)

    try do
      assert {:ok, _} = Sipper.accept_refer(t, offer: "other")
      Process.sleep(1350)
    after
      :sys.resume(inc.endpoint)
    end

    refute_receive {:sipper_transfer, ^t, :accepted}, 120
  end

  @tag review_cases: true, receiver: true
  test "initial NOTIFY confirmation from another port should not end this subscription", ctx do
    {t, _, _, first} = accept_transfer(ctx)
    {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    wire(other, ctx.src, Message.response(first, 481, "No such dialog"))
    refute_receive {:sipper_transfer, ^t, {:ended, _}}, 50
    wire(ctx.s, ctx.src, Message.response(first, 481, "No such dialog"))
    assert_receive {:sipper_transfer, ^t, {:ended, _}}, 200
  end

  @tag review_cases: true, receiver: true
  test "an active subscription must stop at deadline even while issuing notifications", ctx do
    {t, _, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    deliver(ctx, subscribe(ctx, first, 8, 1), 200)
    {_, current} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(current, 200, "OK"))
    entry = :sys.get_state(ctx.ua).transfers[t.ref]
    parent = self()
    count = :atomics.new(1, [])

    :sys.replace_state(entry.endpoint, fn state ->
      %{
        state
        | id_source: fn ->
            if :atomics.add_get(count, 1, 1) == 1 do
              send(parent, :building)

              receive do
                :proceed -> :ok
              after
                2000 -> :ok
              end
            end

            state.id_source.()
          end
      }
    end)

    final(ctx, inv, 180)
    assert_receive :building, 500
    Process.sleep(1050)
    send(entry.endpoint, :proceed)
    {_, update} = packet(ctx.s)
    assert Message.get(update, "Subscription-State") == "terminated;reason=timeout"
  end

  @tag commit_cases: true, receiver: true
  test "an UPDATE transaction lost on 481 must prevent referral commitment", ctx do
    t = request_decision(ctx)
    assert {:ok, _} = Sipper.update(ctx.call, "leg", offer: :none)
    {_, %{method: "UPDATE"} = up} = packet(ctx.s)
    inc = :sys.get_state(ctx.ua).bind.incoming[t.ref]
    :sys.suspend(ctx.call.flow)

    try do
      wire(ctx.s, ctx.src, Message.response(up, 481, "No such dialog"))

      assert Enum.any?(1..40, fn _ ->
               Process.sleep(3)
               :sys.get_state(inc.endpoint).managed_dialogs[inc.relation].lost
             end)

      result = Sipper.accept_refer(t, offer: "other")

      events =
        for _ <- 1..3 do
          case :gen_udp.recv(ctx.s, 0, 50) do
            {:ok, {_, _, raw}} ->
              m = Message.parse!(raw)
              {m.method || m.status, Message.cseq(m), m.body}

            {:error, :timeout} ->
              nil
          end
        end

      assert match?([{s, _, _}, nil, nil] when s in [403, 603], events), inspect({result, events})
    after
      :sys.resume(ctx.call.flow)
    end
  end

  @tag commit_cases: true, receiver: true
  test "wrong-source incoming request cannot consume authorized REFER", ctx do
    {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    req = incoming(ctx)
    wire(other, ctx.src, req)
    {_, %{status: 403}} = packet(other)
    wire(ctx.s, ctx.src, req)
    assert_receive {:sipper_refer, _, {:requested, _, _, _}}, 200
  end

  @tag commit_cases: true, receiver: true, t1: 1500
  test "terminal status still has a slot after a progress update at capacity", ctx do
    {t, _, inv, first} = accept_transfer(ctx)

    for seq <- 8..38 do
      deliver(ctx, subscribe(ctx, first, seq, 60), 200)
      assert {_, %{method: "NOTIFY"}} = packet(ctx.s)
    end

    final(ctx, inv, 180)

    event =
      receive do
        {:sipper_transfer, ^t, ended} -> ended
      after
        30 -> :none
      end

    final(ctx, inv, 486)

    events =
      for _ <- 1..3 do
        case :gen_udp.recv(ctx.s, 0, 60) do
          {:ok, {_, _, raw}} ->
            m = Message.parse!(raw)
            {m.method || m.status, Message.cseq(m), m.body}

          {:error, :timeout} ->
            nil
        end
      end

    assert Enum.any?(events, &match?({"NOTIFY", _, "SIP/2.0 486 Busy Here\r\n"}, &1)),
           inspect({event, events})
  end

  @tag commit_cases: true, receiver: true, t1: 1500
  test "unsubscription can use reserved terminal capacity", ctx do
    {_, _, _, first} = accept_transfer(ctx)

    for seq <- 8..38 do
      deliver(ctx, subscribe(ctx, first, seq, 60), 200)
      assert {_, %{method: "NOTIFY"}} = packet(ctx.s)
    end

    deliver(ctx, subscribe(ctx, first, 39, 0), 200)
    assert {_, %{method: "NOTIFY"} = terminal} = packet(ctx.s)
    assert Message.get(terminal, "Subscription-State") == "terminated;reason=timeout"
  end

  @tag commit_cases: true, receiver: true
  test "remaining seconds in a delayed NOTIFY reflect actual write time", ctx do
    {t, _, inv, first} = accept_transfer(ctx)
    wire(ctx.s, ctx.src, Message.response(first, 200, "OK"))
    deliver(ctx, subscribe(ctx, first, 8, 4), 200)
    {_, current} = packet(ctx.s)
    wire(ctx.s, ctx.src, Message.response(current, 200, "OK"))
    entry = :sys.get_state(ctx.ua).transfers[t.ref]
    parent = self()
    count = :atomics.new(1, [])

    :sys.replace_state(entry.endpoint, fn state ->
      %{
        state
        | id_source: fn ->
            if :atomics.add_get(count, 1, 1) == 1 do
              send(parent, :building)

              receive do
                :proceed -> :ok
              after
                2000 -> :ok
              end
            end

            state.id_source.()
          end
      }
    end)

    final(ctx, inv, 180)
    assert_receive :building, 500
    Process.sleep(1150)
    send(entry.endpoint, :proceed)
    {_, update} = packet(ctx.s)
    assert Message.get(update, "Subscription-State") == "active;expires=2"
  end

  @tag commit_cases: true, receiver: true
  test "a declined REFER keeps the UDP transaction on its original registered association", ctx do
    t = request_decision(ctx)
    assert :ok = Sipper.decline_refer(t)
    {_, %{status: 603}} = packet(ctx.s)
    fresh = rotate(ctx)

    replays =
      for port <- [fresh, ctx.src] do
        wire(ctx.s, port, incoming(ctx))
        tag = if port == fresh, do: :new, else: :original

        case :gen_udp.recv(ctx.s, 0, 35) do
          {:ok, {_, reply_from, raw}} ->
            {tag, Message.parse!(raw).status, reply_from == ctx.src}

          {:error, :timeout} ->
            {tag, :timeout}
        end
      end

    assert replays == [{:new, :timeout}, {:original, 603, true}]
  end

  @tag commit_cases: true, receiver: true
  test "a failed re-INVITE 481 already ACKed must prevent referral commitment", ctx do
    t = request_decision(ctx)
    assert {:ok, _} = Sipper.reoffer(ctx.call, "second")
    {_, %{method: "INVITE"} = up} = packet(ctx.s)
    :sys.suspend(ctx.call.flow)

    try do
      wire(ctx.s, ctx.src, Message.response(up, 481, "No such dialog"))
      assert {_, %{method: "ACK"}} = packet(ctx.s)
      result = Sipper.accept_refer(t, offer: "other")

      events =
        for _ <- 1..3 do
          case :gen_udp.recv(ctx.s, 0, 50) do
            {:ok, {_, _, raw}} ->
              m = Message.parse!(raw)
              {m.method || m.status, Message.cseq(m), m.body}

            {:error, :timeout} ->
              nil
          end
        end

      assert match?([{s, _, _}, nil, nil] when s in [403, 603], events), inspect({result, events})
    after
      :sys.resume(ctx.call.flow)
    end
  end

  test "empty handle-first options keep managed transfer signaling", ctx do
    assert {:ok, %Sipper.Transfer{} = transfer} = Sipper.refer(ctx.call, @target, [])
    {_, req} = packet(ctx.s)
    assert req.method == "REFER"
    assert Message.get(req, "Target-Dialog")
    refute Message.call_id(req) == Message.call_id(ctx.inv)
    final(ctx, req, 403)
    assert_receive {:sipper_transfer, ^transfer, {:ended, {:failed, %{status: 403}}}}, 500
    refute_received {:sipper_call, _, {:transfer, _}}
  end
end
