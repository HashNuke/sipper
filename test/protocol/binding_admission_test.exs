defmodule Sipper.Protocol.BindingAdmissionTest do
  use ExUnit.Case, async: false
  alias Sipper.{Binding, Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  setup do
    owner = self()

    peer =
      Peer.start(fn req ->
        send(owner, {:request, req})
        nil
      end)

    account = [
      aor: "sip:600@127.0.0.1",
      registrar: "sip:127.0.0.1:#{peer.port}",
      next_hop: {peer.ip, peer.port}
    ]

    {:ok, ua} = Sipper.start_link(account: account)
    %{peer: peer, ua: ua}
  end

  for {options, kind} <- [
        {[expires: 0], :invalid_expiry},
        {[expires: 4_294_967_296], :invalid_expiry},
        {[expires: nil], :invalid_expiry},
        {[refresh: {:percent, 0}], :invalid_option},
        {[refresh: {:percent, 100}], :invalid_option},
        {[refresh: {:percent, 0.9}], :invalid_option},
        {[keepalive: {:crlf, 180}], :invalid_option},
        {[refresh: :later], :invalid_option},
        {[auth: :other], :invalid_option},
        {[expires: 1, expires: 2], :invalid_option},
        {[unsupported: true], :invalid_option},
        {[registrar: "sip:other.test"], :invalid_target}
      ] do
    @tag options: options, kind: kind
    test "refuse #{inspect(options)} before admission", ctx do
      assert {:error, %Error{stage: :admit, kind: kind, correlation: ref}} =
               Sipper.register(ctx.ua, ctx.options)

      assert kind == ctx.kind
      assert is_reference(ref)
      refute_receive {:request, _}, 40
    end
  end

  @tag :admission_review
  test "a provisional response keeps the original transaction and binding key", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, req}, 500
    Peer.send_message(ctx.peer, Message.response(req, 100, "Trying"))
    refute_receive {:sipper_registration, ^b, _}, 100
    assert {:error, %Error{kind: :busy}} = Sipper.register(ctx.ua)

    Peer.send_message(
      ctx.peer,
      Message.response(req, 200, "OK", [
        {"Contact", Message.get(req, "Contact")},
        {"Expires", "60"}
      ])
    )

    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
  end

  @tag :admission_review
  test "binding monitor follows the account", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    ref = Sipper.monitor(b)
    ua = ctx.ua
    GenServer.stop(ua)
    assert_receive {:DOWN, ^ref, :process, ^ua, :normal}
  end

  for registrar <- [
        false,
        nil,
        "sip:127.1",
        "sip:invalid..test",
        "sip:127.0.0.1:+5060",
        "sip:127.0.0.1;",
        "sip:127.0.0.1;=x",
        "sip:127.0.0.1;foo=%xz",
        "sip:127.0.0.1;foo=a;FOO=b"
      ] do
    @tag admission_review: true, registrar: registrar
    test "refuse configured registrar #{inspect(registrar)} even with pinned peer", ctx do
      config = [
        aor: "sip:600@127.0.0.1",
        registrar: ctx.registrar,
        next_hop: {ctx.peer.ip, ctx.peer.port}
      ]

      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: config)

      assert_raise ArgumentError, "invalid managed account configuration", fn ->
        Sipper.child_spec(account: config, admin: self())
      end

      refute_receive {:request, _}, 50
    end
  end

  for {transport, kind} <- [udp: :timer_f, tcp: :transport] do
    @tag admission_review: true, transport: transport, kind: kind
    test "initial #{transport} failure releases the key", ctx do
      {:ok, listener} = :gen_tcp.listen(0, ip: ctx.peer.ip)
      {:ok, port} = :inet.port(listener)
      :gen_tcp.close(listener)
      target = if ctx.transport == :udp, do: ctx.peer.port, else: port

      {:ok, ua} =
        Sipper.Account.start_link(
          [
            account: [
              aor: "sip:600@127.0.0.1",
              registrar: "sip:127.0.0.1:#{target}",
              transport: ctx.transport,
              t1: 10
            ]
          ],
          fn _, _ -> {:error, :nodata} end
        )

      {:ok, b} = Sipper.register(ua)
      assert_receive {:sipper_registration, ^b, event}, 2000
      assert {:ended, {:failed, %Error{kind: kind}}} = event
      assert kind == ctx.kind
      assert {:error, %Error{kind: :stale_handle}} = Sipper.refresh(b)
      assert {:ok, _} = Sipper.register(ua)
    end
  end

  @tag :worker_status
  test "worker status hides the command channel", ctx do
    {:ok, b} = Sipper.register(ctx.ua)
    assert_receive {:request, _}, 500
    channel = :sys.get_state(b.flow).channel
    refute inspect(:sys.get_status(b.flow), limit: :infinity) =~ inspect(channel)
  end

  @tag :worker_status
  test "endpoint exit during submission retires the worker normally", ctx do
    ep = :sys.get_state(ctx.ua).endpoint
    :sys.suspend(ep)
    {:ok, b} = Sipper.register(ctx.ua)
    mon = Process.monitor(b.flow)
    GenServer.stop(ep)
    assert_receive {:DOWN, ^mon, :process, _, :normal}, 1000
  end

  test "lookup loss is certain and correlated" do
    assert {:error, %Error{kind: :ua_down, correlation: ref}} =
             Sipper.register(:missing_binding_account)

    assert is_reference(ref)
  end

  test "expired queued registration never writes", %{ua: ua} do
    :sys.suspend(ua)

    try do
      assert {:error, %Error{kind: :admission_unknown, correlation: ref}} =
               Task.async(fn -> Sipper.register(ua) end) |> Task.await(1600)

      assert is_reference(ref)
    after
      :sys.resume(ua)
    end

    refute_receive {:request, _}, 150
    assert :sys.get_state(ua).bindings == %{}
  end

  test "the account serializes owner events and pins the original correlation", %{
    ua: ua,
    peer: peer
  } do
    {:ok, binding} = Sipper.register(ua, refresh: :auto)
    assert_receive {:request, req}, 500
    :sys.suspend(ua)

    try do
      :ok =
        Peer.send_message(
          peer,
          Message.response(req, 200, "OK", [
            {"Contact", Message.get(req, "Contact")},
            {"Expires", "60"}
          ])
        )

      refute_receive {:sipper_registration, ^binding, _}, 100
    after
      :sys.resume(ua)
    end

    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.refresh(binding)
  end

  @tag :binding_worker
  test "a retired worker cannot leave an active handle or publish a late grant", %{ua: ua} do
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:request, _}, 500
    Process.exit(binding.flow, :kill)

    assert_receive {:sipper_registration, ^binding, {:ended, {:failed, %Error{kind: :ua_down}}}},
                   500

    assert {:error, %Error{kind: :stale_handle}} = Sipper.unregister(binding)
    assert {:ok, _} = Sipper.register(ua)
    assert_receive {:request, _}, 500
  end

  @tag :binding_worker
  test "an account exit retires its registration worker", %{ua: ua} do
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:request, _}, 500
    monitor = Process.monitor(binding.flow)
    Process.unlink(ua)
    Process.exit(ua, :kill)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
    assert {:error, %Error{kind: :stale_handle}} = Sipper.refresh(binding)
  end

  @tag :binding_worker
  test "a public handle cannot bypass account command admission", %{ua: ua} do
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:request, _}, 500
    GenServer.cast(binding.flow, :unregister)
    refute_receive {:request, _}, 100
    assert Process.alive?(binding.flow)
  end

  @tag :binding_worker
  test "a public binding does not confer authority to publish events", %{ua: ua} do
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:request, _}, 500
    send(ua, {:binding_event, binding, {:ended, :removed}})
    refute_receive {:sipper_registration, ^binding, _}, 100
    assert {:error, %Error{kind: :busy}} = Sipper.register(ua)
  end

  test "one owner controls a pending and then active binding", %{ua: ua, peer: peer} do
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:request, req}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.register(ua)
    assert {:error, %Error{kind: :busy, stage: :register}} = Sipper.refresh(ua, binding)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.unregister(self(), binding)

    assert {:error, %Error{kind: :not_owner}} =
             Task.async(fn -> Sipper.unregister(ua, binding) end) |> Task.await()

    :ok =
      Peer.send_message(
        peer,
        Message.response(req, 200, "OK", [
          {"Contact", Message.get(req, "Contact")},
          {"Expires", "60"}
        ])
      )

    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.register(ua)
    assert is_reference(Binding.correlation(binding))
    assert :ok = Sipper.refresh(binding)
    assert_receive {:request, refresh}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.refresh(binding)

    :ok =
      Peer.send_message(
        peer,
        Message.response(refresh, 200, "OK", [
          {"Contact", Message.get(req, "Contact")},
          {"Expires", "60"}
        ])
      )

    assert_receive {:sipper_registration, ^binding, {:refreshed, _}}, 500
    assert :ok = Sipper.unregister(binding)
    assert :ok = Sipper.unregister(binding)
    assert_receive {:request, removal}, 500
    assert Message.get(removal, "Expires") == "0"
    :ok = Peer.send_message(peer, Message.response(removal, 200, "OK", [{"Expires", "0"}]))
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
    assert {:error, %Error{kind: :stale_handle}} = Sipper.refresh(binding)
    assert {:ok, _} = Sipper.register(ua)
    assert_receive {:request, %{method: "REGISTER"}}, 500
  end
end
