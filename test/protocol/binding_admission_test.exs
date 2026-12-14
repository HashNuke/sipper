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
