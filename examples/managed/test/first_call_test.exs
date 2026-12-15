defmodule TrunkExample.FirstCallTest do
  use ExUnit.Case, async: false
  alias TrunkExample.Lab
  alias Sipper.CallOwner

  @moduletag :asterisk

  test "place a call without registration and observe both stages of hangup" do
    account = start_supervised!({Sipper, admin: self(), account: Lab.account()})
    monitor = Sipper.monitor(account)

    try do
      assert {:error, %Sipper.Error{kind: :missing_offer}} =
               Sipper.call(account, Lab.target(), [])

      assert {:ok, call} = Sipper.call(account, Lab.target(), offer: Lab.offer())
      assert_receive {:sipper_call, ^call, {:answer, leg, _, _, {"application/sdp", bytes}}}, 5000
      assert is_binary(bytes) and byte_size(bytes) > 0
      assert_receive {:sipper_call, ^call, {:connected, ^leg}}, 5000
      assert :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ending, :local}}, 2000
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5000
    after
      assert :ok = Sipper.close(account, 40_000)
      assert_receive {:DOWN, ^monitor, :process, ^account, :normal}, 2000
    end
  end

  test "a supervised call reports the selected answer and exits after confirmed hangup" do
    account = start_supervised!({Sipper, admin: self(), account: Lab.account()})
    supervisor = start_supervised!({DynamicSupervisor, strategy: :one_for_one})

    try do
      {:ok, owner} = CallOwner.start_call(supervisor, account, Lab.target(), Lab.offer())
      down = Process.monitor(owner)
      assert_receive {:sipper_call_owner, ^owner, {:prepared, ref}}, 1000
      assert is_reference(ref)

      assert_receive {:sipper_call_owner, ^owner,
                      {:answer, leg, _, _, {"application/sdp", bytes}}},
                     5000

      assert byte_size(bytes) > 0
      assert_receive {:sipper_call_owner, ^owner, {:connected, ^leg}}, 5000
      assert :ok = CallOwner.hangup(owner)
      assert_receive {:sipper_call_owner, ^owner, {:ending, :local}}, 2000
      assert_receive {:sipper_call_owner, ^owner, {:ended, :local, {:bye, :confirmed, _}}}, 5000
      assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 1000
      refute_received {:sipper_call_owner, ^owner, {:ending, _}}
      refute_received {:sipper_call_owner, ^owner, {:ended, _, _}}
    after
      assert :ok = Sipper.close(account, 40_000)
    end
  end

  test "only the binding owner can refresh and remove a grant" do
    opts = [name: :desk, admin: self(), account: Lab.account()]
    account = start_supervised!({Sipper, opts})
    monitor = Sipper.monitor(account)

    binding =
      try do
        assert {:ok, binding} = Sipper.register(account, refresh: :manual)
        assert_receive {:sipper_registration, ^binding, {:registered, grant}}, 5000
        assert grant.expires > 0
        foreign = Task.async(fn -> Sipper.refresh(binding) end)
        assert {:error, %Sipper.Error{kind: :not_owner}} = Task.await(foreign)
        assert :ok = Sipper.refresh(binding)
        assert_receive {:sipper_registration, ^binding, {:refreshed, next}}, 5000
        assert next.generation > grant.generation
        assert :ok = Sipper.unregister(binding)
        assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
        binding
      after
        assert :ok = Sipper.close(account, 5000)
        assert_receive {:DOWN, ^monitor, :process, ^account, :normal}, 2000
      end

    replacement = start_supervised!({Sipper, opts}, id: :replacement)
    replacement_monitor = Sipper.monitor(replacement)

    try do
      assert replacement != account
      assert {:error, %Sipper.Error{kind: :stale_handle}} = Sipper.refresh(:desk, binding)
    after
      assert :ok = Sipper.close(replacement, 5000)
      assert_receive {:DOWN, ^replacement_monitor, :process, ^replacement, :normal}, 2000
    end
  end
end
