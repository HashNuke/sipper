defmodule SipperBench.SoakTest do
  use ExUnit.Case, async: true
  alias SipperBench.{Runner, Trial}

  test "compare the first and last five minutes of a soak, including cold calls" do
    assert Trial.window(0, 1800) == :first
    assert Trial.window(299_999, 1800) == :first
    assert Trial.window(300_000, 1800) == :middle
    assert Trial.window(1_499_999, 1800) == :middle
    assert Trial.window(1_500_000, 1800) == :last
    assert Trial.window(1_799_999, 1800) == :last
    assert Trial.window(1_800_000, 1800) == :drain
  end

  test "use scheduled cohorts even for late completions" do
    state = Trial.new("outbound", 5, 1800) |> Runner.initial(nil, nil, 0)
    state = Runner.record(state, 1_799_800, {:ok, %{scheduled: 400}})
    state = Runner.record(state, 320_000, {:ok, %{scheduled: 100}})
    state = Runner.record(state, 299_999, {:ok, %{scheduled: 2}})
    result = Runner.summary(state, nil, 3000)

    assert %{first: %{scheduled: %{max: 2, count: 1}}, last: %{scheduled: %{max: 400, count: 1}}} =
             result.cohorts
  end

  test "drain includes pending work, owner monitors and timer-bearing records" do
    alias SipperBench.Snapshot

    counts =
      Map.new(
        ~w(calls invitations bindings by_ref transactions entries dialogs managed acks ack_groups pending owner_monitors owed_answers udp_pins transfers)a,
        &{&1, 0}
      )

    assert Snapshot.retired?(counts)

    for key <- Map.keys(counts) do
      refute Snapshot.retired?(Map.put(counts, key, 1))
      refute Snapshot.retired?(Map.delete(counts, key))
    end
  end

  test "soak losses remain in their scheduled windows" do
    state = Trial.new("outbound", 5, 1800) |> Runner.initial(nil, nil, 0)
    state = Runner.record(state, 299_999, {:error, :expired_slot})
    state = Runner.record(state, 300_000, {:error, :busy})
    state = Runner.record(state, 1_500_000, {:failed, :admitted, :setup_timeout})
    assert %{first: 1, middle: 1, last: 1} = Runner.summary(state, nil, 3000).cohort_lost
  end
end
