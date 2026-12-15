defmodule SipperBench.WorkloadTest do
  use ExUnit.Case, async: true
  alias SipperBench.{Metrics, Schedule, Snapshot}

  test "lag skips expired slots without catch-up" do
    assert Schedule.due(0, 0, 20, 100) == {:send, 0}
    assert Schedule.due(10, 1, 20, 100) == {:wait, 40}
    assert Schedule.due(151, 1, 20, 100) == {:skip, 2}
    assert Schedule.due(10_000, 99, 20, 100) == {:skip, 1}
  end

  test "fixed-size histograms preserve outliers and gate percentiles" do
    h = Enum.reduce(1..1000, %{}, fn n, acc -> Metrics.record(acc, :setup, n) end)
    assert %{setup: %{count: 1000, p99: 990, over500: 500, max: 1000}} = Metrics.summary(h)

    assert %{setup: %{p99: nil, max: 90_123}} =
             Metrics.summary(Metrics.record(%{}, :setup, 90_123))
  end

  test "probe reads counts without copying state" do
    account = start_supervised!({Sipper, admin: self(), account: [aor: "sip:600@127.0.0.1"]})

    assert %{calls: 0, invitations: 0, entries: 0, bindings: 0, transactions: 0, dialogs: 0} =
             Snapshot.accounts([account])

    assert %{acks: 0, ack_groups: 0} = Snapshot.accounts([account])
    endpoint = :sys.get_state(account).endpoint
    key = {"call", "from", "to", 1}
    groups = %{{"call", 1} => %{key => true}}
    :sys.replace_state(endpoint, &%{&1 | routing: Map.put(&1.routing, :ack_keys, groups)})
    counts = Snapshot.accounts([account])
    assert %{acks: 0, ack_groups: 1} = counts
    refute Snapshot.retired?(counts)

    assert :ok = Sipper.close(account)
  end
end
