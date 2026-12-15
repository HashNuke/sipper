defmodule SipperBench.DiagnosticTest do
  use ExUnit.Case, async: false
  alias SipperBench.Diagnostic

  test "every fixed signaling fixture executes the operation and counts allocated words separately" do
    rows = Diagnostic.fixtures(10)

    assert Enum.sort(Map.keys(rows)) ==
             ~w(address dialog digest encode offer_answer parse transaction uri)a

    for {_name, row} <- rows do
      assert row.iterations == 10
      assert row.elapsed_ns > 0
      assert row.reductions > 0
      assert row.allocated_words > 0
      assert row.traced_calls == 10
    end
  end

  test "the hotspot probe returns per-function counts without retaining argument data" do
    mfa = {Diagnostic, :invoke, 1}

    totals =
      Diagnostic.profile([mfa], fn ->
        for _ <- 1..100, do: Diagnostic.invoke(fn -> :lists.seq(1, 10) end)
        :ok
      end)

    assert [%{function: "SipperBench.Diagnostic.invoke/1", calls: 100, microseconds: us}] = totals
    assert us >= 0
    assert :trace.session_info(mfa) == []
  end

  test "the pinned production targets all exist and accept profiling" do
    rows = Diagnostic.profile_targets(fn -> :ok end)
    assert length(rows) == 4
    assert Enum.all?(rows, &(&1.calls == 0))
  end

  test "a bounded scan finds the largest mailboxes without reading their content" do
    target =
      spawn_link(fn ->
        receive do
          :finish -> :ok
        end
      end)

    for _ <- 1..160, do: send(target, :sentinel)
    rows = Diagnostic.mailboxes()
    assert length(rows) <= 5
    assert Enum.any?(rows, &(&1.queued == 160))
    refute inspect(rows) =~ "sentinel"
    send(target, :finish)
  end

  test "the benchmark process exits if a mailbox crosses the safety cap" do
    output =
      ExUnit.CaptureIO.capture_io(fn ->
        parent = self()

        {pid, ref} =
          spawn_monitor(fn ->
            SipperBench.guard_queues(fn ->
              send(parent, :ready)
              Process.sleep(:infinity)
            end)
          end)

        assert_receive :ready
        for _ <- 1..4100, do: send(pid, :sample)
        assert_receive {:DOWN, ^ref, :process, ^pid, :queue_cap}, 2_000
      end)

    assert %{"queue_cap" => %{"threshold" => 4096, "queued" => n, "initial" => name}} =
             JSON.decode!(output)

    assert n >= 4096
    assert is_binary(name)
  end
end
