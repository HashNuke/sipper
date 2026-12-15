defmodule SipperBench.ResidencyTest do
  use ExUnit.Case, async: true
  alias SipperBench.{Residency, Sample}

  test "a resident tells the coordinator when connected and waits for release" do
    parent = self()
    task = Task.async(fn -> Residency.hold(parent, 1000) end)
    pid = task.pid
    assert_receive {:resident, ^pid}
    assert Task.yield(task, 0) == nil
    send(pid, :release)
    assert Task.await(task) == :ok
    assert_raise RuntimeError, "release deadline", fn -> Residency.hold(self(), 0) end
  end

  test "fixed comparisons distribute exactly the same total" do
    assert Residency.matrix() == [
             {1, 100},
             {1, 1},
             {1, 200},
             {1, 10},
             {1, 50},
             {10, 100},
             {100, 100}
           ]

    for {accounts, total} <- Residency.matrix() do
      slots = Residency.assignments(Enum.to_list(1..accounts), total)
      assert length(slots) == total
      assert Enum.all?(Enum.frequencies(slots), fn {_, n} -> n * accounts == total end)
    end

    assert Residency.assignments([self()], 0) == []
    assert_raise ArgumentError, fn -> Residency.assignments([self()], 201) end
  end

  test "no plateau starts while setup transactions are retained" do
    counts = %{calls: 10, dialogs: 10, managed: 10, acks: 0, by_ref: 0, transactions: 0}
    assert Residency.ready?(counts, 10)
    refute Residency.ready?(%{counts | acks: 1}, 10)
    refute Residency.ready?(%{counts | calls: 9}, 10)
    refute Residency.ready?(%{counts | transactions: 1}, 10)
  end

  test "sum current carrier bytes without adding high-water marks" do
    data = [
      {:instance, 0,
       [mbcs: [{:carriers_size, 8, 90, 120}], sbcs: [{:carriers_size, 5, 80, 100}]]},
      {:instance, 1,
       [mbcs: [{:carriers_size, 10, 40, 120}], sbcs: [{:carriers_size, 0, 80, 100}]]}
    ]

    assert Sample.carrier_size(data) == 23
    assert Sample.carriers() > 0
  end

  @tag :tmp_dir
  test "read total cgroup consumption independently of process RSS", %{tmp_dir: dir} do
    path = Path.join(dir, "memory.current")
    File.write!(path, "111222333\n")
    assert Sample.container(path) == 111_222_333
    File.write!(path, "max\n")
    assert_raise ArgumentError, fn -> Sample.container(path) end
  end
end
