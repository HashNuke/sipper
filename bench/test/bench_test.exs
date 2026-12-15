defmodule SipperBenchTest do
  use ExUnit.Case, async: true

  test "release reports available schedulers" do
    assert %{schedulers: n, dirty_cpu: cpu, dirty_io: io} = SipperBench.runtime()
    assert n == System.schedulers_online()
    assert cpu > 0 and io > 0
  end
end
