defmodule Sipper.TestUDPTrace do
  @moduledoc false
  import ExUnit.Assertions
  alias Sipper.Message

  @spec start(pid()) :: pid()
  def start(endpoint) do
    trace = :trace.session_create(__MODULE__, self(), [])
    ExUnit.Callbacks.on_exit(fn -> :trace.session_destroy(trace) end)
    assert 1 = :trace.function(trace, {:gen_udp, :send, 4}, [{:_, [], [{:return_trace}]}], [])
    assert 1 = :trace.process(trace, endpoint, true, [:call, :monotonic_timestamp])
    endpoint
  end

  @spec sent_at(pid(), Message.t()) :: integer()
  def sent_at(endpoint, expected) do
    assert_receive {:trace_ts, ^endpoint, :call, {:gen_udp, :send, [_, _, _, raw]}, _}, 500
    assert Message.parse!(IO.iodata_to_binary(raw)) == expected
    assert_receive {:trace_ts, ^endpoint, :return_from, {:gen_udp, :send, 4}, :ok, sent}, 500
    System.convert_time_unit(sent, :native, :millisecond)
  end
end
