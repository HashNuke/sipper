defmodule Morse.ManagedTest do
  use ExUnit.Case

  test "a generated session uses the bound loopback socket and releases it on failure" do
    assert_raise RuntimeError, "worker failure", fn ->
      Morse.Managed.with_offer(fn socket, offer ->
        send(self(), {:socket, socket})
        {:ok, port} = :inet.port(socket)
        assert [%{port: ^port, fmt: [0]}] = ExSDP.parse!(offer).media
        raise "worker failure"
      end)
    end

    assert_received {:socket, socket}
    assert :erlang.port_info(socket) == :undefined
  end

  test "the RTP sequence and timestamp wrap independently" do
    payload = :binary.copy(<<255>>, 160)

    assert <<128, 0, 0::16, 159::32, 7::32, ^payload::binary>> =
             Morse.Managed.packet(payload, {65535, 4_294_967_295, 7}, 1)
  end

  for reason <- [:remote, :media_failed] do
    @reason reason
    @tag :asterisk
    @tag timeout: 85000
    test "#{reason} releases the media worker and socket before account drain" do
      owner = self()

      task =
        Task.async(fn ->
          Morse.Managed.run("600", fn socket, _port ->
            send(owner, {:started, socket, self()})
            if @reason == :remote, do: Process.sleep(:infinity), else: raise("worker failure")
          end)
        end)

      assert_receive {:started, socket, worker}, 8000
      worker_ref = Process.monitor(worker)
      socket_ref = :erlang.monitor(:port, socket)
      assert_receive {:DOWN, ^worker_ref, :process, ^worker, _}, 35000
      assert_receive {:DOWN, ^socket_ref, :port, ^socket, _}, 1000
      assert :erlang.port_info(socket) == :undefined

      case @reason do
        :media_failed -> assert {:media_failed, {:bye, :confirmed, _}} = Task.await(task, 40000)
        :remote -> assert {:remote, :remote_bye} = Task.await(task, 40000)
      end
    end
  end
end
