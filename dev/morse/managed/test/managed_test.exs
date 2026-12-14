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
             Morse.Managed.packet(payload, {65_535, 4_294_967_295, 7}, 1)
  end

  test "media direction overrides session direction for the selected stream" do
    session =
      "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\na=recvonly\r\nm=audio 18002 RTP/AVP 0\r\n"

    assert Morse.Managed.media_port(session) == 18_002
    assert_raise MatchError, fn -> Morse.Managed.media_port(session <> "a=inactive\r\n") end
    assert_raise MatchError, fn -> Morse.Managed.media_port(session <> "a=sendonly\r\n") end

    assert Morse.Managed.media_port(
             String.replace(session, "recvonly", "inactive") <> "a=recvonly\r\n"
           ) == 18_002
  end

  for reason <- [:remote, :media_failed] do
    @reason reason
    @tag :asterisk
    @tag timeout: 85_000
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
      assert_receive {:DOWN, ^worker_ref, :process, ^worker, _}, 35_000
      assert_receive {:DOWN, ^socket_ref, :port, ^socket, _}, 1000
      assert :erlang.port_info(socket) == :undefined

      case @reason do
        :media_failed -> assert {:media_failed, {:bye, :confirmed, _}} = Task.await(task, 40_000)
        :remote -> assert {:remote, :remote_bye} = Task.await(task, 40_000)
      end
    end
  end
end
