defmodule Sipper.Protocol.OptionsDeadlineTest do
  use ExUnit.Case, async: false

  alias Sipper.{Credential, Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  @target "sip:600@127.0.0.1"

  test "an endpoint backlog cannot turn an expired probe into an initial write" do
    {ua, peer} = account([])
    endpoint = :sys.get_state(ua).endpoint
    :ok = :sys.suspend(endpoint)

    probe =
      try do
        {:ok, probe} = Sipper.options(ua, @target, timeout_ms: 100)
        Process.sleep(180)
        probe
      after
        :ok = :sys.resume(endpoint)
      end

    assert_expired(probe)
    assert Enum.empty?(Peer.requests(peer))
    assert :ok = Sipper.close(ua)
  end

  test "an endpoint stuck beyond the cutoff cannot hold the probe result" do
    {ua, peer} = account([])
    endpoint = :sys.get_state(ua).endpoint
    :ok = :sys.suspend(endpoint)

    try do
      {:ok, probe} = Sipper.options(ua, @target, timeout_ms: 100)
      assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :options_deadline}}}, 500
    after
      :ok = :sys.resume(endpoint)
    end

    _ = Sipper.Endpoint.local_port(endpoint)
    refute_receive :options_received, 50
    assert Enum.empty?(Peer.requests(peer))
    assert :ok = Sipper.close(ua)
  end

  test "a late 401 cannot generate an authenticated request behind a queued abort" do
    variable = "SIPPER_TEST_EXPIRED_#{System.unique_integer([:positive])}"
    System.put_env(variable, "test-value")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    {ua, peer} = account(credentials: [credential])
    endpoint = :sys.get_state(ua).endpoint
    {:ok, probe} = Sipper.options(ua, @target, timeout_ms: 200)
    assert_receive :options_received, 1_000
    :ok = :sys.suspend(endpoint)

    try do
      [request] = Peer.requests(peer)

      challenge =
        Message.response(request, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
        ])

      :ok = Peer.send_message(peer, challenge)
      assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :options_deadline}}}, 1_000
    after
      :ok = :sys.resume(endpoint)
    end

    _ = Sipper.Endpoint.local_port(endpoint)
    refute_receive :options_received, 100
    assert length(Peer.requests(peer)) == 1
    assert :ok = Sipper.close(ua)
  end

  test "Timer E cannot retransmit while a late account is waiting to abort" do
    {ua, peer} = account(t1: 200)
    {:ok, probe} = Sipper.options(ua, @target, timeout_ms: 100)
    assert_receive :options_received, 1_000
    :ok = :sys.suspend(ua)

    try do
      refute_receive :options_received, 350
    after
      :ok = :sys.resume(ua)
    end

    assert_expired(probe)
    assert length(Peer.requests(peer)) == 1
    assert :ok = Sipper.close(ua)
  end

  test "a queued final result delivered after expiry cannot beat the operation deadline" do
    {ua, peer} = account([])
    {:ok, probe} = Sipper.options(ua, @target, timeout_ms: 200)
    assert_receive :options_received, 1_000
    :ok = :sys.suspend(ua)

    try do
      [request] = Peer.requests(peer)
      :ok = Peer.send_message(peer, Message.response(request, 200, "OK"))
      Process.sleep(300)
    after
      :ok = :sys.resume(ua)
    end

    assert_expired(probe)
    assert :ok = Sipper.close(ua)
  end

  @spec account(keyword()) :: {pid(), Peer.t()}
  defp account(opts) do
    parent = self()

    peer =
      Peer.start(fn _request ->
        send(parent, :options_received)
        nil
      end)

    {:ok, ua} =
      Sipper.Account.start_link(
        [account: [aor: @target, profile: :loopback_lab, next_hop: {peer.ip, peer.port}] ++ opts],
        fn _name, _type -> {:error, :nodata} end
      )

    {ua, peer}
  end

  @spec assert_expired(Sipper.Probe.t()) :: :ok
  defp assert_expired(probe) do
    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :options_deadline, stage: :options}}},
                   1_000

    refute_receive {:sipper_options, ^probe, _duplicate}, 50
    :ok
  end
end
