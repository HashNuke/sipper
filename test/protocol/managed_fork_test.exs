defmodule Sipper.Protocol.ManagedForkTest do
  use ExUnit.Case, async: false

  alias Sipper.Message

  @ip {127, 0, 0, 1}
  @type peer :: {:gen_udp.socket(), :inet.port_number(), :inet.port_number()}

  setup do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {@ip, port}])
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: "local-offer")
    {:ok, {@ip, source, raw}} = :gen_udp.recv(socket, 0, 1_000)
    invite = Message.parse!(raw, framing: :datagram)
    assert invite.method == "INVITE"
    %{peer: {socket, port, source}, ua: ua, call: call, invite: invite}
  end

  test "a second tag before hangup gets its own ACK and one BYE, even on a burst", ctx do
    %{peer: peer, invite: invite, call: call, ua: ua} = ctx
    first = success(peer, invite, "a")
    second = success(peer, invite, "b")
    :ok = :sys.suspend(call.flow)

    {winner, first_raw, loser, second_raw} =
      try do
        send_packet(peer, first)
        send_packet(peer, second)
        send_packet(peer, second)
        {winner, first_raw} = expect_packet(peer, "ACK", "a")
        {loser, second_raw} = expect_packet(peer, "ACK", "b")
        assert {_, ^second_raw} = expect_packet(peer, "ACK", "b")
        {winner, first_raw, loser, second_raw}
      after
        :ok = :sys.resume(call.flow)
      end

    assert_receive {:sipper_call, ^call, {:answer, "a", _, :final, _}}
    assert_receive {:sipper_call, ^call, {:connected, "a"}}
    assert loser.request_uri == target(peer, "b")
    assert Message.cseq(loser) == {elem(Message.cseq(invite), 0), "ACK"}
    assert second_raw =~ "\r\nVia: SIP/2.0/UDP"
    branches = Enum.map([invite, winner, loser], &Message.top_via_branch/1)
    assert Enum.all?(branches, &String.starts_with?(&1, "z9hG4bK"))
    assert length(Enum.uniq(branches)) == 3
    accept_bye(peer, "b")
    send_packet(peer, second)
    assert {_, ^second_raw} = expect_packet(peer, "ACK", "b")
    send_packet(peer, first)
    assert {_, ^first_raw} = expect_packet(peer, "ACK", "a")
    refute_receive {:sipper_call, ^call, _}, 50
    assert :ok = Sipper.hangup(ua, call)
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
    assert_quiet(peer)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "a fresh fork delivered before Timer M survives a worker stalled across expiry", ctx do
    %{peer: peer, invite: invite, call: call, ua: ua} = ctx
    first = success(peer, invite, "a")
    send_packet(peer, first)
    {_, original} = expect_packet(peer, "ACK", "a")
    assert_receive {:sipper_call, ^call, {:answer, "a", _, :final, _}}
    assert_receive {:sipper_call, ^call, {:connected, "a"}}
    endpoint = :sys.get_state(ua).endpoint
    key = {Message.top_via_branch(invite), "INVITE"}
    :ok = :sys.suspend(call.flow)

    try do
      second = success(peer, invite, "b")
      send_packet(peer, second)
      send_packet(peer, second)
      send_packet(peer, first)
      {_, raw} = expect_packet(peer, "ACK", "b")
      assert {_, ^raw} = expect_packet(peer, "ACK", "b")
      assert {_, ^original} = expect_packet(peer, "ACK", "a")
      send(endpoint, {:timer, key, :m})
      expired = :sys.get_state(endpoint)
      refute Map.has_key?(expired.transactions, key)
      assert expired.by_ref == %{}
      assert expired.acks == %{}
      send_packet(peer, second)
      send_packet(peer, success(peer, invite, "expired"))
      assert_quiet(peer)
    after
      :ok = :sys.resume(call.flow)
    end

    accept_bye(peer, "b")
    refute_receive {:sipper_call, ^call, _}, 50
    assert_quiet(peer)
    assert :ok = Sipper.hangup(ua, call)
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
    assert :ok = Sipper.close(ua)
  end

  test "a cached ACK can replay while the worker is busy, only until Timer M", ctx do
    %{peer: peer, invite: invite, call: call, ua: ua} = ctx
    first = success(peer, invite, "a")
    send_packet(peer, first)
    {_, raw} = expect_packet(peer, "ACK", "a")
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 1_000
    endpoint = :sys.get_state(ua).endpoint
    key = {Message.top_via_branch(invite), "INVITE"}
    timer = :sys.get_state(endpoint).transactions[key].timer_refs.m
    :ok = :sys.suspend(call.flow)

    try do
      send_packet(peer, first)
      assert {_, ^raw} = expect_packet(peer, "ACK", "a")
    after
      :ok = :sys.resume(call.flow)
    end

    assert :sys.get_state(endpoint).transactions[key].timer_refs.m == timer
    assert_quiet(peer)
    send(endpoint, {:timer, key, :m})
    assert :sys.get_state(endpoint).acks == %{}
    send_packet(peer, first)
    send_packet(peer, success(peer, invite, "expired"))
    assert_quiet(peer)
    assert :ok = Sipper.hangup(ua, call)
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1_000
    assert :ok = Sipper.close(ua)
  end

  test "new tags during and after hangup never reopen the call or repeat BYE", ctx do
    %{peer: peer, invite: invite, call: call, ua: ua} = ctx
    first = success(peer, invite, "a")
    send_packet(peer, first)
    {_, raw} = expect_packet(peer, "ACK", "a")
    assert_receive {:sipper_call, ^call, {:answer, "a", _, :final, _}}
    assert_receive {:sipper_call, ^call, {:connected, "a"}}
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}
    {bye, _} = expect_packet(peer, "BYE", "a")
    check_loser(peer, invite, "b")
    send_packet(peer, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
    check_loser(peer, invite, "c")
    send_packet(peer, first)
    assert {_, ^raw} = expect_packet(peer, "ACK", "a")
    refute_receive {:sipper_call, ^call, _}, 50
    assert_quiet(peer)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "an additional fork after a crossing 200 and local cancellation is cleaned up", ctx do
    %{peer: peer, invite: invite, call: call, ua: ua} = ctx
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}
    send_packet(peer, success(peer, invite, "a"))
    expect_packet(peer, "ACK", "a")
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}
    check_loser(peer, invite, "b")
    refute_receive {:sipper_call, ^call, _}, 50
    assert_quiet(peer)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  @spec check_loser(peer(), Message.t(), binary()) :: :ok
  defp check_loser(peer, invite, tag) do
    response = success(peer, invite, tag)
    send_packet(peer, response)
    {_, raw} = expect_packet(peer, "ACK", tag)
    accept_bye(peer, tag)
    send_packet(peer, response)
    assert {_, ^raw} = expect_packet(peer, "ACK", tag)
    :ok
  end

  @spec accept_bye(peer(), binary()) :: :ok
  defp accept_bye(peer, tag) do
    {bye, _} = expect_packet(peer, "BYE", tag)
    assert bye.request_uri == target(peer, tag)
    send_packet(peer, Message.response(bye, 200, "OK"))
  end

  @spec target(peer(), binary()) :: binary()
  defp target({_, port, _}, tag), do: "sip:#{tag}@127.0.0.1:#{port}"

  @spec success(peer(), Message.t(), binary()) :: Message.t()
  defp success(peer, invite, tag) do
    Message.response(invite, 200, "OK", [{"Contact", "<#{target(peer, tag)}>"}])
    |> Message.put_first("To", Message.get(invite, "To") <> ";tag=" <> tag)
    |> Message.set_body("answer-" <> tag, "application/sdp")
  end

  @spec send_packet(peer(), Message.t()) :: :ok
  defp send_packet({socket, _, source}, message) do
    :ok = :gen_udp.send(socket, @ip, source, Message.encode(message))
  end

  @spec expect_packet(peer(), binary(), binary()) :: {Message.t(), binary()}
  defp expect_packet({socket, _, source}, method, tag) do
    assert {:ok, {@ip, ^source, bytes}} = :gen_udp.recv(socket, 0, 1_000)
    packet = Message.parse!(bytes, framing: :datagram)
    assert {packet.method, Message.to_tag(packet)} == {method, tag}
    {packet, bytes}
  end

  @spec assert_quiet(peer()) :: :ok
  defp assert_quiet({socket, _, _}) do
    assert {:error, :timeout} = :gen_udp.recv(socket, 0, 70)
    :ok
  end
end
