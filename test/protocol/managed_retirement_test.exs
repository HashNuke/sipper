defmodule Sipper.Protocol.ManagedRetirementTest do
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

  @spec confirm(map()) :: {reference(), pid(), {binary(), binary()}}
  defp confirm(%{peer: peer, invite: invite, call: call, ua: ua}) do
    monitor = Process.monitor(call.flow)
    send_packet(peer, success(peer, invite, "a"))
    expect_packet(peer, "ACK", "a")
    assert_receive {:sipper_call, ^call, {:answer, "a", _, :final, _}}, 1000
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 1000
    ep = :sys.get_state(ua).endpoint
    key = {Message.top_via_branch(invite), "INVITE"}
    assert Map.has_key?(:sys.get_state(ep).transactions[key].timer_refs, :m)
    {monitor, ep, key}
  end

  @spec end_winner(map()) :: :ok
  defp end_winner(%{peer: peer, call: call, ua: ua}) do
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 1000
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
    :ok
  end

  @spec expire(pid(), {binary(), binary()}) :: :ok
  defp expire(ep, key) do
    send(ep, {:timer, key, :m})
    refute Map.has_key?(:sys.get_state(ep).transactions, key)
    :ok
  end

  test "end before M retains the flow until endpoint M, then retires", ctx do
    {monitor, ep, key} = confirm(ctx)
    end_winner(ctx)
    refute_receive {:DOWN, ^monitor, :process, _, _}, 70
    assert Map.has_key?(:sys.get_state(ep).transactions[key].timer_refs, :m)
    expire(ep, key)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
  end

  for mode <- [:connected, :cancelled] do
    @mode mode
    test "a late fork after #{mode} needs BYE and its final even across M", ctx do
      {monitor, ep, key} = end_call(ctx, @mode)
      assert_quiet(ctx.peer)
      assert Map.has_key?(:sys.get_state(ep).transactions[key].timer_refs, :m)
      second = success(ctx.peer, ctx.invite, "b")
      send_packet(ctx.peer, second)
      {_, raw} = expect_packet(ctx.peer, "ACK", "b")
      {bye, _} = expect_packet(ctx.peer, "BYE", "b")
      send_packet(ctx.peer, second)
      assert {_, ^raw} = expect_packet(ctx.peer, "ACK", "b")
      expire(ep, key)
      send_packet(ctx.peer, Message.response(bye, 100, "Trying"))
      refute_receive {:DOWN, ^monitor, :process, _, _}, 50
      send_packet(ctx.peer, Message.response(bye, 200, "OK"))
      assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
      refute_receive {:sipper_call, _, _}, 50
      assert_quiet(ctx.peer)
    end
  end

  @spec end_call(map(), :connected | :cancelled) :: {reference(), pid(), {binary(), binary()}}
  defp end_call(ctx, :connected) do
    window = confirm(ctx)
    end_winner(ctx)
    window
  end

  defp end_call(%{call: call, peer: peer, invite: invite, ua: ua}, :cancelled) do
    monitor = Process.monitor(call.flow)
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 500
    send_packet(peer, success(peer, invite, "a"))
    expect_packet(peer, "ACK", "a")
    accept_bye(peer, "a")
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 500
    {monitor, :sys.get_state(ua).endpoint, {Message.top_via_branch(invite), "INVITE"}}
  end

  test "M before hangup leaves winner live and does not start another M at end", ctx do
    {monitor, ep, key} = confirm(ctx)
    expire(ep, key)
    refute_receive {:DOWN, ^monitor, :process, _, _}, 50
    end_winner(ctx)
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
  end

  test "a second private BYE can outlive the first until its own Timer F", ctx do
    {monitor, ep, key} = end_call(ctx, :connected)
    assert_quiet(ctx.peer)

    byes =
      for tag <- ["b", "c"] do
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, tag))
        expect_packet(ctx.peer, "ACK", tag)
        {bye, _} = expect_packet(ctx.peer, "BYE", tag)
        bye
      end

    [first, second] = byes
    expire(ep, key)
    send_packet(ctx.peer, Message.response(first, 481, "Gone"))
    refute_receive {:DOWN, ^monitor, :process, _, _}, 80
    send(ep, {:timer, {Message.top_via_branch(second), "BYE"}, :f})
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
    refute_receive {:sipper_call, _, _}, 50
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
    assert {:ok, {@ip, ^source, bytes}} = :gen_udp.recv(socket, 0, 400)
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
