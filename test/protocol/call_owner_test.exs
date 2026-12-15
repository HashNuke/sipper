defmodule Sipper.Protocol.CallOwnerTest do
  use ExUnit.Case, async: false
  alias Sipper.{CallOwner, Error, Message}

  @ip {127, 0, 0, 1}
  setup ctx do
    supervisor =
      start_supervised!(
        {DynamicSupervisor, strategy: :one_for_one, max_children: ctx[:limit] || 8}
      )

    ua = start_supervised!({Sipper, admin: self(), account: [aor: "sip:600@127.0.0.1"]})
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    %{supervisor: supervisor, ua: ua, s: s, port: port, uri: "sip:601@127.0.0.1:#{port}"}
  end

  @tag limit: 1
  test "only the controller may hang up and capacity refusal never dials", c do
    {owner, port, invite} = dial(c)
    down = Process.monitor(owner)
    reply(c, port, invite, 180, "ring", nil)
    assert_receive {:sipper_call_owner, ^owner, {:progress, _, 180}}, 1000
    assert {:error, :max_children} = CallOwner.start_call(c.supervisor, c.ua, c.uri, "second")

    assert {:error, %Error{kind: :not_owner}} =
             Task.await(Task.async(fn -> CallOwner.hangup(owner) end))

    assert :ok = CallOwner.hangup(owner)
    finish_cancel(c, port, invite, "ring")
    assert_receive {:sipper_call_owner, ^owner, {:ending, :local}}, 1000
    assert_receive {:sipper_call_owner, ^owner, {:ended, :local, :cancelled}}, 1000
    assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 1000
    assert {:error, %Error{kind: :stale_handle}} = CallOwner.hangup(owner)
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  test "a rejected offer ends the attempt without an INVITE", c do
    assert {:ok, owner} = CallOwner.start_call(c.supervisor, c.ua, c.uri, "")
    assert_receive {:sipper_call_owner, ^owner, {:prepared, ref}}, 1000
    assert_receive {:sipper_call_owner, ^owner, {:rejected, %Error{correlation: ^ref}}}, 1000
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  test "two calls forward answers independently and settle on account loss", c do
    calls = [dial(c), dial(c)]

    for {owner, port, invite} <- calls do
      body = Message.call_id(invite)
      reply(c, port, invite, 183, "a", body)

      assert_receive {:sipper_call_owner, ^owner,
                      {:answer, "a", _, :preview, {"application/sdp", ^body}}},
                     1000
    end

    Process.exit(c.ua, :kill)

    for {owner, _, _} <- calls do
      assert_receive {:sipper_call_owner, ^owner, :account_down}, 1000
    end
  end

  for loss <- [:controller, :owner] do
    @tag loss: loss
    test "#{loss} loss cancels a ringing call without restarting it", c do
      parent = self()

      controller =
        spawn_link(fn ->
          {:ok, owner} = CallOwner.start_call(c.supervisor, c.ua, c.uri, "offer")
          send(parent, {:owner, owner})

          receive do
            :stop -> :ok
          end
        end)

      assert_receive {:owner, owner}, 500
      down = Process.monitor(owner)
      {port, invite} = packet(c)
      reply(c, port, invite, 180, "ring", nil)
      if c.loss == :controller, do: send(controller, :stop), else: Process.exit(owner, :kill)
      assert_receive {:DOWN, ^down, :process, ^owner, _}, 1000
      send(controller, :stop)
      finish_cancel(c, port, invite, "ring")
      assert DynamicSupervisor.which_children(c.supervisor) == []
      assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 150)
    end
  end

  test "a lost admission reply retains correlation through cancellation", c do
    # As in test/protocol/attempt_test.exs, deliver the request but discard its reply.
    :sys.suspend(c.ua)

    {owner, ref} =
      try do
        {:ok, owner} = CallOwner.start_call(c.supervisor, c.ua, c.uri, "offer")
        assert_receive {:sipper_call_owner, ^owner, {:prepared, ref}}, 500

        :sys.replace_state(c.ua, fn state ->
          receive do
            {:"$gen_call", from, {:submit_call, _, _, _, _} = request} ->
              {:reply, {:ok, _}, next} = Sipper.Account.handle_call(request, from, state)
              next
          after
            1500 -> raise "missing submission"
          end
        end)

        {owner, ref}
      after
        :sys.resume(c.ua)
      end

    down = Process.monitor(owner)
    {port, invite} = packet(c)
    reply(c, port, invite, 180, "late", nil)

    assert_receive {:sipper_call_owner, ^owner, {:admission_unknown, %Error{correlation: ^ref}}},
                   1800

    assert_receive {:sipper_call_owner, ^owner, {:ending, :local}}, 500
    finish_cancel(c, port, invite, "late")
    assert_receive {:sipper_call_owner, ^owner, {:ended, :local, :cancelled}}, 1000
    assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 500
    refute_received {:sipper_call_owner, ^owner, {:ended, _, _}}
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  @spec finish_cancel(map(), :inet.port_number(), Message.t(), binary()) :: :ok
  defp finish_cancel(c, port, invite, leg) do
    assert {^port, %{method: "CANCEL"} = cancel} = packet(c)
    assert Message.call_id(cancel) == Message.call_id(invite)
    reply(c, port, cancel, 200, leg, nil)
    reply(c, port, invite, 487, leg, nil)
    assert {^port, %{method: "ACK"} = ack} = packet(c)
    assert Message.call_id(ack) == Message.call_id(invite)
    :ok
  end

  @spec dial(map()) :: {pid(), :inet.port_number(), Message.t()}
  defp dial(c) do
    {:ok, owner} = CallOwner.start_call(c.supervisor, c.ua, c.uri, "offer")
    assert_receive {:sipper_call_owner, ^owner, {:prepared, ref}}, 1000
    assert is_reference(ref)
    {port, invite} = packet(c)
    assert invite.method == "INVITE"
    assert invite.body == "offer"
    {owner, port, invite}
  end

  @spec reply(map(), :inet.port_number(), Message.t(), integer(), binary(), binary() | nil) :: :ok
  defp reply(c, client, invite, status, leg, body) do
    response =
      Message.response(invite, status, Message.reason_phrase(status), [{"Contact", "<#{c.uri}>"}])
      |> Message.put("To", Message.get(invite, "To") <> ";tag=" <> leg)

    response = if body, do: Message.set_body(response, body, "application/sdp"), else: response
    :gen_udp.send(c.s, @ip, client, Message.encode(response))
  end

  @spec packet(map()) :: {:inet.port_number(), Message.t()}
  defp packet(c) do
    assert {:ok, {@ip, client, raw}} = :gen_udp.recv(c.s, 0, 1000)
    {client, Message.parse!(raw)}
  end
end
