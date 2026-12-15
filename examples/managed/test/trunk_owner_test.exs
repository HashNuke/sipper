defmodule TrunkExample.OwnerTest do
  use ExUnit.Case, async: true
  alias Sipper.Message
  alias TrunkExample.{Dispatcher, Owner}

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
  test "a full supervisor refuses the second call before sending", c do
    {owner, ref, client, invite} = originate(c)
    reply(c, client, invite, 180, "first", nil)
    assert {:error, :max_children} = Owner.start_call(c.supervisor, c.ua, c.uri, "second")
    refute_receive {:trunk, _, {:prepared, _}}, 50
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
    assert :ok = Owner.hangup(owner)
    finish_cancel(c, client, invite, "first")
    assert_receive {:trunk, ^ref, {:settled, :cancelled, :cancelled}}, 1000
  end

  test "a request exits while its controller retains two independent calls", c do
    controller = self()

    request =
      Task.async(fn ->
        send(controller, {:dial, self(), c.uri})

        receive do
          :started -> :ok
        end
      end)

    request_pid = request.pid
    request_down = Process.monitor(request_pid)
    assert_receive {:dial, ^request_pid, target}
    assert {:ok, first} = Owner.start_call(c.supervisor, c.ua, target, "first")
    assert_receive {:trunk, first_ref, {:prepared, ^first}}, 500
    {port, invite} = packet(c)
    assert invite.body == "first"
    reply(c, port, invite, 180, "first", nil)
    send(request_pid, :started)
    assert :ok = Task.await(request)
    assert_receive {:DOWN, ^request_down, :process, ^request_pid, :normal}, 500
    assert Process.alive?(first)

    {second, second_ref, second_port, second_invite} = originate(c)
    assert first_ref != second_ref
    assert Message.call_id(invite) != Message.call_id(second_invite)

    assert {:error, %Sipper.Error{kind: :not_owner}} =
             Task.await(Task.async(fn -> Owner.hangup(first) end))

    reply(c, second_port, second_invite, 486, "second", nil)
    assert {^second_port, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^second_ref, {:settled, :busy, :final_acked}}, 500
    assert Process.alive?(first)
    assert first != second
    assert :ok = Owner.hangup(first)
    finish_cancel(c, port, invite, "first")
    assert_receive {:trunk, ^first_ref, {:settled, :cancelled, :cancelled}}, 1000
  end

  for loss <- [:controller, :owner] do
    @tag loss: loss
    test "#{loss} loss cancels a ringing call without restarting it", c do
      parent = self()

      controller =
        spawn_link(fn ->
          {:ok, owner} = Owner.start_call(c.supervisor, c.ua, c.uri, "offer")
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
        {:ok, owner} = Owner.start_call(c.supervisor, c.ua, c.uri, "offer")
        assert_receive {:trunk, ref, {:prepared, ^owner}}, 500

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
    assert_receive {:trunk, ^ref, :uncertain}, 1800
    assert_receive {:trunk, ^ref, {:release, :cancelled}}, 500
    finish_cancel(c, port, invite, "late")
    assert_receive {:trunk, ^ref, {:settled, :cancelled, :cancelled}}, 1000
    assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 500
    refute_received {:trunk, ^ref, _}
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

  test "retain previews per fork and release exactly once at hangup", c do
    {owner, ref, client, invite} = originate(c)

    for leg <- ["a", "b"] do
      reply(c, client, invite, 183, leg, leg)

      assert_receive {:trunk, ^ref, {:description, ^leg, :preview, {"application/sdp", ^leg}}},
                     500
    end

    reply(c, client, invite, 200, "a", "a")
    assert {^client, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^ref, {:connected, "a", {"application/sdp", "a"}}}, 500
    Owner.hangup(owner)
    assert_receive {:trunk, ^ref, {:release, :local}}, 500
    assert {^client, %{method: "BYE"} = bye} = packet(c)
    :ok = :gen_udp.send(c.s, @ip, client, Message.encode(Message.response(bye, 200, "OK")))
    assert_receive {:trunk, ^ref, {:settled, :local, {:bye, :confirmed, _}}}, 500
    refute_received {:trunk, ^ref, {:release, _}}
  end

  for {status, reason} <- [{486, :busy}, {603, :declined}, {408, :timeout}] do
    @tag status: status, reason: reason
    test "map #{status} to #{reason} and stop without redial", c do
      {owner, ref, client, invite} = originate(c)
      down = Process.monitor(owner)
      reply(c, client, invite, c.status, "a", nil)
      assert {^client, %{method: "ACK"}} = packet(c)
      reason = c.reason
      assert_receive {:trunk, ^ref, {:release, ^reason}}, 500
      assert_receive {:trunk, ^ref, {:settled, ^reason, :final_acked}}, 500
      assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 500
      assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
    end
  end

  test "account loss releases once with uncertain wire cleanup", c do
    {_, ref, _, _} = originate(c)
    Process.exit(c.ua, :kill)
    assert_receive {:trunk, ^ref, {:release, :account_lost}}, 500
    assert_receive {:trunk, ^ref, {:settled, :account_lost, :unconfirmed}}, 500
    refute_receive {:trunk, ^ref, _}, 100
  end

  test "account loss during BYE settles once without releasing media twice", c do
    {owner, ref, client, invite} = originate(c)
    down = Process.monitor(owner)
    reply(c, client, invite, 200, "a", "answer")
    assert {^client, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^ref, {:connected, "a", _}}, 500
    assert :ok = Owner.hangup(owner)
    assert_receive {:trunk, ^ref, {:release, :local}}, 500
    assert {^client, %{method: "BYE"}} = packet(c)
    Process.exit(c.ua, :kill)
    assert_receive {:trunk, ^ref, {:settled, :account_lost, :unconfirmed}}, 1000
    assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 500
    refute_received {:trunk, ^ref, {:release, _}}
    refute_received {:trunk, ^ref, {:settled, _, _}}
  end

  test "rejection requires no subsequent call events", c do
    {:ok, _} = Owner.start_call(c.supervisor, c.ua, c.uri, "")
    assert_receive {:trunk, ref, {:prepared, _}}, 500
    assert_receive {:trunk, ^ref, {:settled, {:failed, _}, :no_request}}, 500
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  test "assign an incoming owner, reserve before answer, release on remote BYE", c do
    {target, request, i, ref, owner} = incoming(c, 3000)
    :ok = Sipper.assign(i, owner)
    assert_receive {:trunk, ^ref, {:reserve, {"application/sdp", "offer"}}}, 500
    Owner.accept(owner, "answer")
    assert {_, %{status: 200, body: "answer"} = final} = packet(c)

    for {method, seq} <- [{"ACK", 1}, {"BYE", 2}] do
      m =
        %{request | method: method, request_uri: Sipper.Dialog.remote_target(final)}
        |> Message.put("CSeq", "#{seq} #{method}")
        |> Message.put("Via", "SIP/2.0/UDP 127.0.0.1:#{c.port};branch=z9hG4bK#{method};rport")
        |> Message.put("To", Message.get(final, "To"))
        |> Message.set_body("")

      :ok = :gen_udp.send(c.s, @ip, target, Message.encode(m))
    end

    assert {_, %{status: 200}} = packet(c)
    assert_receive {:trunk, ^ref, :connected}, 500
    assert_receive {:trunk, ^ref, {:release, :remote}}, 500
    assert_receive {:trunk, ^ref, {:settled, :remote, :remote_bye}}, 500
  end

  test "cancel ringing without connecting and settle only after 487", c do
    {owner, ref, client, invite} = originate(c)
    reply(c, client, invite, 180, "ringing", nil)
    assert :ok = Owner.hangup(owner)
    assert_receive {:trunk, ^ref, {:release, :cancelled}}, 500
    assert {^client, %{method: "CANCEL"} = cancel} = packet(c)
    refute_received {:trunk, ^ref, {:settled, _, _}}
    reply(c, client, cancel, 200, "ringing", nil)
    reply(c, client, invite, 487, "ringing", nil)
    assert {^client, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^ref, {:settled, :cancelled, :cancelled}}, 500
    refute_received {:trunk, ^ref, {:connected, _, _}}
  end

  test "bounded admission withdrawal settles without a wire request", c do
    :sys.suspend(c.ua)

    try do
      {:ok, _} = Owner.start_call(c.supervisor, c.ua, c.uri, "offer")
      assert_receive {:trunk, ref, {:prepared, _}}, 500
      assert_receive {:trunk, ^ref, {:settled, :withdrawn, :no_request}}, 1800
    after
      :sys.resume(c.ua)
    end

    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  test "a command after the owner has stopped leaves the administrator alive", c do
    {owner, ref, client, invite} = originate(c)
    down = Process.monitor(owner)
    reply(c, client, invite, 486, "a", nil)
    assert_receive {:trunk, ^ref, {:settled, :busy, _}}, 500
    assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 500
    assert {:error, %Sipper.Error{kind: :stale_handle}} = Owner.hangup(owner)
    assert {:error, %Sipper.Error{kind: :stale_handle}} = Owner.accept(owner, "late")
  end

  @tag timeout: 12_000
  test "a stalled account makes hangup uncertain without exiting the administrator", c do
    {owner, ref, client, invite} = originate(c)
    reply(c, client, invite, 180, "a", nil)
    :sys.suspend(c.ua)

    try do
      assert {:error, %Sipper.Error{kind: :admission_unknown}} = Owner.hangup(owner)
    after
      :sys.resume(c.ua)
    end

    assert_receive {:trunk, ^ref, {:release, :cancelled}}, 500
    assert {^client, %{method: "CANCEL"} = cancel} = packet(c)
    reply(c, client, cancel, 200, "a", nil)
    reply(c, client, invite, 487, "a", nil)
    assert {^client, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^ref, {:settled, :cancelled, :cancelled}}, 500
  end

  test "dispatcher retains settlement on cancellation before assignment", c do
    {target, request, invitation, ref, owner} = incoming(c, 500)
    down = Process.monitor(owner)
    cancel(c, target, request)
    assert_receive {:sipper_invitation, ^invitation, {:ended, :cancelled, :final_sent}}, 500

    assert {{:error, %Sipper.Error{kind: :stale_handle}}, %{}} =
             Owner.assign(%{}, invitation, owner)

    assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 800
    refute_received {:trunk, ^ref, _}
  end

  test "ordered assignment and cancellation can arrive after decision expiry", c do
    {target, request, invitation, ref, owner} = incoming(c, 400)
    :sys.suspend(c.ua)

    try do
      assert :ok = Sipper.assign(invitation, owner)
      cancel(c, target, request)
      refute_receive {:trunk, ^ref, _}, 550
    after
      :sys.resume(c.ua)
    end

    assert_receive {:trunk, ^ref, {:reserve, _}}, 500
    assert_receive {:trunk, ^ref, {:settled, :cancelled, :final_sent}}, 500
  end

  test "dispatcher can retire an uncertain unassigned child silently", c do
    {_, _, invitation, ref, owner} = incoming(c, 500)
    monitor = Process.monitor(owner)
    assert_receive {:sipper_invitation, ^invitation, {:ended, :expired, :final_sent}}, 1000
    assert %{} == Owner.retire(%{ref => owner}, invitation)
    assert_receive {:DOWN, ^monitor, :process, ^owner, :normal}, 500
    refute_received {:trunk, ^ref, _}
  end

  test "uncertain assignment retains the child for a late reserve", c do
    {_, _, invitation, ref, owner} = incoming(c, 4000)
    endpoint = :sys.get_state(c.ua).endpoint
    :sys.suspend(endpoint)

    try do
      assert {{:error, %Sipper.Error{kind: :admission_unknown}}, %{^ref => ^owner}} =
               Owner.assign(%{}, invitation, owner)
    after
      :sys.resume(endpoint)
    end

    assert_receive {:trunk, ^ref, {:reserve, _}}, 500
    assert :ok = Owner.accept(owner, "answer")
    assert {_, %{status: 200, body: "answer"}} = packet(c)
  end

  for stalled <- [:account, :child] do
    @tag stalled: stalled
    test "account loss settles once with a stalled #{stalled} during assignment", c do
      dispatcher = Dispatcher.new(c.ua)
      {_, _, invitation, ref, owner} = incoming(c, 3000)
      monitor = Process.monitor(owner)
      suspended = if c.stalled == :account, do: c.ua, else: owner
      :sys.suspend(suspended)
      assert {:ok, dispatcher} = Dispatcher.assign(dispatcher, invitation, owner)

      if c.stalled == :child do
        assert Enum.any?(1..100, fn _ ->
                 Process.sleep(2)
                 {:messages, messages} = Process.info(owner, :messages)
                 {:sipper_invitation, invitation, :assigned} in messages
               end)
      end

      Process.exit(c.ua, :kill)
      ua = c.ua
      assert_receive {:DOWN, _, :process, ^ua, _} = down, 500

      assert {[
                {:trunk, ^ref, {:release, :account_lost}},
                {:trunk, ^ref, {:settled, :account_lost, :unconfirmed}}
              ], retired} =
               Dispatcher.handle(dispatcher, down)

      if c.stalled == :child, do: :sys.resume(owner)
      assert_receive {:DOWN, ^monitor, :process, ^owner, :normal}, 500

      if c.stalled == :child do
        for _ <- 1..3 do
          assert_receive {:trunk, ^ref, _} = late, 500
          assert {[], ^retired} = Dispatcher.handle(retired, late)
        end
      end

      assert {[], ^retired} = Dispatcher.handle(retired, down)
    end
  end

  test "a dispatcher terminal event retains correlation and wins before account loss", c do
    dispatcher = Dispatcher.new(c.ua)
    {target, request, invitation, ref, owner} = incoming(c, 3000)
    cancel(c, target, request)

    assert {{:error, %Sipper.Error{kind: :stale_handle}}, dispatcher} =
             Dispatcher.assign(dispatcher, invitation, owner)

    assert_receive {:sipper_invitation, ^invitation, {:ending, :cancelled}} = ending

    assert {[{:trunk, ^ref, {:release, :cancelled}}], dispatcher} =
             Dispatcher.handle(dispatcher, ending)

    assert_receive {:sipper_invitation, ^invitation, {:ended, :cancelled, :final_sent}} = terminal

    assert {[{:trunk, ^ref, {:settled, :cancelled, :final_sent}}], retired} =
             Dispatcher.handle(dispatcher, terminal)

    Process.exit(c.ua, :kill)
    assert_receive {:DOWN, _, :process, _, _} = down
    assert {[], ^retired} = Dispatcher.handle(retired, down)
  end

  @spec cancel(map(), :inet.port_number(), Message.t()) :: :ok
  defp cancel(c, target, request) do
    cancel =
      %{request | method: "CANCEL"} |> Message.put("CSeq", "1 CANCEL") |> Message.set_body("")

    :ok = :gen_udp.send(c.s, @ip, target, Message.encode(cancel))
    assert {_, %{status: 200}} = packet(c)
    assert {_, %{status: 487}} = packet(c)
    :ok
  end

  @spec incoming(map(), pos_integer()) ::
          {:inet.port_number(), Message.t(), Sipper.Invitation.t(), reference(), pid()}
  defp incoming(c, timeout) do
    {:ok, target} = Sipper.listen(c.ua, self(), {@ip, c.port}, decision_timeout: timeout)

    request =
      Message.request("INVITE", "sip:600@127.0.0.1:#{target}")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{c.port};branch=z9hG4bKstart;rport")
      |> Message.add("From", "<#{c.uri}>;tag=a")
      |> Message.add("To", "<sip:600@127.0.0.1>")
      |> Message.add("CSeq", "1 INVITE")
      |> Message.add("Call-ID", "inbound-test")
      |> Message.add("Max-Forwards", "70")
      |> Message.add("Contact", "<#{c.uri}>")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, target, Message.encode(request))
    assert {_, %{status: 100}} = packet(c)
    assert_receive {:sipper_incoming, i, meta}, 500
    ref = Sipper.correlation(i)
    owner = start_supervised!({Owner, {c.ua, self(), {:incoming, i, meta}}})
    {target, request, i, ref, owner}
  end

  @spec originate(map()) :: {pid(), reference(), :inet.port_number(), Message.t()}
  defp originate(c) do
    {:ok, owner} = Owner.start_call(c.supervisor, c.ua, c.uri, "offer")
    assert_receive {:trunk, ref, {:prepared, ^owner}}, 1000
    {client, invite} = packet(c)
    assert invite.method == "INVITE"
    {owner, ref, client, invite}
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
