defmodule Sipper.Protocol.AttemptTest do
  use ExUnit.Case, async: true
  alias Sipper.{Attempt, Error}
  @ip {127, 0, 0, 1}
  @opts [offer: "opaque"]

  setup do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(s)
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
    %{s: s, ua: ua, ep: :sys.get_state(ua).endpoint, uri: "sip:601@127.0.0.1:#{p}"}
  end

  test "an unused attempt belongs to its creator and closes permanently", c do
    a = Sipper.prepare_call(c.ua)
    ref = Sipper.correlation(a)
    assert is_reference(ref)

    Task.await(
      Task.async(fn ->
        assert {:error, %Error{kind: :not_owner, correlation: ^ref}} =
                 Sipper.submit_call(a, c.uri, @opts, 500)

        assert {:error, %Error{kind: :not_owner}} = Sipper.withdraw(a)
      end)
    )

    assert :withdrawn = Sipper.withdraw(a)
    assert :withdrawn = Sipper.withdraw(a)

    assert {:error, %Error{kind: :stale_handle, correlation: ^ref}} =
             Sipper.submit_call(a, c.uri, @opts, 500)

    silent(c)
  end

  test "rejection consumes the attempt and keeps its correlation", c do
    for {options, budget, kind} <- [
          {[], 100, :missing_offer},
          {@opts, 0, :invalid_option},
          {@opts, 60_001, :invalid_option}
        ] do
      a = Sipper.prepare_call(c.ua)
      ref = Sipper.correlation(a)

      assert {:error, %Error{kind: ^kind, correlation: ^ref}} =
               Sipper.submit_call(a, c.uri, options, budget)

      assert {:error, %Error{kind: :stale_handle}} = Sipper.submit_call(a, c.uri, @opts, 500)
    end
  end

  test "stalled account cannot act on an expired submission", c do
    a = Sipper.prepare_call(c.ua)
    ref = Sipper.correlation(a)
    :sys.suspend(c.ua)

    try do
      assert {:error, %Error{kind: :withdrawn, stage: :admit, correlation: ^ref}} =
               Sipper.submit_call(a, c.uri, @opts, 50)
    after
      :sys.resume(c.ua)
    end

    assert :sys.get_state(c.ua).calls == %{}
    silent(c)
    refute_received {:sipper_call, _, _}
  end

  test "legacy admission is bounded when the account stalls", c do
    :sys.suspend(c.ua)

    try do
      owner = Task.async(fn -> Sipper.call(c.ua, c.uri, @opts) end)
      assert {:ok, {:error, %Error{kind: :withdrawn}}} = Task.yield(owner, 1700)
    after
      :sys.resume(c.ua)
    end

    silent(c)
  end

  for action <- [:withdraw, :deadline, :owner_loss] do
    @tag action: action
    test "#{action} after admission fences the actual first write", c do
      :sys.suspend(c.ep)
      parent = self()

      owner =
        spawn_monitor(fn ->
          a = Sipper.prepare_call(c.ua)
          budget = if c.action == :deadline, do: 200, else: 3000
          {:ok, call} = Sipper.submit_call(a, c.uri, @opts, budget)
          assert Sipper.correlation(a) == Sipper.correlation(call)
          send(parent, {:admitted, call})

          receive do
            :withdraw -> send(parent, Sipper.withdraw(a))
            :exit -> exit(:normal)
            :wait -> :ok
          end

          receive do
            {:sipper_call, ^call, {:ended, reason, cleanup}} ->
              send(parent, {:ended, reason, cleanup})
          after
            3000 -> :timeout
          end
        end)

      {pid, monitor} = owner

      try do
        assert_receive {:admitted, call}, 1000
        assert Process.alive?(call.flow)

        case c.action do
          :withdraw ->
            send(pid, :withdraw)
            assert_receive :withdrawn

          :deadline ->
            send(pid, :wait)
            Process.sleep(240)

          :owner_loss ->
            send(pid, :exit)
            assert_receive {:DOWN, ^monitor, :process, ^pid, :normal}
        end
      after
        :sys.resume(c.ep)
      end

      if c.action != :owner_loss, do: assert_receive({:ended, _, :no_request}, 1000)
      silent(c)
    end
  end

  test "loss before lookup, while queued, and after admission gives distinct local outcomes", c do
    a = Sipper.prepare_call(c.ua)
    {:ok, call} = Sipper.submit_call(a, c.uri, @opts, 1000)
    assert {:ok, {@ip, _, "INVITE " <> _}} = :gen_udp.recv(c.s, 0, 1000)
    monitor = Sipper.monitor(call)
    Process.unlink(c.ua)
    :sys.suspend(c.ua)

    spawn(fn ->
      Process.sleep(40)
      Process.exit(c.ua, :kill)
    end)

    b = Sipper.prepare_call(c.ua)
    assert {:error, %Error{kind: :withdrawn}} = Sipper.submit_call(b, c.uri, @opts, 1000)
    assert_receive {:DOWN, ^monitor, :process, _, :killed}
    assert {:error, %Error{kind: :stale_handle}} = Sipper.answer(call, make_ref(), "late")
    assert {:error, %Error{kind: :stale_handle}} = Sipper.hangup(call)
    assert {:error, %Error{kind: :ua_down}} = Sipper.call(c.ua, c.uri, @opts)
    assert {:error, %Error{kind: :admission_unknown}} = Sipper.withdraw(a)
  end

  test "closed gate never grants another candidate" do
    assert Attempt.permission(:withdrawn, true) == :deny
    assert Attempt.permission(:queued, false) == :deny
    assert Attempt.permission(:queued, true) == :claim
    assert Attempt.permission(:authorized, false) == :allow
  end

  test "a lost admission reply after the peer receives INVITE cancels by original reference", c do
    a = Sipper.prepare_call(c.ua)
    ref = Sipper.correlation(a)
    suppress_reply(c.ua)

    assert {:error, %Error{kind: :admission_unknown, correlation: ^ref}} =
             Sipper.submit_call(a, c.uri, @opts, 350)

    assert {:ok, {@ip, client, raw}} = :gen_udp.recv(c.s, 0, 500)
    invite = Sipper.Message.parse!(raw)
    assert invite.method == "INVITE"
    assert {:error, %Error{kind: :admission_unknown}} = Sipper.withdraw(a)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.submit_call(a, c.uri, @opts, 1000)
    assert_receive {:sipper_call, call, {:ending, :local}}, 500
    assert Sipper.correlation(call) == ref
    reply(c, client, invite, 180)
    assert {:ok, {@ip, ^client, cancel}} = :gen_udp.recv(c.s, 0, 500)
    assert %Sipper.Message{method: "CANCEL"} = cancel = Sipper.Message.parse!(cancel)
    reply(c, client, cancel, 200)
    reply(c, client, invite, 487)
    assert {:ok, {@ip, ^client, "ACK " <> _}} = :gen_udp.recv(c.s, 0, 500)
    assert_receive {:sipper_call, ^call, {:ended, :local, :cancelled}}, 500
    silent(c)
    refute_received {:sipper_call, _, {:ended, _, _}}
  end

  test "losing the admission reply before the first write closes the queued attempt", c do
    :sys.suspend(c.ep)
    a = Sipper.prepare_call(c.ua)
    ref = Sipper.correlation(a)
    suppress_reply(c.ua)

    try do
      assert {:error, %Error{kind: :withdrawn, correlation: ^ref}} =
               Sipper.submit_call(a, c.uri, @opts, 150)

      assert :withdrawn = Sipper.withdraw(a)
    after
      :sys.resume(c.ep)
    end

    assert_receive {:sipper_call, call, {:ended, _, :no_request}}, 1000
    assert Sipper.correlation(call) == ref
    silent(c)
  end

  # Execute the real handler inside the suspended account while dropping
  # only its reply. The worker, endpoint and UDP transport are unchanged.
  @spec suppress_reply(pid()) :: pid()
  defp suppress_reply(ua) do
    :sys.suspend(ua)

    spawn_link(fn ->
      :sys.replace_state(ua, fn state ->
        receive do
          {:"$gen_call", from, {:submit_call, _, _, _, _} = request} ->
            {:reply, {:ok, _}, next} = Sipper.Account.handle_call(request, from, state)
            next
        after
          1500 -> raise "missing submission"
        end
      end)

      :sys.resume(ua)
    end)
  end

  @spec reply(map(), :inet.port_number(), Sipper.Message.t(), integer()) :: :ok
  defp reply(c, port, req, status) do
    response = Sipper.Message.response(req, status, Sipper.Message.reason_phrase(status))
    response = Sipper.Message.put(response, "To", Sipper.Message.get(req, "To") <> ";tag=peer")
    :gen_udp.send(c.s, @ip, port, Sipper.Message.encode(response))
  end

  test "an authorized withdrawal prevents connection even while the account is suspended", c do
    a = Sipper.prepare_call(c.ua)
    {:ok, call} = Sipper.submit_call(a, c.uri, @opts, 1000)
    assert {:ok, {@ip, client, raw}} = :gen_udp.recv(c.s, 0, 500)
    invite = Sipper.Message.parse!(raw)

    final =
      invite
      |> Sipper.Message.response(200, "OK", [{"Contact", "<#{c.uri}>"}])
      |> Sipper.Message.put("To", Sipper.Message.get(invite, "To") <> ";tag=crossed")
      |> Sipper.Message.set_body("answer", "application/sdp")

    :sys.suspend(c.ua)

    try do
      assert {:error, %Error{kind: :admission_unknown}} = Sipper.withdraw(a)
      :ok = :gen_udp.send(c.s, @ip, client, Sipper.Message.encode(final))
      assert {:ok, {@ip, ^client, "ACK " <> _}} = :gen_udp.recv(c.s, 0, 500)
      assert {:ok, {@ip, ^client, bye}} = :gen_udp.recv(c.s, 0, 500)
      assert %Sipper.Message{method: "BYE"} = bye = Sipper.Message.parse!(bye)

      :ok =
        :gen_udp.send(
          c.s,
          @ip,
          client,
          Sipper.Message.encode(Sipper.Message.response(bye, 200, "OK"))
        )
    after
      :sys.resume(c.ua)
    end

    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 500
    refute_received {:sipper_call, ^call, {:connected, _}}
  end

  for action <- [:answer, :hangup] do
    @tag action: action
    test "#{action} reports uncertainty after delivery and account loss", c do
      {:ok, call} = Sipper.call(c.ua, c.uri, @opts)
      assert {:ok, {@ip, _, "INVITE " <> _}} = :gen_udp.recv(c.s, 0, 500)
      target = if c.action == :answer, do: call.flow, else: c.ua
      Process.unlink(c.ua)
      :sys.suspend(target)

      killer =
        Task.async(fn ->
          assert Enum.any?(1..200, fn _ ->
                   Process.sleep(2)
                   {:messages, messages} = Process.info(target, :messages)
                   Enum.any?(messages, &match?({:"$gen_call", _, _}, &1))
                 end)

          Process.exit(c.ua, :kill)
          if target != c.ua, do: Process.exit(target, :kill)
          :ok
        end)

      result =
        case c.action do
          :answer -> Sipper.answer(call, make_ref(), "late")
          :hangup -> Sipper.hangup(call)
        end

      assert {:error, %Error{kind: :admission_unknown}} = result
      assert :ok = Task.await(killer)
    end
  end

  @spec silent(map()) :: :ok
  defp silent(c) do
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 120)
    :ok
  end
end
