defmodule Sipper.Protocol.AttemptTest do
  # These wire deadlines need isolation from concurrent Lean runners.
  use ExUnit.Case, async: false
  alias Sipper.{Attempt, Error, Message}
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
    assert Attempt.permission(:withdrawn, true, true) == :deny
    assert Attempt.permission(:queued, true, false) == :deny
    assert Attempt.permission(:queued, true, true) == :claim
    assert Attempt.permission(:authorized, true, false) == :allow
    assert Attempt.permission(:authorized, false, true) == :cancel
    assert Attempt.permission(:cancelling, true, true) == :cancel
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
    # RFC 3261 §§9.1 and 17.1.1.2. Until the first provisional, the
    # transaction retransmits the original INVITE and CANCEL must wait.
    assert {:ok, {@ip, ^client, ^raw}} = :gen_udp.recv(c.s, 0, 1000)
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

  @spec whereis_name(atom()) :: :undefined
  def whereis_name(:slow) do
    Process.sleep(2000)
    :undefined
  end

  test "a nonlocal GenServer name gets a typed error" do
    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.call({:newname, :bogus@host}, "sip:600@127.0.0.1", offer: "anonymous")
  end

  test "a slow local via lookup cannot bypass one second admission" do
    t =
      Task.async(fn ->
        Sipper.call({:via, __MODULE__, :slow}, "sip:600@127.0.0.1", offer: "opaque")
      end)

    assert {:ok, {:error, %Error{kind: :invalid_option}}} = Task.yield(t, 1400)
  end

  for {mode, method} <- [{:ack, "ACK"}, {:prack, "PRACK"}] do
    @tag mode: mode, method: method
    test "lost #{method} reply remains unknown after the peer receives the answer", c do
      mode = c.mode
      method = c.method
      parent = self()

      responder =
        spawn(fn ->
          receive do
            {:sipper_call, call, {:offer, _, key, ^mode, _, _}} ->
              send(parent, :offer_received)

              receive do
                :go -> send(parent, {:answer_result, Sipper.answer(call, key, "answer")})
              end
          end

          Process.sleep(:infinity)
        end)

      fallback = spawn(fn -> Process.sleep(:infinity) end)

      on_exit(fn ->
        Process.exit(responder, :kill)
        Process.exit(fallback, :kill)
      end)

      attempt = Sipper.prepare_call(c.ua)

      {:ok, _call} =
        Sipper.submit_call(
          attempt,
          c.uri,
          [offer: :delayed, reliable: :supported, responder: responder, fallback: fallback],
          1000
        )

      {:ok, {@ip, port, raw}} = :gen_udp.recv(c.s, 0, 1000)
      req = Message.parse!(raw)

      {status, extra} =
        case mode do
          :ack -> {200, []}
          :prack -> {183, [{"Require", "100rel"}, {"RSeq", "15"}]}
        end

      final =
        req
        |> Message.response(status, Message.reason_phrase(status), [
          {"Contact", "<#{c.uri}>"} | extra
        ])
        |> Message.put("To", Message.get(req, "To") <> ";tag=one")
        |> Message.set_body("offer", "application/sdp")

      :ok = :gen_udp.send(c.s, @ip, port, Message.encode(final))
      assert_receive :offer_received, 500
      Process.unlink(c.ua)
      :ok = :sys.suspend(c.ep)
      send(responder, :go)

      :sys.replace_state(c.ep, fn state ->
        receive do
          {:"$gen_call", from, command} when elem(command, 0) in [:ack, :request_message] ->
            {:reply, {:ok, _}, next} = Sipper.Endpoint.handle_call(command, from, state)
            next
        after
          1000 -> raise "missing answer command"
        end
      end)

      assert {:ok, {@ip, ^port, answer}} = :gen_udp.recv(c.s, 0, 500)
      assert %{method: ^method, body: "answer"} = Message.parse!(answer)
      Process.exit(c.ua, :kill)
      assert_receive {:answer_result, result}, 500
      assert {:error, %Error{kind: :admission_unknown, stage: :negotiate}} = result
    end
  end

  test "a 180 after withdrawal triggers CANCEL with account stalled", c do
    attempt = Sipper.prepare_call(c.ua)
    {:ok, call} = Sipper.submit_call(attempt, c.uri, [offer: "opaque"], 1000)
    {:ok, {@ip, port, raw}} = :gen_udp.recv(c.s, 0, 1000)
    req = Message.parse!(raw)
    :sys.suspend(c.ua)

    observed =
      try do
        {:error, %Error{kind: :admission_unknown}} = Sipper.withdraw(attempt)

        provisional =
          req
          |> Message.response(180, "Ringing", [{"Contact", "<#{c.uri}>"}])
          |> Message.put("To", Message.get(req, "To") <> ";tag=one")

        :ok = :gen_udp.send(c.s, @ip, port, Message.encode(provisional))

        assert Enum.any?(1..100, fn _ ->
                 Process.sleep(2)
                 st = :sys.get_state(call.flow)
                 st.phase == :ending or st.pending[st.invite_ref][:seen_response?]
               end)

        :gen_udp.recv(c.s, 0, 600)
      after
        :sys.resume(c.ua)
      end

    cancelled = if observed == {:error, :timeout}, do: :gen_udp.recv(c.s, 0, 500), else: observed
    assert {:ok, {@ip, ^port, "CANCEL " <> _}} = cancelled
    {:ok, {_, _, bytes}} = cancelled
    cancel = Message.parse!(bytes)
    :ok = :gen_udp.send(c.s, @ip, port, Message.encode(Message.response(cancel, 200, "OK")))

    :ok =
      :gen_udp.send(
        c.s,
        @ip,
        port,
        Message.encode(Message.response(req, 487, "Request Terminated"))
      )

    assert {:ok, {@ip, ^port, "ACK " <> _}} = :gen_udp.recv(c.s, 0, 500)
    assert_receive {:sipper_call, ^call, {:ended, :local, :cancelled}}, 500
    assert {:ok, {@ip, ^port, "CANCEL " <> _}} = observed
  end

  for action <- [:owner_loss, :withdraw] do
    @tag branch: action
    test "new RFC3263 candidate stays silent after #{action}", c do
      {:ok, s2} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
      {:ok, p2} = :inet.port(s2)
      {:ok, p1} = :inet.port(c.s)
      resolver = two_candidate_resolver([%{port: p1}, %{port: p2}])

      {:ok, ua} =
        Sipper.Account.start_link(
          [account: [aor: "sip:600@voice.example.test", routing: :rfc3263]],
          resolver
        )

      ep = :sys.get_state(ua).endpoint
      parent = self()

      {owner, monitor} =
        spawn_monitor(fn ->
          attempt = Sipper.prepare_call(ua)

          {:ok, call} =
            Sipper.submit_call(attempt, "sip:601@voice.example.test", [offer: "opaque"], 3000)

          send(parent, {:admitted, call})

          receive do
            :withdraw -> send(parent, Sipper.withdraw(attempt))
            :owner_loss -> exit(:normal)
          end

          Process.sleep(1000)
        end)

      assert_receive {:admitted, _call}, 1000
      {:ok, {@ip, port, raw}} = :gen_udp.recv(c.s, 0, 1000)
      req = Message.parse!(raw)
      :sys.suspend(ua)

      final =
        req
        |> Message.response(503, "Busy")
        |> Message.put("To", Message.get(req, "To") <> ";tag=one")

      :ok = :gen_udp.send(c.s, @ip, port, Message.encode(final))
      assert {:ok, {@ip, ^port, "ACK " <> _}} = :gen_udp.recv(c.s, 0, 500)
      :sys.suspend(ep)
      :sys.resume(ua)

      assert Enum.any?(1..100, fn _ ->
               Process.sleep(2)
               {:messages, msgs} = Process.info(ep, :messages)
               Enum.any?(msgs, &match?({:"$gen_cast", {:queue_invite, _, _, _, _}}, &1))
             end)

      :sys.suspend(ua)

      try do
        send(owner, c.branch)

        case c.branch do
          :owner_loss -> assert_receive {:DOWN, ^monitor, :process, ^owner, :normal}, 500
          :withdraw -> assert_receive {:error, %Error{kind: :admission_unknown}}, 500
        end

        :sys.resume(ep)
        assert {:error, :timeout} = :gen_udp.recv(s2, 0, 200)
      after
        :sys.resume(ua)
      end
    end
  end

  test "private PRACK answer during failover loses its reply and retires normally" do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(s)
    {:ok, backup} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p2} = :inet.port(backup)
    resolver = two_candidate_resolver([%{port: p}, %{port: p2}])

    {:ok, ua} =
      Sipper.Account.start_link(
        [account: [aor: "sip:600@voice.example.test", routing: :rfc3263]],
        resolver
      )

    ep = :sys.get_state(ua).endpoint
    uri = "sip:601@voice.example.test"
    parent = self()

    fallback =
      spawn(fn ->
        receive do
          {:sipper_fallback, call, {:decline_needed, _, key, _, _}} ->
            send(parent, :offer_received)

            receive do
              :go ->
                send(parent, {:answer_result, Sipper.answer(call, key, {:decline, "decline"})})
            end
        end

        Process.sleep(:infinity)
      end)

    responder = spawn(fn -> Process.sleep(:infinity) end)

    on_exit(fn ->
      Process.exit(responder, :kill)
      Process.exit(fallback, :kill)
    end)

    attempt = Sipper.prepare_call(ua)

    {:ok, call} =
      Sipper.submit_call(
        attempt,
        uri,
        [offer: :delayed, reliable: :supported, responder: responder, fallback: fallback],
        1000
      )

    flow_mon = Process.monitor(call.flow)
    {:ok, {@ip, port, raw}} = :gen_udp.recv(s, 0, 1000)
    req = Message.parse!(raw)

    early =
      req
      |> Message.response(183, "Progress", [
        {"Contact", "<sip:a@127.0.0.1:#{p}>"},
        {"Require", "100rel"},
        {"RSeq", "15"}
      ])
      |> Message.put("To", Message.get(req, "To") <> ";tag=one")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(s, @ip, port, Message.encode(early))
    assert_receive :offer_received, 500
    Process.unlink(ua)
    :ok = :sys.suspend(ua)

    final =
      req
      |> Message.response(503, "Busy")
      |> Message.put("To", Message.get(req, "To") <> ";tag=one")

    :ok = :gen_udp.send(s, @ip, port, Message.encode(final))
    assert {:ok, {@ip, ^port, "ACK " <> _}} = :gen_udp.recv(s, 0, 500)

    assert Enum.any?(1..100, fn _ ->
             Process.sleep(2)
             {:messages, msgs} = Process.info(ua, :messages)
             Enum.any?(msgs, &match?({:call_routes, _, _, _, _}, &1))
           end)

    :ok = :sys.suspend(ep)
    send(fallback, :go)

    :sys.replace_state(ep, fn state ->
      receive do
        {:"$gen_call", from, {:request_message, %{method: "PRACK"}, _, _} = command} ->
          {:reply, {:ok, _}, next} = Sipper.Endpoint.handle_call(command, from, state)
          next
      after
        1000 -> raise "no PRACK command"
      end
    end)

    assert {:ok, {@ip, ^port, raw_prack}} = :gen_udp.recv(s, 0, 500)
    assert %{method: "PRACK", body: "decline"} = Message.parse!(raw_prack)
    Process.exit(ua, :kill)
    assert_receive {:answer_result, result}, 500
    assert {:error, %Error{kind: :admission_unknown, stage: :negotiate}} = result
    assert_receive {:DOWN, ^flow_mon, :process, _, reason}, 500
    assert reason == :normal
  end

  @spec two_candidate_resolver([%{port: :inet.port_number()}]) :: Sipper.Discovery.resolver()
  defp two_candidate_resolver(peers) do
    srv =
      peers
      |> Enum.with_index()
      |> Enum.map(fn {peer, index} ->
        %{
          type: :srv,
          priority: index * 10,
          weight: 1,
          port: peer.port,
          target: "edge#{index}.example.test",
          ttl: 60
        }
      end)

    addresses =
      peers
      |> Enum.with_index()
      |> Enum.map(fn {_peer, index} ->
        {{"edge#{index}.example.test", :a}, [%{type: :a, address: {127, 0, 0, 1}, ttl: 60}]}
      end)

    records =
      Map.merge(
        %{
          {"voice.example.test", :naptr} => [
            %{
              type: :naptr,
              order: 10,
              preference: 10,
              flags: "s",
              services: "SIP+D2U",
              regexp: "",
              replacement: "_sip._udp.voice.example.test",
              ttl: 60
            }
          ],
          {"_sip._udp.voice.example.test", :srv} => srv
        },
        Map.new(addresses)
      )

    fn name, type ->
      case Map.fetch(records, {name, type}) do
        {:ok, result} -> {:ok, result}
        :error -> {:error, :nodata}
      end
    end
  end

  @spec silent(map()) :: :ok
  defp silent(c) do
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 120)
    :ok
  end
end
