defmodule Sipper.Protocol.ManagedByeTest do
  use ExUnit.Case, async: false

  alias Sipper.Message

  @ip {127, 0, 0, 1}
  @moduletag capture_log: true

  @typep peer :: %{
           r: pid(),
           f: pid(),
           ua: pid(),
           call: Sipper.Call.t(),
           s: :gen_udp.socket(),
           src: :inet.port_number(),
           port: :inet.port_number(),
           inv: Message.t()
         }

  setup ctx do
    parent = self()
    r = spawn_link(fn -> relay(parent) end)
    f = spawn_link(fn -> relay(parent) end)

    on_exit(fn ->
      Process.exit(r, :kill)
      Process.exit(f, :kill)
    end)

    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    service = if ctx[:auth] && !ctx[:implicit_port], do: "127.0.0.1:#{port}", else: "127.0.0.1"

    {service, other} =
      if ctx[:pin_prack] do
        {:ok, other} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
        {:ok, logical} = :inet.port(other)
        {"127.0.0.1:#{logical}", other}
      else
        {service, nil}
      end

    account = [aor: "sip:600@127.0.0.1", next_hop: {@ip, port}, t1: ctx[:t1] || 400, t2: 800]

    account =
      if ctx[:auth] do
        variable = "SIPPER_TEST_EARLY_#{System.unique_integer([:positive])}"
        System.put_env(variable, "test-secret")
        on_exit(fn -> System.delete_env(variable) end)

        credential =
          Sipper.Credential.new!(
            scope: :origin,
            realm: "lab",
            username: "600",
            service: "sip:#{service}",
            source: {:env, variable}
          )

        Keyword.merge(account, profile: :loopback_lab, credentials: [credential])
      else
        account
      end

    {:ok, ua} =
      Sipper.Account.start_link([account: account, observer: parent], fn _, _ ->
        {:error, :nodata}
      end)

    start_call = fn ->
      Sipper.call(
        ua,
        "sip:600@#{service}",
        (ctx[:timers] || []) ++
          if(ctx[:pin_prack] == :local,
            do: [offer: "local"],
            else: [offer: :delayed, responder: r, fallback: f]
          )
      )
    end

    owner =
      if ctx[:separate_owner] do
        spawn_link(fn ->
          send(parent, start_call.())
          Process.sleep(:infinity)
        end)
      else
        send(parent, start_call.())
        parent
      end

    assert_receive {:ok, call}, 1000
    {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 1000)
    inv = Message.parse!(raw, framing: :datagram)

    %{
      other: other,
      owner: owner,
      peer: %{r: r, f: f, ua: ua, call: call, s: s, src: src, port: port, inv: inv}
    }
  end

  for decision <- [:local, :answer, :decline] do
    @tag timers: [reliable: :supported], pin_prack: decision
    test "PRACK uses the admitted socket for unchanged service with #{decision}", %{
      peer: c,
      other: other,
      pin_prack: choice
    } do
      {:ok, logical} = :inet.port(other)
      source = %{c | port: logical}

      body =
        case choice do
          :local ->
            provisional(source, "a", 15)
            ""

          :answer ->
            x = early_offer(source, "a")
            assert {:ok, :answered} = reply(c, c.r, x, "yes")
            "yes"

          :decline ->
            x = early_offer(source, "a")
            assert {:ok, :declined} = reply(c, c.r, x, {:decline, "no"})
            "no"
        end

      assert {:error, :timeout} = :gen_udp.recv(other, 0, 100)
      prack = receive_request(c, "PRACK")
      assert prack.body == body
      assert prack.request_uri == "sip:a@127.0.0.1:#{logical}"
    end
  end

  @tag separate_owner: true
  test "owner loss fences the accepting ACK already queued at the endpoint", %{
    peer: c,
    owner: owner
  } do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(ep)

    try do
      send(c.r, {:reply, c.ua, c.call, x, "yes"})
      Process.sleep(60)
      Process.unlink(owner)
      Process.exit(owner, :kill)
      Process.sleep(60)
    after
      :sys.resume(ep)
    end

    assert {"ACK", "reserve"} = wire(c, 500)
    respond(c, bye(c), 200)
    assert_receive {:out, {:error, %{kind: :expired_exchange}}}
  end

  for mode <- [:open, :waiting, :after_m] do
    @mode mode
    test "endpoint exit during #{@mode} ACK obligations prevents clean drain", %{peer: c} do
      select_a(c, offer(c))
      end_a(c)
      if @mode != :open, do: second(c)
      if @mode == :after_m, do: Sipper.TestInviteTimers.expire_accepted(c.ua)
      ep = :sys.get_state(c.ua).endpoint

      task =
        Task.async(fn ->
          Process.sleep(100)
          GenServer.stop(ep)
        end)

      ref = c.call.ref
      result = Sipper.close(c.ua, 1500)

      assert_receive {:sipper_account, _,
                      {:cleanup_failed, ^ref, %{stage: :ack, kind: :ack_failed}}},
                     500

      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      Task.await(task)
      refute_received {:sipper_call, _, {:ended, _, _}}
    end
  end

  test "a failed BYE write during drain leaves an unconfirmed cleanup", %{peer: c} do
    select_a(c, offer(c))
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    ep = :sys.get_state(c.ua).endpoint
    :gen_udp.close(:sys.get_state(ep).socket)
    result = Sipper.close(c.ua, 1000)
    assert_receive {:sipper_call, _, {:ended, :closing, {:unconfirmed, %{stage: :bye}}}}
    assert {:error, %{kind: :drain_incomplete}} = result
  end

  test "endpoint exit after BYE terminates the operation promptly", %{peer: c} do
    select_a(c, offer(c))
    :ok = Sipper.hangup(c.call)
    bye(c)
    :ok = GenServer.stop(:sys.get_state(c.ua).endpoint)
    assert_receive {:sipper_call, _, {:ended, :local, {:unconfirmed, %{stage: :bye}}}}, 500
    refute_receive {:sipper_call, _, {:ended, _, _}}
  end

  test "a probe sent to a lost endpoint fails before its deadline", %{peer: c} do
    :ok = GenServer.stop(:sys.get_state(c.ua).endpoint)
    {:ok, probe} = Sipper.options(c.ua, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:error, %{kind: :transport}}}, 500
  end

  @tag separate_owner: true, auth: true
  test "a stalled worker cannot retry INVITE after owner loss", %{peer: c, owner: owner} do
    :sys.suspend(c.call.flow)

    try do
      Process.unlink(owner)
      Process.exit(owner, :kill)
      Process.sleep(60)

      challenge =
        Message.response(c.inv, 401, "Unauthorized")
        |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
        |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))

      :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(challenge))
      assert {"ACK", _} = wire(c, 500)
      assert :timeout = wire(c, 250)
    after
      :sys.resume(c.call.flow)
    end
  end

  test "a pending probe is released on endpoint exit", %{peer: c} do
    {:ok, probe} = Sipper.options(c.ua, "sip:600@127.0.0.1")
    assert {"OPTIONS", _} = wire(c, 500)
    :ok = GenServer.stop(:sys.get_state(c.ua).endpoint)
    assert_receive {:sipper_options, ^probe, {:error, %{kind: :transport}}}, 500
  end

  @tag separate_owner: true
  test "owner loss while answering sends the reserved decline then BYE", %{peer: c, owner: owner} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    Process.unlink(owner)
    Process.exit(owner, :kill)
    assert {"ACK", "reserve"} = wire(c, 500)
    assert {"BYE", ""} = wire(c, 500)
  end

  @tag separate_owner: true
  test "a fallback can still decline after the owner dies", %{peer: c, owner: owner} do
    x = offer(c)
    Process.unlink(owner)
    Process.exit(owner, :kill)
    assert :timeout = wire(c, 100)
    assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, x, "yes")
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no"})
    assert {"ACK", "no"} = wire(c, 500)
    respond(c, bye(c), 200)
  end

  test "missing decline after cancellation remains unconfirmed after BYE", %{peer: c} do
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert_receive {:sipper_call, _, {:ending, :local}}, 400
    x = second(c)
    send(c.call.flow, {:answer_timeout, x})
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)

    assert_receive {:sipper_call, _,
                    {:ended, :local, {:unconfirmed, %{kind: :answer_unavailable}}}},
                   500
  end

  test "a reserve must fit with the complete ACK headers and can be corrected", %{peer: c} do
    x = offer(c)

    for size <- [1200, 66_000] do
      body = :binary.copy("x", size)
      assert {:error, %{kind: :ack_failed}} = reply(c, c.f, x, {:decline, body})
    end

    assert :timeout = wire(c, 80)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "fits"})
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert {"ACK", "fits"} = wire(c, 500)
    respond(c, bye(c), 200)
  end

  @tag separate_owner: true
  test "an answer cannot overtake the dead owner's queued DOWN", %{peer: c, owner: owner} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    :ok = :sys.suspend(c.ua)

    try do
      Process.unlink(owner)
      ref = Process.monitor(owner)
      Process.exit(owner, :kill)
      assert_receive {:DOWN, ^ref, :process, ^owner, :killed}
      assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, x, "yes")
      assert {"ACK", "reserve"} = wire(c, 500)
      respond(c, bye(c), 200)
    after
      :sys.resume(c.ua)
    end
  end

  @tag separate_owner: true
  test "an unsendable reserved ACK cannot strand the worker after owner loss", %{
    peer: c,
    owner: owner
  } do
    m =
      Message.response(c.inv, 200, "OK", [{"Contact", "<sips:a@127.0.0.1:#{c.port}>"}])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(m))
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :ack, _, _}}}, 500
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    send(c.call.flow, {:answer_timeout, x})
    assert :ended = :sys.get_state(c.call.flow).phase
    Process.unlink(owner)
    Process.exit(owner, :kill)
    assert :timeout = wire(c, 100)

    assert %{cleanup: {:unconfirmed, %{kind: :ack_failed}}} =
             :sys.get_state(c.ua).calls[c.call.ref]

    assert Process.alive?(c.call.flow)
  end

  @tag separate_owner: true
  test "owner loss reports a missing private decline even after a confirmed BYE", %{
    peer: c,
    owner: owner
  } do
    x = offer(c)
    y = second(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    Process.unlink(owner)
    Process.exit(owner, :kill)
    assert {"ACK", "reserve"} = wire(c, 500)
    respond(c, bye(c), 200)
    send(c.call.flow, {:answer_timeout, y})
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)
    ref = c.call.ref
    ua = c.ua

    assert_receive {:sipper_account, ^ua,
                    {:cleanup_failed, ^ref, %Sipper.Error{stage: :ack, kind: :answer_unavailable}}},
                   500
  end

  test "responder death consumes a reserved decline immediately", %{peer: c} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    Process.unlink(c.r)
    Process.exit(c.r, :kill)
    assert {"ACK", "reserve"} = wire(c, 500)
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 500
  end

  test "the fallback can decline immediately after primary loss", %{peer: c} do
    x = offer(c)
    Process.unlink(c.r)
    Process.exit(c.r, :kill)
    assert_receive {:sipper_call, _, {:ending, :media_failed}}, 500
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no"})
    assert {"ACK", "no"} = wire(c, 500)
    respond(c, bye(c), 200)
  end

  @tag separate_owner: true
  test "a fallback cannot overtake queued owner death", %{peer: c, owner: owner} do
    x = offer(c)
    :ok = :sys.suspend(c.ua)

    try do
      kill_owner(owner)
      assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no"})
      assert {"ACK", "no"} = wire(c, 500)
      respond(c, bye(c), 200)
    after
      :sys.resume(c.ua)
    end
  end

  @tag separate_owner: true
  test "a timeout cannot overtake queued owner death", %{peer: c, owner: owner} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    :ok = :sys.suspend(c.ua)

    try do
      kill_owner(owner)
      send(c.call.flow, {:answer_timeout, x})
      assert {"ACK", "no"} = wire(c, 500)
      assert :owner_down = :sys.get_state(c.call.flow).cancel_cause
      respond(c, bye(c), 200)
    after
      :sys.resume(c.ua)
    end
  end

  @spec kill_owner(pid()) :: :ok
  defp kill_owner(owner) do
    Process.unlink(owner)
    ref = Process.monitor(owner)
    Process.exit(owner, :kill)
    assert_receive {:DOWN, ^ref, :process, ^owner, :killed}
    :ok
  end

  @tag separate_owner: true
  test "a failed automatic ACK retries the same decline for every receipt", %{
    peer: c,
    owner: owner
  } do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    ep = :sys.get_state(c.ua).endpoint
    original = :sys.get_state(ep).socket
    {:ok, closed} = :gen_udp.open(0, ip: @ip)
    :gen_udp.close(closed)
    :sys.replace_state(ep, &%{&1 | socket: closed})

    try do
      kill_owner(owner)
      assert :timeout = wire(c, 80)
    after
      :sys.replace_state(ep, &%{&1 | socket: original})
    end

    assert {:error, %{kind: :expired_exchange}} = reply(c, c.f, x, {:decline, "replacement"})
    success(c, "a", "offer")
    assert {:ok, {_, _, ack}} = :gen_udp.recv(c.s, 0, 1000)
    assert %Message{method: "ACK", body: "no"} = Message.parse!(ack, framing: :datagram)
    assert {:ok, {_, _, ^ack}} = :gen_udp.recv(c.s, 0, 500)
    respond(c, bye(c), 200)
  end

  for variant <- [:quoted, :spaces, :terminal, :extension, :invalid_name] do
    @tag :refer_identity
    @tag variant: variant
    test "only the selected REFER dialog can complete a transfer with #{variant}", %{
      peer: c,
      variant: variant
    } do
      progress =
        Message.response(c.inv, 180, "Ringing", [{"Contact", "<sip:b@127.0.0.1:#{c.port}>"}])
        |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=b")

      :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(progress))
      assert_receive {:sipper_call, _, {:progress, "b", 180}}, 500
      select_a(c, offer(c))

      notification = fn tag, branch, n ->
        req = remote_bye(c, tag, branch)

        %{req | method: "NOTIFY"}
        |> Message.put_first("CSeq", "#{n} NOTIFY")
        |> Message.add("Event", "refer")
        |> Message.add("Subscription-State", "terminated;reason=noresource")
        |> Message.set_body("SIP/2.0 200 OK", "message/sipfrag")
      end

      {:ok, _} = Sipper.refer(c.ua, c.call, "sip:601@127.0.0.1")
      req = receive_request(c, "REFER")
      respond(c, req, 200)
      assert_receive {:sipper_call, _, {:transfer, :accepted}}, 500
      request_status(c, notification.("b", "sibling", 10), 481)
      refute_received {:sipper_call, _, {:transfer, {:ended, _}}}
      {seq, "REFER"} = Message.cseq(req)
      wrong = Message.put_first(notification.("a", "wrong", 11), "Event", "refer;id=#{seq + 1}")
      request_status(c, wrong, 481)
      selected = Message.put_first(notification.("a", "selected", 1), "Event", "refer;id=#{seq}")

      selected =
        case variant do
          :invalid_name ->
            invalid =
              Message.put_first(
                notification.("a", "invalid", 12),
                "Event",
                "refer;id\u00a0=#{seq + 1}"
              )

            request_status(c, invalid, 481)
            selected

          :quoted ->
            quoted =
              Message.put_first(notification.("a", "quoted", 12), "Event", ~s(refer;id="#{seq}"))

            request_status(c, quoted, 481)
            selected

          :spaces ->
            Message.put_first(selected, "Event", "refer ;ID = #{seq}")

          :terminal ->
            Message.put_first(selected, "Subscription-State", "terminated ;reason=noresource")

          :extension ->
            other = Message.put_first(selected, "Subscription-State", "terminated-other")
            request_status(c, other, 200)
            refute_receive {:sipper_call, _, {:transfer, {:ended, _}}}, 80
            Message.put_first(notification.("a", "next", 2), "Subscription-State", "Terminated")
        end

      request_status(c, selected, 200)
      assert_receive {:sipper_call, _, {:transfer, {:ended, :succeeded}}}, 500
      request_status(c, notification.("a", "after", 3), 481)
      refute_received {:sipper_call, _, {:transfer, {:ended, _}}}
      end_a(c)
    end
  end

  test "a SIP-only managed dialog refuses SIPS before consuming the sequence", %{peer: c} do
    select_a(c, offer(c))
    req = remote_bye(c, "a", "sips")
    secure = %{req | request_uri: "sips:600@127.0.0.1:#{c.src}"}
    raw = request_status(c, Message.put_first(secure, "CSeq", "200 BYE"), 480)
    assert "380 " <> _ = Message.get(Message.parse!(raw, framing: :datagram), "Warning")
    request_status(c, remote_bye(c, "a", "normal"), 200)
    assert_receive {:sipper_call, _, {:ended, :remote, :remote_bye}}, 500
  end

  test "a delayed winner without provisional progress accepts remote BYE once", %{peer: c} do
    select_a(c, offer(c))
    req = remote_bye(c, "a", "first")
    raw = request_status(c, req, 200)
    assert_receive {:sipper_call, _, {:ending, :remote}}, 500
    assert_receive {:sipper_call, _, {:ended, :remote, :remote_bye}}, 500
    assert ^raw = request_status(c, req, 200)
    request_status(c, remote_bye(c, "a", "new"), 481)
    refute_receive {:sipper_call, _, _}, 100
  end

  test "foreign BYE tags and a malformed sequence cannot end the winner", %{peer: c} do
    respond_progress(c)
    select_a(c, offer(c))
    request_status(c, remote_bye(c, "b", "foreign"), 481)
    request_status(c, Message.put_first(remote_bye(c, "a", "bad"), "CSeq", "1 INVITE"), 400)
    refute_receive {:sipper_call, _, {:ending, _}}, 80
    end_a(c)
  end

  test "a remote BYE after local removal cannot complete the pending BYE transaction", %{peer: c} do
    respond_progress(c)
    select_a(c, offer(c))
    assert :ok = Sipper.hangup(c.ua, c.call)
    req = bye(c)
    request_status(c, remote_bye(c, "a", "crossed"), 481)
    refute_receive {:sipper_call, _, {:ended, _, _}}, 80
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500
  end

  test "a lower BYE CSeq than accepted OPTIONS cannot end a dialog", %{peer: c} do
    select_a(c, offer(c))
    req = remote_bye(c, "a", "options")
    options = Message.put_first(%{req | method: "OPTIONS"}, "CSeq", "20 OPTIONS")
    response = request_status(c, options, 200)
    request_status(c, remote_bye(c, "a", "stale"), 500)
    assert ^response = request_status(c, options, 200)
    request_status(c, Message.put_first(remote_bye(c, "a", "later"), "CSeq", "21 BYE"), 200)
    assert_receive {:sipper_call, _, {:ended, :remote, :remote_bye}}, 500
  end

  test "a required unknown extension on BYE is refused before dialog removal", %{peer: c} do
    select_a(c, offer(c))
    req = Message.add(remote_bye(c, "a", "required"), "Require", "unknown-extension")
    response = Message.parse!(request_status(c, req, 420), framing: :datagram)
    assert Message.get(response, "Unsupported") == "unknown-extension"
    end_a(c)
  end

  test "signed and repeated sequence headers cannot consume the dialog", %{peer: c} do
    select_a(c, offer(c))
    request_status(c, Message.put_first(remote_bye(c, "a", "sign"), "CSeq", "+1 BYE"), 400)
    request_status(c, Message.add(remote_bye(c, "a", "dup"), "CSeq", "5 NOTIFY"), 400)
    end_a(c)
  end

  for stage <- [:ringing, :answering] do
    @stage stage
    test "OPTIONS while #{stage} protects the confirmed dialog from stale BYE", %{peer: c} do
      x =
        case @stage do
          :ringing ->
            respond_progress(c)
            nil

          :answering ->
            offer(c)
        end

      req = remote_bye(c, "a", "options")
      options = Message.put_first(%{req | method: "OPTIONS"}, "CSeq", "20 OPTIONS")
      request_status(c, options, 200)
      select_a(c, x || offer(c))
      request_status(c, remote_bye(c, "a", "stale"), 500)
      end_a(c)
    end
  end

  test "a rejected in-dialog method does not advance CSeq", %{peer: c} do
    select_a(c, offer(c))
    req = remote_bye(c, "a", "options")
    request_status(c, Message.put_first(%{req | method: "OPTIONS"}, "CSeq", "20 OPTIONS"), 200)
    info = remote_bye(c, "a", "info")
    request_status(c, Message.put_first(%{info | method: "INFO"}, "CSeq", "30 INFO"), 501)
    request_status(c, Message.put_first(remote_bye(c, "a", "later"), "CSeq", "21 BYE"), 200)
    assert_receive {:sipper_call, _, {:ended, :remote, :remote_bye}}, 500
  end

  @tag t1: 20
  test "an offer queued behind a suspended flow uses its original receipt and local T1", %{
    peer: c
  } do
    ep = :sys.get_state(c.ua).endpoint
    :ok = :sys.suspend(c.call.flow)

    try do
      success(c, "a", "offer")
      assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 50)
      latest = System.monotonic_time(:millisecond) + 1260
      Process.sleep(120)
      send(self(), {:latest, latest})
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:latest, latest}
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :ack, _, deadline}}}, 500
    assert deadline <= latest
    assert deadline >= latest - 100
    select_a(c, x)
    end_a(c)
  end

  @tag timers: [ring_timeout: 1200]
  test "the remaining ring budget limits a delayed decision", %{peer: c} do
    respond_progress(c)
    last = System.monotonic_time(:millisecond) + 1200
    Process.sleep(100)
    success(c, "a", "offer")
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :ack, _, deadline}}}, 500
    assert deadline <= last + 1
    select_a(c, x)
    end_a(c)
  end

  @tag timers: [answer_timeout: 800]
  test "primary expires at the configured guard and fallback still has time", %{peer: c} do
    success(c, "a", "offer")
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :ack, _, deadline}}}, 500
    assert_receive {_, {:sipper_fallback, _, {:decline_needed, "a", ^x, _, ^deadline}}}
    assert (deadline - System.monotonic_time(:millisecond)) in 650..800
    assert :timeout = wire(c, 500)
    assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, x, "late")
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    assert {"ACK", "reserve"} = wire(c, 150)
    respond(c, bye(c), 200)
  end

  @tag timers: [answer_timeout: 750]
  test "a fallback queued before the deadline cannot commit after it", %{peer: c} do
    x = offer(c)
    :ok = :sys.suspend(c.call.flow)

    try do
      send(c.f, {:reply, c.ua, c.call, x, {:decline, "too late"}})
      Process.sleep(850)
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:out, {:error, %{kind: :expired_exchange}}}, 500
    assert {"ACK", ""} = wire(c, 300)
    respond(c, bye(c), 200)
  end

  for kind <- [:ring_timeout, :setup_timeout] do
    @kind kind
    @tag timers: [{kind, 350}]
    test "a 200 queued beyond #{@kind} goes directly to the private fallback", %{peer: c} do
      ep = :sys.get_state(c.ua).endpoint
      :ok = :sys.suspend(c.call.flow)

      try do
        if @kind == :ring_timeout do
          progress =
            Message.response(c.inv, 180, "Ringing")
            |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")

          :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(progress))
        end

        success(c, "a", "offer")
        assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 50)
        Process.sleep(440)
      after
        :sys.resume(c.call.flow)
      end

      assert_receive {_, {:sipper_fallback, _, {:decline_needed, "a", x, _, deadline}}}, 500
      assert deadline - System.monotonic_time(:millisecond) > 350
      assert {:ok, :declined} = reply(c, c.f, x, {:decline, "private"})
      assert {"ACK", "private"} = wire(c, 300)
      respond(c, bye(c), 200)
      assert_receive {:sipper_call, _, {:ended, @kind, {:bye, :confirmed, _}}}, 500
      refute_received {_, {:sipper_call, _, {:offer, _, _, _, _, _}}}
    end
  end

  for actor <- [:primary, :fallback] do
    @actor actor
    @tag timers: [answer_timeout: 850]
    test "endpoint stalled past expiry cannot commit #{@actor}", %{peer: c} do
      x = offer(c)
      ep = :sys.get_state(c.ua).endpoint

      if @actor == :primary,
        do: assert({:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"}))

      :ok = :sys.suspend(ep)

      try do
        if @actor == :primary do
          send(c.r, {:reply, c.ua, c.call, x, "accept"})
        else
          send(c.f, {:reply, c.ua, c.call, x, {:decline, "late"}})
        end

        Process.sleep(950)
      after
        :sys.resume(ep)
      end

      assert_receive {:out, {:error, %{kind: :expired_exchange}}}, 500
      expected = if @actor == :primary, do: "reserve", else: ""
      assert {"ACK", ^expected} = wire(c, 500)
      respond(c, bye(c), 200)
      refute_receive {:sipper_call, _, {:connected, _}}, 100
    end
  end

  test "queued accepting ACK cannot outlive its flow", %{peer: c} do
    x = offer(c)
    ep = :sys.get_state(c.ua).endpoint
    watch = Process.monitor(c.call.flow)
    :sys.suspend(ep)

    try do
      send(c.r, {:reply, c.ua, c.call, x, "accept"})
      Process.sleep(80)
      assert {:message_queue_len, n} = Process.info(ep, :message_queue_len)
      assert n > 0
      Process.exit(c.call.flow, :kill)
      assert_receive {:DOWN, ^watch, _, _, :killed}
    after
      :sys.resume(ep)
    end

    assert :timeout = wire(c, 150)
  end

  test "an unreliable delayed preview never reaches the owner as an answer", %{peer: c} do
    preview =
      Message.response(c.inv, 183, "Progress")
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.set_body("preview", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(preview))
    assert_receive {:sipper_call, _, {:progress, "a", 183}}
    refute_receive {:sipper_call, _, {:answer, _, _, _, _}}
    refute_received {_, {:sipper_call, _, {:offer, _, _, _, _, _}}}
    select_a(c, offer(c))
    end_a(c)
  end

  @tag auth: true, implicit_port: true
  test "a signed delayed ACK and BYE keep the socket pin for an unchanged service", %{peer: c} do
    c = authenticated_retry(c)

    response =
      Message.response(c.inv, 200, "OK", [{"Contact", "<sip:a@127.0.0.1>"}])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(response))
    assert_receive {_, {:sipper_call, _, {:offer, "a", exchange, :ack, _, _}}}, 500
    assert {:ok, :connected} = reply(c, c.r, exchange, "yes-a")
    ack = receive_request(c, "ACK")
    assert ack.request_uri == "sip:a@127.0.0.1"
    assert Message.get(ack, "Authorization") == Message.get(c.inv, "Authorization")
    assert_receive {:sipper_call, _, {:connected, "a"}}
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(response))
    assert ^ack = receive_request(c, "ACK")
    end_a(c)
  end

  @tag auth: true, implicit_port: true
  test "a delayed signed ACK cannot acquire an explicit service port after M", %{peer: c} do
    c = authenticated_retry(c)
    exchange = offer(c)
    endpoint = :sys.get_state(c.ua).endpoint
    send(endpoint, {:timer, {Message.top_via_branch(c.inv), "INVITE"}, :m})
    assert map_size(:sys.get_state(endpoint).owed_answers) == 1
    assert {:error, %{kind: :ack_failed}} = reply(c, c.r, exchange, "yes-a")
    assert :timeout = wire(c, 100)
    refute_received {:sipper_call, _, {:connected, _}}
  end

  @tag auth: true
  test "old Timer D preserves the challenged retry's early sequence", %{peer: c} do
    key = {Message.top_via_branch(c.inv), "INVITE"}
    c = authenticated_retry(c)
    early_options(c)
    ep = :sys.get_state(c.ua).endpoint
    send(ep, {:timer, key, :d})
    refute :sys.get_state(ep).transactions[key]
    select_a(c, offer(c))
    request_status(c, remote_bye(c, "a", "stale"), 500)
    end_a(c)
  end

  @spec authenticated_retry(peer()) :: peer()
  defp authenticated_retry(c) do
    challenge =
      Message.response(c.inv, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
      ])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=auth")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(challenge))
    assert {"ACK", ""} = wire(c, 500)
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    retry = Message.parse!(bytes, framing: :datagram)
    assert retry.method == "INVITE"
    assert Message.get(retry, "Authorization")
    %{c | inv: retry}
  end

  @tag auth: true
  test "status hides signed requests retained after M", %{peer: c} do
    c = authenticated_retry(c)
    select_a(c, offer(c))
    y = second(c)
    ep = :sys.get_state(c.ua).endpoint
    send(ep, {:timer, {Message.top_via_branch(c.inv), "INVITE"}, :m})
    assert map_size(:sys.get_state(ep).owed_answers) == 1

    leak =
      :binary.match(
        :erlang.term_to_binary(:sys.get_status(ep)),
        Message.get(c.inv, "Authorization")
      ) != :nomatch

    refute leak
    respond(c, decline_b(c, y), 200)
    end_a(c)
  end

  for {method, status} <- [{"INVITE", 500}, {"INFO", 501}] do
    @method method
    @status status
    test "stale sequence policy for #{@method}", %{peer: c} do
      early_options(c)
      if @method == "INVITE", do: select_a(c, offer(c))
      req = remote_bye(c, "a", "stale")

      request_status(
        c,
        Message.put_first(%{req | method: @method}, "CSeq", "10 #{@method}"),
        @status
      )
    end
  end

  for restored <- [true, false] do
    @restored restored
    test "M resolves a failed private ACK replay with transport restored #{@restored}", %{peer: c} do
      select_a(c, offer(c))
      y = second(c)
      assert {:ok, :declined} = reply(c, c.f, y, {:decline, "no-b"})
      assert {:ok, {_, _, ack}} = :gen_udp.recv(c.s, 0, 500)
      respond(c, bye(c), 200)
      ep = :sys.get_state(c.ua).endpoint
      key = {Message.top_via_branch(c.inv), "INVITE"}
      ack_key = Sipper.Ack.key(Message.parse!(ack, framing: :datagram))
      cached = :sys.get_state(ep).acks[ack_key]
      assert {msg, _} = cached
      :sys.replace_state(ep, &put_in(&1.acks[ack_key], {msg, {@ip, 0}}))
      success(c, "b", "second")
      assert :timeout = wire(c, 80)
      assert {:pending, 1} = :sys.get_state(ep).transactions[key].deferred_acks[ack_key]
      if @restored, do: :sys.replace_state(ep, &put_in(&1.acks[ack_key], cached))
      send(ep, {:timer, key, :m})

      if @restored do
        assert {:ok, {_, _, ^ack}} = :gen_udp.recv(c.s, 0, 500)
      else
        assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :ack_failed}}}, 500
      end

      assert :sys.get_state(ep).acks == %{}
      assert :sys.get_state(ep).owed_answers == %{}
      end_a(c)
    end
  end

  for cause <- [:refusal, :expiry] do
    @cause cause
    test "retire early sequence on #{@cause}", %{peer: c} do
      early_options(c)

      case @cause do
        :refusal ->
          final =
            Message.response(c.inv, 486, "Busy Here")
            |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")

          :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(final))
          assert {"ACK", ""} = wire(c, 500)

        :expiry ->
          :ok = Sipper.hangup(c.ua, c.call)
          assert {"CANCEL", ""} = wire(c, 500)
          send(c.call.flow, {:timeout, :sys.get_state(c.call.flow).cancel_timer, :cancel_bound})
      end

      assert_receive {:sipper_call, _, {:ended, _, _}}, 500
      request_status(c, remote_bye(c, "a", "stale"), 481)
    end
  end

  @spec early_options(peer()) :: binary()
  defp early_options(c) do
    respond_progress(c)
    req = remote_bye(c, "a", "options")
    request_status(c, Message.put_first(%{req | method: "OPTIONS"}, "CSeq", "20 OPTIONS"), 200)
  end

  @spec respond_progress(peer()) :: :ok
  defp respond_progress(c) do
    progress =
      Message.response(c.inv, 180, "Ringing", [{"Contact", "<sip:a@127.0.0.1:#{c.port}>"}])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(progress))
    assert_receive {:sipper_call, _, {:progress, "a", 180}}, 500
    :ok
  end

  @spec remote_bye(peer(), binary(), binary()) :: Message.t()
  defp remote_bye(c, tag, branch) do
    Message.request("BYE", "sip:600@127.0.0.1:#{c.src}")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{c.port};branch=z9hG4bK#{branch}")
    |> Message.add("From", Message.get(c.inv, "To") <> ";tag=" <> tag)
    |> Message.add("To", Message.get(c.inv, "From"))
    |> Message.add("Call-ID", Message.call_id(c.inv))
    |> Message.add("CSeq", "1 BYE")
    |> Message.add("Max-Forwards", "70")
  end

  @spec request_status(peer(), Message.t(), integer()) :: binary()
  defp request_status(c, req, status) do
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(req))
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)

    bytes =
      if req.method == "INVITE" and Message.parse!(bytes, framing: :datagram).status == 100 do
        assert {:ok, {_, _, final}} = :gen_udp.recv(c.s, 0, 500)
        final
      else
        bytes
      end

    assert Message.parse!(bytes, framing: :datagram).status == status
    bytes
  end

  @tag separate_owner: true
  test "queued owner loss precedes responder death", %{peer: c, owner: owner} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    :ok = :sys.suspend(c.ua)

    try do
      kill_owner(owner)
      kill_owner(c.r)
      assert {"ACK", "no"} = wire(c, 500)
      assert :owner_down = :sys.get_state(c.call.flow).cancel_cause
      respond(c, bye(c), 200)
    after
      :sys.resume(c.ua)
    end
  end

  for action <- [:hangup, :responder_loss, :empty] do
    @action action
    test "automatic ACK recovery after #{action} preserves the original body and disposition", %{
      peer: c
    } do
      x = offer(c)
      bytes = if @action == :empty, do: "", else: "reserve"
      if bytes != "", do: assert({:ok, :reserved} = reply(c, c.f, x, {:decline, bytes}))

      interrupt_write(c, fn ->
        case @action do
          :hangup ->
            assert :ok = Sipper.hangup(c.ua, c.call)

          :responder_loss ->
            kill_owner(c.r)

          :empty ->
            kill_owner(c.r)
            assert_receive {:sipper_call, _, {:ending, :media_failed}}, 500
            send(c.call.flow, {:answer_timeout, x})
        end
      end)

      success(c, "a", "offer")
      assert {"ACK", ^bytes} = wire(c, 700)
      assert {"ACK", ^bytes} = wire(c, 300)
      respond(c, bye(c), 200)
      assert_receive {:sipper_call, _, {:ended, _, cleanup}}, 500

      if bytes == "" do
        assert {:unconfirmed, %{kind: :answer_unavailable}} = cleanup
      else
        assert {:bye, :confirmed, _} = cleanup
      end
    end
  end

  test "a recovered empty private ACK reports only the missing answer", %{peer: c} do
    select_a(c, offer(c))
    y = second(c)
    interrupt_write(c, fn -> send(c.call.flow, {:answer_timeout, y}) end)
    assert {"ACK", ""} = wire(c, 700)
    respond(c, bye(c), 200)
    assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :answer_unavailable}}}
    refute_receive {:sipper_account, _, {:cleanup_failed, _, _}}, 300
  end

  test "a recovered reserved private ACK has no failure diagnostic", %{peer: c} do
    x = offer(c)
    y = second(c)
    assert {:ok, :reserved} = reply(c, c.f, y, {:decline, "no-b"})
    interrupt_write(c, fn -> send(c.call.flow, :owner_down) end)
    assert {"ACK", "no-b"} = wire(c, 700)
    respond(c, bye(c), 200)
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no-a"})
    assert {"ACK", "no-a"} = wire(c, 500)
    respond(c, bye(c), 200)
    refute_receive {:sipper_account, _, {:cleanup_failed, _, _}}, 300
  end

  test "an empty ACK retry retains the first failure inside the worker and at the owner", %{
    peer: c
  } do
    x = offer(c)
    interrupt_write(c, fn -> send(c.call.flow, {:answer_timeout, x}) end)
    assert_receive {:sipper_call, _, {:ending, {:failed, %{kind: :answer_unavailable}} = cause}}
    assert {"ACK", ""} = wire(c, 700)
    respond(c, bye(c), 200)

    assert_receive {:sipper_call, _,
                    {:ended, ^cause, {:unconfirmed, %{kind: :answer_unavailable}}}}

    assert ^cause = :sys.get_state(c.call.flow).cancel_cause
  end

  test "a missing offer still retries every accepted receipt", %{peer: c} do
    :ok = :sys.suspend(c.call.flow)
    success(c, "a", "")
    ep = :sys.get_state(c.ua).endpoint
    key = {Message.top_via_branch(c.inv), "INVITE"}
    assert_receipt(ep, key, 100)
    interrupt_write(c, fn -> :sys.resume(c.call.flow) end)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 700)
    assert {"ACK", ""} = wire(c, 300)
    respond(c, bye(c), 200)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :missing_offer}}, {:bye, :confirmed, _}}},
                   500
  end

  @spec assert_receipt(pid(), {binary(), binary()}, non_neg_integer()) :: :ok
  defp assert_receipt(ep, key, left) do
    if map_size(:sys.get_state(ep).transactions[key].deferred_acks) > 0 do
      :ok
    else
      assert left > 0
      Process.sleep(5)
      assert_receipt(ep, key, left - 1)
    end
  end

  test "a permanently unsendable private ACK still reports missing answer once", %{peer: c} do
    select_a(c, offer(c))
    y = second(c)

    :sys.replace_state(
      c.call.flow,
      &put_in(&1.answers[y].deadline, System.monotonic_time(:millisecond))
    )

    interrupt_write(c, fn -> send(c.call.flow, {:answer_timeout, y}) end)
    assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :answer_unavailable}}}, 500
    refute_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :answer_unavailable}}}, 100
  end

  test "a refused private BYE is reported without ending the winner", %{peer: c} do
    select_a(c, offer(c))
    req = decline_b(c, second(c))
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(Message.response(req, 403, "Forbidden")))
    ref = c.call.ref

    assert_receive {:sipper_account, _,
                    {:cleanup_failed, ^ref, %{stage: :bye, kind: :sip_final, status: 403}}},
                   500

    refute_receive {:sipper_call, _, {:ending, _}}, 100
    end_a(c)
  end

  @spec interrupt_write(peer(), (-> term())) :: :ok
  defp interrupt_write(c, action) do
    ep = :sys.get_state(c.ua).endpoint
    original = :sys.get_state(ep).socket
    {:ok, closed} = :gen_udp.open(0, ip: @ip)
    :gen_udp.close(closed)
    :sys.replace_state(ep, &%{&1 | socket: closed})

    try do
      action.()
      assert :timeout = wire(c, 80)
    after
      :sys.replace_state(ep, &%{&1 | socket: original})
    end

    :ok
  end

  for reserved <- [false, true] do
    @reserved reserved
    test "a bodyless fork preserves the candidate with reserve #{@reserved}", %{peer: c} do
      x = offer(c)
      if @reserved, do: assert({:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"}))
      success(c, "b", "")
      assert {"ACK", ""} = wire(c, 500)
      req = bye(c)
      assert Message.to_tag(req) == "b"
      respond(c, req, 200)
      refute_receive {:sipper_call, _, {:ending, _}}, 80
      select_a(c, x)
      end_a(c)
    end
  end

  for expiry <- [:injected, :real] do
    @expiry expiry
    @tag t1: if(expiry == :real, do: 20, else: 400)
    test "private receipts survive #{@expiry} Timer M without admitting new forks", %{peer: c} do
      select_a(c, offer(c))
      end_a(c)
      watch = Process.monitor(c.call.flow)
      if @expiry == :real, do: Process.sleep(700)
      y = second(c)
      success(c, "b", "second")
      ep = :sys.get_state(c.ua).endpoint
      key = {Message.top_via_branch(c.inv), "INVITE"}
      assert :timeout = wire(c, 60)

      if @expiry == :injected do
        send(ep, {:timer, key, :m})
      else
        Process.sleep(650)
      end

      state = :sys.get_state(ep)
      refute Map.has_key?(state.transactions, key)
      refute Map.has_key?(state.by_ref, :sys.get_state(c.call.flow).invite_ref)
      assert state.acks == %{}
      success(c, "c", "late")
      refute_receive {_, {:sipper_fallback, _, {:decline_needed, "c", _, _, _}}}, 80
      assert {:ok, :declined} = reply(c, c.f, y, {:decline, "no-b"})
      assert {:ok, {_, _, packet}} = :gen_udp.recv(c.s, 0, 500)
      assert %Message{method: "ACK", body: "no-b"} = Message.parse!(packet, framing: :datagram)
      assert {:ok, {_, _, ^packet}} = :gen_udp.recv(c.s, 0, 500)
      req = bye(c)
      assert Message.to_tag(req) == "b"
      respond(c, req, 200)
      assert_receive {:DOWN, ^watch, _, _, :normal}, 500
      assert :sys.get_state(ep).routing.ack_keys == %{}
      assert :sys.get_state(ep).acks == %{}
      assert :sys.get_state(ep).transactions[key] == nil
      assert :sys.get_state(ep).owed_answers == %{}
      success(c, "b", "second")
      assert :timeout = wire(c, 80)
    end
  end

  @spec relay(pid()) :: no_return()
  defp relay(parent) do
    receive do
      {:reply, ua, call, x, body} -> send(parent, {:out, Sipper.answer(ua, call, x, body)})
      msg -> send(parent, {self(), msg})
    end

    relay(parent)
  end

  @tag :shutdown_race
  @tag timers: [reliable: :supported]
  test "losing the endpoint behind responder death retires normally", %{peer: c} do
    early_offer(c, "a")
    endpoint = :sys.get_state(c.ua).endpoint
    monitor = Process.monitor(c.call.flow)
    :sys.suspend(c.call.flow)

    try do
      Process.unlink(c.r)
      Process.exit(c.r, :kill)

      assert Enum.any?(1..50, fn _ ->
               Process.sleep(5)
               not Process.alive?(c.r)
             end)

      :ok = GenServer.stop(endpoint)
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 1000
  end

  @tag :command_shutdown
  @tag timers: [reliable: :supported]
  test "queuing a fallback command before responder death and endpoint loss retires normally", %{
    peer: c
  } do
    exchange = early_offer(c, "a")
    endpoint = :sys.get_state(c.ua).endpoint
    monitor = Process.monitor(c.call.flow)
    :sys.suspend(c.call.flow)

    try do
      send(c.f, {:reply, c.ua, c.call, exchange, {:decline, "no"}})

      assert Enum.any?(1..50, fn _ ->
               Process.sleep(5)
               {:messages, messages} = Process.info(c.call.flow, :messages)

               Enum.any?(
                 messages,
                 &match?({:"$gen_call", _, {:command, _, {:answer, ^exchange, _}}}, &1)
               )
             end)

      Process.unlink(c.r)
      Process.exit(c.r, :kill)

      assert Enum.any?(1..50, fn _ ->
               Process.sleep(5)
               not Process.alive?(c.r)
             end)

      :ok = GenServer.stop(endpoint)
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:out, {:error, %{kind: :ua_down, stage: :negotiate}}}, 1000
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 1000
  end

  @tag :shutdown_race
  @tag timers: [reliable: :supported]
  test "queuing the cutoff before responder death and endpoint loss retires normally", %{peer: c} do
    exchange = early_offer(c, "a")
    endpoint = :sys.get_state(c.ua).endpoint
    monitor = Process.monitor(c.call.flow)
    :sys.suspend(c.call.flow)

    try do
      send(c.call.flow, {:primary_cutoff, exchange})
      Process.unlink(c.r)
      Process.exit(c.r, :kill)

      assert Enum.any?(1..50, fn _ ->
               Process.sleep(5)
               not Process.alive?(c.r)
             end)

      :ok = GenServer.stop(endpoint)
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 1000
  end

  @tag timers: [reliable: :supported, session_timer: []], timer_size: true
  test "PRACK reservation counts timer at the UDP byte boundary", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :answered} = reply(c, c.r, a, :binary.copy("a", 500))
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(c.s, 0, 500)
    respond(c, Message.parse!(raw), 200)
    b = early_offer(c, "b")
    exact = :binary.copy("b", 1300 - byte_size(raw) + 500)
    assert {:error, %{kind: :limit, stage: :prack}} = reply(c, c.f, b, {:decline, exact <> "x"})
    assert {:ok, :reserved} = reply(c, c.f, b, {:decline, exact})
    :ok = Sipper.hangup(c.call)
    assert {:ok, {@ip, _, packet}} = :gen_udp.recv(c.s, 0, 500)
    assert byte_size(packet) == 1300
    assert %{method: "PRACK", body: ^exact} = Message.parse!(packet)
  end

  @tag timers: [reliable: :supported]
  test "oversized PRACK does not consume the exchange", %{peer: c} do
    x = early_offer(c, "a")
    huge = :binary.copy("a", 1500)
    assert {:error, %{stage: :prack}} = reply(c, c.f, x, {:decline, huge})
    assert {:error, %{stage: :prack}} = reply(c, c.r, x, huge)
    assert {:ok, :answered} = reply(c, c.r, x, "yes")
    assert {"PRACK", "yes"} = wire(c, 500)
  end

  @tag timers: [reliable: :supported]
  test "two reliable legs have independent answers and equal RSeq", %{peer: c} do
    a = early_offer(c, "a")
    b = early_offer(c, "b")
    assert a != b
    assert {:ok, :reserved} = reply(c, c.f, b, {:decline, "no-b"})
    assert {:ok, :answered} = reply(c, c.r, a, "yes-a")
    respond(c, receive_request(c, "PRACK"), 200)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "a"}}
    prack = receive_request(c, "PRACK")
    assert prack.body == "no-b"
    assert Message.to_tag(prack) == "b"
    respond(c, prack, 200)
    success(c, "b", "ignored")
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)
    end_a(c)
  end

  @tag timers: [reliable: :supported]
  test "failed INVITE still gets the reserved reliable decline", %{peer: c} do
    x = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})

    final =
      Message.response(c.inv, 486, "Busy")
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(final))
    assert {"ACK", ""} = wire(c, 500)
    assert {"PRACK", "no"} = wire(c, 500)
    assert_receive {:sipper_call, _, {:ended, {:failed, %{status: 486}}, :final_acked}}
  end

  @tag timers: [reliable: :supported]
  test "a PRACK queued past hangup cannot commit the accepting body", %{peer: c} do
    x = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(ep)

    try do
      send(c.r, {:reply, c.ua, c.call, x, "yes"})
      Process.sleep(60)
      assert :ok = Sipper.hangup(c.call)
    after
      :sys.resume(ep)
    end

    assert {"PRACK", "no"} = wire(c, 500)
    assert_receive {:out, {:error, %{kind: :expired_exchange}}}
    assert {"CANCEL", ""} = wire(c, 500)
  end

  @tag timers: [session_timer: [mode: :required], update: true], timer_cleanup: true
  test "BYE success cannot confirm a refused timer leg with an unanswered offer", %{peer: c} do
    success(c, "a", "offer")
    assert_receive {_, {:sipper_fallback, _, {:decline_needed, "a", x, _, _}}}, 500
    send(c.call.flow, {:answer_timeout, x})
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)
    refute_receive {:sipper_call, _, {:ended, _, _}}, 40
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :interval_refused}},
                     {:unconfirmed, %{kind: :answer_unavailable}}}},
                   500
  end

  @tag timers: [session_timer: [mode: :required], update: true],
       pin_prack: :local,
       timer_cleanup: true
  test "a refused timer leg retains peer BYE before local cleanup", %{peer: c} do
    :sys.suspend(c.call.flow)

    try do
      success(c, "a", "answer")
      assert {"ACK", ""} = wire(c, 500)
      request_status(c, remote_bye(c, "a", "refused"), 200)
    after
      :sys.resume(c.call.flow)
    end

    refute_receive {:sipper_call, _, {:ended, _, _}}, 40
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :interval_refused}}, :remote_bye}},
                   500
  end

  @tag timers: [session_timer: [mode: :required], update: true], timer_grant: true
  test "a missing required timer on an offerless INVITE uses a private ACK answer", %{peer: c} do
    success(c, "a", "offer")
    fallback = c.f
    assert_receive {^fallback, {:sipper_fallback, _, {:decline_needed, "a", x, _, _}}}, 500
    refute_received {_, {:sipper_call, _, {:offer, "a", _, :ack, _, _}}}
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no"})
    assert {"ACK", "no"} = wire(c, 500)
    respond(c, bye(c), 200)

    refute_receive {:sipper_call, _, {:ended, _, _}}, 40
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :interval_refused}}, {:bye, :confirmed, _}}},
                   500
  end

  @tag timers: [session_timer: [mode: :required], update: true], timer_grant: true
  test "a delayed grant is published only after the application answers", %{peer: c} do
    success(c, "other", "offer")
    fallback = c.f

    assert_receive {^fallback, {:sipper_fallback, _, {:decline_needed, "other", refused, _, _}}},
                   500

    assert {:ok, :declined} = reply(c, c.f, refused, {:decline, "no"})
    assert {"ACK", "no"} = wire(c, 500)
    respond(c, bye(c), 200)

    m =
      Message.response(c.inv, 200, "OK", [
        {"Contact", "<sip:a@127.0.0.1:#{c.port}>"},
        {"Session-Expires", "120;refresher=uas"}
      ])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(m))
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :ack, _, _}}}, 500
    refute_received {:sipper_call, _, {:session, _, _, _}}
    assert {:ok, :connected} = reply(c, c.r, x, "yes")
    assert {"ACK", "yes"} = wire(c, 500)
    assert_receive {:sipper_call, _, {:session, :remote, 120, _}}, 500
  end

  @tag timers: [reliable: :supported, update: true], receipt: true
  test "an out-of-turn RSeq cannot redirect a pending PRACK after refresh", %{peer: c} do
    x = early_offer(c, "a")
    uri = "sip:changed@127.0.0.1:#{c.port}"

    request =
      peer_update(c, 1)
      |> Message.put_first("Contact", "<#{uri}>")
      |> Message.set_body("", "application/sdp")

    request_status(c, request, 200)
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    provisional(c, "a", 16)
    request_status(c, peer_update(c, 2), 500)
    assert {:ok, :answered} = reply(c, c.r, x, "yes")
    assert receive_request(c, "PRACK").request_uri == uri
  end

  @tag timers: [update: true], receipt: true
  test "a refresh before the ACK decision carries the target generation through selection", %{
    peer: c
  } do
    x = offer(c)
    uri = "sip:changed@127.0.0.1:#{c.port}"

    request =
      peer_update(c, 1)
      |> Message.put_first("Contact", "<#{uri}>")
      |> Message.set_body("", "application/sdp")

    request_status(c, request, 200)
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    assert {:ok, :connected} = reply(c, c.r, x, "yes")
    assert receive_request(c, "ACK").request_uri == uri
    assert :sys.get_state(c.call.flow).target_generation == 1
  end

  for method <- ["ACK", "PRACK"] do
    @tag timers: [reliable: :supported, update: true], endpoint_order: true, method: method
    test "an accepted refresh reroutes a queued #{method} answer", %{peer: c, method: method} do
      x = if method == "ACK", do: offer(c), else: early_offer(c, "a")
      uri = "sip:changed@127.0.0.1:#{c.port}"

      request =
        peer_update(c, 1)
        |> Message.put_first("Contact", "<#{uri}>")
        |> Message.set_body("", "application/sdp")

      :sys.suspend(c.call.flow)

      try do
        send(c.r, {:reply, c.ua, c.call, x, "yes"})
        Process.sleep(40)
        request_status(c, request, 200)
      after
        :sys.resume(c.call.flow)
      end

      assert_receive {:out, {:ok, _}}, 500
      req = receive_request(c, method)
      assert req.request_uri == uri

      assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500

      if method == "ACK" do
        :ok = Sipper.hangup(c.call)
        assert bye(c).request_uri == uri
      end
    end
  end

  @tag timers: [update: true], endpoint_order: true
  test "an UPDATE offer colliding with an outstanding ACK answer gets 500 immediately", %{peer: c} do
    x = offer(c)
    :sys.suspend(c.call.flow)

    try do
      send(c.r, {:reply, c.ua, c.call, x, "yes"})
      Process.sleep(40)
      raw = request_status(c, peer_update(c, 1), 500)
      assert Message.get(Message.parse!(raw, framing: :datagram), "Retry-After")
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:out, {:ok, :connected}}, 500
    assert {"ACK", "yes"} = wire(c, 500)
  end

  @tag timers: [reliable: :supported, update: true], hold: true
  test "a delayed winner retires its sibling's outstanding UPDATE", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :answered} = reply(c, c.r, a, "yes")
    respond(c, receive_request(c, "PRACK"), 200)
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(peer_update(c, 1)))
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :update_response, _, _}}}, 500
    success(c, "b", "offer")
    assert_receive {_, {:sipper_call, _, {:offer, "b", b, :ack, _, _}}}, 500
    assert {:ok, :connected} = reply(c, c.r, b, "winner")
    assert {"ACK", "winner"} = wire(c, 500)
    assert {:error, _} = reply(c, c.r, x, "stale")
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    assert Message.parse!(bytes, framing: :datagram).status == 487
    assert :sys.get_state(c.call.flow).committed == {"application/sdp", "winner"}
  end

  @tag timers: [reliable: :supported, update: true], hold: true
  test "a bodyless refresh redirects a PRACK awaiting an answer", %{peer: c} do
    a = early_offer(c, "a")
    uri = "sip:new@127.0.0.1:#{c.port}"

    request =
      peer_update(c, 1)
      |> Message.put_first("Contact", "<#{uri}>")
      |> Message.set_body("", "application/sdp")

    request_status(c, request, 200)
    assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
    assert {:ok, :answered} = reply(c, c.r, a, "yes")
    assert receive_request(c, "PRACK").request_uri == uri
  end

  @tag timers: [reliable: :supported, update: true], hold: true
  test "an UPDATE crossing a queued PRACK answer observes the lock at receipt", %{peer: c} do
    a = early_offer(c, "a")
    :sys.suspend(c.call.flow)
    send(c.r, {:reply, c.ua, c.call, a, "yes"})
    Process.sleep(40)
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(peer_update(c, 1)))
    Process.sleep(40)
    :sys.resume(c.call.flow)
    assert_receive {:out, {:ok, :answered}}, 500

    packets =
      for _ <- 1..2 do
        assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
        Message.parse!(bytes, framing: :datagram)
      end

    assert %{status: 500} = failure = Enum.find(packets, & &1.status)
    assert Message.get(failure, "Retry-After")
  end

  @tag timers: [reliable: :supported, update: true], early_in: true
  test "an early incoming UPDATE observes each stage of the delayed PRACK answer", %{peer: c} do
    progress =
      Message.response(c.inv, 180, "Ringing", [{"Contact", "<sip:a@127.0.0.1:#{c.port}>"}])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(progress))
    assert_receive {:sipper_call, _, {:progress, "a", 180}}, 500
    request_status(c, peer_update(c, 1), 488)
    a = early_offer(c, "a")
    conflict = request_status(c, peer_update(c, 2), 500)
    assert Message.get(Message.parse!(conflict, framing: :datagram), "Retry-After")
    assert {:ok, :answered} = reply(c, c.r, a, "yes")
    req = receive_request(c, "PRACK")
    request_status(c, peer_update(c, 3), 491)
    respond(c, req, 200)
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(peer_update(c, 4)))
    r = c.r
    assert_receive {^r, {:sipper_call, _, {:offer, "a", x, :update_response, _, _}}}, 500
    assert {:ok, :answered} = reply(c, c.r, x, "second")
    assert {:ok, {_, _, raw}} = :gen_udp.recv(c.s, 0, 500)
    assert %{status: 200, body: "second"} = Message.parse!(raw, framing: :datagram)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    assert :sys.get_state(c.call.flow).committed == {"application/sdp", "second"}
    end_a(c)
  end

  @spec peer_update(peer(), pos_integer()) :: Message.t()
  defp peer_update(c, n) do
    req = remote_bye(c, "a", "update#{n}")

    %{req | method: "UPDATE"}
    |> Message.put_first("CSeq", "#{n} UPDATE")
    |> Message.add("Contact", "<sip:a@127.0.0.1:#{c.port}>")
    |> Message.set_body("offer", "application/sdp")
  end

  @tag timers: [reliable: :supported], first_ack: true
  test "a failed candidate ACK cannot be recovered by a different leg's BYE", %{peer: c} do
    for leg <- ["a", "b"] do
      x = early_offer(c, leg)
      assert {:ok, :answered} = reply(c, c.r, x, "yes")
      respond(c, receive_request(c, "PRACK"), 200)
    end

    fail_first_ack(c)
    assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :ack_failed}}, _}}, 500
    {timer, _} = :sys.get_state(c.call.flow).early["a"].private_ack
    Process.cancel_timer(timer)
    success(c, "a", "")
    success(c, "b", "")
    assert {"ACK", ""} = wire(c, 500)
    b = bye(c)
    assert Message.to_tag(b) == "b"
    respond(c, b, 200)
    Process.sleep(40)
    refute :sys.get_state(c.ua).calls[c.call.ref].ack_recovered?
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert {"ACK", ""} = wire(c, 500)
    assert {"ACK", ""} = wire(c, 500)
    a = bye(c)
    assert Message.to_tag(a) == "a"
    respond(c, a, 200)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua, 1000)
  end

  @tag timers: [reliable: :supported], first_ack: true
  test "a lone premature ACK failure preserves reserved PRACK and cause", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    fail_first_ack(c)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{stage: :prack}}, {:unconfirmed, %{stage: :ack}}}},
                   500

    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert {"ACK", ""} = wire(c, 500)
    assert %{body: "no-a"} = req = receive_request(c, "PRACK")
    assert Message.cseq(req) == {2, "PRACK"}
    respond(c, req, 200)
    req = bye(c)
    assert Message.cseq(req) == {3, "BYE"}
    respond(c, req, 200)
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua, 1000)
    refute_received {:sipper_call, _, {:ended, _, _}}
  end

  @spec fail_first_ack(peer()) :: :ok
  defp fail_first_ack(c) do
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(c.call.flow)
    success(c, "a", "")
    assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 100)

    interrupt_write(c, fn ->
      :sys.resume(c.call.flow)
      assert_receive {:sipper_call, _, {:ending, _}}, 500
    end)
  end

  for outcome <- [200, 481, 403] do
    @outcome outcome
    @tag timers: [reliable: :supported], batch: true
    test "hangup before selection waits for recovered private BYE #{@outcome}",
         %{peer: c} do
      a = early_offer(c, "a")
      b = early_offer(c, "b")
      ep = :sys.get_state(c.ua).endpoint
      :sys.suspend(c.call.flow)
      success(c, "a", "")
      assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 100)

      interrupt_write(c, fn ->
        :sys.resume(c.call.flow)
        assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :ack_failed}}}, 500
      end)

      assert {:ok, :answered} = reply(c, c.r, b, "yes-b")
      b_req = receive_request(c, "PRACK")
      assert b_req.body == "yes-b"
      respond(c, b_req, 200)
      assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, a, "stale")
      assert {"ACK", ""} = wire(c, 500)
      assert {:ok, :declined} = reply(c, c.f, a, {:decline, "no-a"})
      a_req = receive_request(c, "PRACK")
      assert a_req.body == "no-a"
      respond(c, a_req, 200)
      req = bye(c)
      :ok = Sipper.hangup(c.call)
      assert_receive {:sipper_call, _, {:ended, :local, {:unconfirmed, _}}}, 500

      task =
        Task.async(fn ->
          Process.sleep(60)
          respond(c, req, @outcome)
          :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
        end)

      result = Sipper.close(c.ua, 1500)
      Task.await(task)

      if @outcome == 403 do
        ref = c.call.ref
        assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      else
        assert :ok = result
      end
    end
  end

  for failed <- ["a", "b"] do
    @failed failed
    @tag timers: [reliable: :supported], batch: true
    test "Timer M retains a recovered BYE when #{@failed} cannot ACK", %{peer: c} do
      for leg <- ["a", "b", "c"] do
        x = early_offer(c, leg)
        assert {:ok, :answered} = reply(c, c.r, x, "yes")
        respond(c, receive_request(c, "PRACK"), 200)
      end

      success(c, "c", "")
      assert {"ACK", ""} = wire(c, 500)
      assert_receive {:sipper_call, _, {:connected, "c"}}, 500
      :ok = Sipper.hangup(c.call)
      respond(c, bye(c), 200)
      assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500

      ep = :sys.get_state(c.ua).endpoint
      :sys.suspend(c.call.flow)
      success(c, "a", "")
      success(c, "b", "")
      key = {Message.top_via_branch(c.inv), "INVITE"}
      assert_receipt(ep, key, 100)
      Process.sleep(25)

      interrupt_write(c, fn ->
        :sys.resume(c.call.flow)

        for _ <- 1..2,
            do:
              assert_receive(
                {:sipper_account, _, {:cleanup_failed, _, %{kind: :ack_failed}}},
                500
              )

        :sys.suspend(c.call.flow)
      end)

      # Remove one retained receipt before retry to force a permanent
      # failure on just that leg, independently of map iteration order.
      :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)

      :sys.replace_state(ep, fn endpoint ->
        {ref, record} = Enum.at(endpoint.owed_answers, 0)
        pending = Map.reject(record.deferred_acks, fn {{_, _, tag, _}, _} -> tag == @failed end)
        put_in(endpoint.owed_answers[ref].deferred_acks, pending)
      end)

      monitor = Process.monitor(c.call.flow)
      :sys.resume(c.call.flow)
      assert {"ACK", ""} = wire(c, 500)
      req = bye(c)
      refute Message.to_tag(req) == @failed
      refute_receive {:DOWN, ^monitor, _, _, _}, 100
      respond(c, req, 200)
      assert_receive {:DOWN, ^monitor, _, _, :normal}, 500
      ref = c.call.ref
      assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(c.ua, 1000)
    end
  end

  for outcome <- [200, 481, 403] do
    @outcome outcome
    @tag timers: [reliable: :supported], private_hold: true, recovered: true
    test "a failed private ACK cannot block another leg's mandatory PRACK with BYE #{@outcome}",
         %{peer: c} do
      a = early_offer(c, "a")
      b = early_offer(c, "b")
      ep = :sys.get_state(c.ua).endpoint
      :sys.suspend(c.call.flow)
      success(c, "a", "")
      assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 100)

      interrupt_write(c, fn ->
        :sys.resume(c.call.flow)
        assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :ack_failed}}}, 500
      end)

      assert {:ok, :answered} = reply(c, c.r, b, "yes-b")
      b_req = receive_request(c, "PRACK")
      assert b_req.body == "yes-b"
      respond(c, b_req, 200)
      assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, a, "stale")
      assert {"ACK", ""} = wire(c, 500)
      assert {:ok, :declined} = reply(c, c.f, a, {:decline, "no-a"})
      a_req = receive_request(c, "PRACK")
      assert a_req.body == "no-a"
      respond(c, a_req, 200)
      respond(c, bye(c), @outcome)
      success(c, "b", "")
      assert {"ACK", ""} = wire(c, 500)
      assert_receive {:sipper_call, _, {:connected, "b"}}, 500
      :ok = Sipper.hangup(c.call)
      respond(c, bye(c), 200)
      assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500
      :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
      result = Sipper.close(c.ua, 1000)

      if @outcome == 403 do
        ref = c.call.ref
        assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = result
      else
        assert :ok = result
      end
    end
  end

  @tag timers: [reliable: :supported], recovered: true
  test "cached private replay failure leaves the sibling eligible", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = early_offer(c, "b")
    success(c, "a", "")
    ack = receive_request(c, "ACK")
    respond(c, receive_request(c, "PRACK"), 200)
    respond(c, bye(c), 200)
    ep = :sys.get_state(c.ua).endpoint
    key = Sipper.Ack.key(ack)
    {msg, _} = cached = :sys.get_state(ep).acks[key]
    :sys.replace_state(ep, &put_in(&1.acks[key], {msg, {@ip, 0}}))
    success(c, "a", "")
    assert :timeout = wire(c, 80)
    :sys.replace_state(ep, &put_in(&1.acks[key], cached))
    assert {:ok, :answered} = reply(c, c.r, b, "yes-b")
    respond(c, receive_request(c, "PRACK"), 200)
    success(c, "b", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert ^ack = receive_request(c, "ACK")
    :ok = Sipper.hangup(c.call)
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500
    assert :ok = Sipper.close(c.ua, 1000)
  end

  @tag timers: [reliable: :supported, answer_timeout: 750], recovered: true
  test "a retransmission after the answer budget still recovers a private ACK", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :answered} = reply(c, c.r, a, "yes-a")
    respond(c, receive_request(c, "PRACK"), 200)
    b = early_offer(c, "b")
    assert {:ok, :answered} = reply(c, c.r, b, "yes-b")
    respond(c, receive_request(c, "PRACK"), 200)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(c.call.flow)
    success(c, "b", "")
    assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 100)

    interrupt_write(c, fn ->
      :sys.resume(c.call.flow)
      assert_receive {:sipper_account, _, {:cleanup_failed, _, %{kind: :ack_failed}}}, 500
      Process.sleep(800)
    end)

    success(c, "b", "")
    assert {"ACK", ""} = wire(c, 500)
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)
    end_a(c)
  end

  @tag timers: [reliable: :supported], private_hold: true
  test "a fallback preceding endpoint DOWN still reports lost PRACKs after 486", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :answered} = reply(c, c.r, a, "yes")
    receive_request(c, "PRACK")
    b = early_offer(c, "b")
    respond(c, c.inv, 486)
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:ended, _, :final_acked}}, 500
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(c.call.flow)

    task =
      Task.async(fn ->
        send(c.f, {:reply, c.ua, c.call, b, {:decline, "no-b"}})
        Process.sleep(60)
        GenServer.stop(ep)
        :sys.resume(c.call.flow)
      end)

    ref = c.call.ref
    assert {:error, %{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(c.ua, 1500)
    Task.await(task)
    assert_receive {:sipper_account, _, {:cleanup_failed, ^ref, %{stage: :prack}}}, 500
    refute_received {:sipper_account, _, {:cleanup_failed, ^ref, %{stage: :ack}}}
    refute_received {:sipper_call, _, {:ended, _, _}}
  end

  @tag timers: [reliable: :supported], ordered: true
  test "a queued sibling decision can follow the private final in the worker mailbox", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = early_offer(c, "b")
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(c.call.flow)

    try do
      send(c.r, {:reply, c.ua, c.call, b, "yes-b"})
      Process.sleep(40)
      success(c, "a", "")
      assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 100)
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:out, {:ok, :answered}}, 500
    assert {"ACK", ""} = wire(c, 500)

    for method <- ["PRACK", "BYE", "PRACK"] do
      req = receive_request(c, method)

      if method == "PRACK",
        do: assert(req.body == if(Message.to_tag(req) == "a", do: "no-a", else: "yes-b"))

      respond(c, req, 200)
    end

    success(c, "b", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
    :ok = Sipper.hangup(c.call)
    respond(c, bye(c), 200)
  end

  @tag timers: [reliable: :supported], ordered: true
  test "hangup after private retirement still owes a sibling PRACK decline", %{peer: c} do
    for leg <- ["a", "b"] do
      x = early_offer(c, leg)
      assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no-" <> leg})
    end

    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    first = receive_request(c, "PRACK")
    assert first.body == "no-a"
    respond(c, first, 200)
    respond(c, bye(c), 200)
    :ok = Sipper.hangup(c.call)
    last = receive_request(c, "PRACK")
    assert last.body == "no-b"
    respond(c, last, 200)
    assert_receive {:sipper_call, _, {:ended, :local, _}}, 500
  end

  @tag timers: [reliable: :supported], crossing: true
  test "a pending sibling remains answerable after premature ACK and private PRACK failure", %{
    peer: c
  } do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = early_offer(c, "b")
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    lost_prack = receive_request(c, "PRACK")
    assert lost_prack.body == "no-a"
    lost = bye(c)
    assert {:ok, :answered} = reply(c, c.r, b, "yes-b")
    b_prack = receive_request(c, "PRACK")
    respond(c, lost_prack, 481)
    respond(c, lost, 200)
    respond(c, b_prack, 200)
    success(c, "b", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
    refute_received {:sipper_call, _, {:ending, _}}
    :ok = Sipper.hangup(c.call)
    respond(c, bye(c), 200)
  end

  @tag timers: [reliable: :supported], crossing: true
  test "a premature final preserves a sibling already answered in PRACK", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = early_offer(c, "b")
    assert {:ok, :answered} = reply(c, c.r, b, "yes-b")
    respond(c, receive_request(c, "PRACK"), 200)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    prack = receive_request(c, "PRACK")
    assert prack.body == "no-a"
    respond(c, prack, 200)
    lost = bye(c)
    assert Message.to_tag(lost) == "a"
    assert Message.cseq(lost) == {3, "BYE"}
    respond(c, lost, 200)
    success(c, "b", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
    refute_received {:sipper_call, _, {:ending, _}}
    :ok = Sipper.hangup(c.call)
    respond(c, bye(c), 200)
  end

  @tag timers: [reliable: :supported]
  test "a final crossing an unanswered PRACK cannot select or repeat CSeq", %{peer: c} do
    x = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert {"PRACK", "no"} = wire(c, 500)
    req = bye(c)
    assert Message.cseq(req) == {3, "BYE"}
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, {:failed, %{stage: :prack}}, _}}
    refute_received {:sipper_call, _, {:connected, _}}
  end

  @tag timers: [reliable: :supported]
  test "a success after the setup cutoff cannot select a PRACK answer", %{peer: c} do
    x = early_offer(c, "a")
    assert {:ok, :answered} = reply(c, c.r, x, "yes")
    respond(c, receive_request(c, "PRACK"), 200)

    :sys.replace_state(
      c.call.flow,
      &put_in(&1.deadlines.limit, {System.monotonic_time(:millisecond) - 1, :setup_timeout})
    )

    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, :setup_timeout, _}}
    refute_received {:sipper_call, _, {:connected, _}}
  end

  @tag timers: [reliable: :supported]
  test "a PRACK with a reserved answer uses it on responder death", %{peer: c} do
    x = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    Process.unlink(c.r)
    Process.exit(c.r, :kill)
    assert {"PRACK", "no"} = wire(c, 500)
    assert {"CANCEL", ""} = wire(c, 500)
  end

  @tag timers: [reliable: :supported, update: true], auth: true, retired_target: true
  test "each PRACK retains its accepted refresh across a tag-reusing retry", %{peer: c} do
    refresh = fn ctx, user ->
      uri = "sip:#{user}@127.0.0.1:#{ctx.port}"

      req =
        peer_update(ctx, 1)
        |> Message.put_first(
          "Via",
          "SIP/2.0/UDP 127.0.0.1:#{ctx.port};branch=z9hG4bK#{user};rport"
        )
        |> Message.put_first("Contact", "<#{uri}>")
        |> Message.set_body("", "application/sdp")

      request_status(ctx, req, 200)
      assert_receive {:sipper_call, _, {:target_changed, "a", 1}}, 500
      uri
    end

    x = early_offer(c, "a")
    first = refresh.(c, "old")

    challenge =
      Message.response(c.inv, 401, "Unauthorized")
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(challenge))
    assert {"ACK", ""} = wire(c, 500)
    replacement = %{c | inv: receive_request(c, "INVITE")}
    y = early_offer(replacement, "a")
    second = refresh.(replacement, "new")
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no-old"})
    assert receive_request(c, "PRACK").request_uri == first
    assert {:ok, :answered} = reply(c, c.r, y, "new")
    assert receive_request(c, "PRACK").request_uri == second
  end

  @tag timers: [reliable: :supported], auth: true
  test "a replacement INVITE cannot accept an old PRACK answer", %{peer: c} do
    x = early_offer(c, "a")

    challenge =
      Message.response(c.inv, 401, "Unauthorized")
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(challenge))
    assert {"ACK", ""} = wire(c, 500)
    inv = receive_request(c, "INVITE")
    assert Message.cseq(inv) == {2, "INVITE"}
    assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, x, "old")
    new = early_offer(%{c | inv: inv}, "a")
    assert new != x
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no-old"})
    old = receive_request(c, "PRACK")
    assert Message.get(old, "RAck") == "15 1 INVITE"
    assert old.body == "no-old"
    assert {:ok, :answered} = reply(c, c.r, new, "new")
    req = receive_request(c, "PRACK")
    assert Message.get(req, "RAck") == "15 2 INVITE"
    assert Message.cseq(req) == {3, "PRACK"}
    respond(c, old, 481)
    respond(c, req, 200)
    success(%{c | inv: inv}, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "a"}}
    end_a(c)
  end

  @tag timers: [reliable: :supported]
  test "hangup tracks the confirmed leg when an older PRACK offer remains open", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = second(c)
    assert {:ok, :reserved} = reply(c, c.f, b, {:decline, "no-b"})
    :ok = Sipper.hangup(c.call)

    reqs =
      for _ <- 1..3 do
        {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
        req = Message.parse!(bytes, framing: :datagram)
        if req.method != "ACK", do: respond(c, req, 200)
        {req.method, Message.to_tag(req), req.body}
      end

    assert Enum.sort(reqs) == [{"ACK", "b", "no-b"}, {"BYE", "b", ""}, {"PRACK", "a", "no-a"}]
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500
    assert :ok = Sipper.close(c.ua, 500)
  end

  @tag timers: [reliable: :supported]
  test "late fallback on a premature final advances PRACK before BYE", %{peer: c} do
    x = early_offer(c, "a")
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    assert :timeout = wire(c, 80)
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "no"})
    prack = receive_request(c, "PRACK")
    assert Message.cseq(prack) == {2, "PRACK"}
    respond(c, prack, 200)
    req = bye(c)
    assert Message.cseq(req) == {3, "BYE"}
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, {:failed, %{stage: :prack}}, _}}
  end

  @tag timers: [reliable: :supported], auth: true
  test "a queued PRACK acceptance cannot outlive its endpoint INVITE generation", %{peer: c} do
    x = early_offer(c, "a")
    :sys.suspend(c.call.flow)

    try do
      send(c.r, {:reply, c.ua, c.call, x, "old"})
      Process.sleep(50)

      challenge =
        Message.response(c.inv, 401, "Unauthorized")
        |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
        |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))

      :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(challenge))
      assert {"ACK", ""} = wire(c, 500)
      receive_request(c, "INVITE")
    after
      :sys.resume(c.call.flow)
    end

    assert_receive {:out, {:error, %{kind: :expired_exchange}}}, 500
    assert :timeout = wire(c, 80)
  end

  @tag timers: [reliable: :supported]
  test "a failed fallback PRACK write releases the deferred BYE", %{peer: c} do
    x = early_offer(c, "a")
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    ep = :sys.get_state(c.ua).endpoint
    :gen_udp.close(:sys.get_state(ep).socket)
    send(c.call.flow, {:answer_timeout, x})
    assert_receive {:sipper_call, _, {:ended, _, {:unconfirmed, %{stage: :prack}}}}, 500
  end

  @tag timers: [reliable: :supported]
  test "a premature final cannot hide total PRACK answer failure behind BYE 200", %{peer: c} do
    x = early_offer(c, "a")
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    send(c.call.flow, {:answer_timeout, x})
    prack = receive_request(c, "PRACK")
    assert prack.body == ""
    respond(c, prack, 200)
    respond(c, bye(c), 200)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :protocol}},
                     {:unconfirmed, %{kind: :answer_unavailable, stage: :prack}}}},
                   500
  end

  @tag timers: [reliable: :supported]
  test "a stale PRACK acceptance leaves the confirmed fork available", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = second(c)
    assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, a, "yes-a")
    prack = receive_request(c, "PRACK")
    assert prack.body == "no-a"
    respond(c, prack, 200)
    connect_and_end_b(c, b)
  end

  @tag timers: [reliable: :supported]
  test "a failed reserved PRACK on premature success still sends BYE", %{peer: c} do
    x = early_offer(c, "a", "sips")
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, _, {:unconfirmed, %{kind: :prack_failed}}}}, 500
  end

  for timing <- [:before_cutoff, :after_cutoff], source <- [:primary, :fallback] do
    @tag timers: [reliable: :supported, answer_timeout: 750], timing: timing, source: source
    test "a #{source} reply queued before a sibling final keeps the reserve private #{timing}", %{
      peer: c,
      source: source,
      timing: timing
    } do
      a = early_offer(c, "a")
      if source == :primary, do: assert({:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"}))
      ep = :sys.get_state(c.ua).endpoint
      cutoff = :sys.get_state(c.call.flow).answers[a].deadline - 400
      :sys.suspend(c.call.flow)

      try do
        case source do
          :primary -> send(c.r, {:reply, c.ua, c.call, a, "yes-a"})
          :fallback -> send(c.f, {:reply, c.ua, c.call, a, {:decline, "no-a"}})
        end

        Process.sleep(180)
        success(c, "b", "second")
        assert_receipt(ep, {Message.top_via_branch(c.inv), "INVITE"}, 100)
        assert System.monotonic_time(:millisecond) < cutoff

        if timing == :after_cutoff,
          do: Process.sleep(max(0, cutoff + 25 - System.monotonic_time(:millisecond)))
      after
        :sys.resume(c.call.flow)
      end

      case source do
        :primary -> assert_receive {:out, {:error, %{kind: :expired_exchange}}}, 500
        :fallback -> assert_receive {:out, {:ok, :reserved}}, 500
      end

      assert_receive {_, {:sipper_fallback, _, {:decline_needed, "b", b, _, _}}}, 500
      prack = receive_request(c, "PRACK")
      assert prack.body == "no-a"
      respond(c, prack, 200)
      connect_and_end_b(c, b)
    end
  end

  @tag timers: [reliable: :supported, answer_timeout: 750]
  test "a PRACK reserve arriving after cutoff is consumed promptly", %{peer: c} do
    a = early_offer(c, "a")
    Process.sleep(380)
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    assert {"PRACK", "no-a"} = wire(c, 150)
    assert {"CANCEL", ""} = wire(c, 150)
  end

  @tag timers: [reliable: :supported]
  test "an early loser's final cannot displace the first confirmed offer", %{peer: c} do
    a = early_offer(c, "a")
    assert {:ok, :reserved} = reply(c, c.f, a, {:decline, "no-a"})
    b = second(c)
    assert {:ok, :reserved} = reply(c, c.f, b, {:decline, "no-b"})
    respond(c, receive_request(c, "PRACK"), 200)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    req = bye(c)
    assert Message.to_tag(req) == "a"
    respond(c, req, 200)
    connect_and_end_b(c, b)
  end

  @spec connect_and_end_b(peer(), reference()) :: :ok
  defp connect_and_end_b(c, b) do
    assert {:ok, :connected} = reply(c, c.r, b, "yes-b")
    assert {"ACK", "yes-b"} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "b"}}
    :ok = Sipper.hangup(c.call)
    req = bye(c)
    assert Message.to_tag(req) == "b"
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}
    :ok = Sipper.TestInviteTimers.expire_accepted(c.ua)
    assert :ok = Sipper.close(c.ua, 500)
  end

  @spec provisional(peer(), binary(), integer()) :: :ok
  defp provisional(c, leg, n), do: provisional(c, leg, n, "sip")

  @spec provisional(peer(), binary(), integer(), binary()) :: :ok
  defp provisional(c, leg, n, scheme) do
    m =
      Message.response(c.inv, 183, "Progress", [
        {"Contact", "<#{scheme}:#{leg}@127.0.0.1:#{c.port}>"},
        {"Require", "100rel"},
        {"RSeq", Integer.to_string(n)}
      ])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=" <> leg)
      |> Message.set_body("offer-" <> leg, "application/sdp;profile=opaque")

    :gen_udp.send(c.s, @ip, c.src, Message.encode(m))
  end

  @tag :unsolicited
  test "a disabled delayed call still declines an unsolicited reliable offer privately", %{
    peer: c
  } do
    provisional(c, "a", 15)
    f = c.f
    assert_receive {^f, {:sipper_fallback, _, {:decline_needed, "a", x, _, _}}}, 500
    assert_receive {:sipper_call, _, {:ending, {:failed, %{kind: :reliable_required}}}}, 500
    cancel = receive_request(c, "CANCEL")
    respond(c, cancel, 200)
    assert {:ok, :declined} = reply(c, f, x, {:decline, "decline"})
    prack = receive_request(c, "PRACK")
    assert prack.body == "decline"
    assert Message.get(prack, "RAck") == "15 1 INVITE"
    respond(c, prack, 200)
    r = c.r
    refute_receive {^r, {:sipper_call, _, {:offer, _, _, _, _, _}}}, 50
  end

  @spec early_offer(peer(), binary()) :: reference()
  defp early_offer(c, leg), do: early_offer(c, leg, "sip")

  @spec early_offer(peer(), binary(), binary()) :: reference()
  defp early_offer(%{r: r, f: f} = c, leg, scheme) do
    provisional(c, leg, 15, scheme)
    assert_receive {:sipper_call, _, {:progress, ^leg, 183}}
    assert_receive {:sipper_call, _, {:reliable, ^leg, 15}}
    assert_receive {^r, {:sipper_call, _, {:offer, ^leg, x, :prack, body, deadline}}}, 500
    assert body == {"application/sdp;profile=opaque", "offer-" <> leg}
    assert_receive {^f, {:sipper_fallback, _, {:decline_needed, ^leg, ^x, ^body, ^deadline}}}
    x
  end

  @spec receive_request(peer(), binary()) :: Message.t()
  defp receive_request(c, method) do
    assert {:ok, {@ip, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    packet = Message.parse!(bytes, framing: :datagram)
    assert packet.method == method
    packet
  end

  @tag timers: [reliable: :supported]
  test "a reliable offer is answered once in PRACK and later SDP cannot reopen it", %{peer: c} do
    x = early_offer(c, "a")
    provisional(c, "a", 15)
    assert :timeout = wire(c, 80)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    assert {:ok, :answered} = reply(c, c.r, x, {"application/sdp;profile=answer", "yes\r\n"})
    prack = receive_request(c, "PRACK")
    assert Message.get(prack, "RAck") == "15 1 INVITE"
    assert Message.cseq(prack) == {2, "PRACK"}
    assert Message.get(prack, "Content-Type") == "application/sdp;profile=answer"
    assert prack.body == "yes\r\n"
    assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, x, "again")
    refute_received {:sipper_call, _, {:connected, _}}
    success(c, "a", "do-not-reapply")
    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "a"}}
    respond(c, prack, 200)
    success(c, "a", "do-not-reapply")
    assert {"ACK", ""} = wire(c, 500)
    assert :ok = Sipper.hangup(c.call)
    req = bye(c)
    assert Message.cseq(req) == {3, "BYE"}
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}
    refute_received {_, {:sipper_call, _, {:offer, _, _, _, _, _}}}
  end

  @tag timers: [reliable: :required]
  test "a reserved PRACK decline precedes CANCEL and the crossing final gets an empty ACK", %{
    peer: c
  } do
    offer =
      "v=0\r\no=peer 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"

    decline =
      "v=0\r\no=app 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n"

    response =
      Message.response(c.inv, 183, "Progress", [
        {"Contact", "<sip:a@127.0.0.1:#{c.port}>"},
        {"Require", "100rel"},
        {"RSeq", "15"}
      ])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.set_body(offer, "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(response))
    f = c.f

    assert_receive {^f,
                    {:sipper_fallback, _,
                     {:decline_needed, "a", x, {"application/sdp", ^offer}, _}}},
                   500

    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, decline})
    :ok = Sipper.hangup(c.call)
    assert_receive {:sipper_call, _, {:ending, :local}}
    prack = receive_request(c, "PRACK")
    assert prack.body == decline
    assert Message.get(prack, "Content-Type") == "application/sdp"
    assert Message.get(prack, "RAck") == "15 1 INVITE"
    respond(c, prack, 200)
    cancel = receive_request(c, "CANCEL")
    respond(c, cancel, 200)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    req = bye(c)
    assert Message.cseq(req) == {3, "BYE"}
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}
    refute_received {:sipper_call, _, {:connected, _}}
  end

  @tag timers: [reliable: :supported]
  test "total answer failure sends empty PRACK and preserves unsuccessful cleanup", %{peer: c} do
    x = early_offer(c, "a")
    send(c.call.flow, {:answer_timeout, x})
    prack = receive_request(c, "PRACK")
    assert prack.body == ""
    respond(c, prack, 200)
    respond(c, receive_request(c, "CANCEL"), 200)
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 500)
    respond(c, bye(c), 200)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :answer_unavailable}},
                     {:unconfirmed, %{stage: :prack}}}}
  end

  @tag timers: [update: true], fix_update: true
  test "a delayed-offer final establishes UPDATE capability", %{peer: c} do
    msg =
      Message.response(c.inv, 200, "OK", [
        {"Contact", "<sip:a@127.0.0.1:#{c.port}>"},
        {"Allow", "UPDATE"}
      ])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=a")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(msg))
    assert_receive {_, {:sipper_call, _, {:offer, "a", x, :ack, _, _}}}, 500
    select_a(c, x)
    assert {:ok, y} = Sipper.update(c.call, "a", offer: :none)
    respond(c, receive_request(c, "UPDATE"), 200)
    assert_receive {:sipper_call, _, {:change, "a", ^y, :committed}}, 500
    end_a(c)
  end

  @spec success(peer(), binary(), binary()) :: :ok
  defp success(c, tag, body) do
    m =
      Message.response(c.inv, 200, "OK", [{"Contact", "<sip:#{tag}@127.0.0.1:#{c.port}>"}])
      |> Message.put_first("To", Message.get(c.inv, "To") <> ";tag=" <> tag)

    m = if body == "", do: m, else: Message.set_body(m, body, "application/sdp")
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(m))
  end

  @spec offer(peer()) :: reference()
  defp offer(%{r: r} = c) do
    success(c, "a", "offer")
    assert_receive {^r, {:sipper_call, _, {:offer, "a", x, :ack, _, _}}}, 500
    x
  end

  @spec wire(peer(), timeout()) :: {binary(), binary()} | :timeout
  defp wire(c, ms) do
    case :gen_udp.recv(c.s, 0, ms) do
      {:ok, {_, _, raw}} ->
        m = Message.parse!(raw, framing: :datagram)
        {m.method, m.body}

      _ ->
        :timeout
    end
  end

  @spec reply(peer(), pid(), reference(), binary() | {:decline, binary()}) ::
          {:ok, :connected | :declined | :reserved} | {:error, Sipper.Error.t()}
  defp reply(c, actor, x, body) do
    send(actor, {:reply, c.ua, c.call, x, body})
    assert_receive {:out, result}, 400
    result
  end

  @spec bye(peer()) :: Message.t()
  defp bye(c) do
    assert {:ok, {_, _, raw}} = :gen_udp.recv(c.s, 0, 1_000)
    msg = Message.parse!(raw, framing: :datagram)
    assert msg.method == "BYE"
    msg
  end

  @spec respond(peer(), Message.t(), 100 | 200 | 481) :: :ok
  defp respond(c, req, code) do
    reason = %{100 => "Trying", 200 => "OK", 481 => "Gone"}[code]
    msg = Message.response(req, code, reason)
    :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(msg))
  end

  @tag :copy_correction
  test "a delayed winner without early progress can confirm a changed preview", %{peer: c} do
    select_a(c, offer(c))
    {:ok, x} = Sipper.reoffer(c.call, "second")
    {:ok, {_, _, raw}} = :gen_udp.recv(c.s, 0, 500)
    inv = Message.parse!(raw, framing: :datagram)

    for {status, body} <- [{183, "early"}, {200, "later"}] do
      msg =
        Message.response(inv, status, "Response", [{"Contact", "<sip:a@127.0.0.1:#{c.port}>"}])
        |> Message.set_body(body, "application/sdp")

      :ok = :gen_udp.send(c.s, @ip, c.src, Message.encode(msg))
    end

    assert {"ACK", ""} = wire(c, 500)
    assert_receive {:sipper_call, _, {:answer_confirmed, "a", ^x, :final}}, 500
    assert_receive {:sipper_call, _, {:change, "a", ^x, :committed}}, 500
    assert :sys.get_state(c.call.flow).early["a"].last_mismatch == x
    end_a(c)
  end

  @spec second(peer()) :: reference()
  defp second(%{f: f} = c) do
    success(c, "b", "second")
    assert_receive {^f, {:sipper_fallback, _, {:decline_needed, "b", exchange, _, _}}}, 500
    exchange
  end

  @spec select_a(peer(), reference()) :: :ok
  defp select_a(c, exchange) do
    assert {:ok, :connected} = reply(c, c.r, exchange, "yes-a")
    assert {"ACK", "yes-a"} = wire(c, 500)
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    :ok
  end

  @spec end_a(peer()) :: :ok
  defp end_a(c) do
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert_receive {:sipper_call, _, {:ending, :local}}, 500
    req = bye(c)
    assert Message.to_tag(req) == "a"
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, :local, _}}, 500
    :ok
  end

  @spec decline_b(peer(), reference()) :: Message.t()
  defp decline_b(c, exchange) do
    assert {:ok, :declined} = reply(c, c.f, exchange, {:decline, "no-b"})
    assert {"ACK", "no-b"} = wire(c, 500)
    req = bye(c)
    assert Message.to_tag(req) == "b"
    req
  end

  test "a losing primary cannot write accepting bytes after selection", %{peer: c} do
    x = offer(c)
    y = second(c)
    select_a(c, x)
    result = reply(c, c.r, y, "yes-b")
    assert {{:error, %{kind: :expired_exchange}}, :timeout} = {result, wire(c, 100)}
    respond(c, decline_b(c, y), 200)
    refute_receive {:sipper_call, _, _}, 100
  end

  test "selection immediately sends each losing reserve on its own dialog", %{peer: c} do
    x = offer(c)
    y = second(c)
    assert {:ok, :reserved} = reply(c, c.f, y, {:decline, "no-b"})
    select_a(c, x)
    assert {"ACK", "no-b"} = wire(c, 300)
    req = bye(c)
    assert Message.to_tag(req) == "b"
    respond(c, req, 200)
    success(c, "b", "second")
    assert {"ACK", "no-b"} = wire(c, 300)
    assert :timeout = wire(c, 100)
    end_a(c)
  end

  test "a private decline survives visible end and its BYE survives M", %{peer: c} do
    select_a(c, offer(c))
    y = second(c)
    end_a(c)
    req = decline_b(c, y)
    watch = Process.monitor(c.call.flow)
    endpoint = :sys.get_state(c.ua).endpoint
    key = {Message.top_via_branch(c.inv), "INVITE"}
    send(endpoint, {:timer, key, :m})
    refute Map.has_key?(:sys.get_state(endpoint).transactions, key)
    refute_receive {:DOWN, ^watch, _, _, _}, 100
    respond(c, req, 200)
    assert_receive {:DOWN, ^watch, _, _, :normal}, 700
    refute_receive {:sipper_call, _, _}, 100
  end

  test "a new delayed dialog after visible end only asks for a decline", %{peer: c} do
    select_a(c, offer(c))
    end_a(c)
    y = second(c)
    respond(c, decline_b(c, y), 200)
    refute_receive {_, {:sipper_call, _, {:offer, "b", _, _, _, _}}}, 80
    refute_receive {:sipper_call, _, _}, 100
  end

  test "delayed success crossing cancellation preserves cause through the BYE", %{peer: c} do
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert_receive {:sipper_call, _, {:ending, :local}}, 400
    y = second(c)
    respond(c, decline_b(c, y), 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 500
    refute_receive {:sipper_call, _, _}, 80
  end

  test "missing offer tracks BYE to its final", %{peer: c} do
    success(c, "a", "")
    assert {"ACK", ""} = wire(c, 300)
    req = bye(c)
    refute_receive {:sipper_call, _, {:ended, _, _}}, 90
    respond(c, req, 481)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :missing_offer}}, {:bye, :gone, _}}},
                   400
  end

  test "an empty timeout ACK stays unconfirmed despite BYE 200", %{peer: c} do
    x = offer(c)
    send(c.call.flow, {:answer_timeout, x})
    assert {"ACK", ""} = wire(c, 300)
    req = bye(c)
    respond(c, req, 200)

    assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :answer_unavailable}}, outcome}},
                   400

    assert {:unconfirmed, %{kind: :answer_unavailable, stage: :ack}} = outcome
  end

  test "termination fences a queued accepting ACK at the final write", %{peer: c} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "no"})
    ep = :sys.get_state(c.ua).endpoint
    :sys.suspend(ep)

    try do
      send(c.r, {:reply, c.ua, c.call, x, "yes"})
      Process.sleep(60)
      assert :ok = Sipper.hangup(c.call)
      assert_receive {:sipper_call, _, {:ending, :local}}
    after
      :sys.resume(ep)
    end

    assert {"ACK", "no"} = wire(c, 500)
    assert_receive {:out, {:error, %{kind: :expired_exchange}}}
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}
  end

  @tag capture_log: true
  test "endpoint disappearance at BYE returns unconfirmed cleanup without crashing", %{peer: c} do
    select_a(c, offer(c))
    dead = spawn(fn -> :ok end)
    ref = Process.monitor(dead)
    assert_receive {:DOWN, ^ref, _, _, _}
    :sys.replace_state(c.call.flow, &%{&1 | endpoint: dead})
    assert :ok = Sipper.hangup(c.call)
    assert_receive {:sipper_call, _, {:ended, :local, {:unconfirmed, %{stage: :bye}}}}, 500
    assert Process.alive?(c.call.flow)
  end

  test "hangup seals exchange before the BYE final", %{peer: c} do
    x = offer(c)
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert {:error, %{kind: :expired_exchange}} = reply(c, c.r, x, "late")
    assert {:ok, :declined} = reply(c, c.f, x, {:decline, "fresh"})
    assert {"ACK", "fresh"} = wire(c, 300)
    _req = bye(c)
    late = reply(c, c.r, x, "late")
    assert {{:error, _}, :timeout} = {late, wire(c, 80)}
    refute_receive {:sipper_call, _, {:connected, _}}, 100
  end

  test "hangup sends the reserved decline and keeps the local cause", %{peer: c} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert {"ACK", "reserve"} = wire(c, 300)
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 400
  end

  test "failed primary ACK leaves the original deadline and reserve live", %{peer: c} do
    x = offer(c)
    assert {:ok, :reserved} = reply(c, c.f, x, {:decline, "reserve"})
    assert {:error, %{kind: :ack_failed}} = reply(c, c.r, x, :binary.copy("x", 66_000))
    assert :timeout = wire(c, 80)
    assert is_integer(Process.read_timer(:sys.get_state(c.call.flow).answers[x].timer))
    send(c.call.flow, {:answer_timeout, x})
    assert {"ACK", "reserve"} = wire(c, 300)
    respond(c, bye(c), 200)
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 400
  end

  test "setup expiry while answering satisfies the ACK obligation", %{peer: c} do
    _exchange = offer(c)
    send(c.call.flow, {:call_deadline, :setup})
    assert {"ACK", ""} = wire(c, 300)
    respond(c, bye(c), 200)

    assert_receive {:sipper_call, _,
                    {:ended, :setup_timeout, {:unconfirmed, %{kind: :answer_unavailable}}}},
                   400
  end

  test "a stale timeout cannot start a second BYE after hangup", %{peer: c} do
    x = offer(c)
    assert :ok = Sipper.hangup(c.ua, c.call)
    assert :timeout = wire(c, 80)
    send(c.call.flow, {:answer_timeout, x})
    assert {"ACK", ""} = wire(c, 300)
    _req = bye(c)
    send(c.call.flow, {:answer_timeout, x})
    assert :timeout = wire(c, 140)
  end

  test "BYE 100 cannot resolve a primary decline before its final", %{peer: c} do
    x = offer(c)
    assert {:ok, :declined} = reply(c, c.r, x, {:decline, "no"})
    assert {"ACK", "no"} = wire(c, 300)
    req = bye(c)
    # RFC 4320 §4.1. Wait until Timer E reaches T2, at the first
    # retransmission with these internal test timers.
    assert Message.top_via_branch(bye(c)) == Message.top_via_branch(req)
    respond(c, req, 100)
    refute_receive {:sipper_call, _, {:ended, _, _}}, 90
    respond(c, req, 200)
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :confirmed, _}}}, 400
  end

  test "valid primary decline commits a gone disposition at BYE 481", %{peer: c} do
    x = offer(c)
    assert {:ok, :declined} = reply(c, c.r, x, {:decline, "no"})
    assert {"ACK", "no"} = wire(c, 300)
    req = bye(c)
    refute_receive {:sipper_call, _, {:ended, _, _}}, 80
    respond(c, req, 481)
    assert_receive {:sipper_call, _, {:ended, :media_failed, {:bye, :gone, _}}}, 400
  end
end
