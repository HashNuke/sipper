defmodule Sipper.Protocol.TrunkTest do
  use ExUnit.Case, async: true
  alias Sipper.{Error, Message, Trunk}
  @ip {127, 0, 0, 1}

  setup tags do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(s)

    {:ok, ua} =
      if tags[:fast] do
        Sipper.Account.start_link([account: [aor: "sip:600@127.0.0.1", t1: 20]], fn _, _ ->
          {:error, :nodata}
        end)
      else
        Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
      end

    ep = :sys.get_state(ua).endpoint
    port = Sipper.Endpoint.local_port(ep)

    unless tags[:default] do
      assert {:ok, ^port} =
               Sipper.listen(ua, tags[:dispatcher] || self(), {@ip, p},
                 pending_limit: 1,
                 decision_timeout: tags[:limit] || 3000
               )
    end

    %{s: s, p: p, port: port, ua: ua, ep: ep}
  end

  test "direct mode rejects a proxy pair even with matching tags", c do
    first = "<sip:127.0.0.1:#{c.p};r2=on;lr;ftag=caller>"
    second = "<sip:192.0.2.2;r2=on;lr;ftag=caller>"
    wire(c, Message.add(invite(c), "Record-Route", first <> ", " <> second))
    packet(c, 100)
    packet(c, 403)
  end

  # Sanitized Telnyx UDP route set, 2026-12-18. RFC 5658 §5.
  @tag :default
  test "a verified UDP proxy pair carries one opaque route back on BYE", c do
    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: [{@ip, c.p}], routing: :loose_proxy)
    first = "<sip:127.0.0.1:#{c.p};r2=on;lr;ftag=caller>"
    second = "<sip:192.0.2.2;r2=on;lr;ftag=caller>"
    last = "<sip:192.0.2.3:5080;lr;opaque=x%20y>"
    routes = [first, second, last]

    for {bad, n} <-
          Enum.with_index([
            [second, first, last],
            [String.replace(first, ";lr", ";lr;transport=tls"), second, last],
            [first, String.replace(second, "caller", "other"), last],
            [first, second, String.replace(last, "opaque", "maddr")],
            routes ++ [last]
          ]) do
      wire(c, Message.add(invite(c, "bad#{n}"), "Record-Route", Enum.join(bad, ", ")))
      packet(c, 100)
      packet(c, 403)
    end

    i = admission(c, Enum.reduce(routes, invite(c), &Message.add(&2, "Record-Route", &1)))
    :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    :ok = Sipper.accept(i, "answer")
    final = packet(c, 200)
    assert Message.get_all(final, "Record-Route") == routes
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}, 500
    assert :ok = Sipper.hangup(i)
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(c.s, 0, 750)
    bye = Message.parse!(raw)
    assert bye.method == "BYE"
    assert Message.get_all(bye, "Route") == routes
    wire(c, Message.response(bye, 200, "OK"))
  end

  @tag :default
  test "a double routing proxy receives both routes in request order on BYE", c do
    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: [{@ip, c.p}], routing: :loose_proxy)
    first = "<sip:127.0.0.1:#{c.p};r2=on;lr;ftag=caller>"
    second = "<sip:192.0.2.2;r2=on;lr;ftag=caller>"

    for {routes, n} <-
          Enum.with_index([
            [second, first],
            [first, first, second],
            [first, String.replace(second, "caller", "other")],
            [first, String.replace(second, ";lr", ";lr;maddr=192.0.2.3")],
            [first, "<sip:192.0.2.2;lr>"]
          ]) do
      wire(c, Message.add(invite(c, "bad#{n}"), "Record-Route", Enum.join(routes, ", ")))
      packet(c, 100)
      packet(c, 403)
    end

    req = invite(c) |> Message.add("Record-Route", first) |> Message.add("Record-Route", second)
    i = admission(c, req)
    :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    :ok = Sipper.accept(i, "answer")
    final = packet(c, 200)
    assert Message.get_all(final, "Record-Route") == [first, second]
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}, 500
    assert :ok = Sipper.hangup(i)
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(c.s, 0, 750)
    bye = Message.parse!(raw)
    assert bye.method == "BYE"
    assert Message.get_all(bye, "Route") == [first, second]
    wire(c, Message.response(bye, 200, "OK"))
  end

  @tag :default
  test "an allowed proxy owns its dialog even when another trusted peer knows the tags", c do
    {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(other)

    assert {:ok, _} =
             Sipper.listen(c.ua, self(), peers: [{@ip, p}, {@ip, c.p}], routing: :loose_proxy)

    route = "<sip:127.0.0.1:#{c.p};lr>"

    req =
      invite(c)
      |> Message.add("Via", "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKorig")
      |> Message.add("Record-Route", route)
      |> Message.put("Contact", "<sip:caller@192.0.2.1:5060>")

    i = admission(c, req)
    wire(%{c | s: other}, method(req, "CANCEL"))
    assert {:error, :timeout} = :gen_udp.recv(other, 0, 100)
    :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    :ok = Sipper.accept(i, "answer")
    final = packet(c, 200)
    assert Message.get_all(final, "Record-Route") == [route]
    assert length(Message.get_all(final, "Via")) == 2
    ack = dialog_request(c, final, "ACK")
    wire(%{c | s: other}, ack)
    assert ^final = packet(c, 200, 1250)
    refute_received {:sipper_invitation, ^i, :connected}
    wire(c, ack)
    assert_receive {:sipper_invitation, ^i, :connected}, 500
    assert :ok = Sipper.hangup(i)
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(c.s, 0, 750)
    bye = Message.parse!(raw)
    assert bye.method == "BYE"
    assert bye.request_uri == "sip:caller@192.0.2.1:5060"
    assert Message.get_all(bye, "Route") == [route]
    wire(c, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_invitation, ^i, {:ended, :local, :bye_confirmed}}, 500
  end

  @tag :default
  test "a second loopback address models a remote source and the public Contact", c do
    ip = {127, 0, 0, 2}
    {:ok, socket} = :gen_udp.open(0, [:binary, ip: ip, active: false])
    {:ok, port} = :inet.port(socket)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1"], advertised: {"192.0.2.10", 5060})

    peer = {ip, port}
    assert {:error, %Error{kind: :invalid_option}} = Sipper.listen(ua, self(), peer)
    assert {:ok, target} = Sipper.listen(ua, self(), peers: [peer])
    remote = %{c | s: socket, p: port, port: target}

    req =
      invite(remote)
      |> Message.put("Via", "SIP/2.0/UDP 127.0.0.2:#{port};branch=z9hG4bKremote;rport")
      |> Message.put("Contact", "<sip:caller@127.0.0.2:#{port}>")

    wire(remote, req)
    packet(remote, 100)
    assert_receive {:sipper_incoming, i, %{peer: ^peer}}, 500
    assert :ok = Sipper.ring(i)
    assert Message.get(packet(remote, 180), "Contact") == "<sip:192.0.2.10:5060>"
    assert :ok = Sipper.decline(i, :busy)
    packet(remote, 486)
  end

  @tag :default
  test "a larger explicit limit accepts up to 1024 unique peers", c do
    peers = for port <- 1..1024, do: {@ip, port}

    for limit <- [0, 1023, 1025] do
      assert {:error, %Error{kind: :invalid_option}} =
               Sipper.listen(c.ua, self(), peers: peers, peer_limit: limit)
    end

    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: peers, peer_limit: 1024)
  end

  test "double routes match a numeric IPv6 first hop without trusting the second", c do
    routes =
      "<sip:[0:0:0:0:0:0:0:1]:#{c.p};r2=on;lr;ftag=caller>, <sip:[2001:db8::1];r2=on;lr;ftag=caller>"

    msg = Message.add(invite(c), "Record-Route", routes)

    assert nil ==
             Sipper.TrunkRoute.refusal(msg, {{0, 0, 0, 0, 0, 0, 0, 1}, c.p}, :loose_proxy, :udp)

    assert 403 ==
             Sipper.TrunkRoute.refusal(msg, {{0, 0, 0, 0, 0, 0, 0, 2}, c.p}, :loose_proxy, :udp)
  end

  test "an IPv6 listener matches equivalent IPv6 Contact literals and replies on the source socket" do
    ip = {0, 0, 0, 0, 0, 0, 0, 1}
    {:ok, s} = :gen_udp.open(0, [:inet6, :binary, ip: ip, active: false])
    {:ok, p} = :inet.port(s)
    {:ok, ua} = Sipper.start_link(ip: ip, account: [aor: "sip:600@[::1]"])

    try do
      for bad <- [
            @ip,
            {0, 0, 0, 0, 0, 0, 0, 0},
            {0xFF02, 0, 0, 0, 0, 0, 0, 1},
            {0, 0, 0, 0, 0, 65_535, 0x7F00, 1}
          ] do
        assert {:error, _} = Sipper.listen(ua, self(), peers: [{bad, p}])
      end

      assert {:ok, port} = Sipper.listen(ua, self(), peers: [{ip, p}])

      req =
        invite(%{port: port, p: p})
        |> Message.put("Contact", "<sip:caller@[0:0:0:0:0:0:0:1]:#{p}>")
        |> Message.encode()
        |> IO.iodata_to_binary()
        |> :binary.replace("127.0.0.1", "[::1]", [:global])

      :ok = :gen_udp.send(s, ip, port, req)
      assert_receive {:sipper_incoming, i, %{peer: {^ip, ^p}}}, 1500
      :ok = Sipper.decline(i, :busy)
      assert {:ok, {^ip, ^port, _}} = :gen_udp.recv(s, 0, 1000)
    after
      :gen_udp.close(s)
      Sipper.close(ua)
    end
  end

  @tag :default
  test "listener limit counts distinct ports on the same address", c do
    peers = for port <- 5060..5123, do: {@ip, port}

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.listen(c.ua, self(), peers: [{@ip, 5124} | peers])

    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: peers)
  end

  @tag :default
  test "remote peers are explicit and a loose route must point back to its source", c do
    peer = {@ip, c.p}

    for peers <- [[], [peer, peer], [peer, :invalid], [{{0, 0, 0, 0}, 5060}], [{@ip, 0}]] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.listen(c.ua, self(), peers: peers)
    end

    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: [peer], routing: :loose_proxy)

    for {route, n} <-
          Enum.with_index([
            "<sip:192.0.2.1:5060;lr>",
            "<sip:127.0.0.1:#{c.p}>",
            "<sip:127.0.0.1:#{c.p};lr;maddr=192.0.2.1>"
          ]) do
      wire(c, Message.add(invite(c, "route#{n}"), "Record-Route", route))
      packet(c, 100)
      packet(c, 403)
    end

    refute_received {:sipper_incoming, _, _}
  end

  @tag :default
  test "a loopback account cannot install a public peer it cannot call back", c do
    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.listen(c.ua, self(), peers: [{{203, 0, 113, 5}, 5060}])
  end

  @tag :default
  test "a proxy without Record-Route must supply its own Contact", c do
    peer = {@ip, c.p}
    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: [peer], routing: :loose_proxy)
    wire(c, Message.put(invite(c), "Contact", "<sip:caller@192.0.2.1:5060>"))
    packet(c, 100)
    packet(c, 400)
    refute_received {:sipper_incoming, _, _}
  end

  @tag :default
  test "split listener options explain how to use the keyword API", c do
    assert {:error, %Error{kind: :invalid_option, summary: summary}} =
             Sipper.listen(c.ua, self(), [peers: [{@ip, c.p}]], pending_limit: 2)

    assert summary =~ "one keyword list"
  end

  test "only an unseen eligible attempt dispatches and terminal decisions stay final" do
    assert Trunk.transition(:new, :invite) == :pending

    for phase <- [:pending, :accepted, :ended],
        do: assert(Trunk.transition(phase, :invite) == phase)

    for action <- [:ring, :decline, :accept, :cancel, :expire],
        do: assert(Trunk.transition(:ended, action) == :ended)

    assert Trunk.transition(:pending, :cancel) == :ended
    assert Trunk.transition(:accepted, :cancel) == :accepted
  end

  @tag :default
  test "a fresh INVITE remains disabled by default", c do
    wire(c, invite(c))
    packet(c, 100)
    packet(c, 405)
    refute_received {:sipper_incoming, _, _}
  end

  test "one admission with opaque bytes, permission, progress and stable final replay", c do
    req = invite(c)
    i = admission(c, req)
    wire(c, req)
    packet(c, 100)
    assert {:error, %Error{kind: :not_owner}} = Task.await(Task.async(fn -> Sipper.ring(i) end))
    assert :ok = Sipper.ring(i)
    progress = packet(c, 180)
    wire(c, req)
    assert ^progress = packet(c, 180)
    assert :ok = Sipper.decline(i, :busy)
    final = packet(c, 486)
    assert Message.to_tag(progress) == Message.to_tag(final)
    assert_receive {:sipper_invitation, ^i, {:ended, :busy, :final_sent}}
    assert {:error, %Error{kind: :stale_handle}} = Sipper.ring(i)
    wire(c, req)
    assert ^final = packet(c, 486)
    refute_received {:sipper_incoming, _, _}
    refute_received {:sipper_invitation, ^i, {:ended, _, _}}
  end

  test "overload and a mismatched CANCEL cannot affect a pending invitation", c do
    req = invite(c)
    i = admission(c, req)
    wire(c, invite(c, "other"))
    packet(c, 100)
    packet(c, 503)
    cancel = method(req, "CANCEL")
    wire(c, method(invite(c, "other-cancel"), "CANCEL"))
    packet(c, 481)
    assert :ok = Sipper.ring(i)
    packet(c, 180)
    wire(c, cancel)
    ok = packet(c, 200)
    final = packet(c, 487)
    assert Message.to_tag(ok) == Message.to_tag(final)
    assert_receive {:sipper_invitation, ^i, {:ended, :cancelled, :final_sent}}
    wire(c, cancel)
    assert ^ok = packet(c, 200)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.decline(i, :declined)
    refute_received {:sipper_incoming, _, _}
  end

  @tag limit: 90
  test "an absolute decision deadline wins against a late command", c do
    i = admission(c, invite(c))
    packet(c, 480)
    assert_receive {:sipper_invitation, ^i, {:ended, :expired, :final_sent}}
    assert {:error, %Error{kind: :stale_handle}} = Sipper.ring(i)
  end

  test "other peers cannot consume the branch or cancel it", c do
    {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    req = invite(c)
    wire(%{c | s: other}, req)
    assert {:error, :timeout} = :gen_udp.recv(other, 0, 80)
    i = admission(c, req)
    wire(%{c | s: other}, method(req, "CANCEL"))
    assert {:error, :timeout} = :gen_udp.recv(other, 0, 80)
    assert :ok = Sipper.decline(i, :declined)
    packet(c, 603)
  end

  for {kind, status} <- [offerless: 488, require: 420, body: 415, route: 403, expired: 487] do
    @tag refusal: {kind, status}
    test "refuse #{kind} before dispatch", %{refusal: {kind, status}} = c do
      m = invite(c)

      req =
        case kind do
          :offerless -> Message.set_body(m, "")
          :require -> Message.add(m, "Require", "100rel")
          :body -> Message.set_body(m, "x", "text/plain")
          :route -> Message.add(m, "Record-Route", "<sip:proxy@127.0.0.1;lr>")
          :expired -> Message.add(m, "Expires", "0")
        end

      wire(c, req)
      packet(c, 100)
      packet(c, status)
      refute_received {:sipper_incoming, _, _}
    end
  end

  @tag :default
  test "a connected invitation fills the entry limit without blocking teardown", c do
    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: [{@ip, c.p}], entry_limit: 1)
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}, 300

    wire(c, invite(c, "other"))
    packet(c, 100)
    packet(c, 503)
    refute_received {:sipper_incoming, _, _}

    wire(c, dialog_request(c, final, "BYE"))
    packet(c, 200)
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}
  end

  @tag :default
  test "128 retained entries fill the default listener", c do
    assert {:ok, _} = Sipper.listen(c.ua, self(), peers: [{@ip, c.p}])
    fill_default_capacity(c)
    wire(c, invite(c, "next"))
    packet(c, 100)
    packet(c, 503)
    refute_received {:sipper_incoming, _, _}
  end

  @tag :default
  test "a larger listener admits entry 129 and still bounds pending decisions", c do
    assert {:ok, _} = Sipper.listen(c.ua, self(), {@ip, c.p}, entry_limit: 1000, pending_limit: 1)
    fill_default_capacity(c)
    admission(c, invite(c, "next"))
    wire(c, invite(c, "pending"))
    packet(c, 100)
    packet(c, 503)
    refute_received {:sipper_incoming, _, _}
  end

  # Populate the admission table without running hundreds of simultaneous SIP timers.
  @spec fill_default_capacity(map()) :: map()
  defp fill_default_capacity(c) do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}, 300

    :sys.replace_state(c.ep, fn st ->
      entries = st.routing.trunk.entries
      [entry] = Map.values(entries)
      full = Enum.reduce(2..128, entries, fn _, acc -> Map.put(acc, make_ref(), entry) end)
      put_in(st.routing.trunk.entries, full)
    end)
  end

  @tag :default
  test "only the administrator may install a live dispatcher with bounded options", c do
    peer = {@ip, c.p}

    assert {:error, %Error{kind: :not_owner}} =
             Task.await(Task.async(fn -> Sipper.listen(c.ua, self(), peer) end))

    for options <- [
          [entry_limit: 0],
          [entry_limit: 1025],
          [entry_limit: 1.0],
          [entry_limit: 1, entry_limit: 2],
          [pending_limit: 0],
          [decision_timeout: 30_001],
          [unknown: true],
          [pending_limit: 1, pending_limit: 2]
        ] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.listen(c.ua, self(), peer, options)
    end

    assert {:ok, _} = Sipper.listen(c.ua, self(), peer, entry_limit: 1024)
    assert {:error, %Error{kind: :busy}} = Sipper.listen(c.ua, self(), peer)
  end

  @tag :default
  test "dispatcher loss refuses pending and future invitations", c do
    parent = self()

    dispatcher =
      spawn(fn ->
        receive do
          msg -> send(parent, msg)
        end
      end)

    assert {:ok, _} = Sipper.listen(c.ua, dispatcher, {@ip, c.p})
    admission(c, invite(c))
    packet(c, 480)
    wire(c, invite(c, "later"))
    packet(c, 100)
    packet(c, 503)
  end

  test "a second branch for the same attempt is merged, never dispatched twice", c do
    req = invite(c)
    admission(c, req)
    wire(c, Message.put(req, "Via", Message.get(invite(c, "new"), "Via")))
    packet(c, 100)
    packet(c, 482)
    refute_received {:sipper_incoming, _, _}
  end

  test "a tagged CANCEL from an unapproved source cannot cancel a fresh invitation", c do
    req = invite(c)
    i = admission(c, req)
    {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])

    wire(
      %{c | s: other},
      Message.put(method(req, "CANCEL"), "To", "<sip:600@127.0.0.1>;tag=foreign")
    )

    assert {:error, :timeout} = :gen_udp.recv(other, 0, 80)
    assert :ok = Sipper.decline(i, :busy)
    packet(c, 486)
  end

  @tag limit: 150
  test "queued decisions cannot overtake the absolute cutoff", c do
    i = admission(c, invite(c))
    :sys.suspend(c.ep)

    try do
      req = :gen_server.send_request(c.ep, {:invitation, i, :busy})
      Process.sleep(180)
      :sys.resume(c.ep)

      assert {:reply, {:error, %Error{kind: :expired_exchange}}} =
               :gen_server.receive_response(req, 500)

      packet(c, 480)
    after
      :sys.resume(c.ep)
    end
  end

  test "full table reserves CANCEL and replay for admitted invitations", c do
    req = invite(c)
    i = admission(c, req)

    fill_table(c)
    cancel = method(req, "CANCEL")
    wire(c, cancel)
    ok = packet(c, 200)
    final = packet(c, 487)
    assert_receive {:sipper_invitation, ^i, {:ended, :cancelled, :final_sent}}
    wire(c, cancel)
    assert ^ok = packet(c, 200)
    wire(c, req)
    assert ^final = packet(c, 487)
  end

  test "equivalent identities cancel without relying on raw formatting", c do
    req = invite(c)
    i = admission(c, req)
    cancel = method(req, "CANCEL")
    wire(c, Message.put(cancel, "From", "<sip:caller@example.test>;tag=different"))
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 50)

    wire(
      c,
      cancel
      |> Message.put("From", "Alice <sip:caller@EXAMPLE.test>; tag=caller")
      |> Message.put("To", "sip:600@127.0.0.1")
    )

    packet(c, 200)
    packet(c, 487)
    assert_receive {:sipper_invitation, ^i, {:ended, :cancelled, :final_sent}}
  end

  for separator <- ["protocol", "port"] do
    @tag separator: separator
    test "Via whitespace around #{separator} separators preserves CANCEL identity", c do
      req = invite(c)
      via = Message.get(req, "Via")

      spaced =
        case c.separator do
          "protocol" -> String.replace(via, "SIP/2.0/UDP", "SIP / 2.0 / UDP")
          "port" -> String.replace(via, ":", " : ")
        end

      admission(c, Message.put(req, "Via", spaced))
      wire(c, method(req, "CANCEL"))
      packet(c, 200)
      packet(c, 487)
    end
  end

  test "explicit malformed Via port never defaults to 5060", c do
    req = invite(c)
    via = Message.get(req, "Via")

    for port <- ["bad", "", "0", "65536"] do
      wire(c, Message.put(req, "Via", String.replace(via, ":#{c.p}", ":" <> port)))
      assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 40)
    end
  end

  test "invalid CANCEL envelopes cannot consume the branch", c do
    req = invite(c)
    i = admission(c, req)
    cancel = method(req, "CANCEL")

    for bad <- [
          Message.put(cancel, "CSeq", "1 INVITE"),
          Message.add(cancel, "To", "<sip:other@example.test>"),
          Message.put(cancel, "CSeq", "2 CANCEL"),
          Message.put(cancel, "Call-ID", "elsewhere")
        ] do
      wire(c, bad)
      assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 45)
    end

    assert :ok = Sipper.ring(i)
    packet(c, 180)
    wire(c, cancel)
    packet(c, 200)
    packet(c, 487)
  end

  test "only one direct Via and one branch identify the invitation", c do
    req = invite(c)
    via = Message.get(req, "Via")

    for bad <- [
          Message.put(req, "Via", via <> ";Branch=z9hG4bKsecond"),
          Message.add(req, "Via", via),
          Message.put(req, "Via", via <> ", " <> via)
        ] do
      wire(c, bad)
      assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 45)
    end

    admission(c, Message.put(req, "Via", String.replace(via, " ", "\t")))
  end

  test "415 advertises supported encoding", c do
    wire(c, Message.add(invite(c), "Content-Encoding", "gzip"))
    packet(c, 100)
    assert Message.get(packet(c, 415), "Accept-Encoding") == "identity"
  end

  test "unsupported optional content leaves an offerless request", c do
    wire(c, Message.add(invite(c), "Content-Disposition", "render;handling=optional"))
    packet(c, 100)
    packet(c, 488)
  end

  test "Contact transport token is case insensitive", c do
    admission(c, Message.put(invite(c), "Contact", "<sip:caller@127.0.0.1:#{c.p};TRANSPORT=UDP>"))
  end

  @tag :default
  test "listen rejects non-local account identifiers", c do
    remote = :erlang.binary_to_term(<<131, 88, 100, 0, 9, "a@testing", 1::32, 0::32, 0::32>>)
    assert {:error, %Error{kind: :invalid_option}} = Sipper.listen(remote, self(), {@ip, c.p})
  end

  test "an assigned owner is required to send a nonempty answer", c do
    i = admission(c, invite(c))
    assert {:error, %Error{kind: :not_owner}} = Sipper.accept(i, "answer")

    assert {:error, %Error{kind: :not_owner}} =
             Task.await(Task.async(fn -> Sipper.assign(i, self()) end))

    assert :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    assert {:error, %Error{kind: :stale_handle}} = Sipper.assign(i, self())
    assert {:error, %Error{kind: :invalid_option}} = Sipper.accept(i, "")
    wire(c, method(invite(c), "CANCEL"))
    packet(c, 200)
    packet(c, 487)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.accept(i, "late")
  end

  test "accepted retains one decision, exact answer and local tag until the matching ACK", c do
    {i, final} = accept(c)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.decline(i, :busy)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.accept(i, "late")
    wire(c, invite(c))
    wire(c, method(invite(c), "CANCEL"))
    assert Message.cseq(packet(c, 200)) == {1, "CANCEL"}
    ack = dialog_request(c, final, "ACK")
    wire(c, Message.put(ack, "CSeq", "2 ACK"))
    wire(c, Message.put(ack, "To", "<sip:600@127.0.0.1>;tag=foreign"))
    {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    wire(%{c | s: other}, ack)
    assert ^final = packet(c, 200, 2_000)
    refute_received {:sipper_invitation, ^i, :connected}
    wire(c, ack)
    assert_receive {:sipper_invitation, ^i, :connected}, 500
    wire(c, ack)
    wire(c, invite(c))
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 120)
    refute_received {:sipper_invitation, ^i, :connected}
    refute_received {:sipper_incoming, _, _}
    bye = dialog_request(c, final, "BYE")
    wire(c, bye)
    ok = packet(c, 200)
    assert_receive {:sipper_invitation, ^i, {:ending, :remote}}
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}
    wire(c, bye)
    assert ^ok = packet(c, 200)
    refute_received {:sipper_invitation, ^i, {:ended, _, _}}
  end

  test "local end before ACK defers BYE and suppresses connected", c do
    {i, final} = accept(c)
    assert :ok = Sipper.hangup(i)
    assert :ok = Sipper.hangup(i)
    assert_receive {:sipper_invitation, ^i, {:ending, :local}}
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
    wire(c, dialog_request(c, final, "ACK"))
    confirm_bye(c, final)
    assert_receive {:sipper_invitation, ^i, {:ended, :local, :bye_confirmed}}, 500
    refute_received {:sipper_invitation, ^i, :connected}
    refute_received {:sipper_invitation, ^i, {:ending, _}}
  end

  @tag fast: true
  test "missing ACK retransmits before cleanup at 64 T1", c do
    {i, final} = accept(c)
    assert ^final = packet(c, 200)
    assert_receive {:sipper_invitation, ^i, {:ending, :ack_timeout}}, 2000
    confirm_bye(c, final)
    assert_receive {:sipper_invitation, ^i, {:ended, :ack_timeout, :bye_confirmed}}, 500
    refute_received {:sipper_invitation, ^i, :connected}
  end

  test "the post-ACK action preserves prior termination intent" do
    assert Trunk.after_ack(false, true) == :connect
    assert Trunk.after_ack(false, false) == :bye
    assert Trunk.after_ack(true, true) == :bye
  end

  test "a dead assigned owner cannot be replaced before acceptance", c do
    i = admission(c, invite(c))

    owner =
      spawn(fn ->
        receive do
          {:sipper_invitation, ^i, :assigned} -> :ok
        end
      end)

    assert :ok = Sipper.assign(i, owner)
    packet(c, 480)
    assert {:error, %Error{kind: :stale_handle}} = Sipper.assign(i, self())
  end

  test "assigned owner loss after 200 waits for ACK before BYE", c do
    i = admission(c, invite(c))

    owner =
      spawn(fn ->
        receive do
          {:sipper_invitation, ^i, :assigned} -> :ok = Sipper.accept(i, "answer")
        end
      end)

    assert :ok = Sipper.assign(i, owner)
    final = packet(c, 200)
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
    wire(c, dialog_request(c, final, "ACK"))
    confirm_bye(c, final)
  end

  test "an expired drain reports the unsettled invitation reference", c do
    {i, _} = accept(c)
    ref = Sipper.correlation(i)
    assert {:error, %Error{kind: :drain_incomplete, incomplete: refs}} = Sipper.close(c.ua, 100)
    assert ref in refs
    assert_receive {:sipper_invitation, ^i, {:ending, :closing}}
    assert_receive {:sipper_invitation, ^i, {:ended, :closing, :unconfirmed}}
  end

  test "closing refuses pending work and reports a terminal event before DOWN", c do
    i = admission(c, invite(c))
    monitor = Sipper.monitor(i)
    assert :ok = Sipper.close(c.ua, 1000)
    packet(c, 480)
    assert_receive {:sipper_invitation, ^i, {:ended, :closing, :final_sent}}
    assert_receive {:DOWN, ^monitor, :process, _, _}
    assert {:error, %Error{kind: :stale_handle}} = Sipper.ring(i)
  end

  test "a confirmed owner drains with BYE and the dispatcher cannot retake it", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    peer = Task.async(fn -> confirm_bye(c, final) end)
    assert :ok = Sipper.close(c.ua, 1500)
    assert :ok = Task.await(peer)
    assert_receive {:sipper_invitation, ^i, {:ended, :closing, :bye_confirmed}}
    refute_received {:sipper_invitation, ^i, {:ended, _, _}}
  end

  @spec fill_table(map()) :: map()
  defp fill_table(c) do
    :sys.replace_state(c.ep, fn st ->
      [record] = Map.values(st.servers)
      %{st | servers: Enum.reduce(1..511, st.servers, &Map.put(&2, &1, record))}
    end)
  end

  test "an admitted dialog retains ACK and BYE at transaction capacity", c do
    {i, final} = accept(c)
    fill_table(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}, 300
    wire(c, dialog_request(c, final, "BYE"))
    packet(c, 200)
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}
  end

  test "a queued answer loses to the account drain fence", c do
    i = admission(c, invite(c))
    assert :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    :sys.suspend(c.ep)

    try do
      answer = :gen_server.send_request(c.ep, {:invitation, i, {:accept, "late"}})
      drain = :gen_server.send_request(c.ua, {:close, System.monotonic_time(:millisecond) + 1000})
      assert :sys.get_state(c.ua).closing
      :sys.resume(c.ep)

      assert {:reply, {:error, %Error{kind: :closing}}} =
               :gen_server.receive_response(answer, 500)

      packet(c, 480)
      assert {:reply, :ok} = :gen_server.receive_response(drain, 1000)
    after
      if Process.alive?(c.ep), do: :sys.resume(c.ep)
    end
  end

  test "an account restart never inherits the invitation or listener", c do
    {i, _} = accept(c)
    monitor = Sipper.monitor(i)
    Process.unlink(c.ua)
    Process.exit(c.ua, :kill)
    assert_receive {:DOWN, ^monitor, :process, _, :killed}, 500
    assert {:error, %Error{kind: :stale_handle}} = Sipper.hangup(i)
    {:ok, replacement} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
    port = Sipper.Endpoint.local_port(:sys.get_state(replacement).endpoint)
    c = %{c | port: port}
    wire(c, invite(c))
    packet(c, 100)
    packet(c, 405)
    refute_received {:sipper_invitation, ^i, {:ended, _, _}}
  end

  @tag fast: true
  test "BYE timeout cannot be confirmed by an unrelated reply", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    assert :ok = Sipper.hangup(i)
    assert_receive {:sipper_invitation, ^i, {:ending, :local}}
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(c.s, 0, 500)
    assert %Message{method: "BYE"} = bye = Message.parse!(raw)
    ok = Message.response(bye, 200, "OK")
    {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    wire(%{c | s: other}, ok)
    wire(c, Message.put(ok, "Call-ID", "wrong"))
    wire(c, Message.put(ok, "To", "<sip:caller@example.test>;tag=wrong"))
    assert_receive {:sipper_invitation, ^i, {:ended, :local, :unconfirmed}}, 2500
    refute_received {:sipper_invitation, ^i, {:ended, _, _}}
  end

  test "oversize answer and stale BYE do not consume authority", c do
    i = admission(c, invite(c))
    :ok = Sipper.assign(i, self())
    assert {:error, %Error{kind: :limit}} = Sipper.accept(i, String.duplicate("x", 1301))
    :ok = Sipper.accept(i, "small")
    final = packet(c, 200)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    bye = dialog_request(c, final, "BYE")
    wire(c, Message.put(bye, "CSeq", "0 BYE"))
    packet(c, 500)
    wire(c, Message.put(bye, "Via", Message.get(invite(c, "new-bye"), "Via")))
    packet(c, 200)
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}
  end

  test "ACK queued before a drain cannot connect after the fence", c do
    {i, final} = accept(c)
    socket = :sys.get_state(c.ep).socket
    :sys.suspend(c.ep)

    try do
      send(
        c.ep,
        {:udp, socket, @ip, c.p,
         IO.iodata_to_binary(Message.encode(dialog_request(c, final, "ACK")))}
      )

      drain = :gen_server.send_request(c.ua, {:close, System.monotonic_time(:millisecond) + 1000})
      assert :sys.get_state(c.ua).closing
      :sys.resume(c.ep)
      confirm_bye(c, final)
      assert {:reply, :ok} = :gen_server.receive_response(drain, 1000)
      refute_received {:sipper_invitation, ^i, :connected}
    after
      if Process.alive?(c.ep), do: :sys.resume(c.ep)
    end
  end

  test "BYE at 180 retires the early dialog", c do
    i = admission(c, invite(c))
    :ok = Sipper.ring(i)
    final = packet(c, 180)
    :ok = Sipper.assign(i, self())
    wire(c, dialog_request(c, final, "BYE"))
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    status = Message.parse!(bytes).status
    decision = Sipper.accept(i, "late answer")
    assert status == 200
    packet(c, 487)
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :final_sent}}
    assert {:error, %Error{kind: :stale_handle}} = decision
  end

  test "unsupported required BYE extensions are rejected, without ending", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    wire(c, Message.put(dialog_request(c, final, "BYE"), "Require", "x-mandatory"))
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    status = Message.parse!(bytes).status

    ended =
      receive do
        {:sipper_invitation, ^i, {:ended, _, _} = result} -> result
      after
        100 -> nil
      end

    assert status == 420
    assert Message.get(Message.parse!(bytes), "Unsupported") == "x-mandatory"
    assert ended == nil
  end

  test "in-dialog OPTIONS updates remote sequence", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    wire(c, Message.put(dialog_request(c, final, "OPTIONS"), "CSeq", "3 OPTIONS"))
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    options_status = Message.parse!(bytes).status
    wire(c, dialog_request(c, final, "BYE"))
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    bye_status = Message.parse!(bytes).status
    assert {options_status, bye_status} == {200, 500}
  end

  test "remote BYE crossing local BYE tracks outstanding response", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    :ok = Sipper.hangup(i)
    assert_receive {:sipper_invitation, ^i, {:ending, :local}}
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    local_bye = Message.parse!(bytes)
    wire(c, dialog_request(c, final, "BYE"))
    packet(c, 200)

    # Wait for the retransmission itself before checking for premature termination.
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 2_000)
    refute_received {:sipper_invitation, ^i, {:ended, _, _}}
    assert Message.parse!(bytes) == local_bye
    wire(c, Message.response(local_bye, 200, "OK"))
    assert_receive {:sipper_invitation, ^i, {:ended, :local, :bye_confirmed}}, 200
  end

  test "drain waits for local BYE even if a remote BYE crosses it", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    req = :gen_server.send_request(c.ua, {:close, System.monotonic_time(:millisecond) + 360})
    assert_receive {:sipper_invitation, ^i, {:ending, :closing}}, 500
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    assert %{method: "BYE"} = Message.parse!(bytes)
    wire(c, dialog_request(c, final, "BYE"))
    packet(c, 200)
    # The account sends the unconfirmed terminal before replying to close.
    assert {:reply, {:error, %Error{kind: :drain_incomplete}}} =
             :gen_server.receive_response(req, 1_360)

    assert_received {:sipper_invitation, ^i, {:ended, _, _} = terminal}
    assert terminal == {:ended, :closing, :unconfirmed}
  end

  test "a successful BYE reply cannot lose to a later remote BYE", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "ACK"))
    assert_receive {:sipper_invitation, ^i, :connected}
    :ok = Sipper.hangup(i)
    assert_receive {:sipper_invitation, ^i, {:ending, :local}}
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(c.s, 0, 500)
    bye = Message.parse!(bytes)
    socket = :sys.get_state(c.ep).socket
    :sys.suspend(c.ep)

    for m <- [Message.response(bye, 200, "OK"), dialog_request(c, final, "BYE")] do
      send(c.ep, {:udp, socket, @ip, c.p, IO.iodata_to_binary(Message.encode(m))})
    end

    :sys.resume(c.ep)
    assert_receive {:sipper_invitation, ^i, {:ended, _, _} = terminal}
    assert terminal == {:ended, :local, :bye_confirmed}
  end

  test "remote BYE before ACK does not terminate the 2xx retransmission obligation", c do
    {i, final} = accept(c)
    wire(c, dialog_request(c, final, "BYE"))
    packet(c, 200)
    assert_receive {:sipper_invitation, ^i, {:ending, :remote}}
    assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}
    assert {:error, %Error{kind: :stale_handle}} = Sipper.hangup(i)
    # The first retransmission is due after T1. Allow it the existing drain window.
    drain_ms = 1_500

    close =
      :gen_server.send_request(c.ua, {:close, System.monotonic_time(:millisecond) + drain_ms})

    assert ^final = packet(c, 200, drain_ms)
    wire(c, dialog_request(c, final, "ACK"))
    assert {:reply, :ok} = :gen_server.receive_response(close, 1000)
    refute_received {:sipper_invitation, ^i, _}
  end

  for method <- ["BYE", "OPTIONS"], handling <- ["required", "default", "optional"] do
    @tag method: method, handling: handling
    test "#{method} with unsupported #{handling} content", c do
      {i, final} = accept(c)
      wire(c, dialog_request(c, final, "ACK"))
      assert_receive {:sipper_invitation, ^i, :connected}

      request =
        dialog_request(c, final, c.method)
        |> Message.put("CSeq", "3 #{c.method}")
        |> Message.set_body("body", "application/x-test-unknown")
        |> Message.put(
          "Content-Disposition",
          if(c.handling == "default", do: "render", else: "render;handling=#{c.handling}")
        )

      wire(c, request)

      if c.handling != "optional" do
        response = packet(c, 415)
        assert Message.get(response, "Accept") == ""
        assert Message.get(response, "Accept-Encoding") == "identity"
        wire(c, request)
        assert ^response = packet(c, 415)
        refute_received {:sipper_invitation, ^i, {:ending, _}}

        wire(
          c,
          dialog_request(c, final, "BYE")
          |> Message.put("Via", Message.get(invite(c, "retry"), "Via"))
        )

        packet(c, 200)
        assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}
      else
        packet(c, 200)
      end
    end
  end

  @spec accept(map()) :: {Sipper.Invitation.t(), Message.t()}
  defp accept(c) do
    i = admission(c, invite(c))
    assert :ok = Sipper.assign(i, self())
    assert_receive {:sipper_invitation, ^i, :assigned}
    answer = <<0, 254, 1>>
    assert :ok = Sipper.accept(i, answer)
    assert_receive {:sipper_invitation, ^i, :accepted}
    final = packet(c, 200)
    assert final.body == answer
    assert Message.get(final, "Content-Type") == "application/sdp"
    assert Message.get(final, "Contact") =~ ":#{c.port}>"
    {i, final}
  end

  @spec dialog_request(map(), Message.t(), binary()) :: Message.t()
  defp dialog_request(c, final, m) do
    req = method(invite(c), m)

    %{req | request_uri: Sipper.Dialog.remote_target(final)}
    |> Message.put("Via", Message.get(invite(c, m), "Via"))
    |> Message.put("To", Message.get(final, "To"))
    |> Message.put("CSeq", if(m == "ACK", do: "1 ACK", else: "2 BYE"))
  end

  @spec confirm_bye(map(), Message.t()) :: :ok
  defp confirm_bye(c, final) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(c.s, 0, 750)

    case Message.parse!(raw) do
      ^final ->
        confirm_bye(c, final)

      %{method: "BYE"} = bye ->
        assert Message.from_tag(bye) == Message.to_tag(final)
        assert Message.to_tag(bye) == "caller"
        assert bye.request_uri == "sip:caller@127.0.0.1:#{c.p}"
        wire(c, Message.response(bye, 200, "OK"))
    end
  end

  @tag :default
  test "a blocked listener installation cannot hold the account past drain", c do
    :sys.suspend(c.ep)
    down = Sipper.monitor(c.ua)

    try do
      _install = :gen_server.send_request(c.ua, {:listen, self(), {@ip, c.p}, []})
      close = :gen_server.send_request(c.ua, {:close, System.monotonic_time(:millisecond) + 100})

      assert {:reply, {:error, %Error{kind: :drain_incomplete}}} =
               :gen_server.receive_response(close, 600)

      assert_receive {:DOWN, ^down, :process, _, :normal}, 500
    after
      if Process.alive?(c.ep), do: :sys.resume(c.ep)
    end
  end

  @spec admission(map(), Message.t()) :: Sipper.Invitation.t()
  defp admission(c, req) do
    wire(c, req)
    packet(c, 100)
    assert_receive {:sipper_incoming, i, meta}, 500
    assert meta.peer == {@ip, c.p}
    assert meta.target == req.request_uri
    assert meta.transport == :udp
    assert meta.verified_identity == nil
    assert meta.reported_from == Message.get(req, "From")
    assert meta.offer == {"application/sdp", req.body}
    assert meta.deadline > System.monotonic_time(:millisecond)
    assert meta.attempt == Sipper.correlation(i)
    i
  end

  @spec invite(map(), binary()) :: Message.t()
  defp invite(c, id \\ "case") do
    Message.request("INVITE", "sip:600@127.0.0.1:#{c.port}")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{c.p};branch=z9hG4bK#{id};rport")
    |> Message.add("From", "<sip:caller@example.test>;tag=caller")
    |> Message.add("To", "<sip:600@127.0.0.1>")
    |> Message.add("Call-ID", id)
    |> Message.add("Max-Forwards", "70")
    |> Message.add("CSeq", "1 INVITE")
    |> Message.add("Contact", "<sip:caller@127.0.0.1:#{c.p}>")
    |> Message.set_body(<<0, 255, 1>>, "application/sdp")
  end

  @spec method(Message.t(), binary()) :: Message.t()
  defp method(req, m),
    do: %{req | method: m} |> Message.put("CSeq", "1 #{m}") |> Message.set_body("")

  @spec wire(map(), Message.t()) :: :ok
  defp wire(c, m), do: :gen_udp.send(c.s, @ip, c.port, Message.encode(m))
  @spec packet(map(), integer()) :: Message.t()
  @spec packet(map(), integer(), timeout()) :: Message.t()
  defp packet(c, status, timeout \\ 750) do
    port = c.port
    assert {:ok, {@ip, ^port, raw}} = :gen_udp.recv(c.s, 0, timeout)
    assert %Message{status: ^status} = Message.parse!(raw)
  end
end
