defmodule Sipper.Protocol.TrunkTest do
  use ExUnit.Case, async: true
  alias Sipper.{Error, Message, Trunk}
  @ip {127, 0, 0, 1}

  setup tags do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(s)
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1"])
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
  test "only the administrator may install a live dispatcher with bounded options", c do
    peer = {@ip, c.p}

    assert {:error, %Error{kind: :not_owner}} =
             Task.await(Task.async(fn -> Sipper.listen(c.ua, self(), peer) end))

    for options <- [
          [pending_limit: 0],
          [decision_timeout: 30_001],
          [unknown: true],
          [pending_limit: 1, pending_limit: 2]
        ] do
      assert {:error, %Error{kind: :invalid_option}} = Sipper.listen(c.ua, self(), peer, options)
    end

    assert {:ok, _} = Sipper.listen(c.ua, self(), peer)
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

    :sys.replace_state(c.ep, fn st ->
      [record] = Map.values(st.servers)
      %{st | servers: Enum.reduce(1..511, st.servers, &Map.put(&2, &1, record))}
    end)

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
  defp packet(c, status) do
    port = c.port
    assert {:ok, {@ip, ^port, raw}} = :gen_udp.recv(c.s, 0, 750)
    assert %Message{status: ^status} = Message.parse!(raw)
  end
end
