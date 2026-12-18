defmodule Sipper.Protocol.ManagedForkTest do
  use ExUnit.Case, async: false

  alias Sipper.Message

  @ip {127, 0, 0, 1}
  @type peer :: {:gen_udp.socket(), :inet.port_number(), :inet.port_number()}

  setup ctx do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(socket)

    service =
      if ctx[:authenticate] && !ctx[:changed_service], do: "127.0.0.1:#{port}", else: "127.0.0.1"

    service = if ctx[:pinned], do: "voice.example.test", else: service
    account = [aor: "sip:600@127.0.0.1", next_hop: {@ip, port}, t1: 300, t2: 600]

    account =
      if ctx[:authenticate] do
        variable = "SIPPER_TEST_EARLY_RETRY_#{System.unique_integer([:positive])}"
        System.put_env(variable, "fixture")
        on_exit(fn -> System.delete_env(variable) end)

        credential =
          Sipper.Credential.new!(
            scope: if(ctx[:via_proxy], do: :proxy, else: :origin),
            realm: "lab",
            username: "600",
            service: "sip:#{service}",
            source: {:env, variable}
          )

        Keyword.merge(account, profile: :loopback_lab, credentials: [credential])
      else
        account
      end

    account =
      if ctx[:via_proxy],
        do: Keyword.put(account, :outbound_proxy, "sip:#{service}"),
        else: account

    account =
      if ctx[:pinned],
        do: Keyword.merge(account, transport: :udp, dialog_routing: :pinned_proxy),
        else: account

    {:ok, ua} = Sipper.Account.start_link([account: account], fn _, _ -> {:error, :nodata} end)

    {:ok, call} =
      Sipper.call(
        ua,
        "sip:600@#{service}",
        [offer: "local-offer", reliable: ctx[:reliable] || :disabled] ++ (ctx[:extra] || [])
      )

    {:ok, {@ip, source, raw}} = :gen_udp.recv(socket, 0, 1_000)
    invite = Message.parse!(raw, framing: :datagram)
    assert invite.method == "INVITE"
    %{peer: {socket, port, source}, ua: ua, call: call, invite: invite}
  end

  @tag authenticate: true, reliable: :supported, extra: [update: true], hold2: true
  test "an INVITE retry closes pending early inbound decisions", %{peer: {s, port, src}} = ctx do
    prack = send_early(ctx)
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))

    req =
      Message.request("UPDATE", "sip:600@127.0.0.1:#{src}")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{port};branch=z9hG4bKpeer;rport")
      |> Message.add("From", Message.get(prack, "To"))
      |> Message.add("To", Message.get(prack, "From"))
      |> Message.add("Call-ID", Message.call_id(prack))
      |> Message.add("CSeq", "1 UPDATE")
      |> Message.add("Contact", "<#{target(ctx.peer, "a")}>")
      |> Message.add("Max-Forwards", "70")
      |> Message.set_body("peer", "application/sdp")

    send_packet(ctx.peer, req)
    assert_receive {:sipper_call, _, {:offer, "a", x, :update_response, _, _}}, 500

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "a")
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(s, 0, 500)
    assert Message.cseq(Message.parse!(bytes, framing: :datagram)) == {2, "INVITE"}
    assert_receive {:sipper_call, _, {:change, "a", ^x, {:failed, %{status: 487}}}}, 500
    assert {:error, _} = Sipper.answer(ctx.call, x, "stale")
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(s, 0, 500)
    assert Message.parse!(bytes, framing: :datagram).status == 487
    assert Process.alive?(ctx.call.flow)
  end

  for operation <- [:prack, :update, :confirmed, :redirect] do
    @tag authenticate: true, reliable: :supported, extra: [update: true], generation: operation
    test "retired #{operation} cannot affect the replacement INVITE", %{generation: op} = ctx do
      old = start_early_change(ctx, op)

      challenge =
        Message.response(ctx.invite, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
        ])
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

      send_packet(ctx.peer, challenge)
      expect_packet(ctx.peer, "ACK", "a")
      {socket, _, _} = ctx.peer
      assert {:ok, {_, _, bytes}} = :gen_udp.recv(socket, 0, 500)
      retry = Message.parse!(bytes, framing: :datagram)
      assert Message.cseq(retry) == {2, "INVITE"}
      next = %{ctx | invite: retry}

      if op in [:prack, :update] do
        fresh = send_early(next)
        send_packet(ctx.peer, Message.response(fresh, 200, "OK"))
        send_packet(ctx.peer, progress(next, "a", 180))
        assert_receive {:sipper_call, _, {:progress, "a", 180}}, 500
      else
        send_packet(ctx.peer, success(ctx.peer, retry, "a") |> Message.add("Allow", "UPDATE"))
        expect_packet(ctx.peer, "ACK", "a")
        assert_receive {:sipper_call, _, {:connected, "a"}}, 500
      end

      if op == :redirect do
        {:ok, other} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
        {:ok, port} = :inet.port(other)

        send_packet(
          ctx.peer,
          Message.response(old, 200, "OK", [{"Contact", "<sip:wrong@127.0.0.1:#{port}>"}])
        )

        Process.sleep(50)
        :ok = Sipper.hangup(ctx.call)
        assert {:error, :timeout} = :gen_udp.recv(other, 0, 100)
        expect_packet(ctx.peer, "BYE", "a")
      else
        assert {:ok, _} = Sipper.update(ctx.call, "a", offer: "new")
        {update, _} = expect_packet(ctx.peer, "UPDATE", "a")
        assert Message.cseq(update) == {if(op == :confirmed, do: 3, else: 4), "UPDATE"}
        send_packet(ctx.peer, Message.response(old, 481, "Gone"))
      end
    end
  end

  @tag reliable: :supported, extra: [update: true], generation: :cross
  test "a PRACK awaiting success keeps the lock through confirmation", ctx do
    prack = send_early(ctx)
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a") |> Message.add("Allow", "UPDATE"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    assert {:error, %{kind: :busy}} = Sipper.update(ctx.call, "a", offer: "new")
    assert {:error, %{kind: :busy}} = Sipper.reoffer(ctx.call, "new")
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
  end

  @spec start_early_change(map(), atom()) :: Message.t()
  defp start_early_change(ctx, :prack), do: send_early(ctx)

  defp start_early_change(ctx, _) do
    prack = send_early(ctx)
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    send_packet(ctx.peer, progress(ctx, "a", 180))
    assert_receive {:sipper_call, _, {:progress, "a", 180}}, 500
    assert {:ok, _} = Sipper.update(ctx.call, "a", offer: :none)
    {update, _} = expect_packet(ctx.peer, "UPDATE", "a")
    update
  end

  @spec send_early(map()) :: Message.t()
  defp send_early(ctx) do
    send_packet(
      ctx.peer,
      reliable(ctx, "a", "1")
      |> Message.add("Allow", "UPDATE")
      |> Message.set_body("answer-a", "application/sdp")
    )

    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    prack
  end

  # Sanitized Telnyx UDP answer, 2026-12-18. RFC 3261 §§12.1.2 and 13.2.2.4.
  @tag authenticate: true, via_proxy: true, pinned: true
  test "a signed ACK and BYE stay on the pinned UDP proxy behind a double route", ctx do
    {_, port, _} = ctx.peer

    challenge =
      Message.response(ctx.invite, 407, "Challenge", [
        {"Proxy-Authenticate", ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "auth")
    {retry, _} = expect_packet(ctx.peer, "INVITE", nil)
    assert Message.get(retry, "Proxy-Authorization")
    tag = Message.from_tag(retry)
    first = "<sip:127.0.0.1:#{port};r2=on;lr;ftag=#{tag}>"
    second = "<sip:192.0.2.1;r2=on;lr;ftag=#{tag}>"
    {:ok, sink} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, other} = :inet.port(sink)
    target = "sip:callee@127.0.0.1:#{other};transport=udp"

    answer =
      success(ctx.peer, retry, "winner")
      |> Message.put("Contact", "<#{target}>")
      |> Message.add("Record-Route", second)
      |> Message.add("Record-Route", first)

    send_packet(ctx.peer, answer)
    {ack, _} = expect_packet(ctx.peer, "ACK", "winner")
    assert ack.request_uri == target
    assert Message.get_all(ack, "Route") == [first, second]
    assert Message.get(ack, "Proxy-Authorization") == Message.get(retry, "Proxy-Authorization")
    refute Message.get(ack, "Authorization")
    assert_receive {:sipper_call, _, {:connected, "winner"}}
    assert :ok = Sipper.hangup(ctx.call)
    {bye, _} = expect_packet(ctx.peer, "BYE", "winner")
    assert bye.request_uri == target
    assert Message.get_all(bye, "Route") == [first, second]
    send_packet(ctx.peer, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}, 750
    assert_quiet({sink, other, port})
    :gen_udp.close(sink)
  end

  for leg <- ["selected", "private"], changed <- [:route, :target] do
    @tag :signed_ack
    @tag authenticate: true, via_proxy: changed == :route, changed: changed, leg: leg
    test "a signed #{leg} ACK stays inside the approved #{changed}", ctx do
      {:ok, edge} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
      {:ok, port} = :inet.port(edge)
      {_, original, source} = ctx.peer

      {status, header, auth} =
        if ctx.changed == :route,
          do: {407, "Proxy-Authenticate", "Proxy-Authorization"},
          else: {401, "WWW-Authenticate", "Authorization"}

      challenge =
        Message.response(ctx.invite, status, "Challenge", [
          {header, ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
        ])
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

      send_packet(ctx.peer, challenge)
      expect_packet(ctx.peer, "ACK", "auth")
      {retry, _} = expect_packet(ctx.peer, "INVITE", nil)
      assert Message.get(retry, auth)

      if ctx.leg == "private" do
        send_packet(ctx.peer, success(ctx.peer, retry, "winner"))
        {ack, _} = expect_packet(ctx.peer, "ACK", "winner")
        assert Message.get(ack, auth) == Message.get(retry, auth)
        assert_receive {:sipper_call, _, {:connected, "winner"}}
      end

      response =
        case ctx.changed do
          :route ->
            success(ctx.peer, retry, ctx.leg)
            |> Message.add("Record-Route", "<sip:127.0.0.1:#{port};lr>")

          :target ->
            success({edge, port, source}, retry, ctx.leg)
            |> Message.add("Record-Route", "<sip:127.0.0.1:#{original};lr>")
        end

      for _ <- 1..2, do: send_packet(ctx.peer, response)
      assert_quiet({edge, port, source})
      assert_quiet(ctx.peer)
      refute_received {:sipper_call, _, {:connected, _}}

      if ctx.leg == "selected",
        do: assert_receive({:sipper_call, _, {:ended, _, {:unconfirmed, _}}}, 500)
    end
  end

  for leg <- ["selected", "private"] do
    @tag :route_transport
    @tag authenticate: true, via_proxy: true, cleanup_leg: leg
    test "#{leg} dialog with a TCP Route cannot transmit through the UDP endpoint", ctx do
      {_, port, _} = ctx.peer

      if ctx.cleanup_leg == "private" do
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, "winner"))
        expect_packet(ctx.peer, "ACK", "winner")
        assert_receive {:sipper_call, _, {:connected, "winner"}}
      end

      response =
        success(ctx.peer, ctx.invite, ctx.cleanup_leg)
        |> Message.add("Record-Route", "<sip:127.0.0.1:#{port};transport=tcp;lr>")

      send_packet(ctx.peer, response)
      assert_quiet(ctx.peer)
      refute_received {:sipper_call, _, {:connected, _}}
    end
  end

  for leg <- ["selected", "private"] do
    @tag :cleanup_scope
    @tag authenticate: true, via_proxy: true, cleanup_leg: leg
    test "#{leg} BYE cannot use a proxy account on a different Route", ctx do
      {:ok, edge} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
      {:ok, port} = :inet.port(edge)
      {_, _, source} = ctx.peer
      peer = {edge, port, source}
      leg = ctx.cleanup_leg

      if leg == "private" do
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, "winner"))
        expect_packet(ctx.peer, "ACK", "winner")
        assert_receive {:sipper_call, _, {:connected, "winner"}}
      end

      response =
        success(ctx.peer, ctx.invite, leg)
        |> Message.add("Record-Route", "<sip:127.0.0.1:#{port};lr>")

      send_packet(ctx.peer, response)
      expect_packet(peer, "ACK", leg)

      if leg == "selected" do
        assert_receive {:sipper_call, _, {:connected, ^leg}}
        :ok = Sipper.hangup(ctx.call)
      end

      {bye, _} = expect_packet(peer, "BYE", leg)

      send_packet(
        peer,
        Message.response(bye, 407, "Proxy Authentication Required", [
          {"Proxy-Authenticate",
           ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
        ])
      )

      assert_quiet(peer)

      if leg == "selected" do
        assert_receive {:sipper_call, _,
                        {:ended, :local, {:failed, %{kind: :auth_scope, status: 407}}}},
                       500
      else
        refute_received {:sipper_call, _, {:ended, _, _}}
      end

      :gen_udp.close(edge)
    end
  end

  for mode <- [:expired, :closed] do
    @tag :retry_commit
    @tag authenticate: true, extra: [ring_timeout: 400], mode: mode
    test "an undecided 180 fences retry when #{mode}", ctx do
      endpoint = :sys.get_state(ctx.ua).endpoint
      socket = :sys.get_state(endpoint).socket
      :sys.suspend(ctx.call.flow)

      try do
        send_packet(ctx.peer, progress(ctx, "ring", 180))
        if ctx.mode == :expired, do: Process.sleep(480)

        challenge =
          Message.response(ctx.invite, 401, "Unauthorized", [
            {"WWW-Authenticate",
             ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
          ])
          |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

        send_packet(ctx.peer, challenge)
        expect_packet(ctx.peer, "ACK", "auth")
        if ctx.mode == :closed, do: :gen_udp.close(socket)
        assert_quiet(ctx.peer)
      after
        :sys.resume(ctx.call.flow)
      end

      case ctx.mode do
        :closed ->
          assert_receive {:sipper_call, _,
                          {:ended, {:failed, %{kind: :transport}}, :final_acked}},
                         500

        :expired ->
          assert_receive {:sipper_call, _, {:ended, :ring_timeout, :final_acked}}, 500
      end

      assert_quiet(ctx.peer)
    end
  end

  @tag :retry_commit
  @tag authenticate: true
  test "a failed challenge ACK cannot arm Timer A", ctx do
    endpoint = :sys.get_state(ctx.ua).endpoint
    socket = :sys.get_state(endpoint).socket
    {_, port, _} = ctx.peer

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    :sys.suspend(endpoint)

    try do
      send(endpoint, {:udp, socket, @ip, port, IO.iodata_to_binary(Message.encode(challenge))})
      :gen_udp.close(socket)
    after
      :sys.resume(endpoint)
    end

    refute Enum.any?(:sys.get_state(endpoint).transactions, fn {_, record} ->
             Message.cseq(record.request) == {2, "INVITE"}
           end)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :transport}},
                     {:unconfirmed, %{kind: :ack_failed, stage: :ack}}}},
                   500

    state = :sys.get_state(endpoint)
    assert state.transactions == %{}
    assert state.by_ref == %{}
  end

  @tag :retry_commit
  @tag authenticate: true, extra: [auth: :none]
  test "a failed disabled-auth challenge ACK cannot arm Timer A", ctx do
    endpoint = :sys.get_state(ctx.ua).endpoint
    socket = :sys.get_state(endpoint).socket
    {_, port, _} = ctx.peer

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    :sys.suspend(endpoint)

    try do
      send(endpoint, {:udp, socket, @ip, port, IO.iodata_to_binary(Message.encode(challenge))})
      :gen_udp.close(socket)
    after
      :sys.resume(endpoint)
    end

    refute Enum.any?(:sys.get_state(endpoint).transactions, fn {_, record} ->
             Message.cseq(record.request) == {2, "INVITE"}
           end)

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :transport}},
                     {:unconfirmed, %{kind: :ack_failed, stage: :ack}}}},
                   500

    state = :sys.get_state(endpoint)
    assert state.transactions == %{}
    assert state.by_ref == %{}
  end

  @tag :retry_commit
  @tag authenticate: true, reliable: :supported, extra: [ring_timeout: 350]
  test "only admitted ringing shortens the challenge retry window", ctx do
    send_packet(ctx.peer, reliable(ctx, "a", "1"))
    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    send_packet(ctx.peer, %{reliable(ctx, "a", "3") | status: 180})
    assert_quiet(ctx.peer)
    Process.sleep(320)
    refute :sys.get_state(ctx.call.flow).deadlines.ring_started?

    for {n, status} <- [{"2", 183}, {"3", 180}] do
      send_packet(ctx.peer, %{reliable(ctx, "a", n) | status: status})
      {next, _} = expect_packet(ctx.peer, "PRACK", "a")
      send_packet(ctx.peer, Message.response(next, 200, "OK"))
    end

    assert :sys.get_state(ctx.call.flow).deadlines.ring_started?

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "auth")
    {retry, _} = expect_packet(ctx.peer, "INVITE", nil)
    assert Message.cseq(retry) == {2, "INVITE"}
  end

  @tag :peer_policy
  @tag authenticate: true
  test "only the selected UDP peer may deliver a challenge", ctx do
    {_, _, source} = ctx.peer
    {:ok, alternate} = :gen_udp.open(0, [:binary, active: false, ip: @ip])

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", algorithm=SHA-256, qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    :ok = :gen_udp.send(alternate, @ip, source, Message.encode(challenge))
    assert_quiet(ctx.peer)
    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "auth")
    {retry, _} = expect_packet(ctx.peer, "INVITE", nil)
    assert Message.get(retry, "Authorization") =~ "algorithm=SHA-256"
    :gen_udp.close(alternate)
  end

  @tag :challenge_policy
  @tag authenticate: true
  test "an unconfigured proxy challenge reports the scope", ctx do
    challenge =
      Message.response(ctx.invite, 407, "Proxy Authentication Required", [
        {"Proxy-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "auth")

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :auth_scope, stage: :authenticate, status: 407}},
                     :final_acked}},
                   500

    assert_quiet(ctx.peer)
  end

  @tag :challenge_policy
  @tag authenticate: true, extra: [ring_timeout: 200]
  test "a delayed holder cannot retry beyond the ringing deadline", ctx do
    holder = :sys.get_state(ctx.ua).holder
    :ok = :sys.suspend(holder)

    try do
      progress =
        Message.response(ctx.invite, 180, "Ringing")
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=early")

      send_packet(ctx.peer, progress)
      assert_receive {:sipper_call, _, {:progress, "early", 180}}, 500

      challenge =
        Message.response(ctx.invite, 401, "Unauthorized", [
          {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
        ])
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

      send_packet(ctx.peer, challenge)
      Process.sleep(300)
    after
      :ok = :sys.resume(holder)
    end

    expect_packet(ctx.peer, "ACK", "auth")
    assert_quiet(ctx.peer)
    assert_receive {:sipper_call, _, {:ended, :ring_timeout, _}}, 500
  end

  @tag :holder
  @tag authenticate: true, extra: [auth: :none]
  test "auth none keeps the holder out of the call", ctx do
    endpoint = :sys.get_state(:sys.get_state(ctx.ua).endpoint)
    record = endpoint.transactions[{Message.top_via_branch(ctx.invite), "INVITE"}]
    refute record.auth
  end

  @tag :holder
  @tag authenticate: true, changed_service: true
  test "a Contact with a different service port grants no BYE authority", ctx do
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
    :ok = Sipper.hangup(ctx.call)
    {bye, _} = expect_packet(ctx.peer, "BYE", "a")

    send_packet(
      ctx.peer,
      Message.response(bye, 401, "Unauthorized")
      |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))
    )

    assert_receive {:sipper_call, _, {:ended, :local, {:failed, %{status: 401}}}}, 500
    assert_quiet(ctx.peer)
  end

  @tag :authenticate
  @tag :holder
  test "the call and endpoint retain only credential descriptors", ctx do
    account = :sys.get_state(ctx.ua)
    flow = :sys.get_state(ctx.call.flow)
    endpoint = :sys.get_state(account.endpoint)
    tx = endpoint.transactions[{Message.top_via_branch(ctx.invite), "INVITE"}]
    assert is_pid(account.holder)
    assert tx.auth.holder == account.holder
    assert flow.opts[:credential_holder] == account.holder
    assert Enum.all?(flow.opts[:credentials], &is_struct(&1, Sipper.Credential))
    assert Enum.all?(tx.auth.credentials, &is_struct(&1, Sipper.Credential))
  end

  @tag :authenticate
  @tag :holder
  test "a lost holder ends a challenged call after the transaction ACK", ctx do
    holder = :sys.get_state(ctx.ua).holder
    ref = Process.monitor(holder)
    Process.exit(holder, :kill)
    assert_receive {:DOWN, ^ref, :process, ^holder, _}

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "auth")

    assert_receive {:sipper_call, _,
                    {:ended, {:failed, %{kind: :auth_unavailable, stage: :authenticate}}, _}},
                   500

    assert_quiet(ctx.peer)
  end

  test "legal tag whitespace on a retransmission replays the original ACK", ctx do
    final = success(ctx.peer, ctx.invite, "a")
    send_packet(ctx.peer, final)
    {_, bytes} = expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}

    send_packet(
      ctx.peer,
      Message.put_first(final, "To", Message.get(ctx.invite, "To") <> ";tag = a")
    )

    assert {_, ^bytes} = expect_packet(ctx.peer, "ACK", "a")
    assert_quiet(ctx.peer)
  end

  @tag reliable: :supported
  test "conflicting To parameters cannot stage an answer", ctx do
    send_packet(
      ctx.peer,
      reliable(ctx, "a", "1")
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a;TAG=b")
      |> Message.set_body("foreign", "application/sdp")
    )

    assert_quiet(ctx.peer)
    refute_received {:sipper_call, _, _}
  end

  @tag reliable: :supported
  test "a reliable answer changes the target but preserves the ringing route set", ctx do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    proxy = {s, port, elem(ctx.peer, 2)}
    route = "<sip:127.0.0.1:#{port};lr>"
    send_packet(ctx.peer, progress(ctx, "a", 180) |> Message.add("Record-Route", route))

    send_packet(
      ctx.peer,
      reliable(ctx, "a", "1") |> Message.put_first("Contact", "<#{target(ctx.peer, "other")}>")
    )

    {req, _} = expect_packet(proxy, "PRACK", "a")
    assert req.request_uri == target(ctx.peer, "other")
    assert Message.get(req, "Route") == route
    assert_quiet(ctx.peer)
  end

  for {header, value} <- [
        {"To", "<sip:bad@127.0.0.1>;tag=b"},
        {"Call-ID", "foreign"},
        {"CSeq", "999 BYE"}
      ] do
    @bad_header header
    @bad_value value
    test "a private BYE ignores foreign #{header} before processing refusal", ctx do
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a") |> Message.set_body(""))
      expect_packet(ctx.peer, "ACK", "a")
      {bye, _} = expect_packet(ctx.peer, "BYE", "a")

      send_packet(
        ctx.peer,
        Message.response(bye, 200, "OK") |> Message.put_first(@bad_header, @bad_value)
      )

      send_packet(ctx.peer, Message.response(bye, 403, "Forbidden"))
      assert_quiet(ctx.peer)
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert_receive {:sipper_call, _, {:ended, _, {:failed, %{status: 403}}}}
    end
  end

  for {which, status, disposition} <- [{:private, 200, :confirmed}, {:selected, 481, :gone}] do
    @which which
    @status status
    @disposition disposition
    @tag :authenticate
    test "#{which} BYE remembers Digest retry through cleanup", ctx do
      final = success(ctx.peer, ctx.invite, "a")
      send_packet(ctx.peer, if(@which == :private, do: Message.set_body(final, ""), else: final))
      expect_packet(ctx.peer, "ACK", "a")

      if @which == :selected do
        assert_receive {:sipper_call, _, {:connected, "a"}}
        assert :ok = Sipper.hangup(ctx.call)
      end

      {bye, _} = expect_packet(ctx.peer, "BYE", "a")

      send_packet(
        ctx.peer,
        Message.response(bye, 401, "Unauthorized")
        |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))
      )

      {signed, _} = expect_packet(ctx.peer, "BYE", "a")
      assert Message.get(signed, "Authorization")
      assert elem(Message.cseq(signed), 0) == elem(Message.cseq(bye), 0) + 1
      send_packet(ctx.peer, Message.response(signed, @status, "Final"))
      assert_quiet(ctx.peer)
      if @which == :private, do: Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert_receive {:sipper_call, _, {:ended, _, {:bye, @disposition, :retried}}}
    end
  end

  test "a private BYE still outstanding at Timer M stays unconfirmed", ctx do
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a") |> Message.set_body(""))
    expect_packet(ctx.peer, "ACK", "a")
    {bye, _} = expect_packet(ctx.peer, "BYE", "a")
    :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
    assert_receive {:sipper_call, _, {:ended, _, {:unconfirmed, %{stage: :bye}}}}
    send_packet(ctx.peer, Message.response(bye, 200, "OK"))
    refute_receive {:sipper_call, _, {:ended, _, _}}
  end

  test "a quoted display name and URI tag cannot change dialog identity", ctx do
    final = success(ctx.peer, ctx.invite, "a")
    to = ~s("A > B" <sip:600@127.0.0.1;tag=uri>;tag=a)
    send_packet(ctx.peer, Message.put_first(final, "To", to))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
  end

  for invalid <- ["\va", "a\u00a0", "\u2002a", ~s("a;tag=b"), ~s("a"bad), "a b", "a,b", "a/b"] do
    @invalid invalid
    @tag reliable: :supported
    test "reject non-token tag #{inspect(invalid)} before PRACK", ctx do
      to = Message.get(ctx.invite, "To") <> ";tag=" <> @invalid
      send_packet(ctx.peer, reliable(ctx, "a", "1") |> Message.put_first("To", to))
      assert_quiet(ctx.peer)
      refute_received {:sipper_call, _, _}
    end
  end

  @tag reliable: :supported
  test "a cancelled early dialog retains the first proxy across reliable progress", ctx do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    proxy = {s, port, elem(ctx.peer, 2)}
    route = "<sip:127.0.0.1:#{port};lr>"
    assert :ok = Sipper.hangup(ctx.call)
    assert_receive {:sipper_call, _, {:ending, :local}}
    send_packet(ctx.peer, progress(ctx, "a", 180) |> Message.add("Record-Route", route))
    {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
    send_packet(ctx.peer, Message.response(cancel, 200, "OK"))
    send_packet(ctx.peer, reliable(ctx, "a", "1"))
    {prack, _} = expect_packet(proxy, "PRACK", "a")
    assert Message.get(prack, "Route") == route
    refute_received {:sipper_call, _, {:progress, _, _}}
  end

  for challenged <- ["a", "b"] do
    @challenged challenged
    @tag :authenticate
    test "no winner retains the Digest retry on leg #{challenged}", ctx do
      for leg <- ["a", "b"] do
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, leg) |> Message.set_body(""))
        expect_packet(ctx.peer, "ACK", leg)
        {bye, _} = expect_packet(ctx.peer, "BYE", leg)

        final =
          if leg == @challenged do
            send_packet(
              ctx.peer,
              Message.response(bye, 401, "Unauthorized")
              |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))
            )

            {signed, _} = expect_packet(ctx.peer, "BYE", leg)
            assert Message.get(signed, "Authorization")
            signed
          else
            bye
          end

        send_packet(ctx.peer, Message.response(final, 200, "OK"))
      end

      assert_quiet(ctx.peer)
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert_receive {:sipper_call, _, {:ended, _, {:bye, :confirmed, :retried}}}
    end
  end

  test "only SIP separator whitespace may surround a tag", ctx do
    for bad <- ["tag\v=a", "tag=\va", "tag=a\u00a0"] do
      final =
        success(ctx.peer, ctx.invite, "a")
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";" <> bad)

      send_packet(ctx.peer, final)
      assert_quiet(ctx.peer)
    end

    send_packet(
      ctx.peer,
      success(ctx.peer, ctx.invite, "a")
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";TaG \t= \ta")
    )

    expect_packet(ctx.peer, "ACK", "a")
  end

  test "an unknown reliability policy is rejected at admission", ctx do
    assert {:error, %{kind: :invalid_option, stage: :admit}} =
             Sipper.call(ctx.ua, "sip:600@127.0.0.1", offer: "other", reliable: :sometimes)

    assert_quiet(ctx.peer)
  end

  for {status, header, policy} <- [{420, "Unsupported", :required}, {421, "Require", :disabled}] do
    @status status
    @header header
    @tag reliable: policy
    test "#{status} identifies the extension failure and never changes policy", ctx do
      final =
        Message.response(ctx.invite, @status, "Extension")
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")
        |> Message.add(@header, "timer, 100Rel")

      send_packet(ctx.peer, final)
      expect_packet(ctx.peer, "ACK", "a")

      assert_receive {:sipper_call, _,
                      {:ended, {:failed, %{kind: :reliable_required, status: @status}},
                       :final_acked}}

      assert_quiet(ctx.peer)
    end
  end

  @tag reliable: :required
  test "required 100rel permits a direct success after 100 Trying", ctx do
    assert "100rel" in Message.get_all(ctx.invite, "Require")
    assert "100rel" in Message.get_all(ctx.invite, "Supported")

    send_packet(
      ctx.peer,
      Message.response(ctx.invite, 100, "Trying") |> Message.add("Require", "100rel")
    )

    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
  end

  for policy <- [:disabled, :required] do
    @policy policy
    @tag reliable: policy
    test "#{policy} refuses incompatible provisional reliability", ctx do
      msg = if @policy == :required, do: progress(ctx, "a", 180), else: reliable(ctx, "a", "1")
      send_packet(ctx.peer, msg)
      assert_receive {:sipper_call, _, {:ending, {:failed, %{kind: :reliable_required}}}}, 500

      if @policy == :disabled do
        {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
        assert Message.get(prack, "RAck") == "1 1 INVITE"
        send_packet(ctx.peer, Message.response(prack, 200, "OK"))
      end

      {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
      send_packet(ctx.peer, Message.response(cancel, 200, "OK"))

      send_packet(
        ctx.peer,
        Message.response(ctx.invite, 487, "Terminated")
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")
      )

      expect_packet(ctx.peer, "ACK", "a")

      assert_receive {:sipper_call, _,
                      {:ended, {:failed, %{kind: :reliable_required}}, :cancelled}}
    end
  end

  for status <- [183, 200], space <- ["\v", "\u00a0", "\r\n \u2002"] do
    @status status
    @space space
    @tag reliable: :supported
    test "#{status} refuses #{inspect(space)} before tag separator", ctx do
      msg =
        if @status == 183, do: reliable(ctx, "a", "1"), else: success(ctx.peer, ctx.invite, "a")

      send_packet(
        ctx.peer,
        Message.put_first(msg, "To", "<sip:600@127.0.0.1>" <> @space <> ";tag=a")
      )

      assert_quiet(ctx.peer)
      refute_received {:sipper_call, _, _}
    end
  end

  test "folded whitespace before and after the tag separator is legal", ctx do
    msg = success(ctx.peer, ctx.invite, "a")
    send_packet(ctx.peer, Message.put_first(msg, "To", "<sip:600@127.0.0.1>\r\n \t;\r\n tag=a"))
    expect_packet(ctx.peer, "ACK", "a")
  end

  for space <- ["\v", "\u00a0", "\r\n \u2002"] do
    @space space
    @tag reliable: :supported
    test "non-SIP separator #{inspect(space)} cannot enable reliable progress", ctx do
      msg =
        reliable(ctx, "a", "1") |> Message.put_first("Require", "timer," <> @space <> "100rel")

      send_packet(ctx.peer, msg)
      assert_quiet(ctx.peer)
      send_packet(ctx.peer, Message.put_first(msg, "Require", "timer,\r\n \t100REL"))
      expect_packet(ctx.peer, "PRACK", "a")
      assert Enum.any?(:sys.get_state(ctx.call.flow).pending, fn {_, op} -> op.kind == :prack end)
    end
  end

  for {status, header} <- [{420, "Unsupported"}, {421, "Require"}] do
    @status status
    @header header
    test "malformed option spacing preserves generic #{@status} failure", ctx do
      send_packet(
        ctx.peer,
        Message.response(ctx.invite, @status, "Extension")
        |> Message.add(@header, "timer,\v100rel")
      )

      assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :sip_final}}, :final_acked}}
    end
  end

  for {last, expected} <- [{1, :sequence_gap}, {2, :sequence_gap}, {3, :setup_timeout}] do
    @last last
    @expected expected
    @tag reliable: :supported
    test "RSeq gap through 3 with in-order receipt through #{last} at setup expiry", ctx do
      steps = [{1, true}, {3, false}] ++ Enum.take([{2, true}, {3, true}], @last - 1)

      for {n, in_order} <- steps do
        send_packet(ctx.peer, reliable(ctx, "a", Integer.to_string(n)))

        if in_order do
          {req, _} = expect_packet(ctx.peer, "PRACK", "a")
          assert Message.get(req, "RAck") == "#{n} 1 INVITE"
          send_packet(ctx.peer, Message.response(req, 200, "OK"))
        else
          assert_quiet(ctx.peer)
        end
      end

      send(ctx.call.flow, {:call_deadline, :setup})
      {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
      send_packet(ctx.peer, Message.response(cancel, 200, "OK"))

      send_packet(
        ctx.peer,
        Message.response(ctx.invite, 487, "Terminated")
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")
      )

      expect_packet(ctx.peer, "ACK", "a")
      assert_receive {:sipper_call, _, {:ended, cause, :cancelled}}

      if @expected == :sequence_gap,
        do: assert(match?({:failed, %{kind: :sequence_gap, stage: :prack}}, cause)),
        else: assert(cause == :setup_timeout)
    end
  end

  @tag reliable: :supported
  test "discarded reliable ringing cannot arm the ring timer", ctx do
    :sys.replace_state(ctx.call.flow, &put_in(&1.deadlines.ring_timeout, 500))
    send_packet(ctx.peer, reliable(ctx, "a", "1"))
    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))

    for seq <- ["1", "3", "4294967296"] do
      send_packet(ctx.peer, %{reliable(ctx, "a", seq) | status: 180})
      assert_quiet(ctx.peer)
      refute :sys.get_state(ctx.call.flow).deadlines.ring_started?
    end

    send_packet(ctx.peer, reliable(ctx, "a", "2"))
    {next, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(next, 200, "OK"))
    before = System.monotonic_time(:millisecond)
    send_packet(ctx.peer, %{reliable(ctx, "a", "3") | status: 180})
    expect_packet(ctx.peer, "PRACK", "a")
    assert {deadline, :ring_timeout} = :sys.get_state(ctx.call.flow).deadlines.limit
    assert deadline >= before + 500
  end

  for cause <- [:setup_timeout, :ring_timeout] do
    @cause cause
    @tag reliable: :supported
    test "an accepted 200 queued across #{@cause} preserves the gap failure", ctx do
      send_packet(ctx.peer, reliable(ctx, "a", "1"))
      {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
      send_packet(ctx.peer, Message.response(prack, 200, "OK"))
      send_packet(ctx.peer, reliable(ctx, "a", "3"))
      assert_quiet(ctx.peer)

      :sys.replace_state(
        ctx.call.flow,
        &put_in(&1.deadlines.limit, {System.monotonic_time(:millisecond) + 100, @cause})
      )

      :sys.suspend(ctx.call.flow)

      try do
        send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
        expect_packet(ctx.peer, "ACK", "a")
        Process.sleep(150)
      after
        :sys.resume(ctx.call.flow)
      end

      accept_bye(ctx.peer, "a")

      assert_receive {:sipper_call, _,
                      {:ended, {:failed, %{kind: :sequence_gap}}, {:bye, :confirmed, _}}}
    end
  end

  @spec reliable(map(), binary(), binary()) :: Message.t()
  defp reliable(ctx, tag, seq) do
    progress(ctx, tag, 183) |> Message.add("Require", "100rel") |> Message.add("RSeq", seq)
  end

  for {header, value} <- [
        {"From", "<sip:wrong@127.0.0.1>;tag=foreign"},
        {"Call-ID", "foreign"},
        {"CSeq", "99 INVITE"}
      ] do
    @header header
    @value value
    @tag reliable: :supported
    test "ignore a foreign reliable answer with mismatched #{header}", ctx do
      send_packet(
        ctx.peer,
        reliable(ctx, "a", "1")
        |> Message.put_first(@header, @value)
        |> Message.set_body("foreign", "application/sdp")
      )

      assert_quiet(ctx.peer)
      refute_received {:sipper_call, _, _}
      send_packet(ctx.peer, reliable(ctx, "a", "1"))
      expect_packet(ctx.peer, "PRACK", "a")
      assert Enum.any?(:sys.get_state(ctx.call.flow).pending, fn {_, op} -> op.kind == :prack end)
    end
  end

  @tag reliable: :supported
  @tag :authenticate
  test "each retry starts a new early exchange with independent RSeq", ctx do
    send_packet(ctx.peer, reliable(ctx, "a", "1") |> Message.set_body("old", "application/sdp"))
    {old, _} = expect_packet(ctx.peer, "PRACK", "a")
    assert_receive {:sipper_call, _, {:answer, "a", x, :reliable, {_, "old"}}}

    challenge =
      Message.response(ctx.invite, 401, "Unauthorized", [
        {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
      ])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=auth")

    send_packet(ctx.peer, challenge)
    expect_packet(ctx.peer, "ACK", "auth")
    {retry, _} = expect_packet(ctx.peer, "INVITE", nil)
    assert Message.get(retry, "Authorization")
    send_packet(ctx.peer, Message.response(old, 481, "Gone"))

    send_packet(
      ctx.peer,
      reliable(%{ctx | invite: retry}, "a", "1") |> Message.set_body("new", "application/sdp")
    )

    {fresh, _} = expect_packet(ctx.peer, "PRACK", "a")
    assert Message.get(fresh, "RAck") == "1 2 INVITE"
    assert_receive {:sipper_call, _, {:answer, "a", y, :reliable, {_, "new"}}}
    refute x == y
  end

  @tag reliable: :supported
  test "RSeq may cross the 31-bit initial bound", ctx do
    for value <- ["2147483647", "2147483648"] do
      send_packet(ctx.peer, reliable(ctx, "a", value))
      {req, _} = expect_packet(ctx.peer, "PRACK", "a")
      assert Message.get(req, "RAck") == value <> " 1 INVITE"
      send_packet(ctx.peer, Message.response(req, 200, "OK"))
    end
  end

  @tag reliable: :supported
  test "leading zeros do not change RSeq", ctx do
    send_packet(ctx.peer, reliable(ctx, "a", "00000000001"))
    {req, _} = expect_packet(ctx.peer, "PRACK", "a")
    assert Message.get(req, "RAck") == "1 1 INVITE"
    assert Enum.any?(:sys.get_state(ctx.call.flow).pending, fn {_, op} -> op.kind == :prack end)
  end

  test "preserve valid MIME separator whitespace in delivered answers", ctx do
    mime = "application / sdp;foo=bar"
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a") |> Message.set_body("answer", mime))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:answer, "a", _, :final, {^mime, "answer"}}}
  end

  test "fresh ringing after intervening progress is observable", ctx do
    for status <- [180, 183, 180] do
      send_packet(ctx.peer, progress(ctx, "a", status))
      assert_receive {:sipper_call, _, {:progress, "a", ^status}}
    end
  end

  test "selection releases staged bytes for other forks", ctx do
    send_packet(
      ctx.peer,
      progress(ctx, "b", 183) |> Message.set_body("private", "application/sdp")
    )

    assert_receive {:sipper_call, _, {:answer, "b", _, :preview, _}}
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
    refute get_in(:sys.get_state(ctx.call.flow).early, ["b", :description])
  end

  @tag reliable: :supported
  test "an unusable fork cannot end another answered early dialog", ctx do
    send_packet(
      ctx.peer,
      reliable(ctx, "a", "1") |> Message.set_body("answer", "application/sdp")
    )

    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    assert_receive {:sipper_call, _, {:answer, "a", _, :reliable, _}}

    for leg <- ["b", "a"] do
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, leg) |> Message.set_body(""))
      expect_packet(ctx.peer, "ACK", leg)
      if leg == "b", do: accept_bye(ctx.peer, leg)
    end

    assert_receive {:sipper_call, _, {:connected, "a"}}, 500
    refute_received {:sipper_call, _, {:ending, _}}
  end

  for leg <- ["a", "b"] do
    @prack_leg leg
    @tag reliable: :supported
    test "crossed PRACK failure is scoped to #{leg}", ctx do
      send_packet(ctx.peer, reliable(ctx, @prack_leg, "1"))
      {prack, _} = expect_packet(ctx.peer, "PRACK", @prack_leg)
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
      expect_packet(ctx.peer, "ACK", "a")
      assert_receive {:sipper_call, _, {:connected, "a"}}
      send_packet(ctx.peer, Message.response(prack, 481, "Gone"))

      if @prack_leg == "a" do
        assert_receive {:sipper_call, _, {:ending, {:failed, %{kind: :prack_failed}}}}
        accept_bye(ctx.peer, "a")

        assert_receive {:sipper_call, _,
                        {:ended, {:failed, %{kind: :prack_failed}}, {:bye, :confirmed, _}}}
      else
        refute_receive {:sipper_call, _, {:ending, _}}
        assert :ok = Sipper.hangup(ctx.call)
        accept_bye(ctx.peer, "a")
      end
    end
  end

  @tag reliable: :supported, crossing: true
  test "a final received before an SDP PRACK write cannot select that leg", ctx do
    :sys.suspend(ctx.call.flow)

    try do
      send_packet(
        ctx.peer,
        reliable(ctx, "a", "9") |> Message.set_body("answer-a", "application/sdp")
      )

      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
      expect_packet(ctx.peer, "ACK", "a")
    after
      :sys.resume(ctx.call.flow)
    end

    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    assert Message.get(prack, "RAck") == "9 1 INVITE"
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    {bye, _} = expect_packet(ctx.peer, "BYE", "a")
    assert Message.cseq(bye) == {3, "BYE"}
    send_packet(ctx.peer, Message.response(bye, 200, "OK"))
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b"))
    expect_packet(ctx.peer, "ACK", "b")
    assert_receive {:sipper_call, _, {:connected, "b"}}, 500
    refute_received {:sipper_call, _, {:connected, "a"}}
    :ok = Sipper.hangup(ctx.call)
    accept_bye(ctx.peer, "b")
  end

  @tag reliable: :supported
  test "PRACK progress cannot resolve its transaction", ctx do
    send_packet(ctx.peer, reliable(ctx, "a", "1"))
    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(prack, 100, "Trying"))
    refute_receive {:sipper_call, _, {:ending, _}}
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
  end

  @tag reliable: :supported
  test "a reliable response crossing cancellation still gets PRACK", ctx do
    send_packet(ctx.peer, progress(ctx, "a", 180))
    assert_receive {:sipper_call, _, {:progress, "a", 180}}
    assert :ok = Sipper.hangup(ctx.call)
    assert_receive {:sipper_call, _, {:ending, :local}}
    {cancel, _} = expect_packet(ctx.peer, "CANCEL", nil)
    send_packet(ctx.peer, Message.response(cancel, 200, "OK"))
    send_packet(ctx.peer, reliable(ctx, "a", "1"))
    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    {bye, _} = expect_packet(ctx.peer, "BYE", "a")
    assert Message.cseq(bye) == {3, "BYE"}
    send_packet(ctx.peer, Message.response(bye, 200, "OK"))
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}
    refute_received {:sipper_call, _, _}
  end

  test "a queued valid final promotes its preview after an unanswered sibling", ctx do
    send_packet(
      ctx.peer,
      progress(ctx, "a", 183) |> Message.set_body("answer-a", "application/sdp")
    )

    assert_receive {:sipper_call, _, {:answer, "a", x, :preview, _}}
    :sys.suspend(ctx.call.flow)

    try do
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b") |> Message.set_body(""))
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
      expect_packet(ctx.peer, "ACK", "b")
      expect_packet(ctx.peer, "ACK", "a")
    after
      :sys.resume(ctx.call.flow)
    end

    accept_bye(ctx.peer, "b")
    assert_receive {:sipper_call, _, {:answer_confirmed, "a", ^x, :final}}
    assert_receive {:sipper_call, _, {:connected, "a"}}
    refute_received {:sipper_call, _, {:ending, _}}
  end

  @tag reliable: :supported
  test "a retired fork cannot fail PRACK for a viable sibling", ctx do
    send_packet(
      ctx.peer,
      reliable(ctx, "a", "1") |> Message.set_body("answer", "application/sdp")
    )

    {a, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(a, 200, "OK"))
    send_packet(ctx.peer, reliable(ctx, "b", "1"))
    {b, _} = expect_packet(ctx.peer, "PRACK", "b")
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b") |> Message.set_body(""))
    expect_packet(ctx.peer, "ACK", "b")
    accept_bye(ctx.peer, "b")
    send_packet(ctx.peer, Message.response(b, 481, "Gone"))
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a") |> Message.set_body(""))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
    refute_received {:sipper_call, _, {:ending, _}}
  end

  for status <- [200, 403] do
    @bye_status status
    @tag reliable: :supported
    test "without a winner Timer M preserves BYE #{@bye_status}", ctx do
      send_packet(
        ctx.peer,
        reliable(ctx, "a", "1") |> Message.set_body("answer", "application/sdp")
      )

      {a, _} = expect_packet(ctx.peer, "PRACK", "a")
      send_packet(ctx.peer, Message.response(a, 200, "OK"))
      send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b") |> Message.set_body(""))
      expect_packet(ctx.peer, "ACK", "b")
      {bye, _} = expect_packet(ctx.peer, "BYE", "b")
      send_packet(ctx.peer, Message.response(bye, @bye_status, "Final"))
      assert_quiet(ctx.peer)
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)
      assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :missing_answer}}, cleanup}}

      if @bye_status == 200 do
        assert {:bye, :confirmed, _} = cleanup
      else
        assert {:failed, %{status: 403}} = cleanup
      end
    end
  end

  @tag reliable: :supported
  test "invalid CSeq cannot supply an answer", ctx do
    rel = reliable(ctx, "a", "1") |> Message.set_body("wrong", "application/sdp")

    for bad <- [Message.put_first(rel, "CSeq", "+1 INVITE"), Message.add(rel, "CSeq", "2 INVITE")] do
      send_packet(ctx.peer, bad)
      assert_quiet(ctx.peer)
    end

    refute_received {:sipper_call, _, _}
  end

  @tag reliable: :supported
  test "foreign PRACK finals cannot consume the real result", ctx do
    send_packet(ctx.peer, reliable(ctx, "a", "1"))
    {req, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}

    for {header, value, status} <- [
          {"To", ~s(<sip:a@127.0.0.1>;tag="a"bad), 481},
          {"To", "<sip:a@127.0.0.1>;tag=a;tag=b", 481},
          {"CSeq", "9 PRACK", 481},
          {"From", "<sip:b@127.0.0.1>;tag=foreign", 481},
          {"Call-ID", "foreign", 481},
          {"To", "<sip:b@127.0.0.1>;tag=foreign", 200}
        ] do
      send_packet(
        ctx.peer,
        Message.response(req, status, "Final") |> Message.put_first(header, value)
      )

      refute_receive {:sipper_call, _, {:ending, _}}, 40
    end

    send_packet(ctx.peer, Message.response(req, 481, "Gone"))
    accept_bye(ctx.peer, "a")
    assert_receive {:sipper_call, _, {:ended, {:failed, %{kind: :prack_failed}}, _}}
  end

  @tag reliable: :supported
  test "PRACK follows a loose Record-Route to a different port", ctx do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    proxy = {s, port, elem(ctx.peer, 2)}
    route = "<sip:127.0.0.1:#{port};lr>"
    send_packet(ctx.peer, reliable(ctx, "a", "1") |> Message.add("Record-Route", route))
    {req, _} = expect_packet(proxy, "PRACK", "a")
    assert req.request_uri == target(ctx.peer, "a")
    assert Message.get(req, "Route") == route
    assert_quiet(ctx.peer)
  end

  @tag reliable: :supported
  test "an unsendable PRACK reports its own failure and cancels", ctx do
    send_packet(
      ctx.peer,
      reliable(ctx, "a", "1") |> Message.put_first("Contact", "<sips:a@127.0.0.1:9999>")
    )

    assert_receive {:sipper_call, _, {:ending, {:failed, %{kind: :prack_failed, stage: :prack}}}}
    expect_packet(ctx.peer, "CANCEL", nil)
    assert is_reference(:sys.get_state(ctx.call.flow).cancel_timer)
  end

  test "an unannounced valid fork can still win after an empty final", ctx do
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b") |> Message.set_body(""))
    expect_packet(ctx.peer, "ACK", "b")
    accept_bye(ctx.peer, "b")
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "a"))
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
    refute_received {:sipper_call, _, {:ending, _}}
  end

  test "hangup while another fork may arrive keeps a confirmed private BYE", ctx do
    send_packet(ctx.peer, success(ctx.peer, ctx.invite, "b") |> Message.set_body(""))
    expect_packet(ctx.peer, "ACK", "b")
    accept_bye(ctx.peer, "b")
    assert_quiet(ctx.peer)
    assert :ok = Sipper.hangup(ctx.call)
    assert_receive {:sipper_call, _, {:ended, :local, {:bye, :confirmed, _}}}
  end

  test "an RSeq without Require cannot promote a preview or trigger PRACK", ctx do
    preview =
      progress(ctx, "a", 183)
      |> Message.add("RSeq", "1")
      |> Message.set_body("preview", "application/sdp")

    send_packet(ctx.peer, preview)
    assert_receive {:sipper_call, _, {:answer, "a", _, :preview, _}}, 500
    assert_receive {:sipper_call, _, {:progress, "a", 183}}
    send_packet(ctx.peer, Message.put(preview, "RSeq", "2"))
    refute_receive {:sipper_call, _, {:progress, "a", 183}}
    assert_quiet(ctx.peer)
  end

  @tag reliable: :supported
  test "a reliable copy promotes one preview and permits an empty final", ctx do
    preview =
      progress(ctx, "a", 183) |> Message.set_body("preview", "application/sdp;profile=opaque")

    send_packet(ctx.peer, preview)

    assert_receive {:sipper_call, _,
                    {:answer, "a", x, :preview, {"application/sdp;profile=opaque", "preview"}}}

    rel =
      preview
      |> Message.add("Require", "100rel")
      |> Message.add("RSeq", "8")
      |> Message.set_body("changed", "application/sdp")

    send_packet(ctx.peer, rel)
    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    assert Message.get(prack, "RAck") == "8 1 INVITE"
    assert_receive {:sipper_call, _, {:answer_confirmed, "a", ^x, :reliable}}
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))
    send_packet(ctx.peer, rel)

    final =
      Message.response(ctx.invite, 200, "OK", [{"Contact", "<#{target(ctx.peer, "a")}>"}])
      |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

    send_packet(ctx.peer, final)
    expect_packet(ctx.peer, "ACK", "a")
    assert_receive {:sipper_call, _, {:connected, "a"}}
    refute_received {:sipper_call, _, {:answer, _, _, _, _}}
    refute_received {:sipper_call, _, {:answer_confirmed, _, _, _}}

    assert :sys.get_state(ctx.call.flow).early["a"].description ==
             {"application/sdp;profile=opaque", "preview"}

    assert :ok = Sipper.hangup(ctx.ua, ctx.call)
    {bye, _} = expect_packet(ctx.peer, "BYE", "a")
    assert Message.cseq(bye) == {3, "BYE"}
  end

  @tag reliable: :supported
  test "duplicate and skipped RSeq cannot introduce a new answer", ctx do
    rel = progress(ctx, "a", 183) |> Message.add("Require", "100rel") |> Message.add("RSeq", "8")
    send_packet(ctx.peer, rel)
    {prack, _} = expect_packet(ctx.peer, "PRACK", "a")
    send_packet(ctx.peer, Message.response(prack, 200, "OK"))

    for value <- ["8", "10", "invalid"] do
      send_packet(
        ctx.peer,
        rel |> Message.put_first("RSeq", value) |> Message.set_body("bad", "application/sdp")
      )
    end

    refute_receive {:sipper_call, _, {:answer, _, _, _, _}}, 100
    assert_quiet(ctx.peer)

    send_packet(
      ctx.peer,
      rel |> Message.put_first("RSeq", "9") |> Message.set_body("right", "application/sdp")
    )

    {next, _} = expect_packet(ctx.peer, "PRACK", "a")
    assert Message.get(next, "RAck") == "9 1 INVITE"
    assert Message.cseq(next) == {3, "PRACK"}
    assert_receive {:sipper_call, _, {:answer, "a", _, :reliable, {_, "right"}}}
  end

  test "repeated 180 is one progress event per leg", ctx do
    for tag <- ["a", "a", "b"] do
      send_packet(ctx.peer, progress(ctx, tag, 180))
    end

    assert_receive {:sipper_call, _, {:progress, "a", 180}}
    assert_receive {:sipper_call, _, {:progress, "b", 180}}
    refute_receive {:sipper_call, _, {:progress, _, 180}}
  end

  for copy <- ["answer-a", "changed"] do
    @copy copy
    test "preview promotion preserves the first answer with final #{@copy}", ctx do
      for tag <- ["a", "b"] do
        preview = progress(ctx, tag, 183) |> Message.set_body("answer-" <> tag, "application/sdp")
        send_packet(ctx.peer, preview)
        send_packet(ctx.peer, preview)
      end

      assert_receive {:sipper_call, _, {:progress, "a", 183}}

      assert_receive {:sipper_call, _,
                      {:answer, "a", a, :preview, {"application/sdp", "answer-a"}}}

      assert_receive {:sipper_call, _, {:progress, "b", 183}}
      assert_receive {:sipper_call, _, {:answer, "b", b, :preview, {_, "answer-b"}}}
      refute a == b

      send_packet(
        ctx.peer,
        success(ctx.peer, ctx.invite, "a") |> Message.set_body(@copy, "application/sdp")
      )

      expect_packet(ctx.peer, "ACK", "a")
      assert_receive {:sipper_call, _, {:answer_confirmed, "a", ^a, :final}}
      assert_receive {:sipper_call, _, {:connected, "a"}}
      refute_received {:sipper_call, _, {:answer, _, _, _, _}}
      refute_received {:sipper_call, _, {:progress, _, _}}
      assert :sys.get_state(ctx.call.flow).early["a"].mismatch? == (@copy != "answer-a")
    end
  end

  for kind <- [:render, :untyped, :text] do
    @kind kind
    test "a #{@kind} body is not a session answer", ctx do
      final = success(ctx.peer, ctx.invite, "a")

      final =
        case @kind do
          :render ->
            Message.add(final, "Content-Disposition", "render")

          :untyped ->
            %{
              final
              | headers:
                  Enum.reject(final.headers, fn {name, _} ->
                    String.downcase(name) == "content-type"
                  end)
            }

          :text ->
            Message.put_first(final, "Content-Type", "text/plain")
        end

      send_packet(ctx.peer, final)
      expect_packet(ctx.peer, "ACK", "a")
      accept_bye(ctx.peer, "a")
      refute_received {:sipper_call, _, {:answer, _, _, _, _}}
    end
  end

  for tag <- [nil, "a", "b"] do
    @tag preview_tag: tag
    test "missing final answer never connects with preview #{inspect(tag)}", ctx do
      if ctx.preview_tag do
        send_packet(
          ctx.peer,
          progress(ctx, ctx.preview_tag, 183) |> Message.set_body("preview", "application/sdp")
        )
      end

      final =
        Message.response(ctx.invite, 200, "OK", [{"Contact", "<#{target(ctx.peer, "a")}>"}])
        |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=a")

      send_packet(ctx.peer, final)
      {_, raw} = expect_packet(ctx.peer, "ACK", "a")
      accept_bye(ctx.peer, "a")

      send_packet(ctx.peer, final)
      assert {_, ^raw} = expect_packet(ctx.peer, "ACK", "a")
      assert_quiet(ctx.peer)
      :ok = Sipper.TestInviteTimers.expire_accepted(ctx.ua)

      assert_receive {:sipper_call, _,
                      {:ended, {:failed, %{kind: :missing_answer}}, {:bye, :confirmed, _}}},
                     500

      refute_received {:sipper_call, _, {:connected, _}}
    end
  end

  @spec progress(map(), binary(), 180 | 183) :: Message.t()
  defp progress(ctx, tag, status) do
    Message.response(ctx.invite, status, "Progress", [{"Contact", "<#{target(ctx.peer, tag)}>"}])
    |> Message.put_first("To", Message.get(ctx.invite, "To") <> ";tag=" <> tag)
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
    ack_key = {id, _, _, n} = Sipper.Ack.key(first)
    index = %{{id, n} => %{ack_key => true}}
    assert :sys.get_state(endpoint).routing.ack_keys == index
    timer = :sys.get_state(endpoint).transactions[key].timer_refs.m
    :ok = :sys.suspend(call.flow)

    try do
      send_packet(peer, first)
      assert {_, ^raw} = expect_packet(peer, "ACK", "a")
    after
      :ok = :sys.resume(call.flow)
    end

    assert :sys.get_state(endpoint).transactions[key].timer_refs.m == timer
    assert :sys.get_state(endpoint).routing.ack_keys == index
    assert_quiet(peer)
    send(endpoint, {:timer, key, :m})
    assert :sys.get_state(endpoint).acks == %{}
    assert :sys.get_state(endpoint).routing.ack_keys == %{}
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
