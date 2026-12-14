defmodule Sipper.Protocol.OptionsRoutesTest do
  use ExUnit.Case, async: false

  alias Sipper.{Account, Error, Message, Probe}
  alias Sipper.Discovery.DNS
  alias Sipper.Test.DNS, as: Zone
  alias Sipper.TestLoopbackPeer, as: Peer

  @ip {127, 0, 0, 1}
  @account [aor: "sip:600@voice.example.test", routing: :rfc3263]

  test "a large numeric request can use TCP unless explicitly pinned to UDP" do
    {listener, port} = listener()
    {:ok, ua} = Sipper.start_link(account: @account, observer: self())
    target = "sip:600@127.0.0.1:#{port};pad=" <> String.duplicate("a", 600)
    assert {:ok, probe} = Sipper.options(ua, target)
    correlation = Probe.correlation(probe)
    assert_receive {:route, ^correlation, :udp, 1}
    assert_receive {:route, ^correlation, :tcp, 2}
    {socket, request} = accept_options(listener)
    assert request.request_uri == target
    assert Message.get(request, "Via") =~ "SIP/2.0/TCP"
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(request, 200, "OK")))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}

    for suffix <- [";transport=udp", ";%74ransport=udp", ";transport=%75dp"] do
      assert {:ok, pinned} = Sipper.options(ua, target <> suffix)
      assert_receive {:sipper_options, ^pinned, {:error, %Error{kind: :limit}}}
      refute_receive {:route, _, :tcp, _}, 50
    end

    assert :ok = Sipper.close(ua)
  end

  test "a large request uses the TCP SRV port without sending UDP" do
    udp = Peer.start(fn _req -> nil end)
    {listener, port} = listener()
    {:ok, ua} = start_account(udp.port, port, [])
    uri = "sip:600@voice.example.test;pad=" <> String.duplicate("a", 600)
    assert {:ok, probe} = Sipper.options(ua, uri)
    correlation = Probe.correlation(probe)
    assert_receive {:route, ^correlation, :udp, 1}, 1_000
    assert_receive {:route, ^correlation, :tcp, 2}, 1_000
    {socket, request} = accept_options(listener)
    assert request.request_uri == uri
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(request, 200, "OK")))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}
    assert Enum.empty?(Peer.requests(udp))
    assert :ok = Sipper.close(ua)
  end

  test "an oversized signed request advances unsigned to the TCP service" do
    udp = Peer.start(&challenge/1)
    {listener, port} = listener()
    {:ok, ua} = start_account(udp.port, port, credentials: [credential()])
    uri = "sip:600@voice.example.test;pad=" <> String.duplicate("a", 390)
    assert {:ok, probe} = Sipper.options(ua, uri)
    correlation = Probe.correlation(probe)
    assert_receive {:route, ^correlation, :udp, 1}, 1_000
    assert_receive {:route, ^correlation, :tcp, 2}, 1_000
    {socket, request} = accept_options(listener)
    assert is_nil(Message.get(request, "Authorization"))
    assert Message.call_id(request) == Message.call_id(hd(Peer.requests(udp)))
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(request, 200, "OK")))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}
    assert length(Peer.requests(udp)) == 1
    assert :ok = Sipper.close(ua)
  end

  test "a second challenge on TCP advances the UDP nonce count without leaking the previous response" do
    udp =
      Peer.start(fn request ->
        if Message.get(request, "Authorization"),
          do: Message.response(request, 503, "Busy"),
          else: challenge(request)
      end)

    {listener, port} = listener()
    {:ok, ua} = start_account(udp.port, port, credentials: [credential()])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    {socket, request} = accept_options(listener)
    assert Message.cseq(request) == {2, "OPTIONS"}
    assert is_nil(Message.get(request, "Authorization"))
    assert :ok = :gen_tcp.send(socket, Message.encode(challenge(request)))
    signed = read_options(socket, "")
    assert Message.cseq(signed) == {3, "OPTIONS"}
    advanced = String.contains?(Message.get(signed, "Authorization") || "", "nc=00000002")
    assert advanced
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(signed, 200, "OK")))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}
    assert :ok = Sipper.close(ua)
  end

  test "a stale nonce rotation retains the earlier high-water mark on failover" do
    udp =
      Peer.start(fn request ->
        case Message.cseq(request) do
          {1, _} ->
            challenge(request)

          {2, _} ->
            Message.response(request, 401, "Unauthorized", [
              {"WWW-Authenticate",
               ~s(Digest realm="lab", nonce="rotated", qop="auth", stale=true)}
            ])

          _ ->
            Message.response(request, 503, "Busy")
        end
      end)

    {listener, port} = listener()
    {:ok, ua} = start_account(udp.port, port, credentials: [credential()])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    {socket, request} = accept_options(listener)
    assert Message.cseq(request) == {3, "OPTIONS"}
    assert :ok = :gen_tcp.send(socket, Message.encode(challenge(request)))
    signed = read_options(socket, "")
    advanced = String.contains?(Message.get(signed, "Authorization") || "", "nc=00000002")
    assert advanced
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(signed, 200, "OK")))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}
    assert :ok = Sipper.close(ua)
  end

  test "three authenticated UDP retries leave no fourth retry after TCP failover" do
    udp =
      Peer.start(fn request ->
        case Message.cseq(request) do
          {4, _} ->
            Message.response(request, 503, "Busy")

          {1, _} ->
            challenge(request)

          _ ->
            Message.response(request, 401, "Unauthorized", [
              {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth", stale=true)}
            ])
        end
      end)

    {listener, port} = listener()
    {:ok, ua} = start_account(udp.port, port, credentials: [credential()])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    {socket, request} = accept_options(listener)
    assert Message.cseq(request) == {4, "OPTIONS"}
    assert is_nil(Message.get(request, "Authorization"))
    assert :ok = :gen_tcp.send(socket, Message.encode(challenge(request)))

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_exhausted, stage: :authenticate, status: 401}}},
                   500

    extra_write = match?({:ok, _}, :gen_tcp.recv(socket, 0, 100))
    refute extra_write
    assert :ok = Sipper.close(ua)
  end

  test "independent UDP and TCP probes cannot allocate the same nonce count" do
    owner = self()

    udp =
      Peer.start(fn request ->
        if Message.get(request, "Authorization") do
          send(owner, {:udp_nc, nonce_count(request)})
          Message.response(request, 200, "OK")
        else
          send(owner, {:waiting, self()})

          receive do
            :challenge -> challenge(request)
          after
            2_000 -> nil
          end
        end
      end)

    {listener, port} = listener()
    {:ok, ua} = start_account(udp.port, port, credentials: [credential()])
    assert {:ok, first} = Sipper.options(ua, "sip:600@voice.example.test;transport=udp")
    assert_receive {:waiting, peer}, 1_000
    assert {:ok, second} = Sipper.options(ua, "sip:600@voice.example.test;transport=tcp")
    {socket, request} = accept_options(listener)
    send(peer, :challenge)
    assert :ok = :gen_tcp.send(socket, Message.encode(challenge(request)))
    signed = read_options(socket, "")
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(signed, 200, "OK")))
    assert_receive {:udp_nc, udp_count}, 1_000
    tcp_count = nonce_count(signed)
    assert Enum.sort([udp_count, tcp_count]) == ["00000001", "00000002"]
    assert_receive {:sipper_options, ^first, {:ok, 200}}, 1_000
    assert_receive {:sipper_options, ^second, {:ok, 200}}, 1_000
    assert {:ok, third} = Sipper.options(ua, "sip:600@voice.example.test;transport=udp")
    assert_receive {:waiting, ^peer}, 1_000
    send(peer, :challenge)
    assert_receive {:udp_nc, "00000003"}, 1_000
    assert_receive {:sipper_options, ^third, {:ok, 200}}, 1_000
    assert :ok = Sipper.close(ua)
  end

  test "two services with the same realm and nonce keep independent counts" do
    owner = self()

    peer =
      Peer.start(fn request ->
        if Message.get(request, "Authorization") do
          send(owner, {:count, nonce_count(request)})
          Message.response(request, 200, "OK")
        else
          challenge(request)
        end
      end)

    first = credential()
    second = %{first | service: "sip:voice.example.test:5060", username: "601"}

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:600@voice.example.test",
          next_hop: {peer.ip, peer.port},
          profile: :loopback_lab,
          credentials: [first, second]
        ]
      )

    for suffix <- ["", ":5060"] do
      assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test" <> suffix)
      assert_receive {:count, "00000001"}, 500
      assert_receive {:sipper_options, ^probe, {:ok, 200}}
    end

    assert :ok = Sipper.close(ua)
  end

  test "a holder cannot be queried by other processes for a managed password" do
    {:ok, ua} = Sipper.start_link(account: @account ++ [credentials: [credential()]])
    holder = :sys.get_state(ua).holder
    denied = Sipper.CredentialHolder.credentials(holder) == {:error, :auth_unavailable}
    assert denied
    assert :ok = Sipper.close(ua)
  end

  test "a queued signature cannot consume the next probe count after the signing wait expires" do
    {listener, port} = listener()
    {:ok, ua} = start_account(5060, port, credentials: [credential()])
    target = "sip:600@voice.example.test;transport=tcp"
    assert {:ok, first} = Sipper.options(ua, target)
    {socket, request} = accept_options(listener)
    holder = :sys.get_state(ua).holder
    :ok = :sys.suspend(holder)

    try do
      assert :ok = :gen_tcp.send(socket, Message.encode(challenge(request)))
      assert_receive {:sipper_options, ^first, {:error, %Error{kind: :auth_unavailable}}}, 2_000
    after
      :ok = :sys.resume(holder)
    end

    assert {:ok, second} = Sipper.options(ua, target)
    unsigned = read_options(socket, "")
    assert :ok = :gen_tcp.send(socket, Message.encode(challenge(unsigned)))
    signed = read_options(socket, "")
    count = nonce_count(signed)
    assert count == "00000001"
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(signed, 200, "OK")))
    assert_receive {:sipper_options, ^second, {:ok, 200}}
    assert :ok = Sipper.close(ua)
  end

  test "a holder lost between OPTIONS and challenge cannot leave an endpoint able to sign" do
    {listener, port} = listener()
    {:ok, ua} = start_account(5060, port, credentials: [credential()])
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test;transport=tcp")
    {socket, request} = accept_options(listener)
    holder = :sys.get_state(ua).holder
    ref = Process.monitor(holder)
    Process.exit(holder, :kill)
    assert_receive {:DOWN, ^ref, :process, ^holder, _}
    assert :ok = :gen_tcp.send(socket, Message.encode(challenge(request)))
    signed = match?({:ok, _}, :gen_tcp.recv(socket, 0, 100))
    refute signed

    assert_receive {:sipper_options, ^probe,
                    {:error, %Error{kind: :auth_unavailable, stage: :authenticate}}},
                   1_000

    assert :ok = Sipper.close(ua)
  end

  test "outgoing TCP binds the configured source and uses the advertised sent-by" do
    {listener, port} = listener()
    ip = {127, 0, 0, 2}

    assert {:ok, ua} =
             Sipper.start_link(account: @account, ip: ip, advertised: {"edge.example.test", 5099})

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1:#{port};transport=tcp")
    {socket, request} = accept_options(listener)
    assert {:ok, {^ip, _port}} = :inet.peername(socket)
    assert Message.get(request, "Via") =~ "SIP/2.0/TCP edge.example.test:5099"
    assert :ok = :gen_tcp.send(socket, Message.encode(Message.response(request, 200, "OK")))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}
    assert :ok = Sipper.close(ua)
  end

  @spec nonce_count(Message.t()) :: binary() | nil
  defp nonce_count(request) do
    authorization = Message.get(request, "Authorization")

    case Sipper.Digest.parse_authorization_result(authorization) do
      {:ok, params} -> params["nc"]
      _ -> nil
    end
  end

  @spec credential() :: Sipper.Credential.t()
  defp credential do
    variable = "SIPPER_TEST_ROUTES_#{System.unique_integer([:positive])}"
    System.put_env(variable, "test-secret")
    on_exit(fn -> System.delete_env(variable) end)

    Sipper.Credential.new!(
      scope: :origin,
      realm: "lab",
      username: "600",
      service: "sip:voice.example.test",
      source: {:env, variable}
    )
  end

  @spec challenge(Message.t()) :: Message.t()
  defp challenge(request) do
    Message.response(request, 401, "Unauthorized", [
      {"WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth")}
    ])
  end

  @spec listener() :: {:gen_tcp.socket(), :inet.port_number()}
  defp listener do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(listener)
    {listener, port}
  end

  @spec accept_options(:gen_tcp.socket()) :: {:gen_tcp.socket(), Message.t()}
  defp accept_options(listener) do
    assert {:ok, socket} = :gen_tcp.accept(listener, 1_000)
    {socket, read_options(socket, "")}
  end

  @spec read_options(:gen_tcp.socket(), binary()) :: Message.t()
  defp read_options(socket, data) do
    {:ok, bytes} = :gen_tcp.recv(socket, 0, 1_000)
    data = data <> bytes

    if String.contains?(data, "\r\n\r\n"),
      do: Message.parse!(data, framing: :stream),
      else: read_options(socket, data)
  end

  @spec start_account(:inet.port_number(), :inet.port_number(), keyword()) :: GenServer.on_start()
  defp start_account(udp_port, tcp_port, options) do
    {:ok, zone} =
      Zone.start_link(%{
        {"_sip._udp.voice.example.test", :srv} => [{:srv, 0, 1, udp_port, "edge.example.test"}],
        {"_sip._tcp.voice.example.test", :srv} => [{:srv, 0, 1, tcp_port, "edge.example.test"}],
        {"edge.example.test", :a} => [{:a, @ip}]
      })

    resolver = DNS.resolver(nameservers: [Zone.address(zone)], timeout: 500)

    Account.start_link(
      [account: @account ++ [profile: :loopback_lab] ++ options, observer: self()],
      resolver
    )
  end
end
