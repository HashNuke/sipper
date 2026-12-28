defmodule Sipper.Protocol.SIPDigestAuthenticationTest do
  use ExUnit.Case, async: true

  alias Sipper.{Client, Digest, Message, TestLoopbackPeer}

  @origin %{username: "origin", password: "origin-secret", realm: "lab", scope: :origin}
  @proxy %{username: "proxy", password: "proxy-secret", realm: "lab", scope: :proxy}

  test "an endpoint cannot use the legacy TLS profile to retry an MD5 challenge on UDP" do
    challenge = challenge("lab", "nonce-1")

    peer =
      TestLoopbackPeer.start(fn req ->
        challenge_response(req, 401, "WWW-Authenticate", challenge)
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin],
        auth_profile: :tls_legacy_digest
      )

    assert {:ok, %{status: 401}} = Client.await(ref, 2000)
    assert [_] = TestLoopbackPeer.requests(peer)
  end

  test "a 401 challenge is answered with an origin credential" do
    challenge = challenge("lab", "nonce-1")

    peer =
      TestLoopbackPeer.start(fn request ->
        if authenticated?(request, challenge, @origin, "Authorization") do
          Message.response(request, 200, "OK", [])
        else
          challenge_response(request, 401, "WWW-Authenticate", challenge)
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin]
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
  end

  test "a 407 challenge uses only proxy-scoped credentials" do
    challenge = challenge("lab", "nonce-proxy")

    peer =
      TestLoopbackPeer.start(fn request ->
        if authenticated?(request, challenge, @proxy, "Proxy-Authorization") do
          Message.response(request, 200, "OK", [])
        else
          challenge_response(request, 407, "Proxy-Authenticate", challenge)
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:proxy@127.0.0.1",
        credentials: [@origin, @proxy]
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
  end

  test "407 then 401 keeps both credential families on the final request" do
    proxy_challenge = challenge("lab", "nonce-p")
    origin_challenge = challenge("lab", "nonce-o")
    {:ok, state} = Agent.start_link(fn -> 0 end)

    peer =
      TestLoopbackPeer.start(fn request ->
        count = Agent.get_and_update(state, fn count -> {count + 1, count + 1} end)

        proxy_ok = authenticated?(request, proxy_challenge, @proxy, "Proxy-Authorization")
        origin_ok = authenticated?(request, origin_challenge, @origin, "Authorization")

        case count do
          1 -> challenge_response(request, 407, "Proxy-Authenticate", proxy_challenge)
          2 -> challenge_response(request, 401, "WWW-Authenticate", origin_challenge)
          _ when proxy_ok and origin_ok -> Message.response(request, 200, "OK", [])
          _ -> Message.response(request, 403, "Forbidden", [])
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin, @proxy]
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)

    requests = TestLoopbackPeer.requests(peer) |> Enum.filter(&(&1.method == "OPTIONS"))
    assert length(requests) == 3
    request = List.last(requests)
    assert Message.get(request, "Authorization") =~ "nc=00000001"
    assert Message.get(request, "Proxy-Authorization") =~ "nc=00000002"
  end

  test "a repeated non-stale 401 stops at the retry budget" do
    challenge = challenge("lab", "nonce-repeat")

    peer =
      TestLoopbackPeer.start(fn request ->
        challenge_response(request, 401, "WWW-Authenticate", challenge)
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin]
      )

    assert {:ok, %{status: 401}} = Client.await(ref, 2_000)

    branches =
      TestLoopbackPeer.requests(peer) |> Enum.map(&Message.top_via_branch/1) |> Enum.uniq()

    assert length(branches) == 2
  end

  test "a stale 401 with a new nonce is retried" do
    first = challenge("lab", "nonce-old")
    second = %{challenge("lab", "nonce-new") | stale: true}
    {:ok, seen} = Agent.start_link(fn -> MapSet.new() end)

    peer =
      TestLoopbackPeer.start(fn request ->
        branch = Message.top_via_branch(request)

        duplicate =
          Agent.get_and_update(seen, &{MapSet.member?(&1, branch), MapSet.put(&1, branch)})

        cond do
          authenticated?(request, second, @origin, "Authorization") ->
            Message.response(request, 200, "OK", [])

          not duplicate ->
            nil

          Message.get(request, "Authorization") == nil ->
            challenge_response(request, 401, "WWW-Authenticate", first)

          true ->
            challenge_response(request, 401, "WWW-Authenticate", second)
        end
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, t1: 50)

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin]
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
    # RFC 3261 §§17.1.2.2 and 22.2. Timer E repeats an unchanged
    # transaction. Each response to a challenge starts a fresh branch.
    groups = TestLoopbackPeer.requests(peer) |> Enum.chunk_by(&Message.top_via_branch/1)
    assert [[initial, initial | _], [old, old | _], [new | _]] = groups
    assert Enum.all?(groups, &(length(Enum.uniq(&1)) == 1))
    requests = [initial, old, new]
    assert length(Enum.uniq_by(requests, &Message.top_via_branch/1)) == 3
    assert Enum.map(requests, &Message.cseq/1) == [{1, "OPTIONS"}, {2, "OPTIONS"}, {3, "OPTIONS"}]
    refute Message.get(initial, "Authorization")
    assert authenticated?(old, first, @origin, "Authorization")
    assert authenticated?(new, second, @origin, "Authorization")
  end

  test "a late 401 after a delivered 200 does not start another authentication" do
    challenge = challenge("lab", "nonce-late")

    peer =
      TestLoopbackPeer.start(fn _request ->
        {:reply, nil, fn request -> Message.response(request, 200, "OK", []) end}
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1}, t1: 50)

    {:ok, ref} =
      Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin]
      )

    assert {:ok, %{status: 200}} = Client.await(ref, 2_000)
    [request | _] = TestLoopbackPeer.requests(peer)
    late = challenge_response(request, 401, "WWW-Authenticate", challenge)
    assert :ok = TestLoopbackPeer.send_message(peer, late)
    Process.sleep(100)
    requests = TestLoopbackPeer.requests(peer)
    assert [^request, ^request | _] = requests
    assert Enum.all?(requests, &(&1 == request))
  end

  test "a challenged INVITE keeps its Completed transaction for duplicate 401 ACK replay" do
    challenge = challenge("lab", "nonce-invite")
    ip = {127, 0, 0, 1}
    {:ok, peer} = :gen_udp.open(0, [:binary, active: false, ip: ip])
    {:ok, port} = :inet.port(peer)
    {:ok, client} = Client.start_link(ip: ip)

    {:ok, ref} =
      Client.invite(client, "sip:600@127.0.0.1:#{port}",
        from_uri: "sip:origin@127.0.0.1",
        credentials: [@origin]
      )

    assert {:ok, {^ip, source, initial}} = :gen_udp.recv(peer, 0, 2_000)
    assert %Message{method: "INVITE"} = first = Message.parse!(initial, framing: :datagram)
    refute Message.get(first, "Authorization")
    old_401 = challenge_response(first, 401, "WWW-Authenticate", challenge) |> Message.encode()
    :ok = :gen_udp.send(peer, ip, source, old_401)
    first_ack = receive_ack(peer, source, initial)
    assert Message.top_via_branch(first_ack) == Message.top_via_branch(first)

    assert {:ok, {^ip, ^source, retry}} = :gen_udp.recv(peer, 0, 2_000)
    assert %Message{method: "INVITE"} = second = Message.parse!(retry, framing: :datagram)
    assert authenticated?(second, challenge, @origin, "Authorization")
    refute Message.top_via_branch(second) == Message.top_via_branch(first)

    success =
      Message.response(second, 200, "OK", [{"Contact", "<sip:600@127.0.0.1:#{port}>"}])
      |> Message.put("To", "<sip:600@127.0.0.1>;tag=peer")

    :ok = :gen_udp.send(peer, ip, source, Message.encode(success))
    assert {:ok, %{status: 200} = response} = Client.await(ref, 2_000)
    assert {:ok, %{ack: _ack}} = Client.ack(client, ref, response)
    success_ack = receive_ack(peer, source, retry)
    refute Message.top_via_branch(success_ack) == Message.top_via_branch(first_ack)

    :ok = :gen_udp.send(peer, ip, source, old_401)
    assert {:ok, {^ip, ^source, replay}} = :gen_udp.recv(peer, 0, 2_000)
    assert Message.parse!(replay, framing: :datagram) == first_ack
    assert {:error, :timeout} = :gen_udp.recv(peer, 0, 200)
  end

  # Timer A may repeat this exact INVITE before the final reaches the client.
  # Stop tolerating repeats as soon as its ACK arrives.
  @spec receive_ack(:gen_udp.socket(), :inet.port_number(), binary(), integer()) :: Message.t()
  defp receive_ack(peer, source, invite, deadline \\ System.monotonic_time(:millisecond) + 2_000) do
    remaining = deadline - System.monotonic_time(:millisecond)
    assert remaining > 0
    assert {:ok, {{127, 0, 0, 1}, ^source, bytes}} = :gen_udp.recv(peer, 0, remaining)

    if bytes == invite do
      receive_ack(peer, source, invite, deadline)
    else
      assert %Message{method: "ACK"} = Message.parse!(bytes, framing: :datagram)
    end
  end

  test "a 200 listing only an unrelated contact does not create a binding" do
    peer =
      TestLoopbackPeer.start(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", "<sip:other@127.0.0.1:5099>;expires=120"},
          {"Expires", "120"}
        ])
      end)

    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:error, {:contact_not_registered, _response}} =
             Client.register(client,
               aor: "sip:origin@127.0.0.1",
               registrar: "sip:127.0.0.1:#{peer.port}",
               contact: "sip:origin@127.0.0.1:#{Client.local_port(client)}"
             )
  end

  test "registration and dialing propagate an invalid target instead of raising" do
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    assert {:error, :sips_not_supported} =
             Client.register(client,
               aor: "sip:origin@127.0.0.1",
               registrar: "sips:127.0.0.1:5061",
               user: "origin"
             )

    assert {:error, :sips_not_supported} =
             Client.dial(client, "sips:600@127.0.0.1:5061", from_uri: "sip:origin@127.0.0.1")
  end

  test "nonce counts advance for every signed request and stale reuse" do
    request =
      Message.request("OPTIONS", "sip:600@127.0.0.1:15060")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:5060;rport;branch=z9hG4bK-count")
      |> Message.add("Max-Forwards", "70")
      |> Message.add("From", "<sip:proxy@127.0.0.1>;tag=local")
      |> Message.add("To", "<sip:600@127.0.0.1>")
      |> Message.add("Call-ID", "count-call")
      |> Message.add("CSeq", "1 OPTIONS")
      |> Message.set_body("")

    response =
      Message.response(request, 407, "Proxy Authentication Required", [])
      |> Message.put(
        "Proxy-Authenticate",
        ~s(Digest realm="lab", nonce="nonce-count", algorithm=MD5, qop="auth")
      )

    assert {:ok, first, counts, %{nc: 1}} =
             Sipper.Auth.retry_request(request, response, [@proxy])

    assert Message.get(first, "Proxy-Authorization") =~ "nc=00000001"

    assert {:ok, second, second_counts, %{nc: 2}} =
             Sipper.Auth.retry_request(request, response, [@proxy], counts: counts)

    assert Message.get(second, "Proxy-Authorization") =~ "nc=00000002"

    stale_response =
      Message.response(request, 407, "Proxy Authentication Required", [])
      |> Message.put(
        "Proxy-Authenticate",
        ~s(Digest realm="lab", nonce="nonce-count", algorithm=MD5, qop="auth", stale=true)
      )

    assert {:ok, third, _counts, %{nc: 3}} =
             Sipper.Auth.retry_request(request, stale_response, [@proxy], counts: second_counts)

    assert Message.get(third, "Proxy-Authorization") =~ "nc=00000003"
  end

  @spec challenge(binary(), binary()) :: Sipper.Digest.t()
  test "proxy SHA-256 and SHA-512-256 challenges are answered and verified" do
    for algorithm <- ["SHA-256", "SHA-512-256"] do
      challenge = %Digest{
        realm: "lab",
        nonce: "nonce-#{algorithm}",
        algorithm: algorithm,
        qop: ["auth"]
      }

      peer =
        TestLoopbackPeer.start(fn request ->
          if authenticated?(request, challenge, @proxy, "Proxy-Authorization") do
            Message.response(request, 200, "OK", [])
          else
            challenge_response(request, 407, "Proxy-Authenticate", challenge)
          end
        end)

      {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

      {:ok, ref} =
        Client.options(client, "sip:600@127.0.0.1:#{peer.port}",
          from_uri: "sip:proxy@127.0.0.1",
          credentials: [@proxy]
        )

      assert {:ok, %{status: 200}} = Client.await(ref, 2_000)

      [request] =
        TestLoopbackPeer.requests(peer) |> Enum.filter(&(&1.method == "OPTIONS")) |> Enum.take(-1)

      assert Message.get(request, "Proxy-Authorization") =~ "algorithm=#{algorithm}"
    end
  end

  defp challenge(realm, nonce) do
    %Digest{realm: realm, nonce: nonce, algorithm: "MD5", qop: ["auth"]}
  end

  @spec challenge_response(Sipper.Message.t(), integer(), binary(), Sipper.Digest.t()) ::
          Sipper.Message.t()
  defp challenge_response(request, status, header, challenge) do
    value =
      ~s|Digest realm="#{challenge.realm}", nonce="#{challenge.nonce}", algorithm=#{challenge.algorithm}, qop="auth"| <>
        if(challenge.stale, do: ", stale=true", else: "")

    Message.response(request, status, Message.reason_phrase(status), [{header, value}])
  end

  @spec authenticated?(Sipper.Message.t(), Sipper.Digest.t(), map(), binary()) :: boolean()
  defp authenticated?(request, challenge, credential, header) do
    case Message.get(request, header) do
      nil ->
        false

      value ->
        Digest.verify(value, credential, request.method, request.request_uri,
          challenge: challenge
        )
    end
  end
end
