defmodule Sipper.Protocol.TLSTransportIntegrationTest do
  use ExUnit.Case, async: false

  alias Sipper.{Error, Message}
  alias Sipper.Test.TLSPeer

  setup_all do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_peer_#{System.unique_integer([:positive])}")
    {cert, key, ca} = TLSPeer.generate_cert(dir, "voice.example.test", "voice.example.test")
    wrong_dir = Path.join(dir, "wrong")

    {wrong_cert, wrong_key, wrong_ca} =
      TLSPeer.generate_cert(wrong_dir, "wrong.example.test", "wrong.example.test")

    other_dir = Path.join(dir, "other")

    {_other_cert, _other_key, other_ca} =
      TLSPeer.generate_cert(other_dir, "other.example.test", "other.example.test")

    on_exit(fn -> File.rm_rf!(dir) end)

    %{
      cert: cert,
      key: key,
      ca: ca,
      wrong_cert: wrong_cert,
      wrong_key: wrong_key,
      wrong_ca: wrong_ca,
      other_ca: other_ca
    }
  end

  test "two OPTIONS exchanges run over one verified TLS session", %{cert: cert, key: key, ca: ca} do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe1} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe1, {:ok, 200}}, 3_000

    assert {:ok, probe2} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe2, {:ok, 200}}, 3_000

    assert [%Message{method: "OPTIONS"}, %Message{method: "OPTIONS"}] = TLSPeer.requests(peer)
    assert TLSPeer.bytes_received(peer) > 0
    assert TLSPeer.protocol(peer) == :"tlsv1.3"
    assert TLSPeer.sni(peer) == "voice.example.test"
  end

  test "an independent Python/OpenSSL TLS peer negotiates TLS 1.3", %{
    cert: cert,
    key: key,
    ca: ca
  } do
    port = free_port()
    python = start_python_peer(cert, key, port)
    {:ok, ua} = Sipper.start_link(account: tls_account(%{port: port}, ca))

    assert {:ok, probe1} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe1, {:ok, 200}}, 3_000

    assert {:ok, probe2} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe2, {:ok, 200}}, 3_000

    output = collect_peer_output(python, "")
    assert output =~ "PROTOCOL TLSv1.3"
    assert output =~ "EARLY 0"
    assert output =~ "REQUESTS 2"
  end

  test "a verified TLS connection is bound to the service name" do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_bind_#{System.unique_integer([:positive])}")

    {cert, key, ca} =
      TLSPeer.generate_cert(dir, "voice.example.test", [
        "voice.example.test",
        "other.example.test"
      ])

    port = free_port()
    python = start_python_peer(cert, key, port, ["2", "1"])
    {:ok, endpoint} = Sipper.Endpoint.start_link(transport: :tls, tls: [cacertfile: ca])

    {:ok, ref1} =
      Sipper.Endpoint.request(endpoint, "OPTIONS", "sips:600@voice.example.test",
        destination: {{127, 0, 0, 1}, port},
        tls_reference: "voice.example.test"
      )

    assert_receive {:sipper, ^ref1, {:response, %{status: 200}}}, 3_000

    {:ok, ref2} =
      Sipper.Endpoint.request(endpoint, "OPTIONS", "sips:600@other.example.test",
        destination: {{127, 0, 0, 1}, port},
        tls_reference: "other.example.test"
      )

    assert_receive {:sipper, ^ref2, {:response, %{status: 200}}}, 3_000

    output = collect_peer_output(python, "")
    assert output =~ "CONNECTIONS 2"
    assert length(Regex.scan(~r/PROTOCOL TLSv1\.3/, output)) == 2
  end

  test "a TLS 1.2-only peer is refused before any SIP bytes", %{cert: cert, key: key, ca: ca} do
    peer =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key,
        versions: [:"tlsv1.2"]
      )

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3_000

    Process.sleep(100)
    assert TLSPeer.handshake_failures(peer) == 1
    assert TLSPeer.bytes_received(peer) == 0
  end

  test "a failed handshake leaves the account alive for a later good probe", %{
    cert: cert,
    key: key,
    ca: ca,
    wrong_cert: wrong_cert,
    wrong_key: wrong_key,
    wrong_ca: wrong_ca
  } do
    bad =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, wrong_cert, wrong_key)

    {:ok, ua} = Sipper.start_link(account: tls_account(bad, wrong_ca))

    assert {:ok, bad_probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^bad_probe, {:error, %Error{kind: :tls_handshake}}}, 3_000
    assert Process.alive?(ua)

    good = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)

    endpoint = :sys.get_state(ua).endpoint
    :sys.replace_state(endpoint, fn state -> %{state | tls: [cacertfile: ca]} end)

    :sys.replace_state(ua, fn state ->
      %{state | next_hop: {{127, 0, 0, 1}, good.port}, tls: [cacertfile: ca]}
    end)

    assert {:ok, good_probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^good_probe, {:ok, 200}}, 3_000
  end

  test "a redirect to a plaintext Contact is not followed", %{cert: cert, key: key, ca: ca} do
    plaintext =
      Sipper.TestLoopbackPeer.start(fn request -> Message.response(request, 200, "OK") end)

    peer =
      TLSPeer.start(
        fn request ->
          Message.response(request, 302, "Moved Temporarily", [
            {"Contact", "<sip:600@127.0.0.1:#{plaintext.port}>"}
          ])
        end,
        cert,
        key
      )

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, ca))
    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 302}}},
                   3_000

    assert Sipper.TestLoopbackPeer.requests(plaintext) == []
  end

  test "a handshake failure error is redacted", %{
    wrong_cert: wrong_cert,
    wrong_key: wrong_key,
    wrong_ca: wrong_ca
  } do
    peer =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, wrong_cert, wrong_key)

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, wrong_ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, error}}, 3_000
    text = inspect(error, limit: :infinity, printable_limit: :infinity)
    refute text =~ "BEGIN"
    refute text =~ "PRIVATE KEY"
    refute text =~ "password"
  end

  test "an identity mismatch fails the handshake with zero SIP bytes", %{
    wrong_cert: wrong_cert,
    wrong_key: wrong_key,
    wrong_ca: wrong_ca
  } do
    peer =
      TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, wrong_cert, wrong_key)

    {:ok, ua} = Sipper.start_link(account: tls_account(peer, wrong_ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3_000

    Process.sleep(100)
    assert TLSPeer.handshake_failures(peer) == 1
    assert TLSPeer.bytes_received(peer) == 0
  end

  test "an untrusted chain fails before any SIP bytes", %{
    cert: cert,
    key: key,
    other_ca: other_ca
  } do
    peer = TLSPeer.start(fn request -> Message.response(request, 200, "OK") end, cert, key)
    {:ok, ua} = Sipper.start_link(account: tls_account(peer, other_ca))

    assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3_000

    Process.sleep(100)
    assert TLSPeer.handshake_failures(peer) == 1
    assert TLSPeer.bytes_received(peer) == 0
  end

  test "a SIPS target without TLS is refused at admission" do
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@voice.example.test"])

    assert {:error, %Error{kind: :secure_route_required}} =
             Sipper.options(ua, "sips:600@voice.example.test")
  end

  @spec free_port() :: :inet.port_number()
  defp free_port do
    {:ok, socket} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(socket)
    :gen_tcp.close(socket)
    port
  end

  @spec start_python_peer(binary(), binary(), :inet.port_number(), [binary()]) :: port()
  defp start_python_peer(cert, key, port, extra \\ []) do
    script = Path.expand("../support/tls_sip_peer.py", __DIR__)
    python = System.find_executable("python3")

    peer =
      Port.open({:spawn_executable, python}, [
        :binary,
        :exit_status,
        args: [script, cert, key, Integer.to_string(port) | extra]
      ])

    assert_receive {^peer, {:data, "READY" <> _}}, 5_000
    peer
  end

  @spec collect_peer_output(port(), binary()) :: binary()
  defp collect_peer_output(peer, acc) do
    receive do
      {^peer, {:data, data}} -> collect_peer_output(peer, acc <> data)
      {^peer, {:exit_status, _status}} -> acc
    after
      5_000 -> acc
    end
  end

  @spec tls_account(TLSPeer.t(), binary()) :: keyword()
  defp tls_account(peer, ca_file) do
    [
      aor: "sips:600@voice.example.test",
      transport: :tls,
      tls: [trust: {:cacertfile, ca_file}],
      tls_reference: "voice.example.test",
      next_hop: {{127, 0, 0, 1}, peer.port},
      supported: [:tls]
    ]
  end
end
