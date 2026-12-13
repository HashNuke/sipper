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
