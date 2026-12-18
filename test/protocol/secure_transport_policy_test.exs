defmodule Sipper.Protocol.SecureTransportPolicyTest do
  use ExUnit.Case, async: false
  alias Sipper.{Error, Message}
  alias Sipper.Test.TLSPeer

  setup_all do
    dir = Path.join(System.tmp_dir!(), "sipper_policy_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    {cert, key, ca} = TLSPeer.generate_cert(dir, "voice.example.test", "voice.example.test")
    %{cert: cert, key: key, ca: ca}
  end

  for versions <- [[:"tlsv1.2"], [:"tlsv1.3", :"tlsv1.2"]] do
    @tag versions: versions
    test "explicit compatibility negotiates #{hd(versions)} with #{inspect(versions)}", ctx do
      peer = start_peer(ctx, versions: ctx.versions)
      assert {:ok, ua} = Sipper.start_link(account: account(ctx, peer))
      assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
      assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3000
      assert TLSPeer.protocol(peer) == hd(ctx.versions)

      if hd(ctx.versions) == :"tlsv1.2" do
        assert %{key_exchange: exchange, cipher: cipher} = TLSPeer.cipher(peer)
        assert exchange in [:ecdhe_rsa, :ecdhe_ecdsa]
        assert cipher in [:aes_128_gcm, :aes_256_gcm]
      end

      assert TLSPeer.sni(peer) == "voice.example.test"
      assert :ok = Sipper.close(ua)
    end
  end

  test "TLS 1.2 compatibility still refuses the wrong SIP domain and excluded ciphers", ctx do
    for {host, opts} <- [
          {"wrong.example.test", []},
          {"voice.example.test", [ciphers: [~c"AES128-GCM-SHA256"]]},
          {"voice.example.test", [ciphers: [~c"ECDHE-RSA-AES128-SHA256"]]}
        ] do
      peer = start_peer(ctx, [versions: [:"tlsv1.2"]] ++ opts)
      config = Keyword.put(account(ctx, peer), :aor, "sips:600@#{host}")
      assert {:ok, ua} = Sipper.start_link(account: config)
      assert {:ok, probe} = Sipper.options(ua, "sips:600@#{host}")
      assert_receive {:sipper_options, ^probe, {:error, %Error{}}}, 3000
      assert TLSPeer.bytes_received(peer) == 0
      assert :ok = Sipper.close(ua)
    end
  end

  test "a required post-quantum profile cannot enable TLS 1.2", ctx do
    tls = [trust: {:cacertfile, ctx.ca}, post_quantum: :required, allow_tls_1_2: true]

    assert {:error, %Error{kind: :invalid_option}} =
             Sipper.start_link(account: [aor: "sips:600@voice.example.test", tls: tls])
  end

  if :mlkem1024 in :ssl.groups() and :mldsa87 in :crypto.supports(:public_keys) do
    @tag :tmp_dir
    test "required post-quantum TLS exchanges SIP with an ML-DSA-87 peer", ctx do
      host = "voice.example.test"
      {cert, key, ca} = TLSPeer.generate_cert(ctx.tmp_dir, host, host, key_algorithm: "ML-DSA-87")

      peer =
        start_peer(%{ctx | cert: cert, key: key},
          supported_groups: [:mlkem1024],
          signature_algs: [:mldsa87]
        )

      config =
        Keyword.put(account(ctx, peer), :tls, trust: {:cacertfile, ca}, post_quantum: :required)

      assert {:ok, ua} = Sipper.start_link(account: config)
      assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
      assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3000
      assert TLSPeer.protocol(peer) == :"tlsv1.3"
      assert %{cipher: :aes_256_gcm, prf: :sha384} = TLSPeer.cipher(peer)
      assert :ok = Sipper.close(ua)
    end

    for group <- [:x25519, :mlkem1024] do
      @tag group: group
      test "required post-quantum TLS rejects an RSA peer with #{group}", ctx do
        peer = start_peer(ctx, supported_groups: [ctx.group])

        config =
          Keyword.put(account(ctx, peer), :tls,
            trust: {:cacertfile, ctx.ca},
            post_quantum: :required
          )

        assert {:ok, ua} = Sipper.start_link(account: config)
        assert {:ok, probe} = Sipper.options(ua, "sips:600@voice.example.test")
        assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :tls_handshake}}}, 3000
        assert TLSPeer.bytes_received(peer) == 0
        assert :ok = Sipper.close(ua)
      end
    end
  else
    test "an unsupported runtime reports unavailable post-quantum TLS" do
      assert {:error, %Error{kind: :invalid_option, summary: "post-quantum TLS unavailable"}} =
               Sipper.start_link(
                 account: [aor: "sips:600@voice.example.test", tls: [post_quantum: :required]]
               )
    end
  end

  @spec start_peer(map(), keyword()) :: TLSPeer.t()
  defp start_peer(ctx, opts) do
    peer =
      TLSPeer.start(
        fn request -> Message.response(request, 200, "OK") end,
        ctx.cert,
        ctx.key,
        opts
      )

    on_exit(fn -> TLSPeer.stop(peer) end)
    peer
  end

  @spec account(map(), TLSPeer.t()) :: keyword()
  defp account(ctx, peer) do
    [
      aor: "sips:600@voice.example.test",
      next_hop: {{127, 0, 0, 1}, peer.port},
      tls: [trust: {:cacertfile, ctx.ca}, allow_tls_1_2: true]
    ]
  end
end
