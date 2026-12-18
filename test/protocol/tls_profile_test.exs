defmodule Sipper.Protocol.TLSProfileTest do
  use ExUnit.Case, async: false

  alias Sipper.Error

  @service "sips:600@voice.example.test"
  @account [aor: @service, transport: :tls]

  test "an explicit SIPS TCP target requires a TLS account before any route" do
    for transport <- [:udp, :tcp] do
      account = [aor: "sip:600@voice.example.test", transport: transport]
      {:ok, ua} = Sipper.start_link(account: account, observer: self())

      assert {:error, %Error{kind: :secure_route_required, stage: :admit, correlation: ref}} =
               Sipper.options(ua, @service <> ";transport=tcp")

      assert is_reference(ref)
      refute_received {:route, _, _, _}
      assert :ok = Sipper.close(ua)
    end
  end

  test "a UDP parameter conflicts with SIPS before direct or discovered routing" do
    for routing <- [:direct, :rfc3263] do
      {:ok, ua} = Sipper.start_link(account: @account ++ [routing: routing], observer: self())

      assert {:error, %Error{kind: :secure_route_required, stage: :admit, correlation: ref}} =
               Sipper.options(ua, @service <> ";transport=UDP")

      assert is_reference(ref)
      refute_received {:route, _, _, _}
      assert :ok = Sipper.close(ua)
    end
  end

  test "outbound TLS cannot configure a listener or silently use plaintext" do
    for opts <- [
          @account ++ [tls: [trust: :system], tls_listen: []],
          [aor: "sip:600@voice.example.test", transport: :udp, tls: [trust: :system]]
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: opts)
    end
  end

  test "omitted and explicit system trust install the OS roots on the TLS endpoint" do
    expected = :public_key.cacerts_get()
    assert expected != []

    for opts <- [[], [tls: []], [tls: [trust: :system]]] do
      assert {:ok, ua} = Sipper.start_link(account: @account ++ opts)
      endpoint = :sys.get_state(ua).endpoint
      matches? = :sys.get_state(endpoint).tls[:cacerts] == expected
      assert :ok = Sipper.close(ua)
      assert matches?
    end
  end

  test "implicit SIPS transport with discovery starts only a TLS endpoint" do
    account = [aor: @service, tls: [trust: :system], routing: :rfc3263]
    assert {:ok, ua} = Sipper.start_link(account: account)
    state = :sys.get_state(ua)
    assert state.supported == [:tls]
    assert Map.keys(state.endpoints) == [:tls]
    assert :ok = Sipper.close(ua)
  end

  test "ambiguous and malformed TLS profiles fail during admission" do
    client = {:pem_files, "client.pem", "key.pem"}

    for tls <- [
          [post_quantum: :absent],
          [post_quantum: false],
          [allow_tls_1_2: "true"],
          [allow_tls_1_2: false, allow_tls_1_2: true],
          [trust: :system, trust: {:cacertfile, "other.pem"}],
          [client_identity: client, client_identity: client],
          [trust: {:cacertfile, ""}],
          [client_identity: {:pem_files, "client.pem", ""}]
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.start_link(account: @account ++ [tls: tls])
    end
  end

  test "status and pool identifiers do not disclose the configured PEM paths" do
    marker = "private-test-config"
    client = {:pem_files, marker <> ".crt", marker <> ".key"}
    tls = [trust: {:cacertfile, marker <> ".ca"}, client_identity: client]
    assert {:ok, ua} = Sipper.start_link(account: @account ++ [tls: tls])
    endpoint = :sys.get_state(ua).endpoint

    for data <- [
          :sys.get_status(ua),
          :sys.get_status(endpoint),
          :sys.get_state(endpoint).tls_pool_id
        ] do
      hidden? = :binary.match(:erlang.term_to_binary(data), marker) == :nomatch
      assert hidden?
    end

    assert :ok = Sipper.close(ua)
  end
end
