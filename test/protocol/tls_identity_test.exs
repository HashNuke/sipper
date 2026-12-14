defmodule Sipper.Protocol.TLSIdentityTest do
  use ExUnit.Case, async: true

  alias Sipper.TLS.{Identity, Verify}

  test "a sip URI identity authorizes its exact host" do
    assert :ok =
             Identity.authorize_identities(
               [{:sip, "voice.example.test"}],
               "voice.example.test"
             )

    assert :ok =
             Identity.authorize_identities(
               [{:sip, "VOICE.Example.Test"}],
               "voice.example.test."
             )
  end

  test "sip identities take precedence over dNSName identities" do
    identities = [{:sip, "voice.example.test"}, {:dns, "edge.example.test"}]

    assert :ok = Identity.authorize_identities(identities, "voice.example.test")

    assert {:error, :tls_identity} =
             Identity.authorize_identities(identities, "edge.example.test")
  end

  test "dNSName identities are used only without a sip identity" do
    assert :ok =
             Identity.authorize_identities([{:dns, "voice.example.test"}], "voice.example.test")
  end

  test "suffixes and wildcards never match" do
    for presented <- ["example.test", "sub.voice.example.test", "*.example.test", ".example.test"] do
      assert {:error, :tls_identity} =
               Identity.authorize_identities([{:dns, presented}], "voice.example.test")
    end
  end

  test "reject malformed DNS labels before removing a single root dot" do
    for name <- [
          "voice.example.test..",
          "bad..example.test",
          "a_.example.test",
          "-bad.test",
          "127.0.0.1"
        ] do
      refute Identity.match_host?(name, name)
    end

    refute Identity.match_host?("voice.example.test", "voice.example.test..")
  end

  test "delegate unrecognized certificate events to OTP" do
    assert {:unknown, "voice.test"} =
             Verify.verify_fun(:undefined, {:extension, :unknown}, "voice.test")

    assert {:unknown, "voice.test"} =
             Verify.verify_fun(:undefined, :unknown, "voice.test")
  end

  test "an SRV target alone does not authorize the original domain" do
    assert {:error, :tls_identity} =
             Identity.authorize_identities([{:dns, "edge.example.test"}], "voice.example.test")
  end

  test "no presented identity is an identity failure" do
    assert {:error, :tls_identity} = Identity.authorize_identities([], "voice.example.test")
  end

  test "a secure route never downgrades" do
    assert Identity.secure_route?(true, :tls)
    refute Identity.secure_route?(true, :udp)
    refute Identity.secure_route?(true, :tcp)
    assert Identity.secure_route?(false, :udp)
  end

  test "a certificate is read from subjectAltName without a CN fallback" do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    try do
      cert =
        Path.join(dir, "cert.pem")

      {_output, 0} =
        System.cmd(
          "openssl",
          [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            Path.join(dir, "key.pem"),
            "-out",
            cert,
            "-days",
            "1",
            "-subj",
            "/CN=ignored.example",
            "-addext",
            "subjectAltName=URI:sip:voice.example.test,DNS:voice.example.test",
            "-addext",
            "extendedKeyUsage=serverAuth"
          ],
          stderr_to_stdout: true
        )

      der = cert |> File.read!() |> :public_key.pem_decode() |> hd() |> elem(1)

      assert [{:sip, "voice.example.test"}] = Identity.identities(der)
      assert :ok = Identity.authorize(der, "voice.example.test")
    after
      File.rm_rf!(dir)
    end
  end

  test "a CN-only certificate is not accepted" do
    dir = Path.join(System.tmp_dir!(), "sipper_tls_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    try do
      cert = Path.join(dir, "cert.pem")

      {_output, 0} =
        System.cmd(
          "openssl",
          [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            Path.join(dir, "key.pem"),
            "-out",
            cert,
            "-days",
            "1",
            "-subj",
            "/CN=voice.example.test"
          ],
          stderr_to_stdout: true
        )

      der = cert |> File.read!() |> :public_key.pem_decode() |> hd() |> elem(1)

      assert Identity.identities(der) == []
      assert {:error, :tls_identity} = Identity.authorize(der, "voice.example.test")
    after
      File.rm_rf!(dir)
    end
  end
end
