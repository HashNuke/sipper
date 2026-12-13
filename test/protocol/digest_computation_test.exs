defmodule Sipper.Protocol.DigestComputationTest do
  use ExUnit.Case, async: true

  alias Sipper.{Digest, Message}

  @credential %{username: "Mufasa", password: "Circle of Life", realm: "http-auth@example.org"}
  @challenge %Digest{
    realm: "http-auth@example.org",
    nonce: "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
    opaque: "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS",
    algorithm: "MD5",
    qop: ["auth", "auth-int"]
  }

  @cnonce "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"

  test "RFC 7616 MD5 and SHA-256 vectors" do
    md5 =
      Digest.authorization(@challenge, @credential, "GET", "/dir/index.html",
        cnonce: @cnonce,
        nc: 1
      )

    assert md5 =~ "response=\"8ca523f5e9506fed4657c9700eebdbec\""
    assert md5 =~ "username=\"Mufasa\""
    assert md5 =~ "nc=00000001"
    assert md5 =~ "opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\""

    sha = %{@challenge | algorithm: "SHA-256"}

    sha256 =
      Digest.authorization(sha, @credential, "GET", "/dir/index.html",
        cnonce: @cnonce,
        nc: 1
      )

    assert sha256 =~
             "response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\""
  end

  test "RFC 7616 SHA-512-256 userhash vector" do
    challenge = %Digest{
      realm: "api@example.org",
      nonce: "5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK",
      opaque: "HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS",
      algorithm: "SHA-512-256",
      qop: ["auth"],
      charset: "UTF-8",
      userhash: true
    }

    credential = %{username: "Jäsøn Doe", password: "Secret, or not?", realm: "api@example.org"}

    authorization =
      Digest.authorization(challenge, credential, "GET", "/doe.json",
        cnonce: "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v",
        nc: 1
      )

    assert authorization =~
             "username=\"793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b\""

    assert authorization =~
             "response=\"3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5\""

    assert authorization =~ "userhash=true"
  end

  test "auth-int binds the body and verify rejects a changed body" do
    authorization =
      Digest.authorization(
        %{@challenge | qop: ["auth-int"]},
        @credential,
        "GET",
        "/dir/index.html",
        cnonce: @cnonce,
        nc: 1,
        qop: "auth-int",
        body: "hello"
      )

    assert String.contains?(authorization, "qop=auth-int")

    header = "Digest " <> (authorization |> String.replace_prefix("Digest ", ""))
    assert Digest.verify(header, @credential, "GET", "/dir/index.html", body: "hello")

    refute Digest.verify(header, @credential, "GET", "/dir/index.html", body: "changed")
  end

  test "rejects malformed or duplicate challenge parameters without raising" do
    assert {:error, :missing_parameter} =
             Digest.parse_challenge_result("Digest realm=\"asterisk\", algorithm=MD5")

    assert {:error, :invalid_challenge} =
             Digest.authorization(
               %Digest{realm: "asterisk", nonce: nil, algorithm: "MD5", qop: ["auth"]},
               @credential,
               "OPTIONS",
               "sip:x"
             )

    assert {:error, :duplicate_parameter} =
             Digest.parse_challenge_result(
               ~s(Digest realm="a", realm="b", nonce="n", algorithm=MD5)
             )

    parsed = Digest.parse_challenge(~s(DIGEST realm="asterisk", nonce="n", algorithm=MD5))
    assert parsed.realm == "asterisk"
  end

  test "no qop defaults to auth for SIP and sends nc, cnonce and qop" do
    challenge = %Digest{realm: "asterisk", nonce: "n", algorithm: "MD5", qop: []}

    header =
      Digest.authorization(challenge, %{username: "u", password: "p"}, "OPTIONS", "sip:x",
        cnonce: "c",
        nc: 2
      )

    assert header =~ "qop=auth"
    assert header =~ "nc=00000002"
    assert header =~ "cnonce=\"c\""

    assert Digest.verify(header, %{username: "u", password: "p"}, "OPTIONS", "sip:x",
             challenge: challenge
           )
  end

  test "session algorithms preserve their token and verify" do
    challenge = %{@challenge | algorithm: "SHA-256-sess", qop: ["auth"]}

    header =
      Digest.authorization(challenge, @credential, "OPTIONS", "sip:x",
        cnonce: @cnonce,
        nc: 1
      )

    assert header =~ "algorithm=SHA-256-sess"
    assert Digest.verify(header, @credential, "OPTIONS", "sip:x", challenge: challenge)
  end

  test "verify rejects a changed identity, URI, nonce count or challenge context" do
    challenge = %{@challenge | qop: ["auth"]}

    header =
      Digest.authorization(challenge, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
        cnonce: @cnonce,
        nc: 1
      )

    assert Digest.verify(header, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
             challenge: challenge
           )

    changed_username = String.replace(header, "username=\"Mufasa\"", "username=\"Other\"")

    refute Digest.verify(changed_username, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
             challenge: challenge
           )

    changed_uri =
      String.replace(header, "uri=\"sip:600@127.0.0.1:15060\"", "uri=\"sip:601@127.0.0.1:15060\"")

    refute Digest.verify(changed_uri, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
             challenge: challenge
           )

    changed_nc = String.replace(header, "nc=00000001", "nc=xyz")

    refute Digest.verify(changed_nc, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
             challenge: challenge
           )

    changed_realm = String.replace(header, "realm=\"http-auth@example.org\"", "realm=\"other\"")

    refute Digest.verify(changed_realm, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
             challenge: challenge
           )

    changed_response = String.replace(header, "response=\"", "response=\"0")

    refute Digest.verify(changed_response, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
             challenge: challenge
           )
  end

  test "parses challenge families and rejects unsupported algorithms" do
    challenge =
      Digest.parse_challenge(
        ~s(Digest realm="asterisk", nonce="abc", algorithm=MD5, qop="auth,auth-int", stale=TRUE, opaque="op")
      )

    assert challenge.realm == "asterisk"
    assert challenge.algorithm == "MD5"
    assert challenge.qop == ["auth", "auth-int"]
    assert challenge.stale
    assert challenge.opaque == "op"

    unsupported = %{challenge | algorithm: "SHA-1"}

    assert {:error, :unsupported_algorithm} =
             Digest.authorization(unsupported, @credential, "OPTIONS", "sip:x")
  end

  test "realm isolation refuses a credential for another realm" do
    assert {:error, :no_credential_for_realm} =
             Digest.authorization(@challenge, [%{@credential | realm: "other"}], "GET", "/")
  end

  test "a request target or body change is covered by the digest" do
    header =
      Digest.authorization(@challenge, @credential, "OPTIONS", "sip:600@127.0.0.1:15060",
        cnonce: @cnonce,
        nc: 3
      )

    assert Digest.verify(header, @credential, "OPTIONS", "sip:600@127.0.0.1:15060")
    refute Digest.verify(header, @credential, "OPTIONS", "sip:601@127.0.0.1:15060")
    assert Message.get(Message.request("OPTIONS", "sip:x"), "CSeq") == nil
  end
end
