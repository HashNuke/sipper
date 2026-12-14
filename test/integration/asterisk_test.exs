defmodule Sipper.Integration.AsteriskTest do
  @moduledoc """
  Opt-in interoperability tests against the shared local Asterisk fixture.

  Start it with `scripts/asterisk start` and run this file through
  `scripts/asterisk test ...`. Credentials come from the environment and are
  never printed.
  """

  use ExUnit.Case, async: false

  alias Sipper.{Client, Message}

  @moduletag :asterisk

  test "managed OPTIONS authenticates equivalent IPv6 service names over a fixed hop" do
    env = env()
    {:ok, ip} = :inet.parse_strict_address(String.to_charlist(env.host))

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "asterisk",
        username: env.user,
        service: "sip:[0:0:0:0:0:0:0:1]",
        source: {:env, "SIPPER_ASTERISK_PASSWORD"}
      )

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:#{env.user}@#{env.host}:#{env.port}",
          next_hop: {ip, String.to_integer(env.port)},
          profile: :loopback_lab,
          credentials: [credential]
        ]
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@[::1]")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert :ok = Sipper.close(ua)
  end

  test "the response helper preserves a challenge and authenticated OPTIONS success" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    base = [from_uri: "sip:#{env.user}@#{env.host}:#{env.port}", user: env.user]
    {:ok, challenge} = Client.options(client, target(env, "600"), base)
    assert {:ok, %Message{status: 401}} = Client.await(challenge)

    options = Keyword.put(base, :credentials, username: env.user, password: env.password)
    {:ok, success} = Client.options(client, target(env, "600"), options)
    assert {:ok, %Message{status: 200}} = Client.await_response(success, 3000)

    {:ok, retry} = Client.options(client, target(env, "600"), base)
    assert {:ok, %Message{status: 401}} = Client.await_response(retry)
  end

  test "OPTIONS to the lab extension receives a Digest challenge" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, target(env, "600"),
        from_uri: "sip:#{env.user}@#{env.host}:#{env.port}",
        user: env.user
      )

    assert {:ok, response} = Client.await(ref, 3_000)
    assert response.status == 401
    assert Message.get(response, "WWW-Authenticate") =~ "Digest"
    assert Message.get(response, "WWW-Authenticate") =~ "realm=\"asterisk\""
  end

  test "OPTIONS with lab credentials completes with 200 OK" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.options(client, target(env, "600"),
        from_uri: "sip:#{env.user}@#{env.host}:#{env.port}",
        user: env.user,
        credentials: [username: env.user, password: env.password]
      )

    assert {:ok, response} = Client.await(ref, 3_000)
    assert response.status == 200
  end

  test "a case-mismatched Asterisk realm is outside the configured scope" do
    env = env()

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "ASTERISK",
        username: env.user,
        service: "sip:#{env.host}:#{env.port}",
        source: {:env, "SIPPER_ASTERISK_PASSWORD"}
      )

    {:ok, ua} =
      Sipper.start_link(
        account: [
          aor: "sip:#{env.user}@#{env.host}:#{env.port}",
          profile: :loopback_lab,
          credentials: [credential]
        ]
      )

    assert {:ok, probe} = Sipper.options(ua, target(env, "600"))
    assert_receive {:sipper_options, ^probe, {:error, %Sipper.Error{} = error}}, 3_000
    assert {error.kind, error.stage, error.status} == {:auth_scope, :authenticate, 401}
    assert :ok = Sipper.close(ua)
  end

  test "registers, refreshes and removes a contact" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    aor = "sip:#{env.user}@#{env.host}:#{env.port}"

    assert {:ok, registration} =
             Client.register(client,
               aor: aor,
               registrar: "sip:#{env.host}:#{env.port}",
               user: env.user,
               expires: 60,
               credentials: [username: env.user, password: env.password]
             )

    assert registration.response.status == 200
    assert registration.contact =~ "sip:#{env.user}@127.0.0.1:"
    assert registration.expires > 0

    assert {:ok, refreshed} =
             Client.refresh(client, registration,
               credentials: [username: env.user, password: env.password]
             )

    assert refreshed.response.status == 200
    assert refreshed.call_id == registration.call_id
    assert refreshed.cseq > registration.cseq

    assert {:ok, removed} =
             Client.unregister(client, refreshed,
               credentials: [username: env.user, password: env.password]
             )

    assert removed.response.status == 200
    assert removed.expires == 0
  end

  test "registration with the wrong password is refused" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})
    aor = "sip:#{env.user}@#{env.host}:#{env.port}"

    assert {:error, {:authentication_challenge, response}} =
             Client.register(client,
               aor: aor,
               registrar: "sip:#{env.host}:#{env.port}",
               user: env.user,
               credentials: [username: env.user, password: "wrong-#{env.password}"]
             )

    assert response.status == 401
  end

  test "INVITE 600 establishes a dialog and BYE terminates it" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, registration} =
      Client.register(client,
        aor: "sip:#{env.user}@#{env.host}:#{env.port}",
        registrar: "sip:#{env.host}:#{env.port}",
        user: env.user,
        expires: 60,
        credentials: [username: env.user, password: env.password]
      )

    {:ok, ref} =
      Client.invite(client, target(env, "600"),
        from_uri: "sip:#{env.user}@#{env.host}:#{env.port}",
        user: env.user,
        body: pcmu_offer(),
        content_type: "application/sdp",
        credentials: [username: env.user, password: env.password]
      )

    response = await_final(ref)
    assert response.status == 200
    assert String.starts_with?(Message.get(response, "Content-Type") || "", "application/sdp")
    assert Message.body(response) != ""

    assert {:ok, %{dialog: dialog, ack: ack}} = Client.ack(client, ref, response)
    assert Message.get(ack, "Via") =~ "branch=z9hG4bK"

    {:ok, bye_ref} =
      Client.bye(client, dialog, credentials: [username: env.user, password: env.password])

    bye_response = await_final(bye_ref)
    assert bye_response.status == 200

    {:ok, removed} =
      Client.unregister(client, registration,
        credentials: [username: env.user, password: env.password]
      )

    assert removed.response.status == 200
  end

  test "INVITE 601 is cancelled while ringing and the INVITE ends with 487" do
    env = env()
    {:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Client.invite(client, target(env, "601"),
        from_uri: "sip:#{env.user}@#{env.host}:#{env.port}",
        user: env.user,
        body: pcmu_offer(),
        content_type: "application/sdp",
        credentials: [username: env.user, password: env.password]
      )

    response = await_ringing(ref)
    assert response.status == 180

    {:ok, cancel_ref} = Client.cancel(client, ref)
    assert await_final(cancel_ref).status == 200
    assert await_final(ref).status == 487
  end

  @spec await_final(reference(), timeout()) :: Sipper.Message.t()
  defp await_final(ref, deadline \\ 5_000) do
    case Client.await_event(ref, deadline) do
      {:ok, {:timeout, reason}} -> flunk("transaction timed out: #{inspect(reason)}")
      {:ok, {:transport_error, reason}} -> flunk("transport error: #{inspect(reason)}")
      {:ok, {:response, %{status: status} = response}} when status >= 200 -> response
      {:ok, {:response, _provisional}} -> await_final(ref, deadline)
      {:ok, other} -> flunk("unexpected event: #{inspect(other)}")
      {:error, reason} -> flunk("await failed: #{inspect(reason)}")
    end
  end

  @spec await_ringing(reference(), timeout()) :: Sipper.Message.t()
  defp await_ringing(ref, deadline \\ 5_000) do
    case Client.await_event(ref, deadline) do
      {:ok, {:response, %{status: 180} = response}} -> response
      {:ok, {:response, %{status: status}}} when status < 180 -> await_ringing(ref, deadline)
      {:ok, other} -> flunk("unexpected event before ringing: #{inspect(other)}")
      {:error, reason} -> flunk("await failed: #{inspect(reason)}")
    end
  end

  @spec pcmu_offer() :: binary()
  defp pcmu_offer do
    "v=0\r\n" <>
      "o=sipper 1 1 IN IP4 127.0.0.1\r\n" <>
      "s=Sipper test\r\n" <>
      "c=IN IP4 127.0.0.1\r\n" <>
      "t=0 0\r\n" <>
      "m=audio 40000 RTP/AVP 0\r\n" <>
      "a=rtpmap:0 PCMU/8000\r\n"
  end

  @spec target(map(), binary()) :: binary()
  defp target(env, extension), do: "sip:#{extension}@#{env.host}:#{env.port}"

  @spec env() :: map()
  defp env do
    %{
      host: System.fetch_env!("SIPPER_ASTERISK_HOST"),
      port: System.fetch_env!("SIPPER_ASTERISK_PORT"),
      user: System.fetch_env!("SIPPER_ASTERISK_USER"),
      password: System.fetch_env!("SIPPER_ASTERISK_PASSWORD")
    }
  end
end
