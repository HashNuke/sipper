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

  defp target(env, extension), do: "sip:#{extension}@#{env.host}:#{env.port}"

  defp env do
    %{
      host: System.fetch_env!("SIPPER_ASTERISK_HOST"),
      port: System.fetch_env!("SIPPER_ASTERISK_PORT"),
      user: System.fetch_env!("SIPPER_ASTERISK_USER"),
      password: System.fetch_env!("SIPPER_ASTERISK_PASSWORD")
    }
  end
end
