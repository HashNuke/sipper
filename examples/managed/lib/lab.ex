defmodule TrunkExample.Lab do
  @moduledoc "Loopback settings for the account leased by scripts/asterisk example-test."

  @spec account() :: [Sipper.account_option()]
  def account do
    user = System.fetch_env!("SIPPER_ASTERISK_USER")
    port = port()
    peer = "127.0.0.1:#{port}"

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        service: "sip:#{peer}",
        realm: "asterisk",
        username: user,
        source: {:env, "SIPPER_ASTERISK_PASSWORD"}
      )

    [
      aor: "sip:#{user}@#{peer}",
      registrar: "sip:#{peer}",
      next_hop: {{127, 0, 0, 1}, port},
      profile: :loopback_lab,
      credentials: [credential]
    ]
  end

  @spec target() :: binary()
  def target, do: "sip:600@127.0.0.1:#{port()}"

  @spec port() :: pos_integer()
  defp port, do: System.fetch_env!("SIPPER_ASTERISK_PORT") |> String.to_integer()

  @doc "An application-supplied PCMU fixture for signaling tests."
  @spec offer() :: binary()
  def offer do
    "v=0\r\no=sipper 1 1 IN IP4 127.0.0.1\r\ns=Lab\r\nc=IN IP4 127.0.0.1\r\n" <>
      "t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
  end
end
