# Sipper

**Add SIP calling to your Elixir application.**

[![Hex](https://img.shields.io/hexpm/v/sipper.svg)](https://hex.pm/packages/sipper)
[![CI](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)

Place calls from your Elixir processes and receive call events as messages.
Sipper handles SIP authentication, retransmissions and dialog cleanup.
Your application controls the audio and video.

Sipper is pure Elixir with no runtime package dependencies. It supports
outbound calls over UDP, TCP and TLS. Incoming calls are opt-in for one
loopback UDP peer.

In a [three-minute signaling benchmark](https://github.com/HashNuke/sipper/blob/b9fcbe701196d9b785c263601d8a064359dbca1a/bench/README.md#fixed-rate-trials),
Sipper started **94 outbound calls per second**, peaking at 196 calls in flight
and 403 MiB across Sipper and SIPp in a container limited to 2 CPUs and 1.5 GiB.

## Install

Add Sipper to your Mix dependencies on Elixir 1.19 or later.

```elixir
{:sipper, github: "HashNuke/sipper", tag: "v0.6.0"}
```

Run `mix deps.get` to install it.

## Place a call from your app

Give each outbound call a temporary worker with `Sipper.CallOwner`.
This softphone uses a [supervisor named MyApp.Calls](docs/managed-calls.md#supervise-a-call)
and a [managed account](docs/managed-calls.md#configure-your-application).

```elixir
defmodule MyApp.Phone do
  def dial(account, target, offer_sdp) do
    Sipper.CallOwner.start_call(MyApp.Calls, account, target, offer_sdp)
  end

  defdelegate hangup(owner), to: Sipper.CallOwner
end
```

From your voice session, pass the SDP offer from your media stack.

```elixir
{:ok, owner} = MyApp.Phone.dial(account, "sip:600@pbx.example.com", offer_sdp)

# When the user clicks Hang up
MyApp.Phone.hangup(owner)
```

The session receives `{:sipper_call_owner, owner, event}` messages.
Keep each SDP answer by leg and start audio when `{:connected, leg}`
selects one. The worker stops when the call ends or the session exits.

## Guides

- [Managed outbound calls](docs/managed-calls.md)
- [Incoming calls](docs/incoming-calls.md)
- [Registration](docs/registration.md)
- [Asterisk quick start](docs/asterisk.md)
- [Protocol support](docs/protocol-support.md)
- [Low-level SIP transactions](docs/low-level.md)
- [API reference](https://hexdocs.pm/sipper/)
- [Development and releases](docs/development.md)
- [Changelog](CHANGELOG.md)

Licensed under [Apache 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE).
See [NOTICE](https://github.com/HashNuke/sipper/blob/main/NOTICE) for attribution.
