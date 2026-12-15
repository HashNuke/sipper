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

## Install

Add Sipper to your Mix dependencies on Elixir 1.19 or later.

```elixir
{:sipper, "~> 0.5.0"}
```

Run `mix deps.get` to install it.

## Place a call from your app

If your app already has a process for each voice session, place the call
there. Pass a [managed account PID](docs/managed-calls.md#configure-your-application)
and the SDP offer from your media stack.

```elixir
{:ok, call} = Sipper.call(account, "sip:600@pbx.example.com", offer: offer_sdp)

# Later, when the user clicks Hang up
Sipper.hangup(call)
```

That process owns the call and receives `{:sipper_call, call, event}` messages.
Keep each SDP answer by leg and start audio when `{:connected, leg}` selects
one. See [call events and cleanup](docs/managed-calls.md#place-a-call).

Starting from a web request? [Supervise the call](docs/managed-calls.md#supervise-a-call)
so it survives the response.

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
