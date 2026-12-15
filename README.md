# Sipper

**Add SIP calling to your Elixir application.**

[![Hex](https://img.shields.io/hexpm/v/sipper.svg)](https://hex.pm/packages/sipper)
[![CI](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)

Give Sipper a SIP account and an SDP offer from your media stack.
Sipper handles authentication, retransmissions and dialog cleanup.

```elixir
{:ok, call} = Sipper.call(account, "sip:600@127.0.0.1", offer: offer_sdp)
```

Your Elixir process receives ringing events, the peer’s SDP answer and
confirmation when the call connects. Use
`Sipper.hangup(call)` to cancel while ringing or end a connected call.

Sipper is pure Elixir with no runtime package dependencies. It supports
outbound calls over UDP, TCP and TLS. Incoming calls are opt-in for one
loopback UDP peer.

## Install

Add Sipper to your Mix dependencies on Elixir 1.19 or later.

```elixir
{:sipper, "~> 0.5.0"}
```

## Guides

[Managed calls](docs/managed-calls.md) · [Asterisk quick start](docs/asterisk.md) · [Incoming calls](docs/incoming-calls.md) · [Registration](docs/registration.md)

[Protocol support](docs/protocol-support.md) · [Low-level SIP](docs/low-level.md) · [API docs](https://hexdocs.pm/sipper/) · [Development and releases](docs/development.md)

[Changelog](CHANGELOG.md) · [Apache 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE) · [Notice](https://github.com/HashNuke/sipper/blob/main/NOTICE)
