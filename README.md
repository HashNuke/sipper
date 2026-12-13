# Sipper

[![Elixir 1.19+](https://img.shields.io/badge/Elixir-1.19%2B-4B275F)](mix.exs)
[![GitHub Actions](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)
[![Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue)](LICENSE)

**Add SIP calling to your Elixir application.**

Sipper is a pure Elixir SIP signaling library for building calling applications
with Membrane or your preferred media stack. Register with a SIP peer, place
calls, cancel while ringing, and end established calls. Sipper handles Digest
authentication, retransmissions, dialogs, and when an SDP offer or answer is due.

## Highlights

- **Authenticated registration** with refresh and explicit removal.
- **Outbound call control** with ringing, cancellation, and hangup.
- **SIP transaction handling** with retransmission, timeout, and fork handling.
- **Media stack of your choice** with SDP bytes passed through to your application.
- **Tested with independent SIP peers** including Asterisk and SIPp.

## Protocol support

| Area | Implemented client behavior |
| --- | --- |
| SIP user agent | OPTIONS, REGISTER, INVITE, ACK, CANCEL, and BYE (RFC 3261) |
| Transactions | Non-INVITE and successful INVITE corrections (RFC 4320 and RFC 6026) |
| Transport | UDP, symmetric response routing with `rport` (RFC 3581), and basic TCP |
| Authentication | SIP Digest challenges (RFC 7616 and RFC 8760) |
| Offer and answer | SDP sequencing, delayed answers, and rollback (RFC 3264) |

Asterisk verifies the UDP client for registration and call control. SIPp
covers forked calls and cancellation races. The
[Morse audio example](dev/morse/README.md) verifies audio across a bridged call.
SIP over TLS is unavailable. Carrier interoperability varies by peer and
configuration.

## Quick start

Add Sipper to your Mix project's dependencies. It requires Elixir 1.19 or later.

```elixir
{:sipper, github: "HashNuke/sipper"}
```

In `iex -S mix`, use a local Asterisk SIP account to call extension 600.
Set `SIPPER_ASTERISK_USER` and `SIPPER_ASTERISK_PASSWORD` to the account’s
credentials before starting IEx. This example uses a synthetic
PCMU offer for signaling. In a calling app, supply the offer from your media
stack and pass the returned answer back to it. The
[Asterisk setup](dev/asterisk/README.md) describes the peer and credentials.

```elixir
alias Sipper.Client

user = System.fetch_env!("SIPPER_ASTERISK_USER")
password = System.fetch_env!("SIPPER_ASTERISK_PASSWORD")
peer = "127.0.0.1:15060"
credentials = [username: user, password: password]

{:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

offer =
  Enum.join(
    [
      "v=0",
      "o=sipper 1 1 IN IP4 127.0.0.1",
      "s=Sipper demo",
      "c=IN IP4 127.0.0.1",
      "t=0 0",
      "m=audio 40000 RTP/AVP 0",
      "a=rtpmap:0 PCMU/8000",
      "a=inactive",
      ""
    ],
    "\r\n"
  )

{:ok, %{dialog: dialog, answer: answer}} =
  Client.dial(client, "sip:600@#{peer}",
    from_uri: "sip:#{user}@#{peer}",
    user: user,
    credentials: credentials,
    body: offer
  )

IO.puts(answer)

{:ok, bye_ref} = Client.bye(client, dialog, credentials: credentials)
{:ok, %{status: 200}} = Client.await(bye_ref)
```

### Register with a SIP peer

When the peer requires registration, use the same client and credentials
before dialing.

```elixir
{:ok, registration} =
  Client.register(client,
    aor: "sip:#{user}@#{peer}",
    registrar: "sip:#{peer}",
    user: user,
    credentials: credentials
  )
```

Use `Client.refresh/3` to renew the contact and `Client.unregister/3` to
remove it. To see the call and registration flows run as tests, start the
fixture with `scripts/asterisk start` and run `scripts/asterisk test` from this
repository.

## Development

Install Erlang and Elixir from `.tool-versions` and [Elan](https://github.com/leanprover/elan).
Make sure `lake` is on PATH. The project pins Lean in `lean-toolchain`.

```sh
mix local.hex --force
mix setup
mix check
```

The first build compiles Lynx's Lean library and may take several minutes.
Run `mix test --only laws` for proofs alone.

### Lynx on Linux

Run `mix setup` after a fresh checkout or replacing dependencies. It fetches
the locked dependencies and applies a one-line change to the downloaded
Lynx 0.3.0 worker on Linux. The worker uses Lean's `forceExit` after flushing
its result to avoid a [shutdown deadlock](https://sourceware.org/pipermail/glibc-bugs/2024-June/057253.html)
while another thread reads stdin. Proof checking is unchanged.

When upgrading Lynx, retest the unmodified worker with
`LYNX_CACHE=0 mix test test/laws/lynx_test.exs` and remove the workaround
once that passes on Linux.

## License

Copyright 2026 Akash Manohar John.

Sipper is licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) for copyright attribution.
