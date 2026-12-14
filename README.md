# Sipper

[![Elixir 1.19+](https://img.shields.io/badge/Elixir-1.19%2B-4B275F)](https://github.com/HashNuke/sipper/blob/main/mix.exs)
[![GitHub Actions](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)
[![Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue)](https://github.com/HashNuke/sipper/blob/main/LICENSE)

**Add SIP calling to your Elixir application.**

Sipper is a pure Elixir SIP signaling library for building calling applications
with Membrane or your preferred media stack. Register with a SIP peer, place
calls, cancel while ringing, and end established calls. Sipper handles Digest
authentication, retransmissions, dialogs, and when an SDP offer or answer is due.

## Highlights

- **Authenticated registration** with refresh and explicit removal.
- **Opt-in incoming calls** from one direct loopback UDP peer.
- **Outbound call control** with ringing, cancellation, and hangup.
- **SIP transaction handling** with retransmission, timeout, and fork handling.
- **Media stack of your choice** with SDP bytes passed through to your application.
- **Tested with independent SIP peers** including Asterisk and SIPp.

See the [supervised owner example](examples/managed/README.md) for a
runnable loopback consumer. It handles incoming assignment, provisional
answers on two outbound forks, cancellation and account loss.

## Protocol support

The managed client places outbound calls and handles requests on their early
and confirmed dialogs. The application supplies SDP bytes, chooses the media
format and owns the media pipeline. Registration does not enable incoming
calls. To receive calls in the loopback lab, the account administrator
calls `Sipper.listen(account, dispatcher, {{127, 0, 0, 1}, peer_port})`.
It returns the account’s UDP port. The peer must send an initial SDP offer
and a direct Contact at that address and port. The reported From header
is unverified. This profile excludes proxies and public carrier traffic.

| SIP feature | Managed client support |
| --- | --- |
| OPTIONS and call control | Probe a service, place a call, cancel while ringing or hang up. Each operation has an owner. Forked calls select one leg and retire the others with the required ACK and BYE. |
| Bounded submission | `Sipper.call/3` waits up to one second for admission. For a known reference and a deadline through first-write authorization, use `prepare_call/1`, `correlation/1` and `submit_call/4`. Withdrawal after authorization requests cancellation and reports uncertainty. Never automatically redial an uncertain call. |
| Incoming INVITE | Disabled by default (405). The dispatcher can ring, decline or assign one owner. The owner supplies answer bytes with `Sipper.accept/2`. Wait for `:connected` after ACK. Either party can hang up. |
| Registration | REGISTER with manual or automatic refresh, grant expiry and explicit removal. Configure a registrar separately from the account identity. Sipper rejects malformed registrar settings at startup. |
| SIP Digest | Scope credentials by service, realm and origin or proxy. The holder reads an environment variable when signing. SHA-256 and SHA-512-256 families are enabled by default. The loopback lab enables MD5 explicitly with `profile: :loopback_lab`. |
| Transactions and transport | UDP with retransmission and `rport`, TCP and TLS streams. Handle timeouts, late responses, retransmitted finals and CANCEL crossing a successful INVITE. |
| SDP offer and answer | Send an initial offer or delegate a delayed answer to an application responder. Sipper tracks outstanding exchanges, preview answers and the answer due in ACK or PRACK. |
| TLS and SIPS | Outbound TLS 1.3 with certificate and SIP domain verification, SNI and connection reuse by service identity. Secure routes fail closed on downgrade. Inbound requests use existing connections. No inbound TLS listener is provided. |
| DNS discovery | Set `routing: :rfc3263` for service lookup and failover. OPTIONS route events report attempt number and transport. Initial INVITE can advance to another candidate. Dialog requests follow learned routes. |
| Target refresh and re-INVITE | Use `Sipper.reoffer(call, body)` on a confirmed call. Respond to incoming changes through the application. After 491, renew the request after the retry interval if it is still needed. |
| Reliable provisional responses | Set `reliable: :supported` or `reliable: :required` for 100rel. Sipper sequences PRACK per fork. The application supplies any required answer. Wait for `{:connected, leg}` before treating the call as connected. |
| UPDATE | Enable `update: true` and check for peer `Allow: UPDATE`. On an early leg, wait for the reliable offer/answer exchange and PRACK to finish. Use `Sipper.update(call, leg, offer: body)` on the eligible leg or pass `:none` for a bodyless request. |
| Session timers | Configure `session_timer:` on the account or call to negotiate an interval and refresher. Sipper handles 422 retries, refresh and expiry. Reusing the local offer for re-INVITE requires explicit consent. |
| SIP Outbound | Register through approved edges with automatic renewal. UDP uses STUN and streams use CRLF keepalives. Recover failed flows independently and reuse live flows and compatible Service-Route entries for new requests. |
| Blind transfer | Pin one peer for verified TLS or loopback lab UDP. Enable `transfer: true` on the call. Outgoing `Sipper.refer(call, target)` requires a confirmed dialog, a matching live Outbound GRUU, the remote GRUU and peer `tdialog` support. REFER acceptance and target outcome arrive separately. A configured `refer_owner` can accept or decline a matched referral. Attended transfer remains disabled. |

Asterisk originates incoming calls and exercises authenticated outbound
calls, registration and refresh. SIPp checks the outbound caller identity,
dialog changes, forks and cancellation races. Independent DNS, UDP,
TCP and TLS peers exercise routing, flow recovery and transfer. These
checks cover the client profiles above. Carrier interoperability depends
on the provider's configuration.

The [standalone Morse application](https://github.com/HashNuke/sipper/blob/main/dev/morse/README.md#managed-call) checks
decoded audio across a bridged call. The demonstration has seen intermittent
timing and decoding misses.

## Quick start

Add Sipper to your Mix project's dependencies. It requires Elixir 1.19 or later.

```elixir
{:sipper, "~> 0.1.0"}
```

### Check your SIP peer

In `iex -S mix`, use a local SIP account to send OPTIONS. Set
`SIPPER_ASTERISK_USER` and `SIPPER_ASTERISK_PASSWORD` before starting IEx.
The [Asterisk setup](https://github.com/HashNuke/sipper/blob/main/dev/asterisk/README.md) describes the local peer.

```elixir
alias Sipper.Client

user = System.fetch_env!("SIPPER_ASTERISK_USER")
password = System.fetch_env!("SIPPER_ASTERISK_PASSWORD")
peer = "127.0.0.1:15060"
credentials = [username: user, password: password]

{:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

{:ok, ref} =
  Client.options(client, "sip:600@#{peer}",
    from_uri: "sip:#{user}@#{peer}",
    user: user,
    credentials: credentials
  )

{:ok, %{status: 200}} = Client.await(ref)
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

### Place a call

Pass the SDP offer produced by your application’s media stack as `offer_sdp`.
`dial/3` completes the initial SIP handshake and returns the peer’s answer.
Give `answer_sdp` to your media stack to start the audio.

```elixir
{:ok, %{dialog: dialog, answer: answer_sdp}} =
  Client.dial(client, "sip:600@#{peer}",
    from_uri: "sip:#{user}@#{peer}",
    user: user,
    credentials: credentials,
    body: offer_sdp
  )
```

The raw client leaves late responses in the calling process’s mailbox.
A local timeout returns the INVITE reference and the result of attempting
CANCEL. A 200 can still arrive. Keep the reference, use `Client.await_event/2`
to receive later responses and ACK each new successful dialog with
`Client.ack/3`. Send BYE for every unwanted dialog. The endpoint replays
a cached ACK for duplicate successes. Keep application messages outside
the `{:sipper, ref, event}` envelope because an unexpected event can end
the wait without cancelling the INVITE.

When the call is finished, end the dialog.

```elixir
{:ok, ref} = Client.bye(client, dialog, credentials: credentials)
{:ok, %{status: 200}} = Client.await(ref)
```

## Moving a script to a supervised account

`Sipper.Client` keeps the low-level endpoint PID and sends
`{:sipper, ref, event}`. The default wait is five seconds. A local wait
timeout returns `{:error, :timeout}`. A transaction timeout received by
`Client.await/2` returns `{:ok, {:timeout, reason}}`. Registration returns
a snapshot. A delayed offer can return
`{:needs_answer, %{ref: ref, response: response, offer: bytes}}` from
`Client.dial/3`. Supply the application answer with
`Client.answer(client, ref, response, answer_bytes)` to send the ACK.

For new calls, supervise one account per identity with an explicit local
administrator. Give each unnamed child a distinct supervisor ID. For example,
the following probe uses a peer that accepts unauthenticated OPTIONS.

```elixir
account = [aor: "sip:600@127.0.0.1", next_hop: {{127, 0, 0, 1}, 15060}]
child = {Sipper, name: :desk_phone, account: account, admin: self()}
{:ok, supervisor} = Supervisor.start_link([child], strategy: :one_for_one)
ua = Process.whereis(:desk_phone)
monitor = Sipper.monitor(ua)
{:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1", auth: :none)

receive do
  {:sipper_options, ^probe, result} -> result
  {:DOWN, ^monitor, :process, ^ua, _reason} -> :account_stopped
end
```

Startup sends no REGISTER. Configure scoped `Sipper.Credential` entries
with environment locators when authentication is required. Keep passwords
out of supervisor arguments. The consumer owns the call and media lifecycle.
See the [managed example](https://github.com/HashNuke/sipper/blob/main/dev/morse/README.md#managed-call) for answer
delivery and hangup. Keep each existing dialog on its original endpoint.
Let the managed account send its own ACKs. Drain with `Sipper.close(ua)`
before `Supervisor.stop(supervisor)` and monitor the new PID after a restart.

## Development

Install Erlang and Elixir from `.tool-versions` and [Elan](https://github.com/leanprover/elan).
Make sure `lake` is on PATH. The project pins Lean in `lean-toolchain`.

```sh
mix local.hex --force
bin/setup-tests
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

## Releases

Keep user-facing changes under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md).
Create that heading with the first change after a release. Run
`bin/bump-version patch`, `minor` or `major` with Python 3, then update the
installation example if needed. Rename the heading to `## X.Y.Z - YYYY-MM-DD`
and commit the version, release notes and any README updates together.

From a clean checkout with Hex publishing access, run the following commands.
Replace the example tag with the version in `mix.exs`.

```sh
bin/setup-tests
mix hex.publish --dry-run --yes
mix check
bin/release
git push origin v0.1.0
mix hex.publish
```

`bin/release` creates only the local tag. Check the package contents before
confirming publication. Verify the release on Hex and its documentation on
HexDocs. If publishing needs a retry, use the same tagged checkout.

## License

Copyright 2026 Akash Manohar John.

Sipper is licensed under the [Apache License, Version 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE).
See [NOTICE](https://github.com/HashNuke/sipper/blob/main/NOTICE) for copyright attribution.
