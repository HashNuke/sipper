# Sipper

[![Elixir 1.19+](https://img.shields.io/badge/Elixir-1.19%2B-4B275F)](https://github.com/HashNuke/sipper/blob/main/mix.exs)
[![GitHub Actions](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)
[![Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue)](https://github.com/HashNuke/sipper/blob/main/LICENSE)

**Add SIP calling to your Elixir application.**

Sipper is a pure Elixir SIP signaling library for building calling applications
with Membrane or your preferred media stack. Register with a SIP peer, place
calls, cancel while ringing, and end established calls. Sipper handles Digest
authentication, retransmissions, dialogs, and when an SDP offer or answer is due.

## Install and make a call

Use Elixir 1.19 or later. To follow this guide, add your Sipper checkout
to the consuming application's Mix dependencies and run `mix deps.get`.

```elixir
{:sipper, path: "../sipper"}
```

The published dependency `{:sipper, "~> 0.1.0"}` supports managed outbound
calls. The one-second admission bound, prepared attempts, incoming listener
and raw response adapter described here are newer than 0.1.0.

**Start one managed account per identity.** Use `Sipper.start_link/1` from
a linked owner or supervise the account with an explicit administrator.
The same account handles outbound calls and optional inbound invitations.
Use [Sipper.Client](docs/low-level.md) when you need individual transactions.

### Try it with Asterisk

From this checkout, use the [local Docker lab](https://github.com/HashNuke/sipper/blob/main/dev/asterisk/README.md).
The runner leases one loopback account and supplies its credentials only
to the test process. No carrier or media pipeline is needed.

```sh
scripts/asterisk start
scripts/asterisk status
scripts/asterisk example-test test/first_call_test.exs
```

The [standalone test](https://github.com/HashNuke/sipper/blob/main/examples/managed/test/first_call_test.exs)
uses [TrunkExample.Lab](https://github.com/HashNuke/sipper/blob/main/examples/managed/lib/lab.ex)
for the account, destination and a fixed PCMU offer. It calls extension
600 on 127.0.0.1:15060. The application supplies the SDP bytes and
receives the peer's answer. Sipper does no media processing.

The lab builds these account options from the leased environment.
Only the credential locator goes into the child specification.
The loopback profile permits the fixture's MD5 challenge.

```elixir
user = System.fetch_env!("SIPPER_ASTERISK_USER")
peer = "127.0.0.1:15060"
credential = Sipper.Credential.new!(
  scope: :origin, service: "sip:#{peer}", realm: "asterisk",
  username: user, source: {:env, "SIPPER_ASTERISK_PASSWORD"}
)
options = [aor: "sip:#{user}@#{peer}", registrar: "sip:#{peer}",
           next_hop: {{127, 0, 0, 1}, 15060}, profile: :loopback_lab,
           credentials: [credential]]
```

Here is the single-leg call in ExUnit. The test process owns the call
and administers the supervised account. In an application, use a long-lived
admin PID and a temporary owner for each call.

```elixir
account = start_supervised!({Sipper, admin: self(), account: options})
monitor = Sipper.monitor(account)

try do
  offer = TrunkExample.Lab.offer()
  {:ok, call} = Sipper.call(account, "sip:600@#{peer}", offer: offer)
  assert_receive {:sipper_call, ^call, {:answer, leg, _, _, {"application/sdp", bytes}}}, 5000
  assert byte_size(bytes) > 0
  assert_receive {:sipper_call, ^call, {:connected, ^leg}}, 5000
  :ok = Sipper.hangup(call)
  assert_receive {:sipper_call, ^call, {:ending, :local}}, 2000
  assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5000
after
  :ok = Sipper.close(account, 40_000)
  assert_receive {:DOWN, ^monitor, :process, ^account, :normal}, 2000
end
```

### Ownership and failure

`Sipper.call/3` waits up to one second for admission. A returned handle
identifies the call while it rings. Use `Sipper.correlation(call)` to
match late events against the error's correlation reference. Local
validation errors reject the command. A `:withdrawn` error proves no
INVITE was authorized. On `:admission_unknown`, keep listening for settlement
or account loss. Never retry automatically.

For correlation before submission, use `Sipper.prepare_call(account)`,
`Sipper.correlation(attempt)` and `Sipper.submit_call(attempt, target,
[offer: offer], 1000)`. The budget extends through authorization of the
first write. Only the creator can submit or withdraw. It can call
`Sipper.withdraw(attempt)` before submission or after the call returns.
A synchronous timeout attempts withdrawal. After authorization, withdrawal
requests cancellation and reports uncertainty.

Use the [supervised owner](https://github.com/HashNuke/sipper/blob/main/examples/managed/README.md)
for multiple forks, remote BYE and account loss. Keep each answer by leg.
Release resources once on `:ending` and record cleanup on `:ended`. If
the monitored PID goes down first, cleanup is unconfirmed. Keep references
from a `:drain_incomplete` error. A replacement account needs a new monitor.

### Register only when needed

Startup sends no REGISTER. The lab accepts authenticated calls to 600
without registration. If the peer needs a contact binding, run this
while the account is open, from the process that will own the binding.

```elixir
{:ok, binding} = Sipper.register(account, refresh: :manual)
assert_receive {:sipper_registration, ^binding, {:registered, grant}}, 5000
assert grant.expires > 0
:ok = Sipper.refresh(binding)
assert_receive {:sipper_registration, ^binding, {:refreshed, _}}, 5000
:ok = Sipper.unregister(binding)
assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
```

### Receive on the same account

The admin pins a peer such as `{{127, 0, 0, 1}, 15060}` with
`Sipper.listen(account, dispatcher, peer_address, [])`. The result
includes the existing UDP port. The dispatcher can ring,
decline or assign the invitation to a supervised owner. That owner uses
`Sipper.accept(invitation, answer_bytes)`, waits for the ACK-driven
`:connected` event and keeps the invitation for `Sipper.hangup/1`.
Use `Sipper.answer(call, exchange, body)` for a pending offer on a call.
Registration alone leaves incoming calls disabled.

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
