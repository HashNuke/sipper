# Sipper

[![Elixir 1.19+](https://img.shields.io/badge/Elixir-1.19%2B-4B275F)](https://github.com/HashNuke/sipper/blob/main/mix.exs)
[![GitHub Actions](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)
[![Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue)](https://github.com/HashNuke/sipper/blob/main/LICENSE)

Sipper is a pure Elixir library for SIP signaling. Use it to register with
a SIP peer, place calls and handle incoming invitations from a loopback
peer. Sipper manages Digest authentication, retransmissions, dialogs and
offer/answer timing. Your application supplies and interprets the SDP
bytes and handles audio, video and RTP.

**Start one managed account per identity.** The same account can place
calls and receive invitations on its UDP port. For individual SIP
transactions, see the [low-level client and migration guide](docs/low-level.md).

[First call](#make-a-call-with-asterisk) · [Incoming calls](#receive-calls-on-the-same-account) · [Registration](#register-only-when-needed) · [Protocol support](#protocol-support)

## Installation

Sipper requires Elixir 1.19 or later. Add the
[Hex package](https://hex.pm/packages/sipper) to your Mix dependencies.

```elixir
{:sipper, "~> 0.5.0"}
```

Run `mix deps.get` in your application. Version 0.5.0 includes the opt-in
incoming listener for a pinned loopback UDP peer, prepared outbound attempts
and `Sipper.Client.await_response/2`. When upgrading from 0.1.0, account for
the new one-second admission limit on `Sipper.call/3`. Setup and ringing
timers still apply after admission. See the [changelog](CHANGELOG.md).

The standalone Asterisk example below requires a repository checkout.
It uses a local path dependency and leaves your application unchanged.

## Make a call with Asterisk

With Docker running, execute these commands from the Sipper repository root.
The [local Asterisk lab](https://github.com/HashNuke/sipper/blob/main/dev/asterisk/README.md)
leases a loopback account for the test run. No carrier credentials or
media pipeline are needed.

```sh
scripts/asterisk start
scripts/asterisk status
scripts/asterisk example-test test/first_call_test.exs
```

Expect **two passing tests**. The first calls extension 600 at
`127.0.0.1:15060` without registering, receives an SDP answer and hangs up.
The second registers, refreshes and removes a binding, then checks that
a replacement account cannot reuse the old handle.

### Follow the call

This excerpt runs inside the [standalone ExUnit project](https://github.com/HashNuke/sipper/blob/main/examples/managed/test/first_call_test.exs).
The test process administers the account and owns the call.
[TrunkExample.Lab](https://github.com/HashNuke/sipper/blob/main/examples/managed/lib/lab.ex)
supplies the leased account, extension 600 and a fixed PCMU offer.

```elixir
alias TrunkExample.Lab

account = start_supervised!({Sipper, admin: self(), account: Lab.account()})
monitor = Sipper.monitor(account)

try do
  {:ok, call} = Sipper.call(account, Lab.target(), offer: Lab.offer())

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

`{:ok, call}` means the account admitted the request. Wait for
`{:connected, leg}` before treating it as connected. This lab has one
answering leg. When a peer forks a call, keep each answer by leg and
give your media stack the answer for the selected leg.

### Configure your application

Use `Sipper.start_link(account: options)` from a linked owner, or add
`{Sipper, admin: admin_pid, account: options}` to your supervision tree.
Choose a long-lived administrator and a temporary owner for each call.
The administrator closes the account. The process that calls
`Sipper.call/3` receives its events and controls the call.

Here is how the lab builds `options`. The runner sets the environment for
its own process tree. The credential stores the password variable's name
and limits its use to the given origin service and realm. The lab profile
enables MD5 for this fixture.

```elixir
user = System.fetch_env!("SIPPER_ASTERISK_USER")
peer = "127.0.0.1:15060"

credential =
  Sipper.Credential.new!(
    scope: :origin,
    service: "sip:#{peer}",
    realm: "asterisk",
    username: user,
    source: {:env, "SIPPER_ASTERISK_PASSWORD"}
  )

options = [
  aor: "sip:#{user}@#{peer}",
  registrar: "sip:#{peer}",
  next_hop: {{127, 0, 0, 1}, 15060},
  profile: :loopback_lab,
  credentials: [credential]
]
```

### Handle timeouts and termination

`Sipper.call/3` waits up to one second for admission. Setup and ringing
have separate deadlines. When `Sipper.call/3` or `Sipper.submit_call/4`
returns `{:error, %Sipper.Error{} = error}`, check `error.kind` for
`:withdrawn` or `:admission_unknown`.

| Outcome | What the owner should do |
| --- | --- |
| Local validation error | Fix the rejected input before submitting again. |
| `:withdrawn` | No INVITE was authorized. Release the attempt's resources once. |
| `:admission_unknown` | Never redial automatically. Match late events using `Sipper.correlation(call) == error.correlation`. Wait for termination or account loss. |
| `{:ending, cause}` | Release application resources once, including on remote hangup. |
| `{:ended, cause, cleanup}` | Record the cleanup outcome. |
| Account `:DOWN` before termination | Release resources if `:ending` never arrived. Treat cleanup as unconfirmed and monitor the new PID after restart. |

To correlate events before submission, prepare a one-use attempt in the
call owner. Here `target` is the destination SIP URI and `offer` contains
the application's SDP bytes. The 1,000 ms budget includes admission and
authorization of the first INVITE write.

```elixir
attempt = Sipper.prepare_call(account)
ref = Sipper.correlation(attempt)
result = Sipper.submit_call(attempt, target, [offer: offer], 1000)
```

Only the creator can submit or withdraw. It can call `Sipper.withdraw(attempt)`
before submission or after submission returns. Explicit withdrawal returns
the atom `:withdrawn` if no write can occur. After authorization it requests
cancellation and returns an `:admission_unknown` error. A synchronous
submission timeout attempts withdrawal automatically. See the [supervised owner](https://github.com/HashNuke/sipper/blob/main/examples/managed/README.md)
for handling late events and retaining incomplete cleanup references.

## Receive calls on the same account

Incoming calls are disabled by default. From the account administrator,
monitor the account and enable one direct loopback UDP peer. Here the
administrator also acts as the dispatcher.

```elixir
monitor = Sipper.monitor(account)
peer_address = {{127, 0, 0, 1}, 15060}
{:ok, local_port} = Sipper.listen(account, self(), peer_address, [])
```

The peer sends an INVITE to the existing `local_port` with an SDP offer
and a direct Contact matching the pinned peer. The reported From header
is unverified. This profile excludes proxies and public carrier traffic.

1. The dispatcher receives `{:sipper_incoming, invitation, admission}`.
   It can ring with `Sipper.ring(invitation)` or decline with
   `Sipper.decline(invitation, :busy)`.
2. To accept, start a supervised owner with the invitation and admission
   data. Call `Sipper.assign(invitation, owner_pid)` from the dispatcher.
3. On `{:sipper_invitation, ^invitation, :assigned}`, the new owner calls
   `Sipper.accept(invitation, answer_bytes)`. It waits for
   `{:sipper_invitation, ^invitation, :connected}` after ACK.
4. Keep the invitation for `Sipper.hangup(invitation)` and the terminal
   events. If the account goes down first, cleanup is unconfirmed.

Use `Sipper.answer(call, exchange, body)` for a pending SDP exchange on
a call. See the [incoming dispatcher example](https://github.com/HashNuke/sipper/blob/main/examples/managed/README.md#incoming)
for assignment and cleanup.

## Register only when needed

Startup sends no REGISTER. Registration alone leaves incoming calls
disabled. If your peer needs a contact binding, use this ExUnit sequence
while the account is open. The process that registers owns the binding.

```elixir
{:ok, binding} = Sipper.register(account, refresh: :manual)
assert_receive {:sipper_registration, ^binding, {:registered, grant}}, 5000
assert grant.expires > 0
:ok = Sipper.refresh(binding)
assert_receive {:sipper_registration, ^binding, {:refreshed, _}}, 5000
:ok = Sipper.unregister(binding)
assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
```

## Protocol support

| SIP feature | Managed client support |
| --- | --- |
| OPTIONS and call control | Probe a service, place a call, cancel while ringing or hang up. Each operation has an owner. Forked calls select one leg and retire the others with the required ACK and BYE. |
| Bounded submission | [Prepare an attempt](#handle-timeouts-and-termination) to correlate events before submission and bound first-write authorization. |
| Incoming INVITE | [Opt in](#receive-calls-on-the-same-account) for one direct loopback UDP peer. Disabled by default (405). |
| Registration | REGISTER with manual or automatic refresh, grant expiry and explicit removal. Configure a registrar separately from the account identity. Sipper rejects malformed registrar settings at startup. |
| SIP Digest | Scope credentials by service, realm and origin or proxy. The holder reads an environment variable when signing. SHA-256 and SHA-512-256 families are enabled by default. The loopback lab enables MD5 explicitly with `profile: :loopback_lab`. |
| Transactions and transport | UDP with retransmission and `rport`, TCP and TLS streams. Handle timeouts, late responses, retransmitted finals and CANCEL crossing a successful INVITE. |
| SDP offer and answer | Send an initial offer or delegate a delayed answer to an application responder. Sipper tracks outstanding exchanges, preview answers and the answer due in ACK or PRACK. |
| TLS and SIPS | Outbound TLS 1.3 with certificate and SIP domain verification, SNI and connection reuse by service identity. Secure routes fail closed on downgrade. Inbound requests use existing connections. No inbound TLS listener is provided. |
| DNS discovery | Set `routing: :rfc3263` for service lookup and failover. OPTIONS route events report attempt number and transport. Initial INVITE can advance to another candidate. Dialog requests follow learned routes. |
| Target refresh and re-INVITE | Use `Sipper.reoffer(call, body)` on a confirmed call. Respond to incoming changes through the application. After 491, renew the request after the retry interval if it is still needed. |
| Reliable provisional responses | Set `reliable: :supported` or `reliable: :required` for 100rel. Sipper sequences PRACK per fork. The application supplies any required answer. Wait for `{:connected, leg}` before treating the call as connected. |
| UPDATE | Enable `update: true` and check for peer `Allow: UPDATE`. On an early leg, wait for the reliable offer/answer exchange and PRACK to finish. Use `Sipper.update(call, leg, offer: body)` on the eligible leg or pass `offer: :none` for a bodyless request. Omitting `offer:` sends nothing. |
| Session timers | Configure `session_timer:` on the account or call to negotiate an interval and refresher. Sipper handles 422 retries, refresh and expiry. Reusing the local offer for re-INVITE requires explicit consent. |
| SIP Outbound | Register through approved edges with automatic renewal. UDP uses STUN and streams use CRLF keepalives. Recover failed flows independently and reuse live flows and compatible Service-Route entries for new requests. |
| Blind transfer | Pin one peer for verified TLS or loopback lab UDP. Enable `transfer: true` on the call. Outgoing `Sipper.refer(call, target)` requires a confirmed dialog, a matching live Outbound GRUU, the remote GRUU and peer `tdialog` support. Acceptance and target outcome are separate. A failed REFER can end without acceptance. A configured `refer_owner` can accept or decline a matched referral. Attended transfer remains disabled. |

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
Make sure `elan` and `lake` are on PATH. From the repository root, run

```sh
bin/setup-tests
mix check
```

The setup script installs Hex if needed, fetches locked dependencies,
checks Lynx against `lean-toolchain`, installs the pinned Lean toolchain
and compiles the test dependencies. The first build may take several minutes.
Run `mix test --only laws` for proofs alone.

For integration tests on Linux with Docker, use `bin/setup-tests --asterisk`
to prepare the same environment and start the loopback peer. Run
`scripts/asterisk test` and stop the peer with `scripts/asterisk stop`
when finished. Leave a shared peer running if others are using it.

Both CI jobs use this script. They share a cache of locked dependencies
and the compiled Lynx runner. Each run checks Sipper’s proofs afresh.
The Asterisk job also caches Docker build layers.

### Lynx on Linux

The setup script runs `mix setup`. It fetches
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
git push origin v0.5.0
mix hex.publish
```

`bin/release` creates only the local tag. Check the package contents before
confirming publication. Verify the release on Hex and its documentation on
HexDocs. If publishing needs a retry, use the same tagged checkout.

## License

Copyright 2026 Akash Manohar John.

Sipper is licensed under the [Apache License, Version 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE).
See [NOTICE](https://github.com/HashNuke/sipper/blob/main/NOTICE) for copyright attribution.
