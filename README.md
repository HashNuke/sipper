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

| SIP feature | Support |
| --- | --- |
| OPTIONS and outbound call control | Available. INVITE, ACK, CANCEL, and BYE against a configured peer (RFC 3261). |
| Registration | Available. REGISTER with explicit refresh and removal (RFC 3261). Managed registration remains in progress. Asterisk checks duplicate admission and a pinned IPv4 hop for a logical IPv6 registrar. The account validates binding ownership, serializes event delivery and rejects competing manual refreshes. Loopback registrars check complete Contact lists, grant expiry, IPv6 equivalence and removal evidence. Live Asterisk tests cover automatic renewal, manual expiry and authenticated removal during close. Scripted registrars exercise late grants, withdrawal before transmission and bounded cleanup. Managed REGISTER uses scoped challenge credentials and retains its retry budget across 423 responses. Managed registration acceptance remains open. Scripted peers check proxy routing, transport mismatches and duplicate Outbound reg-ids. |
| SIP Digest | Available. Managed accounts default to SHA-256 and SHA-512-256 families. Asterisk exercises MD5 with explicit `profile: :loopback_lab` on a loopback bind. Proxy challenges and SHA variants have scripted coverage (RFC 7616, RFC 8760). Managed calls resolve credentials for the challenged realm on demand. Asterisk covers disabled authentication and an unrelated unavailable realm. Managed INVITE challenges are acknowledged before retry. Signed ACKs check the original service and dialog hop, including private forks. TLS tests cover duplicate challenges in a single read and disconnect during a pending ringing decision. Wider managed policy review remains open. |
| SIP transactions | Available in the first client profile. Retransmissions, timeouts, forked responses, and late responses (RFC 3261, RFC 4320, RFC 6026). |
| UDP and symmetric response routing | Available. Supports `rport` (RFC 3581). |
| TCP | Managed calls use cancellable TCP setup and track the socket during the INVITE write. Loopback checks withdrawal and a 486 followed by ACK. Broader interoperability verification is open. |
| SDP offer and answer | The configured UDP client supports initial and delayed offers with application-supplied SDP (RFC 3264). Managed calls accept either bytes or a MIME and body pair. The managed calls and media checkpoint covers delayed offers with application-owned responders. Asterisk covers owner and responder loss, delayed decisions and drain with a reserved decline. SIPp checks per-fork previews, a final answer after 5.2 seconds and both fork ACKs and BYEs. The [standalone Morse application](dev/morse/README.md#managed-call) verifies decoded audio through 602 and media release on failure or remote hangup. SIPp also checks termination before the first provisional response, CANCEL followed by 487 or a crossing 200, and identical ACK replay after teardown. The audio demonstration has also seen intermittent timing and decoding misses. |
| TLS and SIPS | In progress. Managed OPTIONS over TLS 1.3 is accepted for the reviewed identity, trust, redirect, lifecycle and failover scope. An independent OpenSSL peer exercises service identity through SRV, certificate extension handling and failed handshakes. The OpenSSL peer also checks a direct SIPS INVITE with application-supplied SDP, ACK and BYE, plus cancellation after 180 with a 487 transaction ACK. Loopback tests cover incoming requests on early and confirmed dialog connections, ACK replay after reconnection and rejection of unrelated tagged requests. Direct TLS registration tests check registrar and proxy identities, advertised Contact and cancellation during a stalled handshake. TLS call and registration acceptance remains open. |
| DNS service discovery | In progress. RFC 3263 managed OPTIONS discovery, UDP/TCP failover, secure filtering/refusal, Retry-After suppression and bounded lookup are approved for the API-001 scope (managed OPTIONS only). Managed call tests cover cancellation during DNS, proxy lookup including secure SRV for SIP proxies on TLS accounts, and withdrawal of a queued INVITE. Initial managed INVITEs honor account suppression and can advance after a refused TCP or TLS connection. Two-peer tests exercise 503 after ringing, silent Timer B, TCP loss, fresh challenges and private PRACK cleanup across branches. Initial and signed INVITEs over 1,300 bytes skip UDP and use a remaining stream candidate when available. The managed resolver and OPTIONS retry checks passed review. Reviewed call cases cover pinned CANCEL and non-success ACK, ACK and BYE to a learned SRV service after a 503, and outstanding ACKs at Timer M. A failed learned TCP write leaves a healthy sibling eligible. |
| Target refresh and re-INVITE | In progress. Asterisk checks outbound re-INVITE answer delivery. Loopback cases exercise preview confirmation, target changes, ACK replay and rejection. After 491 the caller must renew intent once the 2.1–4 second guard expires. Direct outbound and inbound changes passed review, including a queued local request crossing a peer change. SIPp exercises an inbound change followed by refusal and checks the next BYE target. Loopback tests cover decision expiry, CANCEL, 491 and 500 collisions, and 2xx retransmission until ACK or timeout. Broader acceptance remains open. |
| Reliable provisional responses and PRACK | In progress. Local offers cover reliable 183, preview promotion, RAck correlation and in-order RSeq handling. The managed client reports 420 and 421 for 100rel without changing policy. Asterisk 601 exercises cancellation after a missing offer in reliable 180. SIPp checks an application-supplied PRACK answer, an INVITE final crossing the PRACK transaction and the subsequent empty ACK. A loopback relay drops the first PRACK and checks byte-identical retransmission and ACK replay while SIPp exercises forked RSeq, gap recovery, equal and differing answer copies, and a missing final answer. A UDP peer verifies exact application-supplied zero-port decline bytes in PRACK. Two TLS peers check independent SRV routing for PRACK and the final dialog, timeout during a stalled handshake, and typed TLS failures during fallback. The client rejects unmatched PRACK on the receiving transport. Initial outbound INVITE reliability passed review. Fork tests cover premature finals, ACK recovery through Timer M, declining PRACK before BYE, sibling selection and bounded drain. Final verification remains open. |
| UPDATE | In progress. Enable with `update: true` and use the selected early or connected leg in `Sipper.update(call, leg, offer: body)`. Use `:none` for a bodyless request. Asterisk covers both forms. SIPp checks both directions, including refusal and the next BYE target. Incoming offers use `:update_response`. Bodyless requests refresh the target without a media decision. SIPp exercises early changes after PRACK, 491 during a local offer and 500 with Retry-After during a peer offer. Final verification remains open. |
| Session timers | In progress. Asterisk checks the initial grant and automatic bodyless UPDATE. SIPp checks 422 retries and role changes. Confirmed dialogs track incoming and outgoing grants and expiry. Asterisk also checks opt-in re-INVITE fallback with the unchanged offer. Early UPDATE timers run per fork. Authenticated retries retain challenge history and use the latest dialog minimum. Final verification remains open. |
| SIP Outbound and flow recovery | In progress. Registration inherits approved edges and uses automatic renewal. Tests cover flow identity, Require negotiation, two UDP peers, 430 and 439, targeted cleanup and explicit preferred fallback. UDP probes use the registration socket. Loopback tests cover STUN retransmissions, mapping changes, sibling survival and recovery after 503. Independent peers check TCP sibling survival and stale closes after reconnect, UDP mapping changes after a 439, and TLS keepalives. REGISTER challenges select the approved edge for 407 and the registrar for 401. With RFC 3263 routing, named edges resolve on replacement and keep live renewals on their existing socket. OPTIONS and initial INVITE reuse matching live Outbound flows and preload compatible loose Service-Route rows. Established dialogs retain their own routes across renewal and removal. Active calls retain their original UDP socket during registration replacement. A two-hop Path test checks inbound OPTIONS and expiry. |
| Call transfer via REFER | In progress. In-dialog REFER and refer NOTIFY success/failure are covered. Loopback tests check dialog tags, REFER CSeq and retirement after a terminal notification. Outbound registration learns public and temporary GRUUs from the matching Contact. Calls with `transfer: true` advertise GRUU and Target-Dialog support and use a live registered GRUU for INVITE and target refresh. The legacy helper rejects GRUU dialogs. For a pinned loopback peer or verified TLS edge, the call owner can request blind transfer with `Sipper.refer(call, target)`. Acceptance and final action results arrive separately. A configured `refer_owner` can decline a matched request with `Sipper.decline_refer(transfer)` or start a separate call with `Sipper.accept_refer(transfer, offer: bytes)`. Sipper reports progress and the final status through NOTIFY. Subscription expiry leaves both calls independent. Attended transfer with Replaces remains disabled. |
| Inbound calling | Lab responder available. A production incoming-call API is open. |

Asterisk verifies UDP registration and outbound call control. SIPp covers
forked calls and cancellation races. The
[Morse audio example](dev/morse/README.md) verifies audio across a bridged call.

## Quick start

Add Sipper to your Mix project's dependencies. It requires Elixir 1.19 or later.

```elixir
{:sipper, github: "HashNuke/sipper"}
```

### Check your SIP peer

In `iex -S mix`, use a local SIP account to send OPTIONS. Set
`SIPPER_ASTERISK_USER` and `SIPPER_ASTERISK_PASSWORD` before starting IEx.
The [Asterisk setup](dev/asterisk/README.md) describes the local peer.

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
See the [managed example](dev/morse/README.md#managed-call) for answer
delivery and hangup. Keep each existing dialog on its original endpoint.
Let the managed account send its own ACKs. Drain with `Sipper.close(ua)`
before `Supervisor.stop(supervisor)` and monitor the new PID after a restart.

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
