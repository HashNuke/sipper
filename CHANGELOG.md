# Changelog

## Unreleased

### Added

- Configure private PBX accounts with `tls_source_port: :advertised` and
  `dialog_routing: :private_pbx`. Both settings are opt-in.
- Accept IPv6 listener peers and support up to 1024 endpoints with
  `:peer_limit`. The default remains 64.

- Allow MD5 Digest on a direct TLS account with `:digest_md5_tls` and mark a
  registration Contact with `:explicit_tls_transport`. Existing names still work.
- Add `:digest_md5_unencrypted` for explicitly selected UDP or TCP accounts
  with a fixed next hop. The standard profile still rejects MD5.
- Enable restricted TLS 1.2 per account with `tls: [allow_tls_1_2: true]`.
  TLS accounts still require TLS 1.3 by default.
- Require ML-KEM-1024 and ML-DSA-87 on TLS 1.3 with
  `tls: [post_quantum: :required]`. See [peer compatibility](docs/peer-compatibility.md).

### Changed

- Development and CI use Elixir 1.20.5 and OTP 29.1.3. Update typespecs
  using `Sipper.Discovery.record()` to `Sipper.Discovery.dns_record()`
  to avoid the new built-in type name.

### Fixed

- Preserve a third loose route behind a verified UDP proxy pair on inbound
  calls with `:loose_proxy` routing.
- Send authenticated ACKs through a fixed UDP proxy that records both
  interfaces when `transport: :udp` and `dialog_routing: :pinned_proxy`
  are explicit. Standard routing keeps its original credential checks.

- Report certificate hostname mismatches on OTP 29 as `:tls_identity`
  instead of a generic `:tls_handshake` error.

## 0.7.2 - 2026-12-16

### Added

- Choose an automatic refresh percentage of the registrar's actual grant
  and opt into periodic CRLF ping and pong on a direct TLS registration.
  If the monitored stream fails, Sipper reports the loss and retires
  queued refreshes, even if the last renewal failed.

## 0.7.1 - 2026-12-15

### Changed

- Expire cached ACKs by INVITE so Timer M no longer scans ACKs for unrelated calls.

## 0.7.0 - 2026-12-15

### Added

- Return paired Record-Route entries to a fixed, named TLS proxy with the account option `dialog_routing: :pinned_proxy`.

- Support a legacy REGISTER Contact on direct TLS with `contact_profile: :legacy_tls` and a loose IPv4 tail behind a verified TLS proxy pair.

- Set an authorized E.164 `:calling_number` on a direct TLS account independently of its registration identity.

- Admit incoming calls on an active TLS registration with `Sipper.listen/3` and `:binding`. Admissions report `:reported_to`, `:transport` and `:verified_identity`.

- Opt in to legacy MD5 Digest for a direct, verified TLS account with `profile: :tls_legacy_digest`. The standard profile still requires SHA.

- Resolve managed Digest passwords from an application store with `Sipper.CredentialResolver`.

- Configure incoming IPv4 UDP peers with `Sipper.listen/3`. A trusted loose router can record one or both interfaces while each dialog stays bound to the peer that sent its INVITE.

## 0.6.1 - 2026-12-15

### Fixed

- Show the Hex dependency in the README and HexDocs installation example.
- Allow the pre-ACK BYE test to observe retransmission within the drain window.

## 0.6.0 - 2026-12-15

### Added

- Use `Sipper.Call.message()` to type managed call messages.
- Start supervised outbound calls with `Sipper.CallOwner.start_call/4`.
  The calling session receives events and can cancel or hang up with
  `Sipper.CallOwner.hangup/1`. Each temporary worker owns one call.

### Changed

- Find call setup, registration, Asterisk examples and protocol support in
  focused guides linked from the README and included in HexDocs.
- Prepare the test dependencies and pinned Lean toolchain with `bin/setup-tests`.
  Add `--asterisk` to start and check the local integration peer.

### Fixed

- Reject a second UDP endpoint on an occupied local address and port.
  Managed accounts now return a typed `:unreachable_bind` error when a UDP
  or TCP bind fails and release any listeners opened during that startup.

## 0.5.0 - 2026-12-15

### Added

- Run a first managed call with the Asterisk lab and follow the low-level migration guide.
- Use `Sipper.Client.await_response/2` to distinguish a local wait timeout from
  transaction expiry. The existing raw waits keep their original results.
- Use named managed options and events. Omitting the `offer:` option on UPDATE returns an error.
- Inspect named result types for raw dialing, ACK failures and delayed answers.
- Opt in to incoming INVITEs from one pinned loopback UDP peer. Ring or decline
  invitations with bounded dispatch, expiry and cancellation.
- Assign an incoming call to one owner and supply an opaque SDP answer.
  Receive ACK, hangup and cleanup outcomes through the account.
- Prepare an outbound attempt, correlate it before submission and withdraw
  it against first INVITE write authorization.
- Run the standalone supervised owner example against loopback UDP peers.

### Changed

- Show how one managed account handles both call directions and which examples require a checkout.
- Bound ordinary call admission to one second. Existing call setup and
  ringing timers still apply after admission.

### Fixed

- Retire the call worker normally after losing a private PRACK reply during failover.
- Settle each incoming example attempt once across assignment and account loss.
- Report uncertain delivery when the account disappears after dispatching
  a PRACK, re-INVITE or UPDATE answer.
- Preserve supervised owner correlation on uncertain assignment and return
  typed command errors after the child exits.
- Stop new outbound candidates on owner loss, cancel on provisional responses
  during account stalls and report lost answer replies as uncertain.
- Reject unsupported account names before bounded call admission.
- Keep account shutdown bounded while the endpoint installs a listener.
- Preserve INVITE replay and local hangup confirmation when a peer ends a
  call early or both parties hang up together.
- Reject unsupported required bodies on in-dialog BYE and OPTIONS before
  changing the call or its remote sequence.

## 0.1.0 - 2026-12-14

### Added

- Register with a SIP peer, refresh or remove a binding, and probe availability with OPTIONS.
- Place outbound calls, receive progress and answer events, cancel ringing calls and hang up established dialogs.
- Use Digest authentication, UDP, TCP, TLS and DNS service discovery.
- Negotiate re-INVITE, reliable provisional responses, UPDATE and session timers. Use SIP Outbound and blind transfer with compatible peers.
- Pass SDP bytes between Sipper and your media application. Use the low-level client for direct transaction control.

The managed account supports outbound calls and requests within those dialogs.
Registration alone does not enable incoming calls.
