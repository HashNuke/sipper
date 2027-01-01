# Changelog

## 0.8.1 - 2027-01-01

### Added

- Set `entry_limit` in `Sipper.listen/3` or `Sipper.listen/4` to allow between
  1 and 1,024 retained incoming invitations per listener. The default stays
  at 128 and `pending_limit` still bounds invitations awaiting a decision.

### Changed

- The README and HexDocs home page now use the new Sipper wordmark.

## 0.8.0 - 2026-12-18

### Added

- Accept exact IPv4 or IPv6 address and port pairs for incoming calls.
  Use separate listeners for each address family. Incoming calls remain
  opt-in with a default limit of 64 peers per listener. Set `peer_limit`
  to allow up to 1,024.
- Use `profile: :digest_md5_tls` for direct TLS accounts and
  `contact_profile: :explicit_tls_transport` for registration Contacts.
  The previous names `:tls_legacy_digest` and `:legacy_tls` remain aliases.
- Allow MD5 Digest over explicitly selected UDP or TCP with
  `profile: :digest_md5_unencrypted`, direct routing and a fixed numeric
  next hop. The standard profile still rejects MD5. Prefer TLS for public
  trunks because Digest does not encrypt signaling.
- Allow TLS 1.2 per account with `tls: [allow_tls_1_2: true]` using
  ECDHE and AES-GCM. TLS accounts still require TLS 1.3 by default.
- Require ML-KEM-1024 and ML-DSA-87 on TLS 1.3 with
  `tls: [post_quantum: :required]` on a compatible OTP 29 runtime.
  See [peer compatibility](docs/peer-compatibility.md).
- Support private Asterisk accounts that need a fixed TLS source port
  or a numeric TLS Contact. Opt in separately with
  `tls_source_port: :advertised` and `dialog_routing: :private_pbx`.

### Changed

- Rename `Sipper.Discovery.record()` to `Sipper.Discovery.dns_record()`
  to avoid a built-in type name on OTP 29. Update typespecs that reference
  the old name. Development and CI now use Elixir 1.20.5 and OTP 29.1.3.

### Fixed

- Accept a third loose route behind a verified UDP proxy pair with
  `routing: :loose_proxy`. This fixes rejected inbound Telnyx calls.
- Send authenticated ACKs and subsequent BYEs through the configured
  UDP proxy when it records both interfaces. Explicitly set
  `transport: :udp` and `dialog_routing: :pinned_proxy`. Standard routing
  keeps its existing credential checks.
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
