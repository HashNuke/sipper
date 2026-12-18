# Protocol support

| SIP feature | Managed client support |
| --- | --- |
| OPTIONS and call control | Probe a service, place a call, cancel while ringing or hang up. Each operation has an owner. Forked calls select one leg and retire the others with the required ACK and BYE. |
| Bounded submission | [Prepare an attempt](managed-calls.md#handle-timeouts-and-termination) to correlate events before submission and bound first-write authorization. |
| Incoming INVITE | [Opt in](incoming-calls.md) for a direct loopback peer, [trusted IPv4 or IPv6 UDP peers](incoming-calls.md#trusted-udp-peers) or an [active TLS registration](incoming-calls.md#calls-on-a-registered-tls-connection). Disabled by default (405). |
| Registration | REGISTER with manual or automatic refresh, grant expiry and explicit removal. Configure a registrar separately from the account identity. Sipper rejects malformed registrar settings at startup. |
| SIP Digest | Scope credentials by service, realm and origin or proxy. The holder consults an application resolver or environment variable when signing. SHA-256 and SHA-512-256 families are enabled by default. Direct TLS accounts can opt in to MD5 with `profile: :digest_md5_tls`. See [peer compatibility](peer-compatibility.md) for explicit UDP and TCP exceptions. The loopback lab enables MD5 explicitly with `profile: :loopback_lab`. |
| Transactions and transport | UDP with retransmission and `rport`, TCP and TLS streams. Handle timeouts, late responses, retransmitted finals and CANCEL crossing a successful INVITE. |
| SDP offer and answer | Send an initial offer or delegate a delayed answer to an application responder. Sipper tracks outstanding exchanges, preview answers and the answer due in ACK or PRACK. |
| TLS and SIPS | Outbound TLS 1.3 by default with certificate and SIP domain verification, SNI and connection reuse by service identity. Secure routes fail closed on downgrade. Inbound requests use existing connections. No inbound TLS listener is provided. [Account options](peer-compatibility.md) can allow restricted TLS 1.2 or require post-quantum TLS 1.3. |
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
