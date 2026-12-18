# Managed outbound calls

Start one account per SIP identity. One account can serve several
calls at once.

## Configure your application

Use `Sipper.start_link(account: options)` from a linked owner, or add
`{Sipper, admin: admin_pid, account: options}` to your supervision tree.
Choose a long-lived administrator and an owner that lives for the duration of each call.
The administrator closes the account. The process that calls
`Sipper.call/3` receives its events and controls the call.

For application-managed secrets, implement `Sipper.CredentialResolver` and
pass `source: {:resolver, MyApp.SIPPasswords, record_id}` to
`Sipper.Credential.new!/1`. Use a non-secret binary record ID. The callback
`fetch_password/1` returns `{:ok, password}` or `:error`. Sipper consults
the store for each matching challenge, so later signatures pick up a
rotated password. Keep lookups fast because the account signs serially.
Failed lookups end authentication with `:auth_unavailable`.

See [peer compatibility](peer-compatibility.md) for transport choices.
When a registrar only offers MD5 Digest, an account can opt in with
`profile: :digest_md5_tls`, `transport: :tls` and direct routing. Use
a dedicated account and scope each credential to that service and realm.
This compatibility setting keeps certificate verification and prefers
SHA when offered. [RFC 8760 §4](https://www.rfc-editor.org/rfc/rfc8760.html#section-4)
discourages MD5. Remove the setting when the peer supports SHA. It has
no effect on media, which your application must protect separately.

Here is how the [Asterisk lab](asterisk.md) builds `options`. The runner
sets the environment for its own process tree. The credential stores the password variable's name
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

Start the account in the long-lived administrator and pass its PID to
your session processes.

```elixir
{:ok, account} = Sipper.start_link(account: options)
```

## Place a call

If your voice session already runs in its own process, it can own the call
directly. Forwarding a call handle to another process gives it no control.
In the session, use the account PID, a destination SIP URI and an SDP
offer from your media stack. For the Asterisk lab, the destination is
`"sip:600@127.0.0.1:15060"`.

```elixir
monitor = Sipper.monitor(account)
{:ok, call} = Sipper.call(account, target, offer: offer_sdp)
```

This shows successful admission. In an application, handle the error
outcomes below too. Keep the owner alive to receive messages. Match the
call handle in each message so events from other calls stay separate.

| Message | What to do |
| --- | --- |
| `{:sipper_call, ^call, {:answer, leg, _, _, {type, bytes}}}` | Keep each answer with its leg. The peer may fork the call. |
| `{:sipper_call, ^call, {:connected, leg}}` | Give the selected leg’s answer to your media stack. |
| `{:sipper_call, ^call, {:ending, cause}}` | Release media resources once. |
| `{:sipper_call, ^call, {:ended, cause, cleanup}}` | Record how the call ended and whether cleanup succeeded. |
| `{:DOWN, ^monitor, :process, ^account, reason}` | Settle outstanding calls and release remaining resources. |

Use `Sipper.hangup(call)` to cancel while ringing or end a connected
call. Keep handling events until termination or account loss. The
administrator can drain the entire account with `Sipper.close(account)`.

If a separate media worker fails and the session can no longer provide media,
have the owner call `Sipper.media_failed(call)` and wait for cleanup. The
application decides when to release devices and stop billing. A configured
responder receives offers in the same `Sipper.Call.message()` envelope.
A fallback process receives `{:sipper_fallback, call, event}` separately.

## Supervise a call

An HTTP request can finish while the destination is still ringing. If the
request owns the call, Sipper starts cleanup when that process dies. Send
the dial request to a long-lived application controller instead.

Add a named `DynamicSupervisor` to your application's children. Set
`max_children` to the number of simultaneous calls your app can support.

```elixir
{DynamicSupervisor, strategy: :one_for_one, name: MyApp.Calls, max_children: 20}
```

From the controller, pass the account PID, destination and your SDP bytes
to `Sipper.CallOwner`. Monitor the returned worker for unexpected exits.

```elixir
{:ok, owner} = Sipper.CallOwner.start_call(MyApp.Calls, account, target, offer_sdp)
monitor = Process.monitor(owner)
```

Handle `{:error, :max_children}` by declining the request. No worker started.
On success the temporary worker prepares one attempt and submits it
asynchronously. It retains the call handle. Startup alone says nothing
about whether the destination has answered.

Each message matches `{:sipper_call_owner, ^owner, event}`. Store the owner PID
with the request. The worker forwards the [call events](#place-a-call) unchanged
and also reports preparation, admission errors and account loss.

| Event | Controller action |
| --- | --- |
| `{:prepared, ref}` | Save the attempt reference for correlation. |
| `{:rejected, error}` | Release resources and record the error. This attempt is over. |
| `{:admission_unknown, error}` | Keep listening for late events. Never redial automatically. |
| `{:answer, leg, _, _, description}` | Store the answer under this owner and leg. |
| `{:connected, leg}` | Start media with that leg’s answer. A final response may confirm a preview without repeating the SDP. |
| `{:ending, cause}` | Release media once. |
| `{:ended, cause, cleanup}` | Record the terminal outcome and retire the call. |
| `:account_down` | Release remaining resources and record unconfirmed cleanup. |

When the user hangs up, route the command back to the same controller.

```elixir
Sipper.CallOwner.hangup(owner)
```

Only that controller can issue commands. Hangup waits behind an in-flight
submission. The worker withdraws a pending attempt or hangs up an admitted
call. Keep listening after acceptance. A `:stale_handle` means the worker is
gone. If delivery is uncertain, wait for the outcome without retrying.

After a terminal report, call `Process.demonitor(monitor, [:flush])`.
If the worker goes down first, release remaining resources and record
cleanup as unconfirmed. Use a replacement account PID only for new calls.
If the controller dies, its workers stop and Sipper handles owner loss.
A worker crash never automatically redials.

See the [live Asterisk example](https://github.com/HashNuke/sipper/blob/main/examples/managed/test/first_call_test.exs)
for the full exchange. Use [direct ownership](#place-a-call) for operations
such as answering new offers or reporting media failure.

## Handle timeouts and termination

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

## Assigned outbound number

A direct TLS account may set `calling_number: "+15550001000"` alongside
`:aor`. Use a number authorized by the service provider. Sipper checks
E.164 syntax. The application and carrier authorize use of the number.

For an account with `aor: "sip:login@voice.example.test"`, the initial
INVITE uses `sip:+15550001000@voice.example.test` in From. Registration,
Digest credentials and Contact keep the login identity. Omitting the option
keeps the normal account identity. An individual call cannot override it.

The calling URI uses the account scheme and host without a port, URI
parameters or a user=phone marker. A named proxy reached by a fixed TLS
next hop is direct routing. DNS discovery and clear transports are excluded.

### Double Record-Route on a fixed proxy

Set `dialog_routing: :pinned_proxy` only for a provider that records both
sides of a proxy in every answered call. Use a direct TLS account
with a fixed IPv4 `next_hop` and a named `sip:` outbound proxy matching the
dialed service. Calls use proxy credentials only. Registration retains
its separate credentials.

For a UDP-only peer, explicitly set `transport: :udp` alongside
`dialog_routing: :pinned_proxy`. UDP provides no encryption or peer
authentication. The fixed address limits routing only. MD5 on UDP
requires the separate opt-in in [peer compatibility](peer-compatibility.md).

The returned route set must have two loose IPv4 entries with `r2=on` and
the caller's From tag in both `ftag` parameters. The outer address must
match the pinned peer. The Contact must be a SIP URI with an IPv4 host,
explicit port and `transport=udp`. This describes the far interface.
Sipper sends ACK and BYE over the configured transport to the fixed peer, preserving the
Contact and both Route entries. It never dials the internal UDP address.
Other dialog shapes fail closed. Use the default policy for other peers.
Remove `:pinned_proxy` when the provider supplies a Contact and route set
that pass the standard policy and a live call confirms ACK and BYE
delivery in both directions.
