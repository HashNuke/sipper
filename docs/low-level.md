# Low-level SIP transactions

Use `Sipper.Client` for direct access to requests, responses and dialogs.
The process submitting an INVITE owns its transaction messages.
Even if another process requests cancellation, CANCEL events go to
the original INVITE recipient. Keep it
and the endpoint alive until every dialog and transaction is settled.
The examples below share one endpoint. Use a dedicated test account.

## Check your SIP peer

Use these fragments in a local script with separately provisioned
`SIPPER_ASTERISK_USER` and `SIPPER_ASTERISK_PASSWORD` environment variables.
The lease from `scripts/asterisk` is private to the runner and does not
populate a separate shell. Read the password inside each operation.
Avoid printing credentials, raw headers or SIP messages in IEx.
The [Asterisk setup](https://github.com/HashNuke/sipper/blob/main/dev/asterisk/README.md) describes the local peer.

```elixir
alias Sipper.Client

user = System.fetch_env!("SIPPER_ASTERISK_USER")
peer = "127.0.0.1:15060"
credentials = fn ->
  [scope: :origin, realm: "asterisk", username: user,
   password: System.fetch_env!("SIPPER_ASTERISK_PASSWORD")]
end

{:ok, client} = Client.start_link(ip: {127, 0, 0, 1})

{:ok, options_ref} =
  Client.options(client, "sip:600@#{peer}",
    from_uri: "sip:#{user}@#{peer}",
    user: user,
    credentials: credentials.()
  )

{:ok, %{status: 200}} = Client.await_response(options_ref)
```

## Register with a SIP peer

When the peer requires registration, use the same client and credentials
before dialing.

```elixir
{:ok, registration} =
  Client.register(client,
    aor: "sip:#{user}@#{peer}",
    registrar: "sip:#{peer}",
    user: user,
    credentials: credentials.()
  )
```

Use `Client.refresh/3` to renew the contact and `Client.unregister/3` to
remove it. To see the call and registration flows run as tests, start the
fixture with `scripts/asterisk start` and run `scripts/asterisk test` from this
repository.

## Place a call

Pass the SDP offer produced by your application’s media stack as `offer_sdp`.
`dial/3` completes the initial SIP handshake and returns the peer’s answer.
Give `answer_sdp` to your media stack to start the audio.

```elixir
{:ok, %{dialog: dialog, answer: answer_sdp, invite_ref: invite_ref}} =
  Client.dial(client, "sip:600@#{peer}",
    from_uri: "sip:#{user}@#{peer}",
    user: user,
    credentials: credentials.(),
    body: offer_sdp
  )
```

Keep `invite_ref` even after a successful dial. Late forks can produce
another 2xx with a new To tag. Read `Client.await_event(invite_ref, timeout)`
on the original owner while the transaction can deliver more successes.
A local timeout returns the INVITE reference and the result of attempting
CANCEL. A 200 can still arrive. Keep the reference, use `Client.await_event/2`
to receive later responses and ACK each new successful dialog with
`Client.ack/3`. Send BYE for every unwanted dialog. The endpoint replays
a cached ACK for duplicate successes. Keep application messages outside
the `{:sipper, ref, event}` envelope because an unexpected event can end
the wait without cancelling the INVITE.

When the call is finished, end the dialog.

```elixir
{:ok, bye_ref} = Client.bye(client, dialog, credentials: credentials.())
{:ok, %{status: 200}} = Client.await_response(bye_ref)
```

## Choose a wait

Messages have the shape `{:sipper, ref, event}`. Each wait consumes
one matching message and defaults to five seconds. Do not have two
consumers race for the same reference. A local wait timeout leaves late
responses available. It sends no CANCEL.

| Event or deadline | `await_response/2` | `await/2` | `await_event/2` |
| --- | --- | --- | --- |
| SIP response | `{:ok, response}` | `{:ok, response}` | `{:ok, {:response, response}}` |
| Mailbox deadline | `{:error, :timeout}` | `{:error, :timeout}` | `{:error, :timeout}` |
| Transaction expiry | `{:error, {:transaction_timeout, timer}}` | `{:ok, {:timeout, timer}}` | `{:ok, {:timeout, timer}}` |
| Transport failure | `{:error, {:transport_error, reason}}` | Same | `{:ok, {:transport_error, reason}}` |

The first two waits skip unrelated events. The third accepts any event
for this reference. A 180 or 183 is provisional. Continue waiting under
your original deadline. A 486 is a response too. Check the status even
when the return tuple begins with `:ok`. The convenience `dial/3` callback
`:on_provisional` reports 180 only. It does not extend the dial deadline.

## Registration and delayed offers

Raw registration returns a `Sipper.Registration` snapshot. Pass the
latest snapshot and authentication options to each operation.

```elixir
{:ok, renewed} = Client.refresh(client, registration, credentials: credentials.())
{:ok, %{state: :inactive}} = Client.unregister(client, renewed, credentials: credentials.())
```

A registrar transaction expiry can surface as
`{:error, {:response, {:timeout, :timer_f}}}`. The new response wait
does not change registration results.

With an initial offer, `Client.dial/3` returns the peer answer on success.
Without a body, a successful response carrying an offer can produce
`{:needs_answer, %{ref: ref, response: response, offer: bytes}}`.
Have the application prepare a valid local answer, then call
`Client.answer(client, ref, response, local_bytes)` promptly to ACK.
Its success map contains the **local** answer. With a precomputed
`answer:` passed directly to `dial/3`, the dial result's `:answer` is
the **peer offer** and the ACK contains the local bytes. See
`t:Sipper.Client.dial_result/0` and `t:Sipper.Client.answer_success/0`.

On `{:error, {:timeout, %{ref: ref, cancel: result, reason: reason}}}`
from dial, track the CANCEL transaction separately. Its result cannot
settle the INVITE. For a late success containing a delayed offer, supply
the required ACK answer even on an unwanted leg, then send BYE. Handle
ACK or BYE errors explicitly. Receipt of a 2xx alone proves neither.

## Inspect a packet

For a complete UDP datagram in `wire`, inspect the message without
starting a client.

```elixir
alias Sipper.{Address, Message, URI}
{:ok, message, ""} = Message.parse(wire, framing: :datagram)
from = Address.parse(Message.get(message, "From"))
uri = URI.parse("sip:600@127.0.0.1:15060")
{from, URI.effective_port(uri), Message.body(message)}
```

Handle `{:error, reason}` and `{:incomplete, detail}` when parsing
untrusted input. Keep any unconsumed bytes for stream framing.
`Sipper.Dialog.from_response/2` derives a dialog from the INVITE and
response. Inspect routing with `Sipper.Dialog.routing/1`.
`Sipper.Transaction.client/2`, `server/2` and `start_effects/1` expose
transaction state and effects for lower-level integrations. The endpoint
already drives these for requests submitted through the client.

## Migrate one new call at a time

Start a [managed account](managed-calls.md) with its own local port. Keep
the original endpoint and owner alive through existing registrations,
late responses and dialog cleanup. Use one registration owner per binding.
Do not pass raw dialogs into managed functions or manually ACK a managed call.
Move new calls to `Sipper.call(account, target, offer: bytes)` and
match `{:sipper_call, call, event}`. Carry over the old setup deadline
explicitly with `setup_timeout:`. Use `Sipper.options/2` for probes and
`Sipper.register/2` for owned bindings. Monitor each exact account PID.

The following managed operations also accept the account as the first
argument. The account must resolve to the original live PID. A restarted
name cannot reclaim a handle. Passing the handle does not transfer owner
or designated responder authority.

| Preferred | Existing account-first form |
| --- | --- |
| `answer(call, exchange, body)` | `answer(account, call, exchange, body)` |
| `reject(call, exchange, reason)` | `reject(account, call, exchange, reason)` |
| `hangup(call)` | `hangup(account, call)` |
| `reoffer(call, body)` | `reoffer(account, call, body)` |
| `update(call, leg, offer: bytes)` | `update(account, call, leg, offer: bytes)` |
| `refresh(binding)` | `refresh(account, binding)` |
| `unregister(binding)` | `unregister(account, binding)` |

For calls with `update: true`, choose `offer: :none` for a bodyless request.
On an eligible leg, omission including `update(account, call, leg)` gives
`:invalid_option` at `:update` and sends nothing. Ownership, eligibility or
busy checks can fail first.

For managed transfer enable `transfer: true` and use `Sipper.refer(call, target)`.
The handle-first three-argument form accepts only `[]`. It uses GRUU and
Target-Dialog for an out-of-dialog REFER, returns a transfer handle and
reports `{:sipper_transfer, transfer, event}`. Acceptance alone does not establish success.
Rejection, Timer F or transport failure can deliver
`{:ended, {:failed, error}}` without an earlier `:accepted`. The legacy `Sipper.refer(account, call, target)` sends an in-dialog
request, returns a reference and reports `{:sipper_call, call, {:transfer, event}}`
without that reference. A negative final can end the call. Verify peer
capabilities and change event handling before migrating. Both forms remain
supported. No deprecation is scheduled.
