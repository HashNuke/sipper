# Receive incoming calls

Use the [managed account](managed-calls.md) that places outbound calls.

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
