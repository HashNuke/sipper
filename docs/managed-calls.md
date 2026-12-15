# Managed outbound calls

Start one account per SIP identity. One account can serve several
calls at once.

## Configure your application

Use `Sipper.start_link(account: options)` from a linked owner, or add
`{Sipper, admin: admin_pid, account: options}` to your supervision tree.
Choose a long-lived administrator and a temporary owner for each call.
The administrator closes the account. The process that calls
`Sipper.call/3` receives its events and controls the call.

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

## Place a call

In the call owner, use the account PID, a destination SIP URI and an SDP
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
