# A supervised call owner

Run `scripts/asterisk example-test test/first_call_test.exs` from the repository
root with the shared Asterisk lab running for a managed call and manual
registration. The runner leases a loopback account. The default tests
use independent peers and exclude Asterisk.

This small Mix project depends on the checkout by path. Run its scripted
loopback UDP peer from the repository root with the following commands.

```sh
cd examples/managed
mix test test/trunk_owner_test.exs
```

[TrunkExample.Owner](lib/owner.ex) is a temporary child. Start a new owner
for each call. A crash must never redial the target. The tests use opaque
fixtures. Supply your own session descriptions for real applications.

## Outbound

Run the following in a long-lived application process. It is the account
administrator and receives the owner's messages. The target and local
offer come from the application.

```elixir
{:ok, supervisor} = DynamicSupervisor.start_link(strategy: :one_for_one)
{:ok, account} = DynamicSupervisor.start_child(supervisor,
  {Sipper, admin: self(), account: [aor: "sip:600@127.0.0.1"]})
{:ok, owner} = DynamicSupervisor.start_child(supervisor,
  {TrunkExample.Owner, {account, self(), {:outbound, target, offer}}})
```

The owner reports `{:trunk, ref, {:prepared, owner}}` before submitting. Use
`Sipper.call(account, target, offer: offer)` when the ordinary one-second
admission wait is sufficient. The example uses an attempt because it
needs correlation before the reply and a one-second limit through
first-write authorization. Its owner is also the only process permitted
to withdraw it.

- Local rejection or proven withdrawal settles with `:no_request`.
- After possible submission, `:uncertain` means keep listening. Cancellation
  has been requested. Never redial on this signal.
- For each `{:description, leg, stage, {type, bytes}}`, keep the description
  under that leg. Two 183 responses can describe different forks.
  A final response can confirm the preview without another copy.
  Use only the leg selected by `{:connected, leg, description}`.
- Call `TrunkExample.Owner.hangup(owner)` while ringing to cancel or after
  connection to end the dialog. A successful command admits the request.
  The terminal event reports how cleanup finished.

All events are wrapped in `{:trunk, ref, event}`. The example maps 486
to `:busy`, 603 to `:declined`, 408 and setup or ringing expiry to
`:timeout`, and cancellation before connection to `:cancelled`.

## Incoming

Install the listener once from the administrator. The dispatcher can be
a dedicated incoming process. This loop handles only incoming calls. Use a
direct loopback peer, pinned by address and port.
The reported From is unverified. The application decides whom to admit.

```elixir
alias TrunkExample.{Dispatcher, Owner}
dispatcher = Dispatcher.new(account)
{:ok, local_port} = Sipper.listen(account, self(), {{127, 0, 0, 1}, peer_port})

# One iteration of the administrator's receive loop
monitor = dispatcher.monitor
receive do
  {:sipper_incoming, invitation, meta} ->
    case DynamicSupervisor.start_child(supervisor,
           {Owner, {account, self(), {:incoming, invitation, meta}}}) do
      {:ok, child} -> Dispatcher.assign(dispatcher, invitation, child)
      {:error, _} -> Dispatcher.decline(dispatcher, invitation)
    end

  {:sipper_invitation, _, _} = event -> Dispatcher.handle(dispatcher, event)
  {:trunk, ref, _} = report when is_map_key(dispatcher.owners, ref) ->
    Dispatcher.handle(dispatcher, report)
  {:trunk, _, _} -> {[], dispatcher} # retired incoming reference
  {:DOWN, ^monitor, :process, _, _} = down -> Dispatcher.handle(dispatcher, down)
end
```

Carry the second element into the next receive. Route outbound reports
separately by their prepared reference. Discard reports for retired
references. Assignment records the PID by `meta.attempt`, including on
`:admission_unknown`. A definite rejection retires the child silently.
The child waits for ordered events or account loss even if the relay
delivers assignment after the local deadline.

Only apply reports returned by [Dispatcher.handle/2](lib/dispatcher.ex).
It correlates dispatcher and owner events, releases once and removes the
reference on settlement. If the account monitor fires first, it settles
all remaining attempts with unconfirmed cleanup. A delayed child report
cannot re-open a retired attempt.

On `{:trunk, ref, {:reserve, {type, bytes}}}`, reserve application
resources before calling `Owner.accept(Map.fetch!(dispatcher.owners, ref), answer)`.
Only the matching ACK produces `:connected`. A command to a retired PID
returns `:stale_handle`. Never replay an uncertain command.

## Cleanup

On `{:release, reason}`, release resources once. On
`{:settled, reason, cleanup}`, record the outcome. A remote BYE and a
confirmed local BYE are distinct outcomes. The owner monitors the exact
account PID before submitting. Monitoring a call or invitation also
monitors the account. If DOWN arrives first, the owner releases resources
and settles with `:account_lost` and `:unconfirmed`. It exits on settlement,
so another DOWN or terminal message cannot settle the same call twice.
Monitor the owner too if its own crash requires application cleanup.

During shutdown have the administrator call `Sipper.close(account, 5000)`
before stopping the supervisor. Retain the references from a
`:drain_incomplete` error for reconciliation. The tests cover the
initial offer profile. The example omits delayed answers, renegotiation
and transfer policy.
