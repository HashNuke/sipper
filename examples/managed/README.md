# A supervised call owner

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
the same process. Use a direct loopback peer, pinned by address and port.
The reported From is unverified. The application decides whom to admit.

```elixir
{:ok, local_port} = Sipper.listen(account, self(), {{127, 0, 0, 1}, peer_port})

receive do
  {:sipper_incoming, invitation, meta} ->
    case DynamicSupervisor.start_child(supervisor,
           {TrunkExample.Owner, {account, self(), {:incoming, invitation, meta}}}) do
      {:ok, child} ->
        TrunkExample.Owner.assign(owners, invitation, child)

      {:error, _} ->
        {Sipper.decline(invitation, :busy), owners}
    end

  {:sipper_invitation, invitation, {:ended, reason, cleanup}} ->
    remaining = TrunkExample.Owner.retire(owners, invitation)
    {{:settled, reason, cleanup}, remaining}
end
```

Initialize `owners` to `%{}` and carry the second element of each result
into the next receive. Assignment records the PID by `meta.attempt`.
Keep it even on `:admission_unknown`. The dispatcher handles terminal
events until assignment. A definite rejection retires the child silently.
A delayed account relay can deliver assignment after the local deadline,
so the child waits for ordered events or account loss.

When the owner reports `{:trunk, ref, {:reserve, {type, bytes}}}`, reserve
application resources before calling
`TrunkExample.Owner.accept(Map.fetch!(owners, ref), answer)`. Only the
matching ACK produces `:connected`. Remove the entry on settlement.
The administrator should also monitor the account before listening and
settle any unassigned attempts as unconfirmed on account loss. A command
to a retired PID returns `:stale_handle`. Never replay an uncertain command.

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
