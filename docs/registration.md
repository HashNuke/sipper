# Register a managed account

Use the [account configuration](managed-calls.md#configure-your-application)
for your registrar. The [Asterisk example](asterisk.md) exercises the
sequence below with a leased test account.

Startup sends no REGISTER. Registration alone leaves incoming calls
disabled. If your peer needs a contact binding, use this ExUnit sequence
while the account is open. The process that registers owns the binding.

```elixir
{:ok, binding} = Sipper.register(account, refresh: :manual)
assert_receive {:sipper_registration, ^binding, {:registered, grant}}, 5000
assert grant.expires > 0
:ok = Sipper.refresh(binding)
assert_receive {:sipper_registration, ^binding, {:refreshed, _}}, 5000
:ok = Sipper.unregister(binding)
assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
```
