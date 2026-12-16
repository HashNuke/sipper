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

## Automatic refresh and TLS keepalives

For a direct TLS registrar that answers CRLF pings, you can have Sipper
manage both timers on the registered connection.

```elixir
{:ok, binding} =
  Sipper.register(account,
    expires: 600,
    refresh: {:percent, 90},
    keepalive: {:crlf, 180}
  )
```

The registrar chooses the actual lifetime. With a 600-second grant Sipper
renews after 540 seconds. A 300-second grant renews after 270 seconds.
The percentage must be an integer from 1 to 99. The usual `:auto` setting
still renews halfway through each grant. Both report `:auto` in the
registration snapshot. Manual refresh remains the default.

The optional interval is in whole seconds. A double CRLF goes over the
same verified TLS stream every 180 seconds in this example. Set this only
when the peer supports a single CRLF pong. A missed ten-second pong
deadline or a closed stream ends the binding with `:flow_failed`. The
owner receives `:lost` and `:ended` and can register again. Removing the
binding stops its keepalives.

These settings are for direct registration. SIP Outbound manages its own
flow timers and recovery. The fixed interval does not negotiate a Via
`keep` parameter. See [RFC 3261 §10.2.4](https://www.rfc-editor.org/rfc/rfc3261#section-10.2.4)
and [RFC 5626 §4.4.1](https://www.rfc-editor.org/rfc/rfc5626#section-4.4.1).
