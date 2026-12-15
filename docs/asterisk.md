# Make a test call with Asterisk

Follow the [development setup](development.md) to install Erlang, Elixir
and Elan. On Linux with Docker, run these commands from the repository root.
The [local Asterisk lab](https://github.com/HashNuke/sipper/blob/main/dev/asterisk/README.md)
leases a loopback account for the test run. No carrier credentials or
media pipeline are needed.

```sh
bin/setup-tests --asterisk
scripts/asterisk example-test test/first_call_test.exs
```

Expect **three passing tests**. The first calls extension 600 at
`127.0.0.1:15060` without registering, receives an SDP answer and hangs up.
The supervised example calls the same extension through a temporary
[call owner](managed-calls.md#supervise-a-call) and checks that the worker
exits after a confirmed BYE. The registration example refreshes and removes
a binding, then checks that a replacement account cannot reuse the old handle.

## Follow the call

This excerpt runs inside the [standalone ExUnit project](https://github.com/HashNuke/sipper/blob/main/examples/managed/test/first_call_test.exs).
The test process administers the account and owns the call.
[TrunkExample.Lab](https://github.com/HashNuke/sipper/blob/main/examples/managed/lib/lab.ex)
supplies the leased account, extension 600 and a fixed PCMU offer.

```elixir
alias TrunkExample.Lab

account = start_supervised!({Sipper, admin: self(), account: Lab.account()})
monitor = Sipper.monitor(account)

try do
  {:ok, call} = Sipper.call(account, Lab.target(), offer: Lab.offer())

  assert_receive {:sipper_call, ^call, {:answer, leg, _, _, {"application/sdp", bytes}}}, 5000
  assert byte_size(bytes) > 0
  assert_receive {:sipper_call, ^call, {:connected, ^leg}}, 5000

  :ok = Sipper.hangup(call)
  assert_receive {:sipper_call, ^call, {:ending, :local}}, 2000
  assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5000
after
  :ok = Sipper.close(account, 40_000)
  assert_receive {:DOWN, ^monitor, :process, ^account, :normal}, 2000
end
```

`{:ok, call}` means the account admitted the request. Wait for
`{:connected, leg}` before treating it as connected. This lab has one
answering leg. When a peer forks a call, keep each answer by leg and
give your media stack the answer for the selected leg.

See [managed calls](managed-calls.md) for the application configuration
and [registration](registration.md) for the binding test. If you started a
private fixture, run `scripts/asterisk stop` when you finish.
