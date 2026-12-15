# Sipper

**Add SIP calling to your Elixir application.**

[![Hex](https://img.shields.io/hexpm/v/sipper.svg)](https://hex.pm/packages/sipper)
[![CI](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)

Place calls from your Elixir processes and receive call events as messages.
Sipper handles SIP authentication, retransmissions and dialog cleanup.
Your application controls the audio and video.

Sipper is pure Elixir with no runtime package dependencies. It supports
outbound calls over UDP, TCP and TLS. Opt in to [incoming calls](docs/incoming-calls.md)
from trusted UDP peers or over a registered TLS connection.

In the [UDP loopback benchmark](#udp-loopback-benchmark), Sipper completed
all 16,920 outbound calls per trial at **94 starts per second**.

## Install

Add Sipper to your Mix dependencies on Elixir 1.19 or later.

```elixir
{:sipper, "~> 0.7.0"}
```

Run `mix deps.get` to install it.

## Place a call from your app

Give each outbound call a temporary worker with `Sipper.CallOwner`.
This softphone uses a [supervisor named MyApp.Calls](docs/managed-calls.md#supervise-a-call)
and a [managed account](docs/managed-calls.md#configure-your-application).

```elixir
defmodule MyApp.Phone do
  def dial(account, target, offer_sdp) do
    Sipper.CallOwner.start_call(MyApp.Calls, account, target, offer_sdp)
  end

  defdelegate hangup(owner), to: Sipper.CallOwner
end
```

From your voice session, pass the SDP offer from your media stack.

```elixir
{:ok, owner} = MyApp.Phone.dial(account, "sip:600@pbx.example.com", offer_sdp)

# When the user clicks Hang up
MyApp.Phone.hangup(owner)
```

The session receives `{:sipper_call_owner, owner, event}` messages.
Keep each SDP answer by leg and start audio when `{:connected, leg}`
selects one. The worker stops when the call ends or the session exits.

## UDP loopback benchmark

[Sipper at `b9fcbe7`](https://github.com/HashNuke/sipper/blob/b9fcbe701196d9b785c263601d8a064359dbca1a/bench/README.md#fixed-rate-trials)
and SIPp shared a Docker container limited to 2 CPUs and 1.5 GiB. Each rate
ran three times with 180 seconds of scheduled starts and a two-second hold.
All calls completed. The workload covered SIP signaling only.

| Starts/s | Completed per trial | Start to connection p99 | Peak in flight | Peak container memory |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 180 | — | 3 | 68.4 MiB |
| 51 | 9,180 | 16 ms | 105 | 241.7 MiB |
| 76 | 13,680 | 21–22 ms | 156 | 326.5 MiB |
| 88 | 15,840 | 24–25 ms | 181 | 390.2 MiB |
| 94 | 16,920 | 27–29 ms | 196 | 403.1 MiB |

The p99 column shows the range across trials from scheduled start to
connection after a 60-second warmup. At 1 start/s there were too few
samples for p99. Peaks include setup and teardown. Host pressure stopped
both driver checks at 97 starts/s. No Sipper trial ran at that rate,
so the upper limit remains unknown.

In a separate [30-minute soak at `e632b95`](https://github.com/HashNuke/sipper/blob/e632b955f884c3b0888e34c413ade42b571bef11/bench/README.md#soak)
under the same limits, all 84,600 calls completed at 47 starts/s. The
container peaked at 227.7 MiB with up to 98 calls in flight. Start-to-connection
p99 was 16 ms in both the first and last five minutes.

[Single-account memory trials](https://github.com/HashNuke/sipper/blob/e632b955f884c3b0888e34c413ade42b571bef11/bench/README.md#compare-resident-calls)
on that revision estimated 111 KiB of additional BEAM memory per dialog
between 1 and 200 held calls. Each level ran three times for 60 seconds
after setup transactions retired.

## Guides

- [Managed outbound calls](docs/managed-calls.md)
- [Incoming calls](docs/incoming-calls.md)
- [Registration](docs/registration.md)
- [Asterisk quick start](docs/asterisk.md)
- [Protocol support](docs/protocol-support.md)
- [Low-level SIP transactions](docs/low-level.md)
- [API reference](https://hexdocs.pm/sipper/)
- [Development and releases](docs/development.md)
- [Changelog](CHANGELOG.md)

Licensed under [Apache 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE).
See [NOTICE](https://github.com/HashNuke/sipper/blob/main/NOTICE) for attribution.
