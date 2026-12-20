# ![Sipper](docs/assets/sipper.svg)

**Add SIP calling to your Elixir application.**

[![Hex](https://img.shields.io/hexpm/v/sipper.svg)](https://hex.pm/packages/sipper)
[![CI](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/HashNuke/sipper/blob/main/LICENSE)

Place calls from your Elixir processes and receive call events as messages.
Sipper handles SIP authentication, retransmissions and dialog cleanup.
Your application controls the audio and video.

Sipper is pure Elixir with no runtime package dependencies. It supports
outbound calls over UDP, TCP and TLS. Opt in to [incoming calls](docs/incoming-calls.md)
from trusted UDP peers or over a registered TLS connection.

In the [UDP loopback benchmark](#udp-loopback-benchmark), Sipper completed
all 15,120 outbound calls per trial at **84 starts per second**.

## Install

Add Sipper to your Mix dependencies on Elixir 1.19 or later.

```elixir
{:sipper, "~> 0.8.0"}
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

## Security defaults

- Set `transport: :tls` for verified TLS 1.3 signaling. Encrypt media separately.
- [MD5 Digest and TLS 1.2](docs/peer-compatibility.md) require explicit opt-in.
- For [incoming TLS calls](docs/incoming-calls.md#calls-on-a-registered-tls-connection), wait for `:registered`, then call `Sipper.listen/3` with the binding and trusted peers.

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

## UDP loopback benchmark

[Sipper at `f80c708`](https://github.com/HashNuke/sipper/blob/f80c708e5ac6475591144f3ba797de8b6deb9abf/bench/README.md#fixed-rate-trials)
and SIPp shared a Docker container with 2 CPUs, 2 BEAM schedulers and
1.5 GiB of memory. Each passing rate completed three 180-second trials
of outbound SIP signaling with a two-second hold and no media.

| Starts/s | Completed per trial | Start to connection p99 | Peak in flight | Peak container memory |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 180 | — | 3 | 69.8 MiB |
| 51 | 9,180 | 22 ms | 105 | 235.3 MiB |
| 76 | 13,680 | 28–29 ms | 157 | 329.8 MiB |
| 82 | 14,760 | 31–32 ms | 170 | 358.6 MiB |
| 83 | 14,940 | 32–33 ms | 172 | 356.4 MiB |
| 84 | 15,120 | 31–33 ms | 175 | 354.7 MiB |

The p99 range measures scheduled start to connection after a 60-second
warmup. At 1 start/s there were too few samples for p99. Peaks include
setup and teardown. At both 85 and 88 starts/s, one trial missed a
warmup start. That ruled out both rates under the zero-miss criterion.
The result describes this shared setup. An [earlier run at `b9fcbe7`](https://github.com/HashNuke/sipper/tree/b9fcbe701196d9b785c263601d8a064359dbca1a/bench)
passed at 94 starts/s on a different revision. The two searches used
different builds and were not a matched comparison.

At 51 starts/s, indexing cached ACKs by INVITE reduced median BEAM CPU
ticks by 11.3% across three matched trials per build compared with
[the baseline](https://github.com/HashNuke/sipper/commit/8bc9a780ca262ac646b93c745ea4f8f49b38a49c).
Median p99 stayed at 22 ms. Both builds completed all 27,540 calls each.

In a separate [30-minute soak at `e632b95`](https://github.com/HashNuke/sipper/blob/e632b955f884c3b0888e34c413ade42b571bef11/bench/README.md#soak)
under the same limits, all 84,600 calls completed at 47 starts/s. The
container peaked at 227.7 MiB with up to 98 calls in flight. Start-to-connection
p99 was 16 ms in both the first and last five minutes.

[Single-account memory trials](https://github.com/HashNuke/sipper/blob/e632b955f884c3b0888e34c413ade42b571bef11/bench/README.md#compare-resident-calls)
on that revision estimated 111 KiB of additional BEAM memory per dialog
between 1 and 200 held calls. Each level ran three times for 60 seconds
after setup transactions retired.

## License

Licensed under [Apache 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE).
See [NOTICE](https://github.com/HashNuke/sipper/blob/main/NOTICE) for attribution.
