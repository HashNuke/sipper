# Sipper

[![Elixir 1.19+](https://img.shields.io/badge/Elixir-1.19%2B-4B275F)](mix.exs)
[![GitHub Actions](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)
[![Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue)](LICENSE)

**Add SIP calling to your Elixir application.**

Sipper is a pure Elixir SIP signaling library for building calling applications
with Membrane or your preferred media stack. Register with a SIP peer, place
calls, cancel while ringing, and end established calls. Sipper handles Digest
authentication, retransmissions, dialogs, and when an SDP offer or answer is due.

Your application supplies and receives SDP as binary data and handles codecs and
audio. Use `Sipper.Client.register/2` to register, `Sipper.Client.dial/3` to
establish an outgoing call, and `Sipper.Client.bye/3` to end it.

The UDP client has been exercised against Asterisk for registration and call
control, with SIPp covering forked calls and cancellation races. A standalone
[Morse audio test](dev/morse/README.md) sends a known waveform through Asterisk
and checks what arrives at a separate endpoint. Provider interoperability and
SIP over TLS are outside the verified client profile. The library requires
Elixir 1.19 or later.

## Development

Install Erlang and Elixir from `.tool-versions` and [Elan](https://github.com/leanprover/elan).
Make sure `lake` is on PATH. The project pins Lean in `lean-toolchain`.

```sh
mix local.hex --force
mix setup
mix check
```

The first build compiles Lynx's Lean library and may take several minutes.
Run `mix test --only laws` for proofs alone.

### Lynx on Linux

Run `mix setup` after a fresh checkout or replacing dependencies. It fetches
the locked dependencies and applies a one-line change to the downloaded
Lynx 0.3.0 worker on Linux. The worker uses Lean's `forceExit` after flushing
its result to avoid a [shutdown deadlock](https://sourceware.org/pipermail/glibc-bugs/2024-June/057253.html)
while another thread reads stdin. Proof checking is unchanged.

When upgrading Lynx, retest the unmodified worker with
`LYNX_CACHE=0 mix test test/laws/lynx_test.exs` and remove the workaround
once that passes on Linux.

## License

Copyright 2026 Akash Manohar John.

Sipper is licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) for copyright attribution.
