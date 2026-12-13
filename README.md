# Sipper

A pure Elixir SIP signaling library for building SIP clients and servers, independent of the underlying media stack.

Sipper will handle SIP transactions, registration, dialogs and the timing of
SDP offers and answers. Your application supplies and receives SDP as binary
data and chooses how to negotiate codecs, transport media and process audio.

**Project status** — The initial scaffold reserves `Sipper.Client` for the
first implementation. SIP operations and server support are still planned.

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
