# Sipper

An Elixir SIP client in development.

## Development

Install Erlang and Elixir from `.tool-versions` and [Elan](https://github.com/leanprover/elan).
Make sure `lake` is on PATH. The project pins Lean in `lean-toolchain`.

```sh
mix local.hex --force
mix deps.get
mix check
```

The first build compiles Lynx's Lean library and may take several minutes.
Run `mix test --only laws` for proofs alone.
