# Development

Install Erlang and Elixir from `.tool-versions` and [Elan](https://github.com/leanprover/elan).
Make sure `elan` and `lake` are on PATH. From the repository root, run

```sh
bin/setup-tests
mix check
```

The setup script installs Hex if needed, fetches locked dependencies,
checks Lynx against `lean-toolchain`, installs the pinned Lean toolchain
and compiles the test dependencies. The first build may take several minutes.
Run `mix test --only laws` for proofs alone.

For integration tests on Linux with Docker, use `bin/setup-tests --asterisk`
to prepare the same environment and start the loopback peer. Run
`scripts/asterisk test` and stop the peer with `scripts/asterisk stop`
when finished. Leave a shared peer running if others are using it.

Both CI jobs use this script. They share a cache of locked dependencies
and the compiled Lynx runner. The main job checks Sipper’s proofs afresh.
The Asterisk job also caches Docker build layers.

## Lynx on Linux

The setup script runs `mix setup`. It fetches
the locked dependencies and applies a one-line change to the downloaded
Lynx 0.3.0 worker on Linux. The worker uses Lean's `forceExit` after flushing
its result to avoid a [shutdown deadlock](https://sourceware.org/pipermail/glibc-bugs/2024-June/057253.html)
while another thread reads stdin. Proof checking is unchanged.

When upgrading Lynx, retest the unmodified worker with
`LYNX_CACHE=0 mix test test/laws/lynx_test.exs` and remove the workaround
once that passes on Linux.

## Releases

Keep user-facing changes under `## Unreleased` in [CHANGELOG.md](../CHANGELOG.md).
Create that heading with the first change after a release. Run
`bin/bump-version patch`, `minor` or `major` with Python 3, then update the
installation example if needed. Rename the heading to `## X.Y.Z - YYYY-MM-DD`
and commit the version, release notes and any README updates together.

From a clean checkout with Hex publishing access, run the following commands.
Replace the example tag with the version in `mix.exs`.

```sh
bin/setup-tests
mix hex.publish --dry-run --yes
mix check
bin/release
git push origin v0.6.0
mix hex.publish
```

`bin/release` creates only the local tag. Check the package contents before
confirming publication. Verify the release on Hex and its documentation on
HexDocs. If publishing needs a retry, use the same tagged checkout.
