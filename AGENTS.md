# Working on Sipper

## Development loop

- Use the versions in `.tool-versions` and `lean-toolchain`. Install Elan and run
  `mix deps.get`. Keep Lynx and its Lean version in sync.
- Follow test-driven development. Add a focused ExUnit test that demonstrates
  the required behavior or regression, run it and confirm the expected failure.
  Implement the smallest change that passes, then refactor with the tests green.
- Keep shared SIP message logic independent of client transport so a future
  server can reuse it. Use loopback peers and ephemeral ports for network tests.
- Verify protocol invariants with Elixir Lynx. Add or update laws under
  `test/laws/` using `Lynx.Case`. State the input domain and expected result.
  Run `mix test --only laws` and inspect failures with `mix help Lynx`.
  Never bypass proofs with placeholders, exclusions or weaker assertions.
  Document which properties were proved and which rely on integration tests.
- Run `mix format` and `mix check` before committing. The latter checks formatting,
  unused dependencies, compilation warnings, strict Credo, ExUnit and Lynx.
  Report any check that could not run.

## Git

Commit small, coherent changes as you go. Review `git diff --cached` before
each commit and keep unrelated edits out. Use an imperative subject and a
detailed body explaining what changed, why it was needed, and how you verified
it. Include tests and documentation with the behavior they describe.
