# Working on Sipper

The project folder in the shared notes repository is `sipper` (`~/notes/sipper/`).
Follow `~/notes/AGENTS.md` for labnotes, milestones and internal documentation.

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
  Run the relevant proof file (e.g. `mix test test/laws/lynx_test.exs`).
  Consult `MIX_ENV=test mix help Lynx` when debugging failures.
  Never bypass proofs with placeholders, exclusions or weaker assertions.
  Document which properties were proved and which rely on integration tests.
- During milestone work, run only focused tests and Lynx proofs for the change.
  Use `mix test path/to/file_test.exs` or append a line number for a single test.
  Before intermediate commits, run `mix format` and `MIX_ENV=test mix credo --strict`.
- Once all milestone work is complete, run `mix check` as the **last verification
  task**. It checks formatting, unused dependencies, compilation warnings and
  strict Credo before running the entire ExUnit suite including Lynx proofs.
  If a failure needs changes, return to focused tests and repeat the final
  check once the work is complete. Report any check that could not run.

## Git

Commit small, coherent changes as you go. Review `git diff --cached` before
each commit and keep unrelated edits out. Use an imperative subject and a
detailed body explaining what changed, why it was needed, and how you verified
it. Include tests and documentation with the behavior they describe.
