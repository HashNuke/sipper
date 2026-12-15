# Working on Sipper

The project folder in the shared notes repository is `sipper` (`~/notes/sipper/`).
Follow `~/notes/AGENTS.md` for labnotes, milestones and internal documentation.

## Library scope

Keep Sipper focused on SIP signaling. Track when an offer or answer is due
and preserve the application's SDP bytes. Leave SDP interpretation, codec
selection, RTP, RTCP and media processing to the application. Keep media
frameworks out of public types and the root Mix dependencies. Use standalone
integration projects for tests that need a real media pipeline.

## Protocol decisions

- Start from `~/notes/sipper/milestones/index.md`. On every addition, fix or
  change to SIP behavior, read the controlling RFC sections, applicable updates,
  replacements and verified errata. Cite them in the change or milestone.
  Keep one milestone per protocol document and reuse it across roles.
- Follow `~/notes/sipper/docs/verification.md`. Check client behavior against
  independent servers and server behavior against independent clients. Separate
  permitted variation from a peer defect or a Sipper bug.
- Reproduce peer quirks with a sanitized trace and versioned regression fixture.
  Prefer negotiation. Keep necessary exceptions explicit and scoped to the peer,
  role and direction. Test the default and an unaffected peer too. Preserve
  framing, authentication, privacy and resource limits. Record a removal trigger.

## Development loop

- After major changes, rerun the relevant benchmark and refresh the
  summary and table in `README.md`. Link the measured revision and report
  the workload, trial count and duration, completed calls, start rate,
  peak calls in flight, whole-container peak memory and resource limits.
  Use comparable, fully verified trials. Keep the prior result attributed
  to its revision until a new one qualifies. A passing rate alone does
  not establish a ceiling.

- Use the versions in `.tool-versions` and `lean-toolchain`. Install Elan and run
  `mix setup`. Keep Lynx and its Lean version in sync.
- Always use explicit Elixir types. Define `@type`, `@typep` or `@opaque` for
  data structures and protocol states. Write an accurate `@spec` for every
  public and private function, including error returns. Keep types in sync
  with the implementation and use them to state the input domains and
  expected results of Elixir Lynx laws. Make any additional assumptions
  explicit in the Lean verification.
- Follow test-driven development. Add a focused ExUnit test that demonstrates
  the required behavior or regression, run it and confirm the expected failure.
  Implement the smallest change that passes, then refactor with the tests green.
- Keep shared SIP message logic independent of client transport so a future
  server can reuse it. Use loopback peers and ephemeral ports for network tests.
- For each client behavior Asterisk can exercise, write an opt-in ExUnit test
  tagged `:asterisk` before implementing it. Confirm `scripts/asterisk status`,
  then run `scripts/asterisk test path/to/file_test.exs:LINE` against the real
  peer. Verify the failure comes from missing or incorrect Sipper behavior.
  A build error, unavailable server, bad fixture or expected Digest challenge
  does not count. Record the observed SIP exchange or missing client action.
  Implement the smallest fix, rerun the same test and record the passing
  exchange with secrets redacted. Keep Asterisk out of default `mix test`
  and `mix check`. Use scripted peers for cases Asterisk cannot reproduce
  and document the limitation. Never claim a prior failure for existing code.
- Use Elixir Lynx for Lean verification of Sipper’s protocol logic as part
  of TDD for every milestone. Before implementing a
  pure protocol rule, add or update a `Lynx.Case` law under `test/laws/`
  alongside the failing ExUnit example. State the input domain and expected
  result. Run both against the missing or incorrect behavior, then make both
  pass and rerun them after refactoring. Prove the rule used by production
  code. A toolchain smoke test or an unrelated model cannot establish it.
  For effects outside Lynx, identify the boundary and test it with ExUnit
  or an independent peer. Record the red and green evidence per milestone.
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

## Documentation

Keep the README short and focused on why someone would use Sipper.
Put walkthroughs, test examples and reference material in focused guides
under `docs/`. Link them from the README and include them in ExDoc.

## Releases

Include user-facing changes in the same commit under `## Unreleased` in
`CHANGELOG.md`. Group entries by Added, Changed, Fixed or Removed. Create
the section with the first change after each release. Follow the
[release steps](docs/development.md#releases) to date and commit the notes
before tagging. Tag pushes and Hex publication require explicit authorization.
