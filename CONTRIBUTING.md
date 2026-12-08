# Contributing

Thanks for taking a look. This project values correct, conservative evidence
over broad claims.

## Before you start

- Read `plan.md` (product intent), `docs/architecture.md` (what exists) and
  `AGENTS.md` (invariants and commands).
- Check open issues. For anything touching tracer semantics, redaction, the
  storage schema or the CLI contract, open an issue first so the design can be
  agreed before code.
- Security issues go through `SECURITY.md`, not the public issue tracker.

## Development setup

```sh
rustup toolchain install 1.99.0   # or satisfy rust-toolchain.toml automatically
cargo build --workspace
cargo test --workspace
./target/debug/undertow doctor
```

Requirements: Linux x86_64, a C compiler (bundled SQLite), and `ptrace`
permission for launched children. Integration tests use temporary state
directories and never read your real `~/.local/state/undertow`.

## What a good change looks like

- One focused change with a test that fails before it and passes after.
- No unrelated refactors, renames or formatting churn.
- New behaviour documented in the place a user would look: README for the CLI,
  `docs/compatibility.md` for platform/syscall coverage, `docs/architecture.md`
  for pipeline changes, `docs/benchmarks.md` for performance claims.
- No fabricated benchmarks, placeholder commands or UI that implies
  functionality the engine does not have.
- Findings keep their evidence links and uncertainty language.

## Checks

CI and reviewers run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --doc --workspace
cargo build --release --workspace
```

`cargo audit` is advisory in CI. If a dependency advisory matters, fix or
document a scoped exception with a link and expiry; do not blanket-ignore.

For a release-readiness check, run the verifier:

```sh
scripts/verify-launch.sh               # local gates, demos, CI and release asset
scripts/verify-launch.sh --local-only  # local gates and demos only
```

The full mode needs an authenticated `gh` and network access. It refuses to
pass unless CI succeeded for HEAD and the published tarball verifies.

## Commits and pull requests

- Keep commits small and explain *why*, not only *what*.
- Reference the issue in the PR description, list the commands you ran and
  their results, and call out anything you could not verify.
- Do not include raw traces, absolute host paths, environment values or
  secrets in tests, fixtures, issues or PRs. Use the default redaction and
  synthetic paths.
- By contributing you agree your contribution is dual-licensed MIT OR
  Apache-2.0, as described in the README.

## Reporting a bug

Include:

```sh
undertow --version
undertow doctor --json
uname -srm
```

plus exact commands to reproduce, expected vs actual behaviour, and whether the
trace was complete. Redact paths if they are sensitive.
