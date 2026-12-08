# AGENTS.md — working in this repository

Undertow is a Linux x86_64 `ptrace` evidence tracer. The product spec is
`plan.md`; `docs/architecture.md` records what is actually built. Read both
before changing tracer behaviour.

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --doc --workspace
cargo build --release --workspace
./benches/run.sh            # release binaries required
scripts/verify-launch.sh --local-only
```

`scripts/verify-launch.sh` without `--local-only` additionally proves CI is
green for HEAD and that the published v0.1.0 tarball, checksum and binary work;
it needs an authenticated `gh` and network access.

Integration tests launch real processes and need `ptrace` permission. They use
isolated `UNDERTOW_STATE_DIR`/temp workspaces; never point them at the user's
real state directory.

## Invariants

- `undertow-model` and `undertow-analysis` are pure: no filesystem, clock,
  randomness or network calls. Rules must be testable from a hand-built
  `RunSnapshot`.
- `unsafe` is confined to `undertow-linux` wrappers. Every block carries a
  `SAFETY` comment. The single exception is `crates/undertow-fixtures/src/bin/thread-exec.rs`,
  a test child that must exec from a non-leader thread to exercise the tracer;
  it is a harness binary, not shipped logic. Do not add unsafe elsewhere.
- Every persisted path goes through `Redactor` before serialization. Do not
  serialize `LaunchSpec` (it deliberately has no `Serialize`), and keep argv
  storage to counts.
- Coverage is independent of the child exit code. Never render an incomplete
  trace as success, and never emit a negative claim from missing events.
- Findings are evidence-linked candidates. Do not add causal language ("caused
  by") or claim a candidate is proof.
- The syscall table is explicit. Unknown syscalls and non-native ABIs are
  ignored or marked; never decode with guessed registers.
- Exit codes and stream separation are contractual: see README and
  `crates/undertow-cli/tests/cli.rs`.
- Do not fabricate benchmark numbers or add placeholder features. If a target
  is not met, document it in `docs/benchmarks.md` or
  `docs/implementation-status.md`.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/undertow-model` | Serde schemas and IDs. |
| `crates/undertow-collector` | Backend trait, capabilities, launch options. |
| `crates/undertow-linux` | ptrace supervisor, decoder, bounded reads, redaction. |
| `crates/undertow-store` | SQLite schema, writer, queries, retention. |
| `crates/undertow-analysis` | Rules, graph, tree, diff, report. |
| `crates/undertow-cli` | Commands, rendering, exit codes; integration tests in `tests/`. |
| `crates/undertow-tui` | Read-only ratatui inspector. |
| `crates/undertow-fixtures` | Workload binary and fixture helpers. |
| `fixtures/` | Shell demo: broken and good builds. |
| `docs/adr/` | Decisions and deferred scope. |

## Changing behaviour

- New syscall support: add the number and decoder arm in
  `crates/undertow-linux/src/syscalls.rs` / `tracer.rs`, add a unit or
  integration test, and update `docs/compatibility.md`.
- New rule: add a pure function in `crates/undertow-analysis/src/rules.rs`,
  register it in `analyze`, test it in `crates/undertow-analysis/tests/rules.rs`,
  and document it in `docs/architecture.md`.
- Schema change: bump `SCHEMA_VERSION`, add a migration, update model/store
  tests, and note the change in `CHANGELOG.md`. Never silently migrate a newer
  database.
- CLI change: update `README.md`, the exit-code contract, and
  `crates/undertow-cli/tests/cli.rs`.

## Before handoff

Run the full command list above on the deliverable. Report the actual
pass/fail/skip counts, measured benchmarks and remaining limitations. Do not
mark a task done while a test covering it is failing.
