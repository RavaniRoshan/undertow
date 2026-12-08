# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Pre-1.0 schema and
CLI changes may be breaking.

## [Unreleased]

### Planned

- aarch64 decoder and backend tests.
- Live-follow TUI and sampled resource counters.
- `cargo deny` configuration in CI.
- Separate ADR and measured parity before any eBPF backend work.

## [0.1.0] — 2026-12-08

First public release. Linux x86_64 only.

### Added

- `undertow` CLI with `doctor`, `run`, `list`, `explain`, `tree`, `events`,
  `compare`, `export`, `graph`, `inspect`, `purge` and `prune`.
- ptrace collector for launched commands: fork/vfork/clone/exec/exit lifecycle,
  thread groups, non-leader exec, signal forwarding, watchdog timeout and
  bounded descendants.
- Decoder for the selected x86_64 syscall set: exec, open variants, close/dup,
  chdir, stat/access, rename/unlink/mkdir variants, connect/bind, exit.
  Unsupported ABIs are marked instead of decoded.
- Bounded event pipeline (8192 queue), SQLite WAL storage with batched writer,
  schema versioning, crash recovery, retention and dry-run pruning.
- Deterministic analysis rules (`R-MISSING-FILE`, `R-PERMISSION`,
  `R-CHILD-FAILURE`, `R-REPEATED-PROBE`, `R-SLOW-SYSCALL`, `R-TRACE-GAP`,
  `R-UNSUPPORTED-ABI`, `R-INCOMPLETE`), process tree, evidence graph and run
  diff within comparable redaction profiles.
- Redaction at capture time: workspace-relative paths, per-run salted BLAKE3
  digests for outside paths and endpoints, argv counts only, `raw` mode warning.
- Read-only ratatui inspector with process/event/evidence panes, search,
  process filter, tabs below 110 columns and terminal restore.
- Fixture demo (`fixtures/broken-build.sh`, `good-build.sh`) and a deterministic
  workload binary for benchmarks.
- Integration, property and unit tests; CI workflow for fmt, clippy, tests,
  doc tests, release build, advisory `cargo audit` and smoke tests.

### Known limitations

- Only Linux x86_64; no aarch64, macOS, Windows or WSL1.
- `ptrace` overhead is high, especially in WSL2; the 2× strace target was not
  demonstrated and strace was not installed on the test host.
- Job-control stops are recorded but suppressed, so interactive job control may
  behave differently under the tracer.
- The TUI inspects a completed run; it does not follow a live run.
- crates.io distribution is not configured; `undertow` is already taken there.
