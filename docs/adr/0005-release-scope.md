# ADR 0005 — Release scope and deferred backends

Status: accepted · Date: 2026-12-08

## Context

The specification separates P0 (core tracer, storage, analysis, CLI), P1 (TUI,
graph, aarch64, resource sampling) and P2 research (eBPF, other platforms, SDK
adapters). The release must not imply capabilities it does not have.

## Decision

Ship P0 plus the P1 surface that is implemented and tested now:

- Linux x86_64 ptrace tracer, SQLite store, deterministic analysis, run diff,
  export, redaction, `doctor`, CLI, read-only TUI, evidence graph and DOT.
- Retention, crash recovery, bounded pipeline and integration tests.

Defer, with documentation rather than placeholders:

- **aarch64 support.** No decoder table or test environment in this release. The
  binary refuses to trace on non-x86_64 instead of decoding wrong registers.
- **Aya eBPF backend.** Requires per-kernel probes, ring-buffer loss accounting,
  a different privilege model and measured parity. A separate ADR must precede
  adoption.
- **macOS/Windows backends, WSL1.** No implementation.
- **Live-follow TUI, resource sampling, OTel export, SDK/agent adapters,
  build-system plugins.** Out of this release.
- **Attach-to-arbitrary-PID, kernel-wide monitoring, payload capture.** Out of
  product scope, not just deferred.

Distribution: GitHub Releases with source archives, checksums and a changelog.
crates.io publishing is not configured because the name `undertow` is already
taken by an unrelated crate; renaming packages would break the workspace and
is deferred to a future naming decision.

## Consequences

- The release is honest about platform coverage and performance targets. A user
  on aarch64 or macOS gets a clear capability failure, not a degraded trace.
- P2 work can be measured against this baseline without re-architecture: the
  `Collector` trait, model schema and analysis are backend-neutral.
- The crates.io gap means installation is source build or GitHub binary for
  now; install/uninstall steps are documented in the README.

## Alternatives rejected

- **Ship aarch64 untested.** Violates the fail-closed rule and risks decoding
  wrong registers.
- **Rename the whole workspace to free a crates.io slot.** Churn without user
  value for this release; the binary name and repository are the interface.
- **Stub adapters or a fake eBPF probe.** Explicitly forbidden by the plan and
  would mislead users about coverage.
