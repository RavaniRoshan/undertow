# ADR 0004 — Dependency selection and policy

Status: accepted · Date: 2026-12-08

## Context

The workspace must build on stable Rust, use a small audited surface, avoid an
async runtime for a bounded synchronous tracer, and remain permissively
licensed. Versions were resolved at bootstrap (December 2026) and locked in
`Cargo.lock`; the toolchain is pinned to `1.99.0` with a declared minimum of
Rust 1.88 for edition 2024 let-chains.

## Decision

Direct dependencies and rationale:

| Crate | Version | Why |
| --- | --- | --- |
| `serde` | 1.0.229 | Stable schema serialization for model types. |
| `serde_json` | 1.0.157 | Event data, JSON/NDJSON output, export bundles. |
| `thiserror` | 2.0.21 | Typed errors without hand-written `Display`/`Error` impls. |
| `blake3` | 1.8.9 | Keyed, fast digests for per-run path/endpoint redaction. |
| `libc` | 0.2.191 | Audited raw ptrace/wait/signal constants and calls. |
| `rusqlite` | 0.43.0 (`bundled`) | Local SQLite without a system-library dependency. |
| `clap` | 4.6.10 (`derive`) | CLI parsing with stable help/validation. |
| `ratatui` | 0.30.2 | Read-only TUI rendering. |
| `crossterm` | 0.29.0 | Terminal backend used by ratatui. |
| `tracing` | 0.1.44 | Structured diagnostics on stderr; no telemetry. |
| `tracing-subscriber` | 0.3.23 | Minimal stderr subscriber. |
| `proptest` | 1.12.0 (dev) | Schema round-trip property tests. |
| `tempfile` | 3.27.0 (dev) | Isolated state/workspace directories in tests. |

Policy:

- Prefer synchronous, bounded code. No `tokio`/`async-std`; the tracer has one
  supervisor loop and one writer thread.
- `unsafe` is confined to `undertow-linux` wrappers with `SAFETY` comments;
  domain crates deny unsafe.
- No telemetry, network client, AI SDK or shell-execution helper is a
  dependency.
- Licenses are checked before adding a crate. The current tree is
  MIT/Apache-2.0/BSD-compatible; there is no GPL/AGPL dependency. CI runs
  `cargo audit`; `cargo deny` is documented as a follow-up because its config
  was not yet adopted in this release.
- Exact versions live in `Cargo.lock`; renovate-style automatic upgrades are
  not configured.

## Consequences

- Bundled SQLite makes release builds slower and the binary larger, but removes
  a host package requirement.
- `libc` raw calls mean ptrace correctness is our responsibility; tests and the
  `doctor` probe cover the paths exercised on the supported platform.
- ratatui/crossterm are only used by the TUI binary; they are not imported by
  analysis or storage.
- MSRV is declared as 1.88 while the pinned toolchain is 1.99.0. CI builds with
  the pin; the MSRV claim was not separately tested in this release.
