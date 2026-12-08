# ADR 0003 — Redaction before persistence

Status: accepted · Date: 2026-12-08

## Context

A trace naturally contains host-identifying absolute paths, executable
locations, network endpoints and process identities. The product promise is
"local evidence, conservative disclosure", and reports are expected to be
shared in issues or CI artifacts. Secrets and payloads must never be captured
by default.

## Decision

Redact at capture time, before anything reaches the store.

- Capture profile per run (`--paths workspace|hash|raw`, default `workspace`).
- **workspace**: paths under the launch directory are stored relative to it;
  everything else becomes `ext:<digest>`.
- **hash**: every absolute path becomes `h:<digest>`.
- **raw**: absolute paths are stored verbatim, and the CLI prints a warning on
  stderr. Reports and exports are explicitly sensitive.
- Digests are 16 hex characters of a keyed BLAKE3 hash using a 32-byte salt
  generated from `/dev/urandom` (time/PID fallback) per run. The salt is held in
  memory only and never persisted.
- Network endpoints are always replaced by a per-run digest; address family and
  return status are kept.
- argv is stored only as a count. Environment values, I/O buffers, file
  contents and packet payloads are never read or stored.
- `LaunchSpec` does not implement `Serialize`, and its `Debug` prints argv
  count only, so accidental logging cannot leak the command line.
- String rendering passes through `sanitize_display`, which escapes control
  characters before reports, exports or the TUI display them.

## Consequences

- Cross-run comparison of outside paths and endpoints is impossible by design.
  The diff reports profile mismatch and incomparable fields instead of matching
  unrelated digests.
- Within a run, repeated hashed paths still correlate (same digest), which
  supports `R-MISSING-FILE` at reduced severity.
- A user who needs exact host paths must opt into `raw` and treat every artifact
  as confidential.
- Redaction is lexical: symlinks, bind mounts and namespace races can make the
  reported path differ from the opened object. Reports label resolution and do
  not claim canonical paths.

## Alternatives rejected

- **Redact at read/export time.** A raw database on disk is already a leak;
  compaction, backups and crash dumps would carry it.
- **Plain SHA-256 of paths.** Stable across runs, which enables dictionary
  attacks on common path names. The per-run keyed salt prevents that.
- **Store everything and rely on file permissions.** `0600` protects against
  other users, not against sharing an export or a CI artifact.
