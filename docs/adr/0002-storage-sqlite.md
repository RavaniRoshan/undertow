# ADR 0002 — SQLite with a batched single writer

Status: accepted · Date: 2026-12-08

## Context

Runs produce tens of thousands of events. The tracer must never block on disk,
queries must stay responsive, data must remain local and user-only, and a crash
must leave readable evidence. Candidates were SQLite, append-only JSON/NDJSON
files, and an embedded key-value store.

## Decision

Use SQLite through `rusqlite` with the bundled SQLite build, WAL mode, one
writer thread and a bounded channel.

- Schema version 1, checked through `PRAGMA user_version`; a newer database
  fails to open (`IncompatibleSchema`) rather than being migrated blindly.
- The collector sends events over a bounded `sync_channel` (default capacity
  8192) with `try_send`; a full queue degrades coverage and emits gap evidence
  instead of blocking the tracee.
- The writer batches inserts (512 events or 100 ms) in one transaction per
  batch. A dead writer marks the sink failed and stops the trace.
- Databases are opened with foreign keys, a busy timeout and WAL. Sidecars and
  the database are chmod `0600`; the state directory is `0700`.
- Queries page by `seq` with indexes on `(run_id, kind, seq)` and
  `(run_id, proc_id, seq)`.
- Runs left `starting`/`running` by a crash are marked incomplete after a
  15-minute stale window. Retention defaults to 30 days / 5 GiB and only
  applies to terminal runs; `prune` defaults to a dry run.

## Consequences

- SQL gives durable, queryable evidence and cheap run comparison without
  inventing a file format. Bundled SQLite removes a system-library dependency
  at the cost of build time and binary size.
- One writer serializes writes; horizontal scaling is irrelevant for a local
  CLI and the batching absorbs the syscall-heavy workload.
- The database is sensitive. Redaction happens before persistence, not at query
  time, so a database created in `raw` mode cannot be un-leaked by the reader.
- Crash recovery can only mark staleness; it cannot reconstruct missing events.
  Coverage fields and gap records carry that uncertainty into every report.

## Alternatives rejected

- **NDJSON per run.** Easy to write, but filtering, pagination and retention
  would be hand-rolled, and concurrent readers would need their own index.
- **Sled/RocksDB-style KV.** Extra dependency and schema work for no benefit at
  this scale; harder to inspect with standard tooling.
- **Writing directly from the tracer thread.** Would couple ptrace latency to
  fsync latency and make queue-overflow accounting meaningless.
