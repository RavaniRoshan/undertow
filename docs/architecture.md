# Architecture

This document records what the repository actually builds. Product targets live
in `plan.md`; where the implementation diverges, the divergence is stated here
and in `docs/implementation-status.md`.

## Workspace layout

| Crate | Responsibility |
| --- | --- |
| `undertow-model` | Stable run/process/event/finding schemas. Serde types, IDs, query shapes. No OS calls, no I/O. |
| `undertow-collector` | Platform-neutral `Collector` trait, `Capabilities`, `LaunchSpec`, `CaptureOptions`, `EventSink`, `Cancellation`, `RunOutcome`. |
| `undertow-linux` | x86_64 ptrace supervisor, wait loop, bounded memory reads, syscall decoder, redaction. All `unsafe` lives here behind audited wrappers. |
| `undertow-store` | SQLite via `rusqlite` (bundled), migrations, batched writer thread, queries, retention, crash recovery. |
| `undertow-analysis` | Pure deterministic rules, evidence graph, process tree, report builder, run diff. No OS calls, no clock reads, no randomness. |
| `undertow-cli` | `clap` commands, lifecycle, stdio and exit-code contract, report rendering. |
| `undertow-tui` | `ratatui` + `crossterm` read-only inspector for one completed run. |
| `undertow-fixtures` | Reproducible workload binary and fixture helpers used by the demo and benchmarks. |

Dependency direction: CLI/TUI → store/analysis/collector/linux; linux → collector/model;
analysis → model; store → model. Analysis never touches a database or the OS.

## Run lifecycle

1. The CLI validates arguments and opens the store. It inserts a run row in
   `starting`, then moves it to `running`.
2. It starts the store writer thread with a bounded `sync_channel` (default
   queue capacity 8192) and hands the collector a `StoreSink`.
3. `undertow-linux` forks. The child calls `PTRACE_TRACEME`, raises `SIGSTOP`,
   and `execv`s the requested program. A `CLOEXEC` pipe reports exec failures
   back to the parent; the parent never invents an error from a missing event.
4. The parent waits for the initial stop, sets `PTRACE_O_TRACESYSGOOD`,
   `TRACEFORK`, `TRACEVFORK`, `TRACECLONE`, `TRACEEXEC` and `EXITKILL` (falling
   back without `EXITKILL` if the kernel rejects it), and resumes.
5. The supervisor loop consumes `waitpid(-1, __WALL)` outcomes, follows
   fork/vfork/clone, remaps non-leader exec to the process's thread group,
   pairs syscall entry/exit using `PTRACE_GET_SYSCALL_INFO` (with a register
   fallback when the kernel lacks it), decodes only the supported syscall table,
   and forwards genuine signals.
6. On root exit, optionally waits for descendants, then reaps remaining tasks.
   Watchdog timeout, interrupt, event caps, queue overflow and sink failure all
   produce an incomplete outcome with an explicit reason.
7. The CLI finalizes the run row, persists findings, and renders the report to
   stderr or `--report-file`. The process exit code is the child's, `128+N` for
   a signal, or the documented tool codes.

## Event pipeline

```
waitpid stop ──► decoder ──► redactor ──► StoreSink.try_send
                                              │
                                     bounded channel (8192)
                                              │
                                    writer thread (512 events / 100 ms)
                                              │
                                          SQLite (WAL)
```

- `StoreSink` is non-blocking. A full channel returns `false`, which degrades
  coverage and emits a gap record rather than blocking the tracee.
- The writer batches inserts in one transaction. A dead writer marks the sink
  failed; the collector stops instead of claiming completeness.
- Sequence numbers are assigned by the sink/writer boundary per run and are
  stable for the lifetime of the run.
- Queue overflow, dropped process metadata, event caps, unsupported ABI and
  interrupts are explicit evidence (`trace.gap`, `trace.error`,
  `trace.unsupported_abi`), not silent loss.

## Schema

SQLite schema version 1 (`PRAGMA user_version`). Tables:

- `runs(id, schema_version, label, started_at, completed_at, state, exit_kind,
  exit_code, capture_profile, coverage_json, dropped_count)`
- `processes(run_id, proc_id, parent_id, tgid, tid, exec_generation, exe_key)`
- `events(run_id, seq, mono_ns, proc_id, kind, result_ok, errno, data_json,
  coverage, duration_ns)`
- `findings(run_id, rule_id, severity, confidence, evidence_json, …)`

Indexes: `(run_id, kind, seq)` and `(run_id, proc_id, seq)`. Queries paginate
by `seq`. Foreign keys cascade on run deletion. Opening a database newer than
the binary fails with `IncompatibleSchema` instead of guessing.

Permissions: state directory `0700`, database and sidecars `0600`. Runs left in
`starting`/`running` by a crash are marked incomplete on the next open after a
15-minute stale window. Retention defaults to 30 days / 5 GiB and only applies
to terminal runs.

## Analysis rules

All rules are functions of the stored snapshot, evaluated in a fixed order and
sorted by severity, confidence, evidence sequence and rule ID:

| Rule | Evidence | Claim |
| --- | --- | --- |
| `R-MISSING-FILE` | ENOENT opens and existence checks (stat/access) plus a failing ancestor chain | Candidate, never proof. Medium for comparable paths, Low for opaque hashed paths (last probe per process only). |
| `R-PERMISSION` | EACCES/EPERM file operations | Observed denial; role in the final failure is not established. |
| `R-CHILD-FAILURE` | Failed child exit before a failing ancestor exit | Propagation candidate. |
| `R-REPEATED-PROBE` | ≥3 failing accesses to the same comparable path | Repetition observed; retry loop or missing dependency. |
| `R-SLOW-SYSCALL` | Duration ≥ 250 ms | Wall time including tracer overhead, not CPU time. |
| `R-TRACE-GAP` | Dropped events / gap records | Missing observations cannot support negative claims. |
| `R-UNSUPPORTED-ABI` | Unsupported ABI events | Arguments were deliberately not decoded. |
| `R-INCOMPLETE` | Coverage incomplete with a reason | Report is not complete evidence. |

The report also records counter-evidence (for example the same path opened
successfully) and suggests follow-up commands. It never claims causality.

## Comparison

Runs are aligned by process signature `parent_exe>exe#occurrence`, not by PID or
wall-clock time. Path outcomes and added/removed paths are compared only when
both runs use the same capture profile. Absolute paths make a comparison
incomparable and are called out. Network endpoints are never compared across
runs because the salt is per run.

## CLI and TUI contracts

- stdout is reserved for command results; of `run`, it belongs to the child.
  Human diagnostics go to stderr.
- `--json` emits schema-versioned JSON; `events` additionally supports NDJSON.
  ANSI is never emitted on machine output, and `NO_COLOR` is honoured.
- Exit codes are documented in the README and enforced by integration tests.
- `inspect` refuses to start without a TTY or with `--json`. The TUI restores
  the terminal on normal exit, errors and handled signals, and uses tabs below
  110 columns.

## Invariants worth preserving

1. `undertow-analysis` stays pure. Any new rule is testable from a hand-built
   `RunSnapshot`.
2. Every persisted path passes through the redactor before serialization.
   `LaunchSpec` deliberately does not implement `Serialize`, and its `Debug`
   prints only argv count.
3. Coverage is recorded independently of the child exit status. Incomplete
   evidence is never rendered as success.
4. The tracer never decodes a syscall absent from its explicit table. Unknown
   ABIs are marked, not guessed.
5. Unsafe blocks are limited to `undertow-linux` wrappers and carry `SAFETY`
   comments. Domain crates deny `unsafe_op_in_unsafe_fn`.
