# Undertow — product, design and architecture specification

Version: 1.0 | 2026-12-08 | Status: proposed engineering specification | Independent Rust project

## 1. Product thesis

Undertow turns a command execution into a queryable evidence graph. A developer can run an existing build or test command and find which processes ran, what files they attempted to open, where failures occurred and how two executions differ. Initial buyer/user: backend engineers, build maintainers and coding-agent developers investigating local Linux runs or CI failures. Initial job: explain a failed build in less manual work than reading a raw syscall trace. It is an observer, not an enforcement engine or a general security audit product.

**First demo:** trace a fixture that spawns a child, opens a missing required config, reads a valid dependency and exits nonzero. The report links the child and failed open to raw evidence, labels uncertainty and shows a second successful run. A user can inspect the cause without relying on an LLM.

### Scope and exclusions

| Priority | Requirements |
|---|---|
| P0 | Linux x86_64 launched-command tracing, process/thread lifecycle, selected file/network syscall metadata, bounded event pipeline, local storage, deterministic reports, process tree, run diff, JSON export, redaction, doctor, tests |
| P1 | Ratatui inspector, optional CI artifacts, file dependency graph, explicit resource sampling, aarch64 after backend tests |
| P2 | Optional Aya eBPF backend, longer runs, SDK/agent adapters, build-system plugins, macOS/Windows backend research |

MVP explicitly excludes attach-to-arbitrary-PID, kernel-wide monitoring, packet payloads, environment values, command argument capture by default, syscall rewriting, automatic fault injection, complete provenance, causal certainty, and security-policy enforcement. Trace only a command the operator launches and has permission to observe. No root requirement for P0; restricted kernels may prevent tracing. WSL2 is a target development environment, not a support promise until tested. WSL1 and non-Linux collection unsupported; portable offline report reading is desirable.

## 2. User journeys and CLI contract

```sh
undertow doctor --json
undertow run --label broken -- ./fixtures/broken-build.sh
undertow list
undertow explain --last
undertow tree --last
undertow events --run <id> --kind file.open --failed --format ndjson
undertow compare <old-id> <new-id> --format json
undertow inspect --last
undertow export <id> --output report.json
undertow purge <id> --yes
```

`run` requires `--` and direct argv; preserve working directory and child stdout/stderr. Default terminal stdio inherited; reports written to stderr, storage or explicit output file. `run --json` is prohibited with inherited stdout; `--report-file` supplies machine results. Non-TTY output stays clean. `run` returns child exit status, or 128+signal for signaled exit; tool errors before launch use 125 with structured diagnostic, acknowledging child exit 125 can collide. `explain/list/tree/events/compare/export/doctor` use 0 success, 2 invalid input, 3 missing/incompatible run or unsupported capability, 4 storage/internal failure, 5 incomplete evidence when `--require-complete` is set. `inspect` only on TTY. IDs are explicit or `--last`, mutually exclusive. `--require-complete` must not hide child failure status; record trace completeness separately.

### U-CLI acceptance examples

- U01: `undertow run -- /bin/sh -c 'exit 7'` returns 7; report has root exit event and status.
- U02: fork/thread/exec fixtures identify descendants even when PID is reused or non-leader thread execs; unsupported ABI explicitly marked.
- U03: missing file shows `ENOENT`, process and evidence IDs; no claim that every ENOENT is a failure cause.
- U04: default secret fixtures do not expose argv/env/buffers; unsafe string rendering escaped; explicit raw-path mode warns about privacy.
- U05: SIGINT and tracer failure terminate or cleanly stop/reap the launched trace tree; interrupted run remains readable with incomplete state.
- U06: comparison highlights added/removed executable identities, file access patterns and failed operations without conflating host-specific paths.

## 3. System architecture

```mermaid
flowchart LR
  CLI --> Supervisor
  Supervisor --> LinuxPtrace
  LinuxPtrace --> Decoder
  Decoder --> Normalizer
  Normalizer --> BoundedQueue
  BoundedQueue --> Writer[SQLite writer]
  Writer --> Query[Query / graph]
  Query --> Rules[Evidence rules]
  Query --> Diff
  Rules --> CLI
  Query --> TUI
  Diff --> CLI
```

### Cargo workspace

| Crate | Responsibilities / dependencies |
|---|---|
| undertow-model | Stable event, run, process and evidence schemas; serde; no OS calls |
| undertow-collector | Backend contract, capability flags, lifecycle/cancellation; platform-neutral trait |
| undertow-linux | ptrace supervisor, wait loop, bounded memory reads, ABI/syscall decoder; nix/rustix/libc where audited |
| undertow-store | SQLite via rusqlite, migrations, batched writes, queries and retention |
| undertow-analysis | Process/file relationships, diagnosis rules, comparison; pure deterministic algorithms |
| undertow-cli | clap commands, lifecycle, exit/stdio contract |
| undertow-tui | ratatui read-only inspector, query paging |
| undertow-fixtures | Integration harness, native test children and benchmark tools |

Dependency arrows: CLI/TUI -> model/store/analysis/collector; linux -> collector/model; analysis -> model only (query results passed in); storage -> model. No platform IO in analysis. Public API uses `Collector::probe() -> Capabilities`, `Collector::run(LaunchSpec, EventSink, Cancellation) -> RunOutcome`, `RunStore::query(Query) -> Page<Event>`, and `analyze(&RunSnapshot) -> Vec<Finding>`. `LaunchSpec` stores argv for execution in memory but persistence sanitizes before serialization. Trait contracts are conceptual; refine after M0 with ADRs.

### Collector specification

- Spawn a cooperating tracee (minimal async-signal-safe pre-exec code or a dedicated launcher), stop before exec, establish ptrace options, use `waitpid` with thread-aware flags and `PTRACE_GET_SYSCALL_INFO` where supported. Follow clone/fork/vfork/exec/exit events; handle initial child stops, exec PID changes, syscall entry/exit pairing, restart signals, group stops and SIGTRAP distinctions. Do not blindly toggle entry/exit on every stop. Use `PTRACE_O_EXITKILL` when supported and own the launched tree. Forward genuine signals correctly. Avoid using process-wide signal handlers with unsafe shared state; test process groups and PTY explicitly.
- Track each task by internal incarnation ID, tid, tgid and start/creation sequence; track exec generation and thread group. Maintain scoped cwd/dirfd tables conservatively, including CLONE_FILES/CLONE_FS behavior and changes on exec/dup/close/chdir/fchdir. If resolution cannot be proven, preserve `raw_relative`, `dirfd`, and `resolution=unknown`; never invent canonical paths. Kernel paths can race, symlinks can change and namespace views differ.
- P0 decoder: exec/execveat, fork/clone/vfork lifecycle via ptrace events, open/openat/openat2, close/dup variants, chdir/fchdir, stat-like probes, rename/unlink/mkdir variants, connect/bind, exit. Build an explicit x86_64 native ABI table; 32-bit/x32 or unknown ABI emits unsupported-ABI event, never decodes wrong registers. File reads/writes/mmap coverage later; an open is an attempted access, not evidence of bytes read. Network metadata only address family, redacted endpoint and return status. Nonblocking connect is pending, not proof of connection. No payload capture. Do not decode pointers as strings without bounded reads.
- Bounded reads of tracee memory (`process_vm_readv` or ptrace fallback) capped per field, handle faults/partial reads and record truncation. No `read/write` buffer capture. No env values. Default executable basename, hashed paths or workspace-relative paths; paths outside workspace tokenize with per-run salt (cross-run compare can only match comparable keys). Default argv count only. Optional explicit `--paths workspace|hash|raw`; raw warns, never uploads. Treat output/export as sensitive even after redaction.
- Capture monotonic timestamp, sequence and return status. Sampling/queue overflow is explicit `gap` evidence with dropped counts or unknown count if impossible. Bounded producer/consumer, default queue 8192 events, per-field cap 4 KiB, max run 1 GiB stored and 1M events (configurable). When storage is unavailable, stop tracing safely rather than report false completeness. On event cap, mark incomplete and terminate the run by default; optional explicit continue-unobserved mode requires warning and does not imply complete evidence. Handle long-running descendants with timeout and explicit cleanup policy. No arbitrary sleeping to coordinate lifecycle.

### Storage and event schema

Local path `$XDG_STATE_HOME/undertow` or platform equivalent, user-only directory. SQLite per installation with WAL, single writer, bounded batch (e.g. 512 events or 100 ms), busy timeout, foreign keys and migrations. Tables: `runs(id, schema_version, label, started_at, completed_at, state, exit_kind, exit_code, capture_profile, coverage_json, dropped_count)`, `processes(run_id, proc_id, parent_id, tgid, tid, exec_generation, exe_key)`, `events(run_id, seq, mono_ns, proc_id, kind, result, errno, data_json)`, `findings(run_id, rule_id, severity, confidence, evidence_json)`. Index `(run_id, kind, seq)`, `(run_id, proc_id, seq)`; paginate by sequence. Lifecycle: starting -> running -> complete/incomplete/aborted; crash recovery marks unfinished runs incomplete. No default deletion until retention policy applied; default 30 days/5 GiB with explicit prune command and dry-run; do not delete active runs. Exports include schema version and coverage.

Example normalized event (illustrative):

```json
{"schema_version":1,"run_id":"r-01","seq":42,"mono_ns":2084000,"process_id":"p-2","kind":"file.open","result":{"ok":false,"errno":"ENOENT"},"data":{"path":"config.toml","resolution":"workspace_relative","flags":["RDONLY"]},"coverage":"observed"}
```

## 4. Evidence graph and diagnosis

Nodes: run, task incarnation, executable generation, observed path identity, endpoint identity, event. Edges: spawned, exec-replaced, attempted-open, renamed, connect-attempt, emitted-event. Each edge has source event IDs and confidence (`observed`, `inferred`, `unknown`). Rules are deterministic and explainable: missing file near failed child exit (candidate only), permission denial, child failure propagation candidate, repeated failing probe and unusually slow observed syscall (timing includes tracer overhead; not CPU time). Rank by evidence strength and temporal proximity, never use unsupported causal language. Report counter-evidence (e.g. same missing file in successful run). Unknown or dropped events reduce coverage; no negative claims from absence of data.

Comparison: align process signatures using normalized executable identity, parent signature and occurrence ordinal; compare aggregated syscall outcomes and path keys only within comparable redaction profiles. Show ambiguous alignment and incomparable fields. Do not treat timestamps across runs as aligned wall clocks. Export versioned JSON; no external graph database. P1 optional DOT output with escaping, sampled resource counters via wait4/proc; P2 OTel export with a distinct schema adapter.

## 5. Interaction design

Primary report: header (run, outcome, completeness, duration); top findings with evidence IDs; process tree; event counters; suggested inspection commands. TUI three panes at >=110 columns: process tree 28%, events 44%, evidence detail 28%; narrower layout uses tabs. `f` filter, `e` evidence, `c` compare, `/` search; render max visible rows and paginate; `inspect` reads a completed run or explicitly follows a live run in P1. Status labels: COMPLETE, INCOMPLETE, UNRESOLVED, REDACTED. No green success on partial trace.

```text
UNDERTOW / broken                       EXIT 2 | COMPLETE
Processes             Events                     Evidence
sh                    #41 exec child             #42 openat
└─ build-helper       #42 open config ENOENT     config.toml
                      #43 exit 2                 candidate: missing config
[?] help  [/] filter  [e] evidence  [q] quit
```

## 6. Verification matrix and benchmarks

| Test | Acceptance gate |
|---|---|
| Decoder/lifecycle | Unit fixtures for each supported syscall/ABI, fork/exec/thread/signal/restart/exit; reference traces from strace compare selected categories, not undocumented completeness |
| Safety | Tracee secrets, oversized strings, invalid pointers, hostile ANSI, process floods, queue caps, SIGINT, storage full, crash/reopen and process cleanup |
| Graph | Deterministic expected findings, benign ENOENT negative controls, ambiguity and dropped-event fixtures |
| Integration | Real Linux x86_64 VM/CI; native and WSL2 separately; denied ptrace reports actionable failure; no required root |
| Performance | Measure no tracer vs strace vs Undertow with identical selected calls; P0 aspirational p95 report <2s for 100k events, RSS <256 MiB at configured cap, overhead no worse than 2x comparable strace median on fixture suite; record actual values |

Use proptest for event ordering and graph invariants, fuzz decoders and import JSON, golden CLI snapshots. Run real workloads: shell fixture, Cargo incremental build, npm build and Python test suite when installed; no internet required during benchmarks. Report host-specific setup, overhead and missing coverage. eBPF backend later must publish per-kernel capability probes, ring buffer loss counters and privilege model; no stealth or bypass.

## 7. Delivery milestones

| Milestone | Deliverables | Gate |
|---|---|---|
| M0: 2–4 days | ptrace launch/signal/thread spike, kernel probe, ADRs, fixture baseline | No orphan tasks in test suite; native ABI confirmed; unsupported environments clear |
| M1: 1–2 weeks | Model, collector, selected syscall decoding, `doctor/run`, live stderr summaries | U01/U02/U05 pass; real fixture evidence |
| M2: 1–2 weeks | SQLite, graph, rules, list/explain/tree/events, redaction | U03/U04 pass; schema migration and interrupted run tests |
| M3: 1–2 weeks | compare/export, benchmarks, security and privacy review, docs | U06 plus bounded pipeline and negative controls; public MVP v0.1 |
| M4: 1–2 weeks | TUI and CI artifact integration | TUI snapshots/PTY tests, no regression; v0.2 |
| M5: research | Aya eBPF, optional platform backends, agent APIs | Separate ADR and measured parity before adoption |

Solo estimates are planning ranges, not deadlines; M0–M3 roughly 4–7 weeks depending on tracer correctness. Release only if all P0 gates pass.

## 8. Product validation and positioning

Competitors: strace is mature syscall tracing; eBPF tools are powerful system observability; build profilers specialize in timing/dependencies. Undertow's claim to test is command-scoped evidence, deterministic explanation and run comparison with conservative coverage. Recruit 10 local/CI developers; benchmark diagnosis time on 5 seeded failures against raw logs/strace; record false leads, time to first useful finding and repeat use. Goal: 6/10 independently find a useful diagnosis faster in matched tasks (hypothesis only). First distribution: GitHub, Rust communities, CI/build communities; free CLI. Optional future paid team-wide report retention, comparison and policy integrations after demand validation. Keep core independent; future Niki integration via subprocess and JSON, no tight dependency.

## 9. Reference material and constraints

- Linux ptrace API and lifecycle: https://man7.org/linux/man-pages/man2/ptrace.2.html
- strace baseline: https://man7.org/linux/man-pages/man1/strace.1.html
- strace internal design: https://github.com/strace/strace/blob/master/doc/INTERNALS.md
- Aya eBPF development (later): https://aya-rs.dev/book/
- Linux seccomp constraints (later, no enforcement in MVP): https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html

The cited APIs establish available mechanisms, not a proof of completeness or security. Verify actual kernel capabilities in M0.

## Engineering and delivery contract

This document is the source of truth for a new, independent repository. Implement in milestone order. Do not assume any other product, repository, hosted service, model API or private infrastructure exists. No paid service, card, or cloud deployment is required for the MVP. All proposed names are working names; verify trademarks, crates.io names and GitHub availability before publishing. Use a permissive dual MIT/Apache-2.0 license unless the owner decides otherwise; audit dependency licenses and fixture redistribution rights before release.

### Repository and development standards

- Use a Cargo workspace, stable Rust (edition 2024), a pinned `rust-toolchain.toml`, committed `Cargo.lock` and a documented minimum supported Rust version. Select compatible current dependency versions during bootstrap; record exact choices and rationale in ADRs rather than copying speculative version numbers.
- Separate domain types, algorithms, platform I/O, storage, CLI and TUI. The CLI and TUI call the same public library APIs. Keep platform-specific `unsafe` behind reviewed wrappers with `SAFETY` comments; forbid unsafe in pure domain crates. No `unwrap` or panic on external inputs; use typed errors. No implicit shell execution from untrusted strings.
- Use `clap`, `serde`/`serde_json`, `thiserror`, `tracing`, `blake3` where content hashes are needed; `ratatui` + `crossterm` only when an interactive view is justified. Prefer bounded synchronous code for core algorithms; use async only where concurrent I/O merits it. Evaluate dependencies before adding them. No mandatory AI or telemetry.
- Add `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `LICENSE-MIT`, `LICENSE-APACHE`, `docs/architecture.md`, `docs/threat-model.md`, `docs/compatibility.md`, `docs/benchmarks.md`, `docs/adr/`, `fixtures/`, `tests/`, `benches/`, `.github/workflows/`, and a reproducible demo. The architecture doc records what was actually built; this plan states targets.
- Each milestone begins with failing acceptance tests or reproducible experiments. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo test --doc --workspace`, and release builds; run `cargo audit` and `cargo deny check` in CI with documented exceptions, not blanket ignores. Feature-specific and platform integration tests must also run in suitable environments. Never mark skipped tests as passed.
- Keep user-visible stdout clean. Human diagnostics go to stderr; machine output is schema-versioned JSON/NDJSON with stable fields and no ANSI. Respect `NO_COLOR`, `--color auto|always|never`, non-TTY operation and `--help`. Exit codes are documented. Do not treat ANSI/control sequences from input or command output as trusted UI instructions.
- Document capabilities and degraded modes. Feature detection must precede execution; unsupported guarantees fail closed rather than silently weaken protection. Keep data local by default, private permissions on state files, explicit retention and deletion, no credentials in logs. Test cancellation, resource exhaustion, malformed inputs and interrupted writes.

### Design system and UX contract

CLI first; no mandatory web app. Design for 80x24 terminals, 120x40 wide terminals, narrow resizing, Unicode and ASCII fallback. Use native monospace typography, neutral terminal background and restrained semantic colors (green success/add, amber attention, red failure/remove, cyan focus). Color is redundant with icons or text labels. No gradients, persistent animation, visual noise or brand-dependent color assumptions. On non-interactive streams provide equivalent textual information. TUI: title/status line, primary content, contextual detail and bottom key hints; `?` help, `q` quit, arrows/j/k navigation, `/` search, Esc back. Never hijack shell input unless the user enters interactive mode. Restore terminal state after normal exit, errors and handled signals. Snapshot representative sizes and both color/no-color variants; PTY test key handling and resize. Accessibility: predictable focus, readable contrast, text alternatives for status, keyboard-only flow.

### Evidence, benchmarks and release

Every numerical threshold in this plan is a proposed acceptance target, not a measured result or promise. Publish hardware, OS/kernel, filesystem, dataset, release profile, baseline versions, repetitions (at least 10 timed runs for latency), median/p95 and raw samples. Separate warm/cold runs and capture failure cases. Do not use synthetic cases alone to claim superiority. Include independently reproducible commands and fixture provenance. A failed target blocks the associated claim; adjust implementation or document measured limitations.

Release process: CI matrix, reproducible build instructions, release archives with checksums, SBOM, dependency policy, changelog, installation/uninstall, version/schema migration test, smoke tests on clean hosts, security review and issue templates. Start with GitHub Releases and optional crates.io distribution after naming checks. No curl-to-shell installer required. Release a local demo and documentation before marketing; offer feedback channels with opt-in diagnostics and sanitized examples. Collect adoption evidence by interviews/issues, opt-in benchmark submissions and repeat use, without default telemetry.

### Execution instructions for the coding agent

1. Read the entire plan. Inspect the actual repository if one exists. Create an implementation checklist with milestone IDs, test IDs and status in `docs/implementation-status.md`.
2. Execute M0 capability and dependency spikes first. Record discoveries, rejected alternatives, risk decisions and exact build commands. If a design assumption fails, select the safer scoped alternative and record an ADR. Do not fabricate results.
3. Implement vertical slices with tests and docs before expanding scope. Keep commits small. Avoid placeholders, mock-only happy paths, fabricated benchmarks and UI that implies functionality absent in the engine.
4. For each milestone, record commands run, pass/fail/skip counts, remaining defects and acceptance evidence. Do not advance a security-dependent milestone if its gate fails. Keep optional later milestones separate from MVP release.
5. Final handoff: summarize supported platforms, actual tests, performance measurements, known limitations, install/demo commands and remaining work. Do not publish, push or create external accounts without owner authorization.
