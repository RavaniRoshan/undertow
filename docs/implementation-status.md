# Implementation status

Snapshot: 2026-12-08, version 0.1.0. Host: WSL2, `6.18.58.1-microsoft-standard-WSL2`,
x86_64, Rust 1.99.0. This file records what was built and verified, not what the
plan hoped for. Update it with every milestone.

## Milestones

| Milestone | Status | Evidence |
| --- | --- | --- |
| M0 — ptrace spike, probe, ADRs, fixtures | Done | `doctor` reports `syscall_info=true`, `exitkill=true`; ADRs 0001–0005; `fixtures/` demo. |
| M1 — model, collector, decoder, `doctor/run` | Done | U01, U05 and the process/thread tests below. |
| M2 — storage, graph, rules, CLI queries, redaction | Done | U03, U04; schema/store tests; CLI integration tests. |
| M3 — compare/export, benchmarks, docs | Done | U06; `docs/benchmarks.md`; this release. |
| M4 — TUI and CI artifacts | Partial | TUI implemented, unit-tested and PTY-smoke-tested (`script -qec`, exit 0, terminal restored); live-follow and artifact upload are not. |
| M5 — P2 research | Not started | ADR 0005 records the scope decision. |

## P0 checklist

| Requirement | Status | Notes |
| --- | --- | --- |
| Linux x86_64 launched-command tracing | Done | ptrace backend, no attach-to-PID. |
| Process/thread lifecycle | Done | fork/vfork/clone events, `__WALL`, thread groups, non-leader exec remap, descendant wait. |
| Selected file/network syscall metadata | Done | Explicit x86_64 table; unknown syscalls ignored; unsupported ABI marked. |
| Bounded event pipeline | Done | 8192 queue, non-blocking sink, gap evidence, 1M event / 1 GiB defaults. |
| Local storage | Done | SQLite WAL, schema 1, batched writer, crash recovery, retention. |
| Deterministic reports | Done | Eight rules, evidence links, counter-evidence, no causal claims. |
| Process tree | Done | Deterministic ordering by process number. |
| Run diff | Done | Signature alignment; profile mismatch reported as incomparable. |
| JSON export | Done | Versioned bundle, `0600`, `--force` required to overwrite. |
| Redaction | Done | Workspace-relative / salted digests / explicit raw mode. |
| `doctor` | Done | Measured capabilities and storage status. |
| Tests | Done | 38 tests, see counts below. |

## P1 checklist

| Requirement | Status | Notes |
| --- | --- | --- |
| Ratatui inspector | Done | Read-only, three panes ≥110 columns, tabs below, search/filter/help, terminal restore. |
| Optional CI artifacts | Not done | No workflow artifact upload; runs stay local. |
| File dependency graph | Done | `undertow graph` (human/JSON/DOT). |
| Explicit resource sampling | Not done | No sampled CPU/RSS counters; `wait4` accounting only for exits. |
| aarch64 | Not done | Deferred; binary refuses non-x86_64 tracing. |

## P2 research

| Item | Status |
| --- | --- |
| Aya eBPF backend | Deferred; needs capability probes, ring-buffer loss accounting, privilege model and measured parity. |
| macOS/Windows backends | Deferred; no implementation. |
| SDK/agent adapters, build-system plugins | Deferred; JSON export is the intended integration surface. |
| OTel export | Deferred; would need a distinct schema adapter. |

## Acceptance journeys

| ID | Status | Evidence |
| --- | --- | --- |
| U01 `run -- /bin/sh -c 'exit 7'` returns 7 | Pass | `run_propagates_child_exit_and_writes_report`; signaled variant returns 143. |
| U02 descendants, thread exec, unsupported ABI | Pass (tested) | `missing_file_…` asserts shell+child; `non_leader_thread_exec_is_tracked`; unsupported ABI is unit-tested in analysis. PID reuse after exit is handled by incarnation IDs but not separately exercised. |
| U03 missing file shows ENOENT, process, evidence; no causal claim | Pass | `missing_file_is_reported_near_the_failure_and_filterable`; rules tests for medium/low severity and negative control. |
| U04 secrets not exposed; unsafe strings escaped | Pass (tested subset) | `external_absolute_paths_are_hashed_not_stored`; `sanitize_display`; `LaunchSpec` has no `Serialize` and redacted `Debug`. No dedicated test for every control character. |
| U05 SIGINT/tracer failure stops and reaps; interrupted run readable | Partial | Watchdog, interrupt handling and incomplete runs are implemented; `R-INCOMPLETE` is unit-tested. No PTY-driven SIGINT integration test yet. |
| U06 comparison highlights identities/outcomes without host paths | Pass | `compare_reports_comparable_runs`; diff unit tests for profile mismatch and outcome changes. |

## Verification run

Commands and expected results on the recorded host:

```sh
cargo fmt --all -- --check                                  # clean
cargo clippy --workspace --all-targets -- -D warnings       # clean
cargo test --workspace                                      # 38 passed, 0 failed, 0 ignored
cargo test --doc --workspace                                # 0 doc tests
cargo build --release --workspace                           # success
```

Test breakdown:

| Suite | Count |
| --- | --- |
| `undertow-linux` unit tests | 4 |
| `undertow-store` unit tests | 3 |
| `undertow-tui` unit tests | 2 |
| `undertow-fixtures` unit test | 1 |
| `undertow-model` property/invariant tests | 4 |
| `undertow-analysis` rule/diff tests | 11 |
| `undertow-cli` end-to-end tests | 13 |
| **Total** | **38** |

The CLI suite launches real processes and is skipped by nothing: if `ptrace` is
denied, it fails with the kernel error.

## Known defects and limitations

1. **Overhead.** Measured ~108× versus no tracer on a WSL2 file-open workload;
   no strace baseline was measured. The plan's 2× target is not claimed.
2. **Report latency/RSS.** `explain` took 0.20 s and peak RSS ~92 MiB at 75 015
   events. The 100 000-event and 1M-event cap points were not measured.
3. **Job control.** `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` are recorded but
   suppressed; interactive job control can differ under trace.
4. **Root pre-exec identity.** The raw process history can contain a pre-exec
   row for the tracer's own binary before the initial exec. The tree uses the
   latest incarnation, but the history is visible in `export`.
5. **MSRV.** Declared 1.88; only the pinned 1.99.0 toolchain was built.
6. **cargo deny / SBOM.** Not configured; `cargo audit` is advisory in CI.
7. **crates.io.** Name taken; GitHub Releases only.
8. **aarch64, macOS, Windows, eBPF, live TUI, resource sampling, OTel, SDK
   adapters** are deferred per ADR 0005. No placeholder UI references them as
   available.
