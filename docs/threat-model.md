# Threat model

Undertow observes processes the operator launches. It is not a sandbox, not an
enforcement engine and not a general security audit tool. This document states
what it tries to protect and what it explicitly does not.

## Assets

1. **Traced secrets.** Environment values, argv values, file contents, I/O
   buffers, credentials in paths and socket payloads.
2. **Evidence integrity.** The report must not present guessed data as observed,
   dropped events as complete coverage, or a candidate as a proven cause.
3. **Host safety.** The tracer must not hang, orphan or kill unrelated
   processes, and must clean up the launched tree.
4. **Stored data.** Local database and exported reports may contain sensitive
   path digests, process identities and timing information.
5. **The operator's shell.** Terminal state, exit codes and stream separation.

## Adversaries and inputs

- A **traced program** that is buggy or hostile: floods syscalls, spawns many
  children or threads, execs from a non-leader thread, sends signals, blocks in
  job control, emits ANSI/control sequences, uses invalid pointers or changes
  its executable.
- **Hostile path and string content** that could inject terminal escapes into
  reports, TUI or exports.
- **Local users and processes** on a multi-user host.
- **Storage and CI artifacts** that are copied, shared or retained longer than
  intended.
- **The kernel and filesystem** can race: paths, symlinks, mount namespaces and
  `/proc` views may disagree with what was resolved.

## Trust boundaries and mitigations

| Boundary | Mitigation |
| --- | --- |
| Tracee memory → tracer | Bounded `process_vm_readv` reads with per-field caps (4 KiB), partial reads marked truncated, faults handled. No payload, env or argv-value capture. |
| Tracee → report text | `sanitize_display` escapes control characters before rendering; JSON serialization escapes strings; the TUI never interprets input as terminal commands. |
| Tracee → host process table | Only a child the operator launched is traced. `EXITKILL` is used when available. The supervisor follows descendants and reaps them; it never attaches to an unrelated PID. |
| Paths → persisted evidence | Workspace-relative paths or per-run salted BLAKE3 digests. The salt is random, memory-only and never written. Raw mode warns because reports become host-identifying. |
| Evidence → storage | State directory `0700`, database and sidecars `0600`. SQLite is opened locally with foreign keys and a schema version check. |
| Storage → coverage | Queue overflow, writer failure and caps produce explicit incomplete/gap evidence. A failed writer stops the trace instead of pretending success. |
| CLI streams | stdout is clean for machine consumers; of `run`, stdout belongs to the child. Human diagnostics go to stderr. Exit codes distinguish usage, missing run, storage, incomplete evidence and tool errors. |
| Exports | Written `0600`, refuse to overwrite without `--force`. Exports stay sensitive even after redaction and must be handled as artifacts. |

## Residual risks

- **Same-user access.** Any process running as the same user can read the state
  directory and database. Undertow does not add a second authorization layer.
- **Path races.** Resolution is lexical. Symlinks, bind mounts and namespace
  changes can make the reported path differ from the object actually opened.
  The report labels resolution and never claims a canonical path.
- **Hashed-path collisions and linkage.** Digests are 16 hex characters of a
  keyed BLAKE3 hash, truncated for display. They are not reversible without the
  salt, but they can correlate activity within one run. Cross-run comparison of
  hashed paths is deliberately disabled.
- **Reports are sensitive.** Even with default redaction, process names,
  relative paths, timings and failure patterns can disclose build structure.
  Purge or prune local runs and treat exports as private.
- **Overhead and timing side channels.** `ptrace` slows the tracee and the
  measured syscall durations include tracer overhead. Do not use them as
  precise performance measurements.
- **Restricted kernels.** Yama `ptrace_scope`, container seccomp and some
  hardened kernels can deny tracing. `doctor` reports the measured state; the
  tool fails closed rather than silently weakening coverage.
- **Job-control suppression.** `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` are
  recorded but not delivered, so interactive job control can behave
  differently inside a traced tree.
- **WSL1/other platforms.** Unsupported. Forks and `waitpid(__WALL)` semantics
  cannot be guaranteed there.

## Out of scope by design

- Attaching to arbitrary PIDs, kernel-wide or system-wide monitoring.
- Packet payloads, file contents, environment values, argv values.
- Syscall rewriting, fault injection, sandboxing or policy enforcement.
- Complete provenance or causal certainty. Findings are evidence-linked
  candidates.
- Malware analysis, privilege escalation detection or compliance auditing.

## Reporting a vulnerability

See [`../SECURITY.md`](../SECURITY.md). Do not include secrets, raw traces or
environment values in a report. A minimized command plus `doctor --json` output
is usually enough to reproduce an issue.
