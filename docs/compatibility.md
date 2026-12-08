# Compatibility

Undertow is deliberately narrow. A capability that cannot be measured is not
advertised.

## Support matrix

| Platform | Status | Notes |
| --- | --- | --- |
| Linux x86_64, native | Supported and tested in CI | Kernel must permit `ptrace` on a child. |
| Linux x86_64 under WSL2 | Tested on `6.18.58.1-microsoft-standard-WSL2` | Primary development host. Overhead is high; see `docs/benchmarks.md`. |
| Linux x86_64 under WSL1 | Unsupported | Not probed; `waitpid(__WALL)` and ptrace semantics differ. |
| Linux aarch64 | Not implemented | P1 research. No decoder table exists, and the binary refuses to trace. |
| Linux i386 / x32 tracees | Observed as unsupported ABI | Events are emitted (`trace.unsupported_abi`); arguments are not decoded. |
| macOS, Windows, BSD | Unsupported | No collector backend. |

The workspace pins Rust `1.99.0` in `rust-toolchain.toml` and declares a minimum
of Rust 1.88 (edition 2024 let-chains). A C compiler is needed because
`rusqlite` links a bundled SQLite.

## Capability probe

`undertow doctor [--json]` measures, rather than assumes:

- platform, architecture and kernel release;
- whether the backend supports the platform at all;
- whether `ptrace` is permitted (and the errno when it is not);
- whether `PTRACE_GET_SYSCALL_INFO` returns entry/exit records;
- whether `PTRACE_O_EXITKILL` is accepted;
- storage path, writability, database size, run count and schema version;
- WSL detection and Yama notes when present.

`doctor` exits 0 when the core capabilities are usable. A denied `ptrace` is
reported as `ptrace_allowed=false` with the errno; do not treat that as a
successful tracing environment. Backend selection for other platforms is a
future ADR, not a hidden fallback.

## Kernel behaviour that matters

- `PTRACE_GET_SYSCALL_INFO` is used when the kernel supports it. If it is
  absent, the tracer falls back to entry/exit stops with registers; coverage and
  completeness accounting remain the same.
- `PTRACE_O_TRACEFORK/VFORK/CLONE` plus `waitpid(-1, __WALL)` are required to
  follow thread groups. The tracer maps a non-leader thread exec onto the
  process's thread group.
- `PTRACE_O_EXITKILL` is requested; if the kernel rejects the option, the tracer
  retries without it and records the reduced guarantee in capabilities.
- Signals are forwarded except `SIGTRAP` handling and job-control stops
  (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`), which are recorded but
  suppressed so the traced tree does not stall.
- A watchdog (`--timeout-secs`) kills the launched tree when the trace exceeds
  the deadline; the run is marked incomplete with the reason.

## Syscall coverage (x86_64 native ABI)

`execve`, `execveat`, `open`, `openat`, `openat2`, `close`, `close_range`,
`dup`, `dup2`, `dup3`, `chdir`, `fchdir`, `stat`, `lstat`, `newfstatat`,
`statx`, `access`, `faccessat`, `faccessat2`, `rename`, `renameat`,
`renameat2`, `unlink`, `unlinkat`, `mkdir`, `mkdirat`, `rmdir`, `connect`,
`bind`, `exit`, `exit_group`.

`fork`/`vfork`/`clone` are observed through ptrace events, not decoded as
syscalls. Any syscall not in the table is ignored rather than guessed. Reads,
writes, `mmap` and buffer contents are not recorded; an open is an attempted
access, not a completed read.

## Degraded modes

| Situation | Behaviour |
| --- | --- |
| ptrace denied | `doctor` reports the errno; `run` fails before launching with a tool error. |
| Unsupported ABI encountered | Run continues; event marked `trace.unsupported_abi`; coverage reduced. |
| Queue overflow | Drops are counted; `trace.gap` evidence emitted; run marked incomplete. |
| Event cap or byte cap reached | Tracing stops by default; run marked incomplete with the reason. |
| Storage writer dies | Collector stops; run marked incomplete; diagnostic on stderr. |
| SIGINT/SIGTERM to Undertow | Launched tree is stopped/reaped; the run remains stored and readable as incomplete. |
| Database schema newer than binary | Open fails with `IncompatibleSchema`; no silent migration. |
