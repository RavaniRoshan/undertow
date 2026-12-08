# ADR 0001 — ptrace as the P0 collector backend

Status: accepted · Date: 2026-12-08

## Context

Undertow must trace a command the operator launches on Linux without root,
capture a curated syscall set, follow forks/threads/exec, and fail closed when
the kernel denies tracing. Candidate mechanisms were ptrace and eBPF (Aya).

## Decision

Use `ptrace` on Linux x86_64 for the P0/P1 backend.

- `PTRACE_TRACEME` in the forked child, initial `SIGSTOP`, then `execv`. No
  attach-to-PID path exists.
- `waitpid(-1, __WALL)` with `TRACESYSGOOD`, `TRACEFORK`, `TRACEVFORK`,
  `TRACECLONE`, `TRACEEXEC`, and `EXITKILL` when accepted.
- `PTRACE_GET_SYSCALL_INFO` is preferred; registers are a fallback only when the
  call is unavailable. No blind entry/exit toggling on every stop.
- An explicit x86_64 syscall table. Unknown syscalls and non-native ABIs are
  ignored/marked, never decoded with guessed registers.
- Tracee memory is read with bounded `process_vm_readv`, with a `/proc` fallback
  only where needed.

## Consequences

- No root requirement; a restrictive Yama/container policy produces a clear
  `doctor` error instead of weakened coverage.
- ptrace overhead is significant, especially in WSL2. Measured numbers are
  published in `docs/benchmarks.md`; the plan's 2× strace target is not claimed.
- Signals and job control need careful forwarding. Job-control stops are
  recorded but suppressed so the tree does not stall; this is a documented
  behavioural difference.
- aarch64 needs a separate decoder table and is deferred.

## Alternatives rejected

- **Aya eBPF.** Better overhead and kernel-wide visibility, but it changes the
  privilege model, requires per-kernel capability probes and ring-buffer loss
  accounting, and cannot be validated for parity within this release. Deferred
  to P2 with its own ADR before adoption.
- **`/proc` polling only.** Cannot see completed short-lived syscalls or
  reliably follow thread-group exec; unacceptable for the product claim.
- **strace as a subprocess.** Adds a strong dependency and a second parsing
  format; it also makes us inherit another tool's coverage assumptions.
