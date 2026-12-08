# Undertow

Command-scoped syscall evidence tracer for local Linux builds and tests.

Undertow launches a command you choose, observes a curated set of process,
file and network syscalls with `ptrace`, stores the normalized evidence in a
local SQLite database, and explains failures with deterministic rules. It is an
observer, not an enforcement engine, sandbox or security audit product.

The project page, with install steps and a real traced run, is at
<https://ravaniroshan.github.io/undertow/>.

```sh
undertow run --label broken -- ./fixtures/broken-build.sh
undertow explain --last
```

The report names the process, the attempted open, the errno and the event
sequence numbers behind every statement. Absence of a finding is not evidence
of correctness, and a missing file near a failed exit is reported as a
*candidate*, never as a proven cause.

## Status

Version 0.1.0. Linux x86_64 only. Developed and tested on WSL2
(`6.18.58.1-microsoft-standard-WSL2`) and on native Linux CI. macOS, Windows,
WSL1 and aarch64 are not supported yet; aarch64 remains P1 research.

- Core tracing, storage, analysis, CLI and TUI are implemented.
- 38 tests (unit, property and end-to-end CLI) pass on the recorded host.
- Benchmarks and known limitations are recorded honestly in
  [`docs/benchmarks.md`](docs/benchmarks.md).
- The crates.io name `undertow` is already taken by an unrelated project, so
  distribution is via GitHub Releases, not crates.io.
- The name is a working name. This project is unrelated to Red Hat's Java
  Undertow web server.

## Build and install

Requirements: Linux x86_64, Rust 1.88 or newer (the pinned toolchain is
`1.99.0`), a C compiler for the bundled SQLite build, and permission to use
`ptrace` on processes you launch. Root is not required; a restrictive Yama
`ptrace_scope` or container seccomp profile can still deny tracing, and
`undertow doctor` reports that before anything runs.

```sh
git clone https://github.com/RavaniRoshan/undertow.git
cd undertow
cargo build --release
./target/release/undertow doctor
```

To install the binary somewhere on `PATH`:

```sh
install -m 0755 target/release/undertow ~/.local/bin/undertow
```

Uninstall by deleting the binary. Stored runs live in
`$UNDERTOW_STATE_DIR`, else `$XDG_STATE_HOME/undertow`, else
`~/.local/state/undertow`; remove that directory to remove all local data.
`undertow purge <id> --yes` and `undertow prune --yes` delete stored runs
without touching the binary.

## Command overview

| Command | Purpose |
| --- | --- |
| `doctor` | Probe ptrace, syscall decoding, `EXITKILL`, storage and platform. |
| `run -- <cmd…>` | Trace the command and write a report. |
| `list` | List stored runs, newest first. |
| `explain [--run ID \| --last]` | Findings, process tree, counters, next commands. |
| `tree` | Observed process tree. |
| `events` | Query normalized events, with filters and pagination. |
| `compare OLD NEW` | Deterministic run diff within the same redaction profile. |
| `export ID --output FILE` | Versioned JSON bundle of run, processes, events, findings. |
| `graph` | Evidence graph as a node listing, JSON or DOT. |
| `inspect` | Read-only TUI inspector; requires a TTY. |
| `purge ID --yes` | Delete one stored run permanently. |
| `prune [--yes]` | Apply the retention policy (dry run without `--yes`). |

Machine output uses schema version 1, stable field names and no ANSI escapes.
Human diagnostics go to stderr; `run` leaves stdout and stderr to the child.
`run --json` requires `--report-file` because stdout belongs to the traced
command.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (or the child exited 0). |
| 2 | Invalid input or usage. |
| 3 | Missing/incompatible run, or unsupported capability. |
| 4 | Storage or internal failure. |
| 5 | Incomplete evidence with `--require-complete`. |
| 125 | Tool error before launch. |
| 128+N | The traced child was killed by signal `N`. |
| child code | `run` otherwise returns the traced command's exit status. |

`--require-complete` never hides a failing child status; it only maps a
successful-but-incomplete trace to exit 5.

### Examples

```sh
# The demo fixture: a child fails on a missing required config.
undertow run --label broken -- ./fixtures/broken-build.sh
undertow explain --last
undertow tree --last
undertow events --last --kind file.open --failed --format ndjson

# The same shape with every file present, then compare the two runs.
undertow run --label good -- ./fixtures/good-build.sh
undertow list --json          # copy the two run IDs
undertow compare <old-id> <new-id>

# Export a shareable bundle, then purge local data.
undertow export "$RUN_ID" --output run.json
undertow purge "$RUN_ID" --yes
```

## What is captured

Decoded syscalls on x86_64: exec/execveat, fork/clone/vfork lifecycle events,
open/openat/openat2, close/close_range, dup/dup2/dup3, stat/lstat/newfstatat/
statx, access/faccessat/faccessat2, rename variants, unlink variants, mkdir
variants, rmdir, connect, bind, chdir/fchdir, and process exit.

Every event records a monotonic timestamp, sequence number, process
incarnation, normalized outcome and bounded metadata. File opens are
*attempted accesses*, not proof that bytes were read. Non-blocking connects are
reported as pending, not as established connections. Payloads, environment
values and argv values are not stored; argv only appears as a count.

### Privacy defaults

- Paths inside the launch directory are stored relative to it.
- Paths outside it are replaced by a per-run salted BLAKE3 digest (`ext:…`).
- Network endpoints are always redacted to a per-run digest.
- Salt is random per run, held in memory only, and never persisted; digests are
  therefore not comparable across runs.
- `--paths raw` stores absolute paths and prints a warning. Reports and exports
  are sensitive even with redaction.
- State files are created user-only (`0600` database, `0700` directory).
- No telemetry, no network access, no AI dependency.

## Architecture

```
CLI / TUI
   │
   ├── undertow-analysis   pure rules, graph, diff, reports
   ├── undertow-store      SQLite, WAL, batched writer, retention
   ├── undertow-collector  backend contract and capability probe
   └── undertow-linux      ptrace supervisor, decoder, redaction
             │
        undertow-model    schema types, no OS calls
```

See [`docs/architecture.md`](docs/architecture.md) for the actual event
pipeline, failure handling and invariants, and
[`docs/threat-model.md`](docs/threat-model.md) for what Undertow does and does
not protect against.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --doc --workspace
cargo build --release
./benches/run.sh
```

The tracer integration tests launch real processes and therefore need `ptrace`
permission on the test host. Tests run in isolated temporary state directories.
`cargo test --workspace` skips nothing silently: if tracing is denied, the
integration tests fail with the kernel error instead of passing.

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md) and
[`docs/implementation-status.md`](docs/implementation-status.md).

## Known limitations

- Only commands launched by Undertow are traced; attach-to-PID is out of scope.
- x86_64 native ABI only. i386/x32 syscalls are marked unsupported instead of
  being decoded with the wrong registers.
- Job-control stops (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`) are recorded
  but suppressed to keep the traced tree running; an interactive program that
  expects terminal job control may behave differently under the tracer.
- `ptrace` imposes substantial overhead on syscall-heavy workloads, especially
  in WSL2. Measured numbers are in `docs/benchmarks.md`; the plan's 2× strace
  target was not demonstrated because `strace` was unavailable on the test
  host, and the measured overhead versus no tracer is far above 2× here.
- The TUI is read-only and inspectors one completed run; live following is P1.
- No import of external trace formats, no OTel export, no macOS/Windows
  backend. These are documented future work, not hidden placeholders.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution you
intentionally submit for inclusion in the work shall be dual-licensed as above,
without any additional terms or conditions.
