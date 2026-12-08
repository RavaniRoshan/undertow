# Benchmarks

Every number here was measured on the host described below with release
binaries. These are not guarantees, and they are not comparable across machines.
The plan's thresholds are acceptance targets; where a target was not
demonstrated, that is stated explicitly.

## Host and build

| Item | Value |
| --- | --- |
| Machine | WSL2 on Windows (`6.18.58.1-microsoft-standard-WSL2`), x86_64 |
| Filesystem | ext4 under WSL2 virtual disk (`/tmp`) |
| Rust | `1.99.0` stable, edition 2024 |
| Profile | `cargo build --release --workspace` (`lto = "thin"`, `codegen-units = 1`) |
| Undertow | 0.1.0, schema version 1 |
| strace | **not installed**; no strace baseline was measured |
| Workload | `target/release/workload --events N`: alternating opens of an existing file and a guaranteed-ENOENT file, both inside the workspace |

## Overhead, 20 000 open attempts × 10 repetitions

Command (reproducible): `EVENTS=20000 REPS=10 benches/run.sh`.

- Direct execution, 10 samples (GNU `time %e`, 10 ms resolution):
  `0.03, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04`
  - median `0.04 s`, p95 `0.04 s`
- Traced, 10 samples:
  `4.24, 4.26, 4.28, 4.30, 4.30, 4.32, 4.35, 4.43, 7.01, 7.02`
  - median `4.31 s`, p95 `7.02 s`
  - ratio vs no tracer: **~108×** (median)

This is far above the plan's aspirational "no worse than 2× comparable strace"
target. The dominant cost is ptrace syscall-stop round trips on WSL2, not
storage: the event volume is ~1.5 events per attempt (see below). On this host
Undertow is a diagnosis tool for failed runs, not a low-overhead production
tracer.

Why no strace comparison: `strace` is not installed on the host, and installing
packages was out of scope. The claim "2× strace" is therefore **not verified**
and must not be repeated as if it were.

## Event volume, storage and report latency

One traced run with 50 000 open attempts (one repetition):

```sh
UNDERTOW_STATE_DIR=/tmp/u-state undertow --json run \
  --label bench50k --report-file /tmp/bench50k.json -- \
  target/release/workload --events 50000 --dir /tmp/u-data
```

| Metric | Measured |
| --- | --- |
| Stored events | 75 015 |
| Dropped events | 0 |
| Run state | complete |
| Wall time (GNU `time`) | 10.37 s |
| Peak RSS (GNU `time -v`, maximum resident set) | 94 316 KiB ≈ 92.1 MiB |
| Database file size | ≈ 22 MiB |
| `undertow explain --run <id>` | 0.20 s |
| Findings | 0 (the workload exits 0, so no failing chain) |

Smaller run (5 000 attempts → 7 515 events): `explain` 0.02 s, database 2.3 MiB.

Against the plan's targets at 100 000 events:

- p95 report latency < 2 s: **supported by measurement at 75 015 events**
  (`explain` 0.20 s). The 100 000-event point itself was not run.
- RSS < 256 MiB at the configured cap: **not demonstrated** at the 1 000 000
  event default cap. Measured peak at 75 015 events was ~92 MiB, which is
  consistent with, but not proof of, staying under 256 MiB at 100 000.
- Overhead ≤ 2× strace: **not demonstrated** (see above).

## Reproducing

```sh
cargo build --release --workspace
EVENTS=20000 REPS=10 benches/run.sh
```

To reproduce the 50k-event numbers:

```sh
tmp=$(mktemp -d)
UNDERTOW_STATE_DIR=$tmp/state /usr/bin/time -v \
  target/release/undertow --json run --label bench50k \
  --report-file $tmp/report.json -- \
  target/release/workload --events 50000 --dir $tmp/data
id=$(python3 -c "import json;print(json.load(open('$tmp/report.json'))['run']['id'])")
/usr/bin/time -f 'explain %es' \
  env UNDERTOW_STATE_DIR=$tmp/state target/release/undertow explain --run "$id" >/dev/null
```

## Interpretation notes

- Syscall durations recorded by Undertow include tracer overhead; they are wall
  time, not CPU time. `R-SLOW-SYSCALL` uses a 250 ms threshold for that reason.
- The workload is synthetic and targets file-open decoding. It is not a build,
  test suite or real application. Do not use it alone to claim superiority over
  any other tool.
- Two traced samples were ~7 s versus ~4.3 s for the rest. The outlier is
  reported rather than trimmed; it likely reflects WSL2 scheduling or disk
  stalls, but that cause was not isolated.
