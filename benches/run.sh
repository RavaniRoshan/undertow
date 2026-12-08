#!/bin/sh
# Reproducible overhead benchmark: identical workload with and without the
# tracer. Requires release binaries (`cargo build --release`) and python3 for
# the summary. All results go to stdout; nothing is uploaded.
#
#   benches/run.sh
#   EVENTS=50000 REPS=10 benches/run.sh
#
# Host-specific results are not comparable across machines. Record the host,
# kernel and filesystem alongside any numbers you publish.

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin=$root/target/release
events=${EVENTS:-20000}
reps=${REPS:-10}

[ -x "$bin/undertow" ] || {
    echo "build release binaries first: cargo build --release" >&2
    exit 1
}
[ -x "$bin/workload" ] || {
    echo "release workload binary missing; cargo build --release --workspace" >&2
    exit 1
}

work=$(mktemp -d "${TMPDIR:-/tmp}/undertow-bench.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

echo "host: $(uname -srm)"
echo "workload: $events open attempts per run, $reps repetitions"
echo

i=1
while [ "$i" -le "$reps" ]; do
    /usr/bin/time -f "%e" -o "$work/direct-$i.time" \
        "$bin/workload" --events "$events" --dir "$work/direct-data" 2>/dev/null
    UNDERTOW_STATE_DIR="$work/state" \
        /usr/bin/time -f "%e" -o "$work/traced-$i.time" \
        "$bin/undertow" run --label "bench-$i" \
        --report-file "$work/report-$i.json" \
        -- "$bin/workload" --events "$events" --dir "$work/traced-data" 2>/dev/null
    i=$((i + 1))
done

python3 - "$work" <<'PY'
import glob
import math
import statistics
import sys

work = sys.argv[1]


def samples(kind):
    values = []
    for path in glob.glob(f"{work}/{kind}-*.time"):
        values.append(float(open(path).read().strip()))
    return sorted(values)


def p95(values):
    return values[min(len(values) - 1, math.ceil(0.95 * len(values)) - 1)]


direct = samples("direct")
traced = samples("traced")
print(f"direct  n={len(direct):<3} median={statistics.median(direct):.2f}s p95={p95(direct):.2f}s raw={direct}")
print(f"traced  n={len(traced):<3} median={statistics.median(traced):.2f}s p95={p95(traced):.2f}s raw={traced}")
ratio = statistics.median(traced) / statistics.median(direct)
print(f"median overhead ratio: {ratio:.1f}x (vs no tracer; strace baseline not measured)")
PY
