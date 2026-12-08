#!/bin/sh
# Launch verifier: proves the repository, CI and published release are healthy.
#
#   scripts/verify-launch.sh               # local checks, CI and release asset
#   scripts/verify-launch.sh --local-only  # skip git-clean, CI and release checks
#
# Requirements: cargo, python3, git, sha256sum, tar; `gh` authenticated for the
# full mode, and util-linux `script` for the optional TUI smoke test. The first
# failing check prints FAIL and exits non-zero; every check prints ok when it
# passes. Nothing is uploaded and no repository file is modified.

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

mode=full
case "${1:-}" in
  --local-only) mode=local ;;
  "") ;;
  *) echo "usage: $0 [--local-only]" >&2; exit 2 ;;
esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/undertow-verify.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
state=$tmp/state
mkdir -p "$state" "$tmp/rel"
bin=$root/target/release/undertow

say() { printf '\n==> %s\n' "$*"; }
ok() { printf 'ok   %s\n' "$*"; }
fail() {
  printf 'FAIL %s\n' "$*" >&2
  exit 1
}

run_logged() {
  # run_logged <label> <log> <command...>
  label=$1
  log=$2
  shift 2
  if ! "$@" >"$log" 2>&1; then
    tail -n 40 "$log" >&2 || true
    fail "$label"
  fi
  ok "$label"
}

say "repository state"
head=$(git rev-parse HEAD)
if [ "$mode" = full ]; then
  [ "$(git rev-parse --abbrev-ref HEAD)" = main ] || fail "not on branch main"
  [ -z "$(git status --porcelain)" ] || fail "working tree is not clean"
  ok "clean main at $head"
else
  ok "HEAD $head (local-only)"
fi

say "local gates"
run_logged "cargo fmt" "$tmp/fmt.log" cargo fmt --all -- --check
run_logged "cargo clippy -D warnings" "$tmp/clippy.log" \
  cargo clippy --workspace --all-targets -- -D warnings
run_logged "workspace tests" "$tmp/tests.log" cargo test --workspace
if grep -q 'FAILED' "$tmp/tests.log"; then
  fail "a workspace test failed"
fi
total=$(grep -oE 'test result: ok\. [0-9]+ passed' "$tmp/tests.log" |
  awk '{ sum += $4 } END { print sum + 0 }')
[ "$total" -gt 0 ] || fail "no passing tests were counted"
readme_total=$(grep -oE '[0-9]+ tests' README.md | head -n 1 | awk '{ print $1 }')
[ "$readme_total" = "$total" ] ||
  fail "README documents $readme_total tests but the suite ran $total"
grep -q "\*\*$total\*\*" docs/implementation-status.md ||
  fail "docs/implementation-status.md does not record $total tests"
ok "$total tests (README and implementation status agree)"
run_logged "doc tests" "$tmp/doctest.log" cargo test --doc --workspace
run_logged "release build" "$tmp/release.log" cargo build --release --workspace
[ -x "$bin" ] || fail "release binary missing at $bin"

say "demo: broken build"
set +e
UNDERTOW_STATE_DIR=$state "$bin" --json run --label verify-demo \
  --report-file "$tmp/demo.json" -- ./fixtures/broken-build.sh \
  >/dev/null 2>"$tmp/demo.err"
demo_code=$?
set -e
[ "$demo_code" -eq 2 ] || fail "broken-build demo exited $demo_code, expected 2"
python3 - "$tmp/demo.json" <<'PY' || fail "broken-build report is wrong"
import json, sys
report = json.load(open(sys.argv[1]))
run = report["run"]
assert run["state"] == "complete", run
assert run["exit_code"] == 2, run
matches = [
    finding
    for finding in report["findings"]
    if finding["rule_id"] == "R-MISSING-FILE"
    and finding["severity"] == "medium"
    and "missing-config.toml" in finding["title"]
]
assert matches, report["findings"]
PY
ok "exit 2, complete report, medium R-MISSING-FILE for missing-config.toml"

say "demo: stat-only access"
set +e
(
  cd "$tmp"
  UNDERTOW_STATE_DIR=$state "$bin" --json run --label verify-stat \
    --report-file "$tmp/stat.json" -- /bin/sh -c \
    'test -e absent-verify.toml; exit 3'
) >/dev/null 2>"$tmp/stat.err"
stat_code=$?
set -e
[ "$stat_code" -eq 3 ] || fail "stat-only probe exited $stat_code, expected 3"
python3 - "$tmp/stat.json" <<'PY' || fail "stat-only probe did not produce a finding"
import json, sys
report = json.load(open(sys.argv[1]))
matches = [
    finding
    for finding in report["findings"]
    if finding["rule_id"] == "R-MISSING-FILE"
    and finding["severity"] == "medium"
    and "absent-verify.toml" in finding["title"]
]
assert matches, report["findings"]
PY
ok "medium R-MISSING-FILE from a failed existence check"

say "TUI smoke"
if command -v script >/dev/null 2>&1; then
  set +e
  printf 'q' | timeout 10 script -qec \
    "env UNDERTOW_STATE_DIR=$state $bin inspect --last" \
    "$tmp/tui.log" >/dev/null 2>&1
  tui_code=$?
  set -e
  [ "$tui_code" -eq 0 ] || fail "TUI exited $tui_code"
  grep -q '?1049l' "$tmp/tui.log" || fail "TUI did not leave the alternate screen"
  ok "inspect runs under a PTY and restores the terminal"
else
  printf 'skip script(1) is not available\n'
fi

if [ "$mode" = full ]; then
  say "GitHub CI"
  command -v gh >/dev/null 2>&1 || fail "gh is required for the full mode"
  gh run list --workflow ci.yml --branch main --limit 20 \
    --json headSha,conclusion >"$tmp/ci.json" 2>"$tmp/ci.err" ||
    fail "gh run list failed: $(cat "$tmp/ci.err")"
  python3 - "$tmp/ci.json" "$head" <<'PY' || fail "no successful CI run for HEAD"
import json, sys
runs = json.load(open(sys.argv[1]))
head = sys.argv[2]
matching = [run for run in runs if run["headSha"] == head]
assert matching, f"no ci run recorded for {head}"
assert any(run["conclusion"] == "success" for run in matching), matching
PY
  ok "ci workflow succeeded for $head"

  say "GitHub release v0.1.0"
  git rev-parse -q --verify v0.1.0 >/dev/null || fail "tag v0.1.0 is missing"
  git merge-base --is-ancestor v0.1.0 HEAD ||
    fail "tag v0.1.0 is not an ancestor of HEAD"
  gh release view v0.1.0 --json tagName,assets >"$tmp/release.json" 2>"$tmp/rel.err" ||
    fail "gh release view failed: $(cat "$tmp/rel.err")"
  python3 - "$tmp/release.json" <<'PY' || fail "release metadata is incomplete"
import json, sys
release = json.load(open(sys.argv[1]))
assert release["tagName"] == "v0.1.0", release
names = {asset["name"] for asset in release["assets"]}
tarball = "undertow-v0.1.0-linux-x86_64.tar.gz"
assert tarball in names, names
assert tarball + ".sha256" in names, names
PY
  gh run list --workflow release.yml --limit 20 --json headBranch,conclusion \
    >"$tmp/relrun.json" 2>"$tmp/relrun.err" ||
    fail "gh run list failed: $(cat "$tmp/relrun.err")"
  python3 - "$tmp/relrun.json" <<'PY' || fail "release workflow did not succeed"
import json, sys
runs = json.load(open(sys.argv[1]))
matching = [run for run in runs if run["headBranch"] == "v0.1.0"]
assert matching, "no release workflow run for v0.1.0"
assert any(run["conclusion"] == "success" for run in matching), matching
PY
  ok "release workflow succeeded for v0.1.0"

  gh release download v0.1.0 \
    --pattern 'undertow-v0.1.0-linux-x86_64.tar.gz*' \
    --dir "$tmp/rel" --clobber >"$tmp/download.log" 2>&1 ||
    fail "gh release download failed"
  ( cd "$tmp/rel" && sha256sum -c ./*.sha256 >/dev/null ) ||
    fail "release checksum does not verify"
  tar -xzf "$tmp/rel/undertow-v0.1.0-linux-x86_64.tar.gz" -C "$tmp/rel"
  asset=$tmp/rel/undertow-v0.1.0-linux-x86_64/undertow
  [ -x "$asset" ] || fail "release archive has no executable undertow"
  version=$("$asset" --version)
  [ "$version" = "undertow 0.1.0" ] || fail "archive reports '$version'"
  UNDERTOW_STATE_DIR=$tmp/rel-state "$asset" doctor --json >"$tmp/doctor.json" ||
    fail "archive doctor failed"
  python3 - "$tmp/doctor.json" <<'PY' || fail "archive doctor reports no ptrace support"
import json, sys
doctor = json.load(open(sys.argv[1]))
capabilities = doctor["capabilities"]
assert capabilities["supported"] is True, capabilities
assert capabilities["ptrace_allowed"] is True, capabilities
PY
  ok "published tarball verifies, runs 0.1.0 and traces"

  [ -z "$(git status --porcelain)" ] ||
    fail "working tree changed during verification"
  ok "working tree still clean"
fi

printf '\nverify-launch: PASS (HEAD %s, %s tests)\n' "$head" "$total"
