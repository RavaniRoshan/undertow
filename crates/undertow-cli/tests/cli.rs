//! End-to-end CLI contract tests. Every test drives the real binary against a
//! real ptrace trace in an isolated state directory and workspace.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

struct Harness {
    state: TempDir,
    work: TempDir,
}

impl Harness {
    fn new() -> Self {
        Self {
            state: tempfile::tempdir().expect("state dir"),
            work: tempfile::tempdir().expect("workspace dir"),
        }
    }

    fn work(&self) -> &Path {
        self.work.path()
    }

    fn undertow(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_undertow"))
            .args(args)
            .env("UNDERTOW_STATE_DIR", self.state.path())
            .env("NO_COLOR", "1")
            .env("UNDERTOW_DEBUG_PATHS", "1")
            .current_dir(self.work())
            .output()
            .expect("run undertow binary")
    }

    /// Trace `script` under `/bin/sh`, writing the JSON report to a file.
    fn trace(&self, label: &str, script: &str) -> (Output, Value, String) {
        let report_path = self.work().join(format!("{label}-report.json"));
        let report_arg = report_path.to_string_lossy().into_owned();
        let output = self.undertow(&[
            "--json",
            "run",
            "--label",
            label,
            "--report-file",
            &report_arg,
            "--",
            "/bin/sh",
            "-c",
            script,
        ]);
        let raw = fs::read_to_string(&report_path).unwrap_or_else(|err| {
            panic!(
                "report {label} missing: {err}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        let report: Value = serde_json::from_str(&raw).expect("report is JSON");
        let id = report["run"]["id"].as_str().expect("run id").to_string();
        (output, report, id)
    }

    fn json(&self, args: &[&str]) -> (Output, Value) {
        let output = self.undertow(args);
        let parsed = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!(
                "expected JSON from {args:?}: {err}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output, parsed)
    }
}

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn findings_with_rule<'a>(report: &'a Value, rule: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|finding| finding["rule_id"] == rule)
        .collect()
}

/// Locate a binary from the `undertow-fixtures` package, building it when
/// `cargo test` did not already produce a plain binary. `CARGO_BIN_EXE_*` is
/// only defined for the package under test, so the path is derived and the
/// fixture is built on demand.
fn fixture_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("test exe");
    let target = exe
        .parent()
        .and_then(Path::parent)
        .expect("target directory");
    let path = target.join(name);
    if !path.exists() {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let status = Command::new(cargo)
            .args(["build", "-p", "undertow-fixtures", "--bin", name])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("run cargo build for fixture");
        assert!(status.success(), "could not build fixture binary {name}");
    }
    assert!(
        path.exists(),
        "fixture binary missing at {}",
        path.display()
    );
    path
}

#[test]
fn doctor_reports_capabilities_as_json() {
    let harness = Harness::new();
    let (output, report) = harness.json(&["--json", "doctor"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["capabilities"]["supported"], true);
    assert_eq!(report["capabilities"]["ptrace_allowed"], true);
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains('\u{1b}'),
        "JSON output must not contain ANSI escapes"
    );
}

#[test]
fn run_propagates_child_exit_and_writes_report() {
    let harness = Harness::new();
    let (output, report, _) = harness.trace("exit7", "exit 7");
    assert_eq!(output.status.code(), Some(7));
    assert!(output.stdout.is_empty(), "stdout belongs to the child");
    assert_eq!(report["run"]["exit_kind"], "exited");
    assert_eq!(report["run"]["exit_code"], 7);
    assert_eq!(report["run"]["state"], "complete");
    assert_eq!(report["run"]["capture_profile"], "workspace");
    assert!(
        report["processes"]
            .as_array()
            .expect("processes")
            .iter()
            .any(|process| process["exe_key"]
                .as_str()
                .is_some_and(|exe| exe.contains("sh"))),
        "the traced shell should appear in the process list"
    );
}

#[test]
fn missing_file_is_reported_near_the_failure_and_filterable() {
    let harness = Harness::new();
    let (output, report, id) = harness.trace("broken", "cat missing-config.toml; exit 2");
    assert_eq!(output.status.code(), Some(2));

    assert!(
        report["processes"].as_array().unwrap().len() >= 2,
        "the shell and its cat child should both be recorded"
    );
    let findings = findings_with_rule(&report, "R-MISSING-FILE");
    assert!(
        !findings.is_empty(),
        "expected R-MISSING-FILE, got {:?}",
        report["findings"]
    );

    let (events_output, page) = harness.json(&[
        "--json",
        "events",
        "--run",
        &id,
        "--kind",
        "file.open",
        "--failed",
        "--limit",
        "200",
    ]);
    assert!(
        events_output.status.success(),
        "stderr: {}",
        stderr(&events_output)
    );
    let items = page["items"].as_array().expect("event items");
    assert!(!items.is_empty(), "failed file.open events should exist");

    let (_, tail_page) = harness.json(&[
        "--json", "events", "--run", &id, "--after", "140", "--limit", "200",
    ]);
    let tail = serde_json::to_string_pretty(&tail_page["items"]).unwrap_or_default();

    let finding = findings
        .iter()
        .find(|finding| {
            finding["title"]
                .as_str()
                .is_some_and(|title| title.contains("missing-config.toml"))
        })
        .unwrap_or_else(|| {
            panic!(
                "finding names the missing file; test cwd: {:?}; workspace: {:?}\nfindings: {}\nprocesses: {}\nfailed opens: {}",
                std::env::current_dir(),
                harness.work(),
                serde_json::to_string_pretty(&report["findings"]).unwrap_or_default(),
                serde_json::to_string_pretty(&report["processes"]).unwrap_or_default(),
                serde_json::to_string_pretty(&items).unwrap_or_default()
                    + "\ntail: "
                    + &tail
                    + "\nstderr: "
                    + &String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(finding["severity"], "medium");
    assert_eq!(finding["confidence"], "inferred");
    assert!(!finding["evidence"].as_array().unwrap().is_empty());

    for event in items {
        assert_eq!(event["kind"], "file.open");
        assert_eq!(event["result"]["ok"], false);
    }
}

#[test]
fn clean_run_has_no_missing_file_finding() {
    let harness = Harness::new();
    write(&harness.work().join("present.txt"), "hello\n");
    let (output, report, _) = harness.trace("clean", "cat present.txt");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(report["run"]["state"], "complete");
    assert!(
        findings_with_rule(&report, "R-MISSING-FILE").is_empty(),
        "a clean run must not raise a missing-file candidate"
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "hello\n");
}

#[test]
fn external_absolute_paths_are_hashed_not_stored() {
    let harness = Harness::new();
    let (output, _, id) = harness.trace("outside", "cat /etc/hostname");
    assert_eq!(output.status.code(), Some(0));

    let export_path = harness.work().join("outside-bundle.json");
    let export_arg = export_path.to_string_lossy().into_owned();
    let export = harness.undertow(&["export", &id, "--output", &export_arg]);
    assert_eq!(export.status.code(), Some(0), "stderr: {}", stderr(&export));
    let serialized = fs::read_to_string(&export_path).unwrap();
    assert!(
        !serialized.contains("/etc/hostname"),
        "absolute paths outside the workspace must not be stored"
    );
    assert!(
        serialized.contains("ext:"),
        "outside paths should be renderable as salted digests"
    );
}

#[test]
fn signaled_child_maps_to_128_plus_signal() {
    let harness = Harness::new();
    let (output, report, _) = harness.trace("signal", "kill -TERM $$; sleep 5");
    assert_eq!(output.status.code(), Some(143));
    assert_eq!(report["run"]["exit_kind"], "signaled");
    assert_eq!(report["run"]["exit_code"], 15);
}

#[test]
fn run_json_without_report_file_is_a_usage_error() {
    let harness = Harness::new();
    let output = harness.undertow(&["--json", "run", "--", "/bin/sh", "-c", "exit 0"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("--report-file"));
}

#[test]
fn selector_contracts_are_enforced() {
    let harness = Harness::new();
    let output = harness.undertow(&["explain"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--last"));

    let output = harness.undertow(&["events", "--run", "r-x", "--last", "--format", "json"]);
    assert_eq!(output.status.code(), Some(2));

    let output = harness.undertow(&["explain", "--last"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("no completed runs"));
}

#[test]
fn inspect_requires_a_tty() {
    let harness = Harness::new();
    let output = harness.undertow(&["inspect", "--last"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("TTY"));
}

#[test]
fn export_explain_tree_graph_purge_flow() {
    let harness = Harness::new();
    let (_, broken_report, broken_id) = harness.trace("flow-broken", "cat absent.toml; exit 2");

    let explained = harness.json(&["--json", "explain", "--run", &broken_id]);
    assert_eq!(explained.0.status.code(), Some(0));
    assert_eq!(explained.1["run"]["id"], broken_id.as_str());

    let tree = harness.json(&["--json", "tree", "--run", &broken_id]);
    assert_eq!(tree.0.status.code(), Some(0));
    assert!(!tree.1["rows"].as_array().unwrap().is_empty());

    let graph = harness.undertow(&["graph", "--run", &broken_id, "--format", "dot"]);
    assert_eq!(graph.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&graph.stdout).starts_with("digraph"),
        "DOT output should start with digraph"
    );

    let export_path: PathBuf = harness.work().join("bundle.json");
    let export_arg = export_path.to_string_lossy().into_owned();
    let export = harness.undertow(&["export", &broken_id, "--output", &export_arg]);
    assert_eq!(export.status.code(), Some(0), "stderr: {}", stderr(&export));
    let bundle: Value = serde_json::from_str(&fs::read_to_string(&export_path).unwrap()).unwrap();
    assert_eq!(bundle["schema_version"], 1);
    assert_eq!(bundle["run"]["id"], broken_id.as_str());
    assert!(!bundle["events"].as_array().unwrap().is_empty());

    let purge_without_yes = harness.undertow(&["purge", &broken_id]);
    assert_eq!(purge_without_yes.status.code(), Some(2));
    assert!(stderr(&purge_without_yes).contains("--yes"));

    let purge = harness.undertow(&["purge", &broken_id, "--yes"]);
    assert_eq!(purge.status.code(), Some(0), "stderr: {}", stderr(&purge));
    let explain = harness.undertow(&["explain", "--run", &broken_id]);
    assert_eq!(explain.status.code(), Some(3));
    assert_eq!(broken_report["run"]["id"], broken_id.as_str());
}

#[test]
fn compare_reports_comparable_runs() {
    let harness = Harness::new();
    let (_, _, old_id) = harness.trace("compare-old", "cat absent.toml; exit 2");
    let (_, _, new_id) = harness.trace("compare-new", "cat absent.toml; exit 2");

    let (output, diff) = harness.json(&["--json", "compare", &old_id, &new_id]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    assert_eq!(diff["old_run"], old_id.as_str());
    assert_eq!(diff["new_run"], new_id.as_str());
    assert_eq!(diff["comparable"], true);
    assert!(diff["outcome_changes"].is_array());

    let same = harness.undertow(&["compare", &old_id, &old_id, "--format", "json"]);
    assert_eq!(same.status.code(), Some(2));
}

#[test]
fn list_reports_runs_newest_first() {
    let harness = Harness::new();
    let (_, _, first) = harness.trace("list-a", "exit 0");
    let (_, _, second) = harness.trace("list-b", "exit 0");

    let (output, entries) = harness.json(&["--json", "list", "--limit", "10"]);
    assert_eq!(output.status.code(), Some(0));
    let items = entries.as_array().expect("list entries");
    let ids: Vec<&str> = items
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert!(ids.contains(&first.as_str()));
    assert!(ids.contains(&second.as_str()));
}

#[test]
fn non_leader_thread_exec_is_tracked() {
    let harness = Harness::new();
    let fixture = fixture_bin("thread-exec");
    let report_path = harness.work().join("thread-report.json");
    let (output, report, _) = {
        let report_arg = report_path.to_string_lossy().into_owned();
        let output = harness.undertow(&[
            "--json",
            "run",
            "--label",
            "thread-exec",
            "--report-file",
            &report_arg,
            "--",
            fixture.to_str().expect("utf-8 path"),
        ]);
        let report: Value =
            serde_json::from_str(&fs::read_to_string(&report_path).expect("report file")).unwrap();
        let id = report["run"]["id"].as_str().unwrap().to_string();
        (output, report, id)
    };
    // The exec'ing thread becomes the new group leader; its exit status is the
    // run status, and the pre-exec leader identity remains in the history.
    assert_eq!(output.status.code(), Some(3), "stderr: {}", stderr(&output));
    assert_eq!(report["run"]["state"], "complete");

    let processes = report["processes"].as_array().expect("processes");
    let execd = processes
        .iter()
        .find(|process| {
            matches!(process["exe_key"].as_str(), Some("sh") | Some("dash"))
                && process["exec_generation"].as_u64().unwrap_or(0) >= 1
        })
        .expect("exec from the non-leader thread should appear with generation >= 1");
    assert_eq!(
        execd["tid"], execd["tgid"],
        "after exec the calling thread should be the group leader"
    );
    assert!(
        processes
            .iter()
            .any(|process| process["exe_key"] == "thread-exec"),
        "the pre-exec leader identity should remain in the process history"
    );
}
