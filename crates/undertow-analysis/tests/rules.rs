//! Rule and diff tests over hand-built snapshots. The analysis crate is pure,
//! so these fixtures are the whole environment.

use serde_json::json;
use undertow_analysis::{analyze, build_graph, build_report, compare, process_tree};
use undertow_model::{
    CaptureProfile, Coverage, CoverageSummary, Event, EventKind, ExitKind, Finding, PathResolution,
    ProcId, ProcessInfo, RunRecord, RunSnapshot, RunState, SCHEMA_VERSION, Severity, SyscallResult,
};

fn run(id: &str, profile: CaptureProfile) -> RunRecord {
    RunRecord {
        schema_version: SCHEMA_VERSION,
        id: undertow_model::RunId::new(id),
        label: Some("fixture".into()),
        started_at: 1_700_000_000_000,
        completed_at: Some(1_700_000_000_500),
        state: RunState::Complete,
        exit_kind: ExitKind::Exited,
        exit_code: Some(0),
        capture_profile: profile,
        coverage: CoverageSummary::complete(),
        dropped_count: 0,
    }
}

fn process(run: &RunRecord, id: &str, parent: Option<&str>, exe: &str) -> ProcessInfo {
    ProcessInfo {
        run_id: run.id.clone(),
        proc_id: ProcId::new(id),
        parent_id: parent.map(ProcId::new),
        tgid: 100,
        tid: 100,
        exec_generation: 0,
        exe_key: exe.to_string(),
    }
}

fn event(
    run: &RunRecord,
    seq: u64,
    proc: &str,
    kind: EventKind,
    result: SyscallResult,
    data: serde_json::Value,
    duration_ns: Option<u64>,
) -> Event {
    Event {
        schema_version: SCHEMA_VERSION,
        run_id: run.id.clone(),
        seq,
        mono_ns: seq * 1_000,
        process_id: ProcId::new(proc),
        kind,
        result,
        data,
        coverage: Coverage::Observed,
        duration_ns,
    }
}

fn open(
    run: &RunRecord,
    seq: u64,
    proc: &str,
    path: &str,
    resolution: PathResolution,
    result: SyscallResult,
) -> Event {
    let data = json!({
        "path": path,
        "resolution": resolution.as_str(),
        "flags": ["RDONLY"],
        "truncated": false,
    });
    event(run, seq, proc, EventKind::FileOpen, result, data, None)
}

fn stat_access(
    run: &RunRecord,
    seq: u64,
    proc: &str,
    path: &str,
    resolution: PathResolution,
    result: SyscallResult,
) -> Event {
    let data = json!({
        "path": path,
        "resolution": resolution.as_str(),
        "truncated": false,
    });
    event(run, seq, proc, EventKind::FileStat, result, data, None)
}

fn exit(run: &RunRecord, seq: u64, proc: &str, code: i32) -> Event {
    let data = json!({ "code": code, "group": false });
    event(
        run,
        seq,
        proc,
        EventKind::ProcessExit,
        SyscallResult::ok(),
        data,
        None,
    )
}

fn snapshot(run: RunRecord, processes: Vec<ProcessInfo>, events: Vec<Event>) -> RunSnapshot {
    RunSnapshot {
        run,
        processes,
        events,
    }
}

fn find<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|finding| finding.rule_id == rule)
        .collect()
}

#[test]
fn missing_file_near_failed_exit_is_medium_for_comparable_paths() {
    let run = run("r-missing", CaptureProfile::Workspace);
    let processes = vec![
        process(&run, "p-1", None, "sh"),
        process(&run, "p-2", Some("p-1"), "cat"),
    ];
    let events = vec![
        open(
            &run,
            1,
            "p-2",
            "missing-config.toml",
            PathResolution::WorkspaceRelative,
            SyscallResult::errno("ENOENT"),
        ),
        exit(&run, 4, "p-2", 1),
        exit(&run, 5, "p-1", 2),
    ];
    let findings = analyze(&snapshot(run, processes, events));
    let matches = find(&findings, "R-MISSING-FILE");
    assert_eq!(matches.len(), 1);
    let finding = matches[0];
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.confidence, undertow_model::Confidence::Inferred);
    assert_eq!(finding.evidence, vec![1, 4, 5]);
    assert!(finding.title.contains("missing-config.toml"));
}

#[test]
fn missing_file_from_stat_only_is_medium_near_a_failed_exit() {
    // coreutils built on statx may check existence and never open the path.
    let run = run("r-stat", CaptureProfile::Workspace);
    let processes = vec![
        process(&run, "p-1", None, "sh"),
        process(&run, "p-2", Some("p-1"), "cat"),
    ];
    let events = vec![
        stat_access(
            &run,
            1,
            "p-2",
            "missing-config.toml",
            PathResolution::WorkspaceRelative,
            SyscallResult::errno("ENOENT"),
        ),
        exit(&run, 3, "p-2", 1),
        exit(&run, 4, "p-1", 2),
    ];
    let findings = analyze(&snapshot(run, processes, events));
    let matches = find(&findings, "R-MISSING-FILE");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].severity, Severity::Medium);
    assert_eq!(matches[0].evidence, vec![1, 3, 4]);
    assert!(matches[0].title.contains("missing-config.toml"));
}

#[test]
fn missing_file_without_a_failing_chain_is_not_reported() {
    let run = run("r-clean", CaptureProfile::Workspace);
    let processes = vec![process(&run, "p-1", None, "sh")];
    let events = vec![
        open(
            &run,
            1,
            "p-1",
            "optional.toml",
            PathResolution::WorkspaceRelative,
            SyscallResult::errno("ENOENT"),
        ),
        exit(&run, 2, "p-1", 0),
    ];
    let findings = analyze(&snapshot(run, processes, events));
    assert!(find(&findings, "R-MISSING-FILE").is_empty());
}

#[test]
fn missing_file_for_hashed_paths_is_low() {
    let run = run("r-hashed", CaptureProfile::Workspace);
    let processes = vec![
        process(&run, "p-1", None, "sh"),
        process(&run, "p-2", Some("p-1"), "cat"),
    ];
    let events = vec![
        open(
            &run,
            1,
            "p-2",
            "ext:0123456789abcdef",
            PathResolution::Hashed,
            SyscallResult::errno("ENOENT"),
        ),
        exit(&run, 3, "p-2", 1),
        exit(&run, 4, "p-1", 1),
    ];
    let findings = analyze(&snapshot(run, processes, events));
    let matches = find(&findings, "R-MISSING-FILE");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].severity, Severity::Low);
}

#[test]
fn permission_denied_is_observed_high() {
    let run = run("r-perm", CaptureProfile::Workspace);
    let processes = vec![process(&run, "p-1", None, "sh")];
    let events = vec![open(
        &run,
        1,
        "p-1",
        "secret.key",
        PathResolution::WorkspaceRelative,
        SyscallResult::errno("EACCES"),
    )];
    let findings = analyze(&snapshot(run, processes, events));
    let matches = find(&findings, "R-PERMISSION");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].severity, Severity::High);
    assert_eq!(matches[0].confidence, undertow_model::Confidence::Observed);
    assert_eq!(matches[0].evidence, vec![1]);
}

#[test]
fn repeated_probe_requires_three_failures_and_a_comparable_path() {
    let run = run("r-repeat", CaptureProfile::Workspace);
    let processes = vec![process(&run, "p-1", None, "make")];
    let mut events = vec![exit(&run, 10, "p-1", 0)];
    for seq in 1..=2 {
        events.push(open(
            &run,
            seq,
            "p-1",
            "cache.lock",
            PathResolution::WorkspaceRelative,
            SyscallResult::errno("ENOENT"),
        ));
    }
    let two = analyze(&snapshot(run.clone(), processes.clone(), events.clone()));
    assert!(find(&two, "R-REPEATED-PROBE").is_empty());

    events.push(open(
        &run,
        3,
        "p-1",
        "cache.lock",
        PathResolution::WorkspaceRelative,
        SyscallResult::errno("ENOENT"),
    ));
    let three = analyze(&snapshot(run.clone(), processes.clone(), events));
    let repeats = find(&three, "R-REPEATED-PROBE");
    assert_eq!(repeats.len(), 1);
    assert_eq!(repeats[0].evidence, vec![1, 2, 3]);

    let mut hashed = vec![exit(&run, 10, "p-1", 0)];
    for seq in 1..=3 {
        hashed.push(open(
            &run,
            seq,
            "p-1",
            "ext:deadbeef",
            PathResolution::Hashed,
            SyscallResult::errno("ENOENT"),
        ));
    }
    let opaque = analyze(&snapshot(run, processes, hashed));
    assert!(
        find(&opaque, "R-REPEATED-PROBE").is_empty(),
        "opaque hashes are not comparable and must not be promoted"
    );
}

#[test]
fn slow_syscalls_include_tracer_overhead_warning() {
    let run = run("r-slow", CaptureProfile::Workspace);
    let processes = vec![process(&run, "p-1", None, "sh")];
    let data = json!({
        "path": "big.bin",
        "resolution": "workspace_relative",
        "flags": ["RDONLY"],
        "truncated": false,
    });
    let events = vec![event(
        &run,
        1,
        "p-1",
        EventKind::FileOpen,
        SyscallResult::ok(),
        data,
        Some(300_000_000),
    )];
    let findings = analyze(&snapshot(run, processes, events));
    let matches = find(&findings, "R-SLOW-SYSCALL");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].severity, Severity::Info);
    assert!(matches[0].detail.contains("tracer overhead"));
}

#[test]
fn coverage_findings_describe_reduced_confidence() {
    let mut run = run("r-gaps", CaptureProfile::Workspace);
    run.coverage = CoverageSummary {
        complete: false,
        observed_events: 10,
        dropped_events: 4,
        gaps: 1,
        unsupported_abi: 1,
        stopped_reason: Some("event cap reached".into()),
    };
    run.dropped_count = 4;
    let processes = vec![process(&run, "p-1", None, "sh")];
    let events = vec![
        event(
            &run,
            1,
            "p-1",
            EventKind::Gap,
            SyscallResult::ok(),
            json!({ "dropped": 4, "reason": "queue full" }),
            None,
        ),
        event(
            &run,
            2,
            "p-1",
            EventKind::UnsupportedAbi,
            SyscallResult::ok(),
            json!({ "abi": "i386", "syscall": 11, "args_available": false }),
            None,
        ),
    ];
    let findings = analyze(&snapshot(run, processes, events));
    assert_eq!(find(&findings, "R-TRACE-GAP").len(), 1);
    assert_eq!(find(&findings, "R-UNSUPPORTED-ABI").len(), 1);
    let incomplete = find(&findings, "R-INCOMPLETE");
    assert_eq!(incomplete.len(), 1);
    assert!(incomplete[0].title.contains("event cap reached"));
}

#[test]
fn report_and_tree_are_deterministic() {
    let run = run("r-tree", CaptureProfile::Workspace);
    let processes = vec![
        process(&run, "p-1", None, "sh"),
        process(&run, "p-3", Some("p-2"), "cat"),
        process(&run, "p-2", Some("p-1"), "make"),
    ];
    let events = vec![
        open(
            &run,
            1,
            "p-3",
            "missing.toml",
            PathResolution::WorkspaceRelative,
            SyscallResult::errno("ENOENT"),
        ),
        exit(&run, 2, "p-3", 1),
        exit(&run, 3, "p-2", 1),
        exit(&run, 4, "p-1", 2),
    ];
    let snapshot = snapshot(run, processes, events);
    let findings = analyze(&snapshot);
    let tree = process_tree(&snapshot);
    let order: Vec<(&str, usize)> = tree
        .iter()
        .map(|row| (row.proc_id.as_str(), row.depth))
        .collect();
    assert_eq!(order, vec![("p-1", 0), ("p-2", 1), ("p-3", 2)]);
    assert_eq!(tree[2].exit_code, Some(1));

    let report = build_report(&snapshot, &findings);
    assert_eq!(report.counters["events.total"], 4);
    assert_eq!(report.counters["events.failed"], 1);
    assert!(
        report
            .suggested_commands
            .iter()
            .any(|command| command.contains("explain --run r-tree"))
    );

    let graph = build_graph(&snapshot);
    assert!(graph.nodes.iter().any(|node| node.id.contains("r-tree")));
}

#[test]
fn diff_flags_profile_mismatch_and_path_outcomes() {
    let old_run = run("r-old", CaptureProfile::Workspace);
    let new_run = run("r-new", CaptureProfile::Workspace);
    let old = snapshot(
        old_run.clone(),
        vec![process(&old_run, "p-1", None, "sh")],
        vec![open(
            &old_run,
            1,
            "p-1",
            "config.toml",
            PathResolution::WorkspaceRelative,
            SyscallResult::errno("ENOENT"),
        )],
    );
    let new = snapshot(
        new_run.clone(),
        vec![process(&new_run, "p-1", None, "sh")],
        vec![
            open(
                &new_run,
                1,
                "p-1",
                "config.toml",
                PathResolution::WorkspaceRelative,
                SyscallResult::ok(),
            ),
            open(
                &new_run,
                2,
                "p-1",
                "extra.txt",
                PathResolution::WorkspaceRelative,
                SyscallResult::ok(),
            ),
        ],
    );

    let diff = compare(&old, &new);
    assert!(diff.comparable);
    assert_eq!(diff.outcome_changes.len(), 1);
    assert_eq!(diff.outcome_changes[0].path.as_deref(), Some("config.toml"));
    assert_eq!(diff.added_paths, vec!["extra.txt".to_string()]);

    let mut hashed_run = new_run;
    hashed_run.capture_profile = CaptureProfile::Hash;
    let hashed = snapshot(hashed_run, Vec::new(), Vec::new());
    let mismatch = compare(&old, &hashed);
    assert!(!mismatch.comparable);
    assert!(
        mismatch
            .incomparable_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("profiles differ"))
    );
    assert!(mismatch.added_paths.is_empty());
}

#[test]
fn one_hashed_path_yields_one_finding_across_processes() {
    let run = run("r-hashed-dedupe", CaptureProfile::Workspace);
    let processes = vec![
        process(&run, "p-1", None, "sh"),
        process(&run, "p-2", Some("p-1"), "cat"),
        process(&run, "p-3", Some("p-1"), "cat"),
    ];
    let events = vec![
        open(
            &run,
            1,
            "p-2",
            "ext:0123456789abcdef",
            PathResolution::Hashed,
            SyscallResult::errno("ENOENT"),
        ),
        open(
            &run,
            2,
            "p-3",
            "ext:0123456789abcdef",
            PathResolution::Hashed,
            SyscallResult::errno("ENOENT"),
        ),
        exit(&run, 3, "p-2", 1),
        exit(&run, 4, "p-3", 1),
        exit(&run, 5, "p-1", 2),
    ];
    let findings = analyze(&snapshot(run, processes, events));
    let matches = find(&findings, "R-MISSING-FILE");
    assert_eq!(matches.len(), 1, "one digest should produce one candidate");
    assert_eq!(
        matches[0].process_id.as_ref().map(ProcId::as_str),
        Some("p-3")
    );
    assert_eq!(matches[0].severity, Severity::Low);
}
