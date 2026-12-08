use std::collections::BTreeMap;

use undertow_model::{
    Confidence, Event, EventKind, ExitData, Finding, GapData, PathResolution, ProcId, RunSnapshot,
    Severity, sanitize_display,
};

use crate::event_paths;

const SLOW_SYSCALL_NS: u64 = 250_000_000;

#[derive(Debug, Clone, Copy)]
struct ExitInfo {
    code: i32,
    seq: u64,
    waited: bool,
}

pub fn analyze(snapshot: &RunSnapshot) -> Vec<Finding> {
    let processes = latest_processes(snapshot);
    let exits = exit_map(&snapshot.events);
    let mut findings = Vec::new();

    missing_file_near_failure(snapshot, &processes, &exits, &mut findings);
    permission_denied(snapshot, &mut findings);
    child_failure_propagation(&processes, &exits, &mut findings);
    repeated_failure(snapshot, &mut findings);
    slow_syscalls(snapshot, &mut findings);
    coverage_findings(snapshot, &mut findings);

    findings.sort_by(|left, right| {
        severity_rank(right.severity)
            .cmp(&severity_rank(left.severity))
            .then(confidence_rank(right.confidence).cmp(&confidence_rank(left.confidence)))
            .then(left.evidence.first().cmp(&right.evidence.first()))
            .then(left.rule_id.cmp(&right.rule_id))
            .then(left.title.cmp(&right.title))
    });
    findings
}

fn latest_processes(snapshot: &RunSnapshot) -> BTreeMap<ProcId, undertow_model::ProcessInfo> {
    let mut latest = BTreeMap::new();
    for process in &snapshot.processes {
        latest.insert(process.proc_id.clone(), process.clone());
    }
    latest
}

fn exit_map(events: &[Event]) -> BTreeMap<ProcId, ExitInfo> {
    let mut exits: BTreeMap<ProcId, ExitInfo> = BTreeMap::new();
    for event in events {
        if event.kind != EventKind::ProcessExit {
            continue;
        }
        let Ok(data) = serde_json::from_value::<ExitData>(event.data.clone()) else {
            continue;
        };
        let info = ExitInfo {
            code: data.code,
            seq: event.seq,
            waited: data.descendants_running.is_some(),
        };
        match exits.get(&event.process_id) {
            Some(existing) if existing.waited && !info.waited => {}
            _ => {
                exits.insert(event.process_id.clone(), info);
            }
        }
    }
    exits
}

fn failing_chain(
    proc: &ProcId,
    processes: &BTreeMap<ProcId, undertow_model::ProcessInfo>,
    exits: &BTreeMap<ProcId, ExitInfo>,
) -> Vec<(ProcId, u64)> {
    let mut chain = Vec::new();
    let mut current = Some(proc.clone());
    let mut guard = 0;
    while let Some(candidate) = current {
        guard += 1;
        if guard > 64 {
            break;
        }
        if let Some(exit) = exits.get(&candidate)
            && exit.code != 0
        {
            chain.push((candidate.clone(), exit.seq));
        }
        current = processes
            .get(&candidate)
            .and_then(|process| process.parent_id.clone());
    }
    chain
}

fn missing_file_near_failure(
    snapshot: &RunSnapshot,
    processes: &BTreeMap<ProcId, undertow_model::ProcessInfo>,
    exits: &BTreeMap<ProcId, ExitInfo>,
    findings: &mut Vec<Finding>,
) {
    let mut groups: BTreeMap<(String, ProcId), (Vec<u64>, PathResolution)> = BTreeMap::new();
    let mut successes: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for event in &snapshot.events {
        // An existence check is as much evidence of a missing path as an
        // open attempt; coreutils built on statx never calls open on a path it
        // already knows is absent.
        if !matches!(event.kind, EventKind::FileOpen | EventKind::FileStat) {
            continue;
        }
        let Some(path) = event_paths(event).into_iter().next() else {
            continue;
        };
        if event.result.is_enoent() {
            groups
                .entry((path.path, event.process_id.clone()))
                .or_insert_with(|| (Vec::new(), path.resolution))
                .0
                .push(event.seq);
        } else if event.result.ok {
            successes.entry(path.path).or_default().push(event.seq);
        }
    }

    // Rank by evidence strength: every workspace-relative or absolute path is
    // kept, while for opaque hashed paths only the last probe per process is
    // kept. Dynamic loaders emit many harmless ENOENT probes; this preserves
    // the temporally closest candidate without flooding the report.
    let mut selected: BTreeMap<(String, ProcId), (Vec<u64>, PathResolution)> = BTreeMap::new();
    let mut last_hashed: BTreeMap<ProcId, (String, u64)> = BTreeMap::new();
    for ((path, proc), (sequence, resolution)) in groups {
        let last = sequence.last().copied().unwrap_or(0);
        if resolution.is_comparable() {
            selected.insert((path, proc), (sequence, resolution));
        } else {
            let replace = last_hashed
                .get(&proc)
                .map(|(_, previous)| last > *previous)
                .unwrap_or(true);
            if replace {
                if let Some((old_path, _)) = last_hashed.insert(proc.clone(), (path.clone(), last))
                {
                    selected.remove(&(old_path, proc.clone()));
                }
                selected.insert((path, proc), (sequence, resolution));
            }
        }
    }

    // The same opaque digest can be probed by several processes (for example a
    // loader looking for an optional library in every child). Keep only the
    // temporally closest candidate per digest so one path does not produce one
    // finding per descendant.
    let mut best_hashed: BTreeMap<String, (ProcId, u64)> = BTreeMap::new();
    for ((path, proc), (sequence, resolution)) in &selected {
        if resolution.is_comparable() {
            continue;
        }
        let last = sequence.last().copied().unwrap_or(0);
        let replace = best_hashed
            .get(path)
            .map(|(_, previous)| last > *previous)
            .unwrap_or(true);
        if replace {
            best_hashed.insert(path.clone(), (proc.clone(), last));
        }
    }
    selected.retain(|(path, proc), (sequence, resolution)| {
        resolution.is_comparable()
            || best_hashed.get(path).is_some_and(|best| {
                best.0 == *proc && best.1 == sequence.last().copied().unwrap_or(0)
            })
    });

    for ((path, proc), (mut sequence, resolution)) in selected {
        let chain = failing_chain(&proc, processes, exits);
        if chain.is_empty() {
            continue;
        }
        sequence.sort_unstable();
        let exit_seqs: Vec<u64> = chain.iter().map(|(_, seq)| *seq).collect();
        let counter: Vec<u64> = successes.get(&path).cloned().unwrap_or_default();
        let severity = if resolution.is_comparable() {
            Severity::Medium
        } else {
            Severity::Low
        };
        let mut finding = Finding::new(
            "R-MISSING-FILE",
            format!("Missing file near failed exit: {}", sanitize_display(&path)),
            format!(
                "{} attempted to access {} and received ENOENT before a failed exit. \
                 This is a candidate, not proof that the file caused the failure.",
                proc,
                sanitize_display(&path)
            ),
            severity,
            Confidence::Inferred,
        );
        finding.process_id = Some(proc);
        finding.evidence = sequence;
        finding.evidence.extend(exit_seqs);
        finding.counter_evidence = counter;
        findings.push(finding);
    }
}

fn permission_denied(snapshot: &RunSnapshot, findings: &mut Vec<Finding>) {
    let mut groups: BTreeMap<(String, ProcId, EventKind, String), Vec<u64>> = BTreeMap::new();
    for event in &snapshot.events {
        if !event.result.is_permission() {
            continue;
        }
        if !matches!(
            event.kind,
            EventKind::FileOpen
                | EventKind::FileStat
                | EventKind::FileUnlink
                | EventKind::DirCreate
                | EventKind::DirRemove
                | EventKind::DirChange
        ) {
            continue;
        }
        let paths = event_paths(event);
        let Some(first) = paths.first() else {
            continue;
        };
        let errno = event.result.errno.clone().unwrap_or_default();
        groups
            .entry((
                first.path.clone(),
                event.process_id.clone(),
                event.kind,
                errno,
            ))
            .or_default()
            .push(event.seq);
    }

    for ((path, proc, kind, errno), mut evidence) in groups {
        evidence.sort_unstable();
        let mut finding = Finding::new(
            "R-PERMISSION",
            format!("Permission denied: {}", sanitize_display(&path)),
            format!(
                "{} was denied {errno} during {kind} on {}. The denial is observed; its role \
                 in the final failure is not established.",
                proc,
                sanitize_display(&path)
            ),
            Severity::High,
            Confidence::Observed,
        );
        finding.process_id = Some(proc);
        finding.evidence = evidence;
        findings.push(finding);
    }
}

fn child_failure_propagation(
    processes: &BTreeMap<ProcId, undertow_model::ProcessInfo>,
    exits: &BTreeMap<ProcId, ExitInfo>,
    findings: &mut Vec<Finding>,
) {
    let mut children: Vec<_> = exits
        .iter()
        .filter(|(_, info)| info.code != 0)
        .map(|(proc, info)| (proc.clone(), *info))
        .collect();
    children.sort_by_key(|(_, info)| info.seq);

    for (child, info) in children {
        let Some(parent) = processes
            .get(&child)
            .and_then(|process| process.parent_id.clone())
        else {
            continue;
        };
        let Some(parent_exit) = exits.get(&parent) else {
            continue;
        };
        if parent_exit.code == 0 || parent_exit.seq > info.seq {
            continue;
        }
        let child_exe = processes
            .get(&child)
            .map(|process| process.exe_key.clone())
            .unwrap_or_else(|| child.to_string());
        let parent_exe = processes
            .get(&parent)
            .map(|process| process.exe_key.clone())
            .unwrap_or_else(|| parent.to_string());
        let mut finding = Finding::new(
            "R-CHILD-FAILURE",
            format!("Failed child exit: {child_exe} under {parent_exe}"),
            format!(
                "{child_exe} exited with status {} while its ancestor {parent_exe} also exited \
                 nonzero. Propagation is a candidate explanation, not a proven cause.",
                info.code
            ),
            Severity::Low,
            Confidence::Inferred,
        );
        finding.process_id = Some(child);
        finding.evidence = vec![info.seq, parent_exit.seq];
        findings.push(finding);
    }
}

fn repeated_failure(snapshot: &RunSnapshot, findings: &mut Vec<Finding>) {
    let mut groups: BTreeMap<(String, ProcId, EventKind), Vec<u64>> = BTreeMap::new();
    for event in &snapshot.events {
        if event.result.ok || !event.kind.is_file_access() {
            continue;
        }
        let paths = event_paths(event);
        let Some(first) = paths.first() else {
            continue;
        };
        // Opaque hashed paths are kept for raw evidence but not promoted to
        // repeated-probe findings: the same hash can stand for unrelated
        // loader probes and cannot be compared across runs.
        if !first.resolution.is_comparable() {
            continue;
        }
        groups
            .entry((first.path.clone(), event.process_id.clone(), event.kind))
            .or_default()
            .push(event.seq);
    }

    for ((path, proc, kind), mut evidence) in groups {
        if evidence.len() < 3 {
            continue;
        }
        evidence.sort_unstable();
        let mut finding = Finding::new(
            "R-REPEATED-PROBE",
            format!("Repeated failing {kind}: {}", sanitize_display(&path)),
            format!(
                "{} failed {} times on {} during this run. Repetition is observed; it may be a \
                 retry loop or a genuine missing dependency.",
                proc,
                evidence.len(),
                sanitize_display(&path)
            ),
            Severity::Low,
            Confidence::Inferred,
        );
        finding.process_id = Some(proc);
        finding.evidence = evidence;
        findings.push(finding);
    }
}

fn slow_syscalls(snapshot: &RunSnapshot, findings: &mut Vec<Finding>) {
    let mut slow: Vec<&Event> = snapshot
        .events
        .iter()
        .filter(|event| event.duration_ns.unwrap_or(0) >= SLOW_SYSCALL_NS)
        .collect();
    slow.sort_by(|left, right| {
        right
            .duration_ns
            .unwrap_or(0)
            .cmp(&left.duration_ns.unwrap_or(0))
            .then(left.seq.cmp(&right.seq))
    });
    slow.truncate(10);

    for event in slow {
        let ms = event.duration_ns.unwrap_or(0) / 1_000_000;
        let label = event_paths(event)
            .first()
            .map(|path| sanitize_display(&path.path))
            .unwrap_or_else(|| "-".to_string());
        let mut finding = Finding::new(
            "R-SLOW-SYSCALL",
            format!("Slow syscall: {} on {label} ({ms} ms)", event.kind),
            "The measured duration includes tracer overhead and is wall time, not CPU time."
                .to_string(),
            Severity::Info,
            Confidence::Observed,
        );
        finding.process_id = Some(event.process_id.clone());
        finding.evidence = vec![event.seq];
        findings.push(finding);
    }
}

fn coverage_findings(snapshot: &RunSnapshot, findings: &mut Vec<Finding>) {
    let mut gap_seqs = Vec::new();
    let mut gap_total = 0u64;
    let mut abi_seqs = Vec::new();
    for event in &snapshot.events {
        match event.kind {
            EventKind::Gap => {
                if let Ok(data) = serde_json::from_value::<GapData>(event.data.clone()) {
                    gap_total = gap_total.saturating_add(data.dropped);
                }
                gap_seqs.push(event.seq);
            }
            EventKind::UnsupportedAbi => abi_seqs.push(event.seq),
            _ => {}
        }
    }

    if !gap_seqs.is_empty() || snapshot.run.dropped_count > 0 {
        let mut finding = Finding::new(
            "R-TRACE-GAP",
            "Evidence gap: events were dropped".to_string(),
            format!(
                "{gap_total} events were reported dropped by the bounded pipeline. Missing \
                 observations cannot support negative claims.",
            ),
            Severity::Medium,
            Confidence::Observed,
        );
        finding.evidence = gap_seqs;
        findings.push(finding);
    }

    if !abi_seqs.is_empty() || snapshot.run.coverage.unsupported_abi > 0 {
        let mut finding = Finding::new(
            "R-UNSUPPORTED-ABI",
            "Coverage reduced by an unsupported ABI".to_string(),
            "At least one task executed syscalls in an ABI this decoder does not interpret. \
             Its arguments were deliberately not decoded."
                .to_string(),
            Severity::Low,
            Confidence::Observed,
        );
        finding.evidence = abi_seqs;
        findings.push(finding);
    }

    if !snapshot.run.coverage.complete
        && let Some(reason) = &snapshot.run.coverage.stopped_reason
    {
        let mut finding = Finding::new(
            "R-INCOMPLETE",
            format!("Trace incomplete: {reason}"),
            "The report must not be read as complete evidence for this run.".to_string(),
            Severity::Low,
            Confidence::Observed,
        );
        finding.evidence = Vec::new();
        findings.push(finding);
    }
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
    }
}

fn confidence_rank(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::Unknown => 0,
        Confidence::Inferred => 1,
        Confidence::Observed => 2,
    }
}
