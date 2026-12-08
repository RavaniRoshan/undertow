use std::collections::{BTreeMap, BTreeSet};

use undertow_model::{
    Event, EventKind, ExitData, FileOpenData, OutcomeChange, ProcId, ProcessChange, RunDiff,
    RunSnapshot, SCHEMA_VERSION, SyscallResult,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub proc_id: ProcId,
    pub exe_key: String,
    pub parent_exe: Option<String>,
    pub occurrence: u32,
    pub exit_code: Option<i32>,
    pub signature: String,
}

pub fn run_signatures(snapshot: &RunSnapshot) -> Vec<Signature> {
    let mut latest: BTreeMap<ProcId, undertow_model::ProcessInfo> = BTreeMap::new();
    for process in &snapshot.processes {
        latest.insert(process.proc_id.clone(), process.clone());
    }
    let exits = exit_codes(&snapshot.events);
    let mut ordered: Vec<_> = latest.values().collect();
    ordered.sort_by_key(|process| {
        process
            .proc_id
            .as_str()
            .trim_start_matches("p-")
            .parse::<u64>()
            .unwrap_or(u64::MAX)
    });

    let mut occurrences: BTreeMap<(String, Option<String>), u32> = BTreeMap::new();
    let mut signatures = Vec::new();
    for process in ordered {
        let parent_exe = process
            .parent_id
            .as_ref()
            .and_then(|parent| latest.get(parent))
            .map(|parent| parent.exe_key.clone());
        let key = (process.exe_key.clone(), parent_exe.clone());
        let occurrence = occurrences.entry(key).or_default();
        *occurrence += 1;
        signature_string(
            &process.proc_id,
            &process.exe_key,
            parent_exe.as_deref(),
            *occurrence,
            exits.get(&process.proc_id).copied(),
            &mut signatures,
        );
    }
    signatures
}

fn signature_string(
    proc_id: &ProcId,
    exe_key: &str,
    parent_exe: Option<&str>,
    occurrence: u32,
    exit_code: Option<i32>,
    out: &mut Vec<Signature>,
) {
    out.push(Signature {
        proc_id: proc_id.clone(),
        exe_key: exe_key.to_string(),
        parent_exe: parent_exe.map(ToString::to_string),
        occurrence,
        exit_code,
        signature: format!("{}>{exe_key}#{occurrence}", parent_exe.unwrap_or("-")),
    });
}

fn exit_codes(events: &[Event]) -> BTreeMap<ProcId, i32> {
    let mut codes: BTreeMap<ProcId, (i32, bool)> = BTreeMap::new();
    for event in events {
        if event.kind != EventKind::ProcessExit {
            continue;
        }
        let Ok(data) = serde_json::from_value::<ExitData>(event.data.clone()) else {
            continue;
        };
        let waited = data.descendants_running.is_some();
        match codes.get(&event.process_id) {
            Some((_, true)) if !waited => {}
            _ => {
                codes.insert(event.process_id.clone(), (data.code, waited));
            }
        }
    }
    codes
        .into_iter()
        .map(|(proc, (code, _))| (proc, code))
        .collect()
}

pub fn compare(old: &RunSnapshot, new: &RunSnapshot) -> RunDiff {
    let old_signatures = run_signatures(old);
    let new_signatures = run_signatures(new);

    let old_map: BTreeMap<&str, &Signature> = old_signatures
        .iter()
        .map(|signature| (signature.signature.as_str(), signature))
        .collect();
    let new_map: BTreeMap<&str, &Signature> = new_signatures
        .iter()
        .map(|signature| (signature.signature.as_str(), signature))
        .collect();

    let mut added_processes = Vec::new();
    let mut removed_processes = Vec::new();
    for (key, signature) in &new_map {
        if !old_map.contains_key(key) {
            added_processes.push(to_process_change(signature));
        }
    }
    for (key, signature) in &old_map {
        if !new_map.contains_key(key) {
            removed_processes.push(to_process_change(signature));
        }
    }
    added_processes.sort_by(|left, right| left.exe_key.cmp(&right.exe_key));
    removed_processes.sort_by(|left, right| left.exe_key.cmp(&right.exe_key));

    let mut ambiguous_processes = BTreeSet::new();
    for signature in old_signatures.iter().chain(new_signatures.iter()) {
        if signature.exe_key == "<unknown>" || signature.exe_key.is_empty() {
            ambiguous_processes.insert(signature.signature.clone());
        }
    }

    let mut incomparable_fields = vec!["network endpoints (per-run salt)".to_string()];
    let mut added_paths = Vec::new();
    let mut removed_paths = Vec::new();
    let mut outcome_changes = Vec::new();
    let mut comparable = true;
    let mut incomparable_reason = None;

    if old.run.capture_profile != new.run.capture_profile {
        comparable = false;
        incomparable_reason = Some(format!(
            "redaction profiles differ ({} vs {}); path and outcome comparison skipped",
            old.run.capture_profile, new.run.capture_profile
        ));
        incomparable_fields.push("paths and outcomes".to_string());
    } else {
        let old_paths = path_outcomes(old);
        let new_paths = path_outcomes(new);
        let old_keys: BTreeSet<&String> = old_paths.keys().collect();
        let new_keys: BTreeSet<&String> = new_paths.keys().collect();
        for path in new_keys.difference(&old_keys) {
            added_paths.push((*path).clone());
        }
        for path in old_keys.difference(&new_keys) {
            removed_paths.push((*path).clone());
        }
        for path in old_keys.intersection(&new_keys) {
            let old_outcome = &old_paths[*path];
            let new_outcome = &new_paths[*path];
            if old_outcome.result.ok != new_outcome.result.ok
                || old_outcome.result.errno != new_outcome.result.errno
            {
                outcome_changes.push(OutcomeChange {
                    kind: EventKind::FileOpen,
                    path: Some((*path).clone()),
                    old_result: old_outcome.result.clone(),
                    new_result: new_outcome.result.clone(),
                    old_seq: old_outcome.seq,
                    new_seq: new_outcome.seq,
                });
            }
        }
        if old_paths
            .values()
            .chain(new_paths.values())
            .any(|outcome| outcome.absolute)
        {
            incomparable_fields.push("absolute paths are host-specific".to_string());
        }
    }

    added_paths.sort();
    removed_paths.sort();
    outcome_changes.sort_by(|left, right| left.path.cmp(&right.path));

    RunDiff {
        schema_version: SCHEMA_VERSION,
        old_run: old.run.id.clone(),
        new_run: new.run.id.clone(),
        comparable,
        incomparable_reason,
        added_processes,
        removed_processes,
        ambiguous_processes: ambiguous_processes.into_iter().collect(),
        added_paths,
        removed_paths,
        outcome_changes,
        incomparable_fields,
    }
}

fn to_process_change(signature: &Signature) -> ProcessChange {
    ProcessChange {
        exe_key: signature.exe_key.clone(),
        parent_exe: signature.parent_exe.clone(),
        occurrence: signature.occurrence,
        exit_code: signature.exit_code,
    }
}

#[derive(Debug, Clone)]
struct PathOutcome {
    result: SyscallResult,
    seq: u64,
    absolute: bool,
}

fn path_outcomes(snapshot: &RunSnapshot) -> BTreeMap<String, PathOutcome> {
    let mut outcomes: BTreeMap<String, PathOutcome> = BTreeMap::new();
    for event in &snapshot.events {
        if event.kind != EventKind::FileOpen {
            continue;
        }
        let Ok(data) = serde_json::from_value::<FileOpenData>(event.data.clone()) else {
            continue;
        };
        if !data.resolution.is_comparable() {
            continue;
        }
        let candidate = PathOutcome {
            result: event.result.clone(),
            seq: event.seq,
            absolute: matches!(data.resolution, undertow_model::PathResolution::Absolute),
        };
        match outcomes.get(&data.path) {
            Some(existing) if !existing.result.ok || candidate.result.ok => {}
            _ => {
                outcomes.insert(data.path, candidate);
            }
        }
    }
    outcomes
}
