use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use undertow_model::{
    EventKind, ExitData, Finding, ProcId, RunReport, RunSnapshot, SCHEMA_VERSION,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeRow {
    pub depth: usize,
    pub proc_id: ProcId,
    pub exe_key: String,
    pub exit_code: Option<i32>,
    pub tgid: i32,
    pub tid: i32,
}

pub fn build_report(snapshot: &RunSnapshot, findings: &[Finding]) -> RunReport {
    let mut counters: BTreeMap<String, u64> = BTreeMap::new();
    let mut failed = 0u64;
    for event in &snapshot.events {
        *counters.entry(event.kind.as_str().to_string()).or_default() += 1;
        if !event.result.ok {
            failed += 1;
        }
    }
    counters.insert("events.total".to_string(), snapshot.events.len() as u64);
    counters.insert("events.failed".to_string(), failed);

    let run = snapshot.run.id.to_string();
    RunReport {
        schema_version: SCHEMA_VERSION,
        run: snapshot.run.clone(),
        findings: findings.to_vec(),
        processes: snapshot.processes.clone(),
        counters,
        suggested_commands: vec![
            format!("undertow explain --run {run}"),
            format!("undertow tree --run {run}"),
            format!("undertow events --run {run} --failed"),
            format!("undertow export {run} --output report.json"),
        ],
    }
}

pub fn process_tree(snapshot: &RunSnapshot) -> Vec<TreeRow> {
    let mut latest: BTreeMap<ProcId, undertow_model::ProcessInfo> = BTreeMap::new();
    for process in &snapshot.processes {
        latest.insert(process.proc_id.clone(), process.clone());
    }
    let exits = exit_codes(snapshot);
    let mut children: BTreeMap<Option<ProcId>, Vec<ProcId>> = BTreeMap::new();
    for (proc_id, process) in &latest {
        let parent = process
            .parent_id
            .clone()
            .filter(|parent| latest.contains_key(parent));
        children.entry(parent).or_default().push(proc_id.clone());
    }
    for values in children.values_mut() {
        values.sort_by_key(proc_number);
    }

    let mut rows = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack: Vec<(Option<ProcId>, usize)> = children
        .get(&None)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .rev()
        .map(|proc_id| (Some(proc_id), 0))
        .collect();
    while let Some((Some(proc_id), depth)) = stack.pop() {
        if !visited.insert(proc_id.clone()) {
            continue;
        }
        let Some(process) = latest.get(&proc_id) else {
            continue;
        };
        rows.push(TreeRow {
            depth,
            proc_id: proc_id.clone(),
            exe_key: process.exe_key.clone(),
            exit_code: exits.get(&proc_id).copied(),
            tgid: process.tgid,
            tid: process.tid,
        });
        if let Some(children) = children.get(&Some(proc_id)) {
            for child in children.iter().rev() {
                stack.push((Some(child.clone()), depth + 1));
            }
        }
    }
    rows
}

fn proc_number(proc_id: &ProcId) -> u64 {
    proc_id
        .as_str()
        .trim_start_matches("p-")
        .parse()
        .unwrap_or(u64::MAX)
}

fn exit_codes(snapshot: &RunSnapshot) -> BTreeMap<ProcId, i32> {
    let mut codes: BTreeMap<ProcId, (i32, bool)> = BTreeMap::new();
    for event in &snapshot.events {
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
