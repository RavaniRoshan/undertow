use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use undertow_model::{
    Confidence, EventKind, ExecData, LifecycleData, NetData, ProcId, RunSnapshot, SCHEMA_VERSION,
    sanitize_display,
};

use crate::event_paths;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub event_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceGraph {
    pub schema_version: u32,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl EvidenceGraph {
    /// Deterministic Graphviz DOT rendering with escaped labels.
    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph undertow {\n  rankdir=LR;\n");
        for node in &self.nodes {
            out.push_str(&format!(
                "  \"{}\" [label=\"{}\", shape={}];\n",
                escape(&node.id),
                escape(&format!("{}\n{}", node.label, node.kind)),
                dot_shape(&node.kind)
            ));
        }
        for edge in &self.edges {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
                escape(&edge.from),
                escape(&edge.to),
                escape(&edge.kind)
            ));
        }
        out.push_str("}\n");
        out
    }
}

fn dot_shape(kind: &str) -> &'static str {
    match kind {
        "run" => "doubleoctagon",
        "process" => "box",
        "executable" => "component",
        "path" => "note",
        "endpoint" => "hexagon",
        "event" => "ellipse",
        _ => "plaintext",
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn build_graph(snapshot: &RunSnapshot) -> EvidenceGraph {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: Vec<GraphEdge> = Vec::new();

    let run_id = format!("run:{}", snapshot.run.id);
    nodes.insert(
        run_id.clone(),
        GraphNode {
            id: run_id.clone(),
            kind: "run".to_string(),
            label: format!("run {}", snapshot.run.id),
        },
    );

    let mut latest: BTreeMap<ProcId, undertow_model::ProcessInfo> = BTreeMap::new();
    for process in &snapshot.processes {
        latest.insert(process.proc_id.clone(), process.clone());
    }

    for process in latest.values() {
        let proc_node = format!("proc:{}", process.proc_id);
        nodes.insert(
            proc_node.clone(),
            GraphNode {
                id: proc_node.clone(),
                kind: "process".to_string(),
                label: format!(
                    "{} ({}, tgid {})",
                    sanitize_display(&process.exe_key),
                    process.proc_id,
                    process.tgid
                ),
            },
        );
        let exe_node = format!("exe:{}", process.exe_key);
        nodes.entry(exe_node.clone()).or_insert_with(|| GraphNode {
            id: exe_node.clone(),
            kind: "executable".to_string(),
            label: sanitize_display(&process.exe_key),
        });
        let exec_seq = snapshot
            .events
            .iter()
            .find(|event| {
                event.process_id == process.proc_id
                    && event.kind == EventKind::ProcessExec
                    && serde_json::from_value::<ExecData>(event.data.clone())
                        .map(|data| data.exe_key == process.exe_key)
                        .unwrap_or(false)
            })
            .map(|event| event.seq);
        edges.push(GraphEdge {
            from: proc_node.clone(),
            to: exe_node,
            kind: "exec-replaced".to_string(),
            confidence: if exec_seq.is_some() {
                Confidence::Observed
            } else {
                Confidence::Inferred
            },
            event_seq: exec_seq,
        });

        match &process.parent_id {
            Some(parent) => {
                let parent_node = format!("proc:{parent}");
                let spawn_seq = snapshot
                    .events
                    .iter()
                    .find(|event| {
                        matches!(
                            event.kind,
                            EventKind::ProcessFork
                                | EventKind::ProcessVfork
                                | EventKind::ProcessClone
                        ) && serde_json::from_value::<LifecycleData>(event.data.clone())
                            .map(|data| data.child == process.proc_id)
                            .unwrap_or(false)
                    })
                    .map(|event| event.seq);
                edges.push(GraphEdge {
                    from: parent_node,
                    to: proc_node.clone(),
                    kind: "spawned".to_string(),
                    confidence: Confidence::Observed,
                    event_seq: spawn_seq,
                });
            }
            None => {
                edges.push(GraphEdge {
                    from: run_id.clone(),
                    to: proc_node.clone(),
                    kind: "contains".to_string(),
                    confidence: Confidence::Observed,
                    event_seq: None,
                });
            }
        }
    }

    for event in &snapshot.events {
        let event_node = format!("ev:{}", event.seq);
        nodes.insert(
            event_node.clone(),
            GraphNode {
                id: event_node.clone(),
                kind: "event".to_string(),
                label: format!("#{} {}", event.seq, event.kind),
            },
        );
        edges.push(GraphEdge {
            from: format!("proc:{}", event.process_id),
            to: event_node.clone(),
            kind: "emitted-event".to_string(),
            confidence: confidence_from_coverage(event.coverage),
            event_seq: Some(event.seq),
        });

        if event.kind == EventKind::FileRename {
            let paths = event_paths(event);
            if paths.len() == 2 {
                let from = path_node(&mut nodes, &paths[0].path);
                let to = path_node(&mut nodes, &paths[1].path);
                edges.push(GraphEdge {
                    from: event_node.clone(),
                    to: from,
                    kind: "renamed-from".to_string(),
                    confidence: Confidence::Observed,
                    event_seq: Some(event.seq),
                });
                edges.push(GraphEdge {
                    from: event_node,
                    to,
                    kind: "renamed-to".to_string(),
                    confidence: Confidence::Observed,
                    event_seq: Some(event.seq),
                });
            }
            continue;
        }

        if event.kind.is_file_access() {
            for path in event_paths(event) {
                let node = path_node(&mut nodes, &path.path);
                edges.push(GraphEdge {
                    from: event_node.clone(),
                    to: node,
                    kind: file_edge_kind(event.kind).to_string(),
                    confidence: Confidence::Observed,
                    event_seq: Some(event.seq),
                });
            }
        }

        if matches!(event.kind, EventKind::NetConnect | EventKind::NetBind)
            && let Ok(data) = serde_json::from_value::<NetData>(event.data.clone())
        {
            let endpoint_node = format!("endpoint:{}", data.endpoint);
            nodes
                .entry(endpoint_node.clone())
                .or_insert_with(|| GraphNode {
                    id: endpoint_node.clone(),
                    kind: "endpoint".to_string(),
                    label: format!("{} {}", data.family, data.endpoint),
                });
            edges.push(GraphEdge {
                from: event_node,
                to: endpoint_node,
                kind: if event.kind == EventKind::NetConnect {
                    "connect-attempt".to_string()
                } else {
                    "bind-attempt".to_string()
                },
                confidence: Confidence::Observed,
                event_seq: Some(event.seq),
            });
        }
    }

    EvidenceGraph {
        schema_version: SCHEMA_VERSION,
        nodes: nodes.into_values().collect(),
        edges,
    }
}

fn path_node(nodes: &mut BTreeMap<String, GraphNode>, path: &str) -> String {
    let id = format!("path:{path}");
    nodes.entry(id.clone()).or_insert_with(|| GraphNode {
        id: id.clone(),
        kind: "path".to_string(),
        label: sanitize_display(path),
    });
    id
}

fn file_edge_kind(kind: EventKind) -> &'static str {
    match kind {
        EventKind::FileOpen => "attempted-open",
        EventKind::FileStat => "attempted-stat",
        EventKind::FileUnlink => "attempted-unlink",
        EventKind::FileRename => "attempted-rename",
        EventKind::DirCreate => "created-directory",
        EventKind::DirRemove => "removed-directory",
        EventKind::DirChange => "changed-directory",
        _ => "file-operation",
    }
}

fn confidence_from_coverage(coverage: undertow_model::Coverage) -> Confidence {
    match coverage {
        undertow_model::Coverage::Observed => Confidence::Observed,
        undertow_model::Coverage::Inferred => Confidence::Inferred,
        undertow_model::Coverage::Unknown | undertow_model::Coverage::Redacted => {
            Confidence::Unknown
        }
    }
}
