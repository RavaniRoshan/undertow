//! Deterministic, explanation-only analysis.
//!
//! This crate is pure: no OS calls, no clock reads, no randomness. All results
//! are a function of the supplied `RunSnapshot`.

mod diff;
mod graph;
mod report;
mod rules;

pub use diff::{compare, run_signatures};
pub use graph::{EvidenceGraph, GraphEdge, GraphNode, build_graph};
pub use report::{TreeRow, build_report, process_tree};
pub use rules::analyze;

use undertow_model::{Event, EventKind, FileOpenData, PathData, PathResolution, RenameData};

pub(crate) struct EventPath {
    pub path: String,
    pub resolution: PathResolution,
}

pub(crate) fn event_paths(event: &Event) -> Vec<EventPath> {
    if !event.kind.is_file_access() {
        return Vec::new();
    }
    if matches!(event.kind, EventKind::FileOpen)
        && let Ok(data) = serde_json::from_value::<FileOpenData>(event.data.clone())
    {
        return vec![EventPath {
            path: data.path,
            resolution: data.resolution,
        }];
    }
    if matches!(event.kind, EventKind::FileRename)
        && let Ok(data) = serde_json::from_value::<RenameData>(event.data.clone())
    {
        return vec![
            EventPath {
                path: data.from.path,
                resolution: data.from.resolution,
            },
            EventPath {
                path: data.to.path,
                resolution: data.to.resolution,
            },
        ];
    }
    if let Ok(data) = serde_json::from_value::<PathData>(event.data.clone()) {
        return vec![EventPath {
            path: data.path,
            resolution: data.resolution,
        }];
    }
    Vec::new()
}
