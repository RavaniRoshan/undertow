use serde::{Deserialize, Serialize};

use crate::event::{Event, EventKind};
use crate::ids::{ProcId, RunId};

/// Bounded, sequence-paginated event query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventQuery {
    pub run_id: RunId,
    pub kind: Option<EventKind>,
    pub failed: Option<bool>,
    pub errno: Option<String>,
    pub process_id: Option<ProcId>,
    /// Substring match against the stored path field (already redacted).
    pub path_contains: Option<String>,
    pub after_seq: u64,
    pub limit: usize,
}

impl EventQuery {
    pub fn new(run_id: RunId) -> Self {
        Self {
            run_id,
            kind: None,
            failed: None,
            errno: None,
            process_id: None,
            path_contains: None,
            after_seq: 0,
            limit: 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Pass as `after_seq` to fetch the next page, or `null` at the end.
    pub next_after_seq: Option<u64>,
}

impl<T> Page<T> {
    pub fn empty() -> Self {
        Self {
            items: Vec::new(),
            next_after_seq: None,
        }
    }
}

impl Page<Event> {
    pub fn from_items(items: Vec<Event>, requested: usize) -> Self {
        let next_after_seq = if items.len() >= requested {
            items.last().map(|event| event.seq)
        } else {
            None
        };
        Self {
            items,
            next_after_seq,
        }
    }
}
