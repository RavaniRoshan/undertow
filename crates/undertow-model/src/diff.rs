use serde::{Deserialize, Serialize};

use crate::event::{EventKind, SyscallResult};
use crate::ids::RunId;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessChange {
    pub exe_key: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub parent_exe: Option<String>,
    pub occurrence: u32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeChange {
    pub kind: EventKind,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub path: Option<String>,
    pub old_result: SyscallResult,
    pub new_result: SyscallResult,
    pub old_seq: u64,
    pub new_seq: u64,
}

/// Deterministic comparison of two runs. Comparison never aligns wall-clock
/// timestamps and never compares paths across different redaction profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDiff {
    pub schema_version: u32,
    pub old_run: RunId,
    pub new_run: RunId,
    pub comparable: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub incomparable_reason: Option<String>,
    pub added_processes: Vec<ProcessChange>,
    pub removed_processes: Vec<ProcessChange>,
    pub ambiguous_processes: Vec<String>,
    pub added_paths: Vec<String>,
    pub removed_paths: Vec<String>,
    pub outcome_changes: Vec<OutcomeChange>,
    pub incomparable_fields: Vec<String>,
}
