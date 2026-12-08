use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::finding::Finding;
use crate::ids::{ProcId, RunId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    #[default]
    Starting,
    Running,
    Complete,
    Incomplete,
    Aborted,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Aborted => "aborted",
        }
    }

    pub fn from_name(value: &str) -> Option<Self> {
        Some(match value {
            "starting" => Self::Starting,
            "running" => Self::Running,
            "complete" => Self::Complete,
            "incomplete" => Self::Incomplete,
            "aborted" => Self::Aborted,
            _ => return None,
        })
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Incomplete | Self::Aborted)
    }
}

impl std::fmt::Display for RunState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExitKind {
    Exited,
    Signaled,
    ToolError,
    #[default]
    Unknown,
}

impl ExitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::Signaled => "signaled",
            Self::ToolError => "tool_error",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_name(value: &str) -> Option<Self> {
        Some(match value {
            "exited" => Self::Exited,
            "signaled" => Self::Signaled,
            "tool_error" => Self::ToolError,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// Redaction profile selected for a run. Cross-run comparison is only valid
/// within the same profile (and the same workspace key set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptureProfile {
    #[default]
    Workspace,
    Hash,
    Raw,
}

impl CaptureProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Hash => "hash",
            Self::Raw => "raw",
        }
    }

    pub fn from_name(value: &str) -> Option<Self> {
        Some(match value {
            "workspace" => Self::Workspace,
            "hash" => Self::Hash,
            "raw" => Self::Raw,
            _ => return None,
        })
    }
}

impl std::fmt::Display for CaptureProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CaptureProfile {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_name(value).ok_or_else(|| format!("unknown capture profile: {value}"))
    }
}

/// Recorded completeness of the trace. Independent of the child's exit status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CoverageSummary {
    pub complete: bool,
    pub observed_events: u64,
    pub dropped_events: u64,
    pub gaps: u64,
    pub unsupported_abi: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub stopped_reason: Option<String>,
}

impl CoverageSummary {
    pub fn complete() -> Self {
        Self {
            complete: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub schema_version: u32,
    pub id: RunId,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub label: Option<String>,
    /// Unix epoch milliseconds.
    pub started_at: i64,
    /// Unix epoch milliseconds.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub completed_at: Option<i64>,
    pub state: RunState,
    pub exit_kind: ExitKind,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exit_code: Option<i32>,
    pub capture_profile: CaptureProfile,
    pub coverage: CoverageSummary,
    pub dropped_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub run_id: RunId,
    pub proc_id: ProcId,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub parent_id: Option<ProcId>,
    pub tgid: i32,
    pub tid: i32,
    pub exec_generation: u32,
    pub exe_key: String,
}

/// Everything needed for deterministic, storage-independent analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSnapshot {
    pub run: RunRecord,
    pub processes: Vec<ProcessInfo>,
    pub events: Vec<crate::event::Event>,
}

/// Human- and machine-readable explanation of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    pub schema_version: u32,
    pub run: RunRecord,
    pub findings: Vec<Finding>,
    pub processes: Vec<ProcessInfo>,
    pub counters: BTreeMap<String, u64>,
    pub suggested_commands: Vec<String>,
}
