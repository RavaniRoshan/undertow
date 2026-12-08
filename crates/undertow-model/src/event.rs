use serde::{Deserialize, Serialize};

use crate::ids::{ProcId, RunId};

/// Normalized kind of an observed event. Stored as a dotted string on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "process.fork")]
    ProcessFork,
    #[serde(rename = "process.vfork")]
    ProcessVfork,
    #[serde(rename = "process.clone")]
    ProcessClone,
    #[serde(rename = "process.exec")]
    ProcessExec,
    #[serde(rename = "process.exit")]
    ProcessExit,
    #[serde(rename = "file.open")]
    FileOpen,
    #[serde(rename = "file.close")]
    FileClose,
    #[serde(rename = "file.dup")]
    FileDup,
    #[serde(rename = "file.stat")]
    FileStat,
    #[serde(rename = "file.rename")]
    FileRename,
    #[serde(rename = "file.unlink")]
    FileUnlink,
    #[serde(rename = "dir.change")]
    DirChange,
    #[serde(rename = "dir.create")]
    DirCreate,
    #[serde(rename = "dir.remove")]
    DirRemove,
    #[serde(rename = "net.connect")]
    NetConnect,
    #[serde(rename = "net.bind")]
    NetBind,
    #[serde(rename = "trace.signal")]
    Signal,
    #[serde(rename = "trace.gap")]
    Gap,
    #[serde(rename = "trace.unsupported_abi")]
    UnsupportedAbi,
    #[serde(rename = "trace.error")]
    TraceError,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessFork => "process.fork",
            Self::ProcessVfork => "process.vfork",
            Self::ProcessClone => "process.clone",
            Self::ProcessExec => "process.exec",
            Self::ProcessExit => "process.exit",
            Self::FileOpen => "file.open",
            Self::FileClose => "file.close",
            Self::FileDup => "file.dup",
            Self::FileStat => "file.stat",
            Self::FileRename => "file.rename",
            Self::FileUnlink => "file.unlink",
            Self::DirChange => "dir.change",
            Self::DirCreate => "dir.create",
            Self::DirRemove => "dir.remove",
            Self::NetConnect => "net.connect",
            Self::NetBind => "net.bind",
            Self::Signal => "trace.signal",
            Self::Gap => "trace.gap",
            Self::UnsupportedAbi => "trace.unsupported_abi",
            Self::TraceError => "trace.error",
        }
    }

    pub fn is_file_access(self) -> bool {
        matches!(
            self,
            Self::FileOpen
                | Self::FileClose
                | Self::FileStat
                | Self::FileRename
                | Self::FileUnlink
                | Self::DirChange
                | Self::DirCreate
                | Self::DirRemove
        )
    }
}

impl std::fmt::Display for EventKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for EventKind {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let kind = match value {
            "process.fork" => Self::ProcessFork,
            "process.vfork" => Self::ProcessVfork,
            "process.clone" => Self::ProcessClone,
            "process.exec" => Self::ProcessExec,
            "process.exit" => Self::ProcessExit,
            "file.open" => Self::FileOpen,
            "file.close" => Self::FileClose,
            "file.dup" => Self::FileDup,
            "file.stat" => Self::FileStat,
            "file.rename" => Self::FileRename,
            "file.unlink" => Self::FileUnlink,
            "dir.change" => Self::DirChange,
            "dir.create" => Self::DirCreate,
            "dir.remove" => Self::DirRemove,
            "net.connect" => Self::NetConnect,
            "net.bind" => Self::NetBind,
            "trace.signal" => Self::Signal,
            "trace.gap" => Self::Gap,
            "trace.unsupported_abi" => Self::UnsupportedAbi,
            "trace.error" => Self::TraceError,
            other => return Err(format!("unknown event kind: {other}")),
        };
        Ok(kind)
    }
}

/// Result of the syscall or event that produced this record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub errno: Option<String>,
}

impl SyscallResult {
    pub fn ok() -> Self {
        Self {
            ok: true,
            errno: None,
        }
    }

    pub fn errno(name: impl Into<String>) -> Self {
        Self {
            ok: false,
            errno: Some(name.into()),
        }
    }

    pub fn is_enoent(&self) -> bool {
        self.errno.as_deref() == Some("ENOENT")
    }

    pub fn is_permission(&self) -> bool {
        matches!(self.errno.as_deref(), Some("EACCES") | Some("EPERM"))
    }
}

/// How much the record can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Observed,
    Inferred,
    Unknown,
    Redacted,
}

impl Coverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Inferred => "inferred",
            Self::Unknown => "unknown",
            Self::Redacted => "redacted",
        }
    }
}

/// How a path was resolved and redacted before persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathResolution {
    WorkspaceRelative,
    Absolute,
    Hashed,
    Unknown,
}

impl PathResolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceRelative => "workspace_relative",
            Self::Absolute => "absolute",
            Self::Hashed => "hashed",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_comparable(self) -> bool {
        matches!(self, Self::WorkspaceRelative | Self::Absolute)
    }
}

/// One normalized observation. `seq` is monotonically increasing per run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub schema_version: u32,
    pub run_id: RunId,
    pub seq: u64,
    pub mono_ns: u64,
    pub process_id: ProcId,
    pub kind: EventKind,
    pub result: SyscallResult,
    pub data: serde_json::Value,
    pub coverage: Coverage,
    /// Syscall duration measured by the tracer (includes tracer overhead).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub duration_ns: Option<u64>,
}

/// One observation before the sink assigns run and sequence numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    pub mono_ns: u64,
    pub process_id: ProcId,
    pub kind: EventKind,
    pub result: SyscallResult,
    pub data: serde_json::Value,
    pub coverage: Coverage,
    pub duration_ns: Option<u64>,
}

/// Process or task registration before persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceProcess {
    pub proc_id: ProcId,
    pub parent_id: Option<ProcId>,
    pub tgid: i32,
    pub tid: i32,
    pub exec_generation: u32,
    pub exe_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOpenData {
    pub path: String,
    pub resolution: PathResolution,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub raw_relative: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dirfd: Option<i32>,
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub fd: Option<i32>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathData {
    pub path: String,
    pub resolution: PathResolution,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub raw_relative: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dirfd: Option<i32>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecData {
    pub exe_key: String,
    pub path: String,
    pub resolution: PathResolution,
    pub argv_count: usize,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleData {
    pub child: ProcId,
    pub child_tgid: i32,
    pub child_tid: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitData {
    pub code: i32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signal: Option<i32>,
    #[serde(default)]
    pub group: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub descendants_running: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DupData {
    pub old_fd: i32,
    pub new_fd: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdData {
    pub fd: i32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub close_range: Option<[u32; 2]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameData {
    pub from: PathData,
    pub to: PathData,
    #[serde(default)]
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetData {
    pub family: String,
    /// Always redacted. A per-run salted digest may be present.
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pending: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalData {
    pub signal: i32,
    pub delivered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapData {
    pub dropped: u64,
    #[serde(default)]
    pub dropped_unknown: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedAbiData {
    pub abi: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub syscall: Option<u64>,
    #[serde(default)]
    pub args_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceErrorData {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub errno: Option<String>,
}

impl Event {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: RunId,
        seq: u64,
        mono_ns: u64,
        process_id: ProcId,
        kind: EventKind,
        result: SyscallResult,
        data: impl Serialize,
        coverage: Coverage,
    ) -> Result<Self, serde_json::Error> {
        Ok(Self {
            schema_version: crate::SCHEMA_VERSION,
            run_id,
            seq,
            mono_ns,
            process_id,
            kind,
            result,
            data: serde_json::to_value(data)?,
            coverage,
            duration_ns: None,
        })
    }
}

/// Escape control characters so terminal output cannot be hijacked by traced
/// process data. This is used by every human-facing renderer.
pub fn sanitize_display(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
