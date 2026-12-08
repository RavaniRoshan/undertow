//! Platform-neutral collector contract.
//!
//! The collector observes a command the operator launched. It never attaches to
//! an unrelated PID and never captures environment values, argv values or I/O
//! buffer contents.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use undertow_model::CaptureProfile;

/// Result of a runtime capability probe. Every field is measured, not assumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub backend: String,
    pub platform: String,
    pub arch: String,
    pub supported: bool,
    pub kernel_release: Option<String>,
    pub wsl: bool,
    pub ptrace_allowed: bool,
    pub ptrace_errno: Option<String>,
    pub syscall_info: bool,
    pub exitkill: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureOptions {
    pub profile: CaptureProfile,
    pub queue_capacity: usize,
    pub max_events: u64,
    pub max_stored_bytes: u64,
    pub timeout: Option<Duration>,
    /// Keep waiting for descendants after the root task exits.
    pub wait_for_descendants: bool,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            profile: CaptureProfile::Workspace,
            queue_capacity: undertow_model::DEFAULT_QUEUE_CAPACITY,
            max_events: undertow_model::DEFAULT_MAX_EVENTS,
            max_stored_bytes: undertow_model::DEFAULT_MAX_STORED_BYTES,
            timeout: None,
            wait_for_descendants: true,
        }
    }
}

/// Command to launch. Deliberately not `Serialize` and its `Debug` redacts argv.
pub struct LaunchSpec {
    pub argv: Vec<OsString>,
    pub cwd: PathBuf,
    pub workspace_root: PathBuf,
    pub capture: CaptureOptions,
}

impl LaunchSpec {
    pub fn new(argv: Vec<OsString>, cwd: PathBuf) -> Self {
        Self {
            argv,
            workspace_root: cwd.clone(),
            cwd,
            capture: CaptureOptions::default(),
        }
    }
}

impl fmt::Debug for LaunchSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchSpec")
            .field("argv_count", &self.argv.len())
            .field("cwd", &self.cwd)
            .field("workspace_root", &self.workspace_root)
            .field("capture", &self.capture)
            .finish()
    }
}

pub use undertow_model::{TraceEvent, TraceProcess};

/// Consumer of observations. Implementations must be non-blocking.
pub trait EventSink {
    /// Returns `false` when the event was dropped and coverage must degrade.
    fn emit(&mut self, event: TraceEvent) -> bool;
    /// Returns `false` when process metadata was dropped.
    fn register_process(&mut self, process: TraceProcess) -> bool;
    /// True when the sink can no longer accept data (for example a dead
    /// storage writer). The collector must then stop rather than claim
    /// completeness.
    fn failed(&self) -> bool {
        false
    }
}

/// Cooperative cancellation token, safe to share with signal handlers.
#[derive(Debug, Clone, Default)]
pub struct Cancellation(Arc<AtomicBool>);

impl Cancellation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchExit {
    Exited(i32),
    Signaled(i32),
}

impl LaunchExit {
    /// Process-style wait status code: exit code, or 128 + signal.
    pub fn wait_code(self) -> i32 {
        match self {
            Self::Exited(code) => code,
            Self::Signaled(signal) => 128 + signal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub exit: LaunchExit,
    pub complete: bool,
    pub observed_events: u64,
    pub dropped_events: u64,
    pub gaps: u64,
    pub unsupported_abi: u64,
    pub stopped_reason: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    #[error("unsupported platform: {0}")]
    Unsupported(String),
    #[error("tracing permission denied: {0}")]
    Permission(String),
    #[error("failed to launch command: {0}")]
    Spawn(String),
    #[error("collector internal error: {0}")]
    Internal(String),
}

pub trait Collector {
    fn probe() -> Result<Capabilities, CollectError>
    where
        Self: Sized;

    fn run(
        &mut self,
        spec: LaunchSpec,
        sink: &mut dyn EventSink,
        cancel: Cancellation,
    ) -> Result<RunOutcome, CollectError>;
}
