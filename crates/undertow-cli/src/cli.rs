use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "undertow",
    version,
    about = "Command-scoped syscall evidence tracer for local Linux builds and tests",
    long_about = "Undertow traces only a command you launch, stores selected syscall evidence \
                  locally, and explains failures without claiming causality.",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Color output policy. Color is always redundant with a text label.
    #[arg(long, global = true, value_enum, default_value_t = ColorWhen::Auto)]
    pub color: ColorWhen,
    /// Emit schema-versioned JSON on stdout.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorWhen {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PathsArg {
    Workspace,
    Hash,
    Raw,
}

impl From<PathsArg> for undertow_model::CaptureProfile {
    fn from(value: PathsArg) -> Self {
        match value {
            PathsArg::Workspace => Self::Workspace,
            PathsArg::Hash => Self::Hash,
            PathsArg::Raw => Self::Raw,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Probe ptrace, syscall decoding, storage and platform capabilities.
    Doctor,
    /// Trace a command. Requires `--` before the command.
    Run(RunArgs),
    /// List stored runs, newest first.
    List(ListArgs),
    /// Explain a run with deterministic findings and a process tree.
    Explain(ExplainArgs),
    /// Print the observed process tree.
    Tree(TreeArgs),
    /// Query normalized events.
    Events(EventsArgs),
    /// Compare two stored runs.
    Compare(CompareArgs),
    /// Export a versioned JSON bundle.
    Export(ExportArgs),
    /// Delete one run permanently.
    Purge(PurgeArgs),
    /// Apply the retention policy (30 days / 5 GiB by default).
    Prune(PruneArgs),
    /// Open the read-only terminal inspector (TTY only).
    Inspect(InspectArgs),
    /// Emit the evidence graph as DOT, JSON or a node listing.
    Graph(GraphArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long)]
    pub label: Option<String>,
    #[arg(long, value_enum, default_value_t = PathsArg::Workspace)]
    pub paths: PathsArg,
    #[arg(long, value_name = "SECONDS")]
    pub timeout_secs: Option<u64>,
    /// Write the report to this file instead of stderr.
    #[arg(long, value_name = "FILE")]
    pub report_file: Option<PathBuf>,
    /// Do not wait for descendants after the root task exits.
    #[arg(long)]
    pub no_wait_descendants: bool,
    /// Exit 5 when the trace is incomplete and the child exited successfully.
    #[arg(long)]
    pub require_complete: bool,
    #[arg(long, value_name = "N")]
    pub queue_capacity: Option<usize>,
    #[arg(long, value_name = "N")]
    pub max_events: Option<u64>,
    #[arg(long, value_name = "BYTES")]
    pub max_bytes: Option<u64>,
    #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
    pub command: Vec<OsString>,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

#[derive(Debug, Args, Default)]
pub struct Selector {
    #[arg(long, value_name = "RUN_ID", conflicts_with = "last")]
    pub run: Option<String>,
    #[arg(long)]
    pub last: bool,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    #[command(flatten)]
    pub selector: Selector,
    #[arg(long)]
    pub require_complete: bool,
}

#[derive(Debug, Args)]
pub struct TreeArgs {
    #[command(flatten)]
    pub selector: Selector,
    #[arg(long, value_enum, default_value_t = TreeFormat::Human)]
    pub format: TreeFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TreeFormat {
    Human,
    Json,
}

#[derive(Debug, Args)]
pub struct EventsArgs {
    #[command(flatten)]
    pub selector: Selector,
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,
    #[arg(long)]
    pub failed: bool,
    #[arg(long, value_name = "ERRNO")]
    pub errno: Option<String>,
    #[arg(long, value_name = "PROC_ID")]
    pub process: Option<String>,
    #[arg(long, value_name = "SUBSTRING")]
    pub path: Option<String>,
    #[arg(long, value_name = "SEQ", default_value_t = 0)]
    pub after: u64,
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
    #[arg(long, value_enum, default_value_t = EventFormat::Human)]
    pub format: EventFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EventFormat {
    Human,
    Json,
    Ndjson,
}

#[derive(Debug, Args)]
pub struct CompareArgs {
    pub old: String,
    pub new: String,
    #[arg(long, value_enum, default_value_t = CompareFormat::Human)]
    pub format: CompareFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompareFormat {
    Human,
    Json,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    #[arg(value_name = "RUN_ID")]
    pub id: Option<String>,
    #[arg(long)]
    pub last: bool,
    #[arg(long, value_name = "FILE", default_value = "-")]
    pub output: String,
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct PurgeArgs {
    pub id: String,
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct PruneArgs {
    #[arg(long)]
    pub yes: bool,
    #[arg(long, default_value_t = 30)]
    pub max_age_days: u64,
    #[arg(long, default_value_t = 5 * (1u64 << 30))]
    pub max_bytes: u64,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    #[command(flatten)]
    pub selector: Selector,
}

#[derive(Debug, Args)]
pub struct GraphArgs {
    #[command(flatten)]
    pub selector: Selector,
    #[arg(long, value_enum, default_value_t = GraphFormat::Human)]
    pub format: GraphFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GraphFormat {
    Human,
    Json,
    Dot,
}
