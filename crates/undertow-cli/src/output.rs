use std::io::{self, IsTerminal, Write};
use std::path::Path;

use serde::Serialize;
use undertow_analysis::{TreeRow, process_tree};
use undertow_model::{
    Event, EventKind, ExitData, ExitKind, FileOpenData, GapData, NetData, PathData, RenameData,
    RunReport, RunSnapshot, RunState, SyscallResult, sanitize_display,
};

use crate::cli::ColorWhen;

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    enabled: bool,
}

impl Theme {
    pub fn stdout(when: ColorWhen) -> Self {
        Self::new(when, io::stdout().is_terminal())
    }

    pub fn stderr(when: ColorWhen) -> Self {
        Self::new(when, io::stderr().is_terminal())
    }

    fn new(when: ColorWhen, is_tty: bool) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let enabled = match when {
            ColorWhen::Always => true,
            ColorWhen::Never => false,
            ColorWhen::Auto => is_tty && !no_color,
        };
        Self { enabled }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn ok(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn warn(&self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn error(&self, text: &str) -> String {
        self.paint("31", text)
    }

    pub fn focus(&self, text: &str) -> String {
        self.paint("36", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }
}

pub fn print_json<T: Serialize>(value: &T) -> Result<(), crate::error::AppError> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer_pretty(&mut lock, value)?;
    writeln!(lock)?;
    Ok(())
}

pub fn print_ndjson<'a, T: Serialize + 'a>(
    values: impl IntoIterator<Item = &'a T>,
) -> Result<(), crate::error::AppError> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    for value in values {
        serde_json::to_writer(&mut lock, value)?;
        writeln!(lock)?;
    }
    Ok(())
}

pub fn write_sensitive_file(
    path: &Path,
    contents: &str,
    force: bool,
) -> Result<(), crate::error::AppError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).mode(0o600);
    if force {
        options.truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(path).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            crate::error::AppError::Usage(format!(
                "{} already exists; pass --force to overwrite",
                path.display()
            ))
        } else {
            crate::error::AppError::Storage(format!("{}: {err}", path.display()))
        }
    })?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

pub fn format_epoch_ms(ms: i64) -> String {
    if ms <= 0 {
        return "-".to_string();
    }
    let seconds = ms / 1000;
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

pub fn format_duration_ms(ms: i64) -> String {
    if ms < 0 {
        return "-".to_string();
    }
    if ms < 1000 {
        return format!("{ms} ms");
    }
    let seconds = ms as f64 / 1000.0;
    if seconds < 60.0 {
        format!("{seconds:.2} s")
    } else {
        let minutes = (seconds / 60.0).floor() as i64;
        let rest = seconds - minutes as f64 * 60.0;
        format!("{minutes}m {rest:.0}s")
    }
}

pub fn run_status(theme: &Theme, run: &undertow_model::RunRecord) -> String {
    let label = match run.state {
        RunState::Complete => "COMPLETE",
        RunState::Incomplete => "INCOMPLETE",
        RunState::Aborted => "ABORTED",
        RunState::Starting | RunState::Running => "RUNNING",
    };
    if run.state == RunState::Complete && run.exit_code == Some(0) {
        theme.ok(label)
    } else if run.state == RunState::Incomplete || run.state == RunState::Aborted {
        theme.warn(label)
    } else {
        theme.error(label)
    }
}

pub fn run_exit_label(run: &undertow_model::RunRecord) -> String {
    match (run.exit_kind, run.exit_code) {
        (ExitKind::Exited, Some(code)) => format!("EXIT {code}"),
        (ExitKind::Signaled, Some(signal)) => format!("SIGNAL {signal}"),
        (ExitKind::ToolError, _) => "TOOL ERROR".to_string(),
        _ => "EXIT UNKNOWN".to_string(),
    }
}

pub fn render_report(snapshot: &RunSnapshot, report: &RunReport, theme: &Theme) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let run = &report.run;
    let label = run
        .label
        .as_deref()
        .map(sanitize_display)
        .unwrap_or_else(|| "unnamed".to_string());
    let _ = writeln!(
        out,
        "UNDERTOW / {label}    {} | {}",
        run_exit_label(run),
        run_status(theme, run)
    );
    let duration = run
        .completed_at
        .map(|end| format_duration_ms(end.saturating_sub(run.started_at)))
        .unwrap_or_else(|| "-".to_string());
    let _ = writeln!(
        out,
        "run {} | capture {} | {} | events {} (dropped {})",
        run.id,
        run.capture_profile,
        duration,
        report.counters.get("events.total").copied().unwrap_or(0),
        run.dropped_count
    );
    if !run.coverage.complete {
        let reason = run
            .coverage
            .stopped_reason
            .as_deref()
            .unwrap_or("unknown reason");
        let _ = writeln!(
            out,
            "{}",
            theme.warn(&format!("coverage incomplete: {reason}"))
        );
    }
    let _ = writeln!(out);

    if report.findings.is_empty() {
        let _ = writeln!(out, "FINDINGS  0");
        let _ = writeln!(
            out,
            "{}",
            theme.dim(
                "No deterministic findings. Absence of findings is not evidence of correctness."
            )
        );
    } else {
        let _ = writeln!(out, "FINDINGS  {}", report.findings.len());
        for finding in &report.findings {
            let severity = match finding.severity {
                undertow_model::Severity::High => theme.error("HIGH"),
                undertow_model::Severity::Medium => theme.warn("MEDIUM"),
                undertow_model::Severity::Low => theme.focus("LOW"),
                undertow_model::Severity::Info => theme.dim("INFO"),
            };
            let _ = writeln!(
                out,
                "{severity} [{}] {}  {}",
                finding.confidence.as_str(),
                finding.rule_id,
                sanitize_display(&finding.title)
            );
            let evidence = join_seqs(&finding.evidence);
            let counter = join_seqs(&finding.counter_evidence);
            let mut meta = String::new();
            if let Some(proc) = &finding.process_id {
                meta.push_str(&format!("process {proc}  "));
            }
            if !evidence.is_empty() {
                meta.push_str(&format!("evidence {evidence}  "));
            }
            if !counter.is_empty() {
                meta.push_str(&format!("weakened by {counter}"));
            }
            if !meta.is_empty() {
                let _ = writeln!(out, "  {}", theme.dim(meta.trim_end()));
            }
            let _ = writeln!(out, "  {}", sanitize_display(&finding.detail));
        }
    }
    let _ = writeln!(out);

    let tree = process_tree(snapshot);
    let _ = writeln!(out, "PROCESS TREE  {} task(s)", tree.len());
    if tree.is_empty() {
        let _ = writeln!(out, "{}", theme.dim("(no processes recorded)"));
    } else {
        for row in &tree {
            let _ = writeln!(out, "{}", format_tree_row(row));
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "EVENT COUNTERS");
    let mut counters: Vec<_> = report.counters.iter().collect();
    counters.sort_by(|left, right| right.1.cmp(left.1).then(left.0.cmp(right.0)));
    for (kind, count) in counters.iter().take(12) {
        let _ = writeln!(out, "  {:<24} {count}", kind);
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "NEXT");
    for command in &report.suggested_commands {
        let _ = writeln!(out, "  {command}");
    }
    out
}

fn join_seqs(seqs: &[u64]) -> String {
    seqs.iter()
        .map(|seq| format!("#{seq}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn format_tree_row(row: &TreeRow) -> String {
    let mut line = String::new();
    if row.depth > 0 {
        line.push_str(&"  ".repeat(row.depth - 1));
        line.push_str("└─ ");
    }
    line.push_str(&sanitize_display(&row.exe_key));
    line.push_str(&format!(" [{}]", row.proc_id));
    if let Some(code) = row.exit_code
        && code != 0
    {
        line.push_str(&format!(" exit {code}"));
    }
    line
}

pub fn describe_event(event: &Event) -> String {
    let detail = match event.kind {
        EventKind::FileOpen => serde_json::from_value::<FileOpenData>(event.data.clone())
            .map(|data| {
                let flags = if data.flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", data.flags.join(","))
                };
                let fd = data.fd.map(|fd| format!(" fd={fd}")).unwrap_or_default();
                format!("{}{flags}{fd}", sanitize_display(&data.path))
            })
            .unwrap_or_else(|_| compact(&event.data)),
        EventKind::FileStat
        | EventKind::FileUnlink
        | EventKind::DirCreate
        | EventKind::DirRemove
        | EventKind::DirChange => serde_json::from_value::<PathData>(event.data.clone())
            .map(|data| sanitize_display(&data.path))
            .unwrap_or_else(|_| compact(&event.data)),
        EventKind::FileRename => serde_json::from_value::<RenameData>(event.data.clone())
            .map(|data| {
                format!(
                    "{} -> {}",
                    sanitize_display(&data.from.path),
                    sanitize_display(&data.to.path)
                )
            })
            .unwrap_or_else(|_| compact(&event.data)),
        EventKind::ProcessExec => {
            serde_json::from_value::<undertow_model::ExecData>(event.data.clone())
                .map(|data| {
                    format!(
                        "{} argv_count={}",
                        sanitize_display(&data.exe_key),
                        data.argv_count
                    )
                })
                .unwrap_or_else(|_| compact(&event.data))
        }
        EventKind::ProcessExit => serde_json::from_value::<ExitData>(event.data.clone())
            .map(|data| match data.signal {
                Some(signal) => format!("signal {signal}"),
                None => format!("exit {}", data.code),
            })
            .unwrap_or_else(|_| compact(&event.data)),
        EventKind::NetConnect | EventKind::NetBind => {
            serde_json::from_value::<NetData>(event.data.clone())
                .map(|data| format!("{} {}", data.family, data.endpoint))
                .unwrap_or_else(|_| compact(&event.data))
        }
        EventKind::Gap => serde_json::from_value::<GapData>(event.data.clone())
            .map(|data| format!("{} events dropped", data.dropped))
            .unwrap_or_else(|_| compact(&event.data)),
        _ => compact(&event.data),
    };
    truncate(&detail, 160)
}

fn compact(value: &serde_json::Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
    sanitize_display(&text)
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

pub fn result_label(theme: &Theme, result: &SyscallResult) -> String {
    if result.ok {
        theme.dim("ok")
    } else {
        theme.error(result.errno.as_deref().unwrap_or("failed"))
    }
}

pub fn write_json_or_human_report(
    report: &RunReport,
    snapshot: &RunSnapshot,
    theme: &Theme,
    json: bool,
    report_file: Option<&Path>,
) -> Result<(), crate::error::AppError> {
    let contents = if json {
        serde_json::to_string_pretty(report)? + "\n"
    } else {
        render_report(snapshot, report, theme)
    };
    match report_file {
        Some(path) => write_sensitive_file(path, &contents, true),
        None => {
            eprint!("{contents}");
            Ok(())
        }
    }
}
