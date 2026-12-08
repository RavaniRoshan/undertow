use std::io::IsTerminal;
use std::path::PathBuf;

use serde::Serialize;
use undertow_analysis::{
    analyze, build_graph, build_report, compare as compare_runs, process_tree,
};
use undertow_collector::{Capabilities, Collector};
use undertow_linux::LinuxCollector;
use undertow_model::{
    Event, EventKind, EventQuery, Finding, ProcessInfo, RunId, RunRecord, SCHEMA_VERSION,
    sanitize_display,
};
use undertow_store::{Store, default_state_dir};

use crate::cli::{
    CompareArgs, CompareFormat, EventFormat, EventsArgs, ExplainArgs, ExportArgs, GraphArgs,
    GraphFormat, InspectArgs, ListArgs, TreeArgs, TreeFormat,
};
use crate::error::AppError;
use crate::output::{
    describe_event, format_epoch_ms, format_tree_row, print_json, print_ndjson, render_report,
    result_label, run_exit_label, write_sensitive_file,
};

use super::{Context, now_ms, parse_proc, resolve_selector};

#[derive(Debug, Serialize)]
struct DoctorReport {
    schema_version: u32,
    capabilities: Capabilities,
    storage: StorageStatus,
    ok: bool,
}

#[derive(Debug, Serialize, Default)]
struct StorageStatus {
    path: String,
    writable: bool,
    database_bytes: u64,
    runs: usize,
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn doctor(context: &Context) -> Result<i32, AppError> {
    let capabilities = LinuxCollector::probe().map_err(AppError::from)?;
    let fallback_path = default_state_dir()
        .map(|path| path.join(undertow_store::DB_FILE))
        .unwrap_or_default();
    let mut storage = StorageStatus {
        path: fallback_path.display().to_string(),
        writable: false,
        database_bytes: 0,
        runs: 0,
        schema_version: 0,
        error: None,
    };
    let mut storage_ok = false;
    match Store::open_default() {
        Ok(store) => {
            storage.path = store.path().display().to_string();
            storage.writable = true;
            storage.database_bytes = store.database_bytes().unwrap_or(0);
            storage.runs = store.list_runs(100_000).map(|runs| runs.len()).unwrap_or(0);
            storage.schema_version = SCHEMA_VERSION;
            storage_ok = true;
        }
        Err(err) => storage.error = Some(err.to_string()),
    }

    let capabilities_ok = capabilities.supported && capabilities.ptrace_allowed;
    let ok = capabilities_ok && storage_ok;
    let report = DoctorReport {
        schema_version: SCHEMA_VERSION,
        capabilities,
        storage,
        ok,
    };

    if context.json {
        print_json(&report)?;
    } else {
        println!("UNDERTOW DOCTOR");
        println!(
            "platform   {} {}  kernel {}",
            report.capabilities.platform,
            report.capabilities.arch,
            report.capabilities.kernel_release.as_deref().unwrap_or("-")
        );
        println!(
            "backend    ptrace  supported={}  ptrace_allowed={}  get_syscall_info={}  exitkill={}",
            report.capabilities.supported,
            report.capabilities.ptrace_allowed,
            report.capabilities.syscall_info,
            report.capabilities.exitkill
        );
        println!(
            "storage    {}  writable={}  {} run(s)  {}",
            report.storage.path,
            report.storage.writable,
            report.storage.runs,
            format_bytes(report.storage.database_bytes)
        );
        if let Some(error) = &report.storage.error {
            println!("storage error: {error}");
        }
        if let Some(errno) = &report.capabilities.ptrace_errno {
            println!("ptrace error: {errno}");
        }
        for note in &report.capabilities.notes {
            println!("note       {note}");
        }
        println!(
            "status     {}",
            if ok { "OK" } else { "DEGRADED — see notes" }
        );
    }

    if ok {
        Ok(0)
    } else if !storage_ok {
        Ok(4)
    } else {
        Ok(3)
    }
}

fn format_bytes(bytes: u64) -> String {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Serialize)]
struct ListEntry<'a> {
    #[serde(flatten)]
    run: &'a RunRecord,
    events: u64,
}

pub fn list(store: &Store, context: &Context, args: ListArgs) -> Result<i32, AppError> {
    let runs = store.list_runs(args.limit)?;
    if context.json {
        let entries: Vec<ListEntry<'_>> = runs
            .iter()
            .map(|run| ListEntry {
                run,
                events: store.event_count(&run.id).unwrap_or(0),
            })
            .collect();
        print_json(&entries)?;
        return Ok(0);
    }
    if runs.is_empty() {
        println!("no runs stored");
        return Ok(0);
    }
    println!(
        "{:<24} {:<10} {:<10} {:<20} {:>8}  LABEL",
        "ID", "STATE", "EXIT", "STARTED", "EVENTS"
    );
    for run in runs {
        let events = store.event_count(&run.id).unwrap_or(0);
        println!(
            "{:<24} {:<10} {:<10} {:<20} {:>8}  {}",
            run.id,
            run.state.as_str(),
            run_exit_label(&run),
            format_epoch_ms(run.started_at),
            events,
            run.label
                .as_deref()
                .map(sanitize_display)
                .unwrap_or_default()
        );
    }
    Ok(0)
}

pub fn explain(store: &Store, context: &Context, args: ExplainArgs) -> Result<i32, AppError> {
    let run = resolve_selector(store, &args.selector)?;
    let snapshot = store.snapshot(&run.id)?;
    let findings = analyze(&snapshot);
    let report = build_report(&snapshot, &findings);
    if context.json {
        print_json(&report)?;
    } else {
        print!("{}", render_report(&snapshot, &report, &context.out));
    }
    if args.require_complete && !run.coverage.complete {
        return Err(AppError::Incomplete(
            "trace is incomplete; --require-complete requested exit 5".into(),
        ));
    }
    Ok(0)
}

#[derive(Serialize)]
struct TreeEnvelope {
    schema_version: u32,
    run_id: RunId,
    rows: Vec<undertow_analysis::TreeRow>,
}

pub fn tree(store: &Store, context: &Context, args: TreeArgs) -> Result<i32, AppError> {
    let run = resolve_selector(store, &args.selector)?;
    let snapshot = store.snapshot(&run.id)?;
    let rows = process_tree(&snapshot);
    if args.format == TreeFormat::Json || context.json {
        print_json(&TreeEnvelope {
            schema_version: SCHEMA_VERSION,
            run_id: run.id,
            rows,
        })?;
        return Ok(0);
    }
    if rows.is_empty() {
        println!("{}", context.out.dim("(no processes recorded)"));
    }
    for row in &rows {
        println!("{}", format_tree_row(row));
    }
    Ok(0)
}

pub fn events(store: &Store, context: &Context, args: EventsArgs) -> Result<i32, AppError> {
    let run = resolve_selector(store, &args.selector)?;
    let kind = match &args.kind {
        Some(value) => Some(
            value
                .parse::<EventKind>()
                .map_err(|err| AppError::Usage(err.to_string()))?,
        ),
        None => None,
    };
    let mut query = EventQuery::new(run.id.clone());
    query.kind = kind;
    query.failed = args.failed.then_some(true);
    query.errno = args.errno.clone();
    query.process_id = args.process.as_deref().map(parse_proc);
    query.path_contains = args.path.clone();
    query.after_seq = args.after;
    query.limit = args.limit.max(1);
    let page = store.query_events(&query)?;

    let format = if context.json && args.format == EventFormat::Human {
        EventFormat::Json
    } else {
        args.format
    };
    match format {
        EventFormat::Json => print_json(&page)?,
        EventFormat::Ndjson => print_ndjson(page.items.iter())?,
        EventFormat::Human => {
            if page.items.is_empty() {
                eprintln!("undertow: no events match");
            }
            for event in &page.items {
                println!("{}", format_event_line(context, event));
            }
        }
    }
    Ok(0)
}

fn format_event_line(context: &Context, event: &Event) -> String {
    format!(
        "#{:<6} {:<6} {:<20} {:<10} {}",
        event.seq,
        event.process_id,
        event.kind,
        result_label(&context.out, &event.result),
        describe_event(event)
    )
}

pub fn compare(store: &Store, context: &Context, args: CompareArgs) -> Result<i32, AppError> {
    if args.old == args.new {
        return Err(AppError::Usage(
            "compare requires two different runs".to_string(),
        ));
    }
    let old = store.require_run(&RunId::new(args.old.clone()))?;
    let new = store.require_run(&RunId::new(args.new.clone()))?;
    let old_snapshot = store.snapshot(&old.id)?;
    let new_snapshot = store.snapshot(&new.id)?;
    let diff = compare_runs(&old_snapshot, &new_snapshot);

    if args.format == CompareFormat::Json || context.json {
        print_json(&diff)?;
        return Ok(0);
    }

    println!("COMPARE {} -> {}", diff.old_run, diff.new_run);
    if !diff.comparable {
        println!(
            "{}",
            context.out.warn(&format!(
                "not fully comparable: {}",
                diff.incomparable_reason
                    .as_deref()
                    .unwrap_or("unknown reason")
            ))
        );
    }
    print_changes(
        "ADDED PROCESSES",
        diff.added_processes
            .iter()
            .map(|change| {
                format!(
                    "{} under {} (occurrence {})",
                    sanitize_display(&change.exe_key),
                    change
                        .parent_exe
                        .as_deref()
                        .map(sanitize_display)
                        .unwrap_or_else(|| "-".to_string()),
                    change.occurrence
                )
            })
            .collect(),
    );
    print_changes(
        "REMOVED PROCESSES",
        diff.removed_processes
            .iter()
            .map(|change| {
                format!(
                    "{} under {} (occurrence {})",
                    sanitize_display(&change.exe_key),
                    change
                        .parent_exe
                        .as_deref()
                        .map(sanitize_display)
                        .unwrap_or_else(|| "-".to_string()),
                    change.occurrence
                )
            })
            .collect(),
    );
    print_changes("ADDED PATHS", diff.added_paths.clone());
    print_changes("REMOVED PATHS", diff.removed_paths.clone());
    println!("OUTCOME CHANGES  {}", diff.outcome_changes.len());
    for change in &diff.outcome_changes {
        println!(
            "  {} {}: {} -> {}",
            change.kind,
            change
                .path
                .as_deref()
                .map(sanitize_display)
                .unwrap_or_else(|| "-".to_string()),
            outcome_text(&change.old_result),
            outcome_text(&change.new_result)
        );
    }
    if !diff.ambiguous_processes.is_empty() {
        print_changes("AMBIGUOUS ALIGNMENT", diff.ambiguous_processes.clone());
    }
    if !diff.incomparable_fields.is_empty() {
        print_changes("INCOMPARABLE FIELDS", diff.incomparable_fields.clone());
    }
    Ok(0)
}

fn outcome_text(result: &undertow_model::SyscallResult) -> String {
    if result.ok {
        "ok".to_string()
    } else {
        result.errno.clone().unwrap_or_else(|| "failed".to_string())
    }
}

fn print_changes(title: &str, values: Vec<String>) {
    println!("{title}  {}", values.len());
    for value in values.iter().take(100) {
        println!("  {}", sanitize_display(value));
    }
    if values.len() > 100 {
        println!("  ... {} more", values.len() - 100);
    }
}

#[derive(Serialize)]
struct ExportBundle {
    schema_version: u32,
    exported_at: i64,
    run: RunRecord,
    processes: Vec<ProcessInfo>,
    events: Vec<Event>,
    findings: Vec<Finding>,
}

pub fn export(store: &Store, _context: &Context, args: ExportArgs) -> Result<i32, AppError> {
    let id = match (args.id, args.last) {
        (Some(id), false) => RunId::new(id),
        (None, true) => {
            store
                .latest_run()?
                .ok_or_else(|| AppError::NotFound("no completed runs to export".to_string()))?
                .id
        }
        _ => {
            return Err(AppError::Usage(
                "export requires <id> or --last".to_string(),
            ));
        }
    };
    let snapshot = store.snapshot(&id)?;
    let findings = analyze(&snapshot);
    let bundle = ExportBundle {
        schema_version: SCHEMA_VERSION,
        exported_at: now_ms(),
        run: snapshot.run,
        processes: snapshot.processes,
        events: snapshot.events,
        findings,
    };
    let contents = serde_json::to_string_pretty(&bundle)? + "\n";
    if args.output == "-" {
        print!("{contents}");
    } else {
        write_sensitive_file(&PathBuf::from(&args.output), &contents, args.force)?;
    }
    Ok(0)
}

pub fn inspect(store: &Store, context: &Context, args: InspectArgs) -> Result<i32, AppError> {
    if context.json {
        return Err(AppError::Usage(
            "inspect is interactive; --json is not supported".to_string(),
        ));
    }
    if !std::io::stdout().is_terminal() {
        return Err(AppError::Usage(
            "inspect requires a TTY; use explain/events for non-interactive output".to_string(),
        ));
    }
    let run = resolve_selector(store, &args.selector)?;
    let snapshot = store.snapshot(&run.id)?;
    let findings = analyze(&snapshot);
    undertow_tui::run(snapshot, &findings).map_err(|err| AppError::Storage(err.to_string()))?;
    Ok(0)
}

pub fn graph(store: &Store, context: &Context, args: GraphArgs) -> Result<i32, AppError> {
    let run = resolve_selector(store, &args.selector)?;
    let snapshot = store.snapshot(&run.id)?;
    let graph = build_graph(&snapshot);
    let format = if context.json && args.format == GraphFormat::Human {
        GraphFormat::Json
    } else {
        args.format
    };
    match format {
        GraphFormat::Json => print_json(&graph)?,
        GraphFormat::Dot => print!("{}", graph.to_dot()),
        GraphFormat::Human => {
            println!(
                "EVIDENCE GRAPH  {} nodes  {} edges",
                graph.nodes.len(),
                graph.edges.len()
            );
            for node in graph.nodes.iter().take(200) {
                println!("  {:<10} {}", node.kind, sanitize_display(&node.label));
            }
            println!("EDGES");
            for edge in graph.edges.iter().take(300) {
                println!("  {} -> {} [{}]", edge.from, edge.to, edge.kind);
            }
            if graph.nodes.len() > 200 || graph.edges.len() > 300 {
                println!("  (truncated; use --format dot or --format json for the full graph)");
            }
        }
    }
    Ok(0)
}
