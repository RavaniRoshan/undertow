use std::time::Duration;

use undertow_analysis::{analyze, build_report};
use undertow_collector::{Cancellation, Collector, LaunchSpec};
use undertow_linux::{LinuxCollector, generate_salt};
use undertow_model::{
    CaptureProfile, CoverageSummary, ExitKind, RunId, RunRecord, RunState, SCHEMA_VERSION,
};
use undertow_store::Store;

use crate::cli::{PathsArg, RunArgs};
use crate::error::AppError;
use crate::output::write_json_or_human_report;
use crate::sink::StoreSink;

use super::{Context, new_run_id, now_ms};

pub fn execute(store: &mut Store, context: &Context, args: RunArgs) -> Result<i32, AppError> {
    if args.command.is_empty() {
        return Err(AppError::Usage(
            "run requires `--` and a command".to_string(),
        ));
    }
    if context.json && args.report_file.is_none() {
        return Err(AppError::Usage(
            "run --json requires --report-file; stdout belongs to the traced command".to_string(),
        ));
    }
    if args.paths == PathsArg::Raw {
        eprintln!(
            "undertow: warning: --paths raw stores absolute paths; reports and exports are sensitive"
        );
    }

    let cwd = std::env::current_dir()?;
    let id = RunId::new(new_run_id());
    let salt = generate_salt();
    let mut spec = LaunchSpec::new(args.command, cwd);
    spec.capture.profile = CaptureProfile::from(args.paths);
    spec.capture.timeout = args.timeout_secs.map(Duration::from_secs);
    spec.capture.wait_for_descendants = !args.no_wait_descendants;
    if let Some(capacity) = args.queue_capacity {
        spec.capture.queue_capacity = capacity;
    }
    if let Some(max_events) = args.max_events {
        spec.capture.max_events = max_events;
    }
    if let Some(max_bytes) = args.max_bytes {
        spec.capture.max_stored_bytes = max_bytes;
    }

    let mut run = RunRecord {
        schema_version: SCHEMA_VERSION,
        id: id.clone(),
        label: args.label,
        started_at: now_ms(),
        completed_at: None,
        state: RunState::Starting,
        exit_kind: ExitKind::Unknown,
        exit_code: None,
        capture_profile: spec.capture.profile,
        coverage: CoverageSummary::complete(),
        dropped_count: 0,
    };
    store.insert_run(&run)?;
    run.state = RunState::Running;
    store.update_run(&run)?;

    let capacity = spec.capture.queue_capacity;
    let (sender, writer) = store.start_writer_with_capacity(id.clone(), capacity)?;
    let mut sink = StoreSink::new(sender);
    let mut collector = LinuxCollector::new(salt);
    let result = collector.run(spec, &mut sink, Cancellation::new());
    drop(sink);
    let writer_result = writer.finish();

    let mut outcome = match result {
        Ok(outcome) => outcome,
        Err(err) => {
            run.completed_at = Some(now_ms());
            run.state = RunState::Aborted;
            run.exit_kind = ExitKind::ToolError;
            run.coverage.complete = false;
            run.coverage.stopped_reason = Some(err.to_string());
            let _ = store.update_run(&run);
            return Err(AppError::Tool(err.to_string()));
        }
    };

    if let Err(err) = &writer_result {
        outcome.complete = false;
        if outcome.stopped_reason.is_none() {
            outcome.stopped_reason = Some(format!("storage writer failed: {err}"));
        }
        eprintln!("undertow: storage writer failed: {err}");
    }

    run.completed_at = Some(now_ms());
    match outcome.exit {
        undertow_collector::LaunchExit::Exited(code) => {
            run.exit_kind = ExitKind::Exited;
            run.exit_code = Some(code);
        }
        undertow_collector::LaunchExit::Signaled(signal) => {
            run.exit_kind = ExitKind::Signaled;
            run.exit_code = Some(signal);
        }
    }
    run.state = if outcome.complete {
        RunState::Complete
    } else {
        RunState::Incomplete
    };
    run.coverage = CoverageSummary {
        complete: outcome.complete,
        observed_events: outcome.observed_events,
        dropped_events: outcome.dropped_events,
        gaps: outcome.gaps,
        unsupported_abi: outcome.unsupported_abi,
        stopped_reason: outcome.stopped_reason.clone(),
    };
    run.dropped_count = outcome.dropped_events;
    if let Err(err) = store.update_run(&run) {
        eprintln!("undertow: could not finalize run metadata: {err}");
    }

    match store.snapshot(&id) {
        Ok(snapshot) => {
            let findings = analyze(&snapshot);
            if let Err(err) = store.replace_findings(&id, &findings) {
                eprintln!("undertow: could not persist findings: {err}");
            }
            let report = build_report(&snapshot, &findings);
            write_json_or_human_report(
                &report,
                &snapshot,
                &context.err,
                context.json,
                args.report_file.as_deref(),
            )?;
        }
        Err(err) => {
            eprintln!("undertow: could not read back the run for reporting: {err}");
        }
    }

    let code = outcome.exit.wait_code();
    if args.require_complete && code == 0 && !outcome.complete {
        return Err(AppError::Incomplete(
            "trace incomplete; --require-complete requested exit 5".into(),
        ));
    }
    Ok(code)
}
