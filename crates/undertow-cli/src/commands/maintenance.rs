use undertow_model::RunId;
use undertow_store::{PruneOptions, Store};

use crate::cli::{PruneArgs, PurgeArgs};
use crate::error::AppError;
use crate::output::print_json;

use super::Context;

pub fn purge(store: &Store, context: &Context, args: PurgeArgs) -> Result<i32, AppError> {
    if !args.yes {
        return Err(AppError::Usage(
            "purge is permanent; pass --yes to confirm".to_string(),
        ));
    }
    let id = RunId::new(args.id);
    let run = store.require_run(&id)?;
    if !run.state.is_terminal() {
        return Err(AppError::Usage(format!("run is still active: {id}")));
    }
    store.delete_run(&id)?;
    if context.json {
        print_json(&serde_json::json!({ "deleted": id }))?;
    } else {
        println!("deleted run {id}");
    }
    Ok(0)
}

pub fn prune(store: &mut Store, context: &Context, args: PruneArgs) -> Result<i32, AppError> {
    let options = PruneOptions {
        dry_run: !args.yes,
        max_age_days: args.max_age_days,
        max_bytes: args.max_bytes,
    };
    let report = store.prune(&options)?;
    if context.json {
        let deleted: Vec<String> = report.deleted.iter().map(ToString::to_string).collect();
        print_json(&serde_json::json!({
            "dry_run": report.dry_run,
            "deleted": deleted,
            "bytes_before": report.bytes_before,
            "bytes_estimated_after": report.bytes_estimated_after,
        }))?;
    } else {
        println!(
            "prune policy: older than {} days or over {} bytes",
            args.max_age_days, args.max_bytes
        );
        println!(
            "storage before: {} bytes; estimated after: {} bytes",
            report.bytes_before, report.bytes_estimated_after
        );
        if report.dry_run {
            println!(
                "dry run: {} run(s) would be deleted; pass --yes to apply",
                report.deleted.len()
            );
        } else {
            println!("deleted {} run(s)", report.deleted.len());
        }
        for id in &report.deleted {
            println!("  {id}");
        }
    }
    Ok(0)
}
