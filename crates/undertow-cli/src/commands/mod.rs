mod maintenance;
mod query;
mod run;

use std::time::{SystemTime, UNIX_EPOCH};

use undertow_model::{ProcId, RunId, RunRecord};
use undertow_store::Store;

use crate::cli::{Cli, Command, Selector};
use crate::error::AppError;
use crate::output::Theme;

pub struct Context {
    pub json: bool,
    pub out: Theme,
    pub err: Theme,
}

pub fn dispatch(cli: Cli) -> Result<i32, AppError> {
    let context = Context {
        json: cli.json,
        out: Theme::stdout(cli.color),
        err: Theme::stderr(cli.color),
    };
    match cli.command {
        Command::Doctor => query::doctor(&context),
        Command::Run(args) => {
            let mut store = open_store()?;
            run::execute(&mut store, &context, args)
        }
        Command::List(args) => {
            let store = open_store()?;
            query::list(&store, &context, args)
        }
        Command::Explain(args) => {
            let store = open_store()?;
            query::explain(&store, &context, args)
        }
        Command::Tree(args) => {
            let store = open_store()?;
            query::tree(&store, &context, args)
        }
        Command::Events(args) => {
            let store = open_store()?;
            query::events(&store, &context, args)
        }
        Command::Compare(args) => {
            let store = open_store()?;
            query::compare(&store, &context, args)
        }
        Command::Export(args) => {
            let store = open_store()?;
            query::export(&store, &context, args)
        }
        Command::Inspect(args) => {
            let store = open_store()?;
            query::inspect(&store, &context, args)
        }
        Command::Graph(args) => {
            let store = open_store()?;
            query::graph(&store, &context, args)
        }
        Command::Purge(args) => {
            let store = open_store()?;
            maintenance::purge(&store, &context, args)
        }
        Command::Prune(args) => {
            let mut store = open_store()?;
            maintenance::prune(&mut store, &context, args)
        }
    }
}

fn open_store() -> Result<Store, AppError> {
    Store::open_default().map_err(AppError::from)
}

pub(crate) fn resolve_selector(store: &Store, selector: &Selector) -> Result<RunRecord, AppError> {
    match (&selector.run, selector.last) {
        (Some(id), false) => store
            .require_run(&RunId::new(id.clone()))
            .map_err(AppError::from),
        (None, true) => store.latest_run().map_err(AppError::from)?.ok_or_else(|| {
            AppError::NotFound("no completed runs; run a command first".to_string())
        }),
        (Some(_), true) => Err(AppError::Usage(
            "--run and --last are mutually exclusive".to_string(),
        )),
        (None, false) => Err(AppError::Usage("specify --run <id> or --last".to_string())),
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn new_run_id() -> String {
    let now = now_ms();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&now.to_le_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    let digest = hasher.finalize().to_hex();
    format!("r-{now}-{}", &digest[..8])
}

pub(crate) fn parse_proc(value: &str) -> ProcId {
    ProcId::new(value.to_string())
}
