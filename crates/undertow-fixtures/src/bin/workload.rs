//! Generate a controlled number of file opens for tracing benchmarks.
//!
//! Usage: `workload [--events N] [--dir PATH]`

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut events = 10_000u64;
    let mut dir = PathBuf::from(".undertow-workload");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--events" | "-n" => {
                let Some(value) = args.next() else {
                    eprintln!("workload: --events needs a value");
                    return ExitCode::from(2);
                };
                match value.parse() {
                    Ok(parsed) => events = parsed,
                    Err(err) => {
                        eprintln!("workload: invalid event count: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--dir" | "-d" => {
                let Some(value) = args.next() else {
                    eprintln!("workload: --dir needs a value");
                    return ExitCode::from(2);
                };
                dir = PathBuf::from(value);
            }
            "--help" | "-h" => {
                eprintln!("usage: workload [--events N] [--dir PATH]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("workload: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }
    match undertow_fixtures::workload(&dir, events) {
        Ok((ok, failed)) => {
            eprintln!("workload: {events} attempts, {ok} ok, {failed} ENOENT");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("workload: {err}");
            ExitCode::from(1)
        }
    }
}
