use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use rusqlite::Connection;
use undertow_model::{Event, ProcId, RunId, SCHEMA_VERSION, TraceEvent, TraceProcess};

use crate::{Result, StoreError, open_connection};

const BATCH_EVENTS: usize = 512;
const BATCH_TIMEOUT: Duration = Duration::from_millis(100);

enum Message {
    Event(TraceEvent),
    Process(TraceProcess),
}

/// Non-blocking handle used by the collector-facing sink.
pub struct EventSender {
    tx: SyncSender<Message>,
    failed: Arc<AtomicBool>,
}

impl EventSender {
    pub fn send_event(&self, event: TraceEvent) -> bool {
        match self.tx.try_send(Message::Event(event)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => false,
            Err(TrySendError::Disconnected(_)) => {
                self.failed.store(true, Ordering::SeqCst);
                false
            }
        }
    }

    pub fn send_process(&self, process: TraceProcess) -> bool {
        match self.tx.try_send(Message::Process(process)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => false,
            Err(TrySendError::Disconnected(_)) => {
                self.failed.store(true, Ordering::SeqCst);
                false
            }
        }
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }
}

pub struct Writer {
    handle: Option<JoinHandle<Result<u64>>>,
    failed: Arc<AtomicBool>,
}

impl Writer {
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    /// Drain the queue and join. Returns the number of persisted events.
    pub fn finish(mut self) -> Result<u64> {
        let handle = self
            .handle
            .take()
            .ok_or_else(|| StoreError::Writer("writer already joined".into()))?;
        handle
            .join()
            .map_err(|_| StoreError::Writer("writer thread panicked".into()))?
    }
}

pub(crate) fn start(path: &Path, run_id: RunId, capacity: usize) -> Result<(EventSender, Writer)> {
    let (tx, rx) = sync_channel(capacity);
    let failed = Arc::new(AtomicBool::new(false));
    let writer_failed = Arc::clone(&failed);
    let path = path.to_path_buf();
    let handle = std::thread::Builder::new()
        .name("undertow-writer".into())
        .spawn(move || writer_loop(path, run_id, rx, writer_failed))
        .map_err(|err| StoreError::Writer(format!("could not start writer: {err}")))?;
    Ok((
        EventSender {
            tx,
            failed: Arc::clone(&failed),
        },
        Writer {
            handle: Some(handle),
            failed,
        },
    ))
}

fn writer_loop(
    path: PathBuf,
    run_id: RunId,
    rx: Receiver<Message>,
    failed: Arc<AtomicBool>,
) -> Result<u64> {
    let mut conn = open_connection(&path)?;
    let mut next_seq = 1u64;
    let mut events: Vec<Event> = Vec::with_capacity(BATCH_EVENTS);
    let mut processes: Vec<TraceProcess> = Vec::new();
    let mut persisted = 0u64;

    let outcome = loop {
        match rx.recv_timeout(BATCH_TIMEOUT) {
            Ok(Message::Event(trace)) => {
                events.push(Event {
                    schema_version: SCHEMA_VERSION,
                    run_id: run_id.clone(),
                    seq: next_seq,
                    mono_ns: trace.mono_ns,
                    process_id: trace.process_id,
                    kind: trace.kind,
                    result: trace.result,
                    data: trace.data,
                    coverage: trace.coverage,
                    duration_ns: trace.duration_ns,
                });
                next_seq += 1;
                if events.len() >= BATCH_EVENTS {
                    if let Err(err) = flush(&mut conn, &run_id, &events, &processes) {
                        break Err(err);
                    }
                    persisted += events.len() as u64;
                    events.clear();
                    processes.clear();
                }
            }
            Ok(Message::Process(process)) => processes.push(process),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !events.is_empty() || !processes.is_empty() {
                    if let Err(err) = flush(&mut conn, &run_id, &events, &processes) {
                        break Err(err);
                    }
                    persisted += events.len() as u64;
                    events.clear();
                    processes.clear();
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if let Err(err) = flush(&mut conn, &run_id, &events, &processes) {
                    break Err(err);
                }
                persisted += events.len() as u64;
                break Ok(persisted);
            }
        }
    };

    if outcome.is_err() {
        failed.store(true, Ordering::SeqCst);
    }
    outcome
}

fn flush(
    conn: &mut Connection,
    run_id: &RunId,
    events: &[Event],
    processes: &[TraceProcess],
) -> Result<()> {
    if events.is_empty() && processes.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    {
        let mut event_stmt = tx.prepare_cached(
            "INSERT INTO events(run_id, seq, schema_version, mono_ns, proc_id, kind, ok, errno, \
             data_json, coverage, duration_ns) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        for event in events {
            event_stmt.execute(rusqlite::params![
                run_id.as_str(),
                event.seq as i64,
                event.schema_version as i64,
                event.mono_ns as i64,
                event.process_id.as_str(),
                event.kind.as_str(),
                event.result.ok,
                event.result.errno,
                serde_json::to_string(&event.data).unwrap_or_else(|_| "null".to_string()),
                event.coverage.as_str(),
                event.duration_ns.map(|value| value as i64),
            ])?;
        }
    }
    {
        let mut process_stmt = tx.prepare_cached(
            "INSERT INTO processes(run_id, proc_id, parent_id, tgid, tid, exec_generation, exe_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(run_id, proc_id, exec_generation) DO UPDATE SET \
             parent_id=excluded.parent_id, tgid=excluded.tgid, tid=excluded.tid, exe_key=excluded.exe_key",
        )?;
        for process in processes {
            process_stmt.execute(rusqlite::params![
                run_id.as_str(),
                process.proc_id.as_str(),
                process.parent_id.as_ref().map(ProcId::as_str),
                process.tgid,
                process.tid,
                process.exec_generation as i64,
                process.exe_key,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}
