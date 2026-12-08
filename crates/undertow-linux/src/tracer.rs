//! ptrace supervisor, decoder and normalizer for Linux x86_64.

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use libc::{c_char, c_void, pid_t};
use undertow_collector::{
    Cancellation, CollectError, EventSink, LaunchExit, LaunchSpec, RunOutcome, TraceEvent,
    TraceProcess,
};
use undertow_model::{
    Coverage, DupData, EventKind, ExecData, ExitData, FdData, FileOpenData, GapData, LifecycleData,
    NetData, PathData, ProcId, RenameData, SignalData, SyscallResult, UnsupportedAbiData,
    sanitize_display,
};

use crate::procfs;
use crate::redact::{RedactedPath, Redactor, resolve_path};
use crate::syscalls::{self, AT_FDCWD, Syscall};
use crate::trace_sys::{
    self, AUDIT_ARCH_I386, AUDIT_ARCH_X86_64, PTRACE_EVENT_CLONE, PTRACE_EVENT_EXEC,
    PTRACE_EVENT_FORK, PTRACE_EVENT_VFORK, PTRACE_O_EXITKILL, PTRACE_O_TRACECLONE,
    PTRACE_O_TRACEEXEC, PTRACE_O_TRACEEXIT, PTRACE_O_TRACEFORK, PTRACE_O_TRACESYSGOOD,
    PTRACE_O_TRACEVFORK, SIGTRAP_SYSCALL, SYSCALL_INFO_ENTRY, SYSCALL_INFO_EXIT, WaitOutcome,
};

const BASE_OPTIONS: libc::c_ulong = PTRACE_O_TRACESYSGOOD
    | PTRACE_O_TRACEFORK
    | PTRACE_O_TRACEVFORK
    | PTRACE_O_TRACECLONE
    | PTRACE_O_TRACEEXEC
    | PTRACE_O_TRACEEXIT;

const EXEC_ERROR_CHANNEL: i32 = 4;

struct Prepared {
    program: CString,
    /// Owns the argument buffers `argv_ptrs` points into; must outlive exec.
    #[allow(dead_code)]
    argv: Vec<CString>,
    argv_ptrs: Vec<*const c_char>,
    cwd: CString,
}

struct Task {
    proc_id: ProcId,
    tgid: i32,
    parent_id: Option<ProcId>,
    exec_generation: u32,
    exe_key: String,
    cwd: Option<PathBuf>,
    initial_stop: bool,
    pending: Option<Pending>,
    in_syscall: bool,
    unsupported_abi: bool,
}

struct Pending {
    start_ns: u64,
    decoded: Decoded,
}

enum Decoded {
    Exec {
        path: Option<ResolvedPath>,
        argv_count: usize,
        exe_key: String,
    },
    Open {
        path: ResolvedPath,
        dirfd: Option<i32>,
        flags: Vec<String>,
        mode: Option<u32>,
    },
    Close {
        fd: i32,
    },
    CloseRange {
        first: u32,
        last: u32,
    },
    Dup {
        old_fd: i32,
        requested_new: Option<i32>,
    },
    DirChange {
        path: ResolvedPath,
    },
    Path {
        kind: EventKind,
        path: ResolvedPath,
    },
    Rename {
        from: ResolvedPath,
        to: ResolvedPath,
        flags: u32,
    },
    Net {
        kind: EventKind,
        family: String,
        endpoint: String,
    },
}

#[derive(Clone)]
struct ResolvedPath {
    redacted: RedactedPath,
    absolute: Option<PathBuf>,
    raw: Option<String>,
    truncated: bool,
}

impl ResolvedPath {
    fn into_path_data(self) -> PathData {
        PathData {
            path: self.redacted.path,
            resolution: self.redacted.resolution,
            raw_relative: self.redacted.raw_relative,
            dirfd: None,
            truncated: self.truncated,
        }
    }
}

struct Tracer<'a> {
    sink: &'a mut dyn EventSink,
    redactor: Redactor,
    cancel: Cancellation,
    root_tid: pid_t,
    root_proc: ProcId,
    tasks: HashMap<pid_t, Task>,
    next_proc: u64,
    root_exit: Option<LaunchExit>,
    observed: u64,
    dropped: u64,
    gaps: u64,
    unsupported_abi: u64,
    dropped_process: bool,
    max_events: u64,
    max_stored_bytes: u64,
    stored_bytes: u64,
    pending_gap: u64,
    stop_reason: Option<String>,
    killed: bool,
    use_regs_fallback: bool,
    wait_for_descendants: bool,
    interrupt_forwarded: bool,
    watchdog_fired: Arc<AtomicBool>,
}

pub(crate) fn run(
    spec: LaunchSpec,
    sink: &mut dyn EventSink,
    cancel: Cancellation,
    salt: [u8; 32],
) -> Result<RunOutcome, CollectError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(CollectError::Unsupported(
            "the ptrace backend currently supports Linux x86_64 only".to_string(),
        ));
    }

    trace_sys::install_signal_handlers();
    trace_sys::clear_interrupted();

    let prepared = prepare(&spec)?;
    let mut pipe = [0i32; 2];
    let rc = unsafe {
        // SAFETY: fds points to a two-element array; O_CLOEXEC is a flag.
        libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC)
    };
    if rc != 0 {
        return Err(CollectError::Spawn(format!(
            "could not create exec error pipe: {}",
            std::io::Error::last_os_error()
        )));
    }

    let child = unsafe {
        // SAFETY: fork is called before any tracer threads are started for this
        // run. The child touches only preallocated buffers and async-signal-safe
        // libc calls.
        libc::fork()
    };
    if child < 0 {
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        return Err(CollectError::Spawn(format!(
            "fork failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    if child == 0 {
        child_entry(&prepared, pipe);
    }

    unsafe {
        libc::close(pipe[1]);
    }

    let initial = match trace_sys::wait_specific(child) {
        Ok(status) => status,
        Err(err) => {
            unsafe {
                libc::close(pipe[0]);
            }
            return Err(CollectError::Spawn(format!(
                "waiting for tracee failed: {err}"
            )));
        }
    };

    if !libc::WIFSTOPPED(initial) || trace_sys::take_interrupted().is_some() {
        let errno = read_exec_error(pipe[0]);
        unsafe {
            libc::close(pipe[0]);
        }
        let detail = match errno {
            Some(errno) => format!("exec failed: {}", syscalls::errno_name(errno)),
            None => "tracee exited before the initial stop".to_string(),
        };
        return Err(CollectError::Spawn(detail));
    }

    let mut options = BASE_OPTIONS | PTRACE_O_EXITKILL;
    if trace_sys::set_options(child, options).is_err() {
        options = BASE_OPTIONS;
        trace_sys::set_options(child, options)
            .map_err(|err| CollectError::Permission(format!("PTRACE_SETOPTIONS failed: {err}")))?;
    }

    let redactor = Redactor::new(spec.capture.profile, spec.workspace_root.clone(), salt);
    let root_proc = ProcId::new("p-1");
    let mut tracer = Tracer::new(
        sink,
        redactor,
        cancel,
        child,
        root_proc,
        &spec,
        Arc::new(AtomicBool::new(false)),
    );

    let mut watchdog = spec
        .capture
        .timeout
        .map(|timeout| Watchdog::arm(timeout, child, Arc::clone(&tracer.watchdog_fired)));

    if let Err(err) = tracer.resume(child, 0) {
        if let Some(watchdog) = watchdog.take() {
            watchdog.disarm();
        }
        return Err(err);
    }
    tracer.trace_loop();

    if let Some(watchdog) = watchdog.take() {
        watchdog.disarm();
    }

    let exec_error = read_exec_error(pipe[0]);
    unsafe {
        libc::close(pipe[0]);
    }

    tracer.flush_gap();

    if let Some(errno) = exec_error {
        return Err(CollectError::Spawn(format!(
            "exec failed: {}",
            syscalls::errno_name(errno)
        )));
    }

    let exit = tracer
        .root_exit
        .unwrap_or(LaunchExit::Signaled(libc::SIGKILL));
    let sink_failed = tracer.sink.failed();
    let complete = tracer.stop_reason.is_none()
        && tracer.dropped == 0
        && tracer.pending_gap == 0
        && tracer.unsupported_abi == 0
        && !tracer.dropped_process
        && !sink_failed;

    Ok(RunOutcome {
        exit,
        complete,
        observed_events: tracer.observed,
        dropped_events: tracer.dropped,
        gaps: tracer.gaps,
        unsupported_abi: tracer.unsupported_abi,
        stopped_reason: tracer.stop_reason.clone(),
    })
}

impl<'a> Tracer<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        sink: &'a mut dyn EventSink,
        redactor: Redactor,
        cancel: Cancellation,
        root_tid: pid_t,
        root_proc: ProcId,
        spec: &LaunchSpec,
        watchdog_fired: Arc<AtomicBool>,
    ) -> Self {
        let root_task = Task {
            proc_id: root_proc.clone(),
            tgid: procfs::tgid_of(root_tid).unwrap_or(root_tid),
            parent_id: None,
            exec_generation: 0,
            exe_key: procfs::exe_key(root_tid),
            cwd: procfs::cwd(root_tid).or_else(|| Some(spec.cwd.clone())),
            initial_stop: false,
            pending: None,
            in_syscall: false,
            unsupported_abi: false,
        };
        let mut tracer = Self {
            sink,
            redactor,
            cancel,
            root_tid,
            root_proc: root_proc.clone(),
            tasks: HashMap::new(),
            next_proc: 2,
            root_exit: None,
            observed: 0,
            dropped: 0,
            gaps: 0,
            unsupported_abi: 0,
            dropped_process: false,
            max_events: spec.capture.max_events,
            max_stored_bytes: spec.capture.max_stored_bytes,
            stored_bytes: 0,
            pending_gap: 0,
            stop_reason: None,
            killed: false,
            use_regs_fallback: false,
            wait_for_descendants: spec.capture.wait_for_descendants,
            interrupt_forwarded: false,
            watchdog_fired,
        };
        tracer.register(root_tid, &root_task);
        tracer.tasks.insert(root_tid, root_task);
        tracer
    }

    fn register(&mut self, tid: pid_t, task: &Task) {
        let process = TraceProcess {
            proc_id: task.proc_id.clone(),
            parent_id: task.parent_id.clone(),
            tgid: task.tgid,
            tid,
            exec_generation: task.exec_generation,
            exe_key: task.exe_key.clone(),
        };
        if !self.sink.register_process(process) {
            self.dropped_process = true;
        }
    }

    fn trace_loop(&mut self) {
        loop {
            if self.watchdog_fired.load(Ordering::SeqCst) && self.stop_reason.is_none() {
                self.fatal("timeout");
            }
            if self.cancel.is_cancelled() && self.stop_reason.is_none() {
                self.on_interrupt(libc::SIGINT);
            }
            match trace_sys::wait_any() {
                WaitOutcome::NoChildren => break,
                WaitOutcome::Interrupted => {
                    if let Some(signal) = trace_sys::take_interrupted() {
                        self.on_interrupt(signal);
                    }
                }
                WaitOutcome::Stopped { pid, status } => self.on_stop(pid, status),
                WaitOutcome::Exited { pid, status } => self.on_exit(pid, status),
            }
            if self.tasks.is_empty() {
                break;
            }
        }
    }

    fn on_interrupt(&mut self, signal: i32) {
        if self.stop_reason.is_none() {
            self.stop_reason = Some("interrupted".to_string());
        }
        if !self.interrupt_forwarded {
            self.interrupt_forwarded = true;
            for &tid in self.tasks.keys() {
                trace_sys::send_signal(tid, signal);
            }
        } else if self.stop_reason.as_deref() == Some("interrupted") {
            // A second interrupt is an explicit request to force cleanup.
            self.fatal("interrupted twice");
        }
    }

    fn on_stop(&mut self, pid: pid_t, status: i32) {
        let signal = libc::WSTOPSIG(status);
        let event = status >> 16;

        if !self.tasks.contains_key(&pid) {
            let tgid = procfs::tgid_of(pid).unwrap_or(pid);
            if tgid > 0 {
                let cwd = self.inherited_cwd(pid);
                let task = self.create_task(pid, tgid, None, cwd);
                self.tasks.insert(pid, task);
            }
        }

        if signal == SIGTRAP_SYSCALL {
            self.on_syscall_stop(pid);
            return;
        }
        if signal == libc::SIGTRAP && event != 0 {
            self.on_ptrace_event(pid, event);
            return;
        }

        if matches!(
            signal,
            libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
        ) {
            let initial = self
                .tasks
                .get(&pid)
                .map(|task| task.initial_stop)
                .unwrap_or(true);
            if initial {
                if let Some(task) = self.tasks.get_mut(&pid) {
                    task.initial_stop = false;
                }
                self.resume_quiet(pid, 0);
                return;
            }
            // Job-control stops are recorded but suppressed: leaving a tracee
            // in a group stop would stall the whole supervised tree.
            self.emit_signal(pid, signal, false);
            self.resume_quiet(pid, 0);
            return;
        }

        self.emit_signal(pid, signal, true);
        self.resume_quiet(pid, signal);
    }

    fn on_ptrace_event(&mut self, pid: pid_t, event: i32) {
        match event {
            PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE => {
                let kind = match event {
                    PTRACE_EVENT_FORK => EventKind::ProcessFork,
                    PTRACE_EVENT_VFORK => EventKind::ProcessVfork,
                    _ => EventKind::ProcessClone,
                };
                if let Ok(message) = trace_sys::get_event_msg(pid) {
                    let child = message as i32;
                    let parent_proc = self.tasks.get(&pid).map(|task| task.proc_id.clone());
                    let parent_cwd = self.tasks.get(&pid).and_then(|task| task.cwd.clone());
                    if !self.tasks.contains_key(&child) {
                        let child_tgid = procfs::tgid_of(child).unwrap_or(child);
                        let task = self.create_task(
                            child,
                            child_tgid,
                            parent_proc.clone(),
                            parent_cwd.clone(),
                        );
                        self.tasks.insert(child, task);
                    } else if let Some(parent_proc) = parent_proc {
                        // The child's initial stop can be reported before the
                        // parent's fork event. Repair the parent link instead of
                        // leaving the child as a false root.
                        let update = self.tasks.get(&child).and_then(|task| {
                            task.parent_id.is_none().then(|| {
                                (
                                    task.proc_id.clone(),
                                    task.tgid,
                                    task.exec_generation,
                                    task.exe_key.clone(),
                                )
                            })
                        });
                        if let Some((proc_id, tgid, generation, exe_key)) = update {
                            if let Some(task) = self.tasks.get_mut(&child) {
                                task.parent_id = Some(parent_proc.clone());
                            }
                            let process = TraceProcess {
                                proc_id,
                                parent_id: Some(parent_proc.clone()),
                                tgid,
                                tid: child,
                                exec_generation: generation,
                                exe_key,
                            };
                            if !self.sink.register_process(process) {
                                self.dropped_process = true;
                            }
                        }
                    }
                    if let Some(cwd) = parent_cwd
                        && let Some(task) = self.tasks.get_mut(&child)
                        && task.cwd.is_none()
                    {
                        task.cwd = Some(cwd);
                    }
                    let payload = self.tasks.get(&pid).map(|task| task.proc_id.clone()).zip(
                        self.tasks
                            .get(&child)
                            .map(|task| (task.proc_id.clone(), task.tgid)),
                    );
                    if let Some((parent_proc, (child_proc, child_tgid))) = payload {
                        let data = LifecycleData {
                            child: child_proc,
                            child_tgid,
                            child_tid: child,
                        };
                        self.emit_event(
                            &parent_proc,
                            kind,
                            SyscallResult::ok(),
                            &data,
                            Coverage::Observed,
                            now_ns(),
                            None,
                        );
                    }
                }
                self.resume_quiet(pid, 0);
            }
            PTRACE_EVENT_EXEC => {
                self.on_exec(pid);
                self.resume_quiet(pid, 0);
            }
            _ => {
                self.resume_quiet(pid, 0);
            }
        }
    }

    fn on_exec(&mut self, pid: pid_t) {
        let former = trace_sys::get_event_msg(pid)
            .map(|value| value as i32)
            .unwrap_or(pid);
        let mut task = if let Some(task) = self.tasks.remove(&former) {
            task
        } else if let Some(task) = self.tasks.remove(&pid) {
            task
        } else {
            self.create_task(pid, procfs::tgid_of(pid).unwrap_or(pid), None, None)
        };

        let tgid = task.tgid;
        self.tasks
            .retain(|tid, other| *tid == pid || other.tgid != tgid);

        task.exec_generation += 1;
        task.exe_key = procfs::exe_key(pid);
        // Keep the inherited directory when the /proc read races the exec;
        // losing it would hash every subsequent relative path.
        if let Some(cwd) = procfs::cwd(pid) {
            task.cwd = Some(cwd);
        }
        task.initial_stop = false;
        task.in_syscall = false;
        task.unsupported_abi = false;
        let pending = task.pending.take();

        let (pending_path, argv_count) = match pending {
            Some(Pending {
                decoded:
                    Decoded::Exec {
                        path,
                        argv_count,
                        exe_key,
                    },
                ..
            }) => {
                if task.exe_key == "<unknown>" || task.exe_key.is_empty() {
                    task.exe_key = exe_key;
                }
                (path, argv_count)
            }
            _ => (None, 0),
        };

        let proc_id = task.proc_id.clone();
        self.register(pid, &task);
        self.tasks.insert(pid, task);
        let exe_key = self
            .tasks
            .get(&pid)
            .map(|task| task.exe_key.clone())
            .unwrap_or_else(|| "<unknown>".to_string());

        let path = procfs::exe_path(pid)
            .map(|path| self.redactor.redact(Some(&path), None, false))
            .or_else(|| pending_path.map(|path| path.redacted))
            .unwrap_or_else(|| self.redactor.redact(None, None, false));

        let data = ExecData {
            exe_key,
            path: path.path,
            resolution: path.resolution,
            argv_count,
            truncated: path.truncated,
        };
        self.emit_event(
            &proc_id,
            EventKind::ProcessExec,
            SyscallResult::ok(),
            &data,
            Coverage::Observed,
            now_ns(),
            None,
        );
    }

    fn on_exit(&mut self, pid: pid_t, status: i32) {
        let task = self.tasks.remove(&pid);
        let Some(task) = task else {
            if pid == self.root_tid && self.root_exit.is_none() {
                self.root_exit = Some(exit_from_status(status));
            }
            return;
        };

        let (code, signal, exit) = if libc::WIFEXITED(status) {
            let code = libc::WEXITSTATUS(status);
            (code, None, LaunchExit::Exited(code))
        } else if libc::WIFSIGNALED(status) {
            let signal = libc::WTERMSIG(status);
            (128 + signal, Some(signal), LaunchExit::Signaled(signal))
        } else {
            (125, None, LaunchExit::Exited(125))
        };

        if pid == self.root_tid {
            self.root_exit = Some(exit);
        }

        let descendants = self.tasks.len() as u32;
        let data = ExitData {
            code,
            signal,
            group: pid == task.tgid,
            descendants_running: Some(descendants),
        };
        self.emit_event(
            &task.proc_id,
            EventKind::ProcessExit,
            SyscallResult {
                ok: signal.is_none() && code == 0,
                errno: None,
            },
            &data,
            Coverage::Observed,
            now_ns(),
            None,
        );

        if pid == self.root_tid && !self.wait_for_descendants && !self.tasks.is_empty() {
            self.fatal("descendants still running after root exit");
        }
    }

    fn on_syscall_stop(&mut self, pid: pid_t) {
        if !self.tasks.contains_key(&pid) {
            self.resume_quiet(pid, 0);
            return;
        }

        if self.use_regs_fallback {
            self.on_syscall_regs(pid);
            self.resume_quiet(pid, 0);
            return;
        }

        match trace_sys::get_syscall_info(pid) {
            Ok(info) => {
                if info.arch != AUDIT_ARCH_X86_64 {
                    self.note_unsupported_abi(pid, info.arch);
                } else {
                    match info.op {
                        SYSCALL_INFO_ENTRY => {
                            // SAFETY: op says the entry variant is active.
                            let entry = unsafe { info.union.entry };
                            self.on_syscall_entry(pid, entry.nr, &entry.args);
                        }
                        SYSCALL_INFO_EXIT => {
                            // SAFETY: op says the exit variant is active.
                            let exit = unsafe { info.union.exit };
                            self.on_syscall_exit(pid, exit.rval, exit.is_error != 0);
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => {
                if err.raw_os_error() == Some(libc::EINVAL) {
                    self.use_regs_fallback = true;
                    self.on_syscall_regs(pid);
                }
            }
        }
        self.resume_quiet(pid, 0);
    }

    fn on_syscall_regs(&mut self, pid: pid_t) {
        let Ok(regs) = trace_sys::get_regs(pid) else {
            self.resume_quiet(pid, 0);
            return;
        };
        let in_syscall = self
            .tasks
            .get(&pid)
            .map(|task| task.in_syscall)
            .unwrap_or(false);
        if !in_syscall {
            let args = [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9];
            if let Some(task) = self.tasks.get_mut(&pid) {
                task.in_syscall = true;
            }
            self.on_syscall_entry(pid, regs.orig_rax, &args);
        } else {
            if let Some(task) = self.tasks.get_mut(&pid) {
                task.in_syscall = false;
            }
            let rval = regs.rax as i64;
            let is_error = (-4095..0).contains(&rval);
            self.on_syscall_exit(pid, rval, is_error);
        }
    }

    fn on_syscall_entry(&mut self, pid: pid_t, nr: u64, args: &[u64; 6]) {
        let Some(syscall) = Syscall::from_nr(nr) else {
            return;
        };
        if syscall.is_entry_only() {
            // The process.exit event is emitted from the real wait status in
            // `on_exit`, so signal deaths and exit codes are never guessed.
            return;
        }

        let Some(cwd) = self.tasks.get(&pid).map(|task| task.cwd.clone()) else {
            return;
        };
        // A task first seen in a race may not have had its /proc metadata read.
        // At syscall entry the tracee is stopped, so a live read is exact.
        let cwd = match cwd {
            Some(cwd) => Some(cwd),
            None => {
                let cwd = procfs::cwd(pid);
                if let Some(cwd) = &cwd
                    && let Some(task) = self.tasks.get_mut(&pid)
                {
                    task.cwd = Some(cwd.clone());
                }
                cwd
            }
        };
        let redactor = &self.redactor;
        let start_ns = now_ns();
        let decoded = decode_entry(redactor, pid, cwd.as_deref(), syscall, args);
        if let Some(task) = self.tasks.get_mut(&pid) {
            task.pending = Some(Pending { start_ns, decoded });
        }
    }

    fn on_syscall_exit(&mut self, pid: pid_t, rval: i64, is_error: bool) {
        let pending = self
            .tasks
            .get_mut(&pid)
            .and_then(|task| task.pending.take());
        let Some(pending) = pending else {
            return;
        };

        let result = if is_error {
            SyscallResult::errno(syscalls::errno_name((-rval) as i32))
        } else {
            SyscallResult::ok()
        };
        let fd = (rval >= 0).then_some(rval as i32);
        let mono_ns = now_ns();
        let duration = mono_ns.saturating_sub(pending.start_ns);
        let proc_id = self
            .tasks
            .get(&pid)
            .map(|task| task.proc_id.clone())
            .unwrap_or_else(|| self.root_proc.clone());

        match pending.decoded {
            Decoded::Exec {
                path,
                argv_count,
                exe_key,
            } => {
                let path = path
                    .map(|path| path.redacted)
                    .unwrap_or_else(|| self.redactor.redact(None, None, false));
                let data = ExecData {
                    exe_key,
                    path: path.path,
                    resolution: path.resolution,
                    argv_count,
                    truncated: path.truncated,
                };
                self.emit_event(
                    &proc_id,
                    EventKind::ProcessExec,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::Open {
                path,
                dirfd,
                flags,
                mode,
            } => {
                let data = FileOpenData {
                    path: path.redacted.path,
                    resolution: path.redacted.resolution,
                    raw_relative: path.redacted.raw_relative,
                    dirfd,
                    flags,
                    mode,
                    fd,
                    truncated: path.truncated,
                };
                self.emit_event(
                    &proc_id,
                    EventKind::FileOpen,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::Close { fd } => {
                let data = FdData {
                    fd,
                    close_range: None,
                };
                self.emit_event(
                    &proc_id,
                    EventKind::FileClose,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::CloseRange { first, last } => {
                let data = FdData {
                    fd: -1,
                    close_range: Some([first, last]),
                };
                self.emit_event(
                    &proc_id,
                    EventKind::FileClose,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::Dup {
                old_fd,
                requested_new,
            } => {
                let data = DupData {
                    old_fd,
                    new_fd: fd.or(requested_new).unwrap_or(-1),
                };
                self.emit_event(
                    &proc_id,
                    EventKind::FileDup,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::DirChange { path } => {
                if result.ok
                    && let Some(absolute) = &path.absolute
                    && let Some(task) = self.tasks.get_mut(&pid)
                {
                    task.cwd = Some(absolute.clone());
                }
                let data = path.into_path_data();
                self.emit_event(
                    &proc_id,
                    EventKind::DirChange,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::Path { kind, path } => {
                let data = path.into_path_data();
                self.emit_event(
                    &proc_id,
                    kind,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::Rename { from, to, flags } => {
                let data = RenameData {
                    from: from.into_path_data(),
                    to: to.into_path_data(),
                    flags,
                };
                self.emit_event(
                    &proc_id,
                    EventKind::FileRename,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
            Decoded::Net {
                kind,
                family,
                endpoint,
            } => {
                let pending_connect = result.errno.as_deref() == Some("EINPROGRESS");
                let data = NetData {
                    family,
                    endpoint,
                    pending: pending_connect.then_some(true),
                };
                self.emit_event(
                    &proc_id,
                    kind,
                    result,
                    &data,
                    Coverage::Observed,
                    mono_ns,
                    Some(duration),
                );
            }
        }
    }

    fn note_unsupported_abi(&mut self, pid: pid_t, arch: u32) {
        let proc_id = match self.tasks.get_mut(&pid) {
            Some(task) => {
                if task.unsupported_abi {
                    return;
                }
                task.unsupported_abi = true;
                task.proc_id.clone()
            }
            None => return,
        };
        self.unsupported_abi += 1;
        let abi = match arch {
            AUDIT_ARCH_I386 => "i386".to_string(),
            other => format!("0x{other:08x}"),
        };
        let data = UnsupportedAbiData {
            abi,
            syscall: None,
            args_available: false,
        };
        self.emit_event(
            &proc_id,
            EventKind::UnsupportedAbi,
            SyscallResult::ok(),
            &data,
            Coverage::Unknown,
            now_ns(),
            None,
        );
    }

    fn emit_signal(&mut self, pid: pid_t, signal: i32, delivered: bool) {
        let Some(proc_id) = self.tasks.get(&pid).map(|task| task.proc_id.clone()) else {
            return;
        };
        let data = SignalData { signal, delivered };
        self.emit_event(
            &proc_id,
            EventKind::Signal,
            SyscallResult::ok(),
            &data,
            Coverage::Observed,
            now_ns(),
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_event<T: serde::Serialize>(
        &mut self,
        proc_id: &ProcId,
        kind: EventKind,
        result: SyscallResult,
        data: &T,
        coverage: Coverage,
        mono_ns: u64,
        duration_ns: Option<u64>,
    ) {
        self.flush_gap();
        if self.observed >= self.max_events || self.stored_bytes >= self.max_stored_bytes {
            self.fatal("event or storage cap reached");
            return;
        }
        let Ok(value) = serde_json::to_value(data) else {
            return;
        };
        let size = serde_json::to_vec(&value)
            .map(|bytes| bytes.len())
            .unwrap_or(0) as u64;
        let event = TraceEvent {
            mono_ns,
            process_id: proc_id.clone(),
            kind,
            result,
            data: value,
            coverage,
            duration_ns,
        };
        if self.sink.emit(event) {
            self.observed += 1;
            self.stored_bytes = self.stored_bytes.saturating_add(size).saturating_add(128);
            if self.sink.failed() {
                self.fatal("storage writer failed");
            }
        } else {
            self.dropped += 1;
            self.pending_gap += 1;
        }
    }

    fn flush_gap(&mut self) {
        if self.pending_gap == 0 {
            return;
        }
        let proc_id = self.root_proc.clone();
        let dropped = self.pending_gap;
        let data = GapData {
            dropped,
            dropped_unknown: false,
            reason: "bounded queue or storage sink overflow".to_string(),
        };
        if let Ok(value) = serde_json::to_value(&data) {
            let event = TraceEvent {
                mono_ns: now_ns(),
                process_id: proc_id,
                kind: EventKind::Gap,
                result: SyscallResult::ok(),
                data: value,
                coverage: Coverage::Unknown,
                duration_ns: None,
            };
            if self.sink.emit(event) {
                self.pending_gap = 0;
                self.gaps += 1;
                self.observed += 1;
            }
        }
    }

    fn fatal(&mut self, reason: &str) {
        if self.stop_reason.is_none() {
            self.stop_reason = Some(reason.to_string());
        }
        if !self.killed {
            self.killed = true;
            for &tid in self.tasks.keys() {
                trace_sys::send_signal(tid, libc::SIGKILL);
            }
        }
    }

    fn resume(&mut self, pid: pid_t, signal: i32) -> Result<(), CollectError> {
        trace_sys::syscall(pid, signal).map_err(|err| {
            if err.raw_os_error() == Some(libc::ESRCH) {
                self.tasks.remove(&pid);
                CollectError::Internal("tracee disappeared".to_string())
            } else {
                CollectError::Internal(format!("PTRACE_SYSCALL failed: {err}"))
            }
        })
    }

    fn resume_quiet(&mut self, pid: pid_t, signal: i32) {
        if let Err(err) = trace_sys::syscall(pid, signal) {
            if err.raw_os_error() == Some(libc::ESRCH) {
                self.tasks.remove(&pid);
            } else {
                self.fatal(&format!("could not resume tracee: {err}"));
            }
        }
    }

    /// A freshly forked task shares its parent's directory. The /proc read can
    /// race the child's setup, so prefer the already-tracked parent value.
    fn inherited_cwd(&self, tid: pid_t) -> Option<PathBuf> {
        let ppid = procfs::ppid_of(tid)?;
        self.tasks
            .iter()
            .find(|(task_tid, task)| **task_tid == ppid || task.tgid == ppid)
            .and_then(|(_, task)| task.cwd.clone())
    }

    fn create_task(
        &mut self,
        tid: pid_t,
        tgid: i32,
        parent_id: Option<ProcId>,
        cwd: Option<PathBuf>,
    ) -> Task {
        let proc_id = ProcId::new(format!("p-{}", self.next_proc));
        self.next_proc += 1;
        let task = Task {
            proc_id,
            tgid,
            parent_id,
            exec_generation: 0,
            exe_key: procfs::exe_key(tid),
            cwd: cwd.or_else(|| procfs::cwd(tid)),
            initial_stop: true,
            pending: None,
            in_syscall: false,
            unsupported_abi: false,
        };
        self.register(tid, &task);
        task
    }
}

fn child_entry(prepared: &Prepared, pipe: [i32; 2]) -> ! {
    unsafe {
        // SAFETY: all pointers refer to buffers allocated before fork. Only
        // async-signal-safe libc calls are used.
        libc::close(pipe[0]);
        if libc::chdir(prepared.cwd.as_ptr()) != 0 {
            fail_child(pipe[1]);
        }
        if libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            std::ptr::null_mut::<c_void>(),
            std::ptr::null_mut::<c_void>(),
        ) == -1
        {
            fail_child(pipe[1]);
        }
        libc::raise(libc::SIGSTOP);
        libc::execv(prepared.program.as_ptr(), prepared.argv_ptrs.as_ptr());
        fail_child(pipe[1]);
    }
}

unsafe fn fail_child(fd: i32) -> ! {
    unsafe {
        // SAFETY: called in the post-fork child; errno and write are safe here.
        let errno = *libc::__errno_location();
        libc::write(
            fd,
            &errno as *const i32 as *const c_void,
            std::mem::size_of::<i32>(),
        );
        libc::_exit(127);
    }
}

fn prepare(spec: &LaunchSpec) -> Result<Prepared, CollectError> {
    let arg0 = spec
        .argv
        .first()
        .ok_or_else(|| CollectError::Spawn("no command supplied".to_string()))?;
    let program = resolve_program(arg0, &spec.cwd)?;
    let program_c = CString::new(program.as_os_str().as_bytes())
        .map_err(|_| CollectError::Spawn("command contains a NUL byte".to_string()))?;
    let mut argv = Vec::with_capacity(spec.argv.len() + 1);
    for arg in &spec.argv {
        argv.push(
            CString::new(arg.as_bytes())
                .map_err(|_| CollectError::Spawn("argument contains a NUL byte".to_string()))?,
        );
    }
    let mut argv_ptrs = argv.iter().map(|arg| arg.as_ptr()).collect::<Vec<_>>();
    argv_ptrs.push(std::ptr::null());
    let cwd = CString::new(spec.cwd.as_os_str().as_bytes())
        .map_err(|_| CollectError::Spawn("working directory contains a NUL byte".to_string()))?;
    Ok(Prepared {
        program: program_c,
        argv,
        argv_ptrs,
        cwd,
    })
}

fn resolve_program(arg0: &OsStr, cwd: &Path) -> Result<PathBuf, CollectError> {
    let path = Path::new(arg0);
    if path.is_absolute() || has_separator(arg0) {
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        return Ok(resolved);
    }
    let search = std::env::var_os("PATH")
        .unwrap_or_else(|| std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin"));
    for dir in std::env::split_paths(&search) {
        let candidate = dir.join(arg0);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(CollectError::Spawn(format!(
        "command not found: {}",
        sanitize_display(&arg0.to_string_lossy())
    )))
}

fn has_separator(value: &OsStr) -> bool {
    value.as_bytes().contains(&b'/')
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn decode_entry(
    redactor: &Redactor,
    tid: pid_t,
    cwd: Option<&Path>,
    syscall: Syscall,
    args: &[u64; 6],
) -> Decoded {
    match syscall {
        Syscall::Execve => {
            let path = resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]);
            let argv_count = trace_sys::count_argv(tid, args[1], 4096).unwrap_or(0);
            let exe_key = path
                .raw
                .as_deref()
                .and_then(basename)
                .unwrap_or_else(|| "<unknown>".to_string());
            Decoded::Exec {
                path: Some(path),
                argv_count,
                exe_key,
            }
        }
        Syscall::Execveat => {
            let dirfd = args[0] as i64 as i32;
            let path = resolve_path_arg(redactor, tid, cwd, dirfd, args[1]);
            let argv_count = trace_sys::count_argv(tid, args[2], 4096).unwrap_or(0);
            let exe_key = path
                .raw
                .as_deref()
                .and_then(basename)
                .unwrap_or_else(|| "<unknown>".to_string());
            Decoded::Exec {
                path: Some(path),
                argv_count,
                exe_key,
            }
        }
        Syscall::Open => {
            let path = resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]);
            let flags = args[1] as u32 as u64;
            let mode = args[2] as u32;
            Decoded::Open {
                path,
                dirfd: None,
                flags: syscalls::open_flags(flags),
                mode: (flags & (syscalls::O_CREAT | syscalls::O_TMPFILE) != 0).then_some(mode),
            }
        }
        Syscall::Openat => {
            let dirfd = args[0] as i64 as i32;
            let path = resolve_path_arg(redactor, tid, cwd, dirfd, args[1]);
            let flags = args[2] as u32 as u64;
            let mode = args[3] as u32;
            Decoded::Open {
                path,
                dirfd: (dirfd != AT_FDCWD).then_some(dirfd),
                flags: syscalls::open_flags(flags),
                mode: (flags & (syscalls::O_CREAT | syscalls::O_TMPFILE) != 0).then_some(mode),
            }
        }
        Syscall::Openat2 => {
            let dirfd = args[0] as i64 as i32;
            let path = resolve_path_arg(redactor, tid, cwd, dirfd, args[1]);
            let mut flags = 0u64;
            let mut mode = 0u32;
            if let Ok(how) = trace_sys::read_bytes(tid, args[2], 24) {
                if how.len() >= 8 {
                    flags = u64::from_ne_bytes(how[..8].try_into().unwrap_or_default());
                }
                if how.len() >= 16 {
                    mode = u32::from_ne_bytes(how[8..12].try_into().unwrap_or_default());
                }
            }
            Decoded::Open {
                path,
                dirfd: (dirfd != AT_FDCWD).then_some(dirfd),
                flags: syscalls::open_flags(flags),
                mode: (flags & (syscalls::O_CREAT | syscalls::O_TMPFILE) != 0).then_some(mode),
            }
        }
        Syscall::Close => Decoded::Close {
            fd: args[0] as i64 as i32,
        },
        Syscall::CloseRange => Decoded::CloseRange {
            first: args[0] as u32,
            last: args[1] as u32,
        },
        Syscall::Dup => Decoded::Dup {
            old_fd: args[0] as i64 as i32,
            requested_new: None,
        },
        Syscall::Dup2 | Syscall::Dup3 => Decoded::Dup {
            old_fd: args[0] as i64 as i32,
            requested_new: Some(args[1] as i64 as i32),
        },
        Syscall::Chdir => Decoded::DirChange {
            path: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
        },
        Syscall::Fchdir => {
            let fd = args[0] as i64 as i32;
            let absolute = procfs::fd_dir_path(tid, fd);
            let redacted = redactor.redact(absolute.as_deref(), None, false);
            Decoded::DirChange {
                path: ResolvedPath {
                    redacted,
                    absolute,
                    raw: None,
                    truncated: false,
                },
            }
        }
        Syscall::Stat | Syscall::Lstat => Decoded::Path {
            kind: EventKind::FileStat,
            path: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
        },
        Syscall::Newfstatat | Syscall::Statx => {
            let dirfd = args[0] as i64 as i32;
            Decoded::Path {
                kind: EventKind::FileStat,
                path: resolve_path_arg(redactor, tid, cwd, dirfd, args[1]),
            }
        }
        Syscall::Access => Decoded::Path {
            kind: EventKind::FileStat,
            path: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
        },
        Syscall::Faccessat | Syscall::Faccessat2 => {
            let dirfd = args[0] as i64 as i32;
            Decoded::Path {
                kind: EventKind::FileStat,
                path: resolve_path_arg(redactor, tid, cwd, dirfd, args[1]),
            }
        }
        Syscall::Rename => Decoded::Rename {
            from: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
            to: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[1]),
            flags: 0,
        },
        Syscall::Renameat | Syscall::Renameat2 => {
            let old_dirfd = args[0] as i64 as i32;
            let new_dirfd = args[2] as i64 as i32;
            Decoded::Rename {
                from: resolve_path_arg(redactor, tid, cwd, old_dirfd, args[1]),
                to: resolve_path_arg(redactor, tid, cwd, new_dirfd, args[3]),
                flags: if matches!(syscall, Syscall::Renameat2) {
                    args[4] as u32
                } else {
                    0
                },
            }
        }
        Syscall::Unlink => Decoded::Path {
            kind: EventKind::FileUnlink,
            path: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
        },
        Syscall::Unlinkat => {
            let dirfd = args[0] as i64 as i32;
            Decoded::Path {
                kind: EventKind::FileUnlink,
                path: resolve_path_arg(redactor, tid, cwd, dirfd, args[1]),
            }
        }
        Syscall::Mkdir => Decoded::Path {
            kind: EventKind::DirCreate,
            path: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
        },
        Syscall::Mkdirat => {
            let dirfd = args[0] as i64 as i32;
            Decoded::Path {
                kind: EventKind::DirCreate,
                path: resolve_path_arg(redactor, tid, cwd, dirfd, args[1]),
            }
        }
        Syscall::Rmdir => Decoded::Path {
            kind: EventKind::DirRemove,
            path: resolve_path_arg(redactor, tid, cwd, AT_FDCWD, args[0]),
        },
        Syscall::Connect => decode_net(redactor, tid, EventKind::NetConnect, args[1], args[2]),
        Syscall::Bind => decode_net(redactor, tid, EventKind::NetBind, args[1], args[2]),
        Syscall::Exit | Syscall::ExitGroup => unreachable!("entry-only syscall"),
    }
}

fn decode_net(
    redactor: &Redactor,
    tid: pid_t,
    kind: EventKind,
    address: u64,
    length: u64,
) -> Decoded {
    let length = (length as usize).min(128);
    if address == 0 || length < 2 {
        return Decoded::Net {
            kind,
            family: "unknown".to_string(),
            endpoint: "<redacted>".to_string(),
        };
    }
    let bytes = trace_sys::read_bytes(tid, address, length).unwrap_or_default();
    if bytes.len() < 2 {
        return Decoded::Net {
            kind,
            family: "unknown".to_string(),
            endpoint: "<redacted>".to_string(),
        };
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    let family = match family as i32 {
        libc::AF_UNIX => "unix",
        libc::AF_INET => "inet",
        libc::AF_INET6 => "inet6",
        libc::AF_NETLINK => "netlink",
        libc::AF_PACKET => "packet",
        other => {
            return Decoded::Net {
                kind,
                family: format!("af_{other}"),
                endpoint: "<redacted>".to_string(),
            };
        }
    };
    Decoded::Net {
        kind,
        family: family.to_string(),
        endpoint: redactor.endpoint(&bytes),
    }
}

fn resolve_path_arg(
    redactor: &Redactor,
    tid: pid_t,
    cwd: Option<&Path>,
    dirfd: i32,
    address: u64,
) -> ResolvedPath {
    if address == 0 {
        return unknown_path(redactor, false);
    }
    match trace_sys::read_cstring(tid, address, undertow_model::MAX_FIELD_BYTES) {
        Ok((bytes, truncated)) => {
            let raw = String::from_utf8_lossy(&bytes).into_owned();
            let absolute = if raw.is_empty() && dirfd != AT_FDCWD {
                procfs::fd_dir_path(tid, dirfd)
            } else {
                resolve_path(cwd, dirfd, &raw, tid)
            };
            let redacted = redactor.redact(absolute.as_deref(), Some(&raw), truncated);
            ResolvedPath {
                redacted,
                absolute,
                raw: Some(raw),
                truncated,
            }
        }
        Err(_) => unknown_path(redactor, false),
    }
}

fn unknown_path(redactor: &Redactor, truncated: bool) -> ResolvedPath {
    ResolvedPath {
        redacted: redactor.redact(None, None, truncated),
        absolute: None,
        raw: None,
        truncated,
    }
}

fn basename(raw: &str) -> Option<String> {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.rsplit('/').next()?;
    Some(sanitize_display(name))
}

fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        // SAFETY: valid out-pointer for clock_gettime.
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}

fn exit_from_status(status: i32) -> LaunchExit {
    if libc::WIFEXITED(status) {
        LaunchExit::Exited(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        LaunchExit::Signaled(libc::WTERMSIG(status))
    } else {
        LaunchExit::Exited(125)
    }
}

fn read_exec_error(fd: i32) -> Option<i32> {
    let mut bytes = [0u8; EXEC_ERROR_CHANNEL as usize];
    match trace_sys::read_fd(fd, &mut bytes) {
        Ok(4) => Some(i32::from_ne_bytes(bytes)),
        _ => None,
    }
}

struct Watchdog {
    stop: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn arm(timeout: Duration, root: pid_t, fired: Arc<AtomicBool>) -> Self {
        let stop = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let shared = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*shared;
            let guard = match lock.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            let (guard, _) = match cvar.wait_timeout(guard, timeout) {
                Ok(value) => value,
                Err(_) => return,
            };
            if *guard {
                return;
            }
            drop(guard);
            fired.store(true, Ordering::SeqCst);
            trace_sys::send_signal(root, libc::SIGTERM);
            let guard = match lock.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            let (guard, _) = match cvar.wait_timeout(guard, Duration::from_secs(2)) {
                Ok(value) => value,
                Err(_) => return,
            };
            if *guard {
                return;
            }
            drop(guard);
            trace_sys::send_signal(root, libc::SIGKILL);
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    fn disarm(mut self) {
        {
            let (lock, cvar) = &*self.stop;
            if let Ok(mut flag) = lock.lock() {
                *flag = true;
                cvar.notify_all();
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
