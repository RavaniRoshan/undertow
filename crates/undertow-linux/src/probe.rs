//! Runtime capability probe. Every capability is measured on this host.

use std::io;

use libc::{c_void, pid_t};
use undertow_collector::{Capabilities, CollectError};

use crate::procfs;
use crate::syscalls;
use crate::trace_sys::{self, PTRACE_O_EXITKILL, PTRACE_O_TRACESYSGOOD, SYSCALL_INFO_NONE};

const PROBE_BASE_OPTIONS: libc::c_ulong = PTRACE_O_TRACESYSGOOD;

pub(crate) fn probe() -> Result<Capabilities, CollectError> {
    let mut capabilities = Capabilities {
        backend: "ptrace".to_string(),
        platform: "linux".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        supported: cfg!(target_arch = "x86_64"),
        kernel_release: procfs::kernel_release(),
        wsl: procfs::is_wsl(),
        ptrace_allowed: false,
        ptrace_errno: None,
        syscall_info: false,
        exitkill: false,
        notes: Vec::new(),
    };

    if !cfg!(target_arch = "x86_64") {
        capabilities.notes.push(
            "the P0 ptrace backend implements the x86_64 ABI only; other architectures are \
             reported unsupported rather than decoded heuristically"
                .to_string(),
        );
        return Ok(capabilities);
    }

    if capabilities.wsl {
        capabilities
            .notes
            .push("WSL2 detected; ptrace behaviour was probed, not assumed".to_string());
    }

    match ptrace_scope() {
        Some(0) => capabilities
            .notes
            .push("yama ptrace_scope=0 (classic permissive mode)".to_string()),
        Some(1) => capabilities.notes.push(
            "yama ptrace_scope=1; launched children remain traceable without root".to_string(),
        ),
        Some(value) => capabilities.notes.push(format!(
            "yama ptrace_scope={value}; child tracing may be restricted"
        )),
        None => {}
    }

    let mut pipe = [0i32; 2];
    let rc = unsafe {
        // SAFETY: pipe points at a two-element array; O_CLOEXEC is a flag.
        libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK)
    };
    if rc != 0 {
        capabilities.notes.push(format!(
            "could not create probe pipe: {}",
            io::Error::last_os_error()
        ));
        return Ok(capabilities);
    }

    let child = unsafe {
        // SAFETY: the probe child only uses pre-opened fds and async-signal-safe
        // libc calls; no allocation happens after fork.
        libc::fork()
    };
    if child < 0 {
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        capabilities
            .notes
            .push(format!("fork failed: {}", io::Error::last_os_error()));
        return Ok(capabilities);
    }
    if child == 0 {
        probe_child(pipe);
    }

    unsafe {
        libc::close(pipe[1]);
    }

    let status = match trace_sys::wait_specific(child) {
        Ok(status) => status,
        Err(err) => {
            unsafe {
                libc::close(pipe[0]);
            }
            capabilities.ptrace_errno = Some(err.to_string());
            return Ok(capabilities);
        }
    };

    if !libc::WIFSTOPPED(status) {
        let errno = read_errno(pipe[0]);
        unsafe {
            libc::close(pipe[0]);
        }
        capabilities.ptrace_errno = errno.map(syscalls::errno_name);
        capabilities.notes.push(
            "the probe child exited before the initial ptrace stop; tracing is unavailable"
                .to_string(),
        );
        return Ok(capabilities);
    }

    capabilities.ptrace_allowed = true;
    let mut options = PROBE_BASE_OPTIONS | PTRACE_O_EXITKILL;
    if trace_sys::set_options(child, options).is_ok() {
        capabilities.exitkill = true;
    } else {
        options = PROBE_BASE_OPTIONS;
        if let Err(err) = trace_sys::set_options(child, options) {
            capabilities.ptrace_errno = Some(err.to_string());
            capabilities
                .notes
                .push("PTRACE_SETOPTIONS was refused; syscall tracing is unavailable".to_string());
            trace_sys::send_signal(child, libc::SIGKILL);
            reap(child);
            unsafe {
                libc::close(pipe[0]);
            }
            return Ok(capabilities);
        }
    }

    unsafe {
        libc::close(pipe[0]);
    }

    if let Err(err) = trace_sys::syscall(child, 0) {
        capabilities.ptrace_errno = Some(err.to_string());
        trace_sys::send_signal(child, libc::SIGKILL);
        reap(child);
        return Ok(capabilities);
    }

    let mut stops = 0;
    loop {
        let status = match trace_sys::wait_specific(child) {
            Ok(status) => status,
            Err(err) => {
                capabilities.ptrace_errno = Some(err.to_string());
                break;
            }
        };
        if !libc::WIFSTOPPED(status) {
            break;
        }
        stops += 1;
        if stops == 1 {
            match trace_sys::get_syscall_info(child) {
                Ok(info) => {
                    capabilities.syscall_info = info.op != SYSCALL_INFO_NONE;
                }
                Err(err) => {
                    capabilities.ptrace_errno = Some(err.to_string());
                    capabilities.notes.push(
                        "PTRACE_GET_SYSCALL_INFO is unavailable; the collector falls back to \
                         PTRACE_GETREGS entry/exit pairing"
                            .to_string(),
                    );
                }
            }
        }
        if stops > 64 {
            trace_sys::send_signal(child, libc::SIGKILL);
            break;
        }
        if trace_sys::syscall(child, 0).is_err() {
            break;
        }
    }
    reap(child);

    if capabilities.syscall_info {
        capabilities.notes.push(
            "PTRACE_GET_SYSCALL_INFO reports entry/exit directly; no heuristic toggling"
                .to_string(),
        );
    }

    Ok(capabilities)
}

fn probe_child(pipe: [i32; 2]) -> ! {
    unsafe {
        // SAFETY: async-signal-safe setup only; no allocation after fork.
        libc::close(pipe[0]);
        if libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            std::ptr::null_mut::<c_void>(),
            std::ptr::null_mut::<c_void>(),
        ) == -1
        {
            let errno = *libc::__errno_location();
            libc::write(
                pipe[1],
                &errno as *const i32 as *const c_void,
                std::mem::size_of::<i32>(),
            );
            libc::_exit(126);
        }
        libc::raise(libc::SIGSTOP);
        libc::_exit(0);
    }
}

fn read_errno(fd: i32) -> Option<i32> {
    let mut bytes = [0u8; 4];
    match trace_sys::read_fd(fd, &mut bytes) {
        Ok(4) => Some(i32::from_ne_bytes(bytes)),
        _ => None,
    }
}

fn reap(pid: pid_t) {
    let _ = trace_sys::wait_specific(pid);
}

fn ptrace_scope() -> Option<u8> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|value| value.trim().parse().ok())
}
