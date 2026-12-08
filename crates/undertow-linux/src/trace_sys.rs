//! Audited, minimal wrappers around Linux ptrace and process memory reads.
//!
//! Every `unsafe` block is local to this module and carries a SAFETY comment.

use std::io;
use std::mem::{self, MaybeUninit};
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::Once;
use std::sync::atomic::{AtomicI32, Ordering};

use libc::{c_uint, c_ulong, c_void, pid_t};

pub const PTRACE_GETEVENTMSG: c_uint = 0x4201;
pub const PTRACE_GET_SYSCALL_INFO: c_uint = 0x420e;
pub const PTRACE_GETREGS: c_uint = 12;
pub const PTRACE_O_TRACESYSGOOD: c_ulong = 0x1;
pub const PTRACE_O_TRACEFORK: c_ulong = 0x2;
pub const PTRACE_O_TRACEVFORK: c_ulong = 0x4;
pub const PTRACE_O_TRACECLONE: c_ulong = 0x8;
pub const PTRACE_O_TRACEEXEC: c_ulong = 0x10;
pub const PTRACE_O_TRACEEXIT: c_ulong = 0x40;
pub const PTRACE_O_EXITKILL: c_ulong = 0x0010_0000;

pub const PTRACE_EVENT_FORK: i32 = 1;
pub const PTRACE_EVENT_VFORK: i32 = 2;
pub const PTRACE_EVENT_CLONE: i32 = 3;
pub const PTRACE_EVENT_EXEC: i32 = 4;

pub const SYSCALL_INFO_NONE: u8 = 0;
pub const SYSCALL_INFO_ENTRY: u8 = 1;
pub const SYSCALL_INFO_EXIT: u8 = 2;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;

pub const SIGTRAP_SYSCALL: i32 = libc::SIGTRAP | 0x80;
pub const WALL: i32 = 0x4000_0000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallEntry {
    pub nr: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallExit {
    pub rval: i64,
    pub is_error: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallSeccomp {
    pub nr: u64,
    pub args: [u64; 6],
    pub ret_data: u32,
    pub _pad: [u8; 4],
}

#[repr(C)]
pub union SyscallInfoUnion {
    pub entry: SyscallEntry,
    pub exit: SyscallExit,
    pub seccomp: SyscallSeccomp,
    pub _pad: [u8; 64],
}

#[repr(C)]
pub struct PtraceSyscallInfo {
    pub op: u8,
    pub pad: [u8; 3],
    pub arch: u32,
    pub instruction_pointer: u64,
    pub stack_pointer: u64,
    pub union: SyscallInfoUnion,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Regs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

#[derive(Debug)]
pub enum WaitOutcome {
    Stopped { pid: pid_t, status: i32 },
    Exited { pid: pid_t, status: i32 },
    NoChildren,
    Interrupted,
}

static INTERRUPTED: AtomicI32 = AtomicI32::new(0);
static INSTALL_ONCE: Once = Once::new();

extern "C" fn on_signal(sig: libc::c_int) {
    INTERRUPTED.store(sig, Ordering::SeqCst);
}

/// Install interrupt handlers once for this process. The handler only stores to
/// an atomic; no allocation or logging happens in signal context.
pub fn install_signal_handlers() {
    INSTALL_ONCE.call_once(|| {
        let mut action: libc::sigaction = unsafe { mem::zeroed() };
        action.sa_sigaction = on_signal as *const () as usize;
        action.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
                libc::sigaction(sig, &action, ptr::null_mut());
            }
        }
    });
}

pub fn take_interrupted() -> Option<i32> {
    let signal = INTERRUPTED.swap(0, Ordering::SeqCst);
    if signal == 0 { None } else { Some(signal) }
}

pub fn clear_interrupted() {
    INTERRUPTED.store(0, Ordering::SeqCst);
}

fn check_ptrace(result: libc::c_long) -> io::Result<libc::c_long> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

pub fn set_options(pid: pid_t, options: c_ulong) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: ptrace control request with a plain bitmask, no pointers.
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            pid,
            ptr::null_mut::<c_void>(),
            options,
        )
    };
    check_ptrace(result).map(|_| ())
}

pub fn syscall(pid: pid_t, signal: i32) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: ptrace resume request; signal number is passed by value.
        libc::ptrace(
            libc::PTRACE_SYSCALL,
            pid,
            ptr::null_mut::<c_void>(),
            signal as c_ulong,
        )
    };
    check_ptrace(result).map(|_| ())
}

pub fn get_event_msg(pid: pid_t) -> io::Result<u64> {
    let mut message: c_ulong = 0;
    let result = unsafe {
        // SAFETY: kernel writes one c_ulong through the out-pointer.
        libc::ptrace(
            PTRACE_GETEVENTMSG,
            pid,
            ptr::null_mut::<c_void>(),
            &mut message as *mut c_ulong as *mut c_void,
        )
    };
    check_ptrace(result).map(|_| message as u64)
}

pub fn get_syscall_info(pid: pid_t) -> io::Result<PtraceSyscallInfo> {
    let mut info = MaybeUninit::<PtraceSyscallInfo>::zeroed();
    let size = mem::size_of::<PtraceSyscallInfo>();
    let result = unsafe {
        // SAFETY: per ptrace(2), `addr` is the buffer size and `data` is the
        // writable buffer. The kernel fills at most `size` bytes.
        libc::ptrace(
            PTRACE_GET_SYSCALL_INFO,
            pid,
            size as *mut c_void,
            info.as_mut_ptr() as *mut c_void,
        )
    };
    check_ptrace(result)?;
    // SAFETY: the kernel initialised the struct on success.
    Ok(unsafe { info.assume_init() })
}

pub fn get_regs(pid: pid_t) -> io::Result<Regs> {
    let mut regs = MaybeUninit::<Regs>::zeroed();
    let result = unsafe {
        // SAFETY: PTRACE_GETREGS fills a user_regs_struct-sized buffer.
        libc::ptrace(
            PTRACE_GETREGS,
            pid,
            ptr::null_mut::<c_void>(),
            regs.as_mut_ptr() as *mut c_void,
        )
    };
    check_ptrace(result)?;
    // SAFETY: the kernel initialised the registers on success.
    Ok(unsafe { regs.assume_init() })
}

pub fn wait_any() -> WaitOutcome {
    let mut status = 0;
    let pid = unsafe {
        // SAFETY: valid out-pointer; __WALL includes clone-created tasks.
        libc::waitpid(-1, &mut status, WALL)
    };
    if pid > 0 {
        return if libc::WIFSTOPPED(status) {
            WaitOutcome::Stopped { pid, status }
        } else {
            WaitOutcome::Exited { pid, status }
        };
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::EINTR) => WaitOutcome::Interrupted,
        _ => WaitOutcome::NoChildren,
    }
}

pub fn wait_specific(pid: pid_t) -> io::Result<i32> {
    let mut status = 0;
    loop {
        let result = unsafe {
            // SAFETY: valid out-pointer.
            libc::waitpid(pid, &mut status, WALL)
        };
        if result == pid {
            return Ok(status);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Read up to `buf.len()` bytes from tracee memory, with a PTRACE_PEEKDATA
/// fallback when `process_vm_readv` is unavailable or refused.
pub fn read_mem(pid: pid_t, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: buf.len(),
    };
    let n = unsafe {
        // SAFETY: both iovecs describe valid buffers for the given lengths.
        libc::process_vm_readv(pid, &local, 1, &remote, 1, 0)
    };
    if n >= 0 {
        return Ok(n as usize);
    }
    read_mem_peek(pid, addr, buf)
}

fn read_mem_peek(pid: pid_t, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut copied = 0;
    while copied < buf.len() {
        let current = addr + copied as u64;
        let word_addr = current & !7;
        let offset = (current - word_addr) as usize;
        let word = peek_word(pid, word_addr)?;
        let bytes = word.to_ne_bytes();
        let take = (8 - offset).min(buf.len() - copied);
        buf[copied..copied + take].copy_from_slice(&bytes[offset..offset + take]);
        copied += take;
    }
    Ok(copied)
}

pub fn peek_word(pid: pid_t, addr: u64) -> io::Result<u64> {
    let result = unsafe {
        // SAFETY: PEEKDATA writes one word through the return value.
        libc::ptrace(
            libc::PTRACE_PEEKDATA,
            pid,
            addr as *mut c_void,
            ptr::null_mut::<c_void>(),
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as u64)
    }
}

/// Read a NUL-terminated string of at most `cap` bytes. Returns the bytes and
/// whether the cap was reached without a terminator.
pub fn read_cstring(pid: pid_t, addr: u64, cap: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    while out.len() < cap {
        let want = (cap - out.len()).min(4096);
        let mut chunk = vec![0u8; want];
        let n = read_mem(pid, addr + out.len() as u64, &mut chunk)?;
        if n == 0 {
            return Ok((out, false));
        }
        if let Some(pos) = chunk[..n].iter().position(|byte| *byte == 0) {
            out.extend_from_slice(&chunk[..pos]);
            return Ok((out, false));
        }
        out.extend_from_slice(&chunk[..n]);
        if n < want {
            return Ok((out, false));
        }
    }
    Ok((out, true))
}

/// Read a fixed number of bytes, tolerating a short read (partial).
pub fn read_bytes(pid: pid_t, addr: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let n = read_mem(pid, addr, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// Count NUL-separated pointers in an argv array without reading the strings.
pub fn count_argv(pid: pid_t, addr: u64, max: usize) -> io::Result<usize> {
    let mut count = 0;
    while count < max {
        let bytes = read_bytes(pid, addr + (count as u64) * 8, 8)?;
        if bytes.len() < 8 {
            break;
        }
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes);
        if u64::from_ne_bytes(word) == 0 {
            break;
        }
        count += 1;
    }
    Ok(count)
}

pub fn send_signal(pid: pid_t, signal: i32) {
    unsafe {
        // SAFETY: plain signal delivery; errors are intentionally ignored.
        libc::kill(pid, signal);
    }
}

pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe {
            // SAFETY: valid buffer for the given length.
            libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len())
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        return Ok(n as usize);
    }
}
