//! Test child: creates a thread, and that non-leader thread execs `/bin/sh`.
//!
//! This exercises the tracer's non-leader-exec handling. The main thread stays
//! alive briefly so the traced tree has a live leader while the exec happens.
//! OS-level `unsafe` here is part of the test harness, not the tracer core.

use std::ffi::CString;
use std::process::ExitCode;

extern "C" fn exec_from_thread(_arg: *mut libc::c_void) -> *mut libc::c_void {
    let program = CString::new("/bin/sh").expect("no NUL");
    let arg0 = CString::new("sh").expect("no NUL");
    let arg1 = CString::new("-c").expect("no NUL");
    let arg2 = CString::new("echo thread-exec; exit 3").expect("no NUL");
    let argv = [
        arg0.as_ptr(),
        arg1.as_ptr(),
        arg2.as_ptr(),
        std::ptr::null(),
    ];
    unsafe {
        // SAFETY: program and argv are valid C strings that outlive the call;
        // execv only returns on failure.
        libc::execv(program.as_ptr(), argv.as_ptr());
    }
    std::ptr::null_mut()
}

fn main() -> ExitCode {
    let mut thread: libc::pthread_t = 0;
    let rc = unsafe {
        // SAFETY: valid out-pointer and a valid C function pointer; no
        // argument is read by the thread function.
        libc::pthread_create(
            &mut thread,
            std::ptr::null(),
            exec_from_thread,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        eprintln!("thread-exec: pthread_create failed: {rc}");
        return ExitCode::from(1);
    }
    std::thread::sleep(std::time::Duration::from_millis(400));
    eprintln!("thread-exec: leader exiting");
    ExitCode::SUCCESS
}
