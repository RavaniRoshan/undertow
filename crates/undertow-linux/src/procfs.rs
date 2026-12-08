//! Read-only helpers for /proc metadata. These never inspect environment
//! values, argv contents or I/O buffers.

use std::fs;
use std::path::{Path, PathBuf};

pub fn kernel_release() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|value| value.trim().to_string())
}

pub fn is_wsl() -> bool {
    std::env::var_os("WSL_DISTRO_NAME").is_some()
        || kernel_release()
            .map(|release| release.to_ascii_lowercase().contains("microsoft"))
            .unwrap_or(false)
}

pub fn tgid_of(tid: i32) -> Option<i32> {
    let status = fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

pub fn exe_path(tid: i32) -> Option<PathBuf> {
    let path = fs::read_link(format!("/proc/{tid}/exe")).ok()?;
    Some(strip_deleted(&path))
}

pub fn exe_key(tid: i32) -> String {
    if let Some(path) = exe_path(tid)
        && let Some(name) = path.file_name()
    {
        return name.to_string_lossy().into_owned();
    }
    fs::read_to_string(format!("/proc/{tid}/comm"))
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "<unknown>".to_string())
}

pub fn cwd(tid: i32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{tid}/cwd")).ok()
}

pub fn ppid_of(tid: i32) -> Option<i32> {
    let status = fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Resolve an open file descriptor to a directory path, if it is a directory.
pub fn fd_dir_path(tid: i32, fd: i32) -> Option<PathBuf> {
    if fd < 0 {
        return None;
    }
    let path = fs::read_link(format!("/proc/{tid}/fd/{fd}")).ok()?;
    let path = strip_deleted(&path);
    if path.is_absolute() { Some(path) } else { None }
}

fn strip_deleted(path: &Path) -> PathBuf {
    let display = path.to_string_lossy();
    if let Some(stripped) = display.strip_suffix(" (deleted)") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

pub fn state_dir() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("UNDERTOW_STATE_DIR") {
        return Some(PathBuf::from(value));
    }
    if let Some(value) = std::env::var_os("XDG_STATE_HOME") {
        return Some(PathBuf::from(value).join("undertow"));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state/undertow"))
}

/// Filesystem space left for the state directory, when reportable.
pub fn available_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        // SAFETY: cpath is a valid NUL-terminated path and statvfs is writable.
        libc::statvfs(cpath.as_ptr(), &mut stat)
    };
    if rc != 0 {
        return None;
    }
    Some(stat.f_bavail as u64 * stat.f_frsize as u64)
}
