//! x86_64 syscall numbers and flag rendering for the selected P0 set.
//!
//! A syscall absent from this table is ignored, never decoded with guessed
//! registers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syscall {
    Execve,
    Execveat,
    Open,
    Openat,
    Openat2,
    Close,
    CloseRange,
    Dup,
    Dup2,
    Dup3,
    Chdir,
    Fchdir,
    Stat,
    Lstat,
    Newfstatat,
    Statx,
    Access,
    Faccessat,
    Faccessat2,
    Rename,
    Renameat,
    Renameat2,
    Unlink,
    Unlinkat,
    Mkdir,
    Mkdirat,
    Rmdir,
    Connect,
    Bind,
    Exit,
    ExitGroup,
}

impl Syscall {
    pub fn from_nr(nr: u64) -> Option<Self> {
        Some(match nr {
            59 => Self::Execve,
            322 => Self::Execveat,
            2 => Self::Open,
            257 => Self::Openat,
            437 => Self::Openat2,
            3 => Self::Close,
            436 => Self::CloseRange,
            32 => Self::Dup,
            33 => Self::Dup2,
            292 => Self::Dup3,
            80 => Self::Chdir,
            81 => Self::Fchdir,
            4 => Self::Stat,
            6 => Self::Lstat,
            262 => Self::Newfstatat,
            332 => Self::Statx,
            21 => Self::Access,
            269 => Self::Faccessat,
            439 => Self::Faccessat2,
            82 => Self::Rename,
            264 => Self::Renameat,
            316 => Self::Renameat2,
            87 => Self::Unlink,
            263 => Self::Unlinkat,
            83 => Self::Mkdir,
            258 => Self::Mkdirat,
            84 => Self::Rmdir,
            42 => Self::Connect,
            49 => Self::Bind,
            60 => Self::Exit,
            231 => Self::ExitGroup,
            _ => return None,
        })
    }

    /// True when the syscall has no exit stop (process termination).
    pub fn is_entry_only(self) -> bool {
        matches!(self, Self::Exit | Self::ExitGroup)
    }
}

pub const AT_FDCWD: i32 = -100;

pub const O_ACCMODE: u64 = 0o3;
pub const O_WRONLY: u64 = 0o1;
pub const O_RDWR: u64 = 0o2;
pub const O_CREAT: u64 = 0o100;
pub const O_EXCL: u64 = 0o200;
pub const O_NOCTTY: u64 = 0o400;
pub const O_TRUNC: u64 = 0o1000;
pub const O_APPEND: u64 = 0o2000;
pub const O_NONBLOCK: u64 = 0o4000;
pub const O_DSYNC: u64 = 0o10000;
pub const O_DIRECT: u64 = 0o40000;
pub const O_LARGEFILE: u64 = 0o100000;
pub const O_DIRECTORY: u64 = 0o200000;
pub const O_NOFOLLOW: u64 = 0o400000;
pub const O_NOATIME: u64 = 0o1000000;
pub const O_CLOEXEC: u64 = 0o2000000;
pub const O_SYNC: u64 = 0o4010000;
pub const O_PATH: u64 = 0o10000000;
pub const O_TMPFILE: u64 = 0o20000000;

pub fn open_flags(flags: u64) -> Vec<String> {
    let mut out = Vec::new();
    match flags & O_ACCMODE {
        O_WRONLY => out.push("WRONLY".to_string()),
        O_RDWR => out.push("RDWR".to_string()),
        _ => out.push("RDONLY".to_string()),
    }
    let known = [
        (O_CREAT, "CREAT"),
        (O_EXCL, "EXCL"),
        (O_NOCTTY, "NOCTTY"),
        (O_TRUNC, "TRUNC"),
        (O_APPEND, "APPEND"),
        (O_NONBLOCK, "NONBLOCK"),
        (O_DIRECT, "DIRECT"),
        (O_LARGEFILE, "LARGEFILE"),
        (O_DIRECTORY, "DIRECTORY"),
        (O_NOFOLLOW, "NOFOLLOW"),
        (O_NOATIME, "NOATIME"),
        (O_CLOEXEC, "CLOEXEC"),
        (O_PATH, "PATH"),
        (O_TMPFILE, "TMPFILE"),
    ];
    for (bit, name) in known {
        if flags & bit == bit {
            out.push(name.to_string());
        }
    }
    if flags & O_SYNC == O_SYNC {
        out.push("SYNC".to_string());
    } else if flags & O_DSYNC == O_DSYNC {
        out.push("DSYNC".to_string());
    }
    out
}

/// Map a Linux errno to a stable name for reports.
pub fn errno_name(errno: i32) -> String {
    let name = match errno {
        libc::ENOENT => "ENOENT",
        libc::EACCES => "EACCES",
        libc::EPERM => "EPERM",
        libc::EEXIST => "EEXIST",
        libc::ENOTDIR => "ENOTDIR",
        libc::EISDIR => "EISDIR",
        libc::EBADF => "EBADF",
        libc::EINVAL => "EINVAL",
        libc::ENOSPC => "ENOSPC",
        libc::ELOOP => "ELOOP",
        libc::ENAMETOOLONG => "ENAMETOOLONG",
        libc::ENOTEMPTY => "ENOTEMPTY",
        libc::EROFS => "EROFS",
        libc::ETIMEDOUT => "ETIMEDOUT",
        libc::ECONNREFUSED => "ECONNREFUSED",
        libc::ENETUNREACH => "ENETUNREACH",
        libc::EADDRINUSE => "EADDRINUSE",
        libc::EINTR => "EINTR",
        libc::ENOSYS => "ENOSYS",
        libc::EINPROGRESS => "EINPROGRESS",
        libc::EAGAIN => "EAGAIN",
        libc::ENOMEM => "ENOMEM",
        libc::EFAULT => "EFAULT",
        libc::EIO => "EIO",
        libc::ENODEV => "ENODEV",
        libc::ENXIO => "ENXIO",
        libc::EMFILE => "EMFILE",
        libc::ENFILE => "ENFILE",
        libc::ESPIPE => "ESPIPE",
        libc::EPIPE => "EPIPE",
        libc::ERANGE => "ERANGE",
        libc::EOVERFLOW => "EOVERFLOW",
        libc::EXDEV => "EXDEV",
        libc::EFBIG => "EFBIG",
        libc::EDQUOT => "EDQUOT",
        libc::EHOSTUNREACH => "EHOSTUNREACH",
        libc::ECONNRESET => "ECONNRESET",
        libc::ECONNABORTED => "ECONNABORTED",
        libc::EAFNOSUPPORT => "EAFNOSUPPORT",
        _ => return format!("ERRNO_{errno}"),
    };
    name.to_string()
}
