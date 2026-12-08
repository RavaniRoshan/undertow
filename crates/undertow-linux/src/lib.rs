//! Linux x86_64 ptrace collector backend.
//!
//! The backend traces only a command the operator launched. It does not attach
//! to arbitrary PIDs and does not monitor the kernel.

mod probe;
mod procfs;
mod redact;
mod syscalls;
mod trace_sys;
mod tracer;

use undertow_collector::{
    Cancellation, Capabilities, CollectError, Collector, EventSink, LaunchSpec, RunOutcome,
};

pub use redact::generate_salt;

/// ptrace-backed collector. `salt` is per-run and used only for redaction
/// digests; it is never persisted.
pub struct LinuxCollector {
    salt: [u8; 32],
}

impl LinuxCollector {
    pub fn new(salt: [u8; 32]) -> Self {
        Self { salt }
    }
}

impl Collector for LinuxCollector {
    fn probe() -> Result<Capabilities, CollectError> {
        probe::probe()
    }

    fn run(
        &mut self,
        spec: LaunchSpec,
        sink: &mut dyn EventSink,
        cancel: Cancellation,
    ) -> Result<RunOutcome, CollectError> {
        tracer::run(spec, sink, cancel, self.salt)
    }
}

/// Exposed for the CLI's storage bootstrap, capability checks and tests.
pub mod host {
    pub use crate::procfs::{available_bytes, is_wsl, kernel_release, state_dir};
}

#[cfg(test)]
mod tests {
    use super::redact::{Redactor, normalize_lexically, resolve_path};
    use super::syscalls::{errno_name, open_flags};
    use std::path::Path;
    use undertow_model::{CaptureProfile, PathResolution};

    #[test]
    fn open_flags_are_named_not_numbers() {
        let flags = open_flags(0o100 | 0o200 | 0o2000);
        assert!(flags.contains(&"CREAT".to_string()));
        assert!(flags.contains(&"EXCL".to_string()));
        assert!(flags.contains(&"APPEND".to_string()));
        assert!(flags.contains(&"RDONLY".to_string()));
    }

    #[test]
    fn workspace_paths_are_relative_and_outside_paths_hashed() {
        let redactor = Redactor::new(CaptureProfile::Workspace, "/work/project".into(), [7u8; 32]);
        let inside = redactor.redact(Some(Path::new("/work/project/src/main.rs")), None, false);
        assert_eq!(inside.resolution, PathResolution::WorkspaceRelative);
        assert_eq!(inside.path, "src/main.rs");

        let outside = redactor.redact(Some(Path::new("/etc/passwd")), None, false);
        assert_eq!(outside.resolution, PathResolution::Hashed);
        assert!(outside.path.starts_with("ext:"));
        assert!(!outside.path.contains("passwd"));
    }

    #[test]
    fn lexical_resolution_never_touches_the_filesystem() {
        assert_eq!(
            normalize_lexically(Path::new("/work/./project/../project/src")),
            Path::new("/work/project/src")
        );
        assert_eq!(
            resolve_path(
                Some(Path::new("/work/project")),
                -100,
                "src/../Cargo.toml",
                0
            ),
            Some(Path::new("/work/project/Cargo.toml").to_path_buf())
        );
    }

    #[test]
    fn errno_names_are_stable() {
        assert_eq!(errno_name(libc::ENOENT), "ENOENT");
        assert_eq!(errno_name(libc::EACCES), "EACCES");
        assert!(errno_name(9999).starts_with("ERRNO_"));
    }
}
