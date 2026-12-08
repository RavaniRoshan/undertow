use std::io::Read;
use std::path::{Component, Path, PathBuf};

use undertow_model::{CaptureProfile, PathResolution, sanitize_display};

use crate::syscalls::AT_FDCWD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedPath {
    pub path: String,
    pub resolution: PathResolution,
    pub raw_relative: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct Redactor {
    profile: CaptureProfile,
    workspace_root: PathBuf,
    salt: [u8; 32],
}

impl Redactor {
    pub fn new(profile: CaptureProfile, workspace_root: PathBuf, salt: [u8; 32]) -> Self {
        let workspace_root = normalize_lexically(&workspace_root);
        Self {
            profile,
            workspace_root,
            salt,
        }
    }

    pub fn redact(
        &self,
        absolute: Option<&Path>,
        raw_relative: Option<&str>,
        truncated: bool,
    ) -> RedactedPath {
        if std::env::var_os("UNDERTOW_DEBUG_PATHS").is_some() {
            eprintln!(
                "undertow: debug path: absolute={absolute:?} raw={raw_relative:?} workspace={:?} profile={:?}",
                self.workspace_root, self.profile
            );
        }
        if let Some(path) = absolute {
            let normalized = normalize_lexically(path);
            let (rendered, resolution) = self.render_absolute(&normalized);
            return RedactedPath {
                path: rendered,
                resolution,
                raw_relative: None,
                truncated,
            };
        }
        let raw = raw_relative.map(sanitize_display);
        let (rendered, resolution) = match raw.as_deref() {
            Some(value) if value.starts_with('/') => {
                self.render_absolute(&normalize_lexically(Path::new(value)))
            }
            Some(value) => (
                self.hash_bytes(value.as_bytes(), "rel:"),
                PathResolution::Hashed,
            ),
            None => ("<unknown>".to_string(), PathResolution::Unknown),
        };
        RedactedPath {
            path: rendered,
            resolution,
            raw_relative: raw,
            truncated,
        }
    }

    pub fn endpoint(&self, address: &[u8]) -> String {
        format!("redacted:{}", self.hash_hex(address))
    }

    fn render_absolute(&self, path: &Path) -> (String, PathResolution) {
        match self.profile {
            CaptureProfile::Raw => (
                sanitize_display(&path.to_string_lossy()),
                PathResolution::Absolute,
            ),
            CaptureProfile::Hash => (
                self.hash_bytes(path.as_os_str().to_string_lossy().as_bytes(), "h:"),
                PathResolution::Hashed,
            ),
            CaptureProfile::Workspace => {
                if let Ok(relative) = path.strip_prefix(&self.workspace_root) {
                    let rendered = relative.to_string_lossy();
                    if rendered.is_empty() {
                        (".".to_string(), PathResolution::WorkspaceRelative)
                    } else {
                        (
                            sanitize_display(&rendered),
                            PathResolution::WorkspaceRelative,
                        )
                    }
                } else {
                    (
                        self.hash_bytes(path.as_os_str().to_string_lossy().as_bytes(), "ext:"),
                        PathResolution::Hashed,
                    )
                }
            }
        }
    }

    fn hash_bytes(&self, bytes: &[u8], prefix: &str) -> String {
        format!("{prefix}{}", self.hash_hex(bytes))
    }

    fn hash_hex(&self, bytes: &[u8]) -> String {
        let mut hasher = blake3::Hasher::new_keyed(&self.salt);
        hasher.update(bytes);
        hasher.finalize().to_hex()[..16].to_string()
    }
}

/// Generate a per-run salt from the kernel CSPRNG, with a time/PID fallback.
pub fn generate_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom")
        && file.read_exact(&mut salt).is_ok()
    {
        return salt;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&now.to_ne_bytes());
    hasher.update(&pid.to_ne_bytes());
    let digest = hasher.finalize();
    salt.copy_from_slice(digest.as_bytes());
    salt
}

/// Resolve `path` against `dir` without touching the filesystem. `..` is
/// resolved lexically; symlinks and mount namespaces can still differ, which is
/// why the result is never presented as a proven canonical path.
pub fn resolve_path(dir: Option<&Path>, dirfd: i32, raw: &str, path_tid: i32) -> Option<PathBuf> {
    let raw_path = Path::new(raw);
    let base = if raw_path.is_absolute() {
        None
    } else if dirfd == AT_FDCWD {
        dir.map(Path::to_path_buf)
    } else {
        crate::procfs::fd_dir_path(path_tid, dirfd)
    };
    match base {
        Some(base) => Some(normalize_lexically(&base.join(raw_path))),
        None if raw_path.is_absolute() => Some(normalize_lexically(raw_path)),
        None => None,
    }
}

pub fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}
