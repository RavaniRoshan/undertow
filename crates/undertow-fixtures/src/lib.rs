//! Reproducible fixture workloads used by the demo and the benchmark script.
//!
//! The workload is deliberately boring: it performs a known number of file
//! opens and closes so that event volume can be controlled without network or
//! build-system noise.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

/// Create `present.txt` and remove `missing-config.toml` inside `dir`, so the
/// workload always has one success and one guaranteed ENOENT per iteration.
pub fn prepare(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut file = File::create(dir.join("present.txt"))?;
    file.write_all(b"dependency ok\n")?;
    match fs::remove_file(dir.join("missing-config.toml")) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Run `events` open attempts, alternating between the present file and the
/// missing one. Returns the number of successful and failed opens.
pub fn workload(dir: &Path, events: u64) -> io::Result<(u64, u64)> {
    prepare(dir)?;
    let present = dir.join("present.txt");
    let missing = dir.join("missing-config.toml");
    let mut ok = 0;
    let mut failed = 0;
    for index in 0..events {
        let path = if index % 2 == 0 { &present } else { &missing };
        match File::open(path) {
            Ok(file) => {
                ok += 1;
                drop(file);
            }
            Err(_) => failed += 1,
        }
    }
    Ok((ok, failed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let (ok, failed) = workload(dir.path(), 10).unwrap();
        assert_eq!(ok, 5);
        assert_eq!(failed, 5);
    }
}
