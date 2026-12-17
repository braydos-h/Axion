//! Small shared helpers for IDs, timestamps and safe file writes.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Random, URL-safe hex identifier. Uses the OS RNG; falls back to a
/// time/pid mix only if /dev/urandom cannot be read.
pub fn random_hex(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    let ok = File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut data))
        .is_ok();
    if !ok {
        let seed = now_ms() ^ (std::process::id() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut state = seed;
        for byte in &mut data {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
    }
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Atomically replace a file with owner-only permissions. The temporary file
/// is created in the same directory so rename is atomic. Symlinks at the
/// destination are rejected.
pub fn atomic_write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write through a symlink",
            ));
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = temp_path(parent, path);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn temp_path(parent: &Path, target: &Path) -> PathBuf {
    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("axion");
    parent.join(format!(
        ".{stem}.tmp-{}-{}",
        std::process::id(),
        random_hex(4)
    ))
}
