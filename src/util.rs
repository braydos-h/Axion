//! Small shared helpers for IDs, timestamps and safe file writes.

#[cfg(not(any(target_os = "linux", target_os = "android")))]
use std::fs::File;
use std::fs::OpenOptions;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Random hex identifier sourced from the OS CSPRNG. Fails closed (panics)
/// rather than silently degrading to a predictable time/PID fallback, since
/// this helper creates session IDs, CSRF tokens and WireGuard peer IDs.
pub fn random_hex(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    fill_random(&mut data);
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn fill_random(data: &mut [u8]) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut offset = 0usize;
        while offset < data.len() {
            let dst = &mut data[offset..];
            // SAFETY: dst is a valid writable slice for dst.len() bytes.
            let rc =
                unsafe { libc::getrandom(dst.as_mut_ptr().cast::<libc::c_void>(), dst.len(), 0) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("OS randomness unavailable: {err}");
            }
            if rc == 0 {
                std::thread::yield_now();
                continue;
            }
            offset += rc as usize;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(data).map(|_| file))
            .expect("OS randomness unavailable");
    }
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
