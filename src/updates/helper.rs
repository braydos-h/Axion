//! Privileged update helper, run once per request by `axion-updater.service`.
//!
//! Trust boundary:
//! - the request file is untrusted input written by the `axion` service user;
//! - the helper accepts only a schema-1 request with a strict stable version
//!   that is newer than the running helper binary;
//! - it never accepts URLs, paths, commands or extra installer arguments;
//! - it invokes the root-owned installer copy with a sanitized environment and
//!   the signed-release installer performs verification, backup and rollback.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use super::{
    is_valid_operation_id, parse_progress_line, request_is_fresh, HelperPhase, HelperState, SemVer,
    UpdateRequest, HELPER_STATE_FILE_NAME, HELPER_STATE_SCHEMA, REQUEST_FILE_NAME, REQUEST_SCHEMA,
};

#[derive(Debug, Clone)]
pub struct HelperPaths {
    pub request_dir: PathBuf,
    pub state_dir: PathBuf,
    pub installer_path: PathBuf,
}

impl HelperPaths {
    pub fn from_options(options: &super::UpdateOptions) -> Self {
        Self {
            request_dir: options.request_dir.clone(),
            state_dir: options.helper_state_dir.clone(),
            installer_path: options.installer_path.clone(),
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use anyhow::Context;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    const INSTALLER_PROGRESS_FD: libc::c_int = 3;
    const MAX_REQUEST_BYTES: u64 = 4096;
    const LOCK_FILE: &str = ".helper.lock";

    pub fn run(paths: &HelperPaths) -> Result<()> {
        run_inner(paths, true)
    }

    pub(crate) fn run_inner(paths: &HelperPaths, require_root: bool) -> Result<()> {
        if require_root {
            // SAFETY: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if euid != 0 {
                bail!("axion updater-helper must run as root");
            }
        }
        validate_directory(&paths.request_dir, true)?;
        validate_directory(&paths.state_dir, false)?;

        let _lock = acquire_lock(&paths.state_dir)?;
        let request_path = paths.request_dir.join(REQUEST_FILE_NAME);
        if !request_path.exists() && fs::symlink_metadata(&request_path).is_err() {
            tracing::info!("updater helper started without a pending request");
            return Ok(());
        }

        let (request, read_error): (Option<UpdateRequest>, Option<String>) =
            match read_request(&request_path) {
                Ok(request) => (Some(request), None),
                Err(err) => (None, Some(err.to_string())),
            };
        // Remove the request before doing any work so a failed attempt cannot
        // be replayed and so the path unit sees a clean slate.
        if let Err(err) = fs::remove_file(&request_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(error = %err, "could not remove update request");
            }
        }

        let now = crate::util::now_ms();
        let Some(request) = request else {
            let state = failure_state(
                "rejected",
                "unknown",
                HelperPhase::Failed,
                read_error.unwrap_or_else(|| "invalid update request".to_string()),
                now,
            );
            write_state(&paths.state_dir, &state)?;
            tracing::warn!("rejected invalid update request");
            return Ok(());
        };

        let validation = validate_request(&request, paths, now);
        if let Err(reason) = validation {
            let state = HelperState {
                schema: HELPER_STATE_SCHEMA,
                operation_id: request.operation_id,
                phase: HelperPhase::Failed,
                from_version: Some(super::super::current_version()),
                target_version: request.version,
                started_ms: Some(now),
                updated_ms: now,
                finished_ms: Some(now),
                message: None,
                error: Some(reason.to_string()),
            };
            write_state(&paths.state_dir, &state)?;
            tracing::warn!("rejected update request");
            return Ok(());
        }

        let from_version = super::super::current_version();
        let mut state = HelperState {
            schema: HELPER_STATE_SCHEMA,
            operation_id: request.operation_id.clone(),
            phase: HelperPhase::Starting,
            from_version: Some(from_version),
            target_version: request.version.clone(),
            started_ms: Some(now),
            updated_ms: now,
            finished_ms: None,
            message: Some("starting the verified release installer".to_string()),
            error: None,
        };
        write_state(&paths.state_dir, &state)?;
        tracing::info!(
            operation = %request.operation_id,
            target = %request.version,
            "starting WebUI-requested update"
        );

        let outcome = run_installer(paths, &request.version, &mut state);
        let finished = crate::util::now_ms();
        state.updated_ms = finished;
        state.finished_ms = Some(finished);
        match outcome {
            Ok(()) => {
                state.phase = HelperPhase::Succeeded;
                state.message = Some(format!("Axion updated to v{}", request.version));
                state.error = None;
                tracing::info!(target = %request.version, "WebUI update completed");
            }
            Err(err) => {
                let rolled_back = matches!(state.phase, HelperPhase::RolledBack)
                    || state.message.as_deref() == Some("rolled_back");
                state.phase = if rolled_back {
                    HelperPhase::RolledBack
                } else {
                    HelperPhase::Failed
                };
                let summary = state.error.clone().unwrap_or_else(|| format!("{err:#}"));
                if state.phase == HelperPhase::RolledBack {
                    state.message = Some(
                        "the new version failed verification; the previous installation was restored"
                            .to_string(),
                    );
                } else {
                    state.message = Some("the update did not complete".to_string());
                }
                state.error = Some(summary);
                tracing::error!(target = %request.version, "WebUI update failed");
            }
        }
        write_state(&paths.state_dir, &state)?;
        Ok(())
    }

    fn validate_directory(path: &Path, allow_group_write: bool) -> Result<()> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("updater directory is missing: {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "updater directory is not a real directory: {}",
                path.display()
            );
        }
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            if meta.uid() != 0 {
                bail!("updater directory is not owned by root: {}", path.display());
            }
            let mode = meta.mode() & 0o777;
            if mode & 0o002 != 0 || (!allow_group_write && mode & 0o020 != 0) {
                bail!(
                    "updater directory has unsafe permissions ({:o}): {}",
                    mode,
                    path.display()
                );
            }
        }
        Ok(())
    }

    fn acquire_lock(state_dir: &Path) -> Result<fs::File> {
        let path = state_dir.join(LOCK_FILE);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("open updater lock {}", path.display()))?;
        // SAFETY: file descriptor is valid for the lifetime of `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!("another update operation is already running");
        }
        Ok(file)
    }

    fn read_request(path: &Path) -> Result<UpdateRequest> {
        let meta = fs::symlink_metadata(path).context("inspect update request")?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!("update request is not a regular file");
        }
        if meta.len() > MAX_REQUEST_BYTES {
            bail!("update request is too large");
        }
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("open update request")?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(MAX_REQUEST_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("read update request")?;
        if bytes.len() as u64 > MAX_REQUEST_BYTES {
            bail!("update request is too large");
        }
        let request: UpdateRequest =
            serde_json::from_slice(&bytes).context("update request is not valid JSON")?;
        if request.schema != REQUEST_SCHEMA {
            bail!("unsupported update request schema");
        }
        Ok(request)
    }

    pub(super) fn validate_request(
        request: &UpdateRequest,
        paths: &HelperPaths,
        now: u64,
    ) -> Result<()> {
        if !is_valid_operation_id(&request.operation_id) {
            bail!("invalid operation id");
        }
        if !request_is_fresh(request, now) {
            bail!("update request is expired or malformed");
        }
        let Some(target) = SemVer::parse_stable(&request.version) else {
            bail!("target version is not a stable X.Y.Z release");
        };
        let Some(current) = SemVer::parse(&super::super::current_version()) else {
            bail!("running helper version is invalid");
        };
        if target <= current {
            bail!(
                "requested version {} is not newer than installed version {}",
                request.version,
                super::super::current_version()
            );
        }
        validate_installer(&paths.installer_path)?;
        Ok(())
    }

    fn validate_installer(path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("protected installer copy is missing: {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!("protected installer path is not a regular file");
        }
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            if meta.uid() != 0 {
                bail!("protected installer copy is not owned by root");
            }
            if meta.mode() & 0o022 != 0 {
                bail!("protected installer copy is group/world writable");
            }
        }
        Ok(())
    }

    fn failure_state(
        operation_id: &str,
        target: &str,
        phase: HelperPhase,
        error: String,
        now: u64,
    ) -> HelperState {
        HelperState {
            schema: HELPER_STATE_SCHEMA,
            operation_id: operation_id.to_string(),
            phase,
            from_version: Some(super::super::current_version()),
            target_version: target.to_string(),
            started_ms: Some(now),
            updated_ms: now,
            finished_ms: Some(now),
            message: Some("the updater helper rejected the request".to_string()),
            error: Some(error),
        }
    }

    fn write_state(state_dir: &Path, state: &HelperState) -> Result<()> {
        let target = state_dir.join(HELPER_STATE_FILE_NAME);
        let tmp = state_dir.join(format!(
            ".state.tmp-{}-{}",
            std::process::id(),
            crate::util::random_hex(4)
        ));
        let bytes = serde_json::to_vec_pretty(state)?;
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true).mode(0o644);
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("create updater state {}", tmp.display()))?;
        let result = (|| -> Result<()> {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::rename(&tmp, &target)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result.with_context(|| format!("write updater state {}", target.display()))
    }

    fn run_installer(
        paths: &HelperPaths,
        target_version: &str,
        state: &mut HelperState,
    ) -> Result<()> {
        let (read_fd, write_fd) = create_pipe()?;
        let mut command = Command::new("/bin/bash");
        command
            .arg(&paths.installer_path)
            .arg("--update")
            .arg("--yes")
            .arg("--no-build")
            .arg("--version")
            .arg(target_version)
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", "/root")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .env("AXION_UPDATER_HELPER", "1")
            .env(
                "AXION_INSTALL_PROGRESS_FD",
                INSTALLER_PROGRESS_FD.to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        // SAFETY: pre_exec runs between fork and exec in the child; it only
        // duplicates the pre-created progress pipe onto fd 3 and closes the
        // duplicate. No allocation or locks are used there.
        unsafe {
            command.pre_exec(move || {
                if write_fd != INSTALLER_PROGRESS_FD {
                    if libc::dup2(write_fd, INSTALLER_PROGRESS_FD) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::close(write_fd);
                }
                Ok(())
            });
        }
        command.process_group(0);

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                // SAFETY: fds were not owned by Rust yet on this path.
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                bail!("could not start installer: {err}");
            }
        };
        // SAFETY: the parent no longer needs the write end; the child has its
        // own duplicate on fd 3.
        unsafe {
            libc::close(write_fd);
        }
        // SAFETY: read_fd is a valid owned pipe descriptor.
        let reader_file = unsafe { fs::File::from_raw_fd(read_fd) };
        let reader = BufReader::new(reader_file);
        let mut last_error: Option<String> = None;
        let mut rollback_started = false;
        let mut rollback_confirmed = false;
        for line in reader.lines().map_while(std::result::Result::ok) {
            let Some((phase, detail)) = parse_progress_line(&line) else {
                continue;
            };
            match phase.as_str() {
                "downloading" => set_phase(state, HelperPhase::Downloading, detail),
                "verifying" => set_phase(state, HelperPhase::Verifying, detail),
                "backing_up" => set_phase(state, HelperPhase::BackingUp, detail),
                "installing" => set_phase(state, HelperPhase::Installing, detail),
                "restarting" => set_phase(state, HelperPhase::Restarting, detail),
                "verifying_service" => set_phase(state, HelperPhase::VerifyingService, detail),
                "rolling_back" => {
                    rollback_started = true;
                    state.phase = HelperPhase::RollingBack;
                    state.updated_ms = crate::util::now_ms();
                    state.message = Some("restoring the previous installation".to_string());
                    let _ = write_state(&paths.state_dir, state);
                }
                "rolled_back" => {
                    rollback_confirmed = true;
                    state.updated_ms = crate::util::now_ms();
                }
                "error" => {
                    if let Some(detail) = detail {
                        last_error = Some(detail.chars().take(1000).collect());
                    }
                }
                _ => {}
            }
        }
        let status = child.wait().context("wait for release installer")?;
        if status.success() {
            return Ok(());
        }
        if rollback_confirmed {
            state.phase = HelperPhase::RolledBack;
            state.message = Some("rolled_back".to_string());
        } else {
            state.phase = HelperPhase::Failed;
            if rollback_started {
                state.message =
                    Some("the installer attempted rollback but did not confirm it".to_string());
            }
        }
        state.error = Some(last_error.unwrap_or_else(|| {
            format!(
                "installer exited with {}; see journalctl -u axion-updater",
                status
                    .code()
                    .map(|code| format!("status {code}"))
                    .unwrap_or_else(|| "a signal".to_string())
            )
        }));
        bail!("release installer failed")
    }

    fn set_phase(state: &mut HelperState, phase: HelperPhase, message: Option<String>) {
        state.phase = phase;
        state.updated_ms = crate::util::now_ms();
        if let Some(message) = message {
            state.message = Some(message.chars().take(500).collect());
        }
    }

    fn create_pipe() -> Result<(libc::c_int, libc::c_int)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds points to two valid integers.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if rc != 0 {
            bail!(
                "could not create progress pipe: {}",
                std::io::Error::last_os_error()
            );
        }
        // The write end must survive exec so bash can write progress markers.
        // SAFETY: fds[1] is a valid descriptor we own.
        unsafe {
            let flags = libc::fcntl(fds[1], libc::F_GETFD);
            if flags < 0 || libc::fcntl(fds[1], libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                libc::close(fds[0]);
                libc::close(fds[1]);
                bail!("could not configure progress pipe");
            }
        }
        Ok((fds[0], fds[1]))
    }
}

#[cfg(unix)]
pub fn run(paths: &HelperPaths) -> Result<()> {
    unix::run(paths)
}

#[cfg(not(unix))]
pub fn run(_paths: &HelperPaths) -> Result<()> {
    bail!("the Axion updater helper is supported on Linux/systemd installations only")
}

// Keep these imports used in non-test builds on every platform.
#[allow(dead_code)]
fn _assert_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<UpdateRequest>();
    assert_send_sync::<HelperState>();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::updates::{UpdateOptions, REQUEST_SCHEMA};
    use std::os::unix::fs::PermissionsExt;

    fn paths(dir: &Path) -> HelperPaths {
        let request_dir = dir.join("requests");
        let state_dir = dir.join("state");
        fs::create_dir_all(&request_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&request_dir, fs::Permissions::from_mode(0o730)).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(dir.join("installer.sh"), "#!/bin/sh\n").unwrap();
        HelperPaths {
            request_dir,
            state_dir,
            installer_path: dir.join("installer.sh"),
        }
    }

    fn request(version: &str, age_ms: u64) -> UpdateRequest {
        UpdateRequest {
            schema: REQUEST_SCHEMA,
            operation_id: crate::util::random_hex(8),
            version: version.to_string(),
            created_ms: crate::util::now_ms().saturating_sub(age_ms),
        }
    }

    fn write_request(paths: &HelperPaths, request: &UpdateRequest) {
        fs::write(
            paths.request_dir.join(REQUEST_FILE_NAME),
            serde_json::to_vec(request).unwrap(),
        )
        .unwrap();
    }

    fn challenge_version() -> String {
        let current = SemVer::parse(&crate::updates::current_version()).unwrap();
        format!("{}.{}.{}", current.major, current.minor, current.patch + 1)
    }

    #[test]
    fn request_validation_rejects_expired_and_downgrade_requests() {
        let dir =
            std::env::temp_dir().join(format!("axion-helper-test-{}", crate::util::random_hex(6)));
        let paths = paths(&dir);
        let valid = request(&challenge_version(), 0);
        assert!(unix::validate_request(&valid, &paths, crate::util::now_ms()).is_ok());
        let expired = request(&challenge_version(), super::super::REQUEST_TTL_MS + 1);
        assert!(unix::validate_request(&expired, &paths, crate::util::now_ms()).is_err());
        let older = request("0.0.1", 0);
        assert!(unix::validate_request(&older, &paths, crate::util::now_ms()).is_err());
        let bad = UpdateRequest {
            version: "../2.2.0".into(),
            ..request("2.2.0", 0)
        };
        assert!(unix::validate_request(&bad, &paths, crate::util::now_ms()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_runs_fixed_installer_arguments_and_records_success() {
        let dir =
            std::env::temp_dir().join(format!("axion-helper-run-{}", crate::util::random_hex(6)));
        let paths = paths(&dir);
        let marker = dir.join("args.txt");
        let target = challenge_version();
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'progress downloading Fetching release\\n' >&3\nprintf 'progress verifying Checking signature\\n' >&3\nprintf 'progress verifying_service Health check\\n' >&3\nexit 0\n",
            marker.display()
        );
        fs::write(&paths.installer_path, script).unwrap();
        fs::set_permissions(&paths.installer_path, fs::Permissions::from_mode(0o755)).unwrap();
        let req = request(&target, 0);
        write_request(&paths, &req);

        unix::run_inner(&paths, false).unwrap();
        let args = fs::read_to_string(&marker).unwrap();
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            vec![
                "--update",
                "--yes",
                "--no-build",
                "--version",
                target.as_str()
            ]
        );
        let state: HelperState = serde_json::from_slice(
            &fs::read(paths.state_dir.join(HELPER_STATE_FILE_NAME)).unwrap(),
        )
        .unwrap();
        assert_eq!(state.operation_id, req.operation_id);
        assert_eq!(state.phase, HelperPhase::Succeeded);
        assert_eq!(state.target_version, target);
        assert!(!paths.request_dir.join(REQUEST_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_marks_rollback_when_installer_fails_after_changes() {
        let dir = std::env::temp_dir().join(format!(
            "axion-helper-rollback-{}",
            crate::util::random_hex(6)
        ));
        let paths = paths(&dir);
        let script = "#!/bin/sh\nprintf 'progress installing Swapping binary\\n' >&3\nprintf 'progress rolling_back Restoring snapshot\\n' >&3\nprintf 'progress rolled_back Previous installation restored\\n' >&3\nprintf 'progress error health check failed\\n' >&3\nexit 1\n";
        fs::write(&paths.installer_path, script).unwrap();
        fs::set_permissions(&paths.installer_path, fs::Permissions::from_mode(0o755)).unwrap();
        write_request(&paths, &request(&challenge_version(), 0));

        unix::run_inner(&paths, false).unwrap();
        let state: HelperState = serde_json::from_slice(
            &fs::read(paths.state_dir.join(HELPER_STATE_FILE_NAME)).unwrap(),
        )
        .unwrap();
        assert_eq!(state.phase, HelperPhase::RolledBack);
        assert!(state
            .error
            .unwrap_or_default()
            .contains("health check failed"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_rejects_symlinked_request_without_following_it() {
        let dir =
            std::env::temp_dir().join(format!("axion-helper-link-{}", crate::util::random_hex(6)));
        let paths = paths(&dir);
        let secret = dir.join("secret");
        fs::write(&secret, b"not a request").unwrap();
        std::os::unix::fs::symlink(&secret, paths.request_dir.join(REQUEST_FILE_NAME)).unwrap();
        unix::run_inner(&paths, false).unwrap();
        let state: HelperState = serde_json::from_slice(
            &fs::read(paths.state_dir.join(HELPER_STATE_FILE_NAME)).unwrap(),
        )
        .unwrap();
        assert_eq!(state.phase, HelperPhase::Failed);
        assert_eq!(fs::read_to_string(&secret).unwrap(), "not a request");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn options_map_to_helper_paths() {
        let options = UpdateOptions::default();
        let mapped = HelperPaths::from_options(&options);
        assert_eq!(mapped.request_dir, options.request_dir);
        assert_eq!(mapped.state_dir, options.helper_state_dir);
        assert_eq!(mapped.installer_path, options.installer_path);
    }
}
