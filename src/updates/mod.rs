//! Public release checking and the WebUI update hand-off.
//!
//! The daemon never performs a privileged update itself. It verifies that a
//! newer stable release exists, then writes a narrowly-scoped request for the
//! root-owned `axion updater-helper` oneshot service. That helper re-validates
//! the request and runs the signed release installer with fixed arguments.
//! See `docs/UPGRADING.md` and `docs/SECURITY.md`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::config::UpdatesConfig;
use crate::util::{atomic_write_private, now_ms, random_hex};

pub mod helper;

pub const REPO_SLUG: &str = "braydos-h/Axion";
pub const DEFAULT_RELEASE_API_URL: &str =
    "https://api.github.com/repos/braydos-h/Axion/releases/latest";
pub const RELEASES_PAGE: &str = "https://github.com/braydos-h/Axion/releases";
pub const VERSION_LABEL: &str = "https://github.com/braydos-h/Axion/releases/tag";
pub const DEFAULT_UPDATER_REQUEST_DIR: &str = "/var/lib/axion-updater/requests";
pub const DEFAULT_UPDATER_STATE_DIR: &str = "/var/lib/axion-updater/state";
pub const DEFAULT_UPDATER_INSTALLER: &str = "/usr/local/lib/axion/install.sh";
pub const REQUEST_FILE_NAME: &str = "request.json";
pub const HELPER_STATE_FILE_NAME: &str = "state.json";
pub const HELPER_MARKER_FILE_NAME: &str = "helper.json";
pub const CHECK_CACHE_FILE_NAME: &str = "update-check.json";
pub const REQUEST_SCHEMA: u32 = 1;
pub const HELPER_STATE_SCHEMA: u32 = 1;
pub const REQUEST_TTL_MS: u64 = 10 * 60 * 1000;
pub const ACTIVE_OPERATION_STALE_MS: u64 = 30 * 60 * 1000;
const MAX_RELEASE_BODY_BYTES: usize = 512 * 1024;
const MAX_NOTES_CHARS: usize = 20_000;
const CHECK_TIMEOUT_SECS: u64 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    /// Parse a build version (`2.1.0`, `2.2.0-rc.1`, optional leading `v`).
    pub fn parse(input: &str) -> Option<Self> {
        let text = input.trim().trim_start_matches('v');
        let text = text.split('+').next().unwrap_or(text);
        let (core, prerelease) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre.to_string())),
            None => (text, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        if prerelease.as_deref().is_some_and(|pre| {
            pre.is_empty()
                || pre
                    .chars()
                    .any(|ch| !(ch.is_ascii_alphanumeric() || ch == '.' || ch == '-'))
        }) {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    /// Strict stable release version as published by the release workflow:
    /// exactly `X.Y.Z` (no prerelease or build metadata).
    pub fn parse_stable(input: &str) -> Option<Self> {
        let text = input.trim().trim_start_matches('v');
        let mut parts = text.split('.');
        let major = parts.next()?;
        let minor = parts.next()?;
        let patch = parts.next()?;
        if parts.next().is_some()
            || [major, minor, patch]
                .iter()
                .any(|part| part.is_empty() || !part.chars().all(|ch| ch.is_ascii_digit()))
        {
            return None;
        }
        Some(Self {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
            patch: patch.parse().ok()?,
            prerelease: None,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(left), Some(right)) => compare_prerelease(left, right),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(left: &str, right: &str) -> std::cmp::Ordering {
    let mut left_parts = left.split('.');
    let mut right_parts = right.split('.');
    loop {
        match (left_parts.next(), right_parts.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(a), Some(b)) => {
                let ordering = match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(a), Ok(b)) => a.cmp(&b),
                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                    (Err(_), Err(_)) => a.cmp(b),
                };
                if ordering != std::cmp::Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
}

pub fn current_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

pub fn platform_target() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Architecture name used in release archive names, if automatic installation
/// is supported on this build target.
pub fn release_arch() -> Option<&'static str> {
    if std::env::consts::OS != "linux" {
        return None;
    }
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64"),
        "aarch64" => Some("aarch64"),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub tag: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes: String,
    pub notes_truncated: bool,
    pub installable: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CheckResult {
    pub last_checked_ms: Option<u64>,
    pub last_attempt_ms: Option<u64>,
    pub latest: Option<ReleaseInfo>,
    pub update_available: bool,
    pub error: Option<String>,
    pub rate_limited_until_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedCheck {
    schema: u32,
    last_checked_ms: Option<u64>,
    latest: Option<ReleaseInfo>,
}

#[derive(Debug, Clone)]
pub struct CheckFailure {
    pub message: String,
    pub rate_limited_until_ms: Option<u64>,
}

impl CheckFailure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            rate_limited_until_ms: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
}

fn sanitize_notes(body: Option<&str>) -> (String, bool) {
    let Some(body) = body else {
        return (String::new(), false);
    };
    let mut clean = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in body.chars() {
        if count >= MAX_NOTES_CHARS {
            truncated = true;
            break;
        }
        match ch {
            '\r' => {}
            '\n' | '\t' => {
                clean.push(ch);
                count += 1;
            }
            ch if ch.is_control() => {}
            ch => {
                clean.push(ch);
                count += 1;
            }
        }
    }
    (clean, truncated)
}

/// Parse the GitHub release payload into the update-check representation.
/// This function is pure and does not trust URLs from the payload: links are
/// built from the validated release tag.
pub fn parse_release(
    payload: &[u8],
    current: &SemVer,
) -> Result<(ReleaseInfo, bool), CheckFailure> {
    let release: GithubRelease = serde_json::from_slice(payload)
        .map_err(|_| CheckFailure::new("GitHub returned an unexpected release response"))?;
    if release.draft || release.prerelease {
        return Err(CheckFailure::new(
            "the latest GitHub release is a draft or prerelease; no stable release is available",
        ));
    }
    let tag = release.tag_name.trim().to_string();
    let Some(version) = SemVer::parse_stable(&tag) else {
        return Err(CheckFailure::new(
            "the latest GitHub release tag is not a stable vX.Y.Z version",
        ));
    };
    let tag = format!("v{}.{}.{}", version.major, version.minor, version.patch);
    let version_text = format!("{}.{}.{}", version.major, version.minor, version.patch);
    let asset_names: Vec<&str> = release.assets.iter().map(|a| a.name.as_str()).collect();
    let arch = release_arch();
    let (installable, reason) = match arch {
        None => (
            false,
            Some(format!(
                "automatic updates are only supported on Linux x86_64/aarch64 (this build is {})",
                platform_target()
            )),
        ),
        Some(arch) => {
            let archive = format!("axion-v{version_text}-linux-{arch}.tar.gz");
            let missing: Vec<&str> = [
                archive.as_str(),
                "manifest.json",
                "manifest.json.sig",
                "SHA256SUMS",
            ]
            .into_iter()
            .filter(|name| !asset_names.iter().any(|present| present == name))
            .collect();
            if missing.is_empty() {
                (true, None)
            } else {
                (
                    false,
                    Some(format!(
                        "release {tag} is missing signed update assets ({}); install it manually",
                        missing.join(", ")
                    )),
                )
            }
        }
    };
    let (notes, notes_truncated) = sanitize_notes(release.body.as_deref());
    let update_available = version > *current;
    let info = ReleaseInfo {
        version: version_text,
        release_url: format!("{VERSION_LABEL}/{tag}"),
        tag,
        published_at: release.published_at,
        notes,
        notes_truncated,
        installable,
        reason,
    };
    Ok((info, update_available))
}

fn fetch_release(api_url: &str) -> Result<Vec<u8>, CheckFailure> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(CHECK_TIMEOUT_SECS))
        .timeout_write(Duration::from_secs(5))
        .redirects(0)
        .build();
    let request = agent
        .get(api_url)
        .set("Accept", "application/vnd.github+json")
        .set("User-Agent", &format!("Axion/{}", current_version()));
    let response = match request.call() {
        Ok(response) => response,
        Err(ureq::Error::Status(status, response)) => {
            let mut failure = match status {
                403 | 429 => CheckFailure::new(
                    "GitHub release API rate limit reached; try again later or disable automatic checks",
                ),
                404 => CheckFailure::new("no published stable GitHub release was found"),
                other => CheckFailure::new(format!("GitHub release API returned HTTP {other}")),
            };
            if status == 403 || status == 429 {
                failure.rate_limited_until_ms = rate_limit_until(&response);
                if failure.rate_limited_until_ms.is_none() {
                    failure.rate_limited_until_ms = Some(now_ms() + 15 * 60 * 1000);
                }
            }
            return Err(failure);
        }
        Err(ureq::Error::Transport(transport)) => {
            return Err(CheckFailure::new(format!(
                "could not reach GitHub to check for updates: {}",
                sanitize_transport_error(&transport.to_string())
            )));
        }
    };
    if !(200..300).contains(&response.status()) {
        return Err(CheckFailure::new(format!(
            "GitHub release API returned HTTP {}",
            response.status()
        )));
    }
    if let Some(length) = response
        .header("Content-Length")
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        if length > MAX_RELEASE_BODY_BYTES as u64 {
            return Err(CheckFailure::new(
                "GitHub release response exceeded the size limit",
            ));
        }
    }
    let mut body = Vec::new();
    response
        .into_reader()
        .take(MAX_RELEASE_BODY_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| CheckFailure::new("could not read the GitHub release response"))?;
    if body.len() > MAX_RELEASE_BODY_BYTES {
        return Err(CheckFailure::new(
            "GitHub release response exceeded the size limit",
        ));
    }
    Ok(body)
}

fn sanitize_transport_error(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        "connection timed out".to_string()
    } else if lower.contains("dns") || lower.contains("resolve") {
        "DNS lookup failed".to_string()
    } else if lower.contains("certificate") || lower.contains("tls") {
        "TLS verification failed".to_string()
    } else if lower.contains("refused") {
        "connection refused".to_string()
    } else {
        "network request failed".to_string()
    }
}

fn rate_limit_until(response: &ureq::Response) -> Option<u64> {
    let now = now_ms();
    if let Some(seconds) = response
        .header("Retry-After")
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        return Some(now.saturating_add(seconds.saturating_mul(1000)));
    }
    if let Some(reset) = response
        .header("X-RateLimit-Reset")
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        return Some(reset.saturating_mul(1000).max(now));
    }
    None
}

/// Options controlling where the checker and updater hand-off live. Defaults
/// match the systemd units installed by `install.sh`.
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub api_url: String,
    pub request_dir: PathBuf,
    pub helper_state_dir: PathBuf,
    pub installer_path: PathBuf,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            api_url: std::env::var("AXION_UPDATE_API_URL")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_RELEASE_API_URL.to_string()),
            request_dir: PathBuf::from(
                std::env::var("AXION_UPDATER_REQUEST_DIR")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_UPDATER_REQUEST_DIR.to_string()),
            ),
            helper_state_dir: PathBuf::from(
                std::env::var("AXION_UPDATER_STATE_DIR")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_UPDATER_STATE_DIR.to_string()),
            ),
            installer_path: PathBuf::from(
                std::env::var("AXION_UPDATER_INSTALLER")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_UPDATER_INSTALLER.to_string()),
            ),
        }
    }
}

struct CheckStore {
    result: CheckResult,
}

struct UpdateInner {
    current: SemVer,
    current_text: String,
    api_url: String,
    cache_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    options: UpdateOptions,
    check: Mutex<CheckStore>,
    checking: AtomicBool,
}

#[derive(Clone)]
pub struct UpdateService {
    inner: Arc<UpdateInner>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRequest {
    pub schema: u32,
    pub operation_id: String,
    pub version: String,
    pub created_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HelperPhase {
    Queued,
    Starting,
    Downloading,
    Verifying,
    BackingUp,
    Installing,
    Restarting,
    VerifyingService,
    RollingBack,
    Succeeded,
    Failed,
    RolledBack,
    Interrupted,
}

impl HelperPhase {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::RolledBack | Self::Interrupted
        )
    }

    pub fn is_active(&self) -> bool {
        !self.is_terminal()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperState {
    pub schema: u32,
    pub operation_id: String,
    pub phase: HelperPhase,
    pub from_version: Option<String>,
    pub target_version: String,
    pub started_ms: Option<u64>,
    pub updated_ms: u64,
    pub finished_ms: Option<u64>,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperMarker {
    pub schema: u32,
    pub installed_version: String,
    pub managed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HelperInfo {
    pub available: bool,
    pub reason: Option<String>,
    pub marker_version: Option<String>,
    pub session: Option<String>,
    pub state: Option<HelperState>,
    pub pending_request: Option<UpdateRequest>,
    pub operation_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckSnapshot {
    pub result: CheckResult,
    pub checking: bool,
}

#[derive(Debug)]
pub enum ApplyError {
    Busy(String),
    Unavailable(String),
    Conflict(String),
    BadRequest(String),
    Io(String),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy(message)
            | Self::Unavailable(message)
            | Self::Conflict(message)
            | Self::BadRequest(message)
            | Self::Io(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ApplyError {}

impl UpdateService {
    pub fn new(state_dir: Option<&Path>, options: UpdateOptions) -> Self {
        let current_text = current_version();
        let current = SemVer::parse(&current_text).unwrap_or(SemVer {
            major: 0,
            minor: 0,
            patch: 0,
            prerelease: None,
        });
        let cache_path = state_dir.map(|dir| dir.join(CHECK_CACHE_FILE_NAME));
        let inner = UpdateInner {
            current,
            current_text,
            api_url: options.api_url.clone(),
            cache_path,
            state_dir: state_dir.map(Path::to_path_buf),
            options,
            check: Mutex::new(CheckStore {
                result: CheckResult::default(),
            }),
            checking: AtomicBool::new(false),
        };
        let service = Self {
            inner: Arc::new(inner),
        };
        service.load_cache();
        service
    }

    /// A service that cannot check or install, used by demo/inspect runtimes.
    pub fn disabled() -> Self {
        let options = UpdateOptions {
            request_dir: PathBuf::new(),
            ..Default::default()
        };
        Self::new(None, options)
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.state_dir.is_some()
    }

    pub fn current_version(&self) -> &str {
        &self.inner.current_text
    }

    pub fn current_semver(&self) -> &SemVer {
        &self.inner.current
    }

    pub fn options(&self) -> &UpdateOptions {
        &self.inner.options
    }

    fn load_cache(&self) {
        let Some(path) = &self.inner.cache_path else {
            return;
        };
        let Ok(raw) = fs::read(path) else {
            return;
        };
        let Ok(cached) = serde_json::from_slice::<CachedCheck>(&raw) else {
            return;
        };
        if cached.schema != 1 {
            return;
        }
        let update_available = cached.latest.as_ref().is_some_and(|latest| {
            SemVer::parse_stable(&latest.version)
                .is_some_and(|version| version > self.inner.current)
        });
        let mut store = self.inner.check.lock();
        store.result.last_checked_ms = cached.last_checked_ms;
        store.result.last_attempt_ms = cached.last_checked_ms;
        store.result.latest = cached.latest;
        store.result.update_available = update_available;
    }

    fn persist_cache(&self, result: &CheckResult) {
        let Some(path) = &self.inner.cache_path else {
            return;
        };
        let cached = CachedCheck {
            schema: 1,
            last_checked_ms: result.last_checked_ms,
            latest: result.latest.clone(),
        };
        if let Ok(json) = serde_json::to_vec_pretty(&cached) {
            if let Err(err) = atomic_write_private(path, &json) {
                tracing::warn!(error = %err, "could not persist update-check cache");
            }
        }
    }

    pub fn snapshot(&self) -> CheckSnapshot {
        let store = self.inner.check.lock();
        CheckSnapshot {
            result: store.result.clone(),
            checking: self.inner.checking.load(Ordering::SeqCst),
        }
    }

    pub fn is_checking(&self) -> bool {
        self.inner.checking.load(Ordering::SeqCst)
    }

    /// Whether an opt-in background check is due now.
    pub fn background_check_due(&self, config: &UpdatesConfig) -> bool {
        if !self.is_enabled() || !config.auto_check || self.is_checking() {
            return false;
        }
        let store = self.inner.check.lock();
        let now = now_ms();
        if let Some(until) = store.result.rate_limited_until_ms {
            if now < until {
                return false;
            }
        }
        let interval = config
            .check_interval_hours
            .clamp(1, 720)
            .saturating_mul(3_600_000);
        match store.result.last_attempt_ms {
            Some(last) => now.saturating_sub(last) >= interval,
            None => true,
        }
    }

    /// Run a release check synchronously. Only one check may run at a time.
    pub fn check_blocking(&self) -> Result<CheckResult, CheckFailure> {
        if !self.is_enabled() {
            return Err(CheckFailure::new(
                "update checking is not available in this mode",
            ));
        }
        if self
            .inner
            .checking
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(CheckFailure::new("an update check is already in progress"));
        }
        struct Guard<'a>(&'a UpdateService);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.inner.checking.store(false, Ordering::SeqCst);
            }
        }
        let _guard = Guard(self);
        let attempt_ms = now_ms();
        self.inner.check.lock().result.last_attempt_ms = Some(attempt_ms);

        let fetched = fetch_release(&self.inner.api_url)
            .and_then(|body| parse_release(&body, &self.inner.current));

        match fetched {
            Ok((release, update_available)) => {
                let checked_ms = now_ms();
                let result = {
                    let mut store = self.inner.check.lock();
                    store.result.last_checked_ms = Some(checked_ms);
                    store.result.last_attempt_ms = Some(checked_ms);
                    store.result.rate_limited_until_ms = None;
                    store.result.error = None;
                    store.result.latest = Some(release);
                    store.result.update_available = update_available;
                    store.result.clone()
                };
                self.persist_cache(&result);
                Ok(result)
            }
            Err(failure) => {
                let mut store = self.inner.check.lock();
                store.result.last_attempt_ms = Some(attempt_ms);
                store.result.error = Some(failure.message.clone());
                store.result.rate_limited_until_ms = failure.rate_limited_until_ms;
                Err(failure)
            }
        }
    }

    pub async fn check_now(self: &Arc<Self>) -> Result<CheckResult, CheckFailure> {
        let service = Arc::clone(self);
        tokio::task::spawn_blocking(move || service.check_blocking())
            .await
            .map_err(|_| CheckFailure::new("update check task failed"))?
    }

    pub fn current_request_path(&self) -> PathBuf {
        self.inner.options.request_dir.join(REQUEST_FILE_NAME)
    }

    pub fn helper_marker_path(&self) -> PathBuf {
        self.inner
            .options
            .helper_state_dir
            .join(HELPER_MARKER_FILE_NAME)
    }

    pub fn helper_state_path(&self) -> PathBuf {
        self.inner
            .options
            .helper_state_dir
            .join(HELPER_STATE_FILE_NAME)
    }

    /// Read helper availability and last/pending operation without mutating
    /// anything. All helper files are read-only from the daemon's perspective.
    pub fn helper_info(&self) -> HelperInfo {
        if !self.is_enabled() {
            return HelperInfo {
                available: false,
                reason: Some("updates are disabled in this runtime".to_string()),
                marker_version: None,
                session: None,
                state: None,
                pending_request: None,
                operation_active: false,
            };
        }
        let mut available = true;
        let mut reason = None;
        let marker_version = match fs::read(self.helper_marker_path()) {
            Ok(raw) => match serde_json::from_slice::<HelperMarker>(&raw) {
                Ok(marker) if marker.schema == 1 && marker.managed => {
                    Some(marker.installed_version)
                }
                _ => {
                    available = false;
                    reason =
                        Some("updater helper marker is invalid; reinstall or repair Axion".into());
                    None
                }
            },
            Err(_) => {
                available = false;
                reason = Some(
                    "the updater helper is not installed. WebUI updates require a systemd install made by install.sh; use the CLI installer for this installation.".to_string(),
                );
                None
            }
        };
        if available && !self.inner.options.request_dir.is_dir() {
            available = false;
            reason =
                Some("the updater request directory is missing; run install.sh --repair".into());
        }
        if available && !self.inner.options.helper_state_dir.is_dir() {
            available = false;
            reason = Some("the updater state directory is missing; run install.sh --repair".into());
        }
        // The helper validates the protected installer path itself (custom
        // --prefix installs may keep it outside /usr/local/lib). The daemon
        // only needs the marker and the two shared service directories.

        let now = now_ms();
        let state = fs::read(self.helper_state_path())
            .ok()
            .and_then(|raw| serde_json::from_slice::<HelperState>(&raw).ok())
            .filter(|state| state.schema == HELPER_STATE_SCHEMA);
        let pending_request = fs::read(self.current_request_path())
            .ok()
            .and_then(|raw| serde_json::from_slice::<UpdateRequest>(&raw).ok())
            .filter(|request| request_is_fresh(request, now));
        let operation_active = state.as_ref().is_some_and(|state| {
            state.phase.is_active()
                && now.saturating_sub(state.updated_ms) < ACTIVE_OPERATION_STALE_MS
        }) || pending_request.is_some();
        let session = state
            .as_ref()
            .filter(|state| state.phase.is_active())
            .map(|state| state.operation_id.clone());

        HelperInfo {
            available,
            reason,
            marker_version,
            session,
            state,
            pending_request,
            operation_active,
        }
    }

    /// Validate and write the narrow update request consumed by the privileged
    /// helper. The requested version must be the installable, newer release
    /// from the current check result.
    pub fn request_update(&self, version: &str) -> Result<UpdateRequest, ApplyError> {
        let version = version.trim().trim_start_matches('v');
        let Some(parsed) = SemVer::parse_stable(version) else {
            return Err(ApplyError::BadRequest(
                "target version must be a stable X.Y.Z release".to_string(),
            ));
        };
        if parsed <= self.inner.current {
            return Err(ApplyError::BadRequest(format!(
                "version {version} is not newer than the running version {}",
                self.inner.current_text
            )));
        }
        {
            let store = self.inner.check.lock();
            let Some(latest) = store.result.latest.as_ref() else {
                return Err(ApplyError::Conflict(
                    "check for updates before installing a release".to_string(),
                ));
            };
            if !store.result.update_available || !latest.installable || latest.version != version {
                return Err(ApplyError::Conflict(
                    "the requested version is not the currently eligible update; check again"
                        .to_string(),
                ));
            }
            if store
                .result
                .rate_limited_until_ms
                .is_some_and(|until| now_ms() < until)
            {
                return Err(ApplyError::Conflict(
                    "update checks are temporarily rate limited".to_string(),
                ));
            }
        }
        let helper = self.helper_info();
        if !helper.available {
            return Err(ApplyError::Unavailable(
                helper
                    .reason
                    .unwrap_or_else(|| "updater helper unavailable".into()),
            ));
        }
        let request_path = self.current_request_path();
        if request_path.exists() {
            let stale = fs::read(&request_path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<UpdateRequest>(&raw).ok())
                .is_none_or(|request| !request_is_fresh(&request, now_ms()));
            if stale {
                let _ = fs::remove_file(&request_path);
            } else {
                return Err(ApplyError::Busy(
                    "an update request is already queued".to_string(),
                ));
            }
        }
        if helper.operation_active {
            return Err(ApplyError::Busy(
                "an update is already in progress".to_string(),
            ));
        }
        let request = UpdateRequest {
            schema: REQUEST_SCHEMA,
            operation_id: random_hex(8),
            version: version.to_string(),
            created_ms: now_ms(),
        };
        let bytes = serde_json::to_vec_pretty(&request)
            .map_err(|_| ApplyError::Io("could not encode update request".into()))?;
        atomic_write_private(&self.current_request_path(), &bytes)
            .map_err(|err| ApplyError::Io(format!("could not queue update request: {err}")))?;
        Ok(request)
    }

    /// Atomically record the result of a helper-run update so the restarted
    /// daemon can perform a one-time audit record.
    pub fn operator_state_path(&self) -> Option<PathBuf> {
        self.inner
            .state_dir
            .as_ref()
            .map(|dir| dir.join("update-operator.json"))
    }
}

pub fn request_is_fresh(request: &UpdateRequest, now: u64) -> bool {
    request.schema == REQUEST_SCHEMA
        && is_valid_operation_id(&request.operation_id)
        && SemVer::parse_stable(&request.version).is_some()
        && now.saturating_sub(request.created_ms) <= REQUEST_TTL_MS
        && request.created_ms <= now.saturating_add(60_000)
}

pub fn is_valid_operation_id(id: &str) -> bool {
    id.len() == 16 && id.chars().all(|ch| ch.is_ascii_hexdigit())
}

/// Human-readable label used in a few internal status summaries.
pub fn phase_label(phase: &HelperPhase) -> &'static str {
    match phase {
        HelperPhase::Queued => "queued",
        HelperPhase::Starting => "starting",
        HelperPhase::Downloading => "downloading",
        HelperPhase::Verifying => "verifying",
        HelperPhase::BackingUp => "backing up",
        HelperPhase::Installing => "installing",
        HelperPhase::Restarting => "restarting Axion",
        HelperPhase::VerifyingService => "verifying the service",
        HelperPhase::RollingBack => "rolling back",
        HelperPhase::Succeeded => "updated",
        HelperPhase::Failed => "failed",
        HelperPhase::RolledBack => "failed and rolled back",
        HelperPhase::Interrupted => "interrupted",
    }
}

/// Parse the optional `name=value` fields from an install.sh progress line.
pub fn parse_progress_line(line: &str) -> Option<(String, Option<String>)> {
    let rest = line.trim().strip_prefix("progress ")?;
    let (phase, detail) = match rest.split_once(' ') {
        Some((phase, detail)) => (
            phase.trim(),
            Some(detail.trim().chars().take(500).collect::<String>()),
        ),
        None => (rest.trim(), None),
    };
    if phase.is_empty() || !phase.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_') {
        return None;
    }
    Some((
        phase.to_string(),
        detail.filter(|detail| !detail.is_empty()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn release_json(tag: &str, assets: &[&str]) -> Vec<u8> {
        let assets: Vec<Value> = assets
            .iter()
            .map(|name| serde_json::json!({"name": name}))
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "tag_name": tag,
            "body": "Notes <b>safe</b>\u{0007}",
            "published_at": "2026-12-29T00:00:00Z",
            "draft": false,
            "prerelease": false,
            "assets": assets,
            "html_url": "https://evil.example/not-used"
        }))
        .unwrap()
    }

    #[test]
    fn semver_orders_prereleases_before_stable() {
        let rc = SemVer::parse("2.2.0-rc.1").unwrap();
        let stable = SemVer::parse("2.2.0").unwrap();
        assert!(rc < stable);
        assert!(stable < SemVer::parse("2.2.1").unwrap());
        assert!(SemVer::parse("2.1.0").unwrap() < rc);
        assert!(SemVer::parse_stable("v2.2.0").is_some());
        assert!(SemVer::parse_stable("2.2.0-rc.1").is_none());
        assert!(SemVer::parse_stable("2.2").is_none());
    }

    #[test]
    fn release_selection_requires_signed_assets_for_this_platform() {
        let current = SemVer::parse("2.1.0").unwrap();
        let arch = match release_arch() {
            Some(arch) => arch,
            None => return,
        };
        let archive = format!("axion-v2.2.0-linux-{arch}.tar.gz");
        let (info, available) = parse_release(
            &release_json(
                "v2.2.0",
                &[
                    archive.as_str(),
                    "manifest.json",
                    "manifest.json.sig",
                    "SHA256SUMS",
                ],
            ),
            &current,
        )
        .unwrap();
        assert!(available);
        assert!(info.installable);
        assert_eq!(info.version, "2.2.0");
        assert_eq!(
            info.release_url,
            "https://github.com/braydos-h/Axion/releases/tag/v2.2.0"
        );
        assert!(!info.notes.contains('\u{0007}'));

        let (info, available) =
            parse_release(&release_json("v2.2.0", &[archive.as_str()]), &current).unwrap();
        assert!(available);
        assert!(!info.installable);
        assert!(info.reason.unwrap_or_default().contains("manifest.json"));

        let (info, available) = parse_release(&release_json("v2.0.0", &[]), &current).unwrap();
        assert!(!available);
        assert_eq!(info.version, "2.0.0");
    }

    #[test]
    fn release_selection_rejects_prereleases_and_unsigned_tags() {
        let current = SemVer::parse("2.1.0").unwrap();
        let payload = serde_json::to_vec(&serde_json::json!({
            "tag_name": "v2.2.0-rc.1",
            "body": "",
            "draft": false,
            "prerelease": false,
            "assets": []
        }))
        .unwrap();
        assert!(parse_release(&payload, &current).is_err());
        let payload = serde_json::to_vec(&serde_json::json!({
            "tag_name": "latest",
            "body": "",
            "draft": false,
            "prerelease": false,
            "assets": []
        }))
        .unwrap();
        assert!(parse_release(&payload, &current).is_err());
    }

    #[test]
    fn notes_are_sanitized_and_bounded() {
        let (notes, truncated) = sanitize_notes(Some("hello\r\n\u{0000}world"));
        assert_eq!(notes, "hello\nworld");
        assert!(!truncated);
        let huge = "x".repeat(MAX_NOTES_CHARS + 10);
        let (notes, truncated) = sanitize_notes(Some(&huge));
        assert_eq!(notes.chars().count(), MAX_NOTES_CHARS);
        assert!(truncated);
    }

    #[test]
    fn progress_lines_are_restricted() {
        assert_eq!(
            parse_progress_line("progress downloading Fetching release"),
            Some(("downloading".into(), Some("Fetching release".into())))
        );
        assert_eq!(
            parse_progress_line("progress verifying"),
            Some(("verifying".into(), None))
        );
        assert!(parse_progress_line("something else").is_none());
        assert!(parse_progress_line("progress Bad; rm -rf /").is_none());
    }

    fn serve_once(response: String) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        (format!("http://{addr}/releases/latest"), handle)
    }

    fn test_options(dir: &Path, api_url: String) -> UpdateOptions {
        UpdateOptions {
            api_url,
            request_dir: dir.join("requests"),
            helper_state_dir: dir.join("state"),
            installer_path: dir.join("install.sh"),
        }
    }

    #[test]
    fn check_fetches_release_and_persists_cache_without_automatic_calls() {
        let arch = match release_arch() {
            Some(arch) => arch,
            None => return,
        };
        let archive = format!("axion-v9.9.9-linux-{arch}.tar.gz");
        let body = release_json(
            "v9.9.9",
            &[
                archive.as_str(),
                "manifest.json",
                "manifest.json.sig",
                "SHA256SUMS",
            ],
        );
        let (api_url, server) = serve_once(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8(body).unwrap()
        ));
        let dir = std::env::temp_dir().join(format!("axion-updates-fetch-{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let options = test_options(&dir, api_url);
        let service = UpdateService::new(Some(&dir), options.clone());
        assert!(!service.background_check_due(&UpdatesConfig::default()));
        assert!(service.background_check_due(&UpdatesConfig {
            auto_check: true,
            check_interval_hours: 24
        }));
        let result = service.check_blocking().unwrap();
        server.join().unwrap();
        assert!(result.update_available);
        assert_eq!(result.latest.unwrap().version, "9.9.9");
        assert!(!service.background_check_due(&UpdatesConfig {
            auto_check: true,
            check_interval_hours: 24
        }));
        assert!(dir.join(CHECK_CACHE_FILE_NAME).is_file());

        // A fresh service (new daemon process) sees the persisted last check.
        let restarted = UpdateService::new(Some(&dir), options);
        let snapshot = restarted.snapshot();
        assert!(snapshot.result.last_checked_ms.is_some());
        assert_eq!(snapshot.result.latest.unwrap().version, "9.9.9");
        assert!(snapshot.result.update_available);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limited_responses_set_a_retry_time() {
        let (api_url, server) = serve_once(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nRetry-After: 120\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
        );
        let dir = std::env::temp_dir().join(format!("axion-updates-rate-{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let service = UpdateService::new(Some(&dir), test_options(&dir, api_url));
        let failure = service.check_blocking().unwrap_err();
        server.join().unwrap();
        assert!(failure.rate_limited_until_ms.is_some());
        let snapshot = service.snapshot();
        assert!(snapshot.result.rate_limited_until_ms.is_some());
        assert!(snapshot
            .result
            .error
            .unwrap_or_default()
            .contains("rate limit"));
        assert!(!service.background_check_due(&UpdatesConfig {
            auto_check: true,
            check_interval_hours: 1
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn check_uses_fixed_payload_and_cache_without_network() {
        let dir = std::env::temp_dir().join(format!("axion-updates-test-{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let arch = match release_arch() {
            Some(arch) => arch,
            None => return,
        };
        let archive = format!("axion-v2.2.0-linux-{arch}.tar.gz");
        let body = release_json(
            "v2.2.0",
            &[
                archive.as_str(),
                "manifest.json",
                "manifest.json.sig",
                "SHA256SUMS",
            ],
        );
        let current = SemVer::parse("2.1.0").unwrap();
        let (info, available) = parse_release(&body, &current).unwrap();
        assert!(available && info.installable);

        let options = UpdateOptions {
            request_dir: dir.join("requests"),
            helper_state_dir: dir.join("state"),
            installer_path: dir.join("install.sh"),
            ..Default::default()
        };
        fs::create_dir_all(&options.request_dir).unwrap();
        fs::create_dir_all(&options.helper_state_dir).unwrap();
        fs::write(&options.installer_path, "#!/bin/sh\n").unwrap();
        let service = UpdateService::new(Some(&dir), options);
        let build = SemVer::parse(&current_version()).unwrap();
        let target = format!("{}.{}.{}", build.major, build.minor, build.patch + 1);
        let request = UpdateRequest {
            schema: REQUEST_SCHEMA,
            operation_id: random_hex(8),
            version: target.clone(),
            created_ms: now_ms(),
        };
        assert!(request_is_fresh(&request, now_ms()));
        let mut stale = request.clone();
        stale.created_ms = now_ms().saturating_sub(REQUEST_TTL_MS + 1);
        assert!(!request_is_fresh(&stale, now_ms()));
        let mut bad = request.clone();
        bad.version = format!("../{target}");
        assert!(!request_is_fresh(&bad, now_ms()));

        // No helper marker: update requests fail closed without touching disk.
        let err = service.request_update(&target).unwrap_err();
        assert!(matches!(
            err,
            ApplyError::Conflict(_) | ApplyError::Unavailable(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
