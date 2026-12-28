//! Environment discovery and preflight checks shared by `axion doctor` and
//! the console's Capture & Enforcement / System screens.

use std::collections::{BTreeSet, HashMap};
use std::ffi::CStr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use serde::Serialize;

use crate::config::{CaptureBackend, Config, Mode};

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub index: u32,
    pub mac: String,
    pub mtu: u32,
    pub operstate: String,
    pub is_loopback: bool,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    pub uid: u32,
    pub euid: u32,
    pub is_root: bool,
    pub cap_net_raw: bool,
    pub cap_net_admin: bool,
    pub libpcap_present: bool,
    pub nft_present: bool,
    pub ip_present: bool,
    pub wireguard_available: bool,
    pub nfqueue_proc_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub title: String,
    /// pass | warn | fail | info
    pub status: String,
    pub detail: String,
    pub fix: Option<String>,
}

pub struct DoctorInputs<'a> {
    pub config: &'a Config,
    pub capture_running: bool,
    pub capture_error: Option<&'a str>,
    pub enforcement_running: bool,
    pub capture_source: Option<&'a str>,
    pub config_writable: bool,
    pub token_configured: bool,
    pub state_dir_writable: bool,
    /// True when the caller is the running service; false for a separate CLI
    /// preflight that cannot observe the service's live capture thread.
    pub runtime_checked: bool,
}

pub fn interfaces() -> Vec<InterfaceInfo> {
    let addrs = interface_addresses();
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let base = PathBuf::from("/sys/class/net").join(&name);
            let read = |file: &str| {
                std::fs::read_to_string(base.join(file))
                    .map(|text| text.trim().to_string())
                    .unwrap_or_default()
            };
            let flags =
                u32::from_str_radix(read("flags").trim_start_matches("0x"), 16).unwrap_or(0);
            let is_loopback = flags & 0x8 != 0 || name == "lo";
            let (ipv4, ipv6) = addrs.get(&name).cloned().unwrap_or_default();
            InterfaceInfo {
                index: std::ffi::CString::new(name.as_str())
                    .ok()
                    .map(|c| {
                        // SAFETY: if_nametoindex reads the NUL-terminated name only.
                        unsafe { libc::if_nametoindex(c.as_ptr()) }
                    })
                    .unwrap_or(0),
                mac: read("address"),
                mtu: read("mtu").parse().unwrap_or(0),
                operstate: read("operstate"),
                is_loopback,
                ipv4,
                ipv6,
                name,
            }
        })
        .collect()
}

pub fn capabilities() -> Capabilities {
    let uid = unsafe { libc::getuid() };
    let euid = unsafe { libc::geteuid() };
    let mut cap_eff: u64 = 0;
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(value) = line.strip_prefix("CapEff:") {
                cap_eff = u64::from_str_radix(value.trim(), 16).unwrap_or(0);
                break;
            }
        }
    }
    let cap_net_admin = cap_eff & (1 << 12) != 0;
    let cap_net_raw = cap_eff & (1 << 13) != 0;
    Capabilities {
        uid,
        euid,
        is_root: euid == 0,
        cap_net_raw: cap_net_raw || euid == 0,
        cap_net_admin: cap_net_admin || euid == 0,
        libpcap_present: crate::capture::libpcap::library_available(),
        nft_present: executable_in_path("nft"),
        ip_present: executable_in_path("ip"),
        wireguard_available: crate::wireguard::netlink::family_available().is_ok(),
        nfqueue_proc_present: std::path::Path::new("/proc/net/netfilter/nfnetlink_queue").exists(),
    }
}

/// Returns the queue numbers currently bound to a userspace listener, or an
/// error when the kernel proc file is unavailable.
pub fn nfqueue_bound_queues() -> Result<Vec<u16>, String> {
    let text = std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")
        .map_err(|err| format!("read nfnetlink_queue: {err}"))?;
    Ok(parse_bound_queues(&text))
}

/// `/proc/net/netfilter/nfnetlink_queue` has no header row in current Linux
/// kernels: each line starts with the queue number. Accept both header-less
/// and header-bearing samples safely by ignoring non-numeric first columns.
fn parse_bound_queues(text: &str) -> Vec<u16> {
    let mut queues = BTreeSet::new();
    for line in text.lines() {
        if let Some(queue) = line
            .split_whitespace()
            .next()
            .and_then(|first| first.parse::<u16>().ok())
        {
            queues.insert(queue);
        }
    }
    queues.into_iter().collect()
}

pub fn doctor(inputs: &DoctorInputs<'_>, interfaces: &[InterfaceInfo]) -> Vec<DoctorCheck> {
    let caps = capabilities();
    let mut checks = Vec::new();
    let mut push = |id: &str, title: &str, status: &str, detail: String, fix: Option<String>| {
        checks.push(DoctorCheck {
            id: id.to_string(),
            title: title.to_string(),
            status: status.to_string(),
            detail,
            fix,
        });
    };

    push(
        "platform",
        "Linux kernel",
        if cfg!(target_os = "linux") {
            "pass"
        } else {
            "fail"
        },
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        None,
    );

    let wants_capture = inputs.config.capture.pcap_file.is_some()
        || inputs.config.capture.backend != CaptureBackend::None;
    let needs_admin = inputs.config.general.mode == Mode::Enforce || inputs.enforcement_running;

    push(
        "cap_net_raw",
        "CAP_NET_RAW",
        if caps.cap_net_raw { "pass" } else if wants_capture || inputs.enforcement_running { "fail" } else { "info" },
        if caps.cap_net_raw {
            format!("available (euid {})", caps.euid)
        } else {
            "not available to this process; passive capture will fail".to_string()
        },
        (!caps.cap_net_raw).then(|| "sudo setcap cap_net_raw,cap_net_admin+eip /usr/local/bin/axion (or run the packaged systemd unit)".to_string()),
    );
    push(
        "cap_net_admin",
        "CAP_NET_ADMIN",
        if caps.cap_net_admin {
            "pass"
        } else if needs_admin {
            "fail"
        } else {
            "info"
        },
        if caps.cap_net_admin {
            "available; NFQUEUE binding is permitted".to_string()
        } else {
            "not available; inline NFQUEUE enforcement cannot bind".to_string()
        },
        (!caps.cap_net_admin)
            .then(|| "Grant CAP_NET_ADMIN when inline enforcement is required".to_string()),
    );

    let addresses = interfaces
        .iter()
        .map(|iface| format!("{} ({})", iface.name, iface.operstate))
        .collect::<Vec<_>>()
        .join(", ");
    push(
        "interfaces",
        "Network interfaces",
        if interfaces.is_empty() {
            "warn"
        } else {
            "pass"
        },
        if interfaces.is_empty() {
            "no interfaces were discovered under /sys/class/net".to_string()
        } else {
            addresses
        },
        None,
    );
    if inputs.config.capture.pcap_file.is_none()
        && inputs.config.capture.backend != CaptureBackend::None
    {
        let configured = &inputs.config.capture.interface;
        let found = interfaces.iter().any(|iface| &iface.name == configured);
        push(
            "capture_interface",
            "Configured capture interface",
            if found { "pass" } else { "fail" },
            if found {
                format!("{configured} exists")
            } else {
                format!("{configured} was not found")
            },
            (!found).then(|| "Choose an interface in Capture or set capture.interface".to_string()),
        );
    }

    let capture_status = if !inputs.runtime_checked {
        ("info", "separate CLI preflight cannot inspect the live service's capture thread; use the console or service logs".to_string())
    } else if inputs.capture_running {
        (
            "pass",
            format!(
                "capturing on {} with {} workers",
                inputs
                    .capture_source
                    .unwrap_or(inputs.config.capture.interface.as_str()),
                inputs.config.effective_worker_threads()
            ),
        )
    } else if let Some(error) = inputs.capture_error {
        ("fail", format!("capture stopped: {error}"))
    } else if inputs.enforcement_running {
        (
            "info",
            "inline NFQUEUE mode is active instead of passive capture".to_string(),
        )
    } else {
        ("warn", "capture is not running".to_string())
    };
    push(
        "capture_runtime",
        "Capture runtime",
        capture_status.0,
        capture_status.1,
        (inputs.runtime_checked
            && !inputs.capture_running
            && inputs.capture_error.is_none()
            && !inputs.enforcement_running)
            .then(|| {
                "Start capture from Capture & Enforcement after fixing capabilities/permissions"
                    .to_string()
            }),
    );

    push(
        "libpcap",
        "libpcap (optional backend)",
        if caps.libpcap_present {
            "pass"
        } else if inputs.config.capture.backend == CaptureBackend::Libpcap {
            "fail"
        } else {
            "info"
        },
        if caps.libpcap_present {
            "runtime-loaded libpcap is available".to_string()
        } else {
            "libpcap.so not found; AF_PACKET is still available".to_string()
        },
        (!caps.libpcap_present).then(|| {
            "Install libpcap0.8t64 (Ubuntu 24.04) or use backend = \"af_packet\"".to_string()
        }),
    );

    let queues = nfqueue_bound_queues();
    let configured_queue = inputs.config.firewall.queue_num;
    let queue_bound = queues
        .as_ref()
        .ok()
        .is_some_and(|bound| bound.contains(&configured_queue));
    push(
        "nfqueue_module",
        "nfnetlink_queue module",
        if caps.nfqueue_proc_present { "pass" } else { "fail" },
        if caps.nfqueue_proc_present {
            match &queues {
                Ok(bound) if bound.is_empty() => "available; no userspace queue is currently bound".to_string(),
                Ok(bound) => format!("available; bound queues: {bound:?}"),
                Err(err) => err.clone(),
            }
        } else {
            "/proc/net/netfilter/nfnetlink_queue is unavailable".to_string()
        },
        (!caps.nfqueue_proc_present).then(|| "Load nfnetlink_queue (modprobe nfnetlink_queue) or use a kernel with NFQUEUE support".to_string()),
    );
    push(
        "nft",
        "nftables CLI",
        if caps.nft_present { "pass" } else { "warn" },
        if caps.nft_present {
            "nft is available for installing queue rules".to_string()
        } else {
            "nft not found on PATH; install nftables to manage queue rules".to_string()
        },
        (!caps.nft_present)
            .then(|| "Install nftables and use scripts/install-nfqueue.sh".to_string()),
    );
    let wg = &inputs.config.wireguard;
    let wg_missing = [
        (!caps.wireguard_available).then_some("kernel wireguard generic-netlink family"),
        (!caps.ip_present).then_some("ip (iproute2)"),
        (wg.nat && !caps.nft_present).then_some("nft (nftables)"),
        (!caps.cap_net_admin).then_some("CAP_NET_ADMIN"),
        (!inputs.state_dir_writable).then_some("writable state directory"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let wg_ready = wg_missing.is_empty();
    push(
        "wireguard",
        "WireGuard ingress",
        if wg_ready {
            "pass"
        } else if wg.enabled {
            "fail"
        } else {
            "info"
        },
        if wg_ready {
            format!(
                "kernel WireGuard is available (interface {}, {}); enable [wireguard] to start ingress",
                wg.interface, wg.address
            )
        } else if wg.enabled {
            format!(
                "WireGuard is enabled but unavailable: missing {}",
                wg_missing.join(", ")
            )
        } else {
            format!(
                "WireGuard ingress is disabled; missing {}",
                wg_missing.join(", ")
            )
        },
        (!wg_ready && wg.enabled).then(|| {
            "Grant CAP_NET_ADMIN, load the wireguard kernel module, install iproute2/nftables, and configure a writable state directory".to_string()
        }),
    );
    if inputs.enforcement_running {
        push(
            "nfqueue_bound",
            "NFQUEUE queue bound",
            if queue_bound { "pass" } else { "warn" },
            if queue_bound {
                format!("queue {configured_queue} is bound to userspace")
            } else {
                format!("queue {configured_queue} is not visible in procfs; delivery may be broken")
            },
            (!queue_bound)
                .then(|| "Restart inline mode or check the kernel queue configuration".to_string()),
        );
    } else if inputs.config.general.mode == Mode::Enforce {
        push(
            "nfqueue_bound",
            "NFQUEUE queue bound",
            "fail",
            "enforce mode is configured but no enforcement loop is running".to_string(),
            Some("Start inline enforcement or switch to monitor mode".to_string()),
        );
    }
    push(
        "fail_policy",
        "Fail-open configuration",
        if inputs.config.firewall.fail_open {
            "warn"
        } else {
            "info"
        },
        if inputs.config.firewall.fail_open {
            "kernel fail-open is enabled; queued traffic is accepted if userspace stalls or the queue fills. nftables rules should also include `bypass`."
                .to_string()
        } else {
            "kernel fail-open is disabled; queued traffic can be dropped if Axion or the queue stalls. Use a maintenance path that bypasses the queue."
                .to_string()
        },
        Some("This is a deployment choice, not an automatic failure.".to_string()),
    );

    push(
        "config",
        "Configuration",
        if inputs.config_writable {
            "pass"
        } else {
            "info"
        },
        if inputs.config_writable {
            "configuration file is writable by the service; console edits can be applied"
                .to_string()
        } else {
            "configuration file is read-only; edit it on the host or make it writable".to_string()
        },
        (!inputs.config_writable).then(|| {
            "Set ownership/permissions or use the packaged systemd unit's writable config path"
                .to_string()
        }),
    );
    push(
        "auth",
        "Management authentication",
        if inputs.token_configured {
            "pass"
        } else {
            "warn"
        },
        if inputs.token_configured {
            "api.token is configured; management mutations require authentication".to_string()
        } else {
            "no api.token is configured; the console is read-only and mutations are rejected"
                .to_string()
        },
        (!inputs.token_configured)
            .then(|| "Set api.token in the configuration file and restart Axion".to_string()),
    );
    push(
        "state_dir",
        "Persistent state",
        if inputs.state_dir_writable {
            "pass"
        } else {
            "warn"
        },
        if inputs.state_dir_writable {
            "state directory is writable; backups, jobs and audit logs persist".to_string()
        } else {
            "state directory is unavailable; persistence and PCAP jobs are limited to memory/temp"
                .to_string()
        },
        None,
    );
    checks
}

fn interface_addresses() -> HashMap<String, (Vec<String>, Vec<String>)> {
    let mut map: HashMap<String, (Vec<String>, Vec<String>)> = HashMap::new();
    // SAFETY: getifaddrs allocates a linked list that is released with freeifaddrs.
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return map;
    }
    let mut current = head;
    while !current.is_null() {
        let ifa = unsafe { &*current };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .to_string();
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            match family {
                libc::AF_INET => {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                    map.entry(name.clone()).or_default().0.push(ip.to_string());
                }
                libc::AF_INET6 => {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    map.entry(name).or_default().1.push(ip.to_string());
                }
                _ => {}
            }
        }
        current = ifa.ifa_next;
    }
    // SAFETY: head is the list returned by getifaddrs.
    unsafe { libc::freeifaddrs(head) };
    for (ipv4, ipv6) in map.values_mut() {
        ipv4.sort();
        ipv4.dedup();
        ipv6.sort();
        ipv6.dedup();
    }
    map
}

fn executable_in_path(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(candidate) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Debug, Clone, Serialize)]
pub struct HostMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub source: String,
}

fn parse_meminfo_kb(text: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    let mut free = None;
    let mut buffers = None;
    let mut cached = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next()?;
        let value = parts.next().and_then(|v| v.parse::<u64>().ok());
        match key {
            "MemTotal:" => total = value,
            "MemAvailable:" => available = value,
            "MemFree:" => free = value,
            "Buffers:" => buffers = value,
            "Cached:" => cached = value,
            _ => {}
        }
    }
    let total = total?;
    let available = available.or_else(|| {
        Some(
            free.unwrap_or(0)
                .saturating_add(buffers.unwrap_or(0))
                .saturating_add(cached.unwrap_or(0)),
        )
    })?;
    Some((total, available))
}

/// Host memory from /proc/meminfo (Linux). Falls back to zeros when the file
/// is unavailable (for example in an unusual container), never invented data.
pub fn read_host_memory() -> HostMemory {
    match std::fs::read_to_string("/proc/meminfo") {
        Ok(text) => match parse_meminfo_kb(&text) {
            Some((total_kb, available_kb)) => HostMemory {
                total_bytes: total_kb.saturating_mul(1024),
                available_bytes: available_kb.saturating_mul(1024),
                source: "/proc/meminfo".to_string(),
            },
            None => HostMemory {
                total_bytes: 0,
                available_bytes: 0,
                source: "unavailable".to_string(),
            },
        },
        Err(_) => HostMemory {
            total_bytes: 0,
            available_bytes: 0,
            source: "unavailable".to_string(),
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SmallVpsProfile {
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    pub memory_source: String,
    pub configured_max_flows: usize,
    pub recommended_max_flows: usize,
    pub configured_max_reassembly_bytes: usize,
    pub recommended_max_reassembly_bytes: usize,
    pub configured_queue_capacity: usize,
    pub recommended_queue_capacity: usize,
    pub configured_event_capacity: usize,
    pub recommended_event_capacity: usize,
    pub configured_history_seconds: usize,
    pub recommended_history_seconds: usize,
    pub estimated_flow_working_set_bytes: u64,
    pub configured_worst_case_reassembly_bytes: u64,
    pub memory_budget_exceeded: bool,
    pub notes: Vec<String>,
}

/// Derive conservative small-VPS limits from available host memory. Leaves at
/// least half of available memory for the OS/other services and uses a
/// conservative per-flow working-set estimate; these are recommendations shown
/// in readiness/diagnostics, never silently written to config.
pub fn small_vps_profile(config: &Config, memory: &HostMemory) -> SmallVpsProfile {
    const ESTIMATED_FLOW_BYTES: u64 = 16 * 1024;
    let available = memory.available_bytes.max(1);
    let working_budget = available / 2;
    let recommended_max_flows = (working_budget / ESTIMATED_FLOW_BYTES).clamp(256, 50_000) as usize;
    let recommended_max_reassembly_bytes = crate::protocols::MAX_INSPECT_BYTES;
    let recommended_queue_capacity = (recommended_max_flows / 4).clamp(256, 4_096);
    let recommended_event_capacity = (recommended_max_flows / 8).clamp(128, 2_048);
    let recommended_history_seconds = 60usize;
    let worst_case = (config.general.max_flows as u64)
        .saturating_mul(config.general.max_reassembly_bytes as u64)
        .saturating_mul(2);
    let memory_budget_exceeded = memory.available_bytes > 0 && worst_case > memory.available_bytes;
    let mut notes = Vec::new();
    if memory.available_bytes == 0 {
        notes.push(
            "Host memory information is unavailable; using conservative advisory limits only."
                .to_string(),
        );
    } else {
        notes.push(format!(
            "Available host memory is {:.1} MiB (total {:.1} MiB); recommendations reserve at least half for the OS and other services.",
            memory.available_bytes as f64 / 1_048_576.0,
            memory.total_bytes as f64 / 1_048_576.0
        ));
    }
    if memory_budget_exceeded {
        notes.push(format!(
            "Configured worst-case reassembly budget is {:.1} GiB (max_flows × max_reassembly_bytes × 2), above available host memory. Lower max_flows/max_reassembly_bytes for a small VPS or verify measured RSS under load.",
            worst_case as f64 / 1_073_741_824.0
        ));
    }
    SmallVpsProfile {
        memory_total_bytes: memory.total_bytes,
        memory_available_bytes: memory.available_bytes,
        memory_source: memory.source.clone(),
        configured_max_flows: config.general.max_flows,
        recommended_max_flows,
        configured_max_reassembly_bytes: config.general.max_reassembly_bytes,
        recommended_max_reassembly_bytes,
        configured_queue_capacity: config.capture.queue_capacity,
        recommended_queue_capacity,
        configured_event_capacity: config.general.event_capacity,
        recommended_event_capacity,
        configured_history_seconds: config.telemetry.history_seconds,
        recommended_history_seconds,
        estimated_flow_working_set_bytes: ESTIMATED_FLOW_BYTES,
        configured_worst_case_reassembly_bytes: worst_case,
        memory_budget_exceeded,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_total_and_available_with_fallback() {
        let sample =
            "MemTotal:        1024 kB\nMemFree:          100 kB\nMemAvailable:     512 kB\n";
        assert_eq!(parse_meminfo_kb(sample), Some((1024, 512)));
        let legacy = "MemTotal: 2048 kB\nMemFree: 256 kB\nBuffers: 64 kB\nCached: 128 kB\n";
        assert_eq!(parse_meminfo_kb(legacy), Some((2048, 448)));
        assert_eq!(parse_meminfo_kb("not meminfo"), None);
    }

    #[test]
    fn small_vps_profile_derives_bounded_limits_from_memory() {
        let config = Config::default();
        let memory = HostMemory {
            total_bytes: 1024 * 1024 * 1024,
            available_bytes: 640 * 1024 * 1024,
            source: "test".to_string(),
        };
        let profile = small_vps_profile(&config, &memory);
        assert!(profile.recommended_max_flows >= 256);
        assert!(profile.recommended_max_flows <= 50_000);
        assert_eq!(
            profile.recommended_max_reassembly_bytes,
            crate::protocols::MAX_INSPECT_BYTES
        );
        assert!(profile.recommended_queue_capacity <= 4_096);
        assert!(
            profile.memory_budget_exceeded,
            "default 100k flows x 256 KiB exceeds 640 MiB"
        );
        assert!(profile.notes.join(" ").contains("worst-case"));
        let small = small_vps_profile(
            &config,
            &HostMemory {
                total_bytes: 512 * 1024 * 1024,
                available_bytes: 0,
                source: "unavailable".to_string(),
            },
        );
        assert!(!small.memory_budget_exceeded);
        assert!(small.notes.join(" ").contains("unavailable"));
    }

    #[test]
    fn parses_bound_queues_including_queue_zero() {
        // Header-less kernel format: queue 0 is the first line and must not be skipped.
        let sample = "0 12345 0 0 2 0 0\n7 23456 1 0 2 0 0\n";
        assert_eq!(parse_bound_queues(sample), vec![0, 7]);
        // Tolerate a header row if a future kernel adds one.
        let heuristic = "# queue num\n0 12345 0 0 2 0 0\n";
        assert_eq!(parse_bound_queues(heuristic), vec![0]);
    }
}
