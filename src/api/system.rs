//! System, diagnostics, logs, audit, capture/enforcement control endpoints.

use std::collections::BTreeMap;
use std::sync::Arc;

use std::time::Duration;

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use toml_edit::{DocumentMut, Item};

use crate::config::{Action, Mode};
use crate::diagnostics::{self, DoctorInputs};
use crate::runtime::Runtime;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/system/about", get(about))
        .route("/api/v1/system/doctor", get(doctor_endpoint))
        .route("/api/v1/system/interfaces", get(interfaces_endpoint))
        .route("/api/v1/system/logs", get(logs))
        .route("/api/v1/system/audit", get(audit_log))
        .route("/api/v1/system/diagnostics", get(diagnostics_bundle))
        .route("/api/v1/system/operations", get(operations_endpoint))
        .route("/api/v1/capture", get(capture_endpoint))
        .route("/api/v1/capture/start", post(capture_start))
        .route("/api/v1/capture/stop", post(capture_stop))
        .route("/api/v1/capture/restart", post(capture_restart))
        .route("/api/v1/capture/configure", post(capture_configure))
        .route("/api/v1/enforcement", get(enforcement_endpoint))
        .route("/api/v1/enforcement/start", post(enforcement_start))
        .route("/api/v1/enforcement/stop", post(enforcement_stop))
        .route("/api/v1/enforcement/restart", post(enforcement_restart))
        .route("/api/v1/enforcement/mode", post(set_mode_v1))
        .route("/api/v1/enforcement/dry-run", post(set_dry_run_v1))
        .route("/api/v1/enforcement/disarm", post(disarm))
        .route("/api/v1/enforcement/impact", get(impact))
        .route("/api/v1/readiness", get(readiness_endpoint))
        .route("/api/v1/readiness/test", post(readiness_test))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
}

fn audit(
    runtime: &Runtime,
    auth: &AuthInfo,
    action: &str,
    target: &str,
    summary: String,
    result: &str,
) {
    runtime.audit.record(
        &auth.actor,
        action,
        target,
        summary,
        result,
        auth.remote.clone(),
    );
}

fn about_json() -> Value {
    json!({
        "name": "Axion",
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("AXION_GIT_COMMIT"),
        "target": format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        "license": "GPL-3.0-only",
        "repository": "https://github.com/braydos-h/Axion",
        "releases": "https://github.com/braydos-h/Axion/releases",
        "debug": cfg!(debug_assertions),
        "outbound_update_check": false,
    })
}

async fn about(State(state): State<ApiState>) -> Json<Value> {
    let mut value = about_json();
    value["mode"] = json!(state.engine.mode().to_string());
    value["demo_only"] = json!(state.demo_only);
    value["outbound_update_check"] = json!(state.engine.config().updates.auto_check);
    value["manual_update_check"] = json!(true);
    Json(value)
}

async fn interfaces_endpoint(State(_state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let interfaces = tokio::task::spawn_blocking(diagnostics::interfaces)
        .await
        .map_err(|err| ApiError::internal(format!("interface enumeration failed: {err}")))?;
    Ok(Json(json!({"interfaces": interfaces})))
}

fn doctor_checks(
    runtime: &Runtime,
) -> (
    Vec<diagnostics::DoctorCheck>,
    Vec<diagnostics::InterfaceInfo>,
    diagnostics::Capabilities,
) {
    let config = runtime.engine.config();
    let interfaces = diagnostics::interfaces();
    let capabilities = diagnostics::capabilities();
    let capture = runtime.capture_state();
    let enforcement = runtime.enforcement_running();
    let checks = diagnostics::doctor(
        &DoctorInputs {
            config: &config,
            capture_running: capture.running,
            capture_error: capture.last_error.as_deref(),
            enforcement_running: enforcement,
            capture_source: Some(capture.source.as_str()),
            config_writable: runtime.config_writable,
            token_configured: config.api.token.is_some(),
            state_dir_writable: runtime.state_dir.is_some(),
            runtime_checked: true,
        },
        &interfaces,
    );
    (checks, interfaces, capabilities)
}

async fn doctor_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || {
        let (checks, interfaces, capabilities) = doctor_checks(&runtime);
        let wireguard = runtime
            .wireguard
            .snapshot(&runtime.engine.config().wireguard, true);
        json!({
            "checks": checks,
            "interfaces": interfaces,
            "capabilities": capabilities,
            "capture": runtime.capture_state(),
            "enforcement": runtime.enforcement_state(),
            "wireguard": wireguard,
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("doctor failed: {err}")))?;
    Ok(Json(value))
}

fn backend_display(backend: crate::config::CaptureBackend) -> &'static str {
    use crate::config::CaptureBackend;
    match backend {
        CaptureBackend::Auto => "auto",
        CaptureBackend::AfPacket => "af_packet",
        CaptureBackend::Libpcap => "libpcap",
        CaptureBackend::None => "none",
    }
}

fn hostname_or_placeholder() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "your-server".to_string())
}

fn ipv4_forward_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|text| text.trim() == "1")
        .unwrap_or(false)
}

fn readiness_check(id: &str, status: &str, detail: impl Into<String>) -> Value {
    json!({"id": id, "status": status, "detail": detail.into()})
}

pub(crate) fn readiness_value(runtime: &Runtime) -> Value {
    let engine = &runtime.engine;
    let config = engine.config();
    let policy = engine.rules().snapshot();
    let metrics = engine.telemetry().metrics.snapshot(engine.active_flows());
    let capture = runtime.capture_state();
    let enforcement = runtime.enforcement_state();
    let capabilities = diagnostics::capabilities();
    let host_memory = diagnostics::read_host_memory();
    let vps_profile = diagnostics::small_vps_profile(&config, &host_memory);
    let configured_mode = config.general.mode.to_string();
    let effective_mode = engine.mode().to_string();
    let configured_dry_run = config.general.dry_run;
    let effective_dry_run = engine.dry_run();
    let has_traffic = metrics.packets_total > 0 && metrics.last_packet_ms.is_some();
    let loss = metrics
        .capture_drops
        .saturating_add(metrics.queue_drops)
        .saturating_add(metrics.enforcement_errors);
    let enforcement_failed = runtime.enforcement_attached() && !enforcement.running;
    let observing = capture.running || enforcement.running;
    let setup_pending = config.general.setup_wizard;
    let api_only = config.capture.backend == crate::config::CaptureBackend::None
        && config.capture.pcap_file.is_none()
        && !enforcement.running
        && !config.wireguard.enabled;
    let degraded = loss > 0;

    let mut state = if setup_pending {
        "setup_pending"
    } else if let Some(_err) = capture.last_error.as_deref() {
        "error"
    } else if enforcement_failed {
        "error"
    } else if engine.enforcement_active() {
        "enforcing"
    } else if enforcement.running && effective_mode == "enforce" && effective_dry_run {
        "inline_dry_run"
    } else if !observing {
        if api_only {
            "api_only"
        } else {
            "stopped"
        }
    } else if !has_traffic {
        "waiting_for_traffic"
    } else if degraded {
        "degraded"
    } else {
        "monitoring"
    };

    let mut checks = Vec::new();
    checks.push(readiness_check(
        "setup",
        if setup_pending { "fail" } else { "pass" },
        if setup_pending {
            "first-boot setup has not been completed"
        } else {
            "setup flag cleared"
        },
    ));
    checks.push(readiness_check(
        "config",
        "pass",
        format!(
            "configuration valid; policy version {}; {} rules; {} endpoint policies",
            policy.version,
            policy.rules.rule_count(),
            config.endpoint_policies.len()
        ),
    ));
    let capture_check = if enforcement_failed {
        "fail"
    } else if observing {
        "pass"
    } else if api_only {
        "warn"
    } else {
        "fail"
    };
    checks.push(readiness_check(
        "observation_path",
        capture_check,
        if enforcement_failed {
            format!(
                "NFQUEUE verdict loop stopped unexpectedly (queue {}); enforcement capability was revoked — inspect logs and re-arm after fixing",
                enforcement.queue_num
            )
        } else if capture.running {
            format!("passive capture running on {}", capture.source)
        } else if enforcement.running {
            format!(
                "inline NFQUEUE attached (queue {}, fail_open={})",
                enforcement.queue_num, enforcement.fail_open
            )
        } else if api_only {
            "API-only mode: no capture path is active".to_string()
        } else {
            format!(
                "no observation path is active; backend={}",
                backend_display(config.capture.backend)
            )
        },
    ));
    let privileges_status = if config.general.mode == crate::config::Mode::Enforce
        || enforcement.running
        || config.wireguard.enabled
    {
        if capabilities.cap_net_admin || capabilities.is_root {
            "pass"
        } else {
            "fail"
        }
    } else if capabilities.cap_net_raw || capabilities.is_root {
        "pass"
    } else {
        "fail"
    };
    checks.push(readiness_check(
        "privileges",
        privileges_status,
        format!(
            "root={} cap_net_raw={} cap_net_admin={}; required capabilities depend on enabled mode/features",
            capabilities.is_root, capabilities.cap_net_raw, capabilities.cap_net_admin
        ),
    ));
    checks.push(readiness_check(
        "traffic_observed",
        if has_traffic { "pass" } else { "fail" },
        match metrics.last_packet_ms {
            Some(ts) => format!(
                "{} packets observed; last packet {} ms ago",
                metrics.packets_total,
                engine.now_ms().saturating_sub(ts)
            ),
            None => "no packets have reached the engine yet; open Visibility Check or send traffic through the selected path".to_string(),
        },
    ));
    checks.push(readiness_check(
        "visibility_budget",
        if degraded { "warn" } else { "pass" },
        format!(
            "capture_drops={} queue_drops={} enforcement_errors={} budget_exhaustions={} parser_truncations={} flow_expirations={}",
            metrics.capture_drops,
            metrics.queue_drops,
            metrics.enforcement_errors,
            metrics.budget_exhaustions,
            metrics.parser_truncations,
            metrics.flow_expirations
        ),
    ));
    let bypass_ok = config.firewall.bypass_tcp_ports.contains(&22)
        || config
            .firewall
            .bypass_tcp_ports
            .contains(&config.api.bind.port());
    checks.push(readiness_check(
        "management_rescue",
        if bypass_ok { "pass" } else { "warn" },
        format!(
            "management bypass ports configured: {:?}; API port {}",
            config.firewall.bypass_tcp_ports,
            config.api.bind.port()
        ),
    ));
    checks.push(readiness_check(
        "memory_budget",
        if vps_profile.memory_budget_exceeded { "warn" } else { "pass" },
        format!(
            "available={} MiB; configured worst-case reassembly={} GiB; recommended max_flows={} max_reassembly_bytes={} queue_capacity={} event_capacity={} history_seconds={}",
            vps_profile.memory_available_bytes / 1_048_576,
            vps_profile.configured_worst_case_reassembly_bytes / 1_073_741_824,
            vps_profile.recommended_max_flows,
            vps_profile.recommended_max_reassembly_bytes,
            vps_profile.recommended_queue_capacity,
            vps_profile.recommended_event_capacity,
            vps_profile.recommended_history_seconds
        ),
    ));
    checks.push(readiness_check(
        "service_context",
        if runtime.config_writable || runtime.state_dir.is_some() {
            "pass"
        } else {
            "warn"
        },
        format!(
            "config_writable={} state_dir={}",
            runtime.config_writable,
            runtime
                .state_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unavailable".to_string())
        ),
    ));

    let gateway = ipv4_forward_enabled();
    let interface = if config.capture.interface.trim().is_empty() {
        "none".to_string()
    } else {
        config.capture.interface.clone()
    };
    let capture_source = engine.capture_source();
    let mut warnings = Vec::new();
    let gateway_configured = config.gateway.enabled;
    let gateway_status = if gateway_configured || runtime.gateway_effective_spec().is_some() {
        Some(crate::api::gateway::gateway_status_summary(runtime))
    } else {
        None
    };
    let mut gateway_ok = true;
    if gateway_configured {
        let summary = gateway_status.as_ref().expect("gateway summary computed");
        let helper_available = summary["helper_available"].as_bool().unwrap_or(false);
        let gateway_active = summary["status"]["active"].as_bool().unwrap_or(false);
        let pending = !summary["pending"].is_null();
        let drift = summary["drift"].as_bool().unwrap_or(false);
        let effective_matches = summary["effective_matches_configured"]
            .as_bool()
            .unwrap_or(false);
        let blockers = summary["blockers"]
            .as_array()
            .map(|items| items.len())
            .unwrap_or(0);
        let forwarding_ready = summary["zones"]["forwarding"]["ready"]
            .as_bool()
            .unwrap_or(false);
        gateway_ok = helper_available
            && gateway_active
            && effective_matches
            && !pending
            && !drift
            && blockers == 0
            && forwarding_ready;
        let gateway_check_status = if !helper_available {
            "fail"
        } else if pending {
            "warn"
        } else if gateway_active && effective_matches && !drift && blockers == 0 {
            "pass"
        } else {
            "fail"
        };
        checks.push(readiness_check(
            "gateway",
            gateway_check_status,
            if !helper_available {
                format!(
                    "gateway helper unavailable: {}",
                    summary["helper_error"].as_str().unwrap_or("socket not reachable")
                )
            } else if pending {
                format!(
                    "gateway transaction pending confirmation: revision {} expires in {} ms",
                    summary["pending"]["revision"].as_u64().unwrap_or(0),
                    summary["pending"]["remaining_ms"].as_u64().unwrap_or(0)
                )
            } else {
                format!(
                    "configured enabled={} active={} effective_matches_configured={} drift={} blockers={} revision configured={} effective={}",
                    gateway_configured,
                    gateway_active,
                    effective_matches,
                    drift,
                    blockers,
                    summary["configured_revision"].as_u64().unwrap_or(0),
                    summary["configured_effective_revision"].as_u64().unwrap_or(0)
                )
            },
        ));
        checks.push(readiness_check(
            "gateway_zones",
            if forwarding_ready && blockers == 0 {
                "pass"
            } else {
                "fail"
            },
            format!(
                "forwarding_ready={} unresolved_bindings={} overlapping_networks={} management_preserved={}",
                forwarding_ready,
                summary["zones"]["unresolved_bindings"]
                    .as_array()
                    .map(|items| items.len())
                    .unwrap_or(0),
                summary["zones"]["overlapping_networks"]
                    .as_array()
                    .map(|items| items.len())
                    .unwrap_or(0),
                summary["management"]["preserved"].as_bool().unwrap_or(false)
            ),
        ));
        if !helper_available {
            warnings.push(format!(
                "Configured gateway is inactive: privileged gateway helper unavailable ({}).",
                summary["helper_error"]
                    .as_str()
                    .unwrap_or("socket not reachable")
            ));
        } else if pending {
            warnings.push(format!(
                "Gateway revision {} is applied but awaiting explicit confirmation; automatic rollback is armed ({} ms remaining).",
                summary["pending"]["revision"].as_u64().unwrap_or(0),
                summary["pending"]["remaining_ms"].as_u64().unwrap_or(0)
            ));
        } else if drift {
            warnings.push(format!(
                "Gateway owned table drifted: {}. Restore last-known-good or reapply.",
                summary["drift_reason"]
                    .as_str()
                    .unwrap_or("structure changed")
            ));
        } else if !gateway_active
            && summary["status"]
                .get("last_good")
                .is_some_and(|v| !v.is_null())
        {
            warnings.push("Gateway has a confirmed last-known-good state that is not currently active/effective; restore it or run preview+apply+confirm.".to_string());
        }
        if let Some(items) = summary["warnings"].as_array() {
            for item in items.iter().take(6) {
                if let Some(text) = item.as_str() {
                    if text.contains("unresolved")
                        || text.contains("unassigned")
                        || text.contains("overlapping")
                        || text.contains("management")
                    {
                        warnings.push(text.to_string());
                    }
                }
            }
        }
    } else if let Some(summary) = &gateway_status {
        // Gateway disabled but a previous confirmed state exists: configured
        // vs effective mismatch is visible and not silently reported active.
        if summary["status"]["active"].as_bool().unwrap_or(false) {
            warnings.push("Gateway is disabled in configuration but a confirmed gateway table is still active; run rollback/restore-last-good or disable it via preview+apply.".to_string());
        }
    }
    if gateway_configured
        && !gateway_ok
        && (state == "monitoring"
            || state == "waiting_for_traffic"
            || state == "api_only"
            || state == "stopped")
    {
        state = "degraded";
    }
    if !gateway && !api_only {
        warnings.push(
            "This host is not forwarding IPv4 packets (net.ipv4.ip_forward=0). Traffic between other hosts that never traverses this host cannot be observed."
                .to_string(),
        );
    }
    if !api_only && !interface.eq_ignore_ascii_case("lo") {
        warnings.push(format!(
            "Only packets traversing {interface} are observable. Locally terminated sockets and traffic on other interfaces are invisible unless captured there."
        ));
    }
    if config.wireguard.enabled && !config.wireguard.capture_traffic {
        warnings.push(
            "WireGuard ingress is enabled but wireguard.capture_traffic=false; decrypted tunnel traffic is not inspected."
                .to_string(),
        );
    }
    if config.wireguard.enabled
        && !capture_source.contains(&config.wireguard.interface)
        && !enforcement.running
    {
        warnings.push(format!(
            "WireGuard interface {} is enabled but capture source is {capture_source}; decrypted traffic on the tunnel interface may be invisible.",
            config.wireguard.interface
        ));
    }
    if enforcement.running {
        warnings.push(
            "Inline verdicts happen after a flow reaches the queue; the first packets of a newly classified flow may already have passed."
                .to_string(),
        );
    }
    if vps_profile.memory_budget_exceeded {
        warnings.push(format!(
            "Configured worst-case reassembly budget ({} GiB) exceeds available host memory ({} MiB). Review the small-VPS profile in System → About & diagnostics and lower max_flows/max_reassembly_bytes.",
            vps_profile.configured_worst_case_reassembly_bytes / 1_073_741_824,
            vps_profile.memory_available_bytes / 1_048_576
        ));
    }

    let console_url = {
        let port = config.api.bind.port();
        let host = match config.api.bind.ip() {
            std::net::IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
            std::net::IpAddr::V6(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        format!("http://{host}:{port}/")
    };
    let ssh_forward_command = if config.api.bind.ip().is_loopback() {
        Some(format!(
            "ssh -N -L 127.0.0.1:{}:{}:{} {}",
            config.api.bind.port(),
            config.api.bind.ip(),
            config.api.bind.port(),
            hostname_or_placeholder()
        ))
    } else {
        None
    };

    let ready = !setup_pending
        && observing
        && has_traffic
        && capture.last_error.is_none()
        && !degraded
        && gateway_ok
        && !matches!(
            state,
            "error" | "stopped" | "api_only" | "waiting_for_traffic" | "degraded"
        );

    let next_action = match state {
        "setup_pending" => "Complete setup at the console URL (loopback or SSH-forwarded).".to_string(),
        "waiting_for_traffic" => format!(
            "Send harmless test traffic through {interface} or run the Visibility Check on the dashboard to see whether packets reach the engine."
        ),
        "api_only" => "Choose a capture interface in Setup/Capture or enable WireGuard ingress; API-only cannot inspect traffic.".to_string(),
        "inline_dry_run" => "Inline dry run is evaluating verdicts without dropping. Review Decision Trace and preview before arming enforcement.".to_string(),
        "enforcing" => "Enforcement is armed. Verify queue counters and keep the documented rescue/disarm path ready.".to_string(),
        "degraded" => "Dropped samples or enforcement errors were recorded. Reduce load, increase queue/buffer limits, or narrow the capture scope.".to_string(),
        "error" => capture
            .last_error
            .clone()
            .unwrap_or_else(|| "Data path error; check System diagnostics.".to_string()),
        "stopped" => "Start capture or attach the inline NFQUEUE backend.".to_string(),
        _ => "Monitoring traffic. Open Policies to preview what blocking would change.".to_string(),
    };

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ready": ready,
        "state": state,
        "next_action": next_action,
        "configured_mode": configured_mode,
        "effective_mode": effective_mode,
        "mode_configured": configured_mode,
        "mode_effective": effective_mode,
        "restart_pending": configured_mode != effective_mode
            || configured_dry_run != effective_dry_run
            || (config.general.mode == crate::config::Mode::Enforce && !engine.can_enforce()),
        "dry_run_configured": configured_dry_run,
        "dry_run_effective": effective_dry_run,
        "backend": engine.backend(),
        "configured_backend": backend_display(config.capture.backend),
        "interface": interface,
        "capture_source": capture_source,
        "capture": capture,
        "enforcement": enforcement,
        "console_url": console_url,
        "ssh_forward_command": ssh_forward_command,
        "traffic_check_available": observing,
        "last_packet_ms": metrics.last_packet_ms,
        "last_packet_age_ms": metrics.last_packet_ms.map(|ts| engine.now_ms().saturating_sub(ts)),
        "packets_total": metrics.packets_total,
        "bytes_total": metrics.bytes_total,
        "capture_drops": metrics.capture_drops,
        "queue_drops": metrics.queue_drops,
        "enforcement_errors": metrics.enforcement_errors,
        "parser_truncations": metrics.parser_truncations,
        "reassembly_truncations": metrics.reassembly_truncations,
        "budget_exhaustions": metrics.budget_exhaustions,
        "flow_expirations": metrics.flow_expirations,
        "ambiguities": metrics.ambiguities,
        "finalized_flows": metrics.finalized_flows,
        "finalized_dropped": metrics.finalized_dropped,
        "events_dropped": metrics.events_dropped,
        "fragment_drops": metrics.fragment_drops,
        "flow_reuses": metrics.flow_reuses,
        "host_memory": {
            "total_bytes": host_memory.total_bytes,
            "available_bytes": host_memory.available_bytes,
            "source": host_memory.source,
        },
        "small_vps_profile": vps_profile,
        "observed_scope": {
            "interface": interface,
            "backend": backend_display(config.capture.backend),
            "capture_source": capture_source,
            "gateway": gateway,
            "include_outgoing": config.capture.include_outgoing,
            "promiscuous": config.capture.promiscuous,
            "directions": if config.capture.include_outgoing { vec!["client_to_server", "server_to_client"] } else { vec!["client_to_server"] },
            "wireguard_tunnel": if config.wireguard.enabled { Some(config.wireguard.interface.clone()) } else { None },
        },
        "warnings": warnings,
        "checks": checks,
        "gateway": gateway_status,
        "limitations": [
            "Encrypted payloads are not decrypted; only observable metadata and decoded handshakes are classified.",
            "Readiness verifies this host's observation path; it cannot prove traffic that never traverses the selected interface or host.",
            "A healthy API or doctor exit code alone does not mean packets are reaching the engine."
        ],
    })
}

async fn readiness_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || readiness_value(&runtime))
        .await
        .map_err(|err| ApiError::internal(format!("readiness task failed: {err}")))?;
    Ok(Json(value))
}

#[cfg(target_os = "linux")]
fn bind_socket_to_interface(socket: &std::net::UdpSocket, interface: &str) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    let name = CString::new(interface)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid interface"))?;
    // SAFETY: fd is a valid open socket for the lifetime of `socket`; the
    // pointer and length refer to the NUL-terminated interface name.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn bind_socket_to_interface(
    _socket: &std::net::UdpSocket,
    _interface: &str,
) -> std::io::Result<()> {
    Ok(())
}

fn run_visibility_test(runtime: &Runtime) -> Value {
    let engine = &runtime.engine;
    let config = engine.config();
    let capture = runtime.capture_state();
    let enforcement = runtime.enforcement_state();
    if !(capture.running || enforcement.running) {
        return json!({
            "traversed": false,
            "error": "no observation path is active (capture or inline NFQUEUE); start monitoring before running the check",
            "hint": "Complete setup or start capture on the chosen interface, then retry."
        });
    }
    let before = engine.telemetry().metrics.snapshot(engine.active_flows());
    let interface = config.capture.interface.clone();
    let loopback_capture = interface.eq_ignore_ascii_case("lo");
    let destination = if loopback_capture {
        "127.0.0.1:9"
    } else {
        // RFC 5737 TEST-NET-1 documentation address; harmless, non-routable probe.
        "192.0.2.1:53"
    };
    let bind_result = match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => {
            let bind_outcome = if !loopback_capture {
                bind_socket_to_interface(&socket, &interface)
            } else {
                Ok(())
            };
            let addr: std::net::SocketAddr = destination
                .parse()
                .unwrap_or_else(|_| "192.0.2.1:53".parse().expect("valid test-net address"));
            let mut sent = 0u32;
            for _ in 0..3 {
                if socket.send_to(b"AXION-VISIBILITY-CHECK", addr).is_ok() {
                    sent += 1;
                }
            }
            Ok::<_, std::io::Error>((sent, bind_outcome.is_ok()))
        }
        Err(err) => Err(err),
    };
    std::thread::sleep(Duration::from_millis(350));
    let after = engine.telemetry().metrics.snapshot(engine.active_flows());
    let packets_delta = after.packets_total.saturating_sub(before.packets_total);
    let bytes_delta = after.bytes_total.saturating_sub(before.bytes_total);
    match bind_result {
        Ok((sent, bound_to_interface)) => json!({
            "traversed": packets_delta > 0,
            "packets_delta": packets_delta,
            "bytes_delta": bytes_delta,
            "datagrams_sent": sent,
            "interface": interface,
            "destination": destination,
            "loopback_capture": loopback_capture,
            "socket_bound_to_interface": bound_to_interface,
            "method": "harmless UDP probe to a documentation/RFC5737 or loopback discard port",
            "guided_check": "Generate ordinary traffic on the selected path (for example browse or run curl), then confirm Packets total and Last packet update.",
            "note": if packets_delta > 0 {
                "Packets reached the engine. This confirms the capture path, not that every path through this host is visible."
            } else {
                "No packets reached the engine. Check that the interface carries this host's traffic, that capture is running, and that permissions/capabilities are sufficient."
            },
        }),
        Err(err) => json!({
            "traversed": false,
            "error": format!("could not open a UDP socket for the visibility check: {err}"),
            "packets_delta": packets_delta,
            "bytes_delta": bytes_delta,
        }),
    }
}

async fn readiness_test(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || run_visibility_test(&runtime))
        .await
        .map_err(|err| ApiError::internal(format!("visibility test failed: {err}")))?;
    Ok(Json(value))
}

#[derive(Debug, Default, Deserialize)]
struct LogQuery {
    limit: Option<usize>,
    level: Option<String>,
}

async fn logs(
    State(state): State<ApiState>,
    Query(query): Query<LogQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let entries = runtime
        .logs
        .recent(query.limit.unwrap_or(300), query.level.as_deref());
    Ok(Json(json!({
        "entries": entries,
        "buffer_capacity_used": runtime.logs.len(),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
    action: Option<String>,
}

async fn audit_log(
    State(state): State<ApiState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    Ok(Json(json!({
        "entries": runtime
            .audit
            .recent(query.limit.unwrap_or(200), query.action.as_deref()),
        "dropped_writes": runtime.audit.dropped_writes(),
    })))
}

#[derive(Deserialize)]
struct OperationsQuery {
    history: Option<usize>,
}

async fn operations_endpoint(
    State(state): State<ApiState>,
    Query(query): Query<OperationsQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || {
        operational_metrics(&runtime, query.history.unwrap_or(1))
    })
    .await
    .map_err(|err| ApiError::internal(format!("operations snapshot failed: {err}")))?;
    Ok(Json(value))
}

fn operational_metrics(runtime: &Runtime, history: usize) -> Value {
    let engine = &runtime.engine;
    let flows = engine.flows();
    let metrics = &engine.telemetry().metrics;
    let active = flows.active_flows();
    let capacity = flows.capacity();
    let capture = runtime.capture_state();
    let enforcement = runtime.enforcement_state();
    let measurement_scope = if engine.replay_clock_enabled() || capture.source.starts_with("pcap:")
    {
        "offline_replay"
    } else if enforcement.running {
        "inline"
    } else if capture.running {
        "passive_live"
    } else {
        "no_capture"
    };
    json!({
        "schema_version": 1,
        "boot_id": runtime.boot_id,
        "generated_ms": crate::util::now_ms(),
        "measurement_scope": measurement_scope,
        "mode": engine.mode().to_string(),
        "enforcement_active": enforcement.active,
        "capture_running": capture.running,
        "capture_failed": capture.last_error.is_some(),
        "counters": metrics.current(active),
        "capture_queue": metrics.capture_queue(),
        "flow_table": {
            "active": active,
            "capacity": capacity,
            "occupancy": active as f64 / capacity as f64,
            "capacity_evictions": flows.capacity_evictions(),
            "finalized_classification": flows.finalized_classification(),
        },
        "samples": metrics.operations(history),
        "feedback_source": "console_local_review",
    })
}

async fn diagnostics_bundle(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let engine = runtime.engine.clone();
    let bundle = tokio::task::spawn_blocking(move || {
        let config = engine.config();
        let token_configured = config.api.token.is_some();
        let mut redacted = (*config).clone();
        redacted.api.token = None;
        redacted.integrations.pihole.password = None;
        let policy = engine.rules().snapshot();
        let (checks, interfaces, capabilities) = doctor_checks(&runtime);
        json!({
            "generated_ms": crate::util::now_ms(),
            "about": about_json(),
            "boot_id": runtime.boot_id,
            "config": redacted,
            "token_configured": token_configured,
            "config_path": runtime.config_path.display().to_string(),
            "config_writable": runtime.config_writable,
            "pihole_password_configured": config.integrations.pihole.password.is_some(),
            "state_dir": runtime.state_dir.as_ref().map(|p| p.display().to_string()),
            "policy_version": policy.version,
            "rules": policy.config.rules,
            "metrics": engine.telemetry().metrics.snapshot(engine.active_flows()),
            "operations": operational_metrics(&runtime, 60),
            "capture": runtime.capture_state(),
            "enforcement": runtime.enforcement_state(),
            "wireguard": runtime
                .wireguard
                .snapshot(&config.wireguard, false),
            "integrations": {
                "pihole": {
                    "health": runtime.integrations.health(),
                    "snapshot_available": runtime.integrations.snapshot().is_some(),
                }
            },
            "capabilities": capabilities,
            "interfaces": interfaces,
            "host_memory": diagnostics::read_host_memory(),
            "small_vps_profile": diagnostics::small_vps_profile(
                &config,
                &diagnostics::read_host_memory(),
            ),
            "doctor": checks,
            "logs": runtime.logs.recent(200, None),
            "audit": runtime.audit.recent(100, None),
            "redacted": true,
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("diagnostics failed: {err}")))?;
    Ok(Json(bundle))
}

async fn capture_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime.engine.config();
    let wg = &config.wireguard;
    let active_wg_interface = runtime.wireguard.active_interface();
    let capture_state = runtime.capture_state();
    let wg_capture_active =
        active_wg_interface.is_some() && wg.capture_traffic && capture_state.running;
    let effective_interface = if active_wg_interface.is_some() && wg.capture_traffic {
        active_wg_interface.clone()
    } else {
        Some(config.capture.interface.clone())
    };
    Ok(Json(json!({
        "state": capture_state,
        "config": config.capture,
        "backend": runtime.engine.backend(),
        "interfaces": diagnostics::interfaces(),
        "wireguard": {
            "enabled": wg.enabled,
            "running": runtime.wireguard.is_running(),
            "capture_traffic": wg.capture_traffic,
            "interface": effective_interface,
            "capture_active": wg_capture_active,
        },
    })))
}

async fn capture_start(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.start_capture())
        .await
        .map_err(|err| ApiError::internal(format!("capture task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "capture.start",
                "capture",
                "started passive capture".into(),
                "ok",
            );
            Ok(Json(json!({
                "state": runtime.capture_state(),
                "message": "capture started",
            })))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "capture.start",
                "capture",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

async fn capture_stop(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let stopped = tokio::task::spawn_blocking(move || rt.stop_capture())
        .await
        .map_err(|err| ApiError::internal(format!("capture task failed: {err}")))?;
    audit(
        &runtime,
        &auth,
        "capture.stop",
        "capture",
        if stopped {
            "stopped passive capture"
        } else {
            "capture was not running"
        }
        .to_string(),
        "ok",
    );
    Ok(Json(json!({
        "state": runtime.capture_state(),
        "stopped": stopped,
    })))
}

async fn capture_restart(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.restart_capture())
        .await
        .map_err(|err| ApiError::internal(format!("capture task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "capture.restart",
                "capture",
                "restarted passive capture".into(),
                "ok",
            );
            Ok(Json(json!({"state": runtime.capture_state()})))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "capture.restart",
                "capture",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

#[derive(Debug, Deserialize)]
struct CaptureConfigureRequest {
    interface: Option<String>,
    backend: Option<String>,
    promiscuous: Option<bool>,
    #[serde(default = "default_true")]
    restart: bool,
}

fn default_true() -> bool {
    true
}

async fn capture_configure(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<CaptureConfigureRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut doc: DocumentMut = super::policy::current_document(&runtime)?;
    if doc.get("capture").is_none() {
        doc["capture"] = Item::Table(toml_edit::Table::new());
    }
    if let Some(interface) = request.interface {
        let interface = interface.trim();
        if interface.is_empty()
            || interface.len() > 64
            || interface.chars().any(char::is_whitespace)
        {
            return Err(ApiError::bad_request("invalid interface name"));
        }
        doc["capture"]["interface"] = toml_edit::value(interface);
    }
    if let Some(backend) = request.backend {
        if !matches!(backend.as_str(), "auto" | "af_packet" | "libpcap" | "none") {
            return Err(ApiError::bad_request(
                "backend must be auto, af_packet, libpcap or none",
            ));
        }
        doc["capture"]["backend"] = toml_edit::value(backend);
    }
    if let Some(promiscuous) = request.promiscuous {
        doc["capture"]["promiscuous"] = toml_edit::value(promiscuous);
    }
    let was_running = runtime.capture_state().running;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(super::policy::map_apply_error)?;
    let mut restart_error = None;
    if request.restart && was_running {
        let rt = runtime.clone();
        match tokio::task::spawn_blocking(move || rt.restart_capture()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => restart_error = Some(format!("{err:#}")),
            Err(err) => restart_error = Some(format!("restart task failed: {err}")),
        }
    }
    runtime.audit.record(
        &auth.actor,
        "capture.configure",
        "capture",
        format!(
            "capture source updated; restart required: {}",
            outcome.restart_required.join(", ")
        ),
        if restart_error.is_some() {
            "error"
        } else {
            "ok"
        },
        auth.remote.clone(),
    );
    if let Some(error) = restart_error {
        return Err(ApiError::bad_request(format!(
            "configuration saved, but capture restart failed: {error}"
        )));
    }
    Ok(Json(json!({
        "outcome": outcome,
        "state": runtime.capture_state(),
    })))
}

async fn enforcement_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime.engine.config();
    let queues = diagnostics::nfqueue_bound_queues();
    Ok(Json(json!({
        "state": runtime.enforcement_state(),
        "queue_bound": queues.as_ref().ok().is_some_and(|q| q.contains(&config.firewall.queue_num)),
        "bound_queues": queues.unwrap_or_default(),
        "firewall": config.firewall,
        "backend": runtime.engine.backend(),
        "capture": runtime.capture_state(),
    })))
}

async fn enforcement_start(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.start_enforcement())
        .await
        .map_err(|err| ApiError::internal(format!("enforcement task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "enforcement.start",
                "nfqueue",
                "bound NFQUEUE and started verdict loop".into(),
                "ok",
            );
            Ok(Json(
                json!({"state": runtime.enforcement_state(), "capture": runtime.capture_state()}),
            ))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "enforcement.start",
                "nfqueue",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

async fn enforcement_stop(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let stopped = tokio::task::spawn_blocking(move || rt.stop_enforcement())
        .await
        .map_err(|err| ApiError::internal(format!("enforcement task failed: {err}")))?;
    audit(
        &runtime,
        &auth,
        "enforcement.stop",
        "nfqueue",
        if stopped {
            "detached NFQUEUE and stopped verdict loop"
        } else {
            "enforcement was not attached"
        }
        .to_string(),
        "ok",
    );
    Ok(Json(json!({"state": runtime.enforcement_state()})))
}

async fn enforcement_restart(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.restart_enforcement())
        .await
        .map_err(|err| ApiError::internal(format!("enforcement task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "enforcement.restart",
                "nfqueue",
                "restarted NFQUEUE enforcement".into(),
                "ok",
            );
            Ok(Json(json!({"state": runtime.enforcement_state()})))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "enforcement.restart",
                "nfqueue",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

#[derive(Debug, Deserialize)]
struct ModeRequestV1 {
    mode: String,
}

async fn set_mode_v1(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ModeRequestV1>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let mode = match request.mode.as_str() {
        "monitor" => Mode::Monitor,
        "enforce" => Mode::Enforce,
        other => return Err(ApiError::bad_request(format!("unknown mode {other:?}"))),
    };
    let before = runtime.engine.mode();
    runtime
        .engine
        .set_mode(mode)
        .map_err(|err| ApiError::conflict(format!("{err:#}")))?;
    audit(
        &runtime,
        &auth,
        "enforcement.mode",
        "mode",
        format!("mode changed from {before} to {mode}"),
        "ok",
    );
    Ok(Json(json!({
        "mode": runtime.engine.mode().to_string(),
        "dry_run": runtime.engine.dry_run(),
        "enforcement_active": runtime.engine.enforcement_active(),
    })))
}

#[derive(Debug, Deserialize)]
struct DryRunRequestV1 {
    enabled: bool,
}

async fn set_dry_run_v1(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<DryRunRequestV1>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let before = runtime.engine.dry_run();
    runtime.engine.set_dry_run(request.enabled);
    audit(
        &runtime,
        &auth,
        "enforcement.dry_run",
        "dry_run",
        format!("dry-run changed from {before} to {}", request.enabled),
        "ok",
    );
    Ok(Json(json!({
        "dry_run": runtime.engine.dry_run(),
        "enforcement_active": runtime.engine.enforcement_active(),
    })))
}

async fn disarm(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let before = runtime.engine.mode();
    runtime
        .engine
        .set_mode(Mode::Monitor)
        .map_err(|err| ApiError::internal(format!("{err:#}")))?;
    runtime.engine.set_dry_run(true);
    audit(
        &runtime,
        &auth,
        "enforcement.disarm",
        "mode",
        format!("emergency disarm: mode {before} -> monitor, dry-run enabled"),
        "ok",
    );
    Ok(Json(json!({
        "mode": runtime.engine.mode().to_string(),
        "dry_run": runtime.engine.dry_run(),
        "enforcement_active": runtime.engine.enforcement_active(),
        "message": "enforcement disarmed: monitor mode with dry-run enabled",
    })))
}

async fn impact(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let engine = runtime.engine.clone();
    let value = tokio::task::spawn_blocking(move || {
        let flows = engine.flows().snapshots(2_000);
        let mut top_rules: BTreeMap<String, usize> = BTreeMap::new();
        let mut would_drop = 0usize;
        let mut by_generation = 0usize;
        let mut sampled = 0usize;
        for flow in &flows {
            let action = match flow.action.as_str() {
                "drop" => Some(Action::Drop),
                "reject" => Some(Action::Reject),
                "allow" => Some(Action::Allow),
                "monitor" => Some(Action::Monitor),
                "log" => Some(Action::Log),
                _ => None,
            };
            if let Some(action) = action {
                if action.is_blocking() {
                    would_drop += 1;
                    *top_rules
                        .entry(flow.matched_rule.clone().unwrap_or_else(|| "policy default".into()))
                        .or_insert(0) += 1;
                    if flow.analysis_is_heuristic_generation() {
                        by_generation += 1;
                    }
                }
                sampled += 1;
            }
        }
        json!({
            "window_ms": 300_000,
            "sampled_flows": sampled,
            "would_drop": would_drop,
            "by_rule": top_rules,
            "heuristic_generation": by_generation,
            "mode": engine.mode().to_string(),
            "dry_run": engine.dry_run(),
            "enforcement_active": engine.enforcement_active(),
            "caveat": "This is a windowed estimate over currently retained flows, not a guarantee of future traffic. Early packets or fragments may already pass before classification.",
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("impact task failed: {err}")))?;
    Ok(Json(value))
}

trait FlowAnalysisExt {
    fn analysis_is_heuristic_generation(&self) -> bool;
}

impl FlowAnalysisExt for crate::flow::FlowSnapshot {
    fn analysis_is_heuristic_generation(&self) -> bool {
        self.findings.iter().any(|f| {
            matches!(f.category.as_str(), "proxy_transport" | "obfuscation")
                || f.evidence_strength == "weak_heuristic"
        }) || self
            .categories
            .keys()
            .any(|key| matches!(key.as_str(), "proxy_transport" | "obfuscation"))
    }
}
