//! System, diagnostics, logs, audit, passive capture control and readiness endpoints.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item};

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
        .route("/api/v1/readiness", get(readiness_endpoint))
        .route("/api/v1/readiness/test", post(readiness_test))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("this endpoint requires the full runtime"))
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
        "mode": "detect",
    })
}

async fn about() -> Json<Value> {
    Json(about_json())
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
    let checks = diagnostics::doctor(
        &DoctorInputs {
            config: &config,
            capture_running: capture.running,
            capture_error: capture.last_error.as_deref(),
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
        json!({
            "checks": checks,
            "interfaces": interfaces,
            "capabilities": capabilities,
            "capture": runtime.capture_state(),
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

fn readiness_check(id: &str, status: &str, detail: impl Into<String>) -> Value {
    json!({"id": id, "status": status, "detail": detail.into()})
}

pub(crate) fn readiness_value(runtime: &Runtime) -> Value {
    let engine = &runtime.engine;
    let config = engine.config();
    let policy = engine.rules().snapshot();
    let metrics = engine.telemetry().metrics.snapshot(engine.active_flows());
    let capture = runtime.capture_state();
    let capabilities = diagnostics::capabilities();
    let host_memory = diagnostics::read_host_memory();
    let vps_profile = diagnostics::small_vps_profile(&config, &host_memory);
    let has_traffic = metrics.packets_total > 0 && metrics.last_packet_ms.is_some();
    let loss = metrics.capture_drops;
    let observing = capture.running;
    let setup_pending = config.general.setup_wizard;
    let api_only = config.capture.backend == crate::config::CaptureBackend::None
        && config.capture.pcap_file.is_none();
    let degraded = loss > 0;

    let state = if setup_pending {
        "setup_pending"
    } else if capture.last_error.is_some() {
        "error"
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
            "configuration valid; policy version {}; {} rules",
            policy.version,
            policy.rules.rule_count()
        ),
    ));
    let capture_check = if observing {
        "pass"
    } else if api_only {
        "warn"
    } else {
        "fail"
    };
    checks.push(readiness_check(
        "observation_path",
        capture_check,
        if capture.running {
            format!("passive capture running on {}", capture.source)
        } else if api_only {
            "API-only mode: no capture path is active".to_string()
        } else {
            format!(
                "no observation path is active; backend={}",
                backend_display(config.capture.backend)
            )
        },
    ));
    let privileges_status = if capabilities.cap_net_raw || capabilities.is_root {
        "pass"
    } else {
        "fail"
    };
    checks.push(readiness_check(
        "privileges",
        privileges_status,
        format!(
            "root={} cap_net_raw={}; passive capture requires CAP_NET_RAW or root",
            capabilities.is_root, capabilities.cap_net_raw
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
            "capture_drops={} budget_exhaustions={} parser_truncations={} flow_expirations={}",
            metrics.capture_drops,
            metrics.budget_exhaustions,
            metrics.parser_truncations,
            metrics.flow_expirations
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

    let interface = if config.capture.interface.trim().is_empty() {
        "none".to_string()
    } else {
        config.capture.interface.clone()
    };
    let capture_source = engine.capture_source();
    let mut warnings = Vec::new();
    if !api_only && !interface.eq_ignore_ascii_case("lo") {
        warnings.push(format!(
            "Only packets traversing {interface} are observable. Locally terminated sockets and traffic on other interfaces are invisible unless captured there."
        ));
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
        && !matches!(
            state,
            "error" | "stopped" | "api_only" | "waiting_for_traffic" | "degraded"
        );

    let next_action = match state {
        "setup_pending" => "Complete setup at the console URL (loopback or SSH-forwarded).".to_string(),
        "waiting_for_traffic" => format!(
            "Send harmless test traffic through {interface} or run the Visibility Check on the dashboard to see whether packets reach the engine."
        ),
        "api_only" => "Choose a capture interface in Setup/Capture; API-only cannot inspect traffic.".to_string(),
        "degraded" => "Capture drops were recorded. Reduce load, increase capture buffer/queue limits, or narrow the capture scope.".to_string(),
        "error" => capture
            .last_error
            .clone()
            .unwrap_or_else(|| "Data path error; check System diagnostics.".to_string()),
        "stopped" => "Start passive capture on the Capture page.".to_string(),
        _ => "Monitoring traffic in detection-only mode.".to_string(),
    };

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ready": ready,
        "state": state,
        "next_action": next_action,
        "mode": "detect",
        "backend": engine.backend(),
        "configured_backend": backend_display(config.capture.backend),
        "interface": interface,
        "capture_source": capture_source,
        "capture": capture,
        "console_url": console_url,
        "ssh_forward_command": ssh_forward_command,
        "traffic_check_available": observing,
        "last_packet_ms": metrics.last_packet_ms,
        "last_packet_age_ms": metrics.last_packet_ms.map(|ts| engine.now_ms().saturating_sub(ts)),
        "packets_total": metrics.packets_total,
        "bytes_total": metrics.bytes_total,
        "capture_drops": metrics.capture_drops,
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
            "include_outgoing": config.capture.include_outgoing,
            "promiscuous": config.capture.promiscuous,
            "directions": if config.capture.include_outgoing { vec!["client_to_server", "server_to_client"] } else { vec!["client_to_server"] },
        },
        "warnings": warnings,
        "checks": checks,
        "limitations": [
            "Encrypted payloads are not decrypted; only observable metadata and decoded handshakes are classified.",
            "Capture is passive; Axion never blocks or alters traffic.",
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
    if !capture.running {
        return json!({
            "traversed": false,
            "error": "capture is not active; start passive capture before running the check",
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
    let measurement_scope = if engine.replay_clock_enabled() || capture.source.starts_with("pcap:")
    {
        "offline_replay"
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
        "mode": "detect",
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
            "state_dir": runtime.state_dir.as_ref().map(|p| p.display().to_string()),
            "policy_version": policy.version,
            "rules": policy.config.rules,
            "metrics": engine.telemetry().metrics.snapshot(engine.active_flows()),
            "operations": operational_metrics(&runtime, 60),
            "capture": runtime.capture_state(),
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
    Ok(Json(json!({
        "state": runtime.capture_state(),
        "config": config.capture,
        "backend": runtime.engine.backend(),
        "interfaces": diagnostics::interfaces(),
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
