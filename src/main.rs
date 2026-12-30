use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{ArgAction, Parser, Subcommand};
use serde_json::{json, Value};
use tracing_subscriber::EnvFilter;

use axion::api;
use axion::config::{Config, Mode, EXAMPLE_CONFIG};
use axion::demo::DemoManager;
use axion::engine::Engine;
use axion::logbuf::{LogBuffer, LogLayer};
use axion::packet::PcapReader;
use axion::rules::{RuleStore, Rules};
use axion::runtime::Runtime;
use axion::telemetry::Telemetry;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Parser)]
#[command(
    name = "axion",
    version,
    about = "Axion: Rust-native deep packet inspection and network enforcement",
    long_about = "Axion classifies network traffic from observable packet metadata, detects proxy/obfuscation heuristics, evaluates policy rules and can enforce decisions through Linux NFQUEUE. Passive capture is monitoring only."
)]
struct Cli {
    /// Configuration file (defaults: $AXION_CONFIG, ./axion.toml, /etc/axion/axion.toml)
    #[arg(long, global = true, env = "AXION_CONFIG", value_name = "FILE")]
    config: Option<PathBuf>,

    /// Increase log verbosity (-v for debug, -vv for trace)
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start capture, the inspection pipeline and the management API
    Start(StartArgs),
    /// Query a running Axion management API
    Status(StatusArgs),
    /// Manage or validate policy rules
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Analyze a pcap/pcapng file offline
    Inspect(InspectArgs),
    /// Start an isolated, unprivileged live demo server
    Demo(DemoArgs),
    /// Print or check configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Run environment and deployment preflight checks
    Doctor(DoctorArgs),
    /// Query strict machine-readable readiness from a running Axion API
    Readiness(ReadinessArgs),
    /// Manage the opt-in stateful gateway (preview, apply, confirm, rollback, counters, connections)
    Gateway {
        #[command(subcommand)]
        command: GatewayCommand,
    },
    /// Query and manage persisted traffic history
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// List and manage passively observed devices
    Devices {
        #[command(subcommand)]
        command: DevicesCommand,
    },
    /// Privileged updater helper (invoked by axion-updater.service)
    #[command(name = "updater-helper", hide = true)]
    UpdaterHelper(UpdaterHelperArgs),
    /// Narrowly-scoped privileged gateway transaction helper (root service)
    #[command(name = "gateway-helper")]
    GatewayHelper(GatewayHelperArgs),
}

#[derive(clap::Args)]
struct GatewayHelperArgs {
    /// Root-only helper state directory (default: /var/lib/axion-gateway)
    #[arg(long, env = "AXION_GATEWAY_STATE_DIR", value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Unix control socket (default: /run/axion-gateway/control.sock)
    #[arg(long, env = "AXION_GATEWAY_SOCKET", value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Run the root-owned Unix socket server
    #[arg(long)]
    serve: bool,
    /// Internal detached rollback watchdog mode
    #[arg(long, hide = true)]
    watchdog: bool,
    /// Internal watchdog revision binding
    #[arg(long, hide = true)]
    watchdog_revision: Option<u64>,
    /// Emergency local recovery (restore confirmed last-known-good without API)
    #[arg(long)]
    emergency_recover: bool,
    /// Restore the latest confirmed last-known-good state
    #[arg(long)]
    restore_last_good: bool,
    /// Print helper status JSON without connecting to the socket
    #[arg(long)]
    status: bool,
}

#[derive(clap::Args)]
struct UpdaterHelperArgs {
    /// Directory containing the untrusted request.json (default: /var/lib/axion-updater/requests)
    #[arg(long, env = "AXION_UPDATER_REQUEST_DIR", value_name = "DIR")]
    request_dir: Option<PathBuf>,
    /// Root-owned updater state directory (default: /var/lib/axion-updater/state)
    #[arg(long, env = "AXION_UPDATER_STATE_DIR", value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Protected installer copy (default: /usr/local/lib/axion/install.sh)
    #[arg(long, env = "AXION_UPDATER_INSTALLER", value_name = "FILE")]
    installer: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ReadinessArgs {
    /// Management API address (defaults to api.bind)
    #[arg(long)]
    api: Option<SocketAddr>,
    /// Management bearer token
    #[arg(long)]
    token: Option<String>,
    /// Print raw JSON
    #[arg(long)]
    json: bool,
    /// Treat waiting-for-traffic as ready (not recommended for install verification)
    #[arg(long)]
    allow_waiting: bool,
}

#[derive(clap::Args)]
struct DoctorArgs {
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum GatewayCommand {
    /// Gateway helper status plus configured/effective/pending readiness
    Status {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Preview/diff the current configured gateway (or a candidate spec JSON file)
    Preview {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        /// Optional candidate GatewaySpec JSON file
        #[arg(long, value_name = "FILE")]
        spec: Option<PathBuf>,
    },
    /// Apply the configured gateway transaction (arms the rollback watchdog)
    Apply {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        base_revision: u64,
        #[arg(long)]
        timeout_seconds: Option<u32>,
    },
    /// Confirm an applied gateway revision from a fresh management connection
    Confirm {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        revision: u64,
        /// Single-use confirmation token (or AXION_CONFIRMATION_TOKEN)
        #[arg(long, env = "AXION_CONFIRMATION_TOKEN", hide_env_values = true)]
        confirmation_token: String,
    },
    /// Manually roll back the pending/current gateway transaction
    Rollback {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Restore the latest confirmed last-known-good gateway state
    RestoreLastGood {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Show per-rule hit counters from nftables
    Counters {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Show the live conntrack connection table (read-only)
    Connections {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        src: Option<String>,
        #[arg(long)]
        dst: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum HistoryCommand {
    /// Show persistence/durability/backlog/loss statistics
    Stats {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Query records with filters and deterministic cursor pagination
    Query {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        from_ms: Option<u64>,
        #[arg(long)]
        to_ms: Option<u64>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        src: Option<String>,
        #[arg(long)]
        dst: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        verdict: Option<String>,
        #[arg(long)]
        blocked: Option<bool>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        zone: Option<String>,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Daily upload/download totals (finalized records only)
    Daily {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        from_ms: Option<u64>,
        #[arg(long)]
        to_ms: Option<u64>,
    },
    /// Purge all or older than --before-ms records
    Purge {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        before_ms: Option<u64>,
    },
    /// Update persisted retention limits
    Retention {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        max_age_days: u64,
        #[arg(long)]
        max_bytes_mb: u64,
    },
}

#[derive(Subcommand)]
enum DevicesCommand {
    /// List passively observed devices
    List {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        zone: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        q: Option<String>,
    },
    /// Show one device with observations and policy preview
    Show {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        device_id: String,
    },
    /// Rename, group or assign a scoped policy (preview returned; undoable)
    Edit {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        device_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        policy_action: Option<String>,
        #[arg(long)]
        clear_policy: bool,
    },
    /// Explicitly arm or disarm a device policy (requires active confirmed gateway)
    Arm {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        device_id: String,
        #[arg(long)]
        disarm: bool,
    },
    /// Undo the previous device operator edit
    Undo {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        device_id: String,
    },
}

#[derive(clap::Args)]
struct StartArgs {
    /// Capture interface (overrides config)
    #[arg(short, long)]
    interface: Option<String>,
    /// monitor or enforce
    #[arg(long)]
    mode: Option<String>,
    /// Evaluate policy but accept every packet
    #[arg(long)]
    dry_run: bool,
    /// Use NFQUEUE inline mode even in monitor mode (enables runtime switching)
    #[arg(long)]
    inline: bool,
    /// Disable the management API
    #[arg(long)]
    no_api: bool,
    /// Persistent state directory (defaults to $AXION_STATE_DIR or the user state directory)
    #[arg(long, env = "AXION_STATE_DIR", value_name = "DIR")]
    state_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
struct StatusArgs {
    /// Management API address (defaults to api.bind)
    #[arg(long)]
    api: Option<SocketAddr>,
    /// Management bearer token
    #[arg(long)]
    token: Option<String>,
    /// Print raw JSON
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// List active rules through the management API
    List {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Hot-reload rules from the configured file
    Reload {
        #[arg(long)]
        api: Option<SocketAddr>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Validate the configuration and compile all rules without a running daemon
    Validate,
}

#[derive(clap::Args)]
struct InspectArgs {
    /// pcap or pcapng file to analyze
    #[arg(long, value_name = "FILE")]
    pcap: PathBuf,
    /// Print a JSON report
    #[arg(long)]
    json: bool,
    /// Number of flows/events to print
    #[arg(long, default_value_t = 20)]
    limit: usize,
    /// Print one JSON record per finalized flow instance (streaming JSONL)
    #[arg(long)]
    jsonl: bool,
    /// Stream one JSONL record of decoded header metadata per captured frame
    #[arg(long, conflicts_with_all = ["json", "jsonl", "serve", "bind"])]
    packet_jsonl: bool,
    /// Open the read-only console workbench on loopback for this capture
    #[arg(long)]
    serve: bool,
    /// Loopback address for --serve (defaults to api.bind)
    #[arg(long, value_name = "ADDR")]
    bind: Option<SocketAddr>,
}

#[derive(clap::Args)]
struct DemoArgs {
    /// Address for the demo dashboard/API (defaults to api.bind)
    #[arg(long, value_name = "ADDR")]
    bind: Option<SocketAddr>,
    /// Optional request token (demo controls are still isolated either way)
    #[arg(long, env = "AXION_DEMO_TOKEN")]
    token: Option<String>,
    /// Maximum concurrent playback sessions
    #[arg(long, default_value_t = 4)]
    max_sessions: usize,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Print the documented example configuration
    Example,
    /// Validate a configuration file
    Check,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let explicit_config = cli.config.is_some();
    let path = config_path(cli.config.as_deref());
    let log_buffer = Arc::new(LogBuffer::new(2_000));

    match cli.command {
        Command::Start(args) => {
            let config = load_config(&path, explicit_config)?;
            init_logging(
                &config.general.log_level,
                cli.verbose,
                Arc::clone(&log_buffer),
            );
            if !path.exists() {
                tracing::warn!(
                    path = %path.display(),
                    "configuration file not found; using built-in defaults"
                );
            }
            run_start(args, config, path, log_buffer).await
        }
        Command::Status(args) => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_status(args, &path)
        }
        Command::Rules { command } => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_rules(command, &path)
        }
        Command::Inspect(args) => {
            let config = load_config(&path, explicit_config)?;
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_inspect(args, config, path, log_buffer).await
        }
        Command::Demo(args) => {
            // Do not pick up an ambient production config implicitly. Demo mode
            // uses built-in safe defaults unless the operator names a config.
            let config = if explicit_config {
                load_config(&path, true)?
            } else {
                Config::default()
            };
            init_logging("info", cli.verbose, Arc::clone(&log_buffer));
            run_demo(args, config).await
        }
        Command::Config { command } => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            match command {
                ConfigCommand::Example => {
                    print!("{EXAMPLE_CONFIG}");
                    Ok(())
                }
                ConfigCommand::Check => {
                    let config = load_config(&path, explicit_config)?;
                    Rules::from_config(&config)?;
                    println!(
                        "configuration valid: {} rules, {} flows max, mode {}",
                        config.rules.len(),
                        config.general.max_flows,
                        config.general.mode
                    );
                    Ok(())
                }
            }
        }
        Command::Doctor(args) => {
            let config = load_config(&path, explicit_config)?;
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_doctor(config, &path, args)
        }
        Command::Readiness(args) => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_readiness(args, &path)
        }
        Command::Gateway { command } => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_gateway(command, &path)
        }
        Command::History { command } => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_history(command, &path)
        }
        Command::Devices { command } => {
            init_logging("warn", cli.verbose, Arc::clone(&log_buffer));
            run_devices(command, &path)
        }
        Command::UpdaterHelper(args) => {
            init_logging("info", cli.verbose, Arc::clone(&log_buffer));
            let defaults = axion::updates::UpdateOptions::default();
            let paths = axion::updates::helper::HelperPaths {
                request_dir: args.request_dir.unwrap_or(defaults.request_dir),
                state_dir: args.state_dir.unwrap_or(defaults.helper_state_dir),
                installer_path: args.installer.unwrap_or(defaults.installer_path),
            };
            axion::updates::helper::run(&paths)
        }
        Command::GatewayHelper(args) => {
            init_logging("info", cli.verbose, Arc::clone(&log_buffer));
            let paths = axion::gateway::helper::HelperPaths {
                state_dir: args.state_dir.unwrap_or_else(|| {
                    PathBuf::from(axion::gateway::helper::DEFAULT_GATEWAY_HELPER_STATE_DIR)
                }),
                socket_path: args.socket.unwrap_or_else(|| {
                    PathBuf::from(axion::gateway::helper::DEFAULT_GATEWAY_HELPER_SOCKET)
                }),
            };
            if args.watchdog {
                let revision = args
                    .watchdog_revision
                    .ok_or_else(|| anyhow::anyhow!("--watchdog requires --watchdog-revision"))?;
                return axion::gateway::helper::run_watchdog(&paths, revision);
            }
            if args.emergency_recover {
                let response = axion::gateway::helper::run_local_emergency_recover(&paths)?;
                println!("{}", serde_json::to_string_pretty(&response)?);
                return if response.ok {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "emergency recovery failed: {}",
                        response.error.unwrap_or_default()
                    ))
                };
            }
            if args.restore_last_good {
                let response = axion::gateway::helper::run_local_restore_last_good(&paths)?;
                println!("{}", serde_json::to_string_pretty(&response)?);
                return if response.ok {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "restore last-known-good failed: {}",
                        response.error.unwrap_or_default()
                    ))
                };
            }
            if args.status {
                let response = axion::gateway::helper::run_local_status(&paths)?;
                println!("{}", serde_json::to_string_pretty(&response)?);
                return Ok(());
            }
            if args.serve {
                return axion::gateway::helper::run_serve(&paths);
            }
            Err(anyhow::anyhow!(
                "gateway-helper requires --serve, --status, --watchdog, --emergency-recover or --restore-last-good"
            ))
        }
    }
}

fn config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(path) = std::env::var("AXION_CONFIG") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    let cwd = PathBuf::from("axion.toml");
    if cwd.exists() {
        return cwd;
    }
    let etc = PathBuf::from(axion::config::DEFAULT_CONFIG_PATH);
    if etc.exists() {
        return etc;
    }
    cwd
}

fn load_config(path: &Path, explicit: bool) -> Result<Config> {
    let loaded = if explicit {
        Config::load(path)
    } else {
        Config::load_optional(path)
    };
    loaded.with_context(|| format!("load configuration {}", path.display()))
}

fn api_cli_call(
    config: &Config,
    api: Option<SocketAddr>,
    token: Option<String>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Value> {
    let addr = api_addr(config, api);
    let token = token.or_else(|| config.api.token.clone());
    let (status, body) = http_call(addr, method, path, token.as_deref(), body)?;
    if !(200..300).contains(&status) {
        bail!(
            "Axion API returned HTTP {status}: {}",
            api_error_message(&body)
        );
    }
    if body.trim().is_empty() {
        Ok(Value::Null)
    } else {
        serde_json::from_str(&body).context("parse API JSON response")
    }
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn build_query(pairs: &[(&str, Option<String>)]) -> String {
    let mut parts = Vec::new();
    for (key, value) in pairs {
        if let Some(value) = value.as_deref().filter(|v| !v.is_empty()) {
            parts.push(format!("{key}={}", url_encode(value)));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn run_gateway(command: GatewayCommand, path: &Path) -> Result<()> {
    let config = load_config(path, path.exists())?;
    let (api, token, method, endpoint, body) = match command {
        GatewayCommand::Status { api, token } => {
            (api, token, "GET", "/api/v1/gateway".to_string(), None)
        }
        GatewayCommand::Preview { api, token, spec } => {
            let body = if let Some(file) = spec {
                let text = std::fs::read_to_string(&file)
                    .with_context(|| format!("read candidate spec {}", file.display()))?;
                let value: Value =
                    serde_json::from_str(&text).context("parse candidate spec JSON")?;
                serde_json::to_string(&serde_json::json!({ "spec": value }))?
            } else {
                "{}".to_string()
            };
            (
                api,
                token,
                "POST",
                "/api/v1/gateway/preview".to_string(),
                Some(body),
            )
        }
        GatewayCommand::Apply {
            api,
            token,
            base_revision,
            timeout_seconds,
        } => {
            let body = serde_json::to_string(&serde_json::json!({
                "base_revision": base_revision,
                "timeout_seconds": timeout_seconds,
            }))?;
            (
                api,
                token,
                "POST",
                "/api/v1/gateway/apply".to_string(),
                Some(body),
            )
        }
        GatewayCommand::Confirm {
            api,
            token,
            revision,
            confirmation_token,
        } => {
            let body = serde_json::to_string(&serde_json::json!({
                "revision": revision,
                "token": confirmation_token,
            }))?;
            (
                api,
                token,
                "POST",
                "/api/v1/gateway/confirm".to_string(),
                Some(body),
            )
        }
        GatewayCommand::Rollback { api, token } => (
            api,
            token,
            "POST",
            "/api/v1/gateway/rollback".to_string(),
            Some("{}".to_string()),
        ),
        GatewayCommand::RestoreLastGood { api, token } => (
            api,
            token,
            "POST",
            "/api/v1/gateway/restore-last-good".to_string(),
            Some("{}".to_string()),
        ),
        GatewayCommand::Counters { api, token } => (
            api,
            token,
            "GET",
            "/api/v1/gateway/counters".to_string(),
            None,
        ),
        GatewayCommand::Connections {
            api,
            token,
            src,
            dst,
            port,
            protocol,
            state,
            limit,
        } => {
            let query = build_query(&[
                ("src", src),
                ("dst", dst),
                ("port", port.map(|v| v.to_string())),
                ("protocol", protocol),
                ("state", state),
                ("limit", Some(limit.to_string())),
            ]);
            (
                api,
                token,
                "GET",
                format!("/api/v1/gateway/connections{query}"),
                None,
            )
        }
    };
    let value = api_cli_call(&config, api, token, method, &endpoint, body.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn run_history(command: HistoryCommand, path: &Path) -> Result<()> {
    let config = load_config(path, path.exists())?;
    let (api, token, method, endpoint, body) = match command {
        HistoryCommand::Stats { api, token } => {
            (api, token, "GET", "/api/v1/history/stats".to_string(), None)
        }
        HistoryCommand::Query {
            api,
            token,
            from_ms,
            to_ms,
            device,
            address,
            src,
            dst,
            port,
            protocol,
            rule,
            verdict,
            blocked,
            source,
            zone,
            interface,
            cursor,
            limit,
        } => {
            let query = build_query(&[
                ("from_ms", from_ms.map(|v| v.to_string())),
                ("to_ms", to_ms.map(|v| v.to_string())),
                ("device", device),
                ("address", address),
                ("src", src),
                ("dst", dst),
                ("port", port.map(|v| v.to_string())),
                ("protocol", protocol),
                ("rule", rule),
                ("verdict", verdict),
                ("blocked", blocked.map(|v| v.to_string())),
                ("traffic_source", source),
                ("zone", zone),
                ("interface", interface),
                ("cursor", cursor),
                ("limit", Some(limit.to_string())),
            ]);
            (api, token, "GET", format!("/api/v1/history{query}"), None)
        }
        HistoryCommand::Daily {
            api,
            token,
            from_ms,
            to_ms,
        } => {
            let query = build_query(&[
                ("from_ms", from_ms.map(|v| v.to_string())),
                ("to_ms", to_ms.map(|v| v.to_string())),
            ]);
            (
                api,
                token,
                "GET",
                format!("/api/v1/history/daily{query}"),
                None,
            )
        }
        HistoryCommand::Purge {
            api,
            token,
            all,
            before_ms,
        } => {
            let body = serde_json::to_string(&serde_json::json!({
                "all": all,
                "before_ms": before_ms,
            }))?;
            (
                api,
                token,
                "POST",
                "/api/v1/history/purge".to_string(),
                Some(body),
            )
        }
        HistoryCommand::Retention {
            api,
            token,
            max_age_days,
            max_bytes_mb,
        } => {
            let body = serde_json::to_string(&serde_json::json!({
                "max_age_days": max_age_days,
                "max_bytes_mb": max_bytes_mb,
            }))?;
            (
                api,
                token,
                "POST",
                "/api/v1/history/retention".to_string(),
                Some(body),
            )
        }
    };
    let value = api_cli_call(&config, api, token, method, &endpoint, body.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn run_devices(command: DevicesCommand, path: &Path) -> Result<()> {
    let config = load_config(path, path.exists())?;
    let (api, token, method, endpoint, body) = match command {
        DevicesCommand::List {
            api,
            token,
            zone,
            group,
            status,
            q,
        } => {
            let query = build_query(&[
                ("zone", zone),
                ("group", group),
                ("status", status),
                ("q", q),
            ]);
            (api, token, "GET", format!("/api/v1/devices{query}"), None)
        }
        DevicesCommand::Show {
            api,
            token,
            device_id,
        } => (
            api,
            token,
            "GET",
            format!("/api/v1/devices/{}", url_encode(&device_id)),
            None,
        ),
        DevicesCommand::Edit {
            api,
            token,
            device_id,
            name,
            group,
            policy_action,
            clear_policy,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(name) = name {
                body.insert("name".to_string(), json!(name));
            }
            if let Some(group) = group {
                body.insert("group".to_string(), json!(group));
            }
            if let Some(action) = policy_action {
                body.insert(
                    "policy".to_string(),
                    json!({ "action": action, "armed": false }),
                );
            }
            if clear_policy {
                body.insert("clear_policy".to_string(), json!(true));
            }
            (
                api,
                token,
                "PUT",
                format!("/api/v1/devices/{}", url_encode(&device_id)),
                Some(Value::Object(body).to_string()),
            )
        }
        DevicesCommand::Arm {
            api,
            token,
            device_id,
            disarm,
        } => (
            api,
            token,
            "POST",
            format!("/api/v1/devices/{}/policy/arm", url_encode(&device_id)),
            Some(json!({ "armed": !disarm }).to_string()),
        ),
        DevicesCommand::Undo {
            api,
            token,
            device_id,
        } => (
            api,
            token,
            "POST",
            format!("/api/v1/devices/{}/undo", url_encode(&device_id)),
            Some("{}".to_string()),
        ),
    };
    let value = api_cli_call(&config, api, token, method, &endpoint, body.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn run_doctor(config: Config, path: &Path, args: DoctorArgs) -> Result<()> {
    use axion::diagnostics::{capabilities, doctor, interfaces, DoctorInputs};
    let interfaces = interfaces();
    let capabilities = capabilities();
    let state_dir = axion::runtime::default_state_dir();
    let state_writable = std::fs::create_dir_all(&state_dir).is_ok();
    let checks = doctor(
        &DoctorInputs {
            config: &config,
            capture_running: false,
            capture_error: None,
            enforcement_running: false,
            capture_source: None,
            config_writable: axion::runtime::config_path_is_writable(path),
            token_configured: config.api.token.is_some(),
            state_dir_writable: state_writable,
            runtime_checked: false,
        },
        &interfaces,
    );
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "checks": checks,
                "interfaces": interfaces,
                "capabilities": capabilities,
            }))?
        );
        return Ok(());
    }
    println!("Axion preflight (this process)");
    println!(
        "  config: {}  mode: {}  api token: {}",
        path.display(),
        config.general.mode,
        if config.api.token.is_some() {
            "configured"
        } else {
            "not configured (console read-only)"
        }
    );
    println!(
        "  capabilities: root={} cap_net_raw={} cap_net_admin={} libpcap={} nft={}",
        capabilities.is_root,
        capabilities.cap_net_raw,
        capabilities.cap_net_admin,
        capabilities.libpcap_present,
        capabilities.nft_present
    );
    for check in &checks {
        let tag = match check.status.as_str() {
            "pass" => "PASS",
            "warn" => "WARN",
            "fail" => "FAIL",
            _ => "INFO",
        };
        println!("  [{tag}] {}: {}", check.title, check.detail);
        if let Some(fix) = &check.fix {
            if check.status == "fail" || check.status == "warn" {
                println!("         fix: {fix}");
            }
        }
    }
    let failures = checks.iter().filter(|check| check.status == "fail").count();
    let warnings = checks.iter().filter(|check| check.status == "warn").count();
    println!("  summary: {failures} failure(s), {warnings} warning(s)");
    if failures > 0 {
        std::process::exit(2);
    }
    Ok(())
}

fn run_readiness(args: ReadinessArgs, path: &Path) -> Result<()> {
    let config = load_config(path, path.exists())?;
    let addr = api_addr(&config, args.api);
    let token = args.token.or_else(|| config.api.token.clone());
    let (status, body) = http_call(addr, "GET", "/api/v1/readiness", token.as_deref(), None)?;
    if status != 200 {
        bail!(
            "Axion readiness API returned HTTP {status}: {}",
            api_error_message(&body)
        );
    }
    let value: Value = serde_json::from_str(&body).context("parse readiness JSON")?;
    let state = value["state"].as_str().unwrap_or("unknown");
    let ready = value["ready"].as_bool().unwrap_or(false)
        || (args.allow_waiting && state == "waiting_for_traffic");
    if args.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!(
            "Axion readiness: {} ({})  version={}  mode={} (configured {})  backend={}  interface={}",
            if ready { "READY" } else { "NOT READY" },
            state,
            value["version"].as_str().unwrap_or("?"),
            value["effective_mode"].as_str().unwrap_or("?"),
            value["configured_mode"].as_str().unwrap_or("?"),
            value["backend"].as_str().unwrap_or("?"),
            value["interface"].as_str().unwrap_or("?")
        );
        println!(
            "  console={}  packets={}  last_packet_age_ms={}  restart_pending={}",
            value["console_url"].as_str().unwrap_or("?"),
            value["packets_total"].as_u64().unwrap_or(0),
            value["last_packet_age_ms"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "never".to_string()),
            value["restart_pending"].as_bool().unwrap_or(false)
        );
        if let Some(command) = value["ssh_forward_command"].as_str() {
            println!("  ssh forward: {command}");
        }
        println!("  next: {}", value["next_action"].as_str().unwrap_or("-"));
        if let Some(checks) = value["checks"].as_array() {
            for check in checks {
                println!(
                    "  [{}] {}: {}",
                    check["status"].as_str().unwrap_or("?"),
                    check["id"].as_str().unwrap_or("?"),
                    check["detail"].as_str().unwrap_or("")
                );
            }
        }
        if let Some(warnings) = value["warnings"].as_array() {
            for warning in warnings {
                println!("  warning: {}", warning.as_str().unwrap_or(""));
            }
        }
    }
    if !ready {
        std::process::exit(2);
    }
    Ok(())
}

fn init_logging(level: &str, verbose: u8, logs: Arc<LogBuffer>) {
    let default = if verbose >= 2 {
        "trace"
    } else if verbose == 1 {
        "debug"
    } else {
        level
    };
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(default))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(LogLayer::new(logs))
        .try_init();
}

async fn run_start(
    args: StartArgs,
    mut config: Config,
    path: PathBuf,
    log_buffer: Arc<LogBuffer>,
) -> Result<()> {
    let interface_override = args.interface.clone();
    if let Some(interface) = args.interface {
        config.capture.interface = interface;
    }
    if let Some(mode) = args.mode {
        config.general.mode = match mode.as_str() {
            "monitor" => Mode::Monitor,
            "enforce" => Mode::Enforce,
            other => bail!("unknown mode {other:?}; expected monitor or enforce"),
        };
    }
    if args.dry_run {
        config.general.dry_run = true;
    }
    if args.no_api {
        config.api.enabled = false;
    }
    let inline = args.inline || config.general.mode == Mode::Enforce;
    if inline && config.capture.pcap_file.is_some() {
        bail!("inline NFQUEUE mode cannot replay a pcap file; use `axion inspect`");
    }
    config.validate()?;
    if let Some(interface) = interface_override.as_deref() {
        if inline {
            tracing::warn!(
                interface,
                "interface is ignored in inline NFQUEUE mode; queue rules define the traffic path"
            );
        }
    }

    let config = Arc::new(config);
    let telemetry = Arc::new(Telemetry::new(
        config.telemetry.history_seconds,
        config.telemetry.sample_interval_ms,
        config.general.event_capacity,
    ));
    let rules = RuleStore::new(path.clone(), &config)?;
    // Inline mode opens NFQUEUE inside Runtime::start_initial before the API
    // accepts requests. Passing inline here only lets engine construction
    // validate an enforce-mode configuration.
    let engine = Engine::new(
        Arc::clone(&config),
        rules,
        Arc::clone(&telemetry),
        inline,
        if inline { "nfqueue" } else { "none" },
    )?;
    let state_dir = args
        .state_dir
        .clone()
        .unwrap_or_else(axion::runtime::default_state_dir);
    let runtime = Runtime::new(
        Arc::clone(&engine),
        path.clone(),
        Some(state_dir),
        log_buffer,
    )?;
    runtime
        .start_initial(inline)
        .with_context(|| "start the packet data path")?;

    let (api_shutdown, api_rx) = tokio::sync::oneshot::channel();
    let api_handle = if config.api.enabled {
        let demo_manager = DemoManager::new(4);
        Some(
            api::serve_runtime(
                Arc::clone(&runtime),
                &config.api,
                Some(demo_manager),
                false,
                api_rx,
            )
            .await
            .with_context(|| format!("start management API on {}", config.api.bind))?,
        )
    } else {
        drop(api_rx);
        None
    };
    if config.api.enabled && config.api.token.is_none() {
        tracing::warn!(
            bind = %config.api.bind,
            "management API has no token; console is read-only until api.token is configured"
        );
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        mode = %engine.mode(),
        can_enforce = engine.can_enforce(),
        backend = %engine.backend(),
        capture = %engine.capture_source(),
        workers = engine.capture_workers(),
        config = %path.display(),
        state_dir = %runtime
            .state_dir
            .as_deref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "disabled".to_string()),
        config_writable = runtime.config_writable,
        "Axion started"
    );
    if !engine.can_enforce() {
        tracing::info!("passive monitoring only: Axion will never block packets in this mode");
    }

    let runtime_for_hup = Arc::clone(&runtime);
    let hup = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sig = match signal(SignalKind::hangup()) {
                Ok(sig) => sig,
                Err(err) => {
                    tracing::warn!(error = %err, "cannot register SIGHUP handler");
                    return;
                }
            };
            loop {
                if sig.recv().await.is_none() {
                    break;
                }
                let runtime = Arc::clone(&runtime_for_hup);
                match tokio::task::spawn_blocking(move || runtime.reload_policy_from_disk()).await {
                    Ok(Ok(count)) => tracing::info!(rules = count, "SIGHUP: policy reloaded"),
                    Ok(Err(err)) => {
                        tracing::error!(error = %format!("{err:#}"), "SIGHUP: reload failed; keeping previous policy")
                    }
                    Err(err) => tracing::error!(error = %err, "SIGHUP: reload task failed"),
                }
            }
        }
    });

    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut maintenance = tokio::time::interval(Duration::from_millis(
        config.telemetry.sample_interval_ms.max(100),
    ));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                tracing::info!("shutdown signal received");
                break;
            }
            _ = term.recv() => {
                tracing::info!("SIGTERM received");
                break;
            }
            _ = maintenance.tick() => {
                engine.maintenance();
                runtime.sync_gateway_state_if_due();
                runtime.maintenance_auxiliary();
                if runtime.capture_finished() {
                    tracing::info!("capture source finished; shutting down");
                    break;
                }
                if runtime.enforcement_attached() && !runtime.enforcement_running() {
                    tracing::error!(
                        "NFQUEUE enforcement loop stopped unexpectedly; shutting down for supervisor/kernel fail policy"
                    );
                    break;
                }
            }
        }
    }

    // Stop accepting management requests first, then inline verdicts, then
    // capture. The order keeps the dashboard responsive during a short drain.
    if let Some(handle) = api_handle {
        let _ = api_shutdown.send(());
        if tokio::time::timeout(Duration::from_secs(3), handle.wait())
            .await
            .is_err()
        {
            tracing::warn!("management API did not drain within 3s");
        }
    } else {
        let _ = api_shutdown.send(());
    }
    runtime.shutdown();
    hup.abort();
    engine.maintenance();
    tracing::info!("Axion stopped");
    Ok(())
}

async fn run_demo(args: DemoArgs, mut config: Config) -> Result<()> {
    // Demo mode deliberately uses a fresh, monitor-only runtime. Capture
    // settings, rules and policy state from an operator config are not reused.
    config.general.mode = Mode::Monitor;
    config.general.dry_run = true;
    config.capture.backend = axion::config::CaptureBackend::None;
    config.capture.pcap_file = None;
    config.rules.clear();
    config.policy.allowlist_cidrs.clear();
    config.policy.blocklist_cidrs.clear();
    config.policy.default_action = axion::config::Action::Allow;
    config.telemetry.log_detections = false;
    config.api.enabled = true;
    config.api.allow_insecure_remote = true;
    // Demo mode never performs real external network calls. The simulated
    // Pi-hole banner is rendered from deterministic in-memory demo data only.
    config.integrations.pihole.enabled = false;
    config.integrations.pihole.password = None;
    config.wireguard.enabled = false;
    if let Some(bind) = args.bind {
        config.api.bind = bind;
    }
    if let Some(token) = args.token {
        config.api.token = Some(token);
    }
    if config.api.token.is_none() {
        if let Ok(token) = std::env::var("AXION_API_TOKEN") {
            if !token.is_empty() {
                config.api.token = Some(token);
            }
        }
    }
    if config.api.token.as_deref() == Some("") {
        config.api.token = None;
    }
    config.validate()?;

    let config = Arc::new(config);
    let telemetry = Arc::new(Telemetry::new(60, 1000, 64));
    let rules = RuleStore::new(PathBuf::from("<demo-server>"), &config)?;
    let engine = Engine::new(Arc::clone(&config), rules, telemetry, false, "demo-server")?;
    engine.set_capture_info("demo:no-capture", 0);
    let manager = DemoManager::new(args.max_sessions);
    let max_sessions = manager.max_sessions();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = api::serve_with_demo(
        Arc::clone(&engine),
        &config.api,
        Some(manager),
        true,
        shutdown_rx,
    )
    .await
    .with_context(|| format!("start demo API on {}", config.api.bind))?;

    let shown = api_addr(&config, Some(handle.addr));
    println!();
    println!("  AXION LIVE DEMOS");
    println!("  Dashboard: http://{shown}/");
    println!("  Mode:      demo-only, isolated, no capture, no enforcement");
    println!("  Sessions:  up to {max_sessions} concurrent, isolated per browser demo");
    println!("  Data:      embedded deterministic pcap fixtures");
    println!("  Safety:    no root, no NFQUEUE, no firewall changes, no external network");
    println!("  Stop:      Ctrl-C");
    println!();
    if !handle.addr.ip().is_loopback() {
        if config.api.token.is_some() {
            println!("  Note: a management token is required for API access.");
        } else {
            println!(
                "  Note: bound to a non-loopback address. Production management is disabled; \
                 place a TLS reverse proxy and rate limiting in front of this demo server."
            );
        }
    }

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = &mut ctrl_c => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        ctrl_c.await?;
    }

    println!("Stopping demo server and releasing playback sessions…");
    let _ = shutdown.send(());
    handle.wait().await;
    Ok(())
}

fn run_status(args: StatusArgs, path: &Path) -> Result<()> {
    let config = load_config(path, path.exists())?;
    let addr = api_addr(&config, args.api);
    let token = args.token.or_else(|| config.api.token.clone());
    let (status, body) = http_call(addr, "GET", "/api/status", token.as_deref(), None)?;
    if status != 200 {
        bail!(
            "Axion API returned HTTP {status}: {}",
            api_error_message(&body)
        );
    }
    if args.json {
        println!("{}", pretty_json(&body)?);
        return Ok(());
    }
    let value: Value = serde_json::from_str(&body).context("parse status JSON")?;
    println!(
        "Axion {}  mode={}  backend={}  enforcement={}",
        value["version"].as_str().unwrap_or("?"),
        value["mode"].as_str().unwrap_or("?"),
        value["backend"].as_str().unwrap_or("?"),
        if value["enforcement_active"].as_bool().unwrap_or(false) {
            "ACTIVE"
        } else {
            "off"
        }
    );
    println!(
        "  capture={}  workers={}  active_flows={}  rules={}",
        value["capture_source"].as_str().unwrap_or("?"),
        value["capture_workers"].as_u64().unwrap_or(0),
        value["active_flows"].as_u64().unwrap_or(0),
        value["rules"]["compiled"].as_u64().unwrap_or(0)
    );
    let m = &value["metrics"];
    println!(
        "  uptime={}s packets={} bytes={} pps={:.0} bps={:.0}",
        m["uptime_seconds"].as_u64().unwrap_or(0),
        m["packets_total"].as_u64().unwrap_or(0),
        m["bytes_total"].as_u64().unwrap_or(0),
        m["pps"].as_f64().unwrap_or(0.0),
        m["bps"].as_f64().unwrap_or(0.0)
    );
    println!(
        "  blocked_flows={} dropped_packets={} detections={} parse_errors={} capture_drops={}",
        m["blocked_flows"].as_u64().unwrap_or(0),
        m["dropped_packets"].as_u64().unwrap_or(0),
        m["detections_total"].as_u64().unwrap_or(0),
        m["parse_errors"].as_u64().unwrap_or(0),
        m["capture_drops"].as_u64().unwrap_or(0)
    );
    println!(
        "  cpu={:.1}% rss={} KiB",
        m["cpu_percent"].as_f64().unwrap_or(0.0),
        m["memory_bytes"].as_u64().unwrap_or(0) / 1024
    );
    if let Some(protocols) = m["protocols"].as_object() {
        let mut entries: Vec<_> = protocols.iter().collect();
        entries.sort_by_key(|(_, count)| std::cmp::Reverse(count.as_u64().unwrap_or(0)));
        let summary = entries
            .iter()
            .take(10)
            .map(|(name, count)| format!("{name}={}", count.as_u64().unwrap_or(0)))
            .collect::<Vec<_>>()
            .join(" ");
        println!("  protocols: {summary}");
    }
    Ok(())
}

fn run_rules(command: RulesCommand, path: &Path) -> Result<()> {
    let config = load_config(path, path.exists())?;
    match command {
        RulesCommand::List { api, token, json } => {
            let addr = api_addr(&config, api);
            let token = token.or_else(|| config.api.token.clone());
            let (status, body) = http_call(addr, "GET", "/api/rules", token.as_deref(), None)?;
            if status != 200 {
                bail!(
                    "Axion API returned HTTP {status}: {}",
                    api_error_message(&body)
                );
            }
            if json {
                println!("{}", pretty_json(&body)?);
                return Ok(());
            }
            let value: Value = serde_json::from_str(&body)?;
            let rules = value["rules"].as_array().cloned().unwrap_or_default();
            println!(
                "{} rules compiled (allowlist {}, blocklist {}), default={}",
                value["compiled_count"].as_u64().unwrap_or(0),
                value["allowlist_cidrs"]
                    .as_array()
                    .map(|v| v.len())
                    .unwrap_or(0),
                value["blocklist_cidrs"]
                    .as_array()
                    .map(|v| v.len())
                    .unwrap_or(0),
                value["default_action"].as_str().unwrap_or("?")
            );
            for rule in rules {
                let matcher = rule.get("match").cloned().unwrap_or(Value::Null);
                let summary = matcher_summary(&matcher);
                println!(
                    "  [{}] {} action={} enabled={} {}",
                    rule["priority"].as_i64().unwrap_or(0),
                    rule["name"].as_str().unwrap_or("?"),
                    rule["action"].as_str().unwrap_or("?"),
                    rule["enabled"].as_bool().unwrap_or(false),
                    summary
                );
            }
            Ok(())
        }
        RulesCommand::Reload { api, token } => {
            let addr = api_addr(&config, api);
            let token = token.or_else(|| config.api.token.clone());
            let (status, body) = http_call(
                addr,
                "POST",
                "/api/rules/reload",
                token.as_deref(),
                Some("{}"),
            )?;
            if status != 200 {
                bail!(
                    "rule reload failed (HTTP {status}): {}",
                    api_error_message(&body)
                );
            }
            println!("{}", pretty_json(&body)?);
            Ok(())
        }
        RulesCommand::Validate => {
            let rules = Rules::from_config(&config)?;
            println!(
                "configuration valid: {} compiled rules, {} allowlist CIDRs, {} blocklist CIDRs",
                rules.rule_count(),
                rules.allowlist_len(),
                rules.blocklist_len()
            );
            Ok(())
        }
    }
}

fn matcher_summary(matcher: &Value) -> String {
    let Some(object) = matcher.as_object() else {
        return String::new();
    };
    let mut parts = Vec::new();
    for (key, value) in object {
        let rendered = match value {
            Value::Array(items) if !items.is_empty() => items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
                .join(","),
            Value::String(text) if !text.is_empty() => text.clone(),
            Value::Number(number) if number.as_f64().unwrap_or(0.0) != 0.0 => number.to_string(),
            _ => continue,
        };
        if !rendered.is_empty() {
            parts.push(format!("{key}={rendered}"));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("({})", parts.join(" "))
    }
}

async fn run_inspect(
    args: InspectArgs,
    config: Config,
    path: PathBuf,
    log_buffer: Arc<LogBuffer>,
) -> Result<()> {
    if !args.pcap.exists() {
        bail!("pcap file {} does not exist", args.pcap.display());
    }
    if args.packet_jsonl {
        return axion::inspect::write_packet_jsonl(&args.pcap, std::io::stdout().lock());
    }
    if args.serve {
        return run_inspect_serve(args, config, path, log_buffer).await;
    }
    // Offline analysis is always monitor-only and uses the supplied policy.
    let report = axion::inspect::inspect_path(&args.pcap, config, args.limit.clamp(1, 100_000))?;

    if args.jsonl {
        for record in &report.flow_records {
            println!("{}", serde_json::to_string(record)?);
        }
        return Ok(());
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Axion offline inspection");
    println!("  capture: {}", args.pcap.display());
    println!(
        "  records: {}  link types: {}  captured bytes: {}",
        report.records,
        if report.link_types.is_empty() {
            "?".to_string()
        } else {
            report.link_types.join(",")
        },
        report.metrics.bytes_total
    );
    println!(
        "  packets: {}  flows: {}  parse errors: {}  fragment drops: {}",
        report.metrics.packets_total,
        report.metrics.active_flows,
        report.metrics.parse_errors,
        report.metrics.fragment_drops
    );
    println!(
        "  detections: {}  finalized flows: {}  processing: {} ms  would-block decisions were evaluated but NOT enforced",
        report.metrics.detections_total,
        report.finalized_total,
        report.processing_ms
    );
    let protocols = report
        .metrics
        .protocols
        .iter()
        .map(|(name, count)| format!("{name}={count}"))
        .collect::<Vec<_>>()
        .join(" ");
    if !protocols.is_empty() {
        println!("  protocols: {protocols}");
    }

    if !report.events.is_empty() {
        println!("\nDetection events ({} shown):", report.events.len());
        for event in &report.events {
            println!(
                "  {}  {}:{} -> {}:{}  {}  conf={:.2}  action={}  rule={}  sni={}",
                format_unix_ms(event.ts_ms),
                event.src,
                event.src_port,
                event.dst,
                event.dst_port,
                event.protocols.join(","),
                event.confidence,
                event.action,
                event.matched_rule.as_deref().unwrap_or("-"),
                event.sni.as_deref().unwrap_or("-")
            );
            for evidence in event.evidence.iter().take(3) {
                println!("      evidence: {evidence}");
            }
        }
    }

    if !report.flows.is_empty() {
        let shown = report.flows.len().min(args.limit.max(1));
        println!(
            "\nFinalized flows ({} shown of {}):",
            shown,
            report.flows.len()
        );
        for flow in report.flows.iter().take(shown) {
            println!(
                "  {} -> {}  {}  protocols={}  bytes={}  proxy={:.2}  action={}{}",
                flow.client,
                flow.server,
                flow.protocol,
                if flow.detected_protocols.is_empty() {
                    "unknown".to_string()
                } else {
                    flow.detected_protocols.join(",")
                },
                flow.total_bytes,
                flow.proxy_score,
                flow.action,
                flow.sni
                    .as_deref()
                    .map(|sni| format!("  sni={sni}"))
                    .unwrap_or_default()
            );
            for (label, value, canonical) in [
                ("JA3", &flow.tls_ja3, flow.tls_ja3_string.as_deref()),
                ("JA3S", &flow.tls_ja3s, flow.tls_ja3s_string.as_deref()),
                ("JA4", &flow.tls_ja4, None),
                ("QUIC JA4", &flow.quic_ja4, None),
            ] {
                if let Some(value) = value {
                    println!("      {label}: {value}");
                    if let Some(canonical) = canonical {
                        println!("      {label} canonical: {canonical}");
                    }
                }
            }
        }
    }
    let _ = path;
    Ok(())
}

async fn run_inspect_serve(
    args: InspectArgs,
    mut config: Config,
    config_path: PathBuf,
    log_buffer: Arc<LogBuffer>,
) -> Result<()> {
    let bind = args.bind.unwrap_or(config.api.bind);
    if !bind.ip().is_loopback() {
        bail!(
            "inspect --serve is a zero-privilege local workbench and only binds loopback addresses"
        );
    }
    config.general.mode = Mode::Monitor;
    config.general.dry_run = true;
    config.general.setup_wizard = false;
    config.api.enabled = true;
    config.api.bind = bind;
    config.api.token = None;
    config.api.allow_insecure_remote = false;
    // The offline workbench makes no outbound network calls and never touches
    // kernel networking.
    config.integrations.pihole.enabled = false;
    config.integrations.pihole.password = None;
    config.wireguard.enabled = false;
    config.validate()?;

    let config = Arc::new(config);
    let telemetry = Arc::new(Telemetry::new(
        config.telemetry.history_seconds,
        config.telemetry.sample_interval_ms,
        config.general.event_capacity,
    ));
    let rules = RuleStore::new(config_path.clone(), &config)?;
    let engine = Engine::new(
        Arc::clone(&config),
        rules,
        Arc::clone(&telemetry),
        false,
        "pcap-file",
    )?;
    engine.set_replay_clock(true);
    engine.set_traffic_source("replay");
    let mut reader = PcapReader::open(&args.pcap)
        .with_context(|| format!("open pcap {}", args.pcap.display()))?;
    let mut records = 0u64;
    while let Some(record) = reader.next_record()? {
        records += 1;
        engine.process_link_frame(record.link_type, &record.data, record.timestamp);
    }
    engine.maintenance();
    engine.finalize_active_flows("eof");
    engine.set_capture_info(format!("inspect:{}", args.pcap.display()), 0);
    engine.set_backend("pcap-file");

    let runtime = Runtime::new(Arc::clone(&engine), config_path, None, log_buffer)?;
    let api_config = config.api.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = api::serve_runtime(Arc::clone(&runtime), &api_config, None, false, shutdown_rx)
        .await
        .with_context(|| format!("start inspect console on {bind}"))?;
    let shown = api_addr(&config, Some(handle.addr));
    println!();
    println!("  AXION INSPECT WORKBENCH");
    println!("  capture: {}", args.pcap.display());
    println!("  frames:  {records}");
    println!("  console: http://{shown}/");
    println!();
    println!("  Read-only: this local workbench has no management token, no capture");
    println!("  socket, no enforcement and no outbound network calls. Press Ctrl-C to stop.");
    println!();

    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    tokio::select! {
        _ = &mut ctrl_c => {}
        _ = term.recv() => {}
    }
    let _ = shutdown_tx.send(());
    handle.wait().await;
    runtime.shutdown();
    tracing::info!("inspect workbench stopped");
    Ok(())
}

fn api_addr(config: &Config, explicit: Option<SocketAddr>) -> SocketAddr {
    let addr = explicit.unwrap_or(config.api.bind);
    if addr.ip().is_unspecified() {
        if addr.is_ipv4() {
            SocketAddr::new("127.0.0.1".parse().unwrap(), addr.port())
        } else {
            SocketAddr::new("::1".parse().unwrap(), addr.port())
        }
    } else {
        addr
    }
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String)> {
    if let Some(token) = token {
        if token.contains('\r') || token.contains('\n') {
            bail!("management token contains invalid characters");
        }
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .with_context(|| format!("cannot reach Axion API at {addr}; is axion running?"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let host = if addr.is_ipv6() {
        format!("[{}]:{}", addr.ip(), addr.port())
    } else {
        addr.to_string()
    };
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(token) = token {
        request.push_str(&format!("X-Axion-Token: {token}\r\n"));
    }
    if let Some(body) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    if let Some(body) = body {
        request.push_str(body);
    }
    stream.write_all(request.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from Axion API"))?;
    let headers = String::from_utf8_lossy(&raw[..split]);
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line from Axion API"))?;
    let mut body_bytes = raw[split + 4..].to_vec();
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body_bytes = decode_chunked(&body_bytes)?;
    }
    Ok((status, String::from_utf8_lossy(&body_bytes).into_owned()))
}

fn api_error_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| value["error"].as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| body.trim().to_string())
}

fn pretty_json(body: &str) -> Result<String> {
    let value: Value = serde_json::from_str(body)?;
    Ok(serde_json::to_string_pretty(&value)?)
}

fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(line_end) = body.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&body[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|_| anyhow::anyhow!("invalid chunk size in HTTP response"))?;
        body = &body[line_end + 2..];
        if size == 0 {
            break;
        }
        let Some(needed) = size.checked_add(2) else {
            bail!("invalid chunk size in HTTP response");
        };
        if body.len() < needed {
            bail!("truncated chunked HTTP response");
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
    Ok(out)
}

fn format_unix_ms(ms: u64) -> String {
    let secs = ms / 1000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::decode_chunked;

    #[test]
    fn decode_chunked_handles_valid_and_overflow_sizes() {
        assert_eq!(
            decode_chunked(b"4\r\n{\"a\"\r\n1\r\n}\r\n0\r\n\r\n").unwrap(),
            b"{\"a\"}"
        );
        assert!(decode_chunked(b"ffffffffffffffff\r\nx").is_err());
        assert!(decode_chunked(b"zz\r\nx").is_err());
        assert!(decode_chunked(b"5\r\nabc").is_err());
    }
}
