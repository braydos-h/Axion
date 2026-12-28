//! Real inline-enforcement test. Requires root, nfnetlink_queue and nftables.
//!
//! Run with:
//!   sudo -E cargo test --test enforcement -- --ignored --nocapture
//!
//! The test creates a uniquely named inet table that queues only two loopback
//! ports, verifies an allowed TCP handshake and a dropped SYN, then removes the
//! table even on failure.

#[cfg(target_os = "linux")]
macro_rules! skip_or_fail {
    ($($arg:tt)*) => {{
        let reason = format!($($arg)*);
        if std::env::var("AXION_REQUIRE_PRIVILEGED_TESTS").as_deref() == Ok("1") {
            panic!("required privileged test skipped: {reason}");
        }
        eprintln!("SKIP: {reason}");
        return;
    }};
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root, nftables and nfnetlink_queue"]
fn nfqueue_allows_and_drops_real_tcp() {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use axion::config::{Action, Config, MatchConfig, Mode, RuleConfig};
    use axion::engine::Engine;
    use axion::firewall::{self, nfqueue::NfQueue};
    use axion::rules::RuleStore;
    use axion::telemetry::Telemetry;

    // SAFETY: geteuid has no preconditions and does not dereference pointers.
    if unsafe { libc::geteuid() } != 0 {
        skip_or_fail!("enforcement test requires root");
    }
    if Command::new("nft").arg("--version").output().is_err() {
        skip_or_fail!("nft is not installed");
    }

    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    // Keep a listener bound on the blocked port. Besides rejecting the
    // connection, this prevents the kernel from reusing that port as the
    // allowed connection's ephemeral source port (the drop rule matches either
    // side). Prefer a port outside ip_local_port_range when one is available.
    let (blocked_port, _blocked_guard) = {
        let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .ok()
            .and_then(|text| {
                let mut parts = text.split_whitespace();
                let low: u16 = parts.next()?.parse().ok()?;
                let high: u16 = parts.next()?.parse().ok()?;
                Some((low, high))
            })
            .unwrap_or((32768, 60999));
        let high = range.1.saturating_add(1).max(range.0.saturating_add(1));
        let mut chosen = None;
        for port in high..=65535u16 {
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
                chosen = Some((port, listener));
                break;
            }
        }
        chosen.unwrap_or_else(|| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            (port, listener)
        })
    };
    let queue_num = 65_001u16;
    let table = format!("axion_test_{}", std::process::id());

    let mut config = Config::default();
    config.general.mode = Mode::Enforce;
    config.firewall.bypass_cidrs.clear();
    config.firewall.bypass_tcp_ports.clear();
    config.rules = vec![RuleConfig {
        name: "drop-test-port".into(),
        priority: 100,
        action: Action::Drop,
        enabled: true,
        log: true,
        matcher: MatchConfig {
            ports: vec![blocked_port],
            min_confidence: 0.0,
            ..Default::default()
        },
        ..Default::default()
    }];
    let telemetry = Arc::new(Telemetry::new(10, 500, 64));
    let rules = RuleStore::new("enforcement-test.toml".into(), &config).unwrap();

    let queue = match NfQueue::open(queue_num, 128, 65_535, false) {
        Ok(queue) => queue,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::Unsupported
            ) || matches!(
                err.raw_os_error(),
                Some(libc::ENOENT)
                    | Some(libc::ENOPROTOOPT)
                    | Some(libc::EOPNOTSUPP)
                    | Some(libc::ENODEV)
            ) =>
        {
            skip_or_fail!("NFQUEUE unavailable: {err}");
        }
        Err(err) => panic!("NFQUEUE bind failed unexpectedly: {err}"),
    };
    let engine = Engine::new(Arc::new(config), rules, telemetry, true, "nfqueue").expect("engine");
    let shutdown = Arc::new(AtomicBool::new(false));
    let enforcement = firewall::spawn(Arc::clone(&engine), queue, Arc::clone(&shutdown), 16)
        .expect("enforcement thread");

    struct TableGuard {
        name: String,
    }
    impl Drop for TableGuard {
        fn drop(&mut self) {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", &self.name])
                .output();
        }
    }

    let script = format!(
        "add table inet {table}\n\
         add chain inet {table} output {{ type filter hook output priority 0; policy accept; }}\n\
         add rule inet {table} output tcp dport {{ {allowed_port}, {blocked_port} }} counter queue num {queue_num}\n"
    );
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nft");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if stderr.contains("Operation not permitted")
            || stderr.contains("Permission denied")
            || stderr.contains("No such file")
        {
            shutdown.store(true, Ordering::Relaxed);
            enforcement.stop();
            skip_or_fail!("could not install nftables test rules: {stderr}");
        }
        panic!("nftables test rule installation failed: {stderr}");
    }
    let _guard = TableGuard { name: table };

    // Allowed connection must complete through the NFQUEUE ACCEPT verdict.
    let accept_thread = std::thread::spawn(move || {
        let (mut stream, _) = allowed.accept().expect("accept allowed");
        let mut buf = [0u8; 4];
        use std::io::Read;
        let _ = stream.read(&mut buf);
    });
    let allowed_conn = TcpStream::connect_timeout(
        &format!("127.0.0.1:{allowed_port}").parse().unwrap(),
        Duration::from_secs(2),
    );
    if let Err(err) = &allowed_conn {
        let snapshot = engine.telemetry().metrics.snapshot(engine.active_flows());
        eprintln!(
            "enforcement test failure: allowed_port={allowed_port} blocked_port={blocked_port} \
             packets={} dropped={} blocked_flows={} enforcement_errors={} running={} error={err}",
            snapshot.packets_total,
            snapshot.dropped_packets,
            snapshot.blocked_flows,
            snapshot.enforcement_errors,
            enforcement.is_running(),
        );
        if let Ok(output) = Command::new("nft")
            .args(["list", "table", "inet", &_guard.name])
            .output()
        {
            eprintln!(
                "nft table:\n{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if let Ok(proc_text) = std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue") {
            eprintln!("nfnetlink_queue proc:\n{proc_text}");
        }
    }
    assert!(
        allowed_conn.is_ok(),
        "ALLOW verdict failed: {allowed_conn:?}"
    );
    allowed_conn.unwrap().write_all(b"ping").unwrap();
    accept_thread.join().unwrap();

    // Blocked port: SYN is dropped, so a normal closed-port RST must not occur.
    let blocked_conn = TcpStream::connect_timeout(
        &format!("127.0.0.1:{blocked_port}").parse().unwrap(),
        Duration::from_millis(800),
    );
    assert!(
        blocked_conn.is_err(),
        "DROP rule did not stop the TCP handshake"
    );

    let snapshot = engine.telemetry().metrics.snapshot(engine.active_flows());
    eprintln!(
        "enforcement test: packets={} dropped={} blocked_flows={} enforcement_errors={}",
        snapshot.packets_total,
        snapshot.dropped_packets,
        snapshot.blocked_flows,
        snapshot.enforcement_errors
    );
    assert!(snapshot.dropped_packets > 0, "no packets were dropped");
    assert_eq!(snapshot.enforcement_errors, 0);

    drop(_guard);
    shutdown.store(true, Ordering::Relaxed);
    enforcement.stop();
}
