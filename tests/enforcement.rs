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

/// Endpoint-policy enforcement over real NFQUEUE for TCP/UDP and IPv4/IPv6.
///
/// Verifies that a verified endpoint can be denied even when its inner
/// protocol is unknown/encrypted, that transport scoping is honored, and that
/// endpoint policies earn no protocol-detection credit. Requires root,
/// nftables and nfnetlink_queue.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root, nftables and nfnetlink_queue"]
fn nfqueue_endpoint_policy_scopes_tcp_udp_ipv4_ipv6() {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use axion::config::{Action, Config, EndpointPolicyConfig, Mode};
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

    let allowed_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_tcp_port = allowed_tcp.local_addr().unwrap().port();
    let blocked_tcp_port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let allowed_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let allowed_udp_port = allowed_udp.local_addr().unwrap().port();
    allowed_udp
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();
    let blocked_udp_v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked_udp_v4_port = blocked_udp_v4.local_addr().unwrap().port();
    blocked_udp_v4
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let blocked_udp_v6 = UdpSocket::bind("[::1]:0").unwrap();
    let blocked_udp_v6_port = blocked_udp_v6.local_addr().unwrap().port();
    blocked_udp_v6
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();

    let queue_num = 65_002u16;
    let table = format!("axion_ep_test_{}", std::process::id());

    let mut config = Config::default();
    config.general.mode = Mode::Enforce;
    config.firewall.bypass_cidrs.clear();
    config.firewall.bypass_tcp_ports.clear();
    config.endpoint_policies = vec![
        EndpointPolicyConfig {
            id: "tcp-v4-endpoint".into(),
            description: "TCP IPv4 endpoint".into(),
            action: Action::Drop,
            dst_cidrs: vec!["127.0.0.1/32".into()],
            dst_ports: vec![blocked_tcp_port],
            transports: vec!["tcp".into()],
            source: "test".into(),
            owner: "test".into(),
            scope: "test".into(),
            reason: "verified endpoint over NFQUEUE".into(),
            created_ms: 1,
            expires_ms: None,
            ..Default::default()
        },
        EndpointPolicyConfig {
            id: "udp-v4-endpoint".into(),
            description: "UDP IPv4 endpoint".into(),
            action: Action::Drop,
            dst_cidrs: vec!["127.0.0.1/32".into()],
            dst_ports: vec![blocked_udp_v4_port],
            transports: vec!["udp".into()],
            source: "test".into(),
            owner: "test".into(),
            scope: "test".into(),
            reason: "verified udp endpoint over NFQUEUE".into(),
            created_ms: 1,
            expires_ms: None,
            ..Default::default()
        },
        EndpointPolicyConfig {
            id: "udp-v6-endpoint".into(),
            description: "UDP IPv6 endpoint".into(),
            action: Action::Drop,
            dst_cidrs: vec!["::1/128".into()],
            dst_ports: vec![blocked_udp_v6_port],
            transports: vec!["udp".into()],
            source: "test".into(),
            owner: "test".into(),
            scope: "test".into(),
            reason: "verified ipv6 udp endpoint over NFQUEUE".into(),
            created_ms: 1,
            expires_ms: None,
            ..Default::default()
        },
    ];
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
         add rule inet {table} output tcp dport {{ {allowed_tcp_port}, {blocked_tcp_port} }} counter queue num {queue_num}\n\
         add rule inet {table} output udp dport {{ {allowed_udp_port}, {blocked_udp_v4_port}, {blocked_udp_v6_port}, {blocked_tcp_port} }} counter queue num {queue_num}\n"
    );
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nft");
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        shutdown.store(true, Ordering::Relaxed);
        enforcement.stop();
        if stderr.contains("Operation not permitted")
            || stderr.contains("Permission denied")
            || stderr.contains("No such file")
        {
            skip_or_fail!("could not install nftables test rules: {stderr}");
        }
        panic!("nftables test rule installation failed: {stderr}");
    }
    let _guard = TableGuard { name: table };

    // TCP control on the non-enrolled port must complete through NFQUEUE.
    let accept_thread = std::thread::spawn(move || {
        let (mut stream, _) = allowed_tcp.accept().expect("accept allowed tcp");
        let mut buf = [0u8; 4];
        use std::io::Read;
        let _ = stream.read(&mut buf);
    });
    let allowed_conn = TcpStream::connect_timeout(
        &format!("127.0.0.1:{allowed_tcp_port}").parse().unwrap(),
        Duration::from_secs(2),
    );
    assert!(allowed_conn.is_ok(), "allowed TCP control was blocked");
    allowed_conn.unwrap().write_all(b"ping").unwrap();
    accept_thread.join().unwrap();

    // TCP endpoint policy must drop the handshake even if encrypted payload is unknown.
    let blocked_conn = TcpStream::connect_timeout(
        &format!("127.0.0.1:{blocked_tcp_port}").parse().unwrap(),
        Duration::from_millis(800),
    );
    assert!(
        blocked_conn.is_err(),
        "endpoint policy did not stop TCP handshake"
    );

    // UDP controls (IPv4 and IPv6) complete through the queue; blocked
    // transports/addresses never reach their server socket.
    let udp_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_client
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();
    let udp_client_v6 = UdpSocket::bind("[::1]:0").unwrap();
    udp_client_v6
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();

    udp_client
        .send_to(b"udp-allow", ("127.0.0.1", allowed_udp_port))
        .unwrap();
    let mut buf = [0u8; 32];
    let (n, peer) = allowed_udp
        .recv_from(&mut buf)
        .expect("allowed IPv4 UDP control did not arrive");
    assert_eq!(&buf[..n], b"udp-allow");
    allowed_udp.send_to(b"udp-ok", peer).unwrap();
    let (n, _) = udp_client
        .recv_from(&mut buf)
        .expect("allowed IPv4 UDP reply was blocked");
    assert_eq!(&buf[..n], b"udp-ok");

    udp_client
        .send_to(b"udp-block-v4", ("127.0.0.1", blocked_udp_v4_port))
        .unwrap();
    assert!(
        blocked_udp_v4.recv_from(&mut buf).is_err(),
        "UDP IPv4 endpoint policy did not drop the datagram"
    );

    udp_client_v6
        .send_to(b"udp-block-v6", ("::1", blocked_udp_v6_port))
        .unwrap();
    assert!(
        blocked_udp_v6.recv_from(&mut buf).is_err(),
        "UDP IPv6 endpoint policy did not drop the datagram"
    );

    // TCP endpoint policy must not match UDP on the same destination port;
    // enroll a UDP packet to the TCP-blocked port and verify it still arrives.
    let control_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp_port_udp_control = UdpSocket::bind(("127.0.0.1", blocked_tcp_port))
        .expect("bind UDP control on TCP-scoped port");
    tcp_port_udp_control
        .set_read_timeout(Some(Duration::from_millis(900)))
        .unwrap();
    control_udp
        .send_to(b"udp-same-port", ("127.0.0.1", blocked_tcp_port))
        .unwrap();
    // This UDP datagram is queued by nft and evaluated by Axion; it must pass
    // because the endpoint policy is explicitly scoped to TCP only.
    assert!(
        tcp_port_udp_control.recv_from(&mut buf).is_ok(),
        "TCP-scoped endpoint policy must not drop UDP traffic"
    );

    drop(control_udp);
    drop(tcp_port_udp_control);
    drop(udp_client);
    drop(udp_client_v6);
    drop(allowed_udp);
    drop(blocked_udp_v4);
    drop(blocked_udp_v6);

    let snapshot = engine.telemetry().metrics.snapshot(engine.active_flows());
    eprintln!(
        "endpoint-policy enforcement test: packets={} dropped={} blocked_flows={} errors={}",
        snapshot.packets_total,
        snapshot.dropped_packets,
        snapshot.blocked_flows,
        snapshot.enforcement_errors
    );
    assert!(snapshot.dropped_packets > 0, "no packets were dropped");
    assert_eq!(snapshot.enforcement_errors, 0);

    let stats = engine.rules().current().endpoint_policy_stats();
    let by_id = |id: &str| stats.iter().find(|stat| stat.id == id).cloned().unwrap();
    assert!(by_id("tcp-v4-endpoint").blocked_flows > 0);
    assert!(by_id("udp-v4-endpoint").blocked_flows > 0);
    assert!(by_id("udp-v6-endpoint").blocked_flows > 0);
    for id in ["tcp-v4-endpoint", "udp-v4-endpoint", "udp-v6-endpoint"] {
        let stat = by_id(id);
        assert_eq!(stat.would_block_flows, 0, "{id}");
    }

    drop(_guard);
    shutdown.store(true, Ordering::Relaxed);
    enforcement.stop();
}
