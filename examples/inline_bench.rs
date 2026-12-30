//! Reproducible inline NFQUEUE benchmark traffic helper (std-only).
//!
//! Build: cargo build --release --example inline_bench --locked
//! The Python harness scripts/bench-inline.py drives these subcommands inside
//! isolated network namespaces and records throughput, RTT, CPU, RSS, per-queue
//! distribution, drops and correctness checks.

use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAGIC: u64 = 0x4158_494f_4e42_454e; // "AXIONBEN"

fn arg(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

fn arg_usize(args: &[String], key: &str, default: usize) -> usize {
    arg(args, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn arg_u64(args: &[String], key: &str, default: u64) -> u64 {
    arg(args, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn build_payload(size: usize, seq: u64) -> Vec<u8> {
    let size = size.max(16);
    let mut payload = vec![0x5au8; size];
    payload[0..8].copy_from_slice(&MAGIC.to_le_bytes());
    payload[8..16].copy_from_slice(&seq.to_le_bytes());
    payload
}

fn cmd_udp_echo(args: &[String]) {
    let bind = arg(args, "--bind").unwrap_or_else(|| "0.0.0.0".to_string());
    let port = arg_usize(args, "--port", 9000);
    let socket = UdpSocket::bind((bind.as_str(), port as u16)).expect("bind udp echo");
    println!("READY");
    let _ = std::io::stdout().flush();
    let mut buf = vec![0u8; 65_536];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let _ = socket.send_to(&buf[..n], peer);
            }
            Err(_) => continue,
        }
    }
}

fn cmd_udp_sink(args: &[String]) {
    let bind = arg(args, "--bind").unwrap_or_else(|| "0.0.0.0".to_string());
    let port = arg_usize(args, "--port", 9000);
    let count = arg_u64(args, "--count", 1000);
    let socket = UdpSocket::bind((bind.as_str(), port as u16)).expect("bind udp sink");
    socket
        .set_read_timeout(Some(Duration::from_millis(750)))
        .unwrap();
    let mut buf = vec![0u8; 65_536];
    let mut received = 0u64;
    let mut bytes = 0u64;
    let mut corrupt = 0u64;
    let start = Instant::now();
    while received < count {
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                if n >= 16 && u64::from_le_bytes(buf[0..8].try_into().unwrap()) == MAGIC {
                    received += 1;
                    bytes += n as u64;
                } else {
                    corrupt += 1;
                }
            }
            Err(_) => break,
        }
    }
    let dur = start.elapsed().as_secs_f64();
    let pps = if dur > 0.0 {
        received as f64 / dur
    } else {
        0.0
    };
    println!(
        "{{\"received\":{received},\"bytes\":{bytes},\"corrupt\":{corrupt},\"duration_ms\":{:.3},\"pps\":{:.1}}}",
        dur * 1000.0,
        pps
    );
}

fn cmd_udp_send(args: &[String]) {
    let dst = arg(args, "--dst").expect("--dst");
    let port = arg_usize(args, "--port", 9000) as u16;
    let count = arg_u64(args, "--count", 1000);
    let size = arg_usize(args, "--size", 64);
    let sources: Vec<String> = arg(args, "--sources")
        .unwrap_or_else(|| "0.0.0.0".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut sockets: Vec<UdpSocket> = Vec::new();
    for source in &sources {
        let sock = if source == "0.0.0.0" {
            UdpSocket::bind("0.0.0.0:0").expect("bind source")
        } else {
            UdpSocket::bind((source.as_str(), 0)).expect("bind source ip")
        };
        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
        sockets.push(sock);
    }
    let target = format!("{dst}:{port}");
    let start = Instant::now();
    let mut sent = 0u64;
    for seq in 0..count {
        let payload = build_payload(size, seq);
        let sock = &sockets[(seq as usize) % sockets.len()];
        if sock.send_to(&payload, &target).is_ok() {
            sent += 1;
        }
    }
    let dur = start.elapsed().as_secs_f64();
    let pps = if dur > 0.0 { sent as f64 / dur } else { 0.0 };
    println!(
        "{{\"sent\":{sent},\"duration_ms\":{:.3},\"send_pps\":{:.1}}}",
        dur * 1000.0,
        pps
    );
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 * p).ceil() as usize).saturating_sub(1);
    sorted[index.min(sorted.len() - 1)]
}

fn cmd_udp_rtt(args: &[String]) {
    let dst = arg(args, "--dst").expect("--dst");
    let port = arg_usize(args, "--port", 9000) as u16;
    let samples = arg_u64(args, "--samples", 200).max(1);
    let size = arg_usize(args, "--size", 64);
    let sources: Vec<String> = arg(args, "--sources")
        .unwrap_or_else(|| "0.0.0.0".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut sockets: Vec<UdpSocket> = Vec::new();
    for source in &sources {
        let sock = if source == "0.0.0.0" {
            UdpSocket::bind("0.0.0.0:0").expect("bind source")
        } else {
            UdpSocket::bind((source.as_str(), 0)).expect("bind source ip")
        };
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sockets.push(sock);
    }
    let target = format!("{dst}:{port}");
    let mut rtts_us: Vec<f64> = Vec::with_capacity(samples as usize);
    let mut mismatches = 0u64;
    let mut timeouts = 0u64;
    let mut buf = vec![0u8; 65_536];
    for seq in 0..samples {
        let payload = build_payload(size, seq);
        let sock = &sockets[(seq as usize) % sockets.len()];
        let started = Instant::now();
        if sock.send_to(&payload, &target).is_err() {
            timeouts += 1;
            continue;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                if n < payload.len() || buf[..payload.len()] != payload[..] {
                    mismatches += 1;
                }
                rtts_us.push(started.elapsed().as_secs_f64() * 1_000_000.0);
            }
            Err(_) => timeouts += 1,
        }
    }
    let mut sorted = rtts_us.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mean = if sorted.is_empty() {
        0.0
    } else {
        sorted.iter().sum::<f64>() / sorted.len() as f64
    };
    println!(
        "{{\"samples\":{},\"completed\":{},\"mismatches\":{},\"timeouts\":{},\"mean_us\":{:.1},\"p50_us\":{:.1},\"p95_us\":{:.1},\"p99_us\":{:.1},\"max_us\":{:.1}}}",
        samples,
        sorted.len(),
        mismatches,
        timeouts,
        mean,
        percentile(&sorted, 0.50),
        percentile(&sorted, 0.95),
        percentile(&sorted, 0.99),
        sorted.last().copied().unwrap_or(0.0)
    );
}

fn cmd_tcp_sink(args: &[String]) {
    let bind = arg(args, "--bind").unwrap_or_else(|| "0.0.0.0".to_string());
    let port = arg_usize(args, "--port", 9001) as u16;
    let conns = arg_usize(args, "--conns", 1);
    let listener = TcpListener::bind((bind.as_str(), port)).expect("bind tcp sink");
    let bytes = Arc::new(AtomicU64::new(0));
    let packets = Arc::new(AtomicU64::new(0));
    let mismatches = Arc::new(AtomicU64::new(0));
    let start = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let mut handles = Vec::new();
    for _ in 0..conns {
        let (stream, _) = listener.accept().expect("accept tcp");
        let bytes = Arc::clone(&bytes);
        let packets = Arc::clone(&packets);
        let mismatches = Arc::clone(&mismatches);
        let start = Arc::clone(&start);
        handles.push(std::thread::spawn(move || {
            let mut stream = stream;
            let mut buf = vec![0u8; 65536];
            let mut leftover: Vec<u8> = Vec::new();
            let mut expected: u32 = 0;
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        {
                            let mut guard = start.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(Instant::now());
                            }
                        }
                        bytes.fetch_add(n as u64, Ordering::Relaxed);
                        leftover.extend_from_slice(&buf[..n]);
                        let complete = leftover.len() / 4 * 4;
                        for index in (0..complete).step_by(4) {
                            let value =
                                u32::from_le_bytes(leftover[index..index + 4].try_into().unwrap());
                            packets.fetch_add(1, Ordering::Relaxed);
                            if value != expected {
                                mismatches.fetch_add(1, Ordering::Relaxed);
                            }
                            expected = expected.wrapping_add(1);
                        }
                        leftover.drain(..complete);
                    }
                }
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
    let elapsed = start
        .lock()
        .unwrap()
        .map(|instant| instant.elapsed().as_secs_f64())
        .unwrap_or(0.0);
    let total_bytes = bytes.load(Ordering::Relaxed);
    let total_packets = packets.load(Ordering::Relaxed);
    let mbps = if elapsed > 0.0 {
        (total_bytes as f64 * 8.0) / (1_000_000.0 * elapsed)
    } else {
        0.0
    };
    println!(
        "{{\"conns\":{conns},\"bytes\":{total_bytes},\"words\":{total_packets},\"mismatches\":{},\"duration_ms\":{:.3},\"mbps\":{:.2}}}",
        mismatches.load(Ordering::Relaxed),
        elapsed * 1000.0,
        mbps
    );
}

fn connect_tcp_from(source: &str, dst: &str, port: u16) -> std::io::Result<TcpStream> {
    if source == "0.0.0.0" || source.is_empty() {
        return TcpStream::connect((dst, port));
    }
    use std::net::Ipv4Addr;
    use std::os::fd::FromRawFd;
    let ip: Ipv4Addr = source.parse().map_err(std::io::Error::other)?;
    let dst_ip: Ipv4Addr = dst.parse().map_err(std::io::Error::other)?;
    // SAFETY: standard socket/bind/connect called with valid sockaddr_in
    // structures for the lifetime of the calls; fd ownership is transferred to
    // TcpStream on success.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut local: libc::sockaddr_in = std::mem::zeroed();
        local.sin_family = libc::AF_INET as u16;
        local.sin_addr.s_addr = u32::from(ip).to_be();
        local.sin_port = 0;
        if libc::bind(
            fd,
            &local as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let mut remote: libc::sockaddr_in = std::mem::zeroed();
        remote.sin_family = libc::AF_INET as u16;
        remote.sin_addr.s_addr = u32::from(dst_ip).to_be();
        remote.sin_port = port.to_be();
        if libc::connect(
            fd,
            &remote as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        Ok(TcpStream::from_raw_fd(fd))
    }
}

fn cmd_tcp_send(args: &[String]) {
    let dst = arg(args, "--dst").expect("--dst");
    let port = arg_usize(args, "--port", 9001) as u16;
    let conns = arg_usize(args, "--conns", 1);
    let bytes_per_conn = arg_u64(args, "--bytes", 1_000_000);
    let chunk_size = arg_usize(args, "--chunk", 65_536).max(4);
    let sources: Vec<String> = arg(args, "--sources")
        .unwrap_or_else(|| "0.0.0.0".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let start = Instant::now();
    let mut handles = Vec::new();
    for i in 0..conns {
        let dst = dst.clone();
        let source = sources[i % sources.len()].clone();
        handles.push(std::thread::spawn(move || -> u64 {
            let Ok(mut stream) = connect_tcp_from(&source, &dst, port) else {
                return 0;
            };
            let _ = stream.set_nodelay(true);
            let mut buf = Vec::with_capacity(chunk_size);
            let mut word: u32 = 0;
            let mut sent = 0u64;
            while sent < bytes_per_conn {
                buf.clear();
                while buf.len() + 4 <= chunk_size && sent + 4 <= bytes_per_conn {
                    buf.extend_from_slice(&word.to_le_bytes());
                    word = word.wrapping_add(1);
                    sent += 4;
                }
                if buf.is_empty() {
                    break;
                }
                if stream.write_all(&buf).is_err() {
                    break;
                }
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
            sent
        }));
    }
    let mut sent = 0u64;
    for handle in handles {
        sent += handle.join().unwrap_or(0);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let mbps = if elapsed > 0.0 {
        (sent as f64 * 8.0) / (1_000_000.0 * elapsed)
    } else {
        0.0
    };
    println!(
        "{{\"sent_bytes\":{sent},\"duration_ms\":{:.3},\"send_mbps\":{:.2}}}",
        elapsed * 1000.0,
        mbps
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    match mode {
        "udp-echo" => cmd_udp_echo(&args),
        "udp-sink" => cmd_udp_sink(&args),
        "udp-send" => cmd_udp_send(&args),
        "udp-rtt" => cmd_udp_rtt(&args),
        "tcp-sink" => cmd_tcp_sink(&args),
        "tcp-send" => cmd_tcp_send(&args),
        _ => {
            eprintln!(
                "usage: inline_bench <udp-echo|udp-sink|udp-send|udp-rtt|tcp-sink|tcp-send> [--key value]"
            );
            std::process::exit(2);
        }
    }
    let _ = json_escape("");
}
