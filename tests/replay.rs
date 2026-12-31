//! Replay determinism: capture timestamps drive time-dependent decisions even
//! for a mixed corpus exceeding 10,000 flows, independent of wall-clock speed.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use axion::config::Config;

fn ethernet(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 14];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + 20 + payload.len()) as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    ip.extend_from_slice(&tcp);
    ip.extend_from_slice(payload);
    ethernet(&ip)
}

fn write_pcap(path: &PathBuf, records: &[(u32, u32, Vec<u8>)]) {
    let mut out = std::fs::File::create(path).unwrap();
    out.write_all(&0xa1b2c3d4u32.to_le_bytes()).unwrap();
    out.write_all(&2u16.to_le_bytes()).unwrap();
    out.write_all(&4u16.to_le_bytes()).unwrap();
    out.write_all(&0u32.to_le_bytes()).unwrap();
    out.write_all(&0u32.to_le_bytes()).unwrap();
    out.write_all(&65535u32.to_le_bytes()).unwrap();
    out.write_all(&1u32.to_le_bytes()).unwrap();
    for (sec, usec, frame) in records {
        out.write_all(&sec.to_le_bytes()).unwrap();
        out.write_all(&usec.to_le_bytes()).unwrap();
        out.write_all(&(frame.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&(frame.len() as u32).to_le_bytes()).unwrap();
        out.write_all(frame).unwrap();
    }
}

#[test]
fn mixed_ten_thousand_flow_replay_identical_at_different_speeds() {
    let total_flows: u32 = 10_050;
    let mut records: Vec<(u32, u32, Vec<u8>)> = Vec::with_capacity(total_flows as usize * 2);
    let base_sec = 1_700_100_000u32;
    for i in 0..total_flows {
        // Unique client IP across 10.x.y.z so every flow has a distinct 5-tuple.
        let a = 10u8;
        let b = ((i >> 16) & 0xff) as u8;
        let c = ((i >> 8) & 0xff) as u8;
        let d = (i & 0xff) as u8;
        let src = [a, b, c, d];
        let dst = if i % 1000 == 0 {
            [198, 51, 100, 50]
        } else {
            [198, 51, 100, 30]
        };
        let sport = 10_000 + (i % 40_000) as u16;
        let dport = if i % 100 == 0 { 1080 } else { 443 };
        let sec = base_sec + i / 500;
        let usec = (i % 500) * 1000;
        let syn = tcp_frame(src, dst, sport, dport, 1000, 0x02, b"");
        records.push((sec, usec, syn));
        if i % 100 == 0 {
            // Every 100th flow is a complete SOCKS5 request (mixed proxy).
            let mut payload = vec![5, 1, 0, 5, 1, 0, 3, 11];
            payload.extend_from_slice(b"example.com");
            payload.extend_from_slice(&443u16.to_be_bytes());
            records.push((
                sec,
                usec.saturating_add(500),
                tcp_frame(src, dst, sport, 1080, 1001, 0x18, &payload),
            ));
        } else {
            let request = b"GET /index HTTP/1.1\r\nHost: benign.example\r\n\r\n";
            records.push((
                sec,
                usec.saturating_add(500),
                tcp_frame(src, dst, sport, 443, 1001, 0x18, request),
            ));
        }
    }
    // Append a backwards timestamp and an identical timestamp to define/verify
    // monotonic clamping and identical-timestamp handling.
    let src = [10, 250, 0, 1];
    let back = tcp_frame(
        src,
        [198, 51, 100, 30],
        5555,
        80,
        1,
        0x18,
        b"GET /backwards HTTP/1.1\r\nHost: t.example\r\n\r\n",
    );
    records.push((base_sec - 100, 0, back.clone()));
    records.push((base_sec + 100, 0, back));

    let dir = std::env::temp_dir().join(format!("axion-replay-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let fast_path = dir.join("mixed-fast.pcap");
    write_pcap(&fast_path, &records);

    let mut config = Config::default();
    config.general.max_flows = 20_000;
    config.general.event_capacity = 100_000;
    config.firewall.bypass_cidrs.clear();
    config.firewall.bypass_tcp_ports.clear();

    let slow_config = config.clone();
    let fast = axion::inspect::inspect_with(&fast_path, config, 100_000, |_| true)
        .unwrap()
        .expect("fast report");
    let mut counter = 0u64;
    let slow = axion::inspect::inspect_with(&fast_path, slow_config, 100_000, |records_seen| {
        counter += 1;
        if counter == 1 || records_seen.is_multiple_of(2000) {
            std::thread::sleep(Duration::from_millis(15));
        }
        true
    })
    .unwrap()
    .expect("slow report");

    assert!(
        fast.finalized_total >= total_flows as u64,
        "expected at least {total_flows} finalized flows, got {}",
        fast.finalized_total
    );
    assert_eq!(fast.finalized_dropped, 0);
    assert_eq!(fast.finalized_total, slow.finalized_total);
    assert_eq!(fast.flow_records.len(), slow.flow_records.len());
    assert_eq!(fast.records, slow.records);
    assert_eq!(fast.flow_records.len(), fast.finalized_total as usize);

    // Per-flow records, findings, decisions and timestamps must be identical,
    // not just aggregate counts. Exclude wall-clock processing_ms.
    let digest = |report: &axion::inspect::InspectReport| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        use std::hash::{Hash, Hasher};
        serde_json::to_string(&report.flow_records)
            .unwrap()
            .hash(&mut hasher);
        serde_json::to_string(&report.events)
            .unwrap()
            .hash(&mut hasher);
        serde_json::to_string(&report.metrics.protocols)
            .unwrap()
            .hash(&mut hasher);
        hasher.finish()
    };
    assert_eq!(
        digest(&fast),
        digest(&slow),
        "replay speed changed decisions/records/events"
    );

    // Capture timestamps are in events; the backwards timestamp was clamped.
    assert!(fast
        .events
        .iter()
        .all(|event| event.ts_ms >= base_sec as u64 * 1000 - 100 * 1000));
    let socks_records = fast
        .flow_records
        .iter()
        .filter(|record| {
            record
                .snapshot
                .detected_protocols
                .iter()
                .any(|p| p == "socks5")
        })
        .count();
    let expected_socks = (total_flows as usize).div_ceil(100);
    assert_eq!(socks_records, expected_socks);
    assert_eq!(fast.flow_records.len(), total_flows as usize + 1);
    let blocked = fast
        .flow_records
        .iter()
        .filter(|record| record.snapshot.action == "drop")
        .count();
    assert_eq!(
        blocked, socks_records,
        "only direct SOCKS5 evidence should would-block"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn packet_timeline_is_bounded_redacted_and_uses_only_observed_state() {
    let dir = std::env::temp_dir().join(format!("axion-packet-timeline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("timeline.pcap");
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let syn = tcp_frame(src, dst, 5555, 80, 100, 0x02, b"");
    let request = tcp_frame(
        src, dst, 5555, 80, 101, 0x18,
        b"GET /private?token=secretvalue HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer secretvalue\r\n\r\n",
    );
    let mut records = vec![(1000, 0, syn), (1000, 1000, request)];
    records.push((1000, 2000, vec![0; 5]));
    for i in 3..1004 {
        records.push((
            1000,
            i * 1000,
            tcp_frame(src, dst, 5555, 80, 101, 0x10, b""),
        ));
    }
    write_pcap(&path, &records);
    let report = axion::inspect::inspect_path(&path, Config::default(), 100).unwrap();
    assert_eq!(
        report.packet_timeline.len(),
        axion::inspect::MAX_PACKET_TIMELINE
    );
    assert_eq!(report.packet_timeline_omitted, 4);
    assert!(
        report.packet_timeline[0].protocols.is_empty(),
        "SYN cannot contain a future HTTP finding"
    );
    assert!(report.packet_timeline[1]
        .protocols
        .iter()
        .any(|p| p.contains("http")));
    assert_eq!(report.packet_timeline[2].status, "malformed");
    assert!(report.packet_timeline[2].truncated);
    assert!(report.packet_timeline[2].fields.is_empty());
    let tcp = &report.packet_timeline[1].fields;
    assert_eq!(
        tcp.iter()
            .find(|field| field.layer == "TCP" && field.name == "Flags")
            .unwrap()
            .offset,
        47
    );
    assert_eq!(
        tcp.iter()
            .find(|field| field.layer == "IPv4" && field.name == "Source")
            .unwrap()
            .offset,
        26
    );
    let timeline = serde_json::to_string(&report.packet_timeline).unwrap();
    assert!(!timeline.contains("secretvalue"));
    assert!(!timeline.contains("Authorization"));
    assert!(!timeline.contains("/private"));
    let again = axion::inspect::inspect_path(&path, Config::default(), 100).unwrap();
    assert_eq!(
        timeline,
        serde_json::to_string(&again.packet_timeline).unwrap()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn packet_timeline_reassembly_uses_only_sequence_evidence_so_far() {
    let dir =
        std::env::temp_dir().join(format!("axion-reassembly-timeline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sequence.pcap");
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let records = vec![
        (1000, 0, tcp_frame(src, dst, 5555, 80, 100, 0x02, b"")),
        (1000, 1000, tcp_frame(src, dst, 5555, 80, 104, 0x18, b"def")),
        (1000, 2000, tcp_frame(src, dst, 5555, 80, 101, 0x18, b"abc")),
        (1000, 3000, tcp_frame(src, dst, 5555, 80, 101, 0x18, b"abc")),
        (1000, 4000, tcp_frame(src, dst, 5555, 80, 99, 0x18, b"xy")),
    ];
    write_pcap(&path, &records);
    let report = axion::inspect::inspect_path(&path, Config::default(), 100).unwrap();
    let timeline = &report.packet_timeline;
    assert_eq!(timeline[0].direction, Some("client_to_server"));
    let syn = timeline[0].tcp_reassembly.as_ref().unwrap();
    assert_eq!(syn.segment_observation, "no_payload");
    assert_eq!(syn.client.contiguous_bytes, 0);
    assert_eq!(syn.client.pending_bytes, 0);
    let gap = timeline[1].tcp_reassembly.as_ref().unwrap();
    assert_eq!(gap.segment_observation, "gap_observed");
    assert_eq!(gap.client.contiguous_bytes, 0);
    assert_eq!(gap.client.pending_bytes, 3);
    let fill = timeline[2].tcp_reassembly.as_ref().unwrap();
    assert_eq!(fill.segment_observation, "contiguous_sequence");
    assert_eq!(fill.client.contiguous_bytes, 6);
    assert_eq!(fill.client.pending_bytes, 0);
    let repeated = timeline[3].tcp_reassembly.as_ref().unwrap();
    assert_eq!(repeated.segment_observation, "covered_sequence_range");
    assert_eq!(repeated.client.contiguous_bytes, 6);
    assert_eq!(
        timeline[4]
            .tcp_reassembly
            .as_ref()
            .unwrap()
            .segment_observation,
        "before_observed_stream"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn packet_decision_explanation_reflects_only_findings_seen_so_far() {
    let dir = std::env::temp_dir().join(format!("axion-packet-decision-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("decisions.pcap");
    let src = [192, 0, 2, 1];
    let dst = [198, 51, 100, 2];
    let mut request = vec![5, 1, 0, 5, 1, 0, 3, 11];
    request.extend_from_slice(b"example.com");
    request.extend_from_slice(&443u16.to_be_bytes());
    write_pcap(
        &path,
        &[
            (1000, 0, tcp_frame(src, dst, 5555, 1080, 100, 0x02, b"")),
            (
                1000,
                1000,
                tcp_frame(src, dst, 5555, 1080, 101, 0x18, &request),
            ),
        ],
    );
    let report = axion::inspect::inspect_path(&path, Config::default(), 100).unwrap();
    let before = &report.packet_timeline[0];
    let after = &report.packet_timeline[1];
    assert!(before.matched_protocol.is_none());
    assert!(!before
        .decision_reason_codes
        .iter()
        .any(|code| code == "builtin_auto_block"));
    assert_eq!(after.matched_protocol.as_deref(), Some("socks5"));
    assert!(after.matched_confidence.is_some());
    assert!(after
        .decision_reason_codes
        .iter()
        .any(|code| code == "builtin_auto_block"));
    assert_eq!(after.decision, "drop");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn packet_timestamp_before_capture_origin_is_unavailable_not_zero() {
    let dir = std::env::temp_dir().join(format!("axion-packet-clock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("backwards.pcap");
    let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 5555, 80, 100, 0x02, b"");
    write_pcap(&path, &[(1000, 0, frame.clone()), (999, 0, frame)]);
    let report = axion::inspect::inspect_path(&path, Config::default(), 100).unwrap();
    assert_eq!(report.packet_timeline[0].relative_ms, Some(0));
    assert_eq!(report.packet_timeline[1].relative_ms, None);
    std::fs::remove_dir_all(dir).unwrap();
}
