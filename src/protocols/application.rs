//! Bounded structural recognition for widely used application protocols.
//!
//! These detectors recognize only observable wire structure (banners, magic
//! numbers, framing and command syntax). They never parse credentials or
//! payload data, and they do not claim protocol identity from a port number
//! alone. Findings are metadata-only (`application` category) and never
//! trigger the built-in monitor or any enforcement action.

#[derive(Debug, Clone)]
pub struct AppObservation {
    pub protocol: &'static str,
    pub confidence: f32,
    pub stage: &'static str,
    pub direction: &'static str,
    pub evidence: String,
    pub reason_code: &'static str,
    pub incomplete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

/// Try all bounded application detectors and return the strongest (first)
/// structural match for one direction of a flow.
pub fn detect(data: &[u8], transport: Transport) -> Option<AppObservation> {
    if data.is_empty() {
        return None;
    }
    match transport {
        Transport::Tcp => detect_tcp(data),
        Transport::Udp => detect_udp(data),
    }
}

fn detect_tcp(data: &[u8]) -> Option<AppObservation> {
    // Strong magic/framing signatures first.
    if let Some(obs) = detect_smb(data)
        .or_else(|| detect_rdp(data))
        .or_else(|| detect_vnc(data))
        .or_else(|| detect_mysql(data))
        .or_else(|| detect_postgresql(data))
        .or_else(|| detect_mqtt(data))
        .or_else(|| detect_redis(data))
        .or_else(|| detect_sip(data, Transport::Tcp))
        .or_else(|| detect_rtsp(data))
        .or_else(|| detect_telnet(data))
        .or_else(|| detect_ftp(data))
        .or_else(|| detect_smtp(data))
        .or_else(|| detect_imap(data))
        .or_else(|| detect_pop3(data))
        .or_else(|| detect_memcached(data))
    {
        return Some(obs);
    }
    None
}

fn detect_udp(data: &[u8]) -> Option<AppObservation> {
    detect_dhcp(data)
        .or_else(|| detect_stun(data))
        .or_else(|| detect_snmp(data))
        .or_else(|| detect_ntp(data))
        .or_else(|| detect_tftp(data))
        .or_else(|| detect_sip(data, Transport::Udp))
}

fn first_line(data: &[u8], max: usize) -> (Vec<u8>, bool) {
    let limit = data.len().min(max);
    let mut end = limit;
    let mut complete = false;
    for (i, byte) in data[..limit].iter().enumerate() {
        if *byte == b'\n' {
            end = i;
            complete = true;
            break;
        }
    }
    let mut line = data[..end].to_vec();
    if complete && line.last() == Some(&b'\r') {
        line.pop();
    }
    (line, complete)
}

fn ascii_lower(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect::<Vec<_>>()
}

fn contains_ignore_case(haystack: &[u8], needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn starts_with_ignore_case(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && data[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn printable_ascii(data: &[u8]) -> bool {
    data.iter().all(|b| (0x20..=0x7e).contains(b))
}

fn lines(data: &[u8], max_bytes: usize) -> Vec<&[u8]> {
    let limit = data.len().min(max_bytes);
    let mut out = Vec::new();
    let mut start = 0;
    for (i, byte) in data[..limit].iter().enumerate() {
        if *byte == b'\n' {
            let mut line = &data[start..i];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            if !line.is_empty() {
                out.push(line);
            }
            start = i + 1;
        }
    }
    out
}

fn token_upper(line: &[u8]) -> String {
    line.iter()
        .take_while(|b| **b != b' ' && **b != b'\t')
        .map(|b| b.to_ascii_uppercase() as char)
        .collect()
}

// --- Line-oriented text protocols -----------------------------------------

pub fn detect_ftp(data: &[u8]) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 256);
    if line.len() >= 3 && &line[..3] == b"220" {
        let lower = ascii_lower(line.get(3..).unwrap_or(&[]));
        let products = [
            "ftp",
            "vsftpd",
            "proftpd",
            "pure-ftpd",
            "filezilla",
            "serv-u",
            "wu-ftpd",
        ];
        if products.iter().any(|p| contains_ignore_case(&lower, p)) {
            return Some(AppObservation {
                protocol: "ftp",
                confidence: 0.94,
                stage: "greeting",
                direction: "server_to_client",
                evidence: "FTP 220 service-ready banner".to_string(),
                reason_code: "ftp_greeting",
                incomplete: !complete,
            });
        }
    }
    let mut commands = 0usize;
    let mut saw_user = false;
    let mut distinctive = false;
    for line in lines(data, 512) {
        let cmd = token_upper(line);
        match cmd.as_str() {
            "USER" => {
                saw_user = true;
                commands += 1;
            }
            "PASS" => {
                commands += 1;
            }
            "SYST" | "FEAT" | "PASV" | "EPSV" | "PWD" | "CWD" | "TYPE" | "LIST" | "RETR"
            | "STOR" | "SIZE" | "MDTM" => {
                distinctive = true;
                commands += 1;
            }
            _ => {}
        }
    }
    if (saw_user && commands >= 2) || (commands >= 2 && distinctive) {
        return Some(AppObservation {
            protocol: "ftp",
            confidence: 0.94,
            stage: "command",
            direction: "client_to_server",
            evidence: "FTP control-channel command sequence".to_string(),
            reason_code: "ftp_command_sequence",
            incomplete: false,
        });
    }
    None
}

pub fn detect_smtp(data: &[u8]) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 320);
    if line.len() > 4 && &line[..4] == b"220 " {
        let lower = ascii_lower(line.get(4..).unwrap_or(&[]));
        let markers = ["smtp", "esmtp", "postfix", "exim", "sendmail"];
        if markers.iter().any(|p| contains_ignore_case(&lower, p)) {
            return Some(AppObservation {
                protocol: "smtp",
                confidence: 0.95,
                stage: "greeting",
                direction: "server_to_client",
                evidence: "SMTP 220 service-ready banner".to_string(),
                reason_code: "smtp_greeting",
                incomplete: !complete,
            });
        }
    }
    let mut ehlo = false;
    let mut mail_from = false;
    let mut rcpt_to = false;
    let mut data_cmd = false;
    for line in lines(data, 1024) {
        if starts_with_ignore_case(line, b"EHLO ") || starts_with_ignore_case(line, b"HELO ") {
            ehlo = true;
        } else if starts_with_ignore_case(line, b"MAIL FROM:") {
            mail_from = true;
        } else if starts_with_ignore_case(line, b"RCPT TO:") {
            rcpt_to = true;
        } else if line.eq_ignore_ascii_case(b"DATA") {
            data_cmd = true;
        }
    }
    if mail_from && (rcpt_to || ehlo || data_cmd) {
        return Some(AppObservation {
            protocol: "smtp",
            confidence: 0.95,
            stage: "command",
            direction: "client_to_server",
            evidence: "SMTP mail transaction commands".to_string(),
            reason_code: "smtp_command_sequence",
            incomplete: false,
        });
    }
    None
}

pub fn detect_imap(data: &[u8]) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 320);
    if starts_with_ignore_case(&line, b"* OK")
        && (contains_ignore_case(&line, "imap") || contains_ignore_case(&line, "[capability"))
    {
        return Some(AppObservation {
            protocol: "imap",
            confidence: 0.97,
            stage: "greeting",
            direction: "server_to_client",
            evidence: "IMAP * OK greeting with capability/IMAP marker".to_string(),
            reason_code: "imap_greeting",
            incomplete: !complete,
        });
    }
    if starts_with_ignore_case(&line, b"* CAPABILITY") && contains_ignore_case(&line, "IMAP4") {
        return Some(AppObservation {
            protocol: "imap",
            confidence: 0.96,
            stage: "capability",
            direction: "server_to_client",
            evidence: "IMAP capability response".to_string(),
            reason_code: "imap_capability",
            incomplete: !complete,
        });
    }
    for line in lines(data, 768) {
        let mut parts = line.splitn(3, |b| *b == b' ');
        let Some(tag) = parts.next() else { continue };
        let Some(cmd) = parts.next() else { continue };
        if tag.is_empty()
            || tag.len() > 16
            || !tag.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            continue;
        }
        let cmd = cmd.to_ascii_uppercase();
        let commands = [
            "CAPABILITY",
            "LOGIN",
            "AUTHENTICATE",
            "SELECT",
            "EXAMINE",
            "LIST",
            "LSUB",
            "FETCH",
            "UID",
            "STORE",
            "SEARCH",
            "STARTTLS",
            "APPEND",
            "STATUS",
            "LOGOUT",
        ];
        if commands.iter().any(|c| c.as_bytes() == cmd.as_slice()) {
            return Some(AppObservation {
                protocol: "imap",
                confidence: 0.91,
                stage: "command",
                direction: "client_to_server",
                evidence: format!("IMAP tagged {} command", String::from_utf8_lossy(&cmd)),
                reason_code: "imap_command",
                incomplete: false,
            });
        }
    }
    None
}

pub fn detect_pop3(data: &[u8]) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 256);
    if line.starts_with(b"+OK") && (line.len() == 3 || line.len() > 3 && line[3] == b' ') {
        return Some(AppObservation {
            protocol: "pop3",
            confidence: if complete { 0.90 } else { 0.72 },
            stage: "greeting",
            direction: "server_to_client",
            evidence: "POP3 +OK status response".to_string(),
            reason_code: "pop3_status_response",
            incomplete: !complete,
        });
    }
    let mut commands = 0usize;
    let mut user_or_auth = false;
    let mut distinctive = false;
    for line in lines(data, 512) {
        let cmd = token_upper(line);
        match cmd.as_str() {
            "USER" | "PASS" | "APOP" => {
                user_or_auth = true;
                commands += 1;
            }
            "STAT" | "LIST" | "UIDL" | "RETR" | "TOP" | "CAPA" | "STLS" => {
                distinctive = true;
                commands += 1;
            }
            "DELE" | "NOOP" | "RSET" | "QUIT" => commands += 1,
            _ => {}
        }
    }
    if (user_or_auth && commands >= 2) || (commands >= 2 && distinctive) {
        return Some(AppObservation {
            protocol: "pop3",
            confidence: 0.90,
            stage: "command",
            direction: "client_to_server",
            evidence: "POP3 maildrop command sequence".to_string(),
            reason_code: "pop3_command_sequence",
            incomplete: false,
        });
    }
    None
}

pub fn detect_telnet(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 3 || data[0] != 0xff {
        return None;
    }
    if !matches!(data[1], 0xfb..=0xfe) {
        return None;
    }
    // Count bounded IAC option negotiations to avoid matching a single
    // accidental 0xff prefix in binary traffic.
    let mut iac = 0usize;
    let mut i = 0usize;
    let limit = data.len().min(128);
    while i + 2 < limit {
        if data[i] == 0xff && matches!(data[i + 1], 0xfb..=0xfe) {
            iac += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    if iac > 0 {
        return Some(AppObservation {
            protocol: "telnet",
            confidence: if iac >= 2 { 0.95 } else { 0.90 },
            stage: "negotiation",
            direction: "either",
            evidence: format!("Telnet IAC option negotiation ({iac} command(s))"),
            reason_code: "telnet_iac_negotiation",
            incomplete: false,
        });
    }
    None
}

// --- Framed / binary application protocols --------------------------------

pub fn detect_smb(data: &[u8]) -> Option<AppObservation> {
    let (payload, nbss) = if data.starts_with(b"\xffSMB") || data.starts_with(b"\xfeSMB") {
        (data, false)
    } else if data.len() >= 8
        && data[0] == 0x00
        && (data.starts_with(b"\x00\x00\x00\x00\xffSMB")
            || data.starts_with(b"\x00\x00\x00\x00\xfeSMB")
            || data
                .get(4..8)
                .is_some_and(|m| m == b"\xffSMB" || m == b"\xfeSMB"))
    {
        (&data[4..], true)
    } else {
        return None;
    };
    let (version, command) = if payload.starts_with(b"\xffSMB") {
        // SMB1 header command byte follows the 4-byte protocol ID.
        ("SMB1", payload.get(4).copied().unwrap_or(0) as u16)
    } else if payload.starts_with(b"\xfeSMB") {
        // SMB2/3 command is at offset 12 in the 64-byte header.
        (
            "SMB2/3",
            payload
                .get(12..14)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .unwrap_or(0),
        )
    } else {
        return None;
    };
    let stage = if command == 0 { "negotiate" } else { "command" };
    Some(AppObservation {
        protocol: "smb",
        confidence: 0.98,
        stage,
        direction: "either",
        evidence: format!(
            "{version} message{} (command {command})",
            if nbss { " over NetBIOS session" } else { "" }
        ),
        reason_code: "smb_protocol_magic",
        incomplete: false,
    })
}

pub fn detect_rdp(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 7 || data[0] != 0x03 || data[1] != 0x00 {
        return None;
    }
    let total = u16::from_be_bytes([data[2], data[3]]) as usize;
    let li = data[4] as usize;
    if total < 7 || li < 6 || 5 + li != total {
        return None;
    }
    let (stage, direction) = match data[5] {
        0xe0 => ("connection_request", "client_to_server"),
        0xd0 => ("connection_confirm", "server_to_client"),
        _ => return None,
    };
    Some(AppObservation {
        protocol: "rdp",
        confidence: 0.93,
        stage,
        direction,
        evidence: format!("RDP TPKT/X.224 {stage} (declared length {total}, X.224 length {li})"),
        reason_code: "rdp_tpkt_x224",
        incomplete: data.len() < total,
    })
}

pub fn detect_vnc(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 12 || !data.starts_with(b"RFB ") {
        return None;
    }
    let version = &data[4..11];
    if version[3] == b'.'
        && version[0..3].iter().all(|b| b.is_ascii_digit())
        && version[4..7].iter().all(|b| b.is_ascii_digit())
        && (data[11] == b'\n' || data[11] == b'\r')
    {
        return Some(AppObservation {
            protocol: "vnc",
            confidence: 0.99,
            stage: "banner",
            direction: "server_to_client",
            evidence: format!(
                "RFB protocol version banner {}",
                String::from_utf8_lossy(version)
            ),
            reason_code: "vnc_rfb_banner",
            incomplete: false,
        });
    }
    None
}

pub fn detect_mysql(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 4 {
        return None;
    }
    let pkt_len = data[0] as usize | (data[1] as usize) << 8 | (data[2] as usize) << 16;
    if pkt_len < 30 || data[3] != 0 {
        return None;
    }
    let available = data.len().saturating_sub(4).min(pkt_len);
    if available < 30 {
        return None;
    }
    let payload = &data[4..4 + available];
    if payload[0] != 0x0a {
        return None;
    }
    let nul = payload[1..].iter().position(|b| *b == 0)?;
    if nul == 0 || nul > 64 {
        return None;
    }
    let version = &payload[1..1 + nul];
    if !printable_ascii(version)
        || !version.contains(&b'.')
        || !version.iter().any(|b| b.is_ascii_digit())
    {
        return None;
    }
    // Server version + NUL + connection id (4) + auth-plugin-data-1 (8) +
    // filler (1) + capability flags lower (2).
    if payload.len() < 1 + nul + 1 + 4 + 8 + 1 + 2 {
        return None;
    }
    Some(AppObservation {
        protocol: "mysql",
        confidence: 0.96,
        stage: "server_greeting",
        direction: "server_to_client",
        evidence: format!(
            "MySQL protocol 10 server greeting (version {})",
            String::from_utf8_lossy(version)
        ),
        reason_code: "mysql_greeting",
        incomplete: available < pkt_len,
    })
}

pub fn detect_postgresql(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 8 {
        return None;
    }
    let declared = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if !(8..=1_000_000).contains(&declared) {
        return None;
    }
    let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    match version {
        80877103 => Some(AppObservation {
            protocol: "postgresql",
            confidence: 0.95,
            stage: "ssl_request",
            direction: "client_to_server",
            evidence: "PostgreSQL SSLRequest startup packet".to_string(),
            reason_code: "postgresql_startup_packet",
            incomplete: false,
        }),
        80877104 => Some(AppObservation {
            protocol: "postgresql",
            confidence: 0.94,
            stage: "gssenc_request",
            direction: "client_to_server",
            evidence: "PostgreSQL GSSENCRequest startup packet".to_string(),
            reason_code: "postgresql_startup_packet",
            incomplete: false,
        }),
        80877102 => Some(AppObservation {
            protocol: "postgresql",
            confidence: 0.94,
            stage: "cancel_request",
            direction: "client_to_server",
            evidence: "PostgreSQL CancelRequest startup packet".to_string(),
            reason_code: "postgresql_startup_packet",
            incomplete: false,
        }),
        196608 => {
            let available = data.len().min(declared);
            let body = &data[8..available];
            let mut saw_user = false;
            let mut pos = 0usize;
            let mut complete_terminator = false;
            while pos < body.len() && body[pos] != 0 {
                let Some(key_end) = body[pos..].iter().position(|b| *b == 0) else {
                    break;
                };
                let key = &body[pos..pos + key_end];
                pos += key_end + 1;
                if key.is_empty() || !key.iter().all(|b| b.is_ascii_graphic()) {
                    return None;
                }
                if key.eq_ignore_ascii_case(b"user") {
                    saw_user = true;
                }
                let Some(val_end) = body[pos..].iter().position(|b| *b == 0) else {
                    break;
                };
                let value = &body[pos..pos + val_end];
                if !value.is_empty() && !value.iter().all(|b| (0x20..=0x7e).contains(b)) {
                    return None;
                }
                pos += val_end + 1;
                if pos < body.len() && body[pos] == 0 {
                    complete_terminator = true;
                    break;
                }
            }
            if saw_user {
                Some(AppObservation {
                    protocol: "postgresql",
                    confidence: 0.96,
                    stage: "startup_message",
                    direction: "client_to_server",
                    evidence: "PostgreSQL protocol 3.0 startup message with user parameter"
                        .to_string(),
                    reason_code: "postgresql_startup_packet",
                    incomplete: available < declared || !complete_terminator,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn detect_mqtt(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 2 {
        return None;
    }
    let packet_type = data[0] >> 4;
    let flags = data[0] & 0x0f;
    let mut idx = 1usize;
    let mut multiplier = 1usize;
    let mut remaining = 0usize;
    let mut len_complete = false;
    for _ in 0..4 {
        let Some(byte) = data.get(idx) else { break };
        idx += 1;
        remaining += ((byte & 0x7f) as usize) * multiplier;
        if byte & 0x80 == 0 {
            len_complete = true;
            break;
        }
        multiplier *= 128;
    }
    if !len_complete || remaining > 1_000_000 {
        return None;
    }
    if packet_type == 1 && flags == 0 {
        let proto_len_bytes = data.get(idx..idx + 2)?;
        let proto_len = u16::from_be_bytes([proto_len_bytes[0], proto_len_bytes[1]]) as usize;
        let name_start = idx + 2;
        if proto_len != 4 && proto_len != 6 {
            return None;
        }
        let name = data.get(name_start..name_start + proto_len)?;
        let level = data.get(name_start + proto_len).copied()?;
        let valid_name_level =
            (name == b"MQTT" && matches!(level, 4 | 5)) || (name == b"MQIsdp" && level == 3);
        if !valid_name_level {
            return None;
        }
        let connect_flags = data.get(name_start + proto_len + 1).copied()?;
        if connect_flags & 0x01 != 0 {
            return None;
        }
        let header_len = name_start + proto_len + 2 + 2;
        let _ = data.get(header_len - 2..header_len)?;
        return Some(AppObservation {
            protocol: "mqtt",
            confidence: 0.97,
            stage: "connect",
            direction: "client_to_server",
            evidence: format!(
                "MQTT CONNECT (protocol {}, level {level}, remaining length {remaining})",
                String::from_utf8_lossy(name)
            ),
            reason_code: "mqtt_connect_packet",
            incomplete: data.len() < idx + remaining,
        });
    }
    if packet_type == 2 && flags == 0 && remaining == 2 {
        if let Some(body) = data.get(idx..idx + 2) {
            if body[0] <= 1 && body[1] <= 5 {
                return Some(AppObservation {
                    protocol: "mqtt",
                    confidence: 0.86,
                    stage: "connack",
                    direction: "server_to_client",
                    evidence: format!(
                        "MQTT CONNACK (session present {}, return code {})",
                        body[0] & 1,
                        body[1]
                    ),
                    reason_code: "mqtt_connack_packet",
                    incomplete: false,
                });
            }
        }
    }
    None
}

pub fn detect_redis(data: &[u8]) -> Option<AppObservation> {
    if data.first() != Some(&b'*') {
        return None;
    }
    let limit = data.len().min(256);
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    for (i, byte) in data[..limit].iter().enumerate() {
        if *byte == b'\n' {
            let mut line = &data[start..i];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            lines.push(line);
            start = i + 1;
            if lines.len() == 3 {
                break;
            }
        }
    }
    if lines.len() < 3 {
        return None;
    }
    let count = std::str::from_utf8(&lines[0][1..])
        .ok()?
        .parse::<usize>()
        .ok()?;
    if !(1..=32).contains(&count) || lines[1].first() != Some(&b'$') {
        return None;
    }
    let bulk_len = std::str::from_utf8(&lines[1][1..])
        .ok()?
        .parse::<usize>()
        .ok()?;
    if !(1..=64).contains(&bulk_len) || lines[2].len() != bulk_len {
        return None;
    }
    let command = lines[2];
    if !command.iter().all(|b| b.is_ascii_uppercase() || *b == b'_') {
        return None;
    }
    let commands = [
        "PING",
        "GET",
        "SET",
        "SETEX",
        "SETNX",
        "DEL",
        "UNLINK",
        "EXISTS",
        "EXPIRE",
        "PEXPIRE",
        "TTL",
        "PTTL",
        "INCR",
        "DECR",
        "INCRBY",
        "DECRBY",
        "HSET",
        "HGET",
        "HDEL",
        "HGETALL",
        "LPUSH",
        "RPUSH",
        "LPOP",
        "RPOP",
        "LRANGE",
        "SADD",
        "SREM",
        "SMEMBERS",
        "ZADD",
        "ZRANGE",
        "AUTH",
        "HELLO",
        "SELECT",
        "INFO",
        "KEYS",
        "SCAN",
        "MGET",
        "MSET",
        "CONFIG",
        "CLIENT",
        "CLUSTER",
        "EVAL",
        "EVALSHA",
        "FLUSHALL",
        "FLUSHDB",
        "MULTI",
        "EXEC",
        "DISCARD",
        "PUBLISH",
        "SUBSCRIBE",
        "PSUBSCRIBE",
        "UNSUBSCRIBE",
        "PUBSUB",
        "TYPE",
        "STRLEN",
        "APPEND",
        "RENAME",
        "COPY",
        "DUMP",
        "RESTORE",
        "PFADD",
        "PFCOUNT",
        "GEOADD",
        "GEODIST",
        "XADD",
        "XREAD",
        "ACL",
        "COMMAND",
        "WAIT",
        "UNWATCH",
        "WATCH",
        "ROLE",
        "SAVE",
        "BGSAVE",
    ];
    if !commands.iter().any(|c| c.as_bytes() == command) {
        return None;
    }
    Some(AppObservation {
        protocol: "redis",
        confidence: 0.95,
        stage: "command",
        direction: "client_to_server",
        evidence: format!(
            "Redis RESP array command {} ({} bulk argument(s))",
            String::from_utf8_lossy(command),
            count
        ),
        reason_code: "redis_resp_command",
        incomplete: false,
    })
}

pub fn detect_memcached(data: &[u8]) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 512);
    if line.is_empty() || !complete || !printable_ascii(&line) {
        return None;
    }
    let tokens: Vec<&[u8]> = line
        .split(|b| *b == b' ' || *b == b'\t')
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }
    let cmd = String::from_utf8_lossy(tokens[0]).to_ascii_lowercase();
    if tokens[0].eq_ignore_ascii_case(b"STAT") && tokens.len() >= 3 {
        return Some(AppObservation {
            protocol: "memcached",
            confidence: 0.82,
            stage: "stats",
            direction: "server_to_client",
            evidence: "Memcached STAT key/value response line".to_string(),
            reason_code: "memcached_text_protocol",
            incomplete: false,
        });
    }
    if tokens[0].eq_ignore_ascii_case(b"VERSION") && tokens.len() == 2 {
        return Some(AppObservation {
            protocol: "memcached",
            confidence: 0.82,
            stage: "version",
            direction: "server_to_client",
            evidence: "Memcached VERSION response".to_string(),
            reason_code: "memcached_text_protocol",
            incomplete: false,
        });
    }
    let storage = ["set", "add", "replace", "append", "prepend", "cas"];
    if storage.contains(&cmd.as_str()) && tokens.len() >= 5 {
        let numeric = |idx: usize| {
            tokens
                .get(idx)
                .and_then(|t| std::str::from_utf8(t).ok())
                .and_then(|s| s.parse::<u64>().ok())
        };
        let flags_ok = numeric(2).is_some();
        let exp_ok = numeric(3).is_some();
        let bytes_ok = numeric(4).is_some_and(|n| n <= 16 * 1024 * 1024);
        let cas_ok = cmd != "cas" || numeric(5).is_some();
        let key_ok = !tokens[1].is_empty()
            && tokens[1].len() <= 250
            && !tokens[1].iter().any(|b| *b <= 0x20);
        if key_ok && flags_ok && exp_ok && bytes_ok && cas_ok {
            return Some(AppObservation {
                protocol: "memcached",
                confidence: 0.93,
                stage: "storage_command",
                direction: "client_to_server",
                evidence: format!("Memcached {cmd} storage command with numeric parameters"),
                reason_code: "memcached_text_protocol",
                incomplete: false,
            });
        }
    }
    let retrieval = ["get", "gets", "gat", "gats"];
    if retrieval.contains(&cmd.as_str()) && tokens.len() >= 2 && tokens.len() <= 33 {
        let keys_ok = tokens[1..]
            .iter()
            .all(|key| !key.is_empty() && key.len() <= 250 && !key.iter().any(|b| *b <= 0x20));
        if keys_ok {
            return Some(AppObservation {
                protocol: "memcached",
                confidence: 0.80,
                stage: "retrieval_command",
                direction: "client_to_server",
                evidence: format!("Memcached {cmd} retrieval command"),
                reason_code: "memcached_text_protocol",
                incomplete: false,
            });
        }
    }
    None
}

// --- Telephony / streaming text protocols ---------------------------------

pub fn detect_sip(data: &[u8], _transport: Transport) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 512);
    if starts_with_ignore_case(&line, b"SIP/2.0 ") {
        let status = line.get(8..11)?;
        if status.iter().all(|b| b.is_ascii_digit()) {
            return Some(AppObservation {
                protocol: "sip",
                confidence: 0.97,
                stage: "response",
                direction: "server_to_client",
                evidence: format!(
                    "SIP/2.0 response status {}",
                    String::from_utf8_lossy(status)
                ),
                reason_code: "sip_start_line",
                incomplete: !complete,
            });
        }
    }
    if let Some(space) = line.iter().position(|b| *b == b' ') {
        let method = &line[..space];
        let rest = &line[space + 1..];
        let methods = [
            "INVITE",
            "REGISTER",
            "OPTIONS",
            "BYE",
            "ACK",
            "CANCEL",
            "SUBSCRIBE",
            "NOTIFY",
            "MESSAGE",
            "PUBLISH",
            "INFO",
            "REFER",
            "PRACK",
            "UPDATE",
        ];
        if methods
            .iter()
            .any(|m| m.as_bytes().eq_ignore_ascii_case(method))
            && (starts_with_ignore_case(rest, b"sip:") || starts_with_ignore_case(rest, b"sips:"))
            && contains_ignore_case(rest, " SIP/2.0")
        {
            return Some(AppObservation {
                protocol: "sip",
                confidence: 0.97,
                stage: "request",
                direction: "client_to_server",
                evidence: format!(
                    "SIP {} request with SIP/2.0 start line",
                    String::from_utf8_lossy(method).to_ascii_uppercase()
                ),
                reason_code: "sip_start_line",
                incomplete: !complete,
            });
        }
    }
    None
}

pub fn detect_rtsp(data: &[u8]) -> Option<AppObservation> {
    let (line, complete) = first_line(data, 512);
    if starts_with_ignore_case(&line, b"RTSP/1.0 ") {
        let status = line.get(9..12)?;
        if status.iter().all(|b| b.is_ascii_digit()) {
            return Some(AppObservation {
                protocol: "rtsp",
                confidence: 0.97,
                stage: "response",
                direction: "server_to_client",
                evidence: format!(
                    "RTSP/1.0 response status {}",
                    String::from_utf8_lossy(status)
                ),
                reason_code: "rtsp_start_line",
                incomplete: !complete,
            });
        }
    }
    if let Some(space) = line.iter().position(|b| *b == b' ') {
        let method = &line[..space];
        let rest = &line[space + 1..];
        let methods = [
            "OPTIONS",
            "DESCRIBE",
            "SETUP",
            "PLAY",
            "PAUSE",
            "TEARDOWN",
            "GET_PARAMETER",
            "SET_PARAMETER",
            "ANNOUNCE",
            "RECORD",
            "REDIRECT",
        ];
        if methods
            .iter()
            .any(|m| m.as_bytes().eq_ignore_ascii_case(method))
            && starts_with_ignore_case(rest, b"rtsp://")
            && contains_ignore_case(rest, " RTSP/1.0")
        {
            return Some(AppObservation {
                protocol: "rtsp",
                confidence: 0.97,
                stage: "request",
                direction: "client_to_server",
                evidence: format!(
                    "RTSP {} request with RTSP/1.0 start line",
                    String::from_utf8_lossy(method).to_ascii_uppercase()
                ),
                reason_code: "rtsp_start_line",
                incomplete: !complete,
            });
        }
    }
    None
}

// --- UDP protocol detectors -----------------------------------------------

pub fn detect_dhcp(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 240 || data[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let op = data[0];
    if !matches!(op, 1 | 2) || data[1] != 1 || data[2] > 16 {
        return None;
    }
    let (msg_type, options_ok) = dhcp_message_type(&data[240..]);
    let name = dhcp_type_name(msg_type);
    let direction = if op == 1 {
        "client_to_server"
    } else {
        "server_to_client"
    };
    Some(AppObservation {
        protocol: "dhcp",
        confidence: if msg_type.is_some() { 0.98 } else { 0.94 },
        stage: name,
        direction,
        evidence: format!(
            "DHCPv4 BOOTP message (op {}, magic cookie{}, type {})",
            if op == 1 { "request" } else { "reply" },
            if options_ok { ", options parsed" } else { "" },
            name
        ),
        reason_code: "dhcp_magic_cookie",
        incomplete: false,
    })
}

fn dhcp_message_type(options: &[u8]) -> (Option<u8>, bool) {
    let mut pos = 0usize;
    let limit = options.len().min(1024);
    let mut parsed_any = false;
    while pos < limit {
        let code = options[pos];
        pos += 1;
        match code {
            0 => continue,
            255 => return (None, parsed_any),
            _ => {
                let Some(len) = options.get(pos).copied() else {
                    return (None, parsed_any);
                };
                pos += 1;
                let len = len as usize;
                if pos + len > limit {
                    return (None, parsed_any);
                }
                parsed_any = true;
                if code == 53 && len == 1 {
                    return (Some(options[pos]), true);
                }
                pos += len;
            }
        }
    }
    (None, parsed_any)
}

fn dhcp_type_name(msg_type: Option<u8>) -> &'static str {
    match msg_type {
        Some(1) => "discover",
        Some(2) => "offer",
        Some(3) => "request",
        Some(4) => "decline",
        Some(5) => "ack",
        Some(6) => "nak",
        Some(7) => "release",
        Some(8) => "inform",
        _ => "message",
    }
}

pub fn detect_stun(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 20 || data[0] & 0xc0 != 0 {
        return None;
    }
    if data[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let length = u16::from_be_bytes([data[2], data[3]]) as usize;
    if length % 4 != 0 || 20 + length > data.len() {
        return None;
    }
    let (stage, direction) = match msg_type {
        0x0001 => ("binding_request", "client_to_server"),
        0x0011 => ("binding_indication", "client_to_server"),
        0x0101 => ("binding_response", "server_to_client"),
        0x0111 => ("binding_error", "server_to_client"),
        0x0003 => ("allocate_request", "client_to_server"),
        0x0103 => ("allocate_response", "server_to_client"),
        0x0113 => ("allocate_error", "server_to_client"),
        0x0004 => ("refresh_request", "client_to_server"),
        0x0104 => ("refresh_response", "server_to_client"),
        0x0006 => ("send_indication", "client_to_server"),
        0x0016 => ("data_indication", "server_to_client"),
        0x0007 => ("data_indication", "server_to_client"),
        0x0008 => ("create_permission_request", "client_to_server"),
        0x0108 => ("create_permission_response", "server_to_client"),
        0x0009 => ("channel_bind_request", "client_to_server"),
        0x0109 => ("channel_bind_response", "server_to_client"),
        _ => return None,
    };
    Some(AppObservation {
        protocol: "stun",
        confidence: 0.97,
        stage,
        direction,
        evidence: format!(
            "STUN message type 0x{msg_type:04x} with RFC 5389 magic cookie (length {length})"
        ),
        reason_code: "stun_magic_cookie",
        incomplete: false,
    })
}

fn ber_length(data: &[u8], idx: usize) -> Option<(usize, usize)> {
    let first = *data.get(idx)?;
    if first & 0x80 == 0 {
        return Some((first as usize, idx + 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || idx + 1 + count > data.len() {
        return None;
    }
    let mut len = 0usize;
    for byte in &data[idx + 1..idx + 1 + count] {
        len = len.checked_mul(256)?.checked_add(*byte as usize)?;
    }
    Some((len, idx + 1 + count))
}

pub fn detect_snmp(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 10 || data[0] != 0x30 {
        return None;
    }
    let (outer_len, mut pos) = ber_length(data, 1)?;
    if outer_len == 0 || 1 + (pos - 1) + outer_len > data.len() {
        return None;
    }
    if data[pos] != 0x02 {
        return None;
    }
    let (ver_len, next) = ber_length(data, pos + 1)?;
    if ver_len != 1 || next >= data.len() {
        return None;
    }
    let version = data[next];
    if version > 3 {
        return None;
    }
    pos = next + 1;
    if version == 3 {
        // SNMPv3: msgGlobalData SEQUENCE, then a security-model OCTET STRING.
        if data.get(pos) != Some(&0x30) {
            return None;
        }
        let (global_len, after_global) = ber_length(data, pos + 1)?;
        if global_len == 0 || after_global + global_len > data.len() {
            return None;
        }
        if data.get(after_global) != Some(&0x04) {
            return None;
        }
        return Some(AppObservation {
            protocol: "snmp",
            confidence: 0.94,
            stage: "v3_message",
            direction: "either",
            evidence: "SNMPv3 ASN.1 message header".to_string(),
            reason_code: "snmp_asn1_structure",
            incomplete: false,
        });
    }
    if data.get(pos) != Some(&0x04) {
        return None;
    }
    let (community_len, pdu_pos) = ber_length(data, pos + 1)?;
    if community_len == 0 || community_len > 255 || pdu_pos + community_len >= data.len() {
        return None;
    }
    let pdu_tag = data[pdu_pos + community_len];
    let (stage, direction) = match pdu_tag {
        0xa0 => ("get_request", "client_to_server"),
        0xa1 => ("get_next_request", "client_to_server"),
        0xa2 => ("response", "server_to_client"),
        0xa3 => ("set_request", "client_to_server"),
        0xa4 => ("trap", "server_to_client"),
        0xa5 => ("get_bulk_request", "client_to_server"),
        0xa6 => ("inform_request", "client_to_server"),
        0xa7 => ("trap_v2", "server_to_client"),
        0xa8 => ("report", "server_to_client"),
        _ => return None,
    };
    let (pdu_len, pdu_body) = ber_length(data, pdu_pos + community_len + 1)?;
    if pdu_len == 0 || pdu_body + pdu_len > data.len() {
        return None;
    }
    Some(AppObservation {
        protocol: "snmp",
        confidence: 0.96,
        stage,
        direction,
        evidence: format!(
            "SNMPv{} ASN.1 {stage} message (community string not retained)",
            version + 1
        ),
        reason_code: "snmp_asn1_structure",
        incomplete: false,
    })
}

pub fn detect_ntp(data: &[u8]) -> Option<AppObservation> {
    if data.len() != 48 {
        return None;
    }
    let first = data[0];
    let version = (first >> 3) & 0x07;
    let mode = first & 0x07;
    if !(1..=4).contains(&version) || !matches!(mode, 3 | 4) {
        return None;
    }
    let stratum = data[1];
    let poll = data[2] as i8;
    let precision = data[3] as i8;
    if stratum > 15 || !(0..=17).contains(&poll) || !(-30..=0).contains(&precision) {
        return None;
    }
    if mode == 3 {
        // Client request: zero root delay/dispersion/refid and stratum 0.
        if stratum != 0 || data[4..16].iter().any(|b| *b != 0) {
            return None;
        }
        Some(AppObservation {
            protocol: "ntp",
            confidence: 0.92,
            stage: "client_request",
            direction: "client_to_server",
            evidence: format!("NTPv{version} client request header (48 bytes, stratum 0)"),
            reason_code: "ntp_header_structure",
            incomplete: false,
        })
    } else {
        if stratum == 0 {
            // Kiss-o'-Death still carries a server transmit timestamp.
            if data[40..48].iter().all(|b| *b == 0) {
                return None;
            }
        }
        if data[32..40].iter().all(|b| *b == 0) || data[40..48].iter().all(|b| *b == 0) {
            return None;
        }
        Some(AppObservation {
            protocol: "ntp",
            confidence: 0.94,
            stage: "server_response",
            direction: "server_to_client",
            evidence: format!("NTPv{version} server response header (48 bytes, stratum {stratum})"),
            reason_code: "ntp_header_structure",
            incomplete: false,
        })
    }
}

pub fn detect_tftp(data: &[u8]) -> Option<AppObservation> {
    if data.len() < 4 {
        return None;
    }
    let opcode = u16::from_be_bytes([data[0], data[1]]);
    match opcode {
        1 | 2 => {
            let rest = &data[2..];
            let name_end = rest.iter().position(|b| *b == 0)?;
            if name_end == 0 || name_end > 255 || !printable_ascii(&rest[..name_end]) {
                return None;
            }
            let mode_start = name_end + 1;
            let mode_end = rest[mode_start..].iter().position(|b| *b == 0)?;
            if mode_end == 0 || mode_end > 32 {
                return None;
            }
            let mode = &rest[mode_start..mode_start + mode_end];
            if !(mode.eq_ignore_ascii_case(b"octet")
                || mode.eq_ignore_ascii_case(b"netascii")
                || mode.eq_ignore_ascii_case(b"mail"))
            {
                return None;
            }
            let stage = if opcode == 1 {
                "read_request"
            } else {
                "write_request"
            };
            Some(AppObservation {
                protocol: "tftp",
                confidence: 0.95,
                stage,
                direction: "client_to_server",
                evidence: format!(
                    "TFTP {} opcode with NUL-terminated filename and {} mode",
                    stage,
                    String::from_utf8_lossy(mode)
                ),
                reason_code: "tftp_request_structure",
                incomplete: false,
            })
        }
        5 => {
            if data.len() < 5 {
                return None;
            }
            let code = u16::from_be_bytes([data[2], data[3]]);
            if code > 8 {
                return None;
            }
            let msg = &data[4..];
            let end = msg.iter().position(|b| *b == 0)?;
            if end == 0 || end > 255 || !printable_ascii(&msg[..end]) {
                return None;
            }
            Some(AppObservation {
                protocol: "tftp",
                confidence: 0.90,
                stage: "error",
                direction: "server_to_client",
                evidence: format!("TFTP ERROR packet (code {code})"),
                reason_code: "tftp_error_structure",
                incomplete: false,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_protocol(obs: Option<AppObservation>, expected: &str) {
        let obs = obs.unwrap_or_else(|| panic!("expected {expected} observation"));
        assert_eq!(obs.protocol, expected);
        assert!(obs.confidence >= 0.7, "{} confidence", expected);
        assert!(obs.confidence <= 1.0, "{} confidence", expected);
        assert!(!obs.evidence.is_empty());
    }

    #[test]
    fn detects_text_protocols() {
        assert_protocol(detect_ftp(b"220 (vsFTPd 3.0.5)\r\n"), "ftp");
        assert_protocol(detect_ftp(b"USER alice\r\nPASS secret\r\nSYST\r\n"), "ftp");
        assert_protocol(
            detect_smtp(b"220 mail.example.com ESMTP Postfix\r\n"),
            "smtp",
        );
        assert_protocol(
            detect_smtp(
                b"EHLO client.example\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\n",
            ),
            "smtp",
        );
        assert_protocol(
            detect_imap(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n"),
            "imap",
        );
        assert_protocol(detect_imap(b"a001 LOGIN user pass\r\n"), "imap");
        assert_protocol(detect_pop3(b"+OK Dovecot ready.\r\n"), "pop3");
        assert_protocol(
            detect_pop3(b"USER alice\r\nPASS secret\r\nSTAT\r\n"),
            "pop3",
        );
        assert_protocol(
            detect_telnet(&[0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01]),
            "telnet",
        );
    }

    #[test]
    fn rejects_text_false_positives() {
        assert!(detect_ftp(b"USER only\r\n").is_none());
        assert!(detect_smtp(b"220 Welcome to example.com\r\n").is_none());
        assert!(detect_imap(b"OK not imap\r\n").is_none());
        assert!(detect_pop3(b"OK plain\r\n").is_none());
        assert!(detect_telnet(b"GET / HTTP/1.1\r\n").is_none());
        assert!(detect_sip(b"GET / HTTP/1.1\r\n", Transport::Tcp).is_none());
        assert!(detect_rtsp(b"GET / HTTP/1.1\r\n").is_none());
        assert!(detect_redis(b"*1\r\n$4\r\nNOPE\r\n").is_none());
        assert!(detect_memcached(b"set only\r\n").is_none());
    }

    #[test]
    fn detects_framed_tcp_protocols() {
        let mut smb2 = vec![0u8; 64];
        smb2[0..4].copy_from_slice(b"\xfeSMB");
        smb2[12] = 0;
        assert_protocol(detect_smb(&smb2), "smb");
        assert_protocol(detect_smb(b"\x00\x00\x00\x40\xffSMB\x72"), "smb");
        let mut rdp = vec![0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0];
        rdp.extend_from_slice(&[0; 13]);
        assert_protocol(detect_rdp(&rdp), "rdp");
        assert_eq!(detect_rdp(&rdp).unwrap().stage, "connection_request");
        assert_protocol(detect_vnc(b"RFB 003.008\n"), "vnc");
        assert!(detect_vnc(b"RFB 003.008x").is_none());

        let mut mysql_payload = vec![0x0a];
        mysql_payload.extend_from_slice(b"8.0.36\0");
        mysql_payload.extend_from_slice(&[1, 0, 0, 0]);
        mysql_payload.extend_from_slice(&[0; 8]);
        mysql_payload.push(0);
        mysql_payload.extend_from_slice(&[0xff, 0xff]);
        mysql_payload.extend_from_slice(&[0; 12]);
        let mut mysql = Vec::new();
        mysql.extend_from_slice(&(mysql_payload.len() as u32).to_le_bytes()[..3]);
        mysql.push(0);
        mysql.extend_from_slice(&mysql_payload);
        assert_protocol(detect_mysql(&mysql), "mysql");

        let mut pg = vec![0, 0, 0, 24];
        pg.extend_from_slice(&196608u32.to_be_bytes());
        pg.extend_from_slice(b"user\0alice\0database\0db\0\0");
        assert_protocol(detect_postgresql(&pg), "postgresql");
        assert_protocol(
            detect_postgresql(&[0, 0, 0, 8, 4, 210, 22, 47]),
            "postgresql",
        );

        let mut mqtt = vec![0x10, 0x0c, 0x00, 0x04];
        mqtt.extend_from_slice(b"MQTT");
        mqtt.extend_from_slice(&[4, 2, 0, 60, 0, 16]);
        assert_protocol(detect_mqtt(&mqtt), "mqtt");

        assert_protocol(detect_redis(b"*2\r\n$3\r\nGET\r\n$5\r\nhello\r\n"), "redis");
        assert_protocol(
            detect_memcached(b"set key 0 60 5\r\nhello\r\n"),
            "memcached",
        );
        assert_protocol(detect_memcached(b"STAT pid 1234\r\n"), "memcached");
        assert_protocol(
            detect_sip(
                b"INVITE sip:bob@example.com SIP/2.0\r\nVia: x\r\n\r\n",
                Transport::Tcp,
            ),
            "sip",
        );
        assert_protocol(
            detect_sip(b"SIP/2.0 200 OK\r\nVia: x\r\n\r\n", Transport::Udp),
            "sip",
        );
        assert_protocol(
            detect_rtsp(b"DESCRIBE rtsp://example.com/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
            "rtsp",
        );
        assert_protocol(detect_rtsp(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n"), "rtsp");
    }

    #[test]
    fn detects_udp_protocols() {
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 1;
        dhcp[1] = 1;
        dhcp[2] = 6;
        dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        dhcp.extend_from_slice(&[53, 1, 1, 255]);
        let obs = detect_dhcp(&dhcp).unwrap();
        assert_eq!(obs.stage, "discover");

        let mut stun = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        stun.extend_from_slice(&[0x11; 12]);
        let obs = detect_stun(&stun).unwrap();
        assert_eq!(obs.stage, "binding_request");

        // SNMPv2c GetRequest with a bounded dummy PDU.
        let mut snmp = vec![
            0x30, 0x1a, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x0d, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x02, 0x05, 0x00,
        ];
        snmp[1] = (snmp.len() - 2) as u8;
        assert_protocol(detect_snmp(&snmp), "snmp");
        snmp[0] = 0x31;
        assert!(detect_snmp(&snmp).is_none());

        let mut ntp_request = vec![0u8; 48];
        ntp_request[0] = 0x23; // version 4, mode 3
        ntp_request[2] = 6;
        ntp_request[3] = 0xec; // -20
        assert_protocol(detect_ntp(&ntp_request), "ntp");
        let mut ntp_response = vec![0u8; 48];
        ntp_response[0] = 0x24; // version 4, mode 4
        ntp_response[1] = 2;
        ntp_response[2] = 6;
        ntp_response[3] = 0xec;
        ntp_response[32..40].fill(1);
        ntp_response[40..48].fill(2);
        assert_eq!(detect_ntp(&ntp_response).unwrap().stage, "server_response");

        let mut tftp = vec![0x00, 0x01];
        tftp.extend_from_slice(b"file.txt\0octet\0");
        assert_protocol(detect_tftp(&tftp), "tftp");
        tftp[1] = 9;
        assert!(detect_tftp(&tftp).is_none());
    }
}
