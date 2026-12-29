use serde::Serialize;

use super::tls::valid_hostname;

const MAX_SOCKS4_USER_LEN: usize = 255;
const MAX_SOCKS4_HOST_LEN: usize = 253;

#[derive(Debug, Clone, Serialize, Default)]
pub struct SocksInfo {
    pub version: u8,
    pub stage: String,
    pub command: Option<u8>,
    pub address: Option<String>,
    pub address_type: String,
    pub port: Option<u16>,
    pub methods: Vec<u8>,
    /// Server-selected authentication method (client/server pair only).
    pub selected_method: Option<u8>,
    /// `none`, `username_password`, `success`, `failure`, `refused`.
    pub auth_outcome: Option<String>,
    /// SOCKS4 reply code or SOCKS5 REP value.
    pub reply_code: Option<u8>,
    pub reply_name: Option<String>,
    /// True when the client request header was structurally complete.
    pub request_complete: bool,
    /// True when the observed bytes end mid-handshake or mid-request.
    pub incomplete: bool,
    pub truncated: bool,
}

/// Parse one direction of SOCKS traffic. Kept for callers that only have the
/// client stream; it never treats an unterminated user field or truncated
/// request as a complete request.
pub fn parse_socks(data: &[u8], tcp: bool) -> Option<SocksInfo> {
    if data.is_empty() {
        return None;
    }
    if tcp {
        match data[0] {
            4 => parse_socks4_client(data),
            5 => parse_socks5_client(data),
            _ => None,
        }
    } else {
        parse_socks5_udp(data)
    }
}

/// Parse a server-side SOCKS reply without a client stream.
pub fn parse_socks_reply(data: &[u8]) -> Option<SocksInfo> {
    parse_server(data)
}

/// Parse both directions and correlate greeting/method/auth/reply stages when
/// visible. Secrets in RFC 1929 auth frames are validated but never retained.
pub fn parse_socks_pair(client: &[u8], server: &[u8]) -> Option<SocksInfo> {
    let client_info = if client.is_empty() {
        None
    } else {
        match client[0] {
            4 => parse_socks4_client(client),
            5 => parse_socks5_client(client),
            _ => None,
        }
    };
    let server_info = parse_server(server);
    match (client_info, server_info) {
        (Some(mut info), Some(reply)) => {
            if info.version == 5 {
                if let Some(method) = reply.selected_method {
                    info.selected_method = Some(method);
                    if method == 0xff {
                        info.stage = "method_refused".to_string();
                        info.auth_outcome = Some("refused".to_string());
                        info.incomplete = false;
                        return Some(info);
                    } else if method == 0 {
                        info.stage = "method_no_auth".to_string();
                        info.incomplete = true;
                    } else if method == 2 {
                        info.stage = "method_user_pass".to_string();
                        info.incomplete = true;
                    } else {
                        info.stage = format!("method_selected_{method}");
                    }
                }
                if let Some(auth) = &reply.auth_outcome {
                    info.auth_outcome = Some(auth.clone());
                    if auth == "failure" {
                        info.stage = "auth_failure".to_string();
                        info.incomplete = false;
                        return Some(info);
                    }
                    if auth == "success" {
                        info.stage = "auth_success".to_string();
                        info.incomplete = true;
                    }
                }
                if reply.stage == "reply" && reply.reply_code.is_some() {
                    info.reply_code = reply.reply_code;
                    info.reply_name = reply.reply_name.clone();
                    if info.request_complete {
                        if reply.reply_code == Some(0) {
                            info.stage = match info.command {
                                Some(2) => "bind_established".to_string(),
                                Some(3) => "udp_associate_established".to_string(),
                                _ => "connect_established".to_string(),
                            };
                        } else {
                            info.stage = "request_refused".to_string();
                        }
                        info.incomplete = false;
                    } else {
                        info.stage = reply.stage.clone();
                    }
                    return Some(info);
                }
                if reply.stage == "method_selection" || reply.stage == "auth_reply" {
                    return Some(info);
                }
            }
            if info.version == 4 && reply.reply_code.is_some() {
                info.reply_code = reply.reply_code;
                info.reply_name = reply.reply_name;
                if info.request_complete {
                    info.stage = if reply.reply_code == Some(90) {
                        "connect_established".to_string()
                    } else {
                        "request_refused".to_string()
                    };
                    info.incomplete = false;
                }
            }
            Some(info)
        }
        (Some(info), None) => Some(info),
        (None, Some(_)) | (None, None) => None,
    }
}

fn socks5_reply_name(rep: u8) -> &'static str {
    match rep {
        0 => "succeeded",
        1 => "general_failure",
        2 => "not_allowed",
        3 => "network_unreachable",
        4 => "host_unreachable",
        5 => "connection_refused",
        6 => "ttl_expired",
        7 => "command_not_supported",
        8 => "address_type_not_supported",
        _ => "unknown",
    }
}

/// Parse one or more concatenated server-side SOCKS5 frames (method selection,
/// RFC 1929 auth reply, request reply). Returns the cumulative state.
fn parse_server(data: &[u8]) -> Option<SocksInfo> {
    if data.is_empty() {
        return None;
    }
    if data[0] == 0 || data[0] == 4 {
        return parse_socks4_server(data);
    }
    if data[0] != 5 && data[0] != 1 {
        return None;
    }
    let mut offset = 0usize;
    let mut result = SocksInfo {
        version: 5,
        ..Default::default()
    };
    let mut saw = false;
    // Inspect at most the method selection, authentication result, and first
    // request reply.
    for _ in 0..3 {
        if offset == data.len() {
            break;
        }
        let rest = &data[offset..];
        match rest[0] {
            5 => {
                if rest.len() < 2 {
                    result.stage = "reply".to_string();
                    result.incomplete = true;
                    saw = true;
                    break;
                }
                // Full request reply requires RSV=0 and a valid ATYP/address.
                if rest.len() >= 4 && rest[2] == 0 && rest[1] <= 8 {
                    if let Some((address, _atype, port, consumed)) = parse_address_typed(&rest[3..])
                    {
                        result.reply_code = Some(rest[1]);
                        result.reply_name = Some(socks5_reply_name(rest[1]).to_string());
                        result.address = Some(address);
                        result.port = Some(port);
                        let _ = consumed;
                        result.stage = "reply".to_string();
                        result.incomplete = false;
                        saw = true;
                        break;
                    }
                }
                // Method selection: exactly two bytes before the next server
                // frame (auth reply/reply), or a partial full reply header.
                if rest.len() == 2 || (rest.len() >= 3 && rest[2] != 0) || rest[1] > 8 {
                    result.selected_method = Some(rest[1]);
                    result.stage = "method_selection".to_string();
                    result.incomplete = false;
                    saw = true;
                    offset += 2;
                    if rest.len() == 2 {
                        break;
                    }
                    continue;
                }
                result.stage = "reply".to_string();
                result.incomplete = true;
                result.truncated = true;
                saw = true;
                break;
            }
            1 => {
                // RFC 1929 username/password status reply.
                if rest.len() < 2 {
                    result.stage = "auth_reply".to_string();
                    result.incomplete = true;
                    saw = true;
                    break;
                }
                let status = rest[1];
                result.reply_code = Some(status);
                result.reply_name =
                    Some(if status == 0 { "success" } else { "failure" }.to_string());
                result.auth_outcome =
                    Some(if status == 0 { "success" } else { "failure" }.to_string());
                result.stage = "auth_reply".to_string();
                result.incomplete = false;
                saw = true;
                offset += 2;
                continue;
            }
            _ => break,
        }
    }
    if saw {
        Some(result)
    } else {
        None
    }
}

fn parse_socks5_client(data: &[u8]) -> Option<SocksInfo> {
    if data.len() < 2 || data[0] != 5 {
        return None;
    }
    let nmethods = data[1] as usize;
    if nmethods == 0 || nmethods > 255 {
        return None;
    }
    let greeting_end = 2 + nmethods;
    if data.len() < greeting_end {
        return Some(SocksInfo {
            version: 5,
            stage: "greeting".to_string(),
            incomplete: true,
            truncated: true,
            ..Default::default()
        });
    }
    let methods = data[2..greeting_end].to_vec();
    let mut info = SocksInfo {
        version: 5,
        stage: "greeting".to_string(),
        methods,
        incomplete: true,
        ..Default::default()
    };
    let mut offset = greeting_end;
    if offset >= data.len() {
        return Some(info);
    }

    // Optional RFC 1929 username/password negotiation frame (never retained).
    if data[offset] == 1 {
        if data.len() < offset + 2 {
            info.stage = "auth_request_incomplete".to_string();
            info.truncated = true;
            return Some(info);
        }
        let ulen = data[offset + 1] as usize;
        if ulen == 0 || data.len() < offset + 2 + ulen + 1 {
            info.stage = "auth_request_incomplete".to_string();
            info.truncated = true;
            return Some(info);
        }
        let plen_at = offset + 2 + ulen;
        let plen = data[plen_at] as usize;
        if plen == 0 || data.len() < plen_at + 1 + plen {
            info.stage = "auth_request_incomplete".to_string();
            info.truncated = true;
            return Some(info);
        }
        info.stage = "auth_request".to_string();
        info.auth_outcome = Some("pending".to_string());
        offset = plen_at + 1 + plen;
        if offset >= data.len() {
            return Some(info);
        }
    }

    let req = &data[offset..];
    if req.len() < 4 || req[0] != 5 {
        // A partial or malformed request after a valid greeting stays at the
        // greeting/auth stage and is not eligible for automatic action.
        info.truncated |= req.len() < 4;
        return Some(info);
    }
    let cmd = req[1];
    if !(1..=3).contains(&cmd) || req[2] != 0 {
        info.stage = "invalid_request".to_string();
        info.incomplete = false;
        return Some(info);
    }
    let Some((address, address_type, port, consumed)) = parse_address_typed(&req[3..]) else {
        info.stage = "request_incomplete".to_string();
        info.truncated = true;
        return Some(info);
    };
    // CONNECT/BIND require a usable port; UDP ASSOCIATE may carry port 0 to
    // indicate the client does not yet know its source port.
    if cmd != 3 && port == 0 {
        info.stage = "invalid_request".to_string();
        info.incomplete = false;
        return Some(info);
    }
    let _ = consumed;
    info.stage = "request".to_string();
    info.command = Some(cmd);
    info.address = Some(address);
    info.address_type = address_type;
    info.port = Some(port);
    info.request_complete = true;
    info.incomplete = false;
    Some(info)
}

fn parse_socks4_client(data: &[u8]) -> Option<SocksInfo> {
    if data.len() < 8 || data[0] != 4 || !(1..=2).contains(&data[1]) {
        return None;
    }
    let cmd = data[1];
    let port = u16::from_be_bytes([data[2], data[3]]);
    let ip = [data[4], data[5], data[6], data[7]];
    if data.len() <= 8 {
        return Some(SocksInfo {
            version: 4,
            stage: "request_incomplete".to_string(),
            command: Some(cmd),
            port: Some(port),
            incomplete: true,
            truncated: true,
            ..Default::default()
        });
    }
    let user_field = &data[8..];
    let Some(user_len) = bounded_terminator(user_field, MAX_SOCKS4_USER_LEN) else {
        if user_field.len() > MAX_SOCKS4_USER_LEN {
            return None;
        }
        // Unterminated user field: explicitly not a request stage.
        return Some(SocksInfo {
            version: 4,
            stage: "userid_incomplete".to_string(),
            command: Some(cmd),
            port: Some(port),
            incomplete: true,
            truncated: true,
            ..Default::default()
        });
    };
    let after = &user_field[user_len + 1..];
    let mut address = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    let mut address_type = "ipv4".to_string();
    // SOCKS4a sentinel: 0.0.0.x with x != 0 carries a hostname. 0.0.0.0 is not
    // a valid SOCKS4 destination.
    if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 {
        if ip[3] == 0 {
            return None;
        }
        let Some(end) = bounded_terminator(after, MAX_SOCKS4_HOST_LEN) else {
            if after.len() > MAX_SOCKS4_HOST_LEN {
                return None;
            }
            return Some(SocksInfo {
                version: 4,
                stage: "hostname_incomplete".to_string(),
                command: Some(cmd),
                port: Some(port),
                incomplete: true,
                truncated: true,
                ..Default::default()
            });
        };
        let host = &after[..end];
        let Ok(host_text) = std::str::from_utf8(host) else {
            return None;
        };
        if !valid_hostname(host_text) {
            return None;
        }
        address = host_text.to_ascii_lowercase();
        address_type = "domain".to_string();
    }
    if cmd == 1 && port == 0 {
        return None;
    }
    Some(SocksInfo {
        version: 4,
        stage: "request".to_string(),
        command: Some(cmd),
        address: Some(address),
        address_type,
        port: Some(port),
        request_complete: true,
        incomplete: false,
        ..Default::default()
    })
}

fn bounded_terminator(data: &[u8], max_field_len: usize) -> Option<usize> {
    data.iter().take(max_field_len + 1).position(|b| *b == 0)
}

fn parse_socks4_server(data: &[u8]) -> Option<SocksInfo> {
    if data.len() < 8 || !(data[0] == 0 || data[0] == 4) || !(90..=93).contains(&data[1]) {
        return None;
    }
    let name = match data[1] {
        90 => "request_granted",
        91 => "request_rejected",
        92 => "identd_unreachable",
        93 => "userid_mismatch",
        _ => "unknown",
    };
    Some(SocksInfo {
        version: 4,
        stage: "reply".to_string(),
        reply_code: Some(data[1]),
        reply_name: Some(name.to_string()),
        incomplete: false,
        ..Default::default()
    })
}

fn parse_socks5_udp(data: &[u8]) -> Option<SocksInfo> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let (address, address_type, port, _) = parse_address_typed(&data[3..])?;
    Some(SocksInfo {
        version: 5,
        stage: "udp".to_string(),
        command: Some(3),
        address: Some(address),
        address_type,
        port: Some(port),
        incomplete: false,
        ..Default::default()
    })
}

fn parse_address_typed(buf: &[u8]) -> Option<(String, String, u16, usize)> {
    let atyp = *buf.first()?;
    match atyp {
        1 => {
            if buf.len() < 7 {
                return None;
            }
            let address = format!("{}.{}.{}.{}", buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((address, "ipv4".to_string(), port, 7))
        }
        3 => {
            if buf.len() < 2 {
                return None;
            }
            let len = buf[1] as usize;
            if len == 0 || len > 255 || buf.len() < 2 + len + 2 {
                return None;
            }
            let host = &buf[2..2 + len];
            let host_text = std::str::from_utf8(host).ok()?;
            if !valid_hostname(host_text) {
                return None;
            }
            let port_at = 2 + len;
            let port = u16::from_be_bytes([buf[port_at], buf[port_at + 1]]);
            Some((
                host_text.to_ascii_lowercase(),
                "domain".to_string(),
                port,
                port_at + 2,
            ))
        }
        4 => {
            if buf.len() < 19 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((
                std::net::Ipv6Addr::from(octets).to_string(),
                "ipv6".to_string(),
                port,
                19,
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_greeting_only_is_incomplete() {
        let info = parse_socks(&[5, 2, 0, 2], true).unwrap();
        assert_eq!(info.stage, "greeting");
        assert_eq!(info.methods, vec![0, 2]);
        assert!(info.incomplete);
    }

    #[test]
    fn socks5_greeting_and_domain_request() {
        let mut data = vec![5, 1, 0];
        data.extend_from_slice(&[5, 1, 0, 3, 11]);
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&443u16.to_be_bytes());
        let info = parse_socks(&data, true).unwrap();
        assert_eq!(info.stage, "request");
        assert_eq!(info.command, Some(1));
        assert_eq!(info.address.as_deref(), Some("example.com"));
        assert_eq!(info.address_type, "domain");
        assert_eq!(info.port, Some(443));
        assert!(info.request_complete);
        assert!(!info.incomplete);
    }

    #[test]
    fn socks5_split_request_is_incomplete_until_terminator_bytes_arrive() {
        let greeting = [5, 1, 0];
        let info = parse_socks(&greeting, true).unwrap();
        assert_eq!(info.stage, "greeting");
        assert!(info.incomplete);
        // Greeting followed by a truncated CONNECT request.
        let partial_req = [5, 1, 0, 5, 1, 0, 1, 93, 184, 216];
        let info = parse_socks(&partial_req, true).unwrap();
        assert_eq!(info.stage, "request_incomplete");
        assert!(info.incomplete);
        assert!(!info.request_complete);
        // Complete the 4-byte address + port.
        let mut full = partial_req.to_vec();
        full.extend_from_slice(&[34, 1, 187]);
        let info = parse_socks(&full, true).unwrap();
        assert_eq!(info.stage, "request");
        assert_eq!(info.address.as_deref(), Some("93.184.216.34"));
        assert_eq!(info.port, Some(443));
    }

    #[test]
    fn socks5_auth_frame_secrets_not_retained() {
        let mut data = vec![5, 1, 2, 1, 4];
        data.extend_from_slice(b"user");
        data.push(4);
        data.extend_from_slice(b"pass");
        let info = parse_socks(&data, true).unwrap();
        assert_eq!(info.stage, "auth_request");
        assert_eq!(info.auth_outcome.as_deref(), Some("pending"));
        assert!(!format!("{info:?}").contains("user"));
        assert!(!format!("{info:?}").contains("pass"));
        assert!(!info.request_complete);
    }

    #[test]
    fn socks5_request_reply_stages() {
        let mut client = vec![5, 1, 0, 5, 1, 0, 1, 93, 184, 216, 34];
        client.extend_from_slice(&443u16.to_be_bytes());
        let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 80];
        let info = parse_socks_pair(&client, &reply).unwrap();
        assert_eq!(info.stage, "connect_established");
        assert_eq!(info.reply_code, Some(0));
        reply[1] = 5;
        let info = parse_socks_pair(&client, &reply).unwrap();
        assert_eq!(info.stage, "request_refused");
        assert_eq!(info.reply_name.as_deref(), Some("connection_refused"));
        assert!(info.request_complete);
    }

    #[test]
    fn socks5_method_selection_refusal() {
        let info = parse_socks_pair(&[5, 1, 0], &[5, 0xff]).unwrap();
        assert_eq!(info.stage, "method_refused");
        assert!(!info.request_complete);
    }

    #[test]
    fn socks4a_and_empty_user() {
        let mut data = vec![4, 1, 0, 80, 0, 0, 0, 1, 0];
        data.extend_from_slice(b"example.org\0");
        let info = parse_socks(&data, true).unwrap();
        assert_eq!(info.address.as_deref(), Some("example.org"));
        assert_eq!(info.address_type, "domain");
        assert_eq!(info.port, Some(80));
        assert!(info.request_complete);
    }

    #[test]
    fn socks4_unterminated_user_is_not_request() {
        let data = [4, 1, 0, 80, 0, 0, 0, 1, b'u', b's', b'e', b'r'];
        let info = parse_socks(&data, true).unwrap();
        assert_eq!(info.stage, "userid_incomplete");
        assert!(!info.request_complete);
        assert!(info.incomplete);
    }

    #[test]
    fn socks4_unterminated_hostname_is_incomplete() {
        let mut data = vec![4, 1, 0, 80, 0, 0, 0, 1, 0];
        data.extend_from_slice(b"example.org");
        let info = parse_socks(&data, true).unwrap();
        assert_eq!(info.stage, "hostname_incomplete");
        assert!(!info.request_complete);
    }

    #[test]
    fn socks4_zero_sentinel_rejected() {
        let data = vec![4, 1, 0, 80, 0, 0, 0, 0, 0];
        assert!(parse_socks(&data, true).is_none());
    }

    #[test]
    fn socks4_reply_is_parsed() {
        let reply = [0, 90, 0, 0, 0, 0, 0, 0];
        let info = parse_socks_pair(&[4, 1, 0, 80, 1, 2, 3, 4, 0], &reply).unwrap();
        assert_eq!(info.stage, "connect_established");
        assert_eq!(info.reply_code, Some(90));
        let reply = [0, 91, 0, 0, 0, 0, 0, 0];
        let info = parse_socks_pair(&[4, 1, 0, 80, 1, 2, 3, 4, 0], &reply).unwrap();
        assert_eq!(info.stage, "request_refused");
    }

    #[test]
    fn rejects_bad_version() {
        assert!(parse_socks(&[3, 1, 2], true).is_none());
    }

    #[test]
    fn terminator_respects_field_length() {
        let field_and_body = b"abc\0data";
        assert_eq!(bounded_terminator(field_and_body, 3), Some(3));
        assert_eq!(bounded_terminator(field_and_body, 2), None);
        assert_eq!(bounded_terminator(b"ab", 3), None);
    }
}
