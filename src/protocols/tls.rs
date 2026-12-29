use std::collections::HashSet;

use md5::{Digest, Md5};
use serde::Serialize;
use sha2::Sha256;
use std::fmt::{Display, Write};

use super::{looks_like_tls_record, MAX_INSPECT_BYTES};

#[derive(Debug, Clone, Serialize)]
pub struct GreaseValues {
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_groups: Vec<u16>,
}

/// Metadata extracted from a TLS ClientHello or ServerHello. No attempt is
/// made to decrypt application data.
#[derive(Debug, Clone, Serialize, Default)]
pub struct TlsInfo {
    pub handshake: String,
    pub record_version: u16,
    pub legacy_version: u16,
    pub negotiated_version: Option<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
    pub signature_algorithms: Vec<u16>,
    pub supported_versions: Vec<u16>,
    pub session_id_len: u8,
    pub key_share_groups: Vec<u16>,
    pub ech_present: bool,
    pub grease_count: usize,
    /// JA3 canonical string with GREASE filtered from ordered lists.
    pub ja3: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja3s: Option<String>,
    pub ja3s_hash: Option<String>,
    pub ja4: Option<String>,
    pub selected_cipher_suite: Option<u16>,
    pub malformed: bool,
    pub truncated: bool,
    pub quic: bool,
    /// True when a ServerHello carries the RFC 8446 HelloRetryRequest magic random.
    pub hello_retry_request: bool,
    /// pre_shared_key extension offered/selected (resumption hint, not proof).
    pub psk_present: bool,
    /// Number of TLS handshake records consumed for this hello.
    pub record_count: usize,
}

impl TlsInfo {
    /// Keep observed values available after the full wire lists are compacted.
    /// Each list contains at most the 16 distinct GREASE values.
    pub fn grease_values(&self) -> Option<GreaseValues> {
        fn distinct(values: &[u16]) -> Vec<u16> {
            let mut seen = [false; 16];
            values
                .iter()
                .copied()
                .filter(|value| {
                    is_grease(*value) && !std::mem::replace(&mut seen[(value >> 12) as usize], true)
                })
                .collect()
        }
        (self.grease_count > 0).then(|| GreaseValues {
            cipher_suites: distinct(&self.cipher_suites),
            extensions: distinct(&self.extensions),
            supported_groups: distinct(&self.supported_groups),
        })
    }
}

/// Highest non-GREASE offered version, bounded to known TLS versions. Legacy
/// 0x0303 alone is not TLS 1.3; callers must use `supported_versions` for that.
pub fn highest_offered_version(info: &TlsInfo) -> Option<u16> {
    info.supported_versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v) && (0x0300..=0x0304).contains(v))
        .max()
        .or(info.negotiated_version.filter(|v| !is_grease(*v)))
}

pub fn tls_version_name(version: u16) -> &'static str {
    match version {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "unknown",
    }
}

/// True when plausible TLS hello framing needs additional stream bytes.
pub fn tls_record_incomplete(data: &[u8]) -> bool {
    parse_tls_with_status(data, false).1
}

/// Parse the first TLS ClientHello or ServerHello from a stream prefix.
/// Handshake bytes may span multiple records and network segments.
pub fn parse_tls(data: &[u8]) -> Option<TlsInfo> {
    parse_tls_with_status(data, true).0
}

pub(crate) fn parse_tls_with_status(data: &[u8], fingerprints: bool) -> (Option<TlsInfo>, bool) {
    let data = &data[..data.len().min(MAX_INSPECT_BYTES)];
    if !looks_like_tls_record(data) || data[0] != 22 {
        let partial_header = data.len() < 5
            && data.first() == Some(&22)
            && data.get(1).is_none_or(|v| *v == 3)
            && data.get(2).is_none_or(|v| *v <= 4);
        return (None, partial_header);
    }

    let record_version = u16::from_be_bytes([data[1], data[2]]);
    let mut handshake = Vec::new();
    let mut remaining = data;
    let mut record_count = 0;
    let mut record_truncated = false;
    while looks_like_tls_record(remaining) && remaining[0] == 22 && record_count < 16 {
        let length = u16::from_be_bytes([remaining[3], remaining[4]]) as usize;
        let body = &remaining[5..];
        let take = length.min(body.len());
        let take = take.min(super::MAX_INSPECT_BYTES - handshake.len());
        handshake.extend_from_slice(&body[..take]);
        record_count += 1;
        record_truncated = take < length;
        remaining = &body[take..];
        if record_truncated
            || !matches!(handshake.first(), Some(1 | 2))
            || handshake_length(&handshake).is_some_and(|len| len <= handshake.len())
        {
            break;
        }
    }
    let incomplete = matches!(handshake.first(), Some(1 | 2))
        && (record_truncated || handshake_length(&handshake).is_none_or(|n| n > handshake.len()));
    let info = parse_handshake(
        &handshake,
        record_version,
        false,
        record_truncated,
        fingerprints,
    )
    .map(|mut info| {
        info.record_count = record_count;
        info
    });
    (
        info,
        incomplete || (record_truncated && handshake.is_empty()),
    )
}

/// Parse a ClientHello carried directly in QUIC CRYPTO frame data (there is no
/// TLS record layer).
pub fn parse_quic_client_hello(data: &[u8]) -> Option<TlsInfo> {
    parse_quic_client_hello_with_fingerprints(data, true)
}

pub(crate) fn parse_quic_client_hello_with_fingerprints(
    data: &[u8],
    fingerprints: bool,
) -> Option<TlsInfo> {
    let data = &data[..data.len().min(MAX_INSPECT_BYTES)];
    if data.first() != Some(&1) {
        return None;
    }
    parse_handshake(data, 0, true, false, fingerprints)
}

fn handshake_length(data: &[u8]) -> Option<usize> {
    let [_, high, mid, low, ..] = *data else {
        return None;
    };
    Some(4 + u32::from_be_bytes([0, high, mid, low]) as usize)
}

fn parse_handshake(
    data: &[u8],
    record_version: u16,
    quic: bool,
    record_truncated: bool,
    fingerprints: bool,
) -> Option<TlsInfo> {
    let declared = handshake_length(data)?;
    let body = &data[4..declared.min(data.len())];
    let mut info = TlsInfo {
        record_version,
        truncated: record_truncated || declared > data.len(),
        quic,
        ..Default::default()
    };
    let mut cur = Cursor::new(body);
    info.legacy_version = cur.u16()?;
    let random = cur.take(32)?;
    info.session_id_len = cur.u8()?;
    cur.take(info.session_id_len as usize)?;
    info.malformed = info.session_id_len > 32;

    match data[0] {
        1 => parse_client_hello(cur, info, fingerprints),
        2 => parse_server_hello(cur, info, random, fingerprints),
        _ => None,
    }
}

fn parse_client_hello(
    mut cur: Cursor<'_>,
    mut info: TlsInfo,
    fingerprints: bool,
) -> Option<TlsInfo> {
    info.handshake = "client_hello".to_string();
    let cipher_len = cur.u16()? as usize;
    info.cipher_suites = parse_u16_list(cur.take(cipher_len)?)?;
    let compression_len = cur.u8()? as usize;
    cur.take(compression_len)?;
    info.malformed |= cipher_len == 0 || compression_len == 0;

    let mut alpn_code = ['0', '0'];
    parse_extensions(&mut cur, &mut info, |info, id, value| {
        match id {
            0 => info.sni = parse_sni(value)?,
            10 => info.supported_groups = parse_u16_vec16(value)?,
            11 => info.ec_point_formats = parse_vec8(value)?.to_vec(),
            13 => info.signature_algorithms = parse_u16_vec16(value)?,
            16 => {
                let (names, code) = parse_alpn(value)?;
                alpn_code = code;
                info.alpn = names;
            }
            43 => info.supported_versions = parse_u16_list(parse_vec8(value)?)?,
            51 => info.key_share_groups = parse_client_key_share(value)?,
            41 => info.psk_present = true,
            0xfe0d => info.ech_present = true,
            _ => {}
        }
        Some(())
    });
    info.grease_count = count_grease(&info.cipher_suites)
        + count_grease(&info.extensions)
        + count_grease(&info.supported_groups);
    if fingerprints && !info.truncated && !info.malformed {
        let ja3 = ja3_string(&info);
        info.ja3_hash = Some(md5_hex(ja3.as_bytes()));
        info.ja3 = Some(ja3);
        info.ja4 = Some(ja4_string(&info, alpn_code));
    }
    Some(info)
}

fn parse_server_hello(
    mut cur: Cursor<'_>,
    mut info: TlsInfo,
    random: &[u8],
    fingerprints: bool,
) -> Option<TlsInfo> {
    // RFC 8446 section 4.1.3 HelloRetryRequest magic random.
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    info.handshake = "server_hello".to_string();
    info.hello_retry_request = random == HRR_RANDOM;
    let cipher = cur.u16()?;
    info.selected_cipher_suite = Some(cipher);
    info.cipher_suites.push(cipher);
    cur.u8()?; // compression method
    info.malformed |= is_grease(cipher);

    parse_extensions(&mut cur, &mut info, |info, id, value| {
        match id {
            16 => {
                let list = parse_vec16(value)?;
                if usize::from(*list.first()?) + 1 != list.len() {
                    return None;
                }
                info.alpn = parse_alpn(value)?.0;
            }
            43 => {
                let version = u16::from_be_bytes(value.try_into().ok()?);
                if is_grease(version) {
                    return None;
                }
                info.negotiated_version = Some(version);
            }
            51 => {
                info.key_share_groups =
                    vec![parse_server_key_share(value, info.hello_retry_request)?]
            }
            41 => info.psk_present = true,
            _ => {}
        }
        Some(())
    });
    info.grease_count = count_grease(&info.extensions) + count_grease(&info.cipher_suites);
    // A HelloRetryRequest is not a completed negotiation; do not publish a
    // JA3S that could be mistaken for one until a real ServerHello arrives.
    if fingerprints && !info.truncated && !info.malformed && !info.hello_retry_request {
        let ja3s = format!(
            "{},{},{}",
            info.legacy_version,
            cipher,
            ja3_list(&info.extensions)
        );
        info.ja3s_hash = Some(md5_hex(ja3s.as_bytes()));
        info.ja3s = Some(ja3s);
    }
    Some(info)
}

/// An empty extension block (or, for older TLS, an absent one) is legal.
/// Preserve metadata from complete entries even when their envelope is cut
/// short. Fingerprinting callers require both the envelope and decoded fields
/// to be structurally valid.
fn parse_extensions(
    cur: &mut Cursor<'_>,
    info: &mut TlsInfo,
    mut decode: impl FnMut(&mut TlsInfo, u16, &[u8]) -> Option<()>,
) {
    if cur.remaining() == 0 {
        return;
    }
    let Some(declared) = cur.u16().map(usize::from) else {
        info.malformed = true;
        return;
    };
    info.truncated |= declared > cur.remaining();
    info.malformed |= declared < cur.remaining();
    let mut exts = Cursor::new(cur.take_remainder(declared));
    let mut seen = HashSet::new();
    while exts.remaining() >= 4 {
        let id = exts.u16().unwrap();
        let length = usize::from(exts.u16().unwrap());
        let Some(value) = exts.take(length) else {
            info.malformed = true;
            return;
        };
        info.extensions.push(id);
        if seen.insert(id) {
            info.malformed |= decode(info, id, value).is_none();
        } else {
            info.malformed = true;
        }
    }
    info.malformed |= exts.remaining() != 0;
}

fn parse_sni(value: &[u8]) -> Option<Option<String>> {
    let mut entries = Cursor::new(parse_vec16(value)?);
    let mut hostname = None;
    let mut name_types = HashSet::new();
    if entries.remaining() == 0 {
        return None;
    }
    while entries.remaining() > 0 {
        let name_type = entries.u8()?;
        let name_len = usize::from(entries.u16()?);
        let name = entries.take(name_len)?;
        if name.is_empty() || !name_types.insert(name_type) {
            return None;
        }
        if name_type == 0 {
            hostname = std::str::from_utf8(name)
                .ok()
                .filter(|name| valid_hostname(name))
                .map(str::to_ascii_lowercase);
        }
    }
    Some(hostname)
}

fn parse_alpn(value: &[u8]) -> Option<(Vec<String>, [char; 2])> {
    let mut entries = Cursor::new(parse_vec16(value)?);
    // JA4 defines "00" for an absent first value.
    let mut code = ['0', '0'];
    let mut names = Vec::new();
    let mut first = true;
    if entries.remaining() == 0 {
        return None;
    }
    while entries.remaining() > 0 {
        let len = usize::from(entries.u8()?);
        let name = entries.take(len)?;
        if name.is_empty() {
            return None;
        }
        if first {
            let left = name[0];
            let right = name[len - 1];
            code = if left.is_ascii_alphanumeric() && right.is_ascii_alphanumeric() {
                [char::from(left), char::from(right)]
            } else {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                [
                    char::from(HEX[usize::from(left >> 4)]),
                    char::from(HEX[usize::from(right & 15)]),
                ]
            };
            first = false;
        }
        if names.len() < 16 && name.iter().all(|b| (0x20..=0x7e).contains(b)) {
            names.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    Some((names, code))
}

fn parse_vec16(value: &[u8]) -> Option<&[u8]> {
    let mut cur = Cursor::new(value);
    let len = usize::from(cur.u16()?);
    (len == cur.remaining()).then(|| cur.take_remainder(len))
}

fn parse_vec8(value: &[u8]) -> Option<&[u8]> {
    let (&len, bytes) = value.split_first()?;
    (len != 0 && usize::from(len) == bytes.len()).then_some(bytes)
}

fn parse_u16_list(value: &[u8]) -> Option<Vec<u16>> {
    let (values, remainder) = value.as_chunks::<2>();
    remainder
        .is_empty()
        .then(|| values.iter().copied().map(u16::from_be_bytes).collect())
}

fn parse_u16_vec16(value: &[u8]) -> Option<Vec<u16>> {
    let body = parse_vec16(value)?;
    if body.is_empty() {
        return None;
    }
    parse_u16_list(body)
}

fn parse_client_key_share(value: &[u8]) -> Option<Vec<u16>> {
    let mut inner = Cursor::new(parse_vec16(value)?);
    let mut groups = Vec::new();
    while inner.remaining() > 0 {
        let group = inner.u16()?;
        let key_len = usize::from(inner.u16()?);
        inner.take(key_len)?;
        if key_len == 0 {
            return None;
        }
        if groups.len() < 32 {
            groups.push(group);
        }
    }
    Some(groups)
}

fn parse_server_key_share(value: &[u8], hello_retry_request: bool) -> Option<u16> {
    let mut cur = Cursor::new(value);
    let group = cur.u16()?;
    if !hello_retry_request {
        let key_len = usize::from(cur.u16()?);
        if key_len == 0 {
            return None;
        }
        cur.take(key_len)?;
    }
    (cur.remaining() == 0).then_some(group)
}

fn ja3_list(values: &[u16]) -> String {
    values
        .iter()
        .filter(|v| !is_grease(**v))
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

fn ja3_string(info: &TlsInfo) -> String {
    let mut output = info.legacy_version.to_string();
    append_ja3_field(
        &mut output,
        info.cipher_suites
            .iter()
            .copied()
            .filter(|v| !is_grease(*v)),
    );
    append_ja3_field(
        &mut output,
        info.extensions.iter().copied().filter(|v| !is_grease(*v)),
    );
    append_ja3_field(
        &mut output,
        info.supported_groups
            .iter()
            .copied()
            .filter(|v| !is_grease(*v)),
    );
    append_ja3_field(&mut output, info.ec_point_formats.iter().copied());
    output
}

fn append_ja3_field<T: Display>(output: &mut String, values: impl IntoIterator<Item = T>) {
    output.push(',');
    for (index, value) in values.into_iter().enumerate() {
        if index > 0 {
            output.push('-');
        }
        let _ = write!(output, "{value}");
    }
}

fn ja4_string(info: &TlsInfo, [alpn_first, alpn_last]: [char; 2]) -> String {
    let transport = if info.quic { 'q' } else { 't' };
    let version = info
        .supported_versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(info.legacy_version);
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    };
    let sni = if info.extensions.contains(&0) {
        'd'
    } else {
        'i'
    };
    let mut ciphers: Vec<u16> = non_grease(&info.cipher_suites).collect();
    let mut extensions: Vec<u16> = non_grease(&info.extensions).collect();
    let cipher_count = ciphers.len().min(99);
    let extension_count = extensions.len().min(99);

    ciphers.sort_unstable();
    extensions.retain(|id| !matches!(id, 0 | 16));
    extensions.sort_unstable();

    let cipher_hash = ja4_hash(&hex_list(ciphers));
    let extensions_empty = extensions.is_empty();
    let mut extension_input = hex_list(extensions);
    let signatures = hex_list(non_grease(&info.signature_algorithms));
    if !signatures.is_empty() {
        extension_input.push('_');
        extension_input.push_str(&signatures);
    }
    let extension_hash = ja4_hash(if extensions_empty {
        ""
    } else {
        &extension_input
    });
    format!(
        "{transport}{version}{sni}{cipher_count:02}{extension_count:02}{alpn_first}{alpn_last}_{cipher_hash}_{extension_hash}"
    )
}

fn non_grease(values: &[u16]) -> impl Iterator<Item = u16> + '_ {
    values.iter().copied().filter(|id| !is_grease(*id))
}

fn hex_list(values: impl IntoIterator<Item = u16>) -> String {
    values
        .into_iter()
        .map(|value| format!("{value:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn ja4_hash(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    Sha256::digest(input.as_bytes())[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn md5_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

pub fn is_grease_version(value: u16) -> bool {
    is_grease(value)
}

fn count_grease(values: &[u16]) -> usize {
    values.iter().filter(|v| is_grease(**v)).count()
}

pub fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Some(out)
    }

    fn take_remainder(&mut self, max_len: usize) -> &'a [u8] {
        let start = self.pos;
        self.pos += self.remaining().min(max_len);
        &self.data[start..self.pos]
    }

    fn u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_utils::client_hello;
    use super::*;

    #[test]
    fn parses_client_hello_sni_and_alpn() {
        let record = client_hello("example.com", &["h2", "http/1.1"], 0x0304);
        let info = parse_tls(&record).expect("tls");
        assert_eq!(info.handshake, "client_hello");
        assert_eq!(info.sni.as_deref(), Some("example.com"));
        assert_eq!(info.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(info.supported_versions, vec![0x0304]);
        assert_eq!(
            info.ja3.as_deref(),
            Some("771,4865-4866,0-10-11-16-43,29-23,0")
        );
        assert!(!info.ja3_hash.unwrap().is_empty());
        assert!(!info.truncated);
    }

    fn words(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    fn prefixed_words(values: &[u16]) -> Vec<u8> {
        [&(values.len() as u16 * 2).to_be_bytes()[..], &words(values)].concat()
    }

    fn record(bytes: &[u8]) -> Vec<u8> {
        [&[22, 3, 1][..], &(bytes.len() as u16).to_be_bytes(), bytes].concat()
    }

    fn hello_record(kind: u8, body: Vec<u8>, exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = body;
        if !exts.is_empty() {
            let mut encoded = Vec::new();
            for (id, value) in exts {
                encoded.extend(id.to_be_bytes());
                encoded.extend((value.len() as u16).to_be_bytes());
                encoded.extend_from_slice(value);
            }
            body.extend((encoded.len() as u16).to_be_bytes());
            body.extend(encoded);
        }
        let len = (body.len() as u32).to_be_bytes();
        record(&[&[kind], &len[1..], &body[..]].concat())
    }

    fn client_record(ciphers: &[u16], exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = vec![0; 35];
        body[..2].copy_from_slice(&[3, 3]);
        body.extend(prefixed_words(ciphers));
        body.extend([1, 0]);
        hello_record(1, body, exts)
    }

    #[test]
    fn all_grease_values_are_filtered_only_from_canonical_lists() {
        let grease: Vec<u16> = (0..=15).map(|n| 0x0a0a + n * 0x1010).collect();
        for (index, value) in grease.iter().copied().enumerate() {
            let ciphers = [value, 0xc02f, grease[(index + 1) % 16], 0x1301, 0x0a1a];
            let groups = [29, grease[(index + 2) % 16], 23];
            let groups_bytes = prefixed_words(&groups);
            let info = parse_tls(&client_record(
                &ciphers,
                &[
                    (value, &[]),
                    (11, &[2, 1, 0]),
                    (grease[(index + 1) % 16], &[]),
                    (10, &groups_bytes),
                    (43, &[4, 3, 3, 3, 4]),
                ],
            ))
            .unwrap();
            assert_eq!(info.cipher_suites, ciphers);
            assert_eq!(info.supported_groups, groups);
            assert_eq!(
                info.extensions,
                vec![value, 11, grease[(index + 1) % 16], 10, 43]
            );
            assert_eq!(info.grease_count, 5);
            assert_eq!(
                info.ja3.as_deref(),
                Some("771,49199-4865-2586,11-10-43,29-23,1-0")
            );
            assert_eq!(
                info.ja3_hash.as_deref(),
                Some("be5cea7ffc43f48a81b7c795d372458f")
            );
        }
    }

    #[test]
    fn ja3_no_extensions_keeps_all_empty_fields() {
        let info = parse_tls(&client_record(&[0xc02f], &[])).unwrap();
        assert_eq!(info.ja3.as_deref(), Some("771,49199,,,"));
        assert_eq!(
            info.ja4.as_deref(),
            Some("t12i010000_f06271c2b022_000000000000")
        );
        let grease_only = parse_tls(&client_record(&[0x4a4a], &[(0x0a0a, &[])])).unwrap();
        assert_eq!(grease_only.ja3.as_deref(), Some("771,,,,"));
        assert_eq!(
            grease_only.ja4.as_deref(),
            Some("t12i000000_000000000000_000000000000")
        );
    }

    #[test]
    fn foxio_ja4_documented_example_and_binary_alpn() {
        let example = TlsInfo {
            legacy_version: 0x0303,
            supported_versions: vec![0xfafa, 0x0304],
            cipher_suites: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x0a0a,
            ],
            extensions: vec![
                0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
                0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015, 0x9a9a,
            ],
            signature_algorithms: vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x1a1a,
            ],
            ..Default::default()
        };
        assert_eq!(
            ja4_string(&example, ['h', '2']),
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
        let info = parse_tls(&client_record(
            &[0x1301],
            &[(16, &[0, 3, 2, 0xab, 0xcd]), (43, &[2, 3, 4])],
        ))
        .unwrap();
        assert!(info.alpn.is_empty());
        assert!(info.ja4.unwrap().starts_with("t13i0102ad_"));
    }

    #[test]
    fn ja3s_tls12_and_tls13() {
        let mut body = vec![0; 35];
        body[..2].copy_from_slice(&[3, 3]);
        let mut tls12 = body.clone();
        tls12.extend([0xc0, 0x2f, 0]);
        let info = parse_tls(&hello_record(2, tls12, &[(16, &[0, 3, 2, b'h', b'2'])])).unwrap();
        assert_eq!(info.ja3s.as_deref(), Some("771,49199,16"));
        assert_eq!(
            info.ja3s_hash.as_deref(),
            Some("896415616b22361262d7a961b6325cfd")
        );
        assert!(info.ja3.is_none() && info.ja4.is_none());

        body.extend([0x13, 1, 0]);
        let info = parse_tls(&hello_record(
            2,
            body,
            &[(43, &[3, 4]), (51, &[0, 29, 0, 1, 0x81])],
        ))
        .unwrap();
        assert_eq!(info.negotiated_version, Some(0x0304));
        assert_eq!(info.key_share_groups, vec![29]);
        assert_eq!(info.ja3s.as_deref(), Some("771,4865,43-51"));
        assert_eq!(
            info.ja3s_hash.as_deref(),
            Some("f4febc55ea12b31ae17cfb7e614afda8")
        );
    }

    #[test]
    fn hello_retry_request_is_flagged_without_ja3s() {
        const HRR_RANDOM: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        let mut body = Vec::new();
        body.extend([3, 3]);
        body.extend(HRR_RANDOM);
        body.push(0); // empty session ID
        body.extend([0x13, 1, 0]);
        let info = parse_tls(&hello_record(2, body, &[(43, &[3, 4]), (51, &[0, 29])])).unwrap();
        assert!(info.hello_retry_request);
        assert_eq!(info.negotiated_version, Some(0x0304));
        assert_eq!(info.key_share_groups, vec![29]);
        assert!(info.ja3s.is_none() && info.ja3s_hash.is_none());
        assert!(info.ja3.is_none() && info.ja4.is_none());
    }

    #[test]
    fn client_hello_can_span_records_at_any_byte() {
        let single = client_hello("example.com", &["h2"], 0x0304);
        let all = &single[5..];
        let expected = parse_tls(&single).unwrap();
        for split in 1..all.len() {
            let first = record(&all[..split]);
            assert!(tls_record_incomplete(&first));
            assert!(parse_tls(&first).is_none_or(|info| info.ja3_hash.is_none()));
            let joined = [first, record(&all[split..])].concat();
            let info = parse_tls(&joined).unwrap();
            assert_eq!(info.record_count, 2);
            assert!(!info.truncated);
            assert_eq!(info.ja3_hash, expected.ja3_hash);
            assert_eq!(info.ja4, expected.ja4);
        }
    }

    #[test]
    fn malformed_extension_vectors_and_duplicate_extensions_are_not_fingerprinted() {
        type Extension<'a> = (u16, &'a [u8]);
        let malformed: &[&[Extension<'_>]] = &[
            &[(10, &[0, 3, 0, 29, 0])],
            &[(10, &[0, 2, 0, 29, 0])],
            &[(10, &[0, 4, 0, 29])],
            &[(11, &[2, 0])],
            &[(13, &[0, 3, 4, 3, 0])],
            &[(43, &[3, 3, 4, 0])],
            &[(16, &[0, 3, 4, b'h', b'2'])],
            &[(0, &[0, 4, 0, 0, 3, b'a'])],
            &[(43, &[2, 3, 4]), (43, &[2, 3, 4])],
        ];
        for extensions in malformed {
            let info = parse_tls(&client_record(&[0x1301], extensions)).unwrap();
            assert!(info.malformed, "{extensions:?}");
            assert!(info.ja3.is_none() && info.ja4.is_none(), "{extensions:?}");
        }

        let mut record = client_record(&[0x1301], &[(43, &[2, 3, 4])]);
        record[51] -= 1; // Shorten the outer extension block by one byte.
        let info = parse_tls(&record).unwrap();
        assert!(info.malformed && info.ja3.is_none() && info.ja4.is_none());
    }

    #[test]
    fn rejects_non_tls() {
        assert!(parse_tls(b"GET / HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn malformed_lengths_do_not_panic() {
        let mut record = client_hello("example.com", &["h2"], 0x0304);
        record[3..5].copy_from_slice(&18000u16.to_be_bytes());
        let info = parse_tls(&record).expect("still recognisably TLS");
        assert!(info.truncated);
        assert!(info.ja3.is_none() && info.ja4.is_none());
        for i in 0..record.len() {
            assert!(parse_tls(&record[..i]).is_none_or(|p| p.ja3.is_none() && p.ja4.is_none()));
        }
    }

    #[test]
    fn valid_hostnames() {
        assert!(valid_hostname("www.example.com"));
        assert!(valid_hostname("a-b.example"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("-bad.example"));
        assert!(!valid_hostname("bad..example"));
        assert!(!valid_hostname("exa mple.com"));
    }

    #[test]
    fn quic_handshake_parses() {
        let record = client_hello("quic.example", &["h3"], 0x0304);
        let handshake = &record[5..];
        let info = parse_quic_client_hello(handshake).expect("quic hello");
        assert!(info.quic);
        assert_eq!(info.sni.as_deref(), Some("quic.example"));
        assert_eq!(info.alpn, vec!["h3"]);
        assert!(info.ja4.unwrap().starts_with("q13d0205h3_"));
    }
}
