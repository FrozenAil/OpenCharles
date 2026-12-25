use std::time::Duration;

use bytes::BytesMut;
use md5::{Digest, Md5};
use och_core::{OchError, TlsMetadata};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::stream::PrefixedStream;

const MAX_SNIFF_BYTES: usize = 16 * 1024 + 5;
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Parsed TLS ClientHello details including standard Salesforce JA3 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub record_version: u16,
    pub client_version: u16,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
    pub ja3_raw: String,
    pub ja3_hash: String,
}

impl ClientHelloInfo {
    pub fn to_metadata(&self, mitm_applied: bool) -> TlsMetadata {
        let negotiated_hint = self
            .supported_versions
            .iter()
            .copied()
            .filter(|v| !is_grease(*v))
            .max()
            .or(Some(self.client_version));
        TlsMetadata {
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            tls_version: negotiated_hint,
            cipher_suites: self.cipher_suites.clone(),
            ja3_raw: Some(self.ja3_raw.clone()),
            ja3_hash: Some(self.ja3_hash.clone()),
            mitm_applied,
            pinned_bypass: false,
        }
    }
}

/// Non-destructive TLS ClientHello sniffer returning parsed info plus a replayable [`PrefixedStream`].
pub struct ClientHelloSniffer;

impl ClientHelloSniffer {
    /// Reads initial TLS handshake bytes without losing them, parses `ClientHello` if present,
    /// and returns `(info, PrefixedStream)` so downstream TLS or raw tunneling sees every byte verbatim.
    pub async fn sniff_client_hello<S>(
        mut stream: S,
        read_timeout: Duration,
    ) -> Result<(Option<ClientHelloInfo>, PrefixedStream<S>), OchError>
    where
        S: AsyncRead + Unpin,
    {
        let mut buf = BytesMut::with_capacity(2048);
        let mut tmp = [0u8; 4096];

        let deadline = tokio::time::Instant::now() + read_timeout;
        let mut expected_total: Option<usize> = None;

        loop {
            if buf.len() >= MAX_SNIFF_BYTES {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let max_chunk = (MAX_SNIFF_BYTES - buf.len()).min(tmp.len());
            let read_res = tokio::time::timeout(remaining, stream.read(&mut tmp[..max_chunk])).await;
            let n = match read_res {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(OchError::Io(e)),
                Err(_) => break,
            };
            buf.extend_from_slice(&tmp[..n]);

            if buf.len() >= 5 && expected_total.is_none() {
                if buf[0] != TLS_CONTENT_TYPE_HANDSHAKE {
                    // Not a TLS handshake record; return immediately so non-TLS tunnels proceed.
                    break;
                }
                let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                let total = 5usize.saturating_add(record_len).min(MAX_SNIFF_BYTES);
                expected_total = Some(total);
            }

            if let Some(total) = expected_total
                && buf.len() >= total
            {
                break;
            }

            // If we already have enough handshake bytes to parse a complete ClientHello across records,
            // stop waiting for more network reads.
            if buf.len() >= 9 && buf[0] == TLS_CONTENT_TYPE_HANDSHAKE && buf[5] == TLS_HANDSHAKE_CLIENT_HELLO {
                let hs_len =
                    ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
                if buf.len() >= 9 + hs_len {
                    break;
                }
                if let Some(total) = expected_total
                    && hs_len + 4 > total - 5
                    && buf.len() >= total
                {
                    // Multi-record ClientHello: allow reading subsequent handshake record(s).
                    expected_total = Some((9 + hs_len + 64).min(MAX_SNIFF_BYTES));
                }
            }
        }

        let info = parse_client_hello(&buf);
        Ok((info, PrefixedStream::new(buf.freeze(), stream)))
    }
}

/// Parses one or more contiguous TLS handshake records containing a `ClientHello`.
pub fn parse_client_hello(input: &[u8]) -> Option<ClientHelloInfo> {
    if input.len() < 5 || input[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return None;
    }

    let record_version = u16::from_be_bytes([input[1], input[2]]);
    let mut handshake_payload = Vec::new();
    let mut pos = 0usize;

    while pos + 5 <= input.len() {
        let content_type = input[pos];
        if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
            break;
        }
        let rec_len = u16::from_be_bytes([input[pos + 3], input[pos + 4]]) as usize;
        let rec_start = pos + 5;
        let rec_end = rec_start.checked_add(rec_len)?;
        if rec_end > input.len() {
            handshake_payload.extend_from_slice(&input[rec_start..]);
            break;
        }
        handshake_payload.extend_from_slice(&input[rec_start..rec_end]);
        pos = rec_end;

        if handshake_payload.len() >= 4 {
            let hs_len = ((handshake_payload[1] as usize) << 16)
                | ((handshake_payload[2] as usize) << 8)
                | (handshake_payload[3] as usize);
            if handshake_payload.len() >= 4 + hs_len {
                break;
            }
        }
    }

    if handshake_payload.len() < 4 || handshake_payload[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((handshake_payload[1] as usize) << 16)
        | ((handshake_payload[2] as usize) << 8)
        | (handshake_payload[3] as usize);
    let body = handshake_payload.get(4..4 + hs_len)?;

    let mut cur = 0usize;
    let client_version = read_u16(body, &mut cur)?;
    // Random (32 bytes)
    skip(body, &mut cur, 32)?;

    // Session ID
    let session_id_len = read_u8(body, &mut cur)? as usize;
    skip(body, &mut cur, session_id_len)?;

    // Cipher suites
    let cipher_bytes_len = read_u16(body, &mut cur)? as usize;
    if !cipher_bytes_len.is_multiple_of(2) {
        return None;
    }
    let cipher_end = cur.checked_add(cipher_bytes_len)?;
    if cipher_end > body.len() {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cipher_bytes_len / 2);
    while cur < cipher_end {
        cipher_suites.push(read_u16(body, &mut cur)?);
    }

    // Compression methods
    let comp_len = read_u8(body, &mut cur)? as usize;
    skip(body, &mut cur, comp_len)?;

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut extensions = Vec::new();
    let mut supported_groups = Vec::new();
    let mut ec_point_formats = Vec::new();
    let mut supported_versions = Vec::new();

    if cur < body.len() {
        let ext_total_len = read_u16(body, &mut cur)? as usize;
        let ext_end = cur.checked_add(ext_total_len)?;
        if ext_end > body.len() {
            return None;
        }
        while cur < ext_end {
            let ext_type = read_u16(body, &mut cur)?;
            let ext_len = read_u16(body, &mut cur)? as usize;
            let data_end = cur.checked_add(ext_len)?;
            if data_end > ext_end {
                return None;
            }
            let ext_data = &body[cur..data_end];
            cur = data_end;

            extensions.push(ext_type);

            match ext_type {
                0x0000 => {
                    sni = parse_sni(ext_data);
                }
                0x000a => {
                    supported_groups = parse_u16_list(ext_data).unwrap_or_default();
                }
                0x000b => {
                    ec_point_formats = parse_u8_list(ext_data).unwrap_or_default();
                }
                0x0010 => {
                    alpn = parse_alpn(ext_data).unwrap_or_default();
                }
                0x002b => {
                    supported_versions = parse_supported_versions(ext_data).unwrap_or_default();
                }
                _ => {}
            }
        }
    }

    let (ja3_raw, ja3_hash) = compute_ja3(
        client_version,
        &cipher_suites,
        &extensions,
        &supported_groups,
        &ec_point_formats,
    );

    Some(ClientHelloInfo {
        sni,
        alpn,
        record_version,
        client_version,
        supported_versions,
        cipher_suites,
        extensions,
        supported_groups,
        ec_point_formats,
        ja3_raw,
        ja3_hash,
    })
}

/// Returns true for RFC 8701 GREASE code points (`0x?a?a`).
#[inline]
pub fn is_grease(val: u16) -> bool {
    let hi = (val >> 8) as u8;
    let lo = (val & 0x00ff) as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

fn compute_ja3(
    client_version: u16,
    cipher_suites: &[u16],
    extensions: &[u16],
    supported_groups: &[u16],
    ec_point_formats: &[u8],
) -> (String, String) {
    let ciphers = join_filtered_u16(cipher_suites);
    let exts = join_filtered_u16(extensions);
    let curves = join_filtered_u16(supported_groups);
    let points = ec_point_formats
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join("-");

    let raw = format!("{client_version},{ciphers},{exts},{curves},{points}");
    let digest = Md5::digest(raw.as_bytes());
    let mut hash = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hash, "{byte:02x}");
    }
    (raw, hash)
}

fn join_filtered_u16(values: &[u16]) -> String {
    values
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut cur = 0usize;
    let list_len = read_u16(data, &mut cur)? as usize;
    let end = cur.checked_add(list_len)?;
    if end > data.len() {
        return None;
    }
    while cur < end {
        let name_type = read_u8(data, &mut cur)?;
        let name_len = read_u16(data, &mut cur)? as usize;
        let name_end = cur.checked_add(name_len)?;
        if name_end > end {
            return None;
        }
        let name_bytes = &data[cur..name_end];
        cur = name_end;
        if name_type == 0x00 {
            return String::from_utf8(name_bytes.to_vec()).ok();
        }
    }
    None
}

fn parse_alpn(data: &[u8]) -> Option<Vec<String>> {
    let mut cur = 0usize;
    let list_len = read_u16(data, &mut cur)? as usize;
    let end = cur.checked_add(list_len)?;
    if end > data.len() {
        return None;
    }
    let mut protocols = Vec::new();
    while cur < end {
        let proto_len = read_u8(data, &mut cur)? as usize;
        let proto_end = cur.checked_add(proto_len)?;
        if proto_end > end {
            return None;
        }
        let proto = String::from_utf8_lossy(&data[cur..proto_end]).into_owned();
        protocols.push(proto);
        cur = proto_end;
    }
    Some(protocols)
}

fn parse_u16_list(data: &[u8]) -> Option<Vec<u16>> {
    let mut cur = 0usize;
    let list_len = read_u16(data, &mut cur)? as usize;
    if !list_len.is_multiple_of(2) {
        return None;
    }
    let end = cur.checked_add(list_len)?;
    if end > data.len() {
        return None;
    }
    let mut items = Vec::with_capacity(list_len / 2);
    while cur < end {
        items.push(read_u16(data, &mut cur)?);
    }
    Some(items)
}

fn parse_u8_list(data: &[u8]) -> Option<Vec<u8>> {
    let mut cur = 0usize;
    let list_len = read_u8(data, &mut cur)? as usize;
    let end = cur.checked_add(list_len)?;
    if end > data.len() {
        return None;
    }
    Some(data[cur..end].to_vec())
}

fn parse_supported_versions(data: &[u8]) -> Option<Vec<u16>> {
    let mut cur = 0usize;
    let list_len = read_u8(data, &mut cur)? as usize;
    if !list_len.is_multiple_of(2) {
        return None;
    }
    let end = cur.checked_add(list_len)?;
    if end > data.len() {
        return None;
    }
    let mut versions = Vec::with_capacity(list_len / 2);
    while cur < end {
        versions.push(read_u16(data, &mut cur)?);
    }
    Some(versions)
}

#[inline]
fn read_u8(buf: &[u8], cur: &mut usize) -> Option<u8> {
    let b = *buf.get(*cur)?;
    *cur += 1;
    Some(b)
}

#[inline]
fn read_u16(buf: &[u8], cur: &mut usize) -> Option<u16> {
    let hi = *buf.get(*cur)?;
    let lo = *buf.get(*cur + 1)?;
    *cur += 2;
    Some(u16::from_be_bytes([hi, lo]))
}

#[inline]
fn skip(buf: &[u8], cur: &mut usize, count: usize) -> Option<()> {
    let end = cur.checked_add(count)?;
    if end > buf.len() {
        return None;
    }
    *cur = end;
    Some(())
}
