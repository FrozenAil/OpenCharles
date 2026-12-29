use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use och_core::OchError;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxyScheme {
    Http,
    Socks5,
}

/// Validated upstream proxy endpoint (`http://`, `socks5://`, or `socks5h://`) for chaining.
///
/// `Debug` and `Display` always mask passwords via [`Self::display_redacted`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    pub scheme: UpstreamProxyScheme,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<(String, String)>,
}

impl fmt::Debug for UpstreamProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxyConfig")
            .field("url", &self.display_redacted())
            .finish()
    }
}

impl fmt::Display for UpstreamProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_redacted())
    }
}

impl UpstreamProxyConfig {
    /// Parses a user-supplied upstream proxy URL. Empty/whitespace returns `Ok(None)`.
    /// Bare `host:port` defaults to `http://host:port`.
    pub fn parse(raw: &str) -> Result<Option<Self>, OchError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
            let parsed_scheme = match s.to_ascii_lowercase().as_str() {
                "http" => UpstreamProxyScheme::Http,
                "socks5" | "socks5h" => UpstreamProxyScheme::Socks5,
                other => {
                    return Err(OchError::invalid_input(format!(
                        "unsupported upstream proxy scheme '{other}' (use http:// or socks5://)"
                    )));
                }
            };
            (parsed_scheme, r)
        } else {
            (UpstreamProxyScheme::Http, trimmed)
        };

        let authority_part = match rest.split_once('/') {
            Some((auth_part, path_part)) => {
                if !path_part.is_empty() && path_part != "/" {
                    return Err(OchError::invalid_input(
                        "upstream proxy URL must not contain a path",
                    ));
                }
                auth_part
            }
            None => rest,
        };

        let (auth, host_port) = if let Some((userinfo, hp)) = authority_part.rsplit_once('@') {
            let (raw_user, raw_pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            let user = decode_percent_component(raw_user);
            let pass = decode_percent_component(raw_pass);
            if user.is_empty() {
                return Err(OchError::invalid_input(
                    "upstream proxy credentials missing username",
                ));
            }
            (Some((user, pass)), hp)
        } else {
            (None, authority_part)
        };

        let (host, port) = parse_host_port_strict(host_port)?;
        Ok(Some(Self {
            scheme,
            host,
            port,
            auth,
        }))
    }

    pub fn display_redacted(&self) -> String {
        let scheme = match self.scheme {
            UpstreamProxyScheme::Http => "http",
            UpstreamProxyScheme::Socks5 => "socks5",
        };
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match &self.auth {
            Some((user, _)) => format!("{scheme}://{user}:***@{host}:{}", self.port),
            None => format!("{scheme}://{host}:{}", self.port),
        }
    }

    pub fn raw_url(&self) -> String {
        let scheme = match self.scheme {
            UpstreamProxyScheme::Http => "http",
            UpstreamProxyScheme::Socks5 => "socks5",
        };
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match &self.auth {
            Some((user, pass)) => format!(
                "{scheme}://{}:{}@{host}:{}",
                encode_userinfo_component(user),
                encode_userinfo_component(pass),
                self.port
            ),
            None => format!("{scheme}://{host}:{}", self.port),
        }
    }

    pub fn basic_proxy_auth_header(&self) -> Option<String> {
        self.auth.as_ref().map(|(user, pass)| {
            let token = BASE64_STANDARD.encode(format!("{user}:{pass}").as_bytes());
            format!("Basic {token}")
        })
    }

    /// Detects whether this upstream proxy points back at OpenCharles' own listener.
    pub fn matches_listener(&self, listen_addr: SocketAddr) -> bool {
        if self.port != listen_addr.port() {
            return false;
        }
        let h = strip_ipv6_brackets(&self.host);
        let listen_ip = listen_addr.ip();
        let is_loopback_host = h.eq_ignore_ascii_case("localhost")
            || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if (listen_ip.is_unspecified() || listen_ip.is_loopback()) && is_loopback_host {
            return true;
        }
        h.parse::<IpAddr>().is_ok_and(|ip| ip == listen_ip)
    }

    /// Returns `true` for loopback targets so local dev servers and Replay/Compose never loop.
    pub fn should_bypass_target(target_host: &str) -> bool {
        let trimmed = strip_ipv6_brackets(target_host);
        if trimmed.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return ip.is_loopback();
        }
        false
    }
}

/// Opens a TCP connection to `(target_host, target_port)` through the configured HTTP or SOCKS5 proxy.
pub async fn connect_via_upstream_proxy(
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, OchError> {
    let mut stream = connect_proxy_tcp(&proxy.host, proxy.port).await?;
    tokio::time::timeout(UPSTREAM_HANDSHAKE_TIMEOUT, async {
        match proxy.scheme {
            UpstreamProxyScheme::Http => {
                handshake_http_connect(&mut stream, proxy, target_host, target_port).await
            }
            UpstreamProxyScheme::Socks5 => {
                handshake_socks5_connect(&mut stream, proxy, target_host, target_port).await
            }
        }
    })
    .await
    .map_err(|_| {
        OchError::proxy(format!(
            "upstream proxy handshake timed out ({})",
            proxy.display_redacted()
        ))
    })??;
    Ok(stream)
}

pub(crate) async fn connect_proxy_tcp(host: &str, port: u16) -> Result<TcpStream, OchError> {
    let trimmed = strip_ipv6_brackets(host);
    if trimmed.eq_ignore_ascii_case("localhost") {
        let v4 = SocketAddr::from(([127, 0, 0, 1], port));
        if let Ok(stream) = TcpStream::connect(v4).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    let addr = if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    };
    let stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| OchError::proxy(format!("TCP connect to {addr} failed: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn handshake_http_connect(
    stream: &mut TcpStream,
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), OchError> {
    let host_clean = strip_ipv6_brackets(target_host);
    let authority = if host_clean.contains(':') {
        format!("[{host_clean}]:{target_port}")
    } else {
        format!("{host_clean}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth_val) = proxy.basic_proxy_auth_header() {
        req.push_str(&format!("Proxy-Authorization: {auth_val}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut peek_buf = vec![0u8; MAX_HTTP_CONNECT_RESPONSE_BYTES];
    let header_end = loop {
        let n = stream.peek(&mut peek_buf).await?;
        if n == 0 {
            return Err(OchError::proxy(format!(
                "upstream HTTP proxy {} closed during CONNECT",
                proxy.display_redacted()
            )));
        }
        if let Some(pos) = find_header_terminator(&peek_buf[..n]) {
            break pos;
        }
        if n >= MAX_HTTP_CONNECT_RESPONSE_BYTES {
            return Err(OchError::proxy(
                "upstream HTTP proxy CONNECT response headers exceeded 16 KiB",
            ));
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };

    let mut header_bytes = vec![0u8; header_end];
    stream.read_exact(&mut header_bytes).await?;
    let text = String::from_utf8_lossy(&header_bytes);
    let status_line = text.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    if status_code != Some(200) {
        return Err(OchError::proxy(format!(
            "upstream HTTP proxy {} rejected CONNECT to {authority}: {status_line}",
            proxy.display_redacted()
        )));
    }
    Ok(())
}

async fn handshake_socks5_connect(
    stream: &mut TcpStream,
    proxy: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), OchError> {
    let greeting: &[u8] = if proxy.auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting).await?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != 0x05 {
        return Err(OchError::proxy(format!(
            "upstream SOCKS5 proxy {} returned invalid version {}",
            proxy.display_redacted(),
            method_reply[0]
        )));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = &proxy.auth else {
                return Err(OchError::proxy(
                    "upstream SOCKS5 proxy requires username/password auth",
                ));
            };
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(OchError::invalid_input(
                    "SOCKS5 credentials exceed 255 bytes",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len() as u8);
            auth_req.extend_from_slice(ub);
            auth_req.push(pb.len() as u8);
            auth_req.extend_from_slice(pb);
            stream.write_all(&auth_req).await?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply != [0x01, 0x00] {
                return Err(OchError::proxy(
                    "upstream SOCKS5 proxy authentication failed",
                ));
            }
        }
        other => {
            return Err(OchError::proxy(format!(
                "upstream SOCKS5 proxy selected unsupported auth method 0x{other:02x}"
            )));
        }
    }

    let host_clean = strip_ipv6_brackets(target_host);
    let mut cmd = Vec::with_capacity(6 + host_clean.len() + 1);
    cmd.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                cmd.push(0x01);
                cmd.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                cmd.push(0x04);
                cmd.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let domain = host_clean.as_bytes();
        if domain.is_empty() || domain.len() > 255 {
            return Err(OchError::invalid_input(format!(
                "invalid SOCKS5 target host '{host_clean}'"
            )));
        }
        cmd.push(0x03);
        cmd.push(domain.len() as u8);
        cmd.extend_from_slice(domain);
    }
    cmd.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&cmd).await?;

    let mut reply_head = [0u8; 4];
    stream.read_exact(&mut reply_head).await?;
    if reply_head[0] != 0x05 {
        return Err(OchError::proxy("invalid SOCKS5 CONNECT reply version"));
    }
    if reply_head[1] != 0x00 {
        return Err(OchError::proxy(format!(
            "upstream SOCKS5 proxy {} rejected CONNECT (code 0x{:02x})",
            proxy.display_redacted(),
            reply_head[1]
        )));
    }
    match reply_head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        other => {
            return Err(OchError::proxy(format!(
                "upstream SOCKS5 proxy returned unsupported address type 0x{other:02x}"
            )));
        }
    }
    Ok(())
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn decode_percent_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode_userinfo_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

fn parse_host_port_strict(hp: &str) -> Result<(String, u16), OchError> {
    let trimmed = hp.trim();
    if trimmed.is_empty() {
        return Err(OchError::invalid_input("upstream proxy missing host:port"));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(OchError::invalid_input(format!(
                "invalid IPv6 upstream proxy host '{trimmed}'"
            )));
        };
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(OchError::invalid_input(
                "upstream proxy URL must include an explicit port",
            ));
        };
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| OchError::invalid_input("invalid upstream proxy port"))?;
        if ipv6.is_empty() {
            return Err(OchError::invalid_input("upstream proxy host is empty"));
        }
        return Ok((ipv6.to_string(), port));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(OchError::invalid_input(
            "upstream proxy URL must include host:port",
        ));
    };
    if host.trim().is_empty() {
        return Err(OchError::invalid_input("upstream proxy host is empty"));
    }
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| OchError::invalid_input("invalid upstream proxy port"))?;
    Ok((host.trim().to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_socks5_bare_and_rejects_invalid() {
        assert_eq!(UpstreamProxyConfig::parse("   ").unwrap(), None);

        let bare = UpstreamProxyConfig::parse("127.0.0.1:7897")
            .unwrap()
            .unwrap();
        assert_eq!(bare.scheme, UpstreamProxyScheme::Http);
        assert_eq!(bare.host, "127.0.0.1");
        assert_eq!(bare.port, 7897);
        assert_eq!(bare.raw_url(), "http://127.0.0.1:7897");

        let s5 = UpstreamProxyConfig::parse("socks5h://user:p%40ss%3A1@[::1]:1080/")
            .unwrap()
            .unwrap();
        assert_eq!(s5.scheme, UpstreamProxyScheme::Socks5);
        assert_eq!(s5.host, "::1");
        assert_eq!(s5.port, 1080);
        assert_eq!(s5.auth, Some(("user".to_string(), "p@ss:1".to_string())));
        assert_eq!(s5.display_redacted(), "socks5://user:***@[::1]:1080");
        assert!(!format!("{s5:?}").contains("p@ss:1"));
        assert!(!format!("{s5}").contains("p@ss:1"));
        assert!(!format!("{s5:?}").contains("p%40ss"));
        assert_eq!(s5.raw_url(), "socks5://user:p%40ss%3A1@[::1]:1080");

        assert!(UpstreamProxyConfig::parse("ftp://127.0.0.1:21").is_err());
        assert!(UpstreamProxyConfig::parse("http://127.0.0.1").is_err());
        assert!(UpstreamProxyConfig::parse("http://127.0.0.1:0").is_err());
        assert!(UpstreamProxyConfig::parse("http://127.0.0.1:7897/extra").is_err());

        assert!(bare.matches_listener("127.0.0.1:7897".parse().unwrap()));
        assert!(bare.matches_listener("0.0.0.0:7897".parse().unwrap()));
        assert!(!bare.matches_listener("127.0.0.1:8888".parse().unwrap()));

        assert!(UpstreamProxyConfig::should_bypass_target("localhost"));
        assert!(UpstreamProxyConfig::should_bypass_target("127.0.0.1"));
        assert!(UpstreamProxyConfig::should_bypass_target("127.0.1.9"));
        assert!(UpstreamProxyConfig::should_bypass_target("[::1]"));
        assert!(!UpstreamProxyConfig::should_bypass_target("api.openai.com"));
    }
}
