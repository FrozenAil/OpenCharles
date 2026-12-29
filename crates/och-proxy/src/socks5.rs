use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use och_core::OchError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed target from an inbound RFC 1928 SOCKS5 `CONNECT` handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5ConnectRequest {
    pub target_host: String,
    pub target_port: u16,
}

/// Performs an inbound RFC 1928 SOCKS5 `CONNECT` handshake (No-Auth `0x00`).
pub async fn accept_socks5_connect(stream: &mut TcpStream) -> Result<Socks5ConnectRequest, OchError> {
    tokio::time::timeout(SOCKS5_HANDSHAKE_TIMEOUT, async {
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting[0] != 0x05 {
            return Err(OchError::protocol(format!(
                "invalid SOCKS5 greeting version {}",
                greeting[0]
            )));
        }
        let nmethods = usize::from(greeting[1]);
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            return Err(OchError::protocol(
                "SOCKS5 client does not offer NO AUTH (0x00)",
            ));
        }
        stream.write_all(&[0x05, 0x00]).await?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 {
            return Err(OchError::protocol(format!(
                "invalid SOCKS5 request version {}",
                head[0]
            )));
        }
        if head[1] != 0x01 {
            // 0x07 = Command not supported
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(OchError::protocol(format!(
                "unsupported SOCKS5 command 0x{:02x} (only CONNECT is supported)",
                head[1]
            )));
        }

        let target_host = match head[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                stream.read_exact(&mut ip).await?;
                Ipv4Addr::from(ip).to_string()
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let len = usize::from(len_buf[0]);
                if len == 0 {
                    let _ = stream
                        .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Err(OchError::protocol("empty SOCKS5 domain name"));
                }
                let mut dom = vec![0u8; len];
                stream.read_exact(&mut dom).await?;
                String::from_utf8(dom)
                    .map_err(|_| OchError::protocol("invalid UTF-8 in SOCKS5 domain name"))?
            }
            0x04 => {
                let mut ip = [0u8; 16];
                stream.read_exact(&mut ip).await?;
                Ipv6Addr::from(ip).to_string()
            }
            other => {
                // 0x08 = Address type not supported
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(OchError::protocol(format!(
                    "unsupported SOCKS5 address type 0x{other:02x}"
                )));
            }
        };

        let mut port_buf = [0u8; 2];
        stream.read_exact(&mut port_buf).await?;
        let target_port = u16::from_be_bytes(port_buf);
        if target_port == 0 {
            let _ = stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(OchError::protocol("SOCKS5 target port cannot be 0"));
        }

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;

        Ok(Socks5ConnectRequest {
            target_host,
            target_port,
        })
    })
    .await
    .map_err(|_| OchError::protocol("inbound SOCKS5 handshake timed out"))?
}

/// Checks whether the peeked/sniffed initial payload begins with an HTTP/1.x request method.
pub fn looks_like_plain_http(prefix: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
        b"TRACE ",
    ];
    METHODS.iter().any(|m| prefix.starts_with(m))
}
