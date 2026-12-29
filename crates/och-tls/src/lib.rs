pub mod downstream;
pub mod sniffer;
pub mod stream;
pub mod upstream;

pub use downstream::{DownstreamTlsAcceptor, DynamicSniCertResolver};
pub use sniffer::{ClientHelloInfo, ClientHelloSniffer, is_grease, parse_client_hello};
pub use stream::PrefixedStream;
pub use upstream::{
    AsyncIoStream, ClientCertIdentity, RustlsUpstreamProvider, UpstreamTlsConnection,
    UpstreamTlsProvider,
};

#[cfg(test)]
mod tests {
    use super::*;
    use och_cert::CertificateAuthority;
    use rustls::crypto::aws_lc_rs;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use rustls_pki_types::ServerName;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn sniffs_real_rustls_client_hello_and_replays_verbatim_into_downstream_tls() {
        let ca = Arc::new(CertificateAuthority::generate("OpenCharles TLS Test CA").unwrap());
        let acceptor = DownstreamTlsAcceptor::new(Arc::clone(&ca));

        let mut root_store = RootCertStore::empty();
        root_store.add(ca.ca_cert_der().clone()).unwrap();
        let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        // Capture exact raw ClientHello bytes produced by a real rustls ClientConnection.
        let mut conn = ClientConnection::new(
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth(),
            ),
            ServerName::try_from("chat.openai.com".to_string()).unwrap(),
        )
        .unwrap();
        let mut raw_hello = Vec::new();
        conn.write_tls(&mut raw_hello).unwrap();
        let parsed_direct = parse_client_hello(&raw_hello).expect("parse real ClientHello");
        assert_eq!(parsed_direct.sni.as_deref(), Some("chat.openai.com"));
        assert!(!parsed_direct.cipher_suites.is_empty());
        assert_eq!(parsed_direct.ja3_hash.len(), 32);

        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let (info, prefixed) =
                ClientHelloSniffer::sniff_client_hello(server_io, Duration::from_secs(2))
                    .await
                    .unwrap();
            let info = info.expect("should sniff ClientHello");
            assert_eq!(info.sni.as_deref(), Some("chat.openai.com"));
            assert_eq!(info.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
            assert_eq!(info.ja3_hash.len(), 32);
            assert!(info.ja3_raw.starts_with("771,"));
            assert!(!prefixed.prefix().is_empty());
            assert_eq!(prefixed.prefix()[0], 0x16);

            let mut tls_srv = acceptor
                .accept(prefixed, "chat.openai.com", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                .await
                .unwrap();
            let mut buf = [0u8; 4];
            tls_srv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls_srv.write_all(b"pong").await.unwrap();
            tls_srv.shutdown().await.unwrap();
            info
        });

        let mut tls_cli = connector
            .connect(
                ServerName::try_from("chat.openai.com".to_string()).unwrap(),
                &mut client_io,
            )
            .await
            .unwrap();
        assert_eq!(tls_cli.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        tls_cli.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tls_cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        let info = server_task.await.unwrap();
        assert_eq!(info.sni.as_deref(), Some("chat.openai.com"));
    }

    #[tokio::test]
    async fn prefixed_stream_replays_exact_bytes_byte_for_byte() {
        let payload = b"HELLO-EXACT-CLIENT-HELLO-BYTES";
        let (mut writer, reader) = tokio::io::duplex(128);
        writer.write_all(&payload[12..]).await.unwrap();
        writer.shutdown().await.unwrap();

        let mut prefixed = PrefixedStream::new(bytes::Bytes::copy_from_slice(&payload[..12]), reader);
        let mut out = Vec::new();
        prefixed.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn ja3_strips_rfc8701_grease_values() {
        // Construct a minimal synthetic ClientHello containing GREASE cipher 0x0a0a and extension 0xdada.
        let mut ext_data = Vec::new();
        // GREASE extension 0xdada (empty)
        ext_data.extend_from_slice(&[0xda, 0xda, 0x00, 0x00]);
        // SNI extension 0x0000 for "a.io"
        let host = b"a.io";
        let sni_item_len = 1 + 2 + host.len();
        let sni_ext_len = 2 + sni_item_len;
        ext_data.extend_from_slice(&0x0000u16.to_be_bytes());
        ext_data.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        ext_data.extend_from_slice(&(sni_item_len as u16).to_be_bytes());
        ext_data.push(0x00);
        ext_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext_data.extend_from_slice(host);
        // supported_groups 0x000a: [GREASE 0x2a2a, x25519 0x001d]
        ext_data.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x2a, 0x2a, 0x00, 0x1d]);
        // ec_point_formats 0x000b: [0]
        ext_data.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version (771)
        ch_body.extend_from_slice(&[0x11; 32]); // random
        ch_body.push(0); // session id len
        ch_body.extend_from_slice(&[0x00, 0x04, 0x0a, 0x0a, 0x13, 0x01]); // GREASE + TLS_AES_128_GCM_SHA256
        ch_body.extend_from_slice(&[0x01, 0x00]); // compression null
        ch_body.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&ext_data);

        let hs_len = ch_body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01);
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);

        let info = parse_client_hello(&record).expect("synthetic ClientHello");
        assert_eq!(info.sni.as_deref(), Some("a.io"));
        assert_eq!(info.ja3_raw, "771,4865,0-10-11,29,0");
        assert_eq!(info.ja3_hash.len(), 32);
    }
}
