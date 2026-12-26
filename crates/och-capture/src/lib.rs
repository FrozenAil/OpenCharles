pub mod env_injector;
pub mod macos_proxy;
pub mod pid;
pub mod system_proxy;
pub mod watchdog;

pub use env_injector::ProxyEnvInjector;
pub use macos_proxy::{
    CommandRunner, ProxyEndpointState, ServiceProxySnapshot, StdCommandRunner,
    SystemProxySnapshot, build_macos_restore_commands, build_macos_set_proxy_commands,
    detect_macos_external_proxy, parse_networksetup_proxy_output, parse_networksetup_services,
    parse_scutil_proxy_output,
};
pub use pid::ProcessResolver;
pub use system_proxy::{DryRunSystemProxy, MacOsSystemProxy, SystemProxyController};
pub use watchdog::{
    WATCHDOG_READY_LINE, WatchdogGuard, WatchdogMode, WatchdogRollbackReport, run_watchdog_cli,
    spawn_watchdog,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    type RecordedCalls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

    struct MockRunner {
        calls: RecordedCalls,
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<String, och_core::OchError> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), args.to_vec()));
            let first = args.first().map(String::as_str).unwrap_or("");
            let out = match first {
                "-listallnetworkservices" => {
                    "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nEthernet\n"
                }
                "-getwebproxy" => "Enabled: Yes\nServer: corp-proxy.local\nPort: 8080\n",
                "-getsecurewebproxy" => "Enabled: No\nServer: \nPort: 0\n",
                "-getsocksfirewallproxy" => "Enabled: No\nServer: \nPort: 0\n",
                _ => "",
            };
            Ok(out.to_string())
        }
    }

    #[test]
    fn env_injector_populates_all_proxy_and_ca_variables() {
        let addr: SocketAddr = "127.0.0.1:8899".parse().unwrap();
        let inj = ProxyEnvInjector::new(addr, Path::new("/tmp/och-ca.pem"));
        let pairs: std::collections::HashMap<_, _> = inj.env_pairs().into_iter().collect();

        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            assert_eq!(pairs.get(k).map(String::as_str), Some("http://127.0.0.1:8899"));
        }
        for k in [
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        ] {
            assert_eq!(pairs.get(k).map(String::as_str), Some("/tmp/och-ca.pem"));
        }
        assert_eq!(pairs.get("NO_PROXY").map(String::as_str), Some("localhost,127.0.0.1"));
        assert_eq!(pairs.get("no_proxy").map(String::as_str), Some("localhost,127.0.0.1"));
    }

    #[test]
    fn macos_networksetup_parser_and_mock_controller_roundtrip() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let controller = MacOsSystemProxy::new(MockRunner {
            calls: Arc::clone(&calls),
        });

        let snap = controller.capture_snapshot().unwrap();
        assert_eq!(snap.services.len(), 2);
        assert_eq!(snap.services[0].service, "Wi-Fi");
        assert!(snap.services[0].web.enabled);
        assert_eq!(snap.services[0].web.server, "corp-proxy.local");
        assert_eq!(snap.services[0].web.port, 8080);
        assert!(!snap.services[0].secure_web.enabled);
        assert_eq!(snap.services[1].service, "Ethernet");

        controller
            .enable_proxy("127.0.0.1:8888".parse().unwrap(), &snap)
            .unwrap();
        controller.restore_snapshot(&snap).unwrap();

        let recorded = calls.lock().unwrap();
        assert!(recorded.iter().any(|(p, a)| p == "networksetup"
            && a == &vec!["-setwebproxy", "Wi-Fi", "127.0.0.1", "8888"]));
        assert!(recorded.iter().any(|(p, a)| p == "networksetup"
            && a == &vec!["-setwebproxy", "Wi-Fi", "corp-proxy.local", "8080"]));
        assert!(recorded.iter().any(|(p, a)| p == "networksetup"
            && a == &vec!["-setsecurewebproxystate", "Wi-Fi", "off"]));

        // Also validate DryRunSystemProxy never executes commands externally.
        let dry = DryRunSystemProxy::new(snap.clone());
        dry.enable_proxy("127.0.0.1:9000".parse().unwrap(), &snap)
            .unwrap();
        dry.restore_snapshot(&snap).unwrap();
        assert!(!dry.recorded_commands().is_empty());
    }

    #[test]
    fn scutil_proxy_parser_detects_clash_socks_and_ignores_self_listener() {
        let clash = "\
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7897
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7897
  SOCKSProxy : 127.0.0.1
}";
        assert_eq!(
            parse_scutil_proxy_output(clash, Some("127.0.0.1:8888".parse().unwrap())),
            Some("http://127.0.0.1:7897".to_string())
        );
        assert_eq!(
            parse_scutil_proxy_output(clash, Some("127.0.0.1:7897".parse().unwrap())),
            None
        );

        let socks_only = "\
<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 127.0.0.1
}";
        assert_eq!(
            parse_scutil_proxy_output(socks_only, Some("127.0.0.1:8888".parse().unwrap())),
            Some("socks5://127.0.0.1:1080".to_string())
        );

        let disabled = "\
<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  SOCKSEnable : 0
}";
        assert_eq!(
            parse_scutil_proxy_output(disabled, Some("127.0.0.1:8888".parse().unwrap())),
            None
        );

        let self_own = "\
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 8888
  HTTPProxy : 127.0.0.1
}";
        assert_eq!(
            parse_scutil_proxy_output(self_own, Some("0.0.0.0:8888".parse().unwrap())),
            None
        );

        struct ScutilMock;
        impl CommandRunner for ScutilMock {
            fn run(&self, program: &str, args: &[String]) -> Result<String, och_core::OchError> {
                assert_eq!(program, "scutil");
                assert_eq!(args, &vec!["--proxy".to_string()]);
                Ok("\
HTTPEnable : 1
HTTPPort : 7897
HTTPProxy : 127.0.0.1
"
                .to_string())
            }
        }
        assert_eq!(
            detect_macos_external_proxy(&ScutilMock, Some("127.0.0.1:8888".parse().unwrap())),
            Some("http://127.0.0.1:7897".to_string())
        );
    }
}
