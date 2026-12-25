use och_core::OchError;
use serde::{Deserialize, Serialize};

/// Snapshot of one OS proxy endpoint (`web`, `secureweb`, or `socksfirewall`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpointState {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
}

/// Captured proxy configuration for one macOS network service (e.g. `Wi-Fi`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceProxySnapshot {
    pub service: String,
    pub web: ProxyEndpointState,
    pub secure_web: ProxyEndpointState,
    pub socks: ProxyEndpointState,
}

/// Full system proxy state backup consumed by [`SystemProxyController`] and `och-watchdog`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxySnapshot {
    pub captured_at_ms: u64,
    pub platform: String,
    pub services: Vec<ServiceProxySnapshot>,
}

/// Abstraction over OS command execution so `networksetup` logic is unit-testable without
/// ever mutating the host machine's real network settings.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> Result<String, OchError>;
}

/// Real OS command runner. **NEVER** invoke in automated tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdCommandRunner;

impl CommandRunner for StdCommandRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<String, OchError> {
        let output = std::process::Command::new(program).args(args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(OchError::proxy(format!(
                "command '{program} {}' failed ({}): {stderr}",
                args.join(" "),
                output.status
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Parses `networksetup -listallnetworkservices` stdout, skipping the header line and `*` disabled entries.
pub fn parse_networksetup_services(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.starts_with("An asterisk"))
        .filter(|line| !line.starts_with('*'))
        .map(ToOwned::to_owned)
        .collect()
}

/// Parses stdout from `networksetup -getwebproxy`, `-getsecurewebproxy`, or `-getsocksfirewallproxy`.
pub fn parse_networksetup_proxy_output(stdout: &str) -> ProxyEndpointState {
    let mut state = ProxyEndpointState::default();
    for line in stdout.lines() {
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "enabled" => {
                state.enabled = matches!(val.to_ascii_lowercase().as_str(), "yes" | "true" | "1");
            }
            "server" => {
                state.server = val.to_string();
            }
            "port" => {
                state.port = val.parse::<u16>().unwrap_or(0);
            }
            _ => {}
        }
    }
    state
}

/// Constructs exact `networksetup` argv vectors to point HTTP, HTTPS, and SOCKS proxies at `(host, port)`.
pub fn build_macos_set_proxy_commands(
    services: &[String],
    host: &str,
    port: u16,
) -> Vec<Vec<String>> {
    let port_str = port.to_string();
    let mut cmds = Vec::with_capacity(services.len() * 6);
    for svc in services {
        for (set_flag, state_flag) in [
            ("-setwebproxy", "-setwebproxystate"),
            ("-setsecurewebproxy", "-setsecurewebproxystate"),
            ("-setsocksfirewallproxy", "-setsocksfirewallproxystate"),
        ] {
            cmds.push(vec![
                set_flag.to_string(),
                svc.clone(),
                host.to_string(),
                port_str.clone(),
            ]);
            cmds.push(vec![state_flag.to_string(), svc.clone(), "on".to_string()]);
        }
    }
    cmds
}

/// Constructs exact `networksetup` argv vectors that faithfully restore a [`SystemProxySnapshot`].
pub fn build_macos_restore_commands(snapshot: &SystemProxySnapshot) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    for svc in &snapshot.services {
        for (state, set_flag, state_flag) in [
            (&svc.web, "-setwebproxy", "-setwebproxystate"),
            (
                &svc.secure_web,
                "-setsecurewebproxy",
                "-setsecurewebproxystate",
            ),
            (
                &svc.socks,
                "-setsocksfirewallproxy",
                "-setsocksfirewallproxystate",
            ),
        ] {
            if state.enabled && !state.server.is_empty() && state.port > 0 {
                cmds.push(vec![
                    set_flag.to_string(),
                    svc.service.clone(),
                    state.server.clone(),
                    state.port.to_string(),
                ]);
                cmds.push(vec![
                    state_flag.to_string(),
                    svc.service.clone(),
                    "on".to_string(),
                ]);
            } else {
                cmds.push(vec![
                    state_flag.to_string(),
                    svc.service.clone(),
                    "off".to_string(),
                ]);
            }
        }
    }
    cmds
}
