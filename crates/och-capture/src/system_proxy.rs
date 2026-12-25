use std::net::SocketAddr;

use och_core::{OchError, now_epoch_ms};
use parking_lot::Mutex;

use crate::macos_proxy::{
    CommandRunner, ServiceProxySnapshot, SystemProxySnapshot, build_macos_restore_commands,
    build_macos_set_proxy_commands, parse_networksetup_proxy_output, parse_networksetup_services,
};

/// Cross-platform abstraction for OS system proxy inspection, enablement, and rollback.
pub trait SystemProxyController: Send + Sync {
    fn capture_snapshot(&self) -> Result<SystemProxySnapshot, OchError>;
    fn enable_proxy(&self, addr: SocketAddr, snapshot: &SystemProxySnapshot) -> Result<(), OchError>;
    fn restore_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), OchError>;
}

/// Safe default dry-run controller that records intended commands without altering OS networking.
#[derive(Debug, Default)]
pub struct DryRunSystemProxy {
    initial_snapshot: SystemProxySnapshot,
    recorded_commands: Mutex<Vec<Vec<String>>>,
}

impl DryRunSystemProxy {
    pub fn new(initial_snapshot: SystemProxySnapshot) -> Self {
        Self {
            initial_snapshot,
            recorded_commands: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_commands(&self) -> Vec<Vec<String>> {
        self.recorded_commands.lock().clone()
    }
}

impl SystemProxyController for DryRunSystemProxy {
    fn capture_snapshot(&self) -> Result<SystemProxySnapshot, OchError> {
        Ok(self.initial_snapshot.clone())
    }

    fn enable_proxy(&self, addr: SocketAddr, snapshot: &SystemProxySnapshot) -> Result<(), OchError> {
        let services: Vec<String> = snapshot.services.iter().map(|s| s.service.clone()).collect();
        let host = addr.ip().to_string();
        let cmds = build_macos_set_proxy_commands(&services, &host, addr.port());
        self.recorded_commands.lock().extend(cmds);
        Ok(())
    }

    fn restore_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), OchError> {
        let cmds = build_macos_restore_commands(snapshot);
        self.recorded_commands.lock().extend(cmds);
        Ok(())
    }
}

/// macOS `networksetup` controller parameterized by [`CommandRunner`] so tests stay isolated.
pub struct MacOsSystemProxy<R: CommandRunner> {
    runner: R,
}

impl<R: CommandRunner> MacOsSystemProxy<R> {
    pub fn new(runner: R) -> Self {
        Self { runner }
    }

    fn run_networksetup(&self, args: &[String]) -> Result<String, OchError> {
        self.runner.run("networksetup", args)
    }
}

impl<R: CommandRunner> SystemProxyController for MacOsSystemProxy<R> {
    fn capture_snapshot(&self) -> Result<SystemProxySnapshot, OchError> {
        let list_out = self.run_networksetup(&["-listallnetworkservices".to_string()])?;
        let service_names = parse_networksetup_services(&list_out);
        let mut services = Vec::with_capacity(service_names.len());
        for service in service_names {
            let web_out = self.run_networksetup(&["-getwebproxy".to_string(), service.clone()])?;
            let sec_out =
                self.run_networksetup(&["-getsecurewebproxy".to_string(), service.clone()])?;
            let socks_out =
                self.run_networksetup(&["-getsocksfirewallproxy".to_string(), service.clone()])?;
            services.push(ServiceProxySnapshot {
                service,
                web: parse_networksetup_proxy_output(&web_out),
                secure_web: parse_networksetup_proxy_output(&sec_out),
                socks: parse_networksetup_proxy_output(&socks_out),
            });
        }
        Ok(SystemProxySnapshot {
            captured_at_ms: now_epoch_ms(),
            platform: "macos".to_string(),
            services,
        })
    }

    fn enable_proxy(&self, addr: SocketAddr, snapshot: &SystemProxySnapshot) -> Result<(), OchError> {
        let services: Vec<String> = snapshot.services.iter().map(|s| s.service.clone()).collect();
        let host = addr.ip().to_string();
        for cmd in build_macos_set_proxy_commands(&services, &host, addr.port()) {
            self.run_networksetup(&cmd)?;
        }
        Ok(())
    }

    fn restore_snapshot(&self, snapshot: &SystemProxySnapshot) -> Result<(), OchError> {
        for cmd in build_macos_restore_commands(snapshot) {
            self.run_networksetup(&cmd)?;
        }
        Ok(())
    }
}
