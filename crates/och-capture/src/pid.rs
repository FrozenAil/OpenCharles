use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use och_core::ProcessInfo;
use parking_lot::Mutex;
use tokio::sync::Semaphore;

const HOT_PID_CAPACITY: usize = 16;
const PID_CACHE_CAPACITY: usize = 1_024;
const PID_CACHE_TTL: Duration = Duration::from_secs(10);
const TUPLE_CACHE_CAPACITY: usize = 4_096;
const TUPLE_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_HOT_SCANS: usize = 4;
const MAX_CONCURRENT_COLD_SCANS: usize = 2;

struct ResolverCaches {
    hot_pids: VecDeque<u32>,
    pid_cache: HashMap<u32, (Instant, ProcessInfo)>,
    tuple_cache: HashMap<(SocketAddr, SocketAddr), (Instant, Option<ProcessInfo>)>,
}

impl ResolverCaches {
    fn new() -> Self {
        Self {
            hot_pids: VecDeque::with_capacity(HOT_PID_CAPACITY),
            pid_cache: HashMap::with_capacity(64),
            tuple_cache: HashMap::with_capacity(128),
        }
    }

    fn promote_pid(&mut self, pid: u32) {
        if let Some(pos) = self.hot_pids.iter().position(|&p| p == pid) {
            self.hot_pids.remove(pos);
        } else if self.hot_pids.len() >= HOT_PID_CAPACITY {
            self.hot_pids.pop_back();
        }
        self.hot_pids.push_front(pid);
    }

    fn get_cached_tuple(&mut self, key: &(SocketAddr, SocketAddr)) -> Option<Option<ProcessInfo>> {
        if let Some((ts, info)) = self.tuple_cache.get(key) {
            if ts.elapsed() < TUPLE_CACHE_TTL {
                return Some(info.clone());
            }
            self.tuple_cache.remove(key);
        }
        None
    }

    fn put_cached_tuple(&mut self, key: (SocketAddr, SocketAddr), info: Option<ProcessInfo>) {
        if self.tuple_cache.len() >= TUPLE_CACHE_CAPACITY {
            let now = Instant::now();
            self.tuple_cache
                .retain(|_, (ts, _)| now.duration_since(*ts) < TUPLE_CACHE_TTL);
            if self.tuple_cache.len() >= TUPLE_CACHE_CAPACITY {
                self.tuple_cache.clear();
            }
        }
        self.tuple_cache.insert(key, (Instant::now(), info));
    }

    fn get_cached_pid(&mut self, pid: u32) -> Option<ProcessInfo> {
        if let Some((ts, info)) = self.pid_cache.get(&pid) {
            if ts.elapsed() < PID_CACHE_TTL {
                return Some(info.clone());
            }
            self.pid_cache.remove(&pid);
        }
        None
    }

    fn put_cached_pid(&mut self, pid: u32, info: ProcessInfo) {
        if self.pid_cache.len() >= PID_CACHE_CAPACITY {
            let now = Instant::now();
            self.pid_cache
                .retain(|_, (ts, _)| now.duration_since(*ts) < PID_CACHE_TTL);
            if self.pid_cache.len() >= PID_CACHE_CAPACITY {
                self.pid_cache.clear();
            }
        }
        self.pid_cache.insert(pid, (Instant::now(), info));
    }
}

/// Non-root local process attribution resolver for macOS (`proc_pidfdinfo`) and Linux (`/proc`).
///
/// Designed to be invoked **once per accepted TCP connection** with four performance guardrails:
/// 1. Remote LAN devices short-circuit in 0 syscalls;
/// 2. 4-tuple TTL cache (`30 s`, cap `4,096`);
/// 3. 16-slot Hot-PID MRU fast path + PID metadata cache (`10 s`, cap `1,024`);
/// 4. Cold `proc_listpids` scan gated by `Semaphore::new(2)` inside `spawn_blocking`.
pub struct ProcessResolver {
    caches: Arc<Mutex<ResolverCaches>>,
    hot_scan_gate: Arc<Semaphore>,
    cold_scan_gate: Arc<Semaphore>,
}

impl Default for ProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            caches: Arc::new(Mutex::new(ResolverCaches::new())),
            hot_scan_gate: Arc::new(Semaphore::new(MAX_CONCURRENT_HOT_SCANS)),
            cold_scan_gate: Arc::new(Semaphore::new(MAX_CONCURRENT_COLD_SCANS)),
        }
    }

    /// Synchronous cache-only lookup returning `Some(info)` on hit/non-local peer, `None` on miss.
    pub fn try_get_cached(
        &self,
        client_addr: SocketAddr,
        server_local_addr: SocketAddr,
    ) -> Option<Option<ProcessInfo>> {
        if !is_local_peer(client_addr.ip(), server_local_addr.ip()) {
            return Some(None);
        }
        self.caches
            .lock()
            .get_cached_tuple(&(client_addr, server_local_addr))
    }

    /// Resolves the originating local process for an accepted proxy TCP socket pair.
    pub async fn resolve(
        &self,
        client_addr: SocketAddr,
        server_local_addr: SocketAddr,
    ) -> Option<ProcessInfo> {
        if !is_local_peer(client_addr.ip(), server_local_addr.ip()) {
            return None;
        }

        let key = (client_addr, server_local_addr);
        let hot_snapshot: Vec<u32>;
        {
            let mut caches = self.caches.lock();
            if let Some(hit) = caches.get_cached_tuple(&key) {
                return hit;
            }
            hot_snapshot = caches.hot_pids.iter().copied().collect();
        }

        // Fast path: check 16-slot Hot-PID MRU off Tokio worker threads with bounded concurrency.
        if !hot_snapshot.is_empty() {
            let hot_permit = Arc::clone(&self.hot_scan_gate).acquire_owned().await.ok()?;
            let found_hot = tokio::task::spawn_blocking(move || {
                let _permit = hot_permit;
                find_pid_in_list(&hot_snapshot, client_addr, server_local_addr)
            })
            .await
            .ok()
            .flatten();
            if let Some(pid) = found_hot {
                let info = self.resolve_pid_info(pid);
                let mut caches = self.caches.lock();
                caches.promote_pid(pid);
                caches.put_cached_tuple(key, info.clone());
                return info;
            }
        }

        // Cold path: bounded concurrent full scan offloaded to spawn_blocking.
        let Ok(permit) = Arc::clone(&self.cold_scan_gate).try_acquire_owned() else {
            return None;
        };
        let found_pid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            scan_all_pids(client_addr, server_local_addr)
        })
        .await
        .ok()
        .flatten();

        let info = found_pid.and_then(|pid| self.resolve_pid_info(pid));
        let mut caches = self.caches.lock();
        if let Some(pid) = found_pid {
            caches.promote_pid(pid);
        }
        caches.put_cached_tuple(key, info.clone());
        info
    }

    fn resolve_pid_info(&self, pid: u32) -> Option<ProcessInfo> {
        {
            let mut caches = self.caches.lock();
            if let Some(cached) = caches.get_cached_pid(pid) {
                return Some(cached);
            }
        }
        let info = lookup_process_metadata(pid)?;
        self.caches.lock().put_cached_pid(pid, info.clone());
        Some(info)
    }

    #[cfg(test)]
    fn hot_pid_front(&self) -> Option<u32> {
        self.caches.lock().hot_pids.front().copied()
    }
}

fn is_local_peer(client_ip: IpAddr, server_ip: IpAddr) -> bool {
    let c = client_ip.to_canonical();
    let s = server_ip.to_canonical();
    c.is_loopback() || c == s
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::Path;

    use och_core::ProcessInfo;

    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDLISTFDS: libc::c_int = 1;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const SOCKINFO_TCP: i32 = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    const SOCKET_FDINFO_SIZE: usize = 792;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    #[repr(C, align(8))]
    struct SocketFdInfoBuf([u8; SOCKET_FDINFO_SIZE]);

    pub(super) fn find_pid_in_list(
        pids: &[u32],
        client_addr: SocketAddr,
        server_local_addr: SocketAddr,
    ) -> Option<u32> {
        let client_ip = client_addr.ip().to_canonical();
        let client_port = client_addr.port();
        let server_ip = server_local_addr.ip().to_canonical();
        let server_port = server_local_addr.port();

        let mut fds = vec![
            ProcFdInfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            256
        ];

        for &pid in pids {
            if pid == 0 {
                continue;
            }
            if pid_owns_tcp_socket(
                pid as libc::c_int,
                client_ip,
                client_port,
                server_ip,
                server_port,
                &mut fds,
            ) {
                return Some(pid);
            }
        }
        None
    }

    pub(super) fn scan_all_pids(
        client_addr: SocketAddr,
        server_local_addr: SocketAddr,
    ) -> Option<u32> {
        let self_pid = std::process::id();
        let byte_count =
            unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
        if byte_count <= 0 {
            return None;
        }
        let cap = (byte_count as usize / std::mem::size_of::<libc::pid_t>()) + 64;
        let mut raw_pids: Vec<libc::pid_t> = vec![0; cap];
        let filled = unsafe {
            libc::proc_listpids(
                PROC_ALL_PIDS,
                0,
                raw_pids.as_mut_ptr().cast::<libc::c_void>(),
                (raw_pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int,
            )
        };
        if filled <= 0 {
            return None;
        }
        let count = filled as usize / std::mem::size_of::<libc::pid_t>();
        let mut others = Vec::with_capacity(count);
        let mut saw_self = false;
        for &pid in &raw_pids[..count] {
            if pid <= 0 {
                continue;
            }
            let pid_u = pid as u32;
            if pid_u == self_pid {
                saw_self = true;
            } else {
                others.push(pid_u);
            }
        }

        if let Some(pid) = find_pid_in_list(&others, client_addr, server_local_addr) {
            return Some(pid);
        }
        if saw_self {
            return find_pid_in_list(&[self_pid], client_addr, server_local_addr);
        }
        None
    }

    fn pid_owns_tcp_socket(
        pid: libc::c_int,
        client_ip: IpAddr,
        client_port: u16,
        server_ip: IpAddr,
        server_port: u16,
        fds: &mut Vec<ProcFdInfo>,
    ) -> bool {
        let needed = unsafe {
            libc::proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        if needed <= 0 {
            return false;
        }
        let entry_size = std::mem::size_of::<ProcFdInfo>();
        let count_cap = (needed as usize / entry_size) + 16;
        if fds.len() < count_cap {
            fds.resize(
                count_cap,
                ProcFdInfo {
                    proc_fd: 0,
                    proc_fdtype: 0,
                },
            );
        }
        let actual = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<libc::c_void>(),
                (fds.len() * entry_size) as libc::c_int,
            )
        };
        if actual <= 0 {
            return false;
        }
        let count = actual as usize / entry_size;
        let mut info = SocketFdInfoBuf([0u8; SOCKET_FDINFO_SIZE]);

        for fd in &fds[..count] {
            if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            // Must call proc_pidfdinfo (NOT proc_pidinfo, where flavor 3 is PROC_PIDTBSDINFO).
            let ret = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    info.0.as_mut_ptr().cast::<libc::c_void>(),
                    SOCKET_FDINFO_SIZE as libc::c_int,
                )
            };
            if ret != SOCKET_FDINFO_SIZE as libc::c_int {
                continue;
            }
            let b = &info.0;
            let soi_kind = i32::from_ne_bytes([b[256], b[257], b[258], b[259]]);
            if soi_kind != SOCKINFO_TCP {
                continue;
            }
            let fport = u16::from_be_bytes([b[264], b[265]]);
            let lport = u16::from_be_bytes([b[268], b[269]]);
            if lport != client_port || fport != server_port {
                continue;
            }
            let vflag = b[288];
            let (fd_laddr, fd_faddr) = if (vflag & INI_IPV4) != 0 {
                (
                    IpAddr::V4(Ipv4Addr::new(b[324], b[325], b[326], b[327])),
                    IpAddr::V4(Ipv4Addr::new(b[308], b[309], b[310], b[311])),
                )
            } else if (vflag & INI_IPV6) != 0 {
                let mut l_raw = [0u8; 16];
                l_raw.copy_from_slice(&b[312..328]);
                let mut f_raw = [0u8; 16];
                f_raw.copy_from_slice(&b[296..312]);
                (
                    IpAddr::V6(Ipv6Addr::from(l_raw)).to_canonical(),
                    IpAddr::V6(Ipv6Addr::from(f_raw)).to_canonical(),
                )
            } else {
                continue;
            };
            if addrs_match(fd_laddr, client_ip) && addrs_match(fd_faddr, server_ip) {
                return true;
            }
        }
        false
    }

    fn addrs_match(sock_ip: IpAddr, target_ip: IpAddr) -> bool {
        sock_ip == target_ip || sock_ip.is_unspecified()
    }

    pub(super) fn lookup_process_metadata(pid: u32) -> Option<ProcessInfo> {
        let mut path_buf = [0u8; 4096];
        let path_len = unsafe {
            libc::proc_pidpath(
                pid as libc::c_int,
                path_buf.as_mut_ptr().cast::<libc::c_void>(),
                path_buf.len() as u32,
            )
        };
        let executable = if path_len > 0 {
            let slice = &path_buf[..path_len as usize];
            String::from_utf8(slice.to_vec()).ok()
        } else {
            None
        };

        let name = executable
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                let mut name_buf = [0u8; 256];
                let len = unsafe {
                    libc::proc_name(
                        pid as libc::c_int,
                        name_buf.as_mut_ptr().cast::<libc::c_void>(),
                        name_buf.len() as u32,
                    )
                };
                if len > 0 {
                    CStr::from_bytes_until_nul(&name_buf[..name_buf.len()])
                        .ok()
                        .and_then(|c| c.to_str().ok())
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                } else {
                    None
                }
            })?;

        Some(ProcessInfo {
            pid,
            name,
            executable,
        })
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use och_core::ProcessInfo;

    pub(super) fn find_pid_in_list(
        pids: &[u32],
        client_addr: SocketAddr,
        server_local_addr: SocketAddr,
    ) -> Option<u32> {
        let inode = find_tcp_inode(client_addr, server_local_addr)?;
        let target = format!("socket:[{inode}]");
        for &pid in pids {
            if pid_has_fd_target(pid, &target) {
                return Some(pid);
            }
        }
        None
    }

    pub(super) fn scan_all_pids(
        client_addr: SocketAddr,
        server_local_addr: SocketAddr,
    ) -> Option<u32> {
        let inode = find_tcp_inode(client_addr, server_local_addr)?;
        let target = format!("socket:[{inode}]");
        let entries = fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            if pid_has_fd_target(pid, &target) {
                return Some(pid);
            }
        }
        None
    }

    fn pid_has_fd_target(pid: u32, target: &str) -> bool {
        let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            return false;
        };
        for entry in entries.flatten() {
            if let Ok(link) = fs::read_link(entry.path())
                && link.to_string_lossy() == target
            {
                return true;
            }
        }
        false
    }

    fn find_tcp_inode(client_addr: SocketAddr, server_local_addr: SocketAddr) -> Option<u64> {
        let c_ip = client_addr.ip().to_canonical();
        let s_ip = server_local_addr.ip().to_canonical();
        let tables: &[&str] = if c_ip.is_ipv4() && s_ip.is_ipv4() {
            &["/proc/net/tcp", "/proc/net/tcp6"]
        } else {
            &["/proc/net/tcp6"]
        };
        for table in tables {
            let Ok(content) = fs::read_to_string(table) else {
                continue;
            };
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 {
                    continue;
                }
                let Some((l_ip, l_port)) = parse_proc_addr(cols[1]) else {
                    continue;
                };
                let Some((r_ip, r_port)) = parse_proc_addr(cols[2]) else {
                    continue;
                };
                if l_port == client_addr.port()
                    && r_port == server_local_addr.port()
                    && l_ip == c_ip
                    && r_ip == s_ip
                {
                    return cols[9].parse::<u64>().ok();
                }
            }
        }
        None
    }

    fn parse_proc_addr(token: &str) -> Option<(IpAddr, u16)> {
        let (hex_ip, hex_port) = token.split_once(':')?;
        let port = u16::from_str_radix(hex_port, 16).ok()?;
        if hex_ip.len() == 8 {
            let raw = u32::from_str_radix(hex_ip, 16).ok()?;
            Some((IpAddr::V4(Ipv4Addr::from(raw.swap_bytes())), port))
        } else if hex_ip.len() == 32 {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&hex_ip[i * 8..(i + 1) * 8], 16).ok()?;
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            Some((IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical(), port))
        } else {
            None
        }
    }

    pub(super) fn lookup_process_metadata(pid: u32) -> Option<ProcessInfo> {
        let executable = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.display().to_string());
        let name = fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                executable
                    .as_deref()
                    .and_then(|p| std::path::Path::new(p).file_name())
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned)
            })?;
        Some(ProcessInfo {
            pid,
            name,
            executable,
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    use std::net::SocketAddr;

    use och_core::ProcessInfo;

    pub(super) fn find_pid_in_list(
        _pids: &[u32],
        _client_addr: SocketAddr,
        _server_local_addr: SocketAddr,
    ) -> Option<u32> {
        None
    }

    pub(super) fn scan_all_pids(
        _client_addr: SocketAddr,
        _server_local_addr: SocketAddr,
    ) -> Option<u32> {
        None
    }

    pub(super) fn lookup_process_metadata(_pid: u32) -> Option<ProcessInfo> {
        None
    }
}

use platform::{find_pid_in_list, lookup_process_metadata, scan_all_pids};

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn remote_lan_ip_short_circuits_immediately() {
        let resolver = ProcessResolver::new();
        let res = resolver
            .resolve(
                "192.0.2.55:54321".parse().unwrap(),
                "127.0.0.1:8888".parse().unwrap(),
            )
            .await;
        assert!(res.is_none());
        assert!(resolver.hot_pid_front().is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn resolves_own_loopback_tcp_connection_and_promotes_hot_pid() {
        let resolver = ProcessResolver::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();

        let client = TcpStream::connect(server_addr).await.unwrap();
        let (server, peer_addr) = listener.accept().await.unwrap();
        let server_local = server.local_addr().unwrap();

        let info = resolver
            .resolve(peer_addr, server_local)
            .await
            .expect("should resolve current test process PID on loopback");
        assert_eq!(info.pid, std::process::id());
        assert!(!info.name.is_empty());
        assert!(info.executable.is_some());
        assert_eq!(resolver.hot_pid_front(), Some(std::process::id()));

        // Second distinct loopback connection should hit the 16-slot Hot-PID MRU fast path.
        let client2 = TcpStream::connect(server_addr).await.unwrap();
        let (_server2, peer_addr2) = listener.accept().await.unwrap();
        let info2 = resolver
            .resolve(peer_addr2, server_local)
            .await
            .expect("Hot-PID fast path should resolve second connection");
        assert_eq!(info2.pid, std::process::id());

        drop((client, client2, server));
    }
}
