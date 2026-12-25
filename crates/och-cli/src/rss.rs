/// Returns the resident set size (RSS) in bytes for the specified PID, if available.
pub fn process_rss_bytes(pid: u32) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        use std::mem::{MaybeUninit, size_of};
        unsafe {
            let mut info = MaybeUninit::<libc::proc_taskinfo>::zeroed();
            let ret = libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast::<libc::c_void>(),
                size_of::<libc::proc_taskinfo>() as libc::c_int,
            );
            if ret == size_of::<libc::proc_taskinfo>() as libc::c_int {
                Some(info.assume_init().pti_resident_size)
            } else {
                None
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
        let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        Some(rss_pages.saturating_mul(page_size))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

pub fn bytes_to_mb(bytes: u64) -> f64 {
    (bytes as f64) / (1024.0 * 1024.0)
}
