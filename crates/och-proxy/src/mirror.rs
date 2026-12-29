use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock, mpsc};

use bytes::Bytes;
use och_core::{FlowId, HeaderPair, OchError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::body::BodySideTap;

const MAX_CONCURRENT_MIRROR_WRITES: usize = 16;

fn mirror_write_gate() -> &'static Arc<Semaphore> {
    static GATE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_MIRROR_WRITES)))
}

/// Validates and maps `(host, path_and_query)` into a safe destination path strictly inside `output_dir`.
///
/// Rejects literal or percent-encoded `..` segments, NUL bytes, and anything escaping `output_dir`.
pub fn sanitize_mirror_target_path(
    output_dir: &Path,
    host: &str,
    path_and_query: &str,
) -> Result<PathBuf, OchError> {
    let raw_host = host
        .split('?')
        .next()
        .unwrap_or(host)
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    let decoded_host = percent_decode_strict(raw_host)?;
    if decoded_host.is_empty()
        || decoded_host.contains("..")
        || decoded_host.contains('/')
        || decoded_host.contains('\\')
        || decoded_host.contains('\0')
    {
        return Err(OchError::invalid_input(format!(
            "mirror path traversal rejected for host '{host}'"
        )));
    }
    let safe_host = sanitize_segment(&decoded_host);
    if safe_host.is_empty() {
        return Err(OchError::invalid_input("mirror host cannot be empty"));
    }

    let path_only = path_and_query
        .split('#')
        .next()
        .unwrap_or(path_and_query)
        .split('?')
        .next()
        .unwrap_or(path_and_query);
    if contains_encoded_traversal(path_only) {
        return Err(OchError::invalid_input(format!(
            "mirror path traversal rejected for '{path_only}'"
        )));
    }
    let decoded_path = percent_decode_strict(path_only)?;
    if decoded_path.contains('\0') {
        return Err(OchError::invalid_input(
            "mirror path traversal rejected (NUL byte)",
        ));
    }

    let trailing_slash = decoded_path.is_empty() || decoded_path.ends_with('/') || decoded_path.ends_with('\\');
    let mut target = output_dir.to_path_buf();
    target.push(&safe_host);

    let mut pushed_any = false;
    for raw_seg in decoded_path.split(['/', '\\']) {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            return Err(OchError::invalid_input(format!(
                "mirror path traversal rejected for '{path_only}'"
            )));
        }
        let sanitized = sanitize_segment(raw_seg);
        if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
            return Err(OchError::invalid_input(format!(
                "mirror path traversal rejected for segment '{raw_seg}'"
            )));
        }
        let seg_path = Path::new(&sanitized);
        let mut comps = seg_path.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(norm)), None) => {
                target.push(norm);
                pushed_any = true;
            }
            _ => {
                return Err(OchError::invalid_input(format!(
                    "mirror path traversal rejected for segment '{raw_seg}'"
                )));
            }
        }
    }

    if !pushed_any || trailing_slash {
        target.push("index.html");
    }

    if !target.starts_with(output_dir) {
        return Err(OchError::invalid_input(
            "mirror target escaped output directory",
        ));
    }
    Ok(target)
}

fn contains_encoded_traversal(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("%2e%2e")
        || lower.contains("..%2f")
        || lower.contains("..%5c")
        || lower.contains("%2f..")
        || lower.contains("%5c..")
        || lower.contains("%00")
}

fn percent_decode_strict(input: &str) -> Result<String, OchError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sanitize_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for ch in seg.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return String::new();
    }
    let upper = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

enum MirrorCmd {
    Chunk(Bytes),
    Finish,
    Abort,
}

/// Non-blocking streaming response mirror tap writing to disk on a bounded background thread.
pub struct MirrorResponseTap {
    tx: Option<mpsc::Sender<MirrorCmd>>,
    written_bytes: u64,
    max_file_bytes: u64,
    exceeded: bool,
}

impl MirrorResponseTap {
    pub fn maybe_create(
        output_dir: &Path,
        max_file_bytes: u64,
        flow_id: FlowId,
        host: &str,
        path_and_query: &str,
        res_headers: &[HeaderPair],
    ) -> Option<Box<dyn BodySideTap>> {
        if max_file_bytes == 0 {
            return None;
        }
        if let Some(cl) = res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-length"))
            .and_then(|h| h.value.trim().parse::<u64>().ok())
            && cl > max_file_bytes
        {
            tracing::debug!(
                flow_id = %flow_id,
                content_length = cl,
                max_file_bytes,
                "skipping mirror write exceeding max_file_bytes"
            );
            return None;
        }
        let target_path = match sanitize_mirror_target_path(output_dir, host, path_and_query) {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(flow_id = %flow_id, error = %err, "rejected unsafe mirror path");
                return None;
            }
        };
        let Ok(permit) = Arc::clone(mirror_write_gate()).try_acquire_owned() else {
            tracing::debug!(flow_id = %flow_id, "mirror write gate saturated, dropping copy");
            return None;
        };
        let (tx, rx) = mpsc::channel::<MirrorCmd>();
        spawn_mirror_worker(target_path, flow_id, max_file_bytes, rx, permit);
        Some(Box::new(Self {
            tx: Some(tx),
            written_bytes: 0,
            max_file_bytes,
            exceeded: false,
        }))
    }
}

impl BodySideTap for MirrorResponseTap {
    fn on_chunk(&mut self, chunk: &[u8], _now_ms: u64) {
        if self.exceeded || chunk.is_empty() {
            return;
        }
        let next = self.written_bytes.saturating_add(chunk.len() as u64);
        if next > self.max_file_bytes {
            self.exceeded = true;
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(MirrorCmd::Abort);
            }
            return;
        }
        self.written_bytes = next;
        if let Some(ref tx) = self.tx {
            let _ = tx.send(MirrorCmd::Chunk(Bytes::copy_from_slice(chunk)));
        }
    }

    fn on_finish(mut self: Box<Self>, _end_ms: u64) {
        if let Some(tx) = self.tx.take() {
            let cmd = if self.exceeded {
                MirrorCmd::Abort
            } else {
                MirrorCmd::Finish
            };
            let _ = tx.send(cmd);
        }
    }

    fn on_error(mut self: Box<Self>, _end_ms: u64) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(MirrorCmd::Abort);
        }
    }
}

/// Asynchronously mirrors an already-buffered response body (e.g., synthetic Map Local reply).
pub fn spawn_mirror_bytes(
    output_dir: &Path,
    max_file_bytes: u64,
    flow_id: FlowId,
    host: &str,
    path_and_query: &str,
    body: Bytes,
) {
    if body.len() as u64 > max_file_bytes {
        return;
    }
    let Ok(target_path) = sanitize_mirror_target_path(output_dir, host, path_and_query) else {
        return;
    };
    let Ok(permit) = Arc::clone(mirror_write_gate()).try_acquire_owned() else {
        return;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _ = write_mirror_file_atomic(&target_path, flow_id, &body);
    });
}

fn spawn_mirror_worker(
    target_path: PathBuf,
    flow_id: FlowId,
    max_file_bytes: u64,
    rx: mpsc::Receiver<MirrorCmd>,
    permit: OwnedSemaphorePermit,
) {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Some(parent) = target_path.parent() else {
            return;
        };
        let part_path = parent.join(format!(".mirror-{}.part", flow_id.as_u64()));
        let mut file: Option<File> = None;
        let mut total_written = 0u64;
        let mut aborted = false;

        while let Ok(cmd) = rx.recv() {
            match cmd {
                MirrorCmd::Chunk(chunk) => {
                    if total_written.saturating_add(chunk.len() as u64) > max_file_bytes {
                        aborted = true;
                        break;
                    }
                    if file.is_none() {
                        if fs::create_dir_all(parent).is_err() {
                            aborted = true;
                            break;
                        }
                        match File::create(&part_path) {
                            Ok(f) => file = Some(f),
                            Err(err) => {
                                tracing::warn!(path = %part_path.display(), error = %err, "mirror create failed");
                                aborted = true;
                                break;
                            }
                        }
                    }
                    if let Some(ref mut f) = file
                        && f.write_all(&chunk).is_err()
                    {
                        aborted = true;
                        break;
                    }
                    total_written += chunk.len() as u64;
                }
                MirrorCmd::Finish => {
                    break;
                }
                MirrorCmd::Abort => {
                    aborted = true;
                    break;
                }
            }
        }

        if let Some(mut f) = file.take() {
            if aborted {
                drop(f);
                let _ = fs::remove_file(&part_path);
            } else {
                let _ = f.flush();
                drop(f);
                if let Err(err) = fs::rename(&part_path, &target_path) {
                    tracing::warn!(
                        src = %part_path.display(),
                        dst = %target_path.display(),
                        error = %err,
                        "mirror rename failed"
                    );
                    let _ = fs::remove_file(&part_path);
                }
            }
        }
    });
}

fn write_mirror_file_atomic(target_path: &Path, flow_id: FlowId, body: &[u8]) -> std::io::Result<()> {
    let Some(parent) = target_path.parent() else {
        return Ok(());
    };
    fs::create_dir_all(parent)?;
    let part_path = parent.join(format!(".mirror-{}.part", flow_id.as_u64()));
    let mut f = File::create(&part_path)?;
    f.write_all(body)?;
    f.flush()?;
    drop(f);
    fs::rename(&part_path, target_path)
}
