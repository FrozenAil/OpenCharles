use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use och_core::{BlobHandle, BodyPart, FlowId, OchError};
use tokio::sync::oneshot;

pub const DEFAULT_MAX_BODY_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_PREVIEW_BYTES: usize = 4 * 1024;
pub const INLINE_BODY_THRESHOLD: usize = 4 * 1024;
const ZSTD_LEVEL: i32 = 1;
const SPILL_WORKERS: usize = 2;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
static STREAM_SEQ: AtomicU64 = AtomicU64::new(1);

/// Completion callback executed when an [`AsyncBlobRecorder`] finalizes.
pub type AsyncBlobDone = Box<dyn FnOnce(Result<FinishedBlob, OchError>) + Send + 'static>;

enum L3AsyncCmd {
    Start {
        stream_id: u64,
        flow_id: FlowId,
        part: BodyPart,
        initial: Bytes,
    },
    Chunk {
        stream_id: u64,
        chunk: Bytes,
    },
    Finish {
        stream_id: u64,
        on_done: AsyncBlobDone,
    },
    Abort {
        stream_id: u64,
    },
    Flush(oneshot::Sender<()>),
}

struct L3SpillPool {
    senders: Vec<mpsc::Sender<L3AsyncCmd>>,
    _workers: parking_lot::Mutex<Vec<JoinHandle<()>>>,
}

impl L3SpillPool {
    fn new(root_dir: PathBuf, tmp_dir: PathBuf, max_body_bytes: u64) -> Result<Self, OchError> {
        let mut senders = Vec::with_capacity(SPILL_WORKERS);
        let mut workers = Vec::with_capacity(SPILL_WORKERS);
        for idx in 0..SPILL_WORKERS {
            let (tx, rx) = mpsc::channel::<L3AsyncCmd>();
            let r_dir = root_dir.clone();
            let t_dir = tmp_dir.clone();
            let handle = std::thread::Builder::new()
                .name(format!("och-l3-spill-{idx}"))
                .spawn(move || spill_worker_loop(r_dir, t_dir, max_body_bytes, rx))
                .map_err(|e| OchError::storage(format!("failed to spawn L3 spill worker {idx}: {e}")))?;
            senders.push(tx);
            workers.push(handle);
        }
        Ok(Self {
            senders,
            _workers: parking_lot::Mutex::new(workers),
        })
    }

    fn worker_idx(&self, flow_id: FlowId) -> usize {
        (flow_id.as_u64() as usize) % self.senders.len()
    }

    fn send(&self, idx: usize, cmd: L3AsyncCmd) -> Result<(), OchError> {
        self.senders[idx]
            .send(cmd)
            .map_err(|_| OchError::storage("L3 spill worker stopped"))
    }

    async fn flush(&self) {
        let mut receivers = Vec::with_capacity(self.senders.len());
        for tx in &self.senders {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx.send(L3AsyncCmd::Flush(reply_tx)).is_ok() {
                receivers.push(reply_rx);
            }
        }
        for rx in receivers {
            let _ = rx.await;
        }
    }
}

fn spill_worker_loop(
    root_dir: PathBuf,
    tmp_dir: PathBuf,
    max_body_bytes: u64,
    rx: mpsc::Receiver<L3AsyncCmd>,
) {
    let mut active: HashMap<u64, DiskBlobWriter> = HashMap::new();
    while let Ok(cmd) = rx.recv() {
        match cmd {
            L3AsyncCmd::Start {
                stream_id,
                flow_id,
                part,
                initial,
            } => {
                match DiskBlobWriter::create(&root_dir, &tmp_dir, max_body_bytes, flow_id, part) {
                    Ok(mut writer) => {
                        if let Err(err) = writer.write_chunk(&initial) {
                            tracing::warn!(error = %err, flow_id = %flow_id, "L3 initial spill write failed");
                        } else {
                            active.insert(stream_id, writer);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, flow_id = %flow_id, "L3 spill file creation failed");
                    }
                }
            }
            L3AsyncCmd::Chunk { stream_id, chunk } => {
                if let Some(writer) = active.get_mut(&stream_id)
                    && let Err(err) = writer.write_chunk(&chunk)
                {
                    tracing::warn!(error = %err, stream_id, "L3 chunk spill write failed");
                    active.remove(&stream_id);
                }
            }
            L3AsyncCmd::Finish { stream_id, on_done } => {
                let res = match active.remove(&stream_id) {
                    Some(writer) => writer.finish(),
                    None => Err(OchError::storage("L3 spill writer unavailable on finish")),
                };
                on_done(res);
            }
            L3AsyncCmd::Abort { stream_id } => {
                active.remove(&stream_id);
            }
            L3AsyncCmd::Flush(reply) => {
                let _ = reply.send(());
            }
        }
    }
}

/// Content-addressed L3 payload store using streaming `zstd` level-1 compression and `blake3` hashes.
///
/// - Empty (`0 B`) bodies return [`BlobHandle::empty`] with zero hashing or disk I/O.
/// - Small (`<= 4 KiB`) bodies stay inline in `BlobHandle::inline_b64` inside L2 SQLite with zero disk I/O.
/// - Bodies `> 4 KiB` spill asynchronously to dedicated OS threads (`och-l3-spill-*`) so Tokio workers
///   never block on `zstd` compression, temp-file creation, flush, or rename.
/// - Bodies larger than `max_body_bytes` (default `32 MiB`) seamlessly switch into count-only mode.
pub struct CasBlobStore {
    root_dir: PathBuf,
    tmp_dir: PathBuf,
    max_body_bytes: u64,
    spill_pool: Arc<L3SpillPool>,
}

impl CasBlobStore {
    pub fn open(base_dir: &Path, max_body_bytes: u64) -> Result<Self, OchError> {
        let root_dir = base_dir.join("blobs");
        let tmp_dir = root_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)?;
        let spill_pool = Arc::new(L3SpillPool::new(
            root_dir.clone(),
            tmp_dir.clone(),
            max_body_bytes,
        )?);
        Ok(Self {
            root_dir,
            tmp_dir,
            max_body_bytes,
            spill_pool,
        })
    }

    pub fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Creates a synchronous lazy-spilling writer (inline until `> 4 KiB`).
    pub fn create_writer(&self, flow_id: FlowId, part: BodyPart) -> Result<BlobStreamWriter, OchError> {
        Ok(BlobStreamWriter {
            root_dir: self.root_dir.clone(),
            tmp_dir: self.tmp_dir.clone(),
            flow_id,
            part,
            max_body_bytes: self.max_body_bytes,
            mode: WriterMode::Inline(Vec::new()),
            raw_size: 0,
        })
    }

    /// Creates an asynchronous non-blocking recorder for the proxy hot path.
    ///
    /// Keeps empty and `<= 4 KiB` bodies purely in-memory and spills larger bodies onto dedicated
    /// background OS threads without touching Tokio workers.
    pub fn create_async_recorder(&self, flow_id: FlowId, part: BodyPart) -> AsyncBlobRecorder {
        AsyncBlobRecorder {
            flow_id,
            part,
            pool: Arc::clone(&self.spill_pool),
            state: AsyncRecorderState::Inline(Vec::new()),
            raw_size: 0,
        }
    }

    /// Waits for all previously enqueued background L3 spill commands to complete.
    pub async fn flush_async(&self) {
        self.spill_pool.flush().await;
    }

    /// Reads a slice `[offset, offset + limit)` transparently from inline L2 storage or L3 `.zst` CAS files.
    pub fn read_slice(&self, handle: &BlobHandle, offset: u64, limit: usize) -> Result<Bytes, OchError> {
        if limit == 0 || handle.raw_size == 0 || offset >= handle.raw_size {
            return Ok(Bytes::new());
        }
        if let Some(ref b64) = handle.inline_b64 {
            let decoded = BASE64_STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| OchError::storage(format!("failed to decode inline blob: {e}")))?;
            let start = (offset as usize).min(decoded.len());
            let end = start.saturating_add(limit).min(decoded.len());
            return Ok(Bytes::copy_from_slice(&decoded[start..end]));
        }
        if handle.hash_hex.len() < 2 {
            return Ok(Bytes::new());
        }
        let path = blob_path(&self.root_dir, &handle.hash_hex);
        let file = File::open(&path)
            .map_err(|e| OchError::storage(format!("failed to open blob {}: {e}", handle.hash_hex)))?;
        if handle.compressed {
            let mut decoder = zstd::stream::read::Decoder::new(file)
                .map_err(|e| OchError::storage(format!("failed to initialize zstd decoder: {e}")))?;
            read_reader_slice(&mut decoder, offset, limit)
        } else {
            let mut reader = file;
            read_reader_slice(&mut reader, offset, limit)
        }
    }

    /// Reads a slice `[offset, offset + limit)` directly by `blake3` content-addressed hash,
    /// returning `(slice_bytes, total_decompressed_size)`.
    pub fn read_cas_slice(
        &self,
        hash_hex: &str,
        offset: u64,
        limit: usize,
    ) -> Result<(Bytes, u64), OchError> {
        if hash_hex.len() < 2
            || !hash_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(OchError::invalid_input(format!(
                "invalid CAS hash '{hash_hex}'"
            )));
        }
        let path = blob_path(&self.root_dir, hash_hex);
        let file = File::open(&path)
            .map_err(|e| OchError::storage(format!("failed to open blob {hash_hex}: {e}")))?;
        let mut decoder = zstd::stream::read::Decoder::new(file)
            .map_err(|e| OchError::storage(format!("failed to initialize zstd decoder: {e}")))?;

        let mut total: u64 = 0;
        let end = offset.saturating_add(limit as u64);
        let mut out = Vec::with_capacity(limit.min(64 * 1024));
        let mut scratch = [0u8; 8192];
        while total < self.max_body_bytes {
            let n = decoder.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            let chunk_start = total;
            let chunk_end = total.saturating_add(n as u64).min(self.max_body_bytes);
            if chunk_end > offset && chunk_start < end && limit > 0 {
                let s = offset.saturating_sub(chunk_start) as usize;
                let e = (end.min(chunk_end)).saturating_sub(chunk_start) as usize;
                if e > s {
                    out.extend_from_slice(&scratch[s..e]);
                }
            }
            total = chunk_end;
        }
        Ok((Bytes::from(out), total))
    }

    /// Counts distinct CAS blob files currently stored on disk (excluding `.tmp`).
    pub fn count_unique_blobs(&self) -> Result<usize, OchError> {
        let mut count = 0usize;
        if !self.root_dir.exists() {
            return Ok(0);
        }
        for entry in fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == ".tmp" {
                continue;
            }
            if entry.file_type()?.is_dir() {
                for sub in fs::read_dir(entry.path())? {
                    let sub = sub?;
                    if sub.file_type()?.is_file() {
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }
}

/// Completed result of a body write (inline or L3 disk).
#[derive(Debug, Clone)]
pub struct FinishedBlob {
    pub handle: BlobHandle,
    pub preview: String,
    pub deduplicated: bool,
    pub trailers: Vec<och_core::HeaderPair>,
}

enum AsyncRecorderState {
    Inline(Vec<u8>),
    Spilled { stream_id: u64, worker_idx: usize },
    Finished,
}

/// Hot-path body recorder that keeps `0..=4 KiB` bodies in memory and offloads `> 4 KiB` bodies
/// to dedicated OS spill threads using zero-copy [`Bytes`] clones.
pub struct AsyncBlobRecorder {
    flow_id: FlowId,
    part: BodyPart,
    pool: Arc<L3SpillPool>,
    state: AsyncRecorderState,
    raw_size: u64,
}

impl AsyncBlobRecorder {
    pub fn feed_chunk(&mut self, chunk: &Bytes) {
        if chunk.is_empty() {
            return;
        }
        self.raw_size = self.raw_size.saturating_add(chunk.len() as u64);
        match &mut self.state {
            AsyncRecorderState::Inline(buf) => {
                if buf.len().saturating_add(chunk.len()) <= INLINE_BODY_THRESHOLD {
                    buf.extend_from_slice(chunk);
                    return;
                }
                let initial = Bytes::from(std::mem::take(buf));
                let stream_id = STREAM_SEQ.fetch_add(1, Ordering::Relaxed);
                let worker_idx = self.pool.worker_idx(self.flow_id);
                let start_ok = self
                    .pool
                    .send(
                        worker_idx,
                        L3AsyncCmd::Start {
                            stream_id,
                            flow_id: self.flow_id,
                            part: self.part,
                            initial,
                        },
                    )
                    .is_ok();
                if start_ok {
                    let _ = self.pool.send(
                        worker_idx,
                        L3AsyncCmd::Chunk {
                            stream_id,
                            chunk: chunk.clone(),
                        },
                    );
                    self.state = AsyncRecorderState::Spilled {
                        stream_id,
                        worker_idx,
                    };
                } else {
                    self.state = AsyncRecorderState::Finished;
                }
            }
            AsyncRecorderState::Spilled {
                stream_id,
                worker_idx,
            } => {
                let _ = self.pool.send(
                    *worker_idx,
                    L3AsyncCmd::Chunk {
                        stream_id: *stream_id,
                        chunk: chunk.clone(),
                    },
                );
            }
            AsyncRecorderState::Finished => {}
        }
    }

    pub fn raw_size(&self) -> u64 {
        self.raw_size
    }

    /// Completes recording without blocking the caller on disk compression or rename.
    pub fn finish(mut self, on_done: AsyncBlobDone) {
        let state = std::mem::replace(&mut self.state, AsyncRecorderState::Finished);
        match state {
            AsyncRecorderState::Inline(buf) => {
                on_done(Ok(finish_inline(buf)));
            }
            AsyncRecorderState::Spilled {
                stream_id,
                worker_idx,
            } => {
                if let Err(err) = self.pool.send(
                    worker_idx,
                    L3AsyncCmd::Finish {
                        stream_id,
                        on_done,
                    },
                ) {
                    tracing::warn!(error = %err, "failed to finalize async L3 blob");
                }
            }
            AsyncRecorderState::Finished => {
                on_done(Err(OchError::storage("async blob recorder already finished")));
            }
        }
    }
}

impl Drop for AsyncBlobRecorder {
    fn drop(&mut self) {
        if let AsyncRecorderState::Spilled {
            stream_id,
            worker_idx,
        } = std::mem::replace(&mut self.state, AsyncRecorderState::Finished)
        {
            let _ = self
                .pool
                .send(worker_idx, L3AsyncCmd::Abort { stream_id });
        }
    }
}

fn finish_inline(buf: Vec<u8>) -> FinishedBlob {
    if buf.is_empty() {
        return FinishedBlob {
            handle: BlobHandle::empty(),
            preview: String::new(),
            deduplicated: true,
            trailers: Vec::new(),
        };
    }
    let raw_size = buf.len() as u64;
    let hash_hex = blake3::hash(&buf).to_hex().to_string();
    let inline_b64 = BASE64_STANDARD.encode(&buf);
    let preview = String::from_utf8_lossy(&buf[..buf.len().min(MAX_PREVIEW_BYTES)]).into_owned();
    FinishedBlob {
        handle: BlobHandle {
            hash_hex,
            raw_size,
            stored_size: raw_size,
            compressed: false,
            truncated: false,
            inline_b64: Some(inline_b64),
        },
        preview,
        deduplicated: false,
        trailers: Vec::new(),
    }
}

enum WriterMode {
    Inline(Vec<u8>),
    Disk(Box<DiskBlobWriter>),
}

/// Synchronous lazy-spilling writer that keeps `0..=4 KiB` bodies in memory and only opens
/// a `.part` + `zstd` encoder once payload size exceeds [`INLINE_BODY_THRESHOLD`].
pub struct BlobStreamWriter {
    root_dir: PathBuf,
    tmp_dir: PathBuf,
    flow_id: FlowId,
    part: BodyPart,
    max_body_bytes: u64,
    mode: WriterMode,
    raw_size: u64,
}

impl BlobStreamWriter {
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), OchError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.raw_size = self.raw_size.saturating_add(chunk.len() as u64);
        match &mut self.mode {
            WriterMode::Inline(buf) => {
                if buf.len().saturating_add(chunk.len()) <= INLINE_BODY_THRESHOLD {
                    buf.extend_from_slice(chunk);
                    return Ok(());
                }
                let mut disk = DiskBlobWriter::create(
                    &self.root_dir,
                    &self.tmp_dir,
                    self.max_body_bytes,
                    self.flow_id,
                    self.part,
                )?;
                let existing = std::mem::take(buf);
                disk.write_chunk(&existing)?;
                disk.write_chunk(chunk)?;
                self.mode = WriterMode::Disk(Box::new(disk));
                Ok(())
            }
            WriterMode::Disk(disk) => disk.write_chunk(chunk),
        }
    }

    pub fn raw_size(&self) -> u64 {
        self.raw_size
    }

    pub fn is_truncated(&self) -> bool {
        match &self.mode {
            WriterMode::Inline(_) => false,
            WriterMode::Disk(disk) => disk.truncated,
        }
    }

    pub fn finish(self) -> Result<FinishedBlob, OchError> {
        match self.mode {
            WriterMode::Inline(buf) => Ok(finish_inline(buf)),
            WriterMode::Disk(disk) => disk.finish(),
        }
    }
}

struct DiskBlobWriter {
    root_dir: PathBuf,
    tmp_path: PathBuf,
    encoder: Option<zstd::stream::write::Encoder<'static, File>>,
    hasher: blake3::Hasher,
    max_body_bytes: u64,
    raw_size: u64,
    captured_size: u64,
    truncated: bool,
    preview_buf: Vec<u8>,
}

impl DiskBlobWriter {
    fn create(
        root_dir: &Path,
        tmp_dir: &Path,
        max_body_bytes: u64,
        flow_id: FlowId,
        part: BodyPart,
    ) -> Result<Self, OchError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tag = match part {
            BodyPart::Request => "req",
            BodyPart::Response => "res",
        };
        let tmp_path = tmp_dir.join(format!("{}-{}-{}.part", flow_id.as_u64(), tag, seq));
        let file = File::create(&tmp_path)?;
        let encoder = zstd::stream::write::Encoder::new(file, ZSTD_LEVEL)
            .map_err(|e| OchError::storage(format!("failed to create zstd encoder: {e}")))?;
        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            tmp_path,
            encoder: Some(encoder),
            hasher: blake3::Hasher::new(),
            max_body_bytes,
            raw_size: 0,
            captured_size: 0,
            truncated: false,
            preview_buf: Vec::with_capacity(MAX_PREVIEW_BYTES.min(512)),
        })
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), OchError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.raw_size = self.raw_size.saturating_add(chunk.len() as u64);

        if self.preview_buf.len() < MAX_PREVIEW_BYTES {
            let remaining = MAX_PREVIEW_BYTES - self.preview_buf.len();
            let take = remaining.min(chunk.len());
            self.preview_buf.extend_from_slice(&chunk[..take]);
        }

        if self.truncated {
            return Ok(());
        }

        let remaining_cap = self.max_body_bytes.saturating_sub(self.captured_size);
        let to_store = (chunk.len() as u64).min(remaining_cap) as usize;
        if to_store > 0 {
            let slice = &chunk[..to_store];
            self.hasher.update(slice);
            if let Some(enc) = self.encoder.as_mut() {
                enc.write_all(slice)
                    .map_err(|e| OchError::storage(format!("zstd blob write failed: {e}")))?;
            }
            self.captured_size += to_store as u64;
        }
        if (to_store as u64) < (chunk.len() as u64) {
            self.truncated = true;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<FinishedBlob, OchError> {
        let encoder = self
            .encoder
            .take()
            .ok_or_else(|| OchError::storage("blob writer already finalized"))?;
        let mut file = encoder
            .finish()
            .map_err(|e| OchError::storage(format!("zstd blob finish failed: {e}")))?;
        file.flush()?;
        drop(file);

        let hash_hex = self.hasher.finalize().to_hex().to_string();
        let target = blob_path(&self.root_dir, &hash_hex);
        let stored_size = fs::metadata(&self.tmp_path)?.len();

        let deduplicated = if target.exists() {
            let _ = fs::remove_file(&self.tmp_path);
            true
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            match fs::rename(&self.tmp_path, &target) {
                Ok(()) => false,
                Err(_) if target.exists() => {
                    let _ = fs::remove_file(&self.tmp_path);
                    true
                }
                Err(e) => {
                    let _ = fs::remove_file(&self.tmp_path);
                    return Err(OchError::Io(e));
                }
            }
        };

        let preview = String::from_utf8_lossy(&self.preview_buf).into_owned();
        Ok(FinishedBlob {
            handle: BlobHandle {
                hash_hex,
                raw_size: self.raw_size,
                stored_size,
                compressed: true,
                truncated: self.truncated,
                inline_b64: None,
            },
            preview,
            deduplicated,
            trailers: Vec::new(),
        })
    }
}

impl Drop for DiskBlobWriter {
    fn drop(&mut self) {
        if self.encoder.is_some() {
            let _ = self.encoder.take();
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

fn blob_path(root_dir: &Path, hash_hex: &str) -> PathBuf {
    let prefix = &hash_hex[..2.min(hash_hex.len())];
    root_dir.join(prefix).join(format!("{hash_hex}.zst"))
}

fn read_reader_slice(reader: &mut impl Read, offset: u64, limit: usize) -> Result<Bytes, OchError> {
    let mut skip_remaining = offset;
    let mut scratch = [0u8; 8192];
    while skip_remaining > 0 {
        let to_read = (skip_remaining as usize).min(scratch.len());
        let n = reader.read(&mut scratch[..to_read])?;
        if n == 0 {
            return Ok(Bytes::new());
        }
        skip_remaining -= n as u64;
    }

    let mut out = Vec::with_capacity(limit.min(64 * 1024));
    let mut remaining = limit;
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        let n = reader.read(&mut scratch[..to_read])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
        remaining -= n;
    }
    Ok(Bytes::from(out))
}
