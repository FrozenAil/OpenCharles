use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use och_core::{BlobHandle, BodyPart, FlowId, OchError};

pub const DEFAULT_MAX_BODY_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_PREVIEW_BYTES: usize = 4 * 1024;
const ZSTD_LEVEL: i32 = 1;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Content-addressed L3 payload store using streaming `zstd` level-1 compression and `blake3` hashes.
///
/// Bodies larger than `max_body_bytes` (default `32 MiB`) seamlessly switch into count-only mode
/// after reaching the cap so memory and disk stay strictly bounded.
pub struct CasBlobStore {
    root_dir: PathBuf,
    tmp_dir: PathBuf,
    max_body_bytes: u64,
}

impl CasBlobStore {
    pub fn open(base_dir: &Path, max_body_bytes: u64) -> Result<Self, OchError> {
        let root_dir = base_dir.join("blobs");
        let tmp_dir = root_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)?;
        Ok(Self {
            root_dir,
            tmp_dir,
            max_body_bytes,
        })
    }

    pub fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Creates a streaming writer for one request or response body.
    pub fn create_writer(&self, flow_id: FlowId, part: BodyPart) -> Result<BlobStreamWriter, OchError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tag = match part {
            BodyPart::Request => "req",
            BodyPart::Response => "res",
        };
        let tmp_path = self.tmp_dir.join(format!("{}-{}-{}.part", flow_id.as_u64(), tag, seq));
        let file = File::create(&tmp_path)?;
        let encoder = zstd::stream::write::Encoder::new(file, ZSTD_LEVEL)
            .map_err(|e| OchError::storage(format!("failed to create zstd encoder: {e}")))?;
        Ok(BlobStreamWriter {
            root_dir: self.root_dir.clone(),
            tmp_path,
            encoder: Some(encoder),
            hasher: blake3::Hasher::new(),
            max_body_bytes: self.max_body_bytes,
            raw_size: 0,
            captured_size: 0,
            truncated: false,
            preview_buf: Vec::with_capacity(MAX_PREVIEW_BYTES.min(512)),
        })
    }

    /// Streams a slice `[offset, offset + limit)` from a compressed CAS blob with bounded memory.
    pub fn read_slice(&self, handle: &BlobHandle, offset: u64, limit: usize) -> Result<Bytes, OchError> {
        if limit == 0 || handle.hash_hex.len() < 2 {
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

/// Completed result of a streaming L3 body write.
#[derive(Debug, Clone)]
pub struct FinishedBlob {
    pub handle: BlobHandle,
    pub preview: String,
    pub deduplicated: bool,
}

/// Streaming writer that hashes (`blake3`), compresses (`zstd` level 1), captures a 4 KiB preview,
/// and switches to count-only mode past `max_body_bytes`.
pub struct BlobStreamWriter {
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

impl BlobStreamWriter {
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), OchError> {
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

    pub fn raw_size(&self) -> u64 {
        self.raw_size
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn finish(mut self) -> Result<FinishedBlob, OchError> {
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
            },
            preview,
            deduplicated,
        })
    }
}

impl Drop for BlobStreamWriter {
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
