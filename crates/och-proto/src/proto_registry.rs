use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use och_core::OchError;
use parking_lot::Mutex;
use prost::Message;
use prost_reflect::DescriptorPool;
use serde::{Deserialize, Serialize};

const WORKSPACE_FILE_NAME: &str = "proto-workspace.json";

/// Persisted local `.proto` workspace roots and explicit entry files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtoWorkspaceConfig {
    #[serde(default)]
    pub roots: Vec<PathBuf>,
    #[serde(default)]
    pub files: Vec<PathBuf>,
}

/// Pure-Rust `protox`-backed schema registry supporting atomic hot reloads.
pub struct ProtoRegistry {
    config_path: Option<PathBuf>,
    config: Mutex<ProtoWorkspaceConfig>,
    pool: ArcSwap<DescriptorPool>,
    file_count: Mutex<usize>,
    last_error: Mutex<Option<String>>,
}

impl Default for ProtoRegistry {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ProtoRegistry {
    pub fn new(data_dir: Option<&Path>) -> Self {
        let config_path = data_dir.map(|d| d.join(WORKSPACE_FILE_NAME));
        let initial_cfg = config_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|text| serde_json::from_str::<ProtoWorkspaceConfig>(&text).ok())
            .unwrap_or_default();

        let registry = Self {
            config_path,
            config: Mutex::new(initial_cfg),
            pool: ArcSwap::from_pointee(DescriptorPool::global()),
            file_count: Mutex::new(0),
            last_error: Mutex::new(None),
        };
        let _ = registry.reload();
        registry
    }

    pub fn config(&self) -> ProtoWorkspaceConfig {
        self.config.lock().clone()
    }

    pub fn snapshot(&self) -> arc_swap::Guard<Arc<DescriptorPool>> {
        self.pool.load()
    }

    pub fn loaded_file_count(&self) -> usize {
        *self.file_count.lock()
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }

    /// Replaces the workspace roots and explicit files, persists them, and recompiles with `protox`.
    pub fn set_workspace(
        &self,
        roots: Vec<PathBuf>,
        files: Vec<PathBuf>,
    ) -> Result<usize, OchError> {
        let next_cfg = ProtoWorkspaceConfig { roots, files };
        let (compiled_pool, count) = compile_workspace(&next_cfg)?;
        if let Some(ref path) = self.config_path {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let text = serde_json::to_string_pretty(&next_cfg)
                .map_err(|e| OchError::config(format!("serialize proto-workspace.json: {e}")))?;
            fs::write(path, text)?;
        }
        *self.config.lock() = next_cfg;
        *self.file_count.lock() = count;
        *self.last_error.lock() = None;
        self.pool.store(Arc::new(compiled_pool));
        Ok(count)
    }

    /// Recompiles the currently configured `.proto` roots and files.
    pub fn reload(&self) -> Result<usize, OchError> {
        let cfg = self.config.lock().clone();
        match compile_workspace(&cfg) {
            Ok((compiled_pool, count)) => {
                *self.file_count.lock() = count;
                *self.last_error.lock() = None;
                self.pool.store(Arc::new(compiled_pool));
                Ok(count)
            }
            Err(err) => {
                *self.last_error.lock() = Some(err.to_string());
                Err(err)
            }
        }
    }
}

fn compile_workspace(cfg: &ProtoWorkspaceConfig) -> Result<(DescriptorPool, usize), OchError> {
    let mut proto_files = cfg.files.clone();
    for root in &cfg.roots {
        collect_proto_files(root, &mut proto_files)?;
    }
    proto_files.sort();
    proto_files.dedup();

    if proto_files.is_empty() {
        return Ok((DescriptorPool::global(), 0));
    }

    let mut includes = cfg.roots.clone();
    for f in &cfg.files {
        if let Some(parent) = f.parent()
            && !parent.as_os_str().is_empty()
            && !includes.iter().any(|inc| inc == parent)
        {
            includes.push(parent.to_path_buf());
        }
    }
    if includes.is_empty() {
        includes.push(PathBuf::from("."));
    }

    let mut compiler = protox::Compiler::new(&includes)
        .map_err(|e| OchError::config(format!("protox include init failed: {e}")))?;
    compiler.include_imports(true);
    compiler.open_files(&proto_files)
        .map_err(|e| OchError::config(format!("protox compile failed: {e}")))?;
    let fds = compiler.file_descriptor_set();
    let encoded = fds.encode_to_vec();

    let mut pool = DescriptorPool::global();
    pool.decode_file_descriptor_set(encoded.as_slice())
        .map_err(|e| OchError::config(format!("descriptor pool decode failed: {e}")))?;

    Ok((pool, proto_files.len()))
}

fn collect_proto_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), OchError> {
    if !dir.exists() {
        return Ok(());
    }
    if dir.is_file() {
        if dir.extension().and_then(|s| s.to_str()) == Some("proto") {
            out.push(dir.to_path_buf());
        }
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_proto_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("proto") {
            out.push(path);
        }
    }
    Ok(())
}
