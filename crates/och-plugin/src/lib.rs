#[cfg(feature = "plugins")]
pub mod wasm_host;

#[cfg(feature = "plugins")]
pub use wasm_host::WasmPluginHost;

use std::fs;
use std::path::{Component, Path, PathBuf};

use och_core::OchError;
use och_redact::Redactor;
use serde::{Deserialize, Serialize};

pub const DEFAULT_FUEL_BUDGET: u64 = 500_000;
pub const MAX_FUEL_BUDGET: u64 = 5_000_000;
pub const MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INSTANCES: usize = 4;
pub const MAX_TABLES: usize = 4;
pub const MAX_DECODE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

pub const fn wasm_runtime_compiled() -> bool {
    cfg!(feature = "plugins")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PluginCapabilities {
    #[serde(default)]
    pub decoder: bool,
    #[serde(default)]
    pub redactor: bool,
    #[serde(default)]
    pub exporter: bool,
}

fn default_wasm_filename() -> String {
    "plugin.wasm".to_string()
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "default_wasm_filename")]
    pub wasm: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub fuel_budget: Option<u64>,
    #[serde(default)]
    pub capabilities: PluginCapabilities,
}

impl PluginManifest {
    pub fn from_toml_str(content: &str) -> Result<Self, OchError> {
        let manifest: Self = toml::from_str(content)
            .map_err(|e| OchError::config(format!("invalid plugin.toml: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), OchError> {
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(OchError::invalid_input(format!(
                "invalid plugin id '{}': only ASCII alphanumeric, '-', '_' are allowed",
                self.id
            )));
        }
        if self.name.trim().is_empty() {
            return Err(OchError::invalid_input("plugin name must not be empty"));
        }
        if self.version.trim().is_empty() {
            return Err(OchError::invalid_input("plugin version must not be empty"));
        }
        validate_relative_wasm_path(&self.wasm)?;
        Ok(())
    }

    pub fn effective_fuel(&self) -> u64 {
        self.fuel_budget
            .unwrap_or(DEFAULT_FUEL_BUDGET)
            .clamp(1, MAX_FUEL_BUDGET)
    }

    pub fn load_from_dir(plugin_dir: &Path) -> Result<(Self, PathBuf, PathBuf), OchError> {
        let manifest_path = plugin_dir.join("plugin.toml");
        let text = fs::read_to_string(&manifest_path)?;
        let manifest = Self::from_toml_str(&text)?;
        let wasm_path = plugin_dir.join(&manifest.wasm);
        Ok((manifest, manifest_path, wasm_path))
    }
}

fn validate_relative_wasm_path(raw: &str) -> Result<(), OchError> {
    if raw.trim().is_empty() {
        return Err(OchError::invalid_input("plugin wasm filename must not be empty"));
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(OchError::invalid_input(format!(
            "plugin wasm path '{raw}' must be a single filename inside the plugin directory"
        )));
    }
    let p = Path::new(raw);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(OchError::invalid_input(format!(
            "plugin wasm path '{raw}' must not traverse directories"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginFlowMeta {
    pub flow_id: u64,
    pub direction: String,
    pub host: String,
    pub path: String,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDecodeOutput {
    pub plugin_id: String,
    pub protocol_label: String,
    pub summary: String,
    pub pretty_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginInspectReport {
    pub manifest: PluginManifest,
    pub manifest_path: PathBuf,
    pub wasm_path: PathBuf,
    pub wasm_exists: bool,
    pub wasm_size_bytes: Option<u64>,
    pub runtime_enabled: bool,
    pub component_valid: Option<bool>,
    pub load_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginSandboxLimits {
    pub default_fuel: u64,
    pub max_fuel: u64,
    pub max_memory_bytes: usize,
    pub max_instances: usize,
    pub max_tables: usize,
    pub max_decode_payload_bytes: usize,
}

impl Default for PluginSandboxLimits {
    fn default() -> Self {
        Self {
            default_fuel: DEFAULT_FUEL_BUDGET,
            max_fuel: MAX_FUEL_BUDGET,
            max_memory_bytes: MAX_MEMORY_BYTES,
            max_instances: MAX_INSTANCES,
            max_tables: MAX_TABLES,
            max_decode_payload_bytes: MAX_DECODE_PAYLOAD_BYTES,
        }
    }
}

pub fn discover_plugin_manifests(plugins_root: &Path) -> Vec<(PluginManifest, PathBuf, PathBuf)> {
    let Ok(entries) = fs::read_dir(plugins_root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        if let Ok(item) = PluginManifest::load_from_dir(&dir) {
            found.push(item);
        }
    }
    found.sort_by(|a, b| a.0.id.cmp(&b.0.id));
    found
}

pub fn clamp_decode_payload(payload: &[u8]) -> &[u8] {
    let limit = payload.len().min(MAX_DECODE_PAYLOAD_BYTES);
    &payload[..limit]
}

fn is_valid_plugin_redaction(candidate: &str, raw_value: &str) -> bool {
    if !candidate.contains("[REDACTED:") || !candidate.contains(']') {
        return false;
    }
    let trimmed = raw_value.trim();
    trimmed.is_empty() || !candidate.contains(trimmed)
}

/// Runs built-in `och-redact` first and strictly prevents plugin hooks from downgrading or
/// replacing already-redacted values with plaintext.
pub fn redact_header_monotonic<F>(
    redactor: &Redactor,
    header_name: &str,
    raw_value: &str,
    mut plugin_hook: F,
) -> Result<String, OchError>
where
    F: FnMut(&str, &str) -> Result<Option<String>, OchError>,
{
    let builtin = redactor.redact_header_value(header_name, raw_value);
    if builtin != raw_value || builtin.contains("[REDACTED:") {
        return Ok(builtin);
    }

    if let Some(candidate) = plugin_hook(header_name, raw_value)?
        && is_valid_plugin_redaction(&candidate, raw_value)
    {
        return Ok(candidate);
    }
    Ok(builtin)
}

pub trait PluginRegistry: Send + Sync {
    fn list_manifests(&self) -> Vec<PluginManifest>;
    fn inspect_plugin(&self, target: &str) -> Result<PluginInspectReport, OchError>;
    fn decode_payload(
        &self,
        meta: &PluginFlowMeta,
        payload: &[u8],
    ) -> Result<Option<PluginDecodeOutput>, OchError>;
    fn redact_header_value(&self, header_name: &str, raw_value: &str) -> Result<String, OchError>;
    fn export_flows(
        &self,
        plugin_id: Option<&str>,
        format: &str,
        flows_json: &str,
    ) -> Result<Vec<u8>, OchError>;
}

/// Lightweight no-Wasm runtime used when built without `--features plugins`.
pub struct DisabledPluginRuntime {
    plugins_root: PathBuf,
    redactor: Redactor,
}

impl DisabledPluginRuntime {
    pub fn open(data_dir: &Path) -> Result<Self, OchError> {
        Ok(Self {
            plugins_root: data_dir.join("plugins"),
            redactor: Redactor::new(),
        })
    }

    pub fn plugins_root(&self) -> &Path {
        &self.plugins_root
    }

    fn resolve_target(&self, target: &str) -> Result<(PluginManifest, PathBuf, PathBuf), OchError> {
        let candidate = Path::new(target);
        if candidate.is_dir() {
            return PluginManifest::load_from_dir(candidate);
        }
        let by_id = self.plugins_root.join(target);
        if by_id.is_dir() {
            return PluginManifest::load_from_dir(&by_id);
        }
        for item in discover_plugin_manifests(&self.plugins_root) {
            if item.0.id == target {
                return Ok(item);
            }
        }
        Err(OchError::invalid_input(format!(
            "plugin '{target}' not found under {}",
            self.plugins_root.display()
        )))
    }
}

impl PluginRegistry for DisabledPluginRuntime {
    fn list_manifests(&self) -> Vec<PluginManifest> {
        discover_plugin_manifests(&self.plugins_root)
            .into_iter()
            .map(|(m, _, _)| m)
            .collect()
    }

    fn inspect_plugin(&self, target: &str) -> Result<PluginInspectReport, OchError> {
        let (manifest, manifest_path, wasm_path) = self.resolve_target(target)?;
        let wasm_meta = fs::metadata(&wasm_path).ok();
        Ok(PluginInspectReport {
            manifest,
            manifest_path,
            wasm_path,
            wasm_exists: wasm_meta.is_some(),
            wasm_size_bytes: wasm_meta.map(|m| m.len()),
            runtime_enabled: false,
            component_valid: None,
            load_error: Some(
                "WASI plugin runtime is not compiled in (rebuild with --features plugins)"
                    .to_string(),
            ),
        })
    }

    fn decode_payload(
        &self,
        _meta: &PluginFlowMeta,
        _payload: &[u8],
    ) -> Result<Option<PluginDecodeOutput>, OchError> {
        Ok(None)
    }

    fn redact_header_value(&self, header_name: &str, raw_value: &str) -> Result<String, OchError> {
        Ok(self.redactor.redact_header_value(header_name, raw_value))
    }

    fn export_flows(
        &self,
        _plugin_id: Option<&str>,
        _format: &str,
        _flows_json: &str,
    ) -> Result<Vec<u8>, OchError> {
        Err(OchError::config(
            "WASI plugin runtime is not compiled in (rebuild with --features plugins)",
        ))
    }
}

/// Host-facing facade selecting `WasmPluginHost` when `--features plugins` is enabled, or
/// [`DisabledPluginRuntime`] in lightweight default builds.
pub struct PluginService {
    inner: Box<dyn PluginRegistry>,
    plugins_root: PathBuf,
}

impl PluginService {
    pub fn open(data_dir: &Path) -> Result<Self, OchError> {
        let plugins_root = data_dir.join("plugins");
        #[cfg(feature = "plugins")]
        let inner: Box<dyn PluginRegistry> = Box::new(WasmPluginHost::open(data_dir)?);
        #[cfg(not(feature = "plugins"))]
        let inner: Box<dyn PluginRegistry> = Box::new(DisabledPluginRuntime::open(data_dir)?);
        Ok(Self {
            inner,
            plugins_root,
        })
    }

    pub fn plugins_root(&self) -> &Path {
        &self.plugins_root
    }

    pub fn runtime_compiled(&self) -> bool {
        wasm_runtime_compiled()
    }

    pub fn list_manifests(&self) -> Vec<PluginManifest> {
        self.inner.list_manifests()
    }

    pub fn inspect_plugin(&self, target: &str) -> Result<PluginInspectReport, OchError> {
        self.inner.inspect_plugin(target)
    }

    pub fn decode_payload(
        &self,
        meta: &PluginFlowMeta,
        payload: &[u8],
    ) -> Result<Option<PluginDecodeOutput>, OchError> {
        self.inner.decode_payload(meta, payload)
    }

    pub fn redact_header_value(&self, header_name: &str, raw_value: &str) -> Result<String, OchError> {
        self.inner.redact_header_value(header_name, raw_value)
    }

    pub fn export_flows(
        &self,
        plugin_id: Option<&str>,
        format: &str,
        flows_json: &str,
    ) -> Result<Vec<u8>, OchError> {
        self.inner.export_flows(plugin_id, format, flows_json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parses_and_rejects_traversal() {
        let ok = r#"
id = "corp-thrift"
name = "Corp Thrift Decoder"
version = "0.1.0"
fuel_budget = 9000000

[capabilities]
decoder = true
redactor = true
exporter = false
"#;
        let m = PluginManifest::from_toml_str(ok).expect("parse valid manifest");
        assert_eq!(m.id, "corp-thrift");
        assert_eq!(m.wasm, "plugin.wasm");
        assert!(m.enabled);
        assert_eq!(m.effective_fuel(), MAX_FUEL_BUDGET);

        let bad_wasm = r#"
id = "bad"
name = "Bad"
version = "0.1.0"
wasm = "../escape.wasm"
"#;
        assert!(PluginManifest::from_toml_str(bad_wasm).is_err());

        let bad_slash = r#"
id = "bad2"
name = "Bad"
version = "0.1.0"
wasm = "sub/plugin.wasm"
"#;
        assert!(PluginManifest::from_toml_str(bad_slash).is_err());

        let bad_id = r#"
id = "../evil"
name = "Bad"
version = "0.1.0"
"#;
        assert!(PluginManifest::from_toml_str(bad_id).is_err());
    }

    #[test]
    fn disabled_runtime_discovers_manifests_and_keeps_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let pdir = dir.path().join("plugins").join("demo");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("plugin.toml"),
            r#"
id = "demo"
name = "Demo Plugin"
version = "1.0.0"

[capabilities]
decoder = true
"#,
        )
        .unwrap();

        let rt = DisabledPluginRuntime::open(dir.path()).unwrap();
        let list = rt.list_manifests();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "demo");

        let report = rt.inspect_plugin("demo").unwrap();
        assert!(!report.runtime_enabled);
        assert!(!report.wasm_exists);

        let redacted = rt
            .redact_header_value("Authorization", "Bearer sk-proj-1234567890abcdef")
            .unwrap();
        assert!(redacted.starts_with("Bearer [REDACTED:sk-proj#"));
        assert!(rt.export_flows(None, "audit", "[]").is_err());
    }

    #[test]
    fn redaction_monotonicity_blocks_plaintext_downgrade() {
        let r = Redactor::new();

        // Already redacted token must never even invoke plugin downgrade.
        let mut called = false;
        let kept = redact_header_monotonic(
            &r,
            "authorization",
            "Bearer [REDACTED:sk-#a9f3c1]",
            |_name, _val| {
                called = true;
                Ok(Some("Bearer LEAKED".to_string()))
            },
        )
        .unwrap();
        assert!(!called);
        assert_eq!(kept, "Bearer [REDACTED:sk-#a9f3c1]");

        // Built-in secret header must block plugin override.
        let kept_auth = redact_header_monotonic(
            &r,
            "Authorization",
            "Bearer sk-proj-abcdefghijklmnop1234",
            |_name, _val| Ok(Some("Bearer LEAKED".to_string())),
        )
        .unwrap();
        assert!(kept_auth.starts_with("Bearer [REDACTED:sk-proj#"));
        assert!(!kept_auth.contains("LEAKED"));

        // Custom header can be additionally redacted if plugin emits a valid token.
        let extra = redact_header_monotonic(&r, "x-corp-token", "corp_secret_999", |_name, _val| {
            Ok(Some("[REDACTED:custom-plugin#01]".to_string()))
        })
        .unwrap();
        assert_eq!(extra, "[REDACTED:custom-plugin#01]");

        // Custom header plugin output lacking [REDACTED:...] or leaking raw secret is rejected.
        let rejected = redact_header_monotonic(&r, "x-corp-token", "corp_secret_999", |_name, _val| {
            Ok(Some("plain-corp_secret_999".to_string()))
        })
        .unwrap();
        assert_eq!(rejected, "corp_secret_999");
    }
}
