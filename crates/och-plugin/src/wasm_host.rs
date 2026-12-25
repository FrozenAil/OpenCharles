#![cfg(feature = "plugins")]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use och_core::OchError;
use och_redact::Redactor;
use parking_lot::RwLock;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::{
    MAX_INSTANCES, MAX_MEMORY_BYTES, MAX_TABLES, PluginDecodeOutput, PluginFlowMeta,
    PluginInspectReport, PluginManifest, PluginRegistry, clamp_decode_payload,
    discover_plugin_manifests, redact_header_monotonic,
};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/plugin.wit",
        world: "och-plugin",
    });
}

use bindings::OchPlugin;
use bindings::opencharles::plugin::types::FlowMeta as WitFlowMeta;

struct PluginStoreState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
}

impl WasiView for PluginStoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

struct LoadedPlugin {
    manifest: PluginManifest,
    component: Component,
}

/// Capability-restricted WASI Preview 2 plugin host backed by `wasmtime 51`.
pub struct WasmPluginHost {
    plugins_root: PathBuf,
    engine: Engine,
    linker: Linker<PluginStoreState>,
    redactor: Redactor,
    plugins: RwLock<HashMap<String, LoadedPlugin>>,
}

impl WasmPluginHost {
    pub fn open(data_dir: &Path) -> Result<Self, OchError> {
        let host = Self::new_empty(data_dir.join("plugins"))?;
        host.reload_from_disk();
        Ok(host)
    }

    pub fn new_empty(plugins_root: PathBuf) -> Result<Self, OchError> {
        let mut cfg = Config::new();
        cfg.wasm_component_model(true);
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg)
            .map_err(|e| OchError::config(format!("failed to initialize wasmtime engine: {e}")))?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
            .map_err(|e| OchError::config(format!("failed to bind WASI-P2 linker: {e}")))?;
        Ok(Self {
            plugins_root,
            engine,
            linker,
            redactor: Redactor::new(),
            plugins: RwLock::new(HashMap::new()),
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn plugins_root(&self) -> &Path {
        &self.plugins_root
    }

    pub fn reload_from_disk(&self) {
        let discovered = discover_plugin_manifests(&self.plugins_root);
        let mut loaded = HashMap::new();
        for (manifest, _, wasm_path) in discovered {
            if !manifest.enabled || !wasm_path.is_file() {
                continue;
            }
            if let Ok(bytes) = fs::read(&wasm_path)
                && let Ok(component) = Component::new(&self.engine, bytes)
            {
                loaded.insert(manifest.id.clone(), LoadedPlugin { manifest, component });
            }
        }
        *self.plugins.write() = loaded;
    }

    pub fn register_component_bytes(
        &self,
        manifest: PluginManifest,
        wasm_bytes: &[u8],
    ) -> Result<(), OchError> {
        manifest.validate()?;
        let component = Component::new(&self.engine, wasm_bytes)
            .map_err(|e| OchError::invalid_input(format!("invalid WASI component: {e}")))?;
        self.plugins
            .write()
            .insert(manifest.id.clone(), LoadedPlugin { manifest, component });
        Ok(())
    }

    pub fn validate_component_file(&self, wasm_path: &Path) -> Result<(), OchError> {
        let bytes = fs::read(wasm_path)?;
        let _ = Component::new(&self.engine, bytes)
            .map_err(|e| OchError::invalid_input(format!("invalid WASI component: {e}")))?;
        Ok(())
    }

    /// Instantiates an arbitrary WASI-P2 component inside a zero-capability `WasiCtx` with
    /// default fuel and memory caps. Used for sandbox verification and CLI inspection.
    pub fn build_sandboxed_store(&self, fuel_budget: u64) -> Result<Store<impl WasiView>, OchError> {
        self.make_store(fuel_budget)
    }

    fn make_store(&self, fuel_budget: u64) -> Result<Store<PluginStoreState>, OchError> {
        let state = PluginStoreState {
            // Strictly empty WasiCtx: no network, no DNS, no preopened dirs, no env, no stdio.
            wasi: WasiCtxBuilder::new().build(),
            table: ResourceTable::new(),
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_MEMORY_BYTES)
                .instances(MAX_INSTANCES)
                .tables(MAX_TABLES)
                .build(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(fuel_budget)
            .map_err(|e| OchError::config(format!("failed to set plugin fuel budget: {e}")))?;
        Ok(store)
    }

    fn instantiate_plugin(
        &self,
        component: &Component,
        fuel_budget: u64,
    ) -> Result<(Store<PluginStoreState>, OchPlugin), OchError> {
        let mut store = self.make_store(fuel_budget)?;
        let instance = OchPlugin::instantiate(&mut store, component, &self.linker)
            .map_err(|e| OchError::protocol(format!("failed to instantiate plugin: {e}")))?;
        Ok((store, instance))
    }

    fn sorted_loaded_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.plugins.read().keys().cloned().collect();
        ids.sort();
        ids
    }

    fn resolve_manifest(&self, target: &str) -> Result<(PluginManifest, PathBuf, PathBuf), OchError> {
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

impl PluginRegistry for WasmPluginHost {
    fn list_manifests(&self) -> Vec<PluginManifest> {
        let mut out: Vec<PluginManifest> = discover_plugin_manifests(&self.plugins_root)
            .into_iter()
            .map(|(m, _, _)| m)
            .collect();
        for (id, loaded) in self.plugins.read().iter() {
            if !out.iter().any(|m| &m.id == id) {
                out.push(loaded.manifest.clone());
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    fn inspect_plugin(&self, target: &str) -> Result<PluginInspectReport, OchError> {
        let (manifest, manifest_path, wasm_path) = self.resolve_manifest(target)?;
        let wasm_meta = fs::metadata(&wasm_path).ok();
        let (component_valid, load_error) = if wasm_meta.is_some() {
            match self.validate_component_file(&wasm_path) {
                Ok(()) => (Some(true), None),
                Err(err) => (Some(false), Some(err.to_string())),
            }
        } else {
            (None, Some(format!("missing wasm file: {}", wasm_path.display())))
        };
        Ok(PluginInspectReport {
            manifest,
            manifest_path,
            wasm_path,
            wasm_exists: wasm_meta.is_some(),
            wasm_size_bytes: wasm_meta.map(|m| m.len()),
            runtime_enabled: true,
            component_valid,
            load_error,
        })
    }

    fn decode_payload(
        &self,
        meta: &PluginFlowMeta,
        payload: &[u8],
    ) -> Result<Option<PluginDecodeOutput>, OchError> {
        let clamped = clamp_decode_payload(payload);
        let wit_meta = WitFlowMeta {
            flow_id: meta.flow_id,
            direction: meta.direction.clone(),
            host: meta.host.clone(),
            path: meta.path.clone(),
            content_type: meta.content_type.clone(),
        };
        for id in self.sorted_loaded_ids() {
            let Some((manifest, component)) = self
                .plugins
                .read()
                .get(&id)
                .map(|p| (p.manifest.clone(), p.component.clone()))
            else {
                continue;
            };
            if !manifest.enabled || !manifest.capabilities.decoder {
                continue;
            }
            let (mut store, instance) =
                self.instantiate_plugin(&component, manifest.effective_fuel())?;
            let decoded = instance
                .opencharles_plugin_decoder()
                .call_decode_payload(&mut store, &wit_meta, clamped)
                .map_err(|e| OchError::protocol(format!("plugin '{id}' decoder trapped: {e}")))?
                .map_err(|reason| {
                    OchError::protocol(format!("plugin '{id}' decoder error: {reason}"))
                })?;
            if let Some(out) = decoded {
                return Ok(Some(PluginDecodeOutput {
                    plugin_id: id,
                    protocol_label: out.protocol_label,
                    summary: out.summary,
                    pretty_json: out.pretty_json,
                }));
            }
        }
        Ok(None)
    }

    fn redact_header_value(&self, header_name: &str, raw_value: &str) -> Result<String, OchError> {
        let ids = self.sorted_loaded_ids();
        let loaded: Vec<(PluginManifest, Component)> = {
            let guard = self.plugins.read();
            ids.into_iter()
                .filter_map(|id| {
                    guard
                        .get(&id)
                        .filter(|p| p.manifest.enabled && p.manifest.capabilities.redactor)
                        .map(|p| (p.manifest.clone(), p.component.clone()))
                })
                .collect()
        };

        let mut current = redact_header_monotonic(&self.redactor, header_name, raw_value, |_, _| {
            Ok(None)
        })?;
        for (manifest, component) in loaded {
            if current.contains("[REDACTED:") {
                break;
            }
            let next = redact_header_monotonic(
                &self.redactor,
                header_name,
                &current,
                |name, val| {
                    let (mut store, instance) =
                        self.instantiate_plugin(&component, manifest.effective_fuel())?;
                    instance
                        .opencharles_plugin_redactor()
                        .call_redact_value(&mut store, name, val)
                        .map_err(|e| {
                            OchError::protocol(format!(
                                "plugin '{}' redactor trapped: {e}",
                                manifest.id
                            ))
                        })
                },
            )?;
            current = next;
        }
        Ok(current)
    }

    fn export_flows(
        &self,
        plugin_id: Option<&str>,
        format: &str,
        flows_json: &str,
    ) -> Result<Vec<u8>, OchError> {
        let target_id = if let Some(id) = plugin_id {
            id.to_string()
        } else {
            let guard = self.plugins.read();
            let mut ids: Vec<String> = guard
                .iter()
                .filter(|(_, p)| p.manifest.enabled && p.manifest.capabilities.exporter)
                .map(|(k, _)| k.clone())
                .collect();
            ids.sort();
            ids.into_iter()
                .next()
                .ok_or_else(|| OchError::invalid_input("no enabled exporter plugin found"))?
        };
        let (manifest, component) = self
            .plugins
            .read()
            .get(&target_id)
            .map(|p| (p.manifest.clone(), p.component.clone()))
            .ok_or_else(|| OchError::invalid_input(format!("plugin '{target_id}' is not loaded")))?;
        if !manifest.enabled || !manifest.capabilities.exporter {
            return Err(OchError::invalid_input(format!(
                "plugin '{target_id}' does not enable exporter capability"
            )));
        }
        let (mut store, instance) =
            self.instantiate_plugin(&component, manifest.effective_fuel())?;
        instance
            .opencharles_plugin_exporter()
            .call_export_flows(&mut store, format, flows_json)
            .map_err(|e| OchError::protocol(format!("plugin '{target_id}' exporter trapped: {e}")))?
            .map_err(|reason| {
                OchError::protocol(format!("plugin '{target_id}' exporter error: {reason}"))
            })
    }
}
