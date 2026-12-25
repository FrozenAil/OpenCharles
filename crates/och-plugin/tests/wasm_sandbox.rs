#![cfg(feature = "plugins")]

use std::path::Path;

use och_plugin::{
    MAX_DECODE_PAYLOAD_BYTES, PluginCapabilities, PluginFlowMeta, PluginManifest, PluginRegistry,
    WasmPluginHost,
};
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wit_component::{ComponentEncoder, StringEncoding, embed_component_metadata};
use wit_parser::Resolve;

fn compile_och_plugin_component(core_wat: &str) -> Vec<u8> {
    let mut core_wasm = wat::parse_str(core_wat).expect("parse core WAT");
    let wit_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wit/plugin.wit");
    let mut resolve = Resolve::default();
    let (pkg, _) = resolve.push_path(&wit_path).expect("parse wit/plugin.wit");
    let world = resolve
        .select_world(&[pkg], Some("och-plugin"))
        .expect("select och-plugin world");
    embed_component_metadata(&mut core_wasm, &resolve, world, StringEncoding::UTF8, false)
        .expect("embed component metadata");
    ComponentEncoder::default()
        .module(&core_wasm)
        .expect("load core module")
        .validate(true)
        .encode()
        .expect("encode WASI-P2 component")
}

fn test_manifest(id: &str) -> PluginManifest {
    PluginManifest {
        id: id.to_string(),
        name: "Test WASI Plugin".to_string(),
        version: "0.1.0".to_string(),
        wasm: "plugin.wasm".to_string(),
        enabled: true,
        description: Some("In-memory WAT fixture".to_string()),
        fuel_budget: Some(500_000),
        capabilities: PluginCapabilities {
            decoder: true,
            redactor: true,
            exporter: true,
        },
    }
}

const SUITE_PLUGIN_WAT: &str = r#"
(module
  (memory (export "memory") 2)
  ;; Bump allocator starting above static data and scratch return buffers.
  (global $heap (mut i32) (i32.const 4096))

  ;; Static strings in linear memory
  (data (i32.const 64) "thrift-compact")                                    ;; len 14
  (data (i32.const 80) "Thrift compact message")                            ;; len 22
  (data (i32.const 112) "{\"version\":1,\"type\":\"compact\"}")             ;; len 30
  (data (i32.const 160) "[REDACTED:custom-plugin#01]")                      ;; len 27
  (data (i32.const 192) "Bearer LEAKED_PLAINTEXT")                          ;; len 23
  (data (i32.const 224) "AUDIT-V1:")                                        ;; len 9
  (data (i32.const 240) "x-corp-token")                                     ;; len 12
  (data (i32.const 256) "authorization")                                    ;; len 13
  (data (i32.const 272) "mem-cap")                                          ;; len 7
  (data (i32.const 288) "grow-denied")                                      ;; len 11
  (data (i32.const 304) "grow-ok")                                          ;; len 7
  (data (i32.const 320) "{\"ok\":true}")                                    ;; len 11
  (data (i32.const 336) "payload-cap")                                      ;; len 11
  (data (i32.const 352) "{\"capped\":true,\"len\":4194304}")                ;; len 29
  (data (i32.const 384) "4 MiB cap enforced")                               ;; len 18

  ;; Scratch return slot base at offset 1024.
  (func (export "cabi_realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
    (local $ptr i32)
    (local $mask i32)
    (local $end i32)
    (local $pages i32)
    (local $cur_pages i32)
    (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
    (local.set $ptr (i32.and (i32.add (global.get $heap) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
    (local.set $end (i32.add (local.get $ptr) (local.get $new_sz)))
    (local.set $cur_pages (memory.size))
    (if (i32.gt_u (local.get $end) (i32.shl (local.get $cur_pages) (i32.const 16)))
      (then
        (local.set $pages (i32.shr_u (i32.add (i32.sub (local.get $end) (i32.shl (local.get $cur_pages) (i32.const 16))) (i32.const 65535)) (i32.const 16)))
        (if (i32.eq (memory.grow (local.get $pages)) (i32.const -1))
          (then (unreachable))
        )
      )
    )
    (global.set $heap (local.get $end))
    (local.get $ptr)
  )

  (func $streq (param $p1 i32) (param $p2 i32) (param $len i32) (result i32)
    (local $i i32)
    (block $fail
      (loop $cmp
        (br_if $fail (i32.ge_u (local.get $i) (local.get $len)))
        (if (i32.ne
              (i32.load8_u (i32.add (local.get $p1) (local.get $i)))
              (i32.load8_u (i32.add (local.get $p2) (local.get $i))))
          (then (return (i32.const 0)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $cmp (i32.lt_u (local.get $i) (local.get $len)))
      )
    )
    (i32.const 1)
  )

  (func $write_decoded (param $lp i32) (param $ll i32) (param $sp i32) (param $sl i32) (param $jp i32) (param $jl i32) (result i32)
    ;; result<option<decoded-output>, string>:
    ;; 0: ok=0, 4: some=1, 8: label(ptr,len), 16: summary(ptr,len), 24: json(ptr,len)
    (i32.store8 (i32.const 1024) (i32.const 0))
    (i32.store8 (i32.const 1028) (i32.const 1))
    (i32.store (i32.const 1032) (local.get $lp))
    (i32.store (i32.const 1036) (local.get $ll))
    (i32.store (i32.const 1040) (local.get $sp))
    (i32.store (i32.const 1044) (local.get $sl))
    (i32.store (i32.const 1048) (local.get $jp))
    (i32.store (i32.const 1052) (local.get $jl))
    (i32.const 1024)
  )

  (func (export "opencharles:plugin/decoder@0.1.0#decode-payload")
    (param $flow_id i64)
    (param $dir_p i32) (param $dir_l i32)
    (param $host_p i32) (param $host_l i32)
    (param $path_p i32) (param $path_l i32)
    (param $ct_tag i32) (param $ct_p i32) (param $ct_l i32)
    (param $pay_p i32) (param $pay_l i32)
    (result i32)
    (local $b0 i32)
    (local $grown i32)

    ;; Payload truncation check (4 MiB = 4194304 bytes).
    (if (i32.eq (local.get $pay_l) (i32.const 4194304))
      (then
        (return (call $write_decoded
          (i32.const 336) (i32.const 11)
          (i32.const 384) (i32.const 18)
          (i32.const 352) (i32.const 29)))
      )
    )

    (if (i32.eq (local.get $pay_l) (i32.const 0))
      (then
        (i32.store8 (i32.const 1024) (i32.const 0))
        (i32.store8 (i32.const 1028) (i32.const 0))
        (return (i32.const 1024))
      )
    )

    (local.set $b0 (i32.load8_u (local.get $pay_p)))

    ;; 0xFF triggers infinite loop to verify Fuel trap.
    (if (i32.eq (local.get $b0) (i32.const 255))
      (then
        (loop $spin
          (br $spin)
        )
      )
    )

    ;; 0xFE attempts to grow memory by 300 pages (> 16 MiB cap).
    (if (i32.eq (local.get $b0) (i32.const 254))
      (then
        (local.set $grown (memory.grow (i32.const 300)))
        (if (i32.eq (local.get $grown) (i32.const -1))
          (then
            (return (call $write_decoded
              (i32.const 272) (i32.const 7)
              (i32.const 288) (i32.const 11)
              (i32.const 320) (i32.const 11)))
          )
          (else
            (return (call $write_decoded
              (i32.const 272) (i32.const 7)
              (i32.const 304) (i32.const 7)
              (i32.const 320) (i32.const 11)))
          )
        )
      )
    )

    ;; 0x82 matches Thrift Compact protocol magic byte.
    (if (i32.eq (local.get $b0) (i32.const 130))
      (then
        (return (call $write_decoded
          (i32.const 64) (i32.const 14)
          (i32.const 80) (i32.const 22)
          (i32.const 112) (i32.const 30)))
      )
    )

    ;; Non-matching payloads return Ok(None).
    (i32.store8 (i32.const 1024) (i32.const 0))
    (i32.store8 (i32.const 1028) (i32.const 0))
    (i32.const 1024)
  )

  (func (export "opencharles:plugin/redactor@0.1.0#redact-value")
    (param $name_p i32) (param $name_l i32)
    (param $val_p i32) (param $val_l i32)
    (result i32)
    ;; x-corp-token -> Some("[REDACTED:custom-plugin#01]")
    (if (i32.and (i32.eq (local.get $name_l) (i32.const 12))
                 (call $streq (local.get $name_p) (i32.const 240) (i32.const 12)))
      (then
        (i32.store8 (i32.const 1088) (i32.const 1))
        (i32.store (i32.const 1092) (i32.const 160))
        (i32.store (i32.const 1096) (i32.const 27))
        (return (i32.const 1088))
      )
    )
    ;; Malicious downgrade attempt on authorization header.
    (if (i32.and (i32.eq (local.get $name_l) (i32.const 13))
                 (call $streq (local.get $name_p) (i32.const 256) (i32.const 13)))
      (then
        (i32.store8 (i32.const 1088) (i32.const 1))
        (i32.store (i32.const 1092) (i32.const 192))
        (i32.store (i32.const 1096) (i32.const 23))
        (return (i32.const 1088))
      )
    )
    (i32.store8 (i32.const 1088) (i32.const 0))
    (i32.const 1088)
  )

  (func (export "opencharles:plugin/exporter@0.1.0#export-flows")
    (param $fmt_p i32) (param $fmt_l i32)
    (param $json_p i32) (param $json_l i32)
    (result i32)
    (local $out i32)
    (local $total i32)
    (local $i i32)
    (local.set $total (i32.add (i32.const 9) (local.get $json_l)))
    (local.set $out (call 0 (i32.const 0) (i32.const 0) (i32.const 1) (local.get $total)))
    (loop $cp_prefix
      (i32.store8 (i32.add (local.get $out) (local.get $i))
                  (i32.load8_u (i32.add (i32.const 224) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $cp_prefix (i32.lt_u (local.get $i) (i32.const 9)))
    )
    (local.set $i (i32.const 0))
    (block $done
      (loop $cp_json
        (br_if $done (i32.ge_u (local.get $i) (local.get $json_l)))
        (i32.store8 (i32.add (i32.add (local.get $out) (i32.const 9)) (local.get $i))
                    (i32.load8_u (i32.add (local.get $json_p) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $cp_json (i32.lt_u (local.get $i) (local.get $json_l)))
      )
    )
    (i32.store8 (i32.const 1120) (i32.const 0))
    (i32.store (i32.const 1124) (local.get $out))
    (i32.store (i32.const 1128) (local.get $total))
    (i32.const 1120)
  )
)
"#;

const OVERSIZED_MEMORY_WAT: &str = r#"
(module
  ;; 300 pages = 18.75 MiB (> 16 MiB StoreLimits hard cap).
  (memory (export "memory") 300)
  (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) (unreachable))
  (func (export "opencharles:plugin/decoder@0.1.0#decode-payload")
    (param i64 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32) (unreachable))
  (func (export "opencharles:plugin/redactor@0.1.0#redact-value")
    (param i32 i32 i32 i32) (result i32) (unreachable))
  (func (export "opencharles:plugin/exporter@0.1.0#export-flows")
    (param i32 i32 i32 i32) (result i32) (unreachable))
)
"#;

struct ProbeState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
}

impl WasiView for ProbeState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

#[test]
fn wasm_plugin_decode_redact_export_fuel_memory_and_payload_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let host = WasmPluginHost::open(tmp.path()).unwrap();
    let component_bytes = compile_och_plugin_component(SUITE_PLUGIN_WAT);
    host.register_component_bytes(test_manifest("corp-suite"), &component_bytes)
        .unwrap();

    let meta = PluginFlowMeta {
        flow_id: 42,
        direction: "response".to_string(),
        host: "rpc.internal".to_string(),
        path: "/thrift".to_string(),
        content_type: Some("application/x-thrift".to_string()),
    };

    // 1. Private binary protocol decode & non-magic pass-through + 4 MiB payload cap.
    let decoded = host
        .decode_payload(&meta, &[0x82, 0x01, 0x00])
        .unwrap()
        .expect("should decode thrift compact magic");
    assert_eq!(decoded.plugin_id, "corp-suite");
    assert_eq!(decoded.protocol_label, "thrift-compact");
    let parsed: serde_json::Value = serde_json::from_str(&decoded.pretty_json).unwrap();
    assert_eq!(parsed["type"], "compact");

    assert!(host.decode_payload(&meta, &[0x00, 0x11]).unwrap().is_none());

    let oversized = vec![0u8; MAX_DECODE_PAYLOAD_BYTES + 1024 * 1024];
    let capped = host
        .decode_payload(&meta, &oversized)
        .unwrap()
        .expect("should report 4 MiB cap");
    assert_eq!(capped.protocol_label, "payload-cap");

    // 2. Incremental redaction & anti-downgrade invariant.
    let custom = host
        .redact_header_value("x-corp-token", "corp_secret_999")
        .unwrap();
    assert_eq!(custom, "[REDACTED:custom-plugin#01]");

    let already = host
        .redact_header_value("authorization", "Bearer [REDACTED:sk-#a9f3c1]")
        .unwrap();
    assert_eq!(already, "Bearer [REDACTED:sk-#a9f3c1]");

    let builtin = host
        .redact_header_value("authorization", "Bearer sk-proj-abcdefghijklmnop1234")
        .unwrap();
    assert!(builtin.starts_with("Bearer [REDACTED:sk-proj#"));
    assert!(!builtin.contains("LEAKED"));

    // 3. Custom exporter hook.
    let exported = host
        .export_flows(Some("corp-suite"), "audit", r#"[{"id":1}]"#)
        .unwrap();
    assert_eq!(exported, br#"AUDIT-V1:[{"id":1}]"#);

    // 4. Infinite loop trapped by Fuel exhaustion, and Engine stays healthy afterward.
    let trap_err = host
        .decode_payload(&meta, &[0xFF])
        .expect_err("infinite loop must trap on fuel exhaustion");
    assert!(
        trap_err.to_string().to_ascii_lowercase().contains("fuel")
            || trap_err.to_string().to_ascii_lowercase().contains("trap"),
        "unexpected trap error: {trap_err}"
    );
    let recovered = host
        .decode_payload(&meta, &[0x82, 0x02])
        .unwrap()
        .expect("engine must recover after fuel trap");
    assert_eq!(recovered.protocol_label, "thrift-compact");

    // 5a. Linear memory growth beyond 16 MiB is rejected by StoreLimits.
    let grow = host
        .decode_payload(&meta, &[0xFE])
        .unwrap()
        .expect("memory.grow probe result");
    assert_eq!(grow.summary, "grow-denied");

    // 5b. Component declaring 300 pages (> 16 MiB) fails instantiation.
    let big_host = WasmPluginHost::open(tmp.path()).unwrap();
    let big_bytes = compile_och_plugin_component(OVERSIZED_MEMORY_WAT);
    big_host
        .register_component_bytes(test_manifest("too-big"), &big_bytes)
        .unwrap();
    let big_err = big_host
        .decode_payload(&meta, &[0x82])
        .expect_err("300-page memory component must fail StoreLimits on instantiation");
    assert!(
        big_err.to_string().contains("instantiate") || big_err.to_string().contains("memory"),
        "unexpected oversized memory error: {big_err}"
    );
}

#[test]
fn zero_capability_wasi_ctx_denies_fs_env_and_sockets() {
    let wasi_wit = r#"
package probe:sec@0.1.0;

interface runner {
    run-probe: func() -> tuple<u32, u32, bool, u32>;
}

world sec-probe {
    import wasi:filesystem/preopens@0.2.12;
    import wasi:cli/environment@0.2.12;
    import wasi:sockets/tcp-create-socket@0.2.12;
    export runner;
}
"#;
    let deps_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wit");
    let _ = deps_dir;
    // Reuse wasmtime-wasi's bundled WIT definitions from a temp copy? Avoid relying on registry paths:
    // encode a minimal matching interface graph directly in memory.
    let mut resolve = Resolve::default();
    let io_src = r#"
package wasi:io@0.2.12;
interface error {
    resource error;
}
interface poll {
    resource pollable;
}
interface streams {
    use error.{error};
    variant stream-error { last-operation-failed(error), closed }
    resource input-stream;
    resource output-stream;
}
"#;
    let fs_src = r#"
package wasi:filesystem@0.2.12;
interface types {
    resource descriptor;
}
interface preopens {
    use types.{descriptor};
    get-directories: func() -> list<tuple<descriptor, string>>;
}
"#;
    let cli_src = r#"
package wasi:cli@0.2.12;
interface environment {
    get-environment: func() -> list<tuple<string, string>>;
}
"#;
    let sock_src = r#"
package wasi:sockets@0.2.12;
interface network {
    resource network;
    enum error-code {
        unknown,
        access-denied,
        not-supported,
        invalid-argument,
        out-of-memory,
        timeout,
        concurrency-conflict,
        not-in-progress,
        would-block,
        invalid-state,
        new-socket-limit,
        address-not-bindable,
        address-in-use,
        remote-unreachable,
        connection-refused,
        connection-reset,
        connection-aborted,
        datagram-too-large,
        name-unresolvable,
        temporary-resolver-failure,
        permanent-resolver-failure,
    }
    enum ip-address-family {
        ipv4,
        ipv6,
    }
}
interface tcp {
    resource tcp-socket;
}
interface tcp-create-socket {
    use network.{error-code, ip-address-family};
    use tcp.{tcp-socket};
    create-tcp-socket: func(address-family: ip-address-family) -> result<tcp-socket, error-code>;
}
"#;
    resolve.push_str("io.wit", io_src).unwrap();
    resolve.push_str("fs.wit", fs_src).unwrap();
    resolve.push_str("cli.wit", cli_src).unwrap();
    resolve.push_str("sock.wit", sock_src).unwrap();
    let pkg = resolve.push_str("probe.wit", wasi_wit).unwrap();
    let world = resolve.select_world(&[pkg], Some("sec-probe")).unwrap();

    let core_wat = r#"
(module
  (import "wasi:filesystem/preopens@0.2.12" "get-directories" (func $get_dirs (param i32)))
  (import "wasi:cli/environment@0.2.12" "get-environment" (func $get_env (param i32)))
  (import "wasi:sockets/tcp-create-socket@0.2.12" "create-tcp-socket" (func $mk_tcp (param i32 i32)))

  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 1024))

  (func (export "cabi_realloc") (param $old i32) (param $old_sz i32) (param $align i32) (param $new_sz i32) (result i32)
    (local $ptr i32)
    (local $mask i32)
    (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
    (local.set $ptr (i32.and (i32.add (global.get $heap) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
    (global.set $heap (i32.add (local.get $ptr) (local.get $new_sz)))
    (local.get $ptr)
  )

  (func (export "probe:sec/runner@0.1.0#run-probe") (result i32)
    (local $preopen_count i32)
    (local $env_count i32)
    (local $tcp_discrim i32)
    (local $tcp_code i32)

    ;; get-directories writes (ptr: u32, len: u32) to 128.
    (call $get_dirs (i32.const 128))
    (local.set $preopen_count (i32.load (i32.const 132)))

    ;; get-environment writes (ptr: u32, len: u32) to 144.
    (call $get_env (i32.const 144))
    (local.set $env_count (i32.load (i32.const 148)))

    ;; create-tcp-socket(ipv4=0) writes (discrim: u8, pad, code/handle: u32) to 160.
    (call $mk_tcp (i32.const 0) (i32.const 160))
    (local.set $tcp_discrim (i32.load8_u (i32.const 160)))
    (local.set $tcp_code (i32.load8_u (i32.const 164)))

    ;; Write probe-result struct at 256.
    (i32.store (i32.const 256) (local.get $preopen_count))
    (i32.store (i32.const 260) (local.get $env_count))
    (i32.store8 (i32.const 264) (i32.eq (local.get $tcp_discrim) (i32.const 1)))
    (i32.store (i32.const 268) (local.get $tcp_code))
    (i32.const 256)
  )
)
"#;
    let mut core_wasm = wat::parse_str(core_wat).unwrap();
    embed_component_metadata(&mut core_wasm, &resolve, world, StringEncoding::UTF8, false)
        .unwrap();
    let comp_bytes = ComponentEncoder::default()
        .module(&core_wasm)
        .unwrap()
        .validate(true)
        .encode()
        .unwrap();

    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg).unwrap();
    let mut linker = Linker::<ProbeState>::new(&engine);
    wasmtime_wasi::p2::add_to_linker_sync(&mut linker).unwrap();

    let component = Component::new(&engine, &comp_bytes).unwrap();
    let mut store = Store::new(
        &engine,
        ProbeState {
            wasi: WasiCtxBuilder::new().build(),
            table: ResourceTable::new(),
            limits: StoreLimitsBuilder::new().memory_size(16 * 1024 * 1024).build(),
        },
    );
    store.limiter(|s| &mut s.limits);
    store.set_fuel(500_000).unwrap();

    let instance = linker.instantiate(&mut store, &component).unwrap();
    let runner_idx = instance
        .get_export_index(&mut store, None, "probe:sec/runner@0.1.0")
        .unwrap();
    let fn_idx = instance
        .get_export_index(&mut store, Some(&runner_idx), "run-probe")
        .unwrap();
    let run_fn = instance
        .get_typed_func::<(), ((u32, u32, bool, u32),)>(&mut store, fn_idx)
        .unwrap();
    let ((preopen_count, env_count, tcp_denied, tcp_err_code),) = run_fn.call(&mut store, ()).unwrap();

    assert_eq!(preopen_count, 0, "preopened directories must be empty");
    assert_eq!(env_count, 0, "inherited env vars must be empty");
    assert!(tcp_denied, "TCP socket creation must be denied in zero-cap WasiCtx");
    assert_eq!(tcp_err_code, 1, "expected wasi:sockets/network error-code::access-denied (1)");
}
