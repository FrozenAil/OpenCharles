use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use md5::{Digest as _, Md5};
use och_core::now_epoch_ms;
use rquickjs::prelude::Func;
use rquickjs::{Ctx, Object, Result as JsResult};
use sha2::Sha256;

use crate::logs::ScriptLogStore;

/// Shared context mutated before each rule invocation on a worker thread.
pub struct ActiveScriptMeta {
    pub rule_id: parking_lot::Mutex<String>,
    pub flow_id: AtomicU64,
}

impl Default for ActiveScriptMeta {
    fn default() -> Self {
        Self {
            rule_id: parking_lot::Mutex::new(String::new()),
            flow_id: AtomicU64::new(0),
        }
    }
}

/// Complete TypeScript ambient declarations exposed to Phase 2B's CodeMirror script editor.
pub const OCH_SCRIPT_DTS: &str = r#"
interface ScriptRequestCtx {
  readonly flowId: number;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  query: string;
  headers: Record<string, string>;
  rawHeaders: Array<[string, string]>;
  bodyText?: string;
  json(): unknown;
}

interface ScriptResponseCtx {
  readonly flowId: number;
  readonly method: string;
  readonly scheme: string;
  readonly host: string;
  readonly port: number;
  readonly path: string;
  readonly query: string;
  status: number;
  headers: Record<string, string>;
  rawHeaders: Array<[string, string]>;
  bodyText?: string;
  json(): unknown;
}

type ScriptActionResult =
  | { action: "continue" }
  | { action: "abort" }
  | { action: "respond"; status?: number; headers?: Record<string, string>; body?: string };

declare const console: {
  log(...args: unknown[]): void;
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
};

declare const och: {
  nowMs(): number;
  crypto: {
    sha256Hex(input: string): string;
    hmacSha256Hex(key: string, input: string): string;
    md5Hex(input: string): string;
    randomUUID(): string;
  };
};

declare function atob(input: string): string;
declare function btoa(input: string): string;
"#;

const JS_WEB_SHIMS: &str = r#"
(function(global) {
  function encodeUtf8(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var c2 = str.charCodeAt(++i);
        var cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }
  function decodeUtf8(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var c = bytes[i];
      if (c < 0x80) out += String.fromCharCode(c);
      else if ((c & 0xe0) === 0xc0) out += String.fromCharCode(((c & 0x1f) << 6) | (bytes[++i] & 0x3f));
      else if ((c & 0xf0) === 0xe0) out += String.fromCharCode(((c & 0x0f) << 12) | ((bytes[++i] & 0x3f) << 6) | (bytes[++i] & 0x3f));
      else {
        var cp = ((c & 0x07) << 18) | ((bytes[++i] & 0x3f) << 12) | ((bytes[++i] & 0x3f) << 6) | (bytes[++i] & 0x3f);
        cp -= 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      }
    }
    return out;
  }
  function TextEncoder() {}
  TextEncoder.prototype.encode = function(s) { return encodeUtf8(String(s || "")); };
  function TextDecoder() {}
  TextDecoder.prototype.decode = function(b) { return decodeUtf8(b instanceof Uint8Array ? b : new Uint8Array(b)); };

  function URLSearchParams(init) {
    this._pairs = [];
    if (typeof init === "string") {
      var q = init.charAt(0) === "?" ? init.slice(1) : init;
      if (q) {
        var parts = q.split("&");
        for (var i = 0; i < parts.length; i++) {
          var eq = parts[i].indexOf("=");
          var k = eq >= 0 ? parts[i].slice(0, eq) : parts[i];
          var v = eq >= 0 ? parts[i].slice(eq + 1) : "";
          this._pairs.push([decodeURIComponent(k.replace(/\+/g, " ")), decodeURIComponent(v.replace(/\+/g, " "))]);
        }
      }
    } else if (init && typeof init === "object") {
      var keys = Object.keys(init);
      for (var j = 0; j < keys.length; j++) this._pairs.push([keys[j], String(init[keys[j]])]);
    }
  }
  URLSearchParams.prototype.get = function(k) {
    for (var i = 0; i < this._pairs.length; i++) if (this._pairs[i][0] === k) return this._pairs[i][1];
    return null;
  };
  URLSearchParams.prototype.set = function(k, v) {
    for (var i = 0; i < this._pairs.length; i++) {
      if (this._pairs[i][0] === k) { this._pairs[i][1] = String(v); return; }
    }
    this._pairs.push([k, String(v)]);
  };
  URLSearchParams.prototype.delete = function(k) {
    this._pairs = this._pairs.filter(function(p) { return p[0] !== k; });
  };
  URLSearchParams.prototype.toString = function() {
    return this._pairs.map(function(p) { return encodeURIComponent(p[0]) + "=" + encodeURIComponent(p[1]); }).join("&");
  };

  function URL(raw) {
    var m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/.exec(String(raw));
    if (!m) throw new TypeError("Invalid URL: " + raw);
    this.protocol = m[1].toLowerCase() + ":";
    this.host = m[2];
    var hp = this.host.split(":");
    this.hostname = hp[0];
    this.port = hp[1] || "";
    this.pathname = m[3] || "/";
    this.search = m[4] || "";
    this.hash = m[5] || "";
    this.searchParams = new URLSearchParams(this.search);
    this.href = String(raw);
  }

  function makeLogger(level) {
    return function() {
      var parts = [];
      for (var i = 0; i < arguments.length; i++) {
        var a = arguments[i];
        if (typeof a === "string") parts.push(a);
        else {
          try { parts.push(JSON.stringify(a)); } catch (_e) { parts.push(String(a)); }
        }
      }
      global.__och_log(level, parts.join(" "));
    };
  }

  global.console = {
    log: makeLogger("log"),
    info: makeLogger("info"),
    warn: makeLogger("warn"),
    error: makeLogger("error")
  };
  global.TextEncoder = TextEncoder;
  global.TextDecoder = TextDecoder;
  global.URLSearchParams = URLSearchParams;
  global.URL = URL;
})(globalThis);
"#;

/// Installs pure-memory sandbox globals (`console`, `och.crypto`, `atob`/`btoa`, `URL`, `TextEncoder/Decoder`).
pub fn install_sandbox_builtins(
    ctx: &Ctx<'_>,
    logs: Arc<ScriptLogStore>,
    meta: Arc<ActiveScriptMeta>,
) -> JsResult<()> {
    let globals = ctx.globals();

    let logs_cb = Arc::clone(&logs);
    let meta_cb = Arc::clone(&meta);
    globals.set(
        "__och_log",
        Func::from(move |level: String, msg: String| {
            let rule_id = meta_cb.rule_id.lock().clone();
            let flow_id = meta_cb.flow_id.load(Ordering::Relaxed);
            logs_cb.push(&rule_id, flow_id, &level, &msg);
        }),
    )?;

    globals.set(
        "btoa",
        Func::from(|input: String| -> String { B64_STD.encode(input.as_bytes()) }),
    )?;
    globals.set(
        "atob",
        Func::from(|input: String| -> String {
            B64_STD
                .decode(input.trim().as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        }),
    )?;

    let och_obj = Object::new(ctx.clone())?;
    och_obj.set("nowMs", Func::from(|| now_epoch_ms() as f64))?;

    let crypto_obj = Object::new(ctx.clone())?;
    crypto_obj.set(
        "sha256Hex",
        Func::from(|input: String| -> String { hex_lower(&Sha256::digest(input.as_bytes())) }),
    )?;
    crypto_obj.set(
        "hmacSha256Hex",
        Func::from(|key: String, input: String| -> String {
            hex_lower(&hmac_sha256(key.as_bytes(), input.as_bytes()))
        }),
    )?;
    crypto_obj.set(
        "md5Hex",
        Func::from(|input: String| -> String { hex_lower(&Md5::digest(input.as_bytes())) }),
    )?;
    crypto_obj.set(
        "randomUUID",
        Func::from(generate_uuid_v4),
    )?;
    och_obj.set("crypto", crypto_obj)?;
    globals.set("och", och_obj)?;

    ctx.eval::<(), _>(JS_WEB_SHIMS)?;
    Ok(())
}

/// Pure-Rust RFC 2104 HMAC-SHA256 avoiding an extra external `hmac` crate dependency.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn generate_uuid_v4() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let seed = format!("{}:{n}:{:p}", now_epoch_ms(), &n);
    let digest = Sha256::digest(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}
