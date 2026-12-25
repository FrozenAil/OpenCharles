use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use serde_json::{Map, Value, json};

const MAX_RECURSION_DEPTH: usize = 16;

/// Schema-less heuristic Protobuf wire-format decoder.
///
/// Decodes `(field_number, wire_type)` tuples without a `.proto` descriptor:
/// - `Varint (0)`: `{ uint64, int64, sint64_zigzag }`
/// - `Fixed64 (1)`: `{ uint64, int64, float64 }`
/// - `Fixed32 (5)`: `{ uint32, int32, float32 }`
/// - `LengthDelimited (2)`: printable UTF-8 string -> valid nested message -> hex/base64 summary.
pub fn decode_wire_heuristic(bytes: &[u8]) -> Value {
    decode_recursive(bytes, 0).unwrap_or_else(|| {
        json!({
            "raw_len": bytes.len(),
            "base64": B64_STD.encode(&bytes[..bytes.len().min(256)]),
        })
    })
}

fn decode_recursive(bytes: &[u8], depth: usize) -> Option<Value> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    let mut fields = Map::new();
    let mut pos = 0usize;
    let mut parsed_count = 0usize;

    while pos < bytes.len() {
        let (tag, next) = read_varint(bytes, pos)?;
        pos = next;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 || field_number > 536_870_911 {
            return None;
        }

        let val = match wire_type {
            0 => {
                let (v, n) = read_varint(bytes, pos)?;
                pos = n;
                let zigzag = ((v >> 1) as i64) ^ (-((v & 1) as i64));
                json!({
                    "type": "varint",
                    "uint64": v,
                    "int64": v as i64,
                    "sint64_zigzag": zigzag,
                })
            }
            1 => {
                if pos + 8 > bytes.len() {
                    return None;
                }
                let raw: [u8; 8] = bytes[pos..pos + 8].try_into().ok()?;
                pos += 8;
                let u = u64::from_le_bytes(raw);
                json!({
                    "type": "fixed64",
                    "uint64": u,
                    "int64": i64::from_le_bytes(raw),
                    "float64": f64::from_le_bytes(raw),
                })
            }
            2 => {
                let (len_u64, n) = read_varint(bytes, pos)?;
                pos = n;
                let len = usize::try_from(len_u64).ok()?;
                if pos.checked_add(len)? > bytes.len() {
                    return None;
                }
                let slice = &bytes[pos..pos + len];
                pos += len;
                decode_length_delimited(slice, depth + 1)
            }
            5 => {
                if pos + 4 > bytes.len() {
                    return None;
                }
                let raw: [u8; 4] = bytes[pos..pos + 4].try_into().ok()?;
                pos += 4;
                let u = u32::from_le_bytes(raw);
                json!({
                    "type": "fixed32",
                    "uint32": u,
                    "int32": i32::from_le_bytes(raw),
                    "float32": f32::from_le_bytes(raw),
                })
            }
            _ => return None,
        };

        parsed_count += 1;
        let key = format!("field_{field_number}");
        match fields.get_mut(&key) {
            None => {
                fields.insert(key, val);
            }
            Some(Value::Array(arr)) => {
                arr.push(val);
            }
            Some(existing) => {
                let prev = std::mem::replace(existing, Value::Null);
                *existing = Value::Array(vec![prev, val]);
            }
        }
    }

    if parsed_count == 0 && !bytes.is_empty() {
        return None;
    }
    Some(Value::Object(fields))
}

fn decode_length_delimited(slice: &[u8], next_depth: usize) -> Value {
    if slice.is_empty() {
        return Value::String(String::new());
    }
    if let Ok(s) = std::str::from_utf8(slice)
        && is_printable_text(s)
    {
        return Value::String(s.to_string());
    }
    if next_depth <= MAX_RECURSION_DEPTH
        && let Some(nested) = decode_recursive(slice, next_depth)
        && nested.as_object().is_some_and(|m| !m.is_empty())
    {
        return nested;
    }
    let hex_len = slice.len().min(32);
    let mut hex = String::with_capacity(hex_len * 2);
    for b in &slice[..hex_len] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    json!({
        "type": "bytes",
        "len": slice.len(),
        "hex_preview": hex,
        "base64": B64_STD.encode(&slice[..slice.len().min(256)]),
    })
}

fn is_printable_text(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn read_varint(bytes: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes.get(pos)?;
        pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}
