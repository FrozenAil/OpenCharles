use std::io::{Cursor, Read};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use och_core::OchError;
use rmp::Marker;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

pub const MAX_MULTIPART_PARTS: usize = 256;
pub const MAX_PART_PREVIEW_BYTES: usize = 4 * 1024;
pub const MAX_MSGPACK_INPUT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_MSGPACK_DEPTH: usize = 64;
pub const MAX_MSGPACK_ELEMENTS: usize = 50_000;
const MAX_PREALLOC_LEN: usize = 256;

/// Single key/value entry parsed from `application/x-www-form-urlencoded`, preserving duplicates and order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormUrlEncodedPayload {
    pub fields: Vec<FormField>,
}

/// One parsed part inside a `multipart/form-data` request/response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPartInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub headers: Vec<FormField>,
    pub byte_size: u64,
    pub is_binary: bool,
    pub preview: String,
    pub preview_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartFormPayload {
    pub boundary: String,
    pub parts: Vec<MultipartPartInfo>,
    pub truncated_parts: bool,
}

/// Single GraphQL operation parsed from a POST JSON body or `application/graphql`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphQlOperation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphQlPayload {
    pub is_batch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_items: Vec<GraphQlOperation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessagePackPayload {
    pub decoded_json: Value,
    pub input_bytes: u64,
    pub element_count: usize,
}

/// Unified structured body inspection result returned by `inspect_body_bytes` and `och-host`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructuredBodyKind {
    FormUrlEncoded(FormUrlEncodedPayload),
    MultipartForm(MultipartFormPayload),
    GraphQl(GraphQlPayload),
    MessagePack(MessagePackPayload),
    Json { value: Value },
    PlainText { text: String },
    Binary { byte_size: u64, preview_hex: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructuredBodyInspection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub raw_size: u64,
    pub captured_size: u64,
    pub truncated: bool,
    pub body: StructuredBodyKind,
}

/// Parses `application/x-www-form-urlencoded` bytes while preserving duplicate keys and exact order.
pub fn parse_form_urlencoded(bytes: &[u8]) -> FormUrlEncodedPayload {
    if bytes.is_empty() {
        return FormUrlEncodedPayload { fields: Vec::new() };
    }
    let mut fields = Vec::new();
    for pair in bytes.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.iter().position(|&b| b == b'=') {
            Some(pos) => (&pair[..pos], &pair[pos + 1..]),
            None => (pair, &[][..]),
        };
        fields.push(FormField {
            name: form_percent_decode(raw_k),
            value: form_percent_decode(raw_v),
        });
    }
    FormUrlEncodedPayload { fields }
}

fn form_percent_decode(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < raw.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extracts the `boundary` parameter from a `multipart/form-data` Content-Type header (quoted or unquoted).
pub fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let unquoted = v
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v.trim());
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

/// Parses `multipart/form-data` directly over raw byte slices without full-body UTF-8 copying.
pub fn parse_multipart_form_data(
    bytes: &[u8],
    content_type: &str,
) -> Result<MultipartFormPayload, OchError> {
    let boundary = extract_multipart_boundary(content_type).ok_or_else(|| {
        OchError::protocol("multipart/form-data Content-Type missing boundary parameter")
    })?;
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let mut truncated_parts = false;

    let mut pos = match find_subslice(bytes, &delim) {
        Some(idx) => idx,
        None => {
            return Ok(MultipartFormPayload {
                boundary,
                parts,
                truncated_parts: false,
            });
        }
    };

    loop {
        let after_delim = pos + delim.len();
        if bytes.get(after_delim..after_delim + 2) == Some(b"--") {
            break;
        }
        let part_start = if bytes.get(after_delim..after_delim + 2) == Some(b"\r\n") {
            after_delim + 2
        } else if bytes.get(after_delim) == Some(&b'\n') {
            after_delim + 1
        } else {
            break;
        };

        let next_delim_rel = match find_subslice(&bytes[part_start..], &delim) {
            Some(rel) => rel,
            None => break,
        };
        let mut part_end = part_start + next_delim_rel;
        if part_end >= 2 && &bytes[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end >= 1 && bytes[part_end - 1] == b'\n' {
            part_end -= 1;
        }

        if parts.len() >= MAX_MULTIPART_PARTS {
            truncated_parts = true;
            break;
        }

        let part_slice = &bytes[part_start..part_end];
        parts.push(parse_single_multipart_part(part_slice));
        pos = part_start + next_delim_rel;
    }

    Ok(MultipartFormPayload {
        boundary,
        parts,
        truncated_parts,
    })
}

fn parse_single_multipart_part(slice: &[u8]) -> MultipartPartInfo {
    let (header_bytes, body_bytes) = if let Some(idx) = find_subslice(slice, b"\r\n\r\n") {
        (&slice[..idx], &slice[idx + 4..])
    } else if let Some(idx) = find_subslice(slice, b"\n\n") {
        (&slice[..idx], &slice[idx + 2..])
    } else {
        (&[][..], slice)
    };

    let header_str = String::from_utf8_lossy(header_bytes);
    let mut headers = Vec::new();
    let mut name = None;
    let mut filename = None;
    let mut content_type = None;

    for line in header_str.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let Some((hk, hv)) = trimmed.split_once(':') else {
            continue;
        };
        let hk_trim = hk.trim();
        let hv_trim = hv.trim();
        headers.push(FormField {
            name: hk_trim.to_string(),
            value: hv_trim.to_string(),
        });
        if hk_trim.eq_ignore_ascii_case("content-disposition") {
            name = extract_disposition_param(hv_trim, "name");
            filename = extract_disposition_param(hv_trim, "filename");
        } else if hk_trim.eq_ignore_ascii_case("content-type") {
            content_type = Some(hv_trim.to_string());
        }
    }

    let byte_size = body_bytes.len() as u64;
    let preview_end = body_bytes.len().min(MAX_PART_PREVIEW_BYTES);
    let preview_slice = &body_bytes[..preview_end];
    let preview_truncated = body_bytes.len() > MAX_PART_PREVIEW_BYTES;
    let is_binary = content_type
        .as_deref()
        .is_some_and(is_binary_mime)
        || preview_slice.contains(&0)
        || std::str::from_utf8(preview_slice).is_err();

    let preview = if is_binary {
        format_hex_preview(&preview_slice[..preview_slice.len().min(128)])
    } else {
        String::from_utf8_lossy(preview_slice).into_owned()
    };

    MultipartPartInfo {
        name,
        filename,
        content_type,
        headers,
        byte_size,
        is_binary,
        preview,
        preview_truncated,
    }
}

fn extract_disposition_param(header_val: &str, key: &str) -> Option<String> {
    for part in header_val.split(';').skip(1) {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(key) {
            let unquoted = v
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v.trim());
            return Some(unquoted.to_string());
        }
    }
    None
}

fn is_binary_mime(ct: &str) -> bool {
    let lower = ct.to_ascii_lowercase();
    lower.starts_with("image/")
        || lower.starts_with("audio/")
        || lower.starts_with("video/")
        || lower.contains("octet-stream")
        || lower.contains("pdf")
        || lower.contains("zip")
        || lower.contains("wasm")
}

/// Automatically detects and parses GraphQL requests (POST JSON `{ query, operationName, variables }`,
/// JSON batches, or `application/graphql`).
pub fn parse_graphql_payload(
    method: &str,
    content_type: Option<&str>,
    bytes: &[u8],
) -> Option<GraphQlPayload> {
    let ct_lower = content_type
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
        .unwrap_or_default();

    if ct_lower == "application/graphql" {
        let query = std::str::from_utf8(bytes).ok()?.trim().to_string();
        if query.is_empty() {
            return None;
        }
        return Some(GraphQlPayload {
            is_batch: false,
            operation_type: detect_graphql_operation_type(&query),
            operation_name: None,
            query,
            variables: None,
            batch_items: Vec::new(),
        });
    }

    if !method.eq_ignore_ascii_case("POST") {
        return None;
    }
    let looks_json = ct_lower.is_empty()
        || ct_lower.contains("json")
        || bytes.first().is_some_and(|&b| b == b'{' || b == b'[');
    if !looks_json {
        return None;
    }

    let val: Value = serde_json::from_slice(bytes).ok()?;
    match val {
        Value::Object(obj) => {
            let op = parse_graphql_object(&obj)?;
            Some(GraphQlPayload {
                is_batch: false,
                operation_type: op.operation_type,
                operation_name: op.operation_name,
                query: op.query,
                variables: op.variables,
                batch_items: Vec::new(),
            })
        }
        Value::Array(arr) if !arr.is_empty() => {
            let mut ops = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item.as_object()?;
                ops.push(parse_graphql_object(obj)?);
            }
            let first = ops.first()?;
            Some(GraphQlPayload {
                is_batch: true,
                operation_type: first.operation_type.clone(),
                operation_name: first.operation_name.clone(),
                query: first.query.clone(),
                variables: first.variables.clone(),
                batch_items: ops,
            })
        }
        _ => None,
    }
}

fn parse_graphql_object(obj: &Map<String, Value>) -> Option<GraphQlOperation> {
    let query = obj.get("query")?.as_str()?.to_string();
    let op_type = detect_graphql_operation_type(&query);
    let looks_like_gql = op_type.is_some()
        || obj.contains_key("operationName")
        || obj.contains_key("variables")
        || query.trim_start().starts_with('{');
    if !looks_like_gql {
        return None;
    }
    let operation_name = obj
        .get("operationName")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let variables = obj.get("variables").cloned().filter(|v| !v.is_null());
    let extensions = obj.get("extensions").cloned().filter(|v| !v.is_null());
    Some(GraphQlOperation {
        operation_type: op_type,
        operation_name,
        query,
        variables,
        extensions,
    })
}

fn detect_graphql_operation_type(query: &str) -> Option<String> {
    let trimmed = query.trim_start();
    // Skip leading comment lines beginning with '#'.
    let mut rest = trimmed;
    while rest.starts_with('#') {
        rest = rest.split_once('\n').map_or("", |(_, tail)| tail).trim_start();
    }
    let word = rest
        .split(|c: char| c.is_whitespace() || c == '(' || c == '{')
        .next()
        .unwrap_or("");
    match word {
        "query" | "mutation" | "subscription" => Some(word.to_string()),
        "" if rest.starts_with('{') => Some("query".to_string()),
        _ => None,
    }
}

pub fn is_msgpack_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let base = ct.split(';').next().unwrap_or(ct).trim().to_ascii_lowercase();
    base == "application/msgpack"
        || base == "application/x-msgpack"
        || base == "application/vnd.msgpack"
        || base.ends_with("+msgpack")
}

/// Safely decodes MessagePack into JSON with strict input-size, nesting-depth, element-count,
/// and pre-allocation guards against malicious bombs.
pub fn parse_msgpack_payload(bytes: &[u8]) -> Result<MessagePackPayload, OchError> {
    if bytes.len() > MAX_MSGPACK_INPUT_BYTES {
        return Err(OchError::protocol(format!(
            "MessagePack payload exceeds {MAX_MSGPACK_INPUT_BYTES} byte limit"
        )));
    }
    if bytes.is_empty() {
        return Err(OchError::protocol("empty MessagePack payload"));
    }
    let mut cursor = Cursor::new(bytes);
    let mut elements = 0usize;
    let value = read_msgpack_value(&mut cursor, bytes.len(), 0, &mut elements)?;
    Ok(MessagePackPayload {
        decoded_json: value,
        input_bytes: bytes.len() as u64,
        element_count: elements,
    })
}

fn read_msgpack_value(
    cur: &mut Cursor<&[u8]>,
    total_len: usize,
    depth: usize,
    elements: &mut usize,
) -> Result<Value, OchError> {
    if depth > MAX_MSGPACK_DEPTH {
        return Err(OchError::protocol(format!(
            "MessagePack nesting depth exceeds limit ({MAX_MSGPACK_DEPTH})"
        )));
    }
    *elements = elements.saturating_add(1);
    if *elements > MAX_MSGPACK_ELEMENTS {
        return Err(OchError::protocol(format!(
            "MessagePack element count exceeds limit ({MAX_MSGPACK_ELEMENTS})"
        )));
    }

    let marker = rmp::decode::read_marker(cur)
        .map_err(|e| OchError::protocol(format!("invalid MessagePack marker: {e:?}")))?;
    match marker {
        Marker::Null => Ok(Value::Null),
        Marker::True => Ok(Value::Bool(true)),
        Marker::False => Ok(Value::Bool(false)),
        Marker::FixPos(v) => Ok(Value::Number(Number::from(v))),
        Marker::FixNeg(v) => Ok(Value::Number(Number::from(v))),
        Marker::U8 => Ok(Value::Number(Number::from(read_u8(cur)?))),
        Marker::U16 => Ok(Value::Number(Number::from(read_u16(cur)?))),
        Marker::U32 => Ok(Value::Number(Number::from(read_u32(cur)?))),
        Marker::U64 => Ok(Value::Number(Number::from(read_u64(cur)?))),
        Marker::I8 => Ok(Value::Number(Number::from(read_u8(cur)? as i8))),
        Marker::I16 => Ok(Value::Number(Number::from(read_u16(cur)? as i16))),
        Marker::I32 => Ok(Value::Number(Number::from(read_u32(cur)? as i32))),
        Marker::I64 => Ok(Value::Number(Number::from(read_u64(cur)? as i64))),
        Marker::F32 => {
            let f = f32::from_bits(read_u32(cur)?);
            Ok(Number::from_f64(f64::from(f))
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        Marker::F64 => {
            let f = f64::from_bits(read_u64(cur)?);
            Ok(Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null))
        }
        Marker::FixStr(len) => read_msgpack_str(cur, usize::from(len), total_len),
        Marker::Str8 => {
            let len = usize::from(read_u8(cur)?);
            read_msgpack_str(cur, len, total_len)
        }
        Marker::Str16 => {
            let len = usize::from(read_u16(cur)?);
            read_msgpack_str(cur, len, total_len)
        }
        Marker::Str32 => {
            let len = read_u32(cur)? as usize;
            read_msgpack_str(cur, len, total_len)
        }
        Marker::Bin8 => {
            let len = usize::from(read_u8(cur)?);
            read_msgpack_bin(cur, len, total_len)
        }
        Marker::Bin16 => {
            let len = usize::from(read_u16(cur)?);
            read_msgpack_bin(cur, len, total_len)
        }
        Marker::Bin32 => {
            let len = read_u32(cur)? as usize;
            read_msgpack_bin(cur, len, total_len)
        }
        Marker::FixArray(len) => read_msgpack_array(cur, usize::from(len), total_len, depth, elements),
        Marker::Array16 => {
            let len = usize::from(read_u16(cur)?);
            read_msgpack_array(cur, len, total_len, depth, elements)
        }
        Marker::Array32 => {
            let len = read_u32(cur)? as usize;
            read_msgpack_array(cur, len, total_len, depth, elements)
        }
        Marker::FixMap(len) => read_msgpack_map(cur, usize::from(len), total_len, depth, elements),
        Marker::Map16 => {
            let len = usize::from(read_u16(cur)?);
            read_msgpack_map(cur, len, total_len, depth, elements)
        }
        Marker::Map32 => {
            let len = read_u32(cur)? as usize;
            read_msgpack_map(cur, len, total_len, depth, elements)
        }
        Marker::FixExt1 => read_msgpack_ext(cur, 1, total_len),
        Marker::FixExt2 => read_msgpack_ext(cur, 2, total_len),
        Marker::FixExt4 => read_msgpack_ext(cur, 4, total_len),
        Marker::FixExt8 => read_msgpack_ext(cur, 8, total_len),
        Marker::FixExt16 => read_msgpack_ext(cur, 16, total_len),
        Marker::Ext8 => {
            let len = usize::from(read_u8(cur)?);
            read_msgpack_ext(cur, len, total_len)
        }
        Marker::Ext16 => {
            let len = usize::from(read_u16(cur)?);
            read_msgpack_ext(cur, len, total_len)
        }
        Marker::Ext32 => {
            let len = read_u32(cur)? as usize;
            read_msgpack_ext(cur, len, total_len)
        }
        Marker::Reserved => Err(OchError::protocol("reserved MessagePack marker 0xc1")),
    }
}

fn remaining_bytes(cur: &Cursor<&[u8]>, total_len: usize) -> usize {
    total_len.saturating_sub(cur.position() as usize)
}

fn read_msgpack_str(
    cur: &mut Cursor<&[u8]>,
    len: usize,
    total_len: usize,
) -> Result<Value, OchError> {
    if len > remaining_bytes(cur, total_len) {
        return Err(OchError::protocol("MessagePack string length exceeds remaining input"));
    }
    let mut buf = vec![0u8; len];
    cur.read_exact(&mut buf)?;
    Ok(Value::String(String::from_utf8_lossy(&buf).into_owned()))
}

fn read_msgpack_bin(
    cur: &mut Cursor<&[u8]>,
    len: usize,
    total_len: usize,
) -> Result<Value, OchError> {
    if len > remaining_bytes(cur, total_len) {
        return Err(OchError::protocol("MessagePack binary length exceeds remaining input"));
    }
    let mut buf = vec![0u8; len];
    cur.read_exact(&mut buf)?;
    Ok(serde_json::json!({
        "$msgpack_bin_len": len,
        "$base64": BASE64_STANDARD.encode(&buf),
    }))
}

fn read_msgpack_ext(
    cur: &mut Cursor<&[u8]>,
    len: usize,
    total_len: usize,
) -> Result<Value, OchError> {
    let ext_type = read_u8(cur)? as i8;
    if len > remaining_bytes(cur, total_len) {
        return Err(OchError::protocol("MessagePack ext length exceeds remaining input"));
    }
    let mut buf = vec![0u8; len];
    cur.read_exact(&mut buf)?;
    Ok(serde_json::json!({
        "$msgpack_ext_type": ext_type,
        "$base64": BASE64_STANDARD.encode(&buf),
    }))
}

fn read_msgpack_array(
    cur: &mut Cursor<&[u8]>,
    len: usize,
    total_len: usize,
    depth: usize,
    elements: &mut usize,
) -> Result<Value, OchError> {
    if len > remaining_bytes(cur, total_len) {
        return Err(OchError::protocol(
            "MessagePack array length exceeds remaining input",
        ));
    }
    let mut arr = Vec::with_capacity(len.min(MAX_PREALLOC_LEN));
    for _ in 0..len {
        arr.push(read_msgpack_value(cur, total_len, depth + 1, elements)?);
    }
    Ok(Value::Array(arr))
}

fn read_msgpack_map(
    cur: &mut Cursor<&[u8]>,
    len: usize,
    total_len: usize,
    depth: usize,
    elements: &mut usize,
) -> Result<Value, OchError> {
    if len.saturating_mul(2) > remaining_bytes(cur, total_len) {
        return Err(OchError::protocol(
            "MessagePack map length exceeds remaining input",
        ));
    }
    let mut map = Map::with_capacity(len.min(MAX_PREALLOC_LEN));
    for _ in 0..len {
        let key_val = read_msgpack_value(cur, total_len, depth + 1, elements)?;
        let key_str = match key_val {
            Value::String(s) => s,
            other => other.to_string(),
        };
        let val = read_msgpack_value(cur, total_len, depth + 1, elements)?;
        map.insert(key_str, val);
    }
    Ok(Value::Object(map))
}

fn read_u8(cur: &mut Cursor<&[u8]>) -> Result<u8, OchError> {
    let mut b = [0u8; 1];
    cur.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u16(cur: &mut Cursor<&[u8]>) -> Result<u16, OchError> {
    let mut b = [0u8; 2];
    cur.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}

fn read_u32(cur: &mut Cursor<&[u8]>) -> Result<u32, OchError> {
    let mut b = [0u8; 4];
    cur.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn read_u64(cur: &mut Cursor<&[u8]>) -> Result<u64, OchError> {
    let mut b = [0u8; 8];
    cur.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

/// Unified auto-detecting structured body inspector usable by `och-host`, `och-mcp`, and desktop UI.
pub fn inspect_body_bytes(
    method: &str,
    content_type: Option<&str>,
    bytes: &[u8],
    raw_size: u64,
    truncated: bool,
) -> StructuredBodyInspection {
    let ct_base = content_type
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
        .unwrap_or_default();

    let body = if ct_base == "application/x-www-form-urlencoded" {
        StructuredBodyKind::FormUrlEncoded(parse_form_urlencoded(bytes))
    } else if ct_base == "multipart/form-data"
        && let Some(ct_full) = content_type
        && let Ok(mp) = parse_multipart_form_data(bytes, ct_full)
    {
        StructuredBodyKind::MultipartForm(mp)
    } else if is_msgpack_content_type(content_type)
        && let Ok(mp) = parse_msgpack_payload(bytes)
    {
        StructuredBodyKind::MessagePack(mp)
    } else if let Some(gql) = parse_graphql_payload(method, content_type, bytes) {
        StructuredBodyKind::GraphQl(gql)
    } else if (ct_base.contains("json") || bytes.first().is_some_and(|&b| b == b'{' || b == b'['))
        && let Ok(val) = serde_json::from_slice::<Value>(bytes)
    {
        StructuredBodyKind::Json { value: val }
    } else if is_binary_mime(&ct_base) || bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        StructuredBodyKind::Binary {
            byte_size: raw_size,
            preview_hex: format_hex_preview(&bytes[..bytes.len().min(128)]),
        }
    } else {
        StructuredBodyKind::PlainText {
            text: String::from_utf8_lossy(bytes).into_owned(),
        }
    };

    StructuredBodyInspection {
        content_type: content_type.map(ToOwned::to_owned),
        raw_size,
        captured_size: bytes.len() as u64,
        truncated,
        body,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn format_hex_preview(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_urlencoded_preserves_duplicates_and_order() {
        let raw = b"tag=alpha&name=Alice+Smith&tag=beta&empty=&encoded=a%26b%3Dc";
        let parsed = parse_form_urlencoded(raw);
        assert_eq!(
            parsed.fields,
            vec![
                FormField { name: "tag".into(), value: "alpha".into() },
                FormField { name: "name".into(), value: "Alice Smith".into() },
                FormField { name: "tag".into(), value: "beta".into() },
                FormField { name: "empty".into(), value: "".into() },
                FormField { name: "encoded".into(), value: "a&b=c".into() },
            ]
        );
    }

    #[test]
    fn multipart_parses_fields_files_and_caps_preview_at_4kib() {
        let big_text = "x".repeat(8 * 1024);
        let body = format!(
            "--ochB\r\n\
Content-Disposition: form-data; name=\"title\"\r\n\
\r\n\
report\r\n\
--ochB\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
{big_text}\r\n\
--ochB\r\n\
Content-Disposition: form-data; name=\"bin\"; filename=\"a.bin\"\r\n\
Content-Type: application/octet-stream\r\n\
\r\n\
\0\x01\x02\x03\r\n\
--ochB--\r\n"
        );
        let parsed =
            parse_multipart_form_data(body.as_bytes(), "multipart/form-data; boundary=\"ochB\"")
                .unwrap();
        assert_eq!(parsed.boundary, "ochB");
        assert_eq!(parsed.parts.len(), 3);
        assert_eq!(parsed.parts[0].name.as_deref(), Some("title"));
        assert_eq!(parsed.parts[0].preview, "report");
        assert!(!parsed.parts[0].preview_truncated);

        assert_eq!(parsed.parts[1].filename.as_deref(), Some("notes.txt"));
        assert_eq!(parsed.parts[1].content_type.as_deref(), Some("text/plain"));
        assert_eq!(parsed.parts[1].byte_size, 8192);
        assert_eq!(parsed.parts[1].preview.len(), MAX_PART_PREVIEW_BYTES);
        assert!(parsed.parts[1].preview_truncated);

        assert!(parsed.parts[2].is_binary);
        assert_eq!(parsed.parts[2].byte_size, 4);
    }

    #[test]
    fn graphql_detects_single_and_batch_requests() {
        let payload = br#"{"operationName":"GetUser","query":"query GetUser($id: ID!) { user(id: $id) { name } }","variables":{"id":"42"}}"#;
        let gql = parse_graphql_payload("POST", Some("application/json"), payload).unwrap();
        assert!(!gql.is_batch);
        assert_eq!(gql.operation_type.as_deref(), Some("query"));
        assert_eq!(gql.operation_name.as_deref(), Some("GetUser"));
        assert_eq!(gql.variables.unwrap()["id"], "42");

        let insp = inspect_body_bytes("POST", Some("application/json"), payload, payload.len() as u64, false);
        assert!(matches!(insp.body, StructuredBodyKind::GraphQl(_)));
    }

    #[test]
    fn msgpack_decodes_rmp_serde_and_rejects_oom_and_depth_bombs() {
        #[derive(Serialize)]
        struct Sample<'a> {
            user: &'a str,
            count: u32,
            tags: Vec<&'a str>,
        }
        let encoded = rmp_serde::to_vec_named(&Sample {
            user: "alice",
            count: 7,
            tags: vec!["a", "b"],
        })
        .unwrap();
        let decoded = parse_msgpack_payload(&encoded).unwrap();
        assert_eq!(decoded.decoded_json["user"], "alice");
        assert_eq!(decoded.decoded_json["count"], 7);
        assert_eq!(decoded.decoded_json["tags"][1], "b");

        // OOM length header bomb: array32 claiming 0xffffffff elements in 5 bytes.
        let oom_bomb = [0xdd, 0xff, 0xff, 0xff, 0xff];
        assert!(parse_msgpack_payload(&oom_bomb).is_err());

        // Deep nesting bomb: 128 nested 1-element arrays exceeds MAX_MSGPACK_DEPTH (64).
        let mut depth_bomb = vec![0x91; 128];
        depth_bomb.push(0x01);
        assert!(parse_msgpack_payload(&depth_bomb).is_err());
    }
}
