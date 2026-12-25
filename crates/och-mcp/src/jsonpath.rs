use och_core::OchError;
use serde_json::Value;

#[derive(Debug, Clone)]
enum Segment {
    Field(String),
    Index(usize),
    Wildcard,
    RecursiveField(String),
}

/// Evaluates a focused JSONPath subset (`$`, `.field`, `['field']`, `[idx]`, `[*]`, `..field`).
pub fn extract_json_path<'a>(root: &'a Value, expr: &str) -> Result<Vec<&'a Value>, OchError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed == "$" {
        return Ok(vec![root]);
    }
    let rest = trimmed
        .strip_prefix('$')
        .ok_or_else(|| OchError::invalid_input(format!("JSONPath must start with '$': {expr}")))?;
    let segments = parse_segments(rest)?;
    let mut current = vec![root];
    for seg in &segments {
        let mut next = Vec::new();
        for node in current {
            match seg {
                Segment::Field(key) => {
                    if let Some(val) = node.as_object().and_then(|o| o.get(key)) {
                        next.push(val);
                    }
                }
                Segment::Index(idx) => {
                    if let Some(val) = node.as_array().and_then(|a| a.get(*idx)) {
                        next.push(val);
                    }
                }
                Segment::Wildcard => match node {
                    Value::Array(arr) => next.extend(arr.iter()),
                    Value::Object(map) => next.extend(map.values()),
                    _ => {}
                },
                Segment::RecursiveField(key) => {
                    collect_recursive(node, key, &mut next);
                }
            }
        }
        current = next;
    }
    Ok(current)
}

fn collect_recursive<'a>(node: &'a Value, key: &str, out: &mut Vec<&'a Value>) {
    match node {
        Value::Object(map) => {
            if let Some(v) = map.get(key) {
                out.push(v);
            }
            for v in map.values() {
                collect_recursive(v, key, out);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_recursive(v, key, out);
            }
        }
        _ => {}
    }
}

fn parse_segments(input: &str) -> Result<Vec<Segment>, OchError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut segs = Vec::new();

    while i < bytes.len() {
        if bytes[i] == b'.' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'.' {
                i += 2;
                let key = read_ident(input, &mut i)?;
                segs.push(Segment::RecursiveField(key));
            } else {
                i += 1;
                if i < bytes.len() && bytes[i] == b'*' {
                    i += 1;
                    segs.push(Segment::Wildcard);
                } else {
                    let key = read_ident(input, &mut i)?;
                    segs.push(Segment::Field(key));
                }
            }
        } else if bytes[i] == b'[' {
            i += 1;
            let close = input[i..]
                .find(']')
                .ok_or_else(|| OchError::invalid_input("unclosed '[' in JSONPath"))?;
            let inside = input[i..i + close].trim();
            i += close + 1;
            if inside == "*" {
                segs.push(Segment::Wildcard);
            } else if (inside.starts_with('\'') && inside.ends_with('\''))
                || (inside.starts_with('"') && inside.ends_with('"'))
            {
                let key = &inside[1..inside.len() - 1];
                segs.push(Segment::Field(key.to_string()));
            } else if let Ok(idx) = inside.parse::<usize>() {
                segs.push(Segment::Index(idx));
            } else {
                return Err(OchError::invalid_input(format!(
                    "unsupported JSONPath bracket expression '[{inside}]'"
                )));
            }
        } else {
            return Err(OchError::invalid_input(format!(
                "unexpected character '{}' in JSONPath",
                input[i..].chars().next().unwrap_or('?')
            )));
        }
    }

    Ok(segs)
}

fn read_ident(input: &str, idx: &mut usize) -> Result<String, OchError> {
    let start = *idx;
    while *idx < input.len() {
        let ch = input.as_bytes()[*idx];
        if ch == b'.' || ch == b'[' {
            break;
        }
        *idx += 1;
    }
    let key = &input[start..*idx];
    if key.is_empty() {
        return Err(OchError::invalid_input("empty field name in JSONPath"));
    }
    Ok(key.to_string())
}
