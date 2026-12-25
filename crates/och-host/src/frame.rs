use bytes::{Buf, BufMut, Bytes, BytesMut};
use och_core::{FlowId, FlowState, FlowSummary, HostTreeNode, OchError, ViewportSnapshot};

const FRAME_MAGIC: &[u8; 4] = b"OCHV";
const FRAME_VERSION: u8 = 1;

/// Encodes a [`ViewportSnapshot`] into the compact `OCHV` binary wire format for 30 Hz raw IPC pushes.
pub fn encode_viewport_frame(snapshot: &ViewportSnapshot) -> Bytes {
    let estimated = 40 + snapshot.host_tree.len() * 40 + snapshot.rows.len() * 96;
    let mut buf = BytesMut::with_capacity(estimated);

    buf.put_slice(FRAME_MAGIC);
    buf.put_u8(FRAME_VERSION);
    buf.put_u8(0); // reserved flags
    buf.put_u16_le(0); // reserved
    buf.put_u64_le(snapshot.revision);
    buf.put_u64_le(snapshot.total_flows);
    buf.put_u64_le(snapshot.matched_flows);
    buf.put_u64_le(snapshot.other_hosts_count);
    buf.put_u32_le(snapshot.offset);
    buf.put_u32_le(snapshot.host_tree.len() as u32);
    buf.put_u32_le(snapshot.rows.len() as u32);

    for node in &snapshot.host_tree {
        put_str(&mut buf, &node.host);
        put_str(&mut buf, &node.scheme);
        buf.put_u16_le(node.port);
        buf.put_u64_le(node.flow_count);
        buf.put_u64_le(node.total_bytes);
        buf.put_u64_le(node.error_count);
        buf.put_u8(u8::from(node.focused));
    }

    for row in &snapshot.rows {
        buf.put_u64_le(row.id.as_u64());
        buf.put_u8(state_to_u8(row.state));
        buf.put_u8(u8::from(row.mitm));
        buf.put_u16_le(row.port);
        buf.put_u16_le(row.status.unwrap_or(0));
        put_str(&mut buf, &row.scheme);
        put_str(&mut buf, &row.method);
        put_str(&mut buf, &row.host);
        put_str(&mut buf, &row.path);
        put_opt_str(&mut buf, row.content_type.as_deref());
        buf.put_u64_le(row.req_bytes);
        buf.put_u64_le(row.res_bytes);
        buf.put_u64_le(row.started_at_ms);
        buf.put_f64_le(row.duration_ms);
        put_opt_str(&mut buf, row.error.as_deref());
    }

    buf.freeze()
}

/// Decodes a binary `OCHV` frame produced by [`encode_viewport_frame`].
pub fn decode_viewport_frame(data: &[u8]) -> Result<ViewportSnapshot, OchError> {
    let mut cur = data;
    if cur.remaining() < 48 {
        return Err(OchError::protocol("viewport frame shorter than header"));
    }
    let mut magic = [0u8; 4];
    cur.copy_to_slice(&mut magic);
    if &magic != FRAME_MAGIC {
        return Err(OchError::protocol("invalid viewport frame magic"));
    }
    let version = cur.get_u8();
    if version != FRAME_VERSION {
        return Err(OchError::protocol(format!(
            "unsupported viewport frame version: {version}"
        )));
    }
    let _flags = cur.get_u8();
    let _reserved = cur.get_u16_le();
    let revision = cur.get_u64_le();
    let total_flows = cur.get_u64_le();
    let matched_flows = cur.get_u64_le();
    let other_hosts_count = cur.get_u64_le();
    let offset = cur.get_u32_le();
    let tree_len = cur.get_u32_le() as usize;
    let rows_len = cur.get_u32_le() as usize;

    let mut host_tree = Vec::with_capacity(tree_len);
    for _ in 0..tree_len {
        let host = get_str(&mut cur)?;
        let scheme = get_str(&mut cur)?;
        ensure_remaining(cur, 2 + 8 + 8 + 8 + 1)?;
        let port = cur.get_u16_le();
        let flow_count = cur.get_u64_le();
        let total_bytes = cur.get_u64_le();
        let error_count = cur.get_u64_le();
        let focused = cur.get_u8() != 0;
        host_tree.push(HostTreeNode {
            host,
            scheme,
            port,
            flow_count,
            total_bytes,
            error_count,
            focused,
        });
    }

    let mut rows = Vec::with_capacity(rows_len);
    for _ in 0..rows_len {
        ensure_remaining(cur, 8 + 1 + 1 + 2 + 2)?;
        let id = FlowId(cur.get_u64_le());
        let state = u8_to_state(cur.get_u8())?;
        let mitm = cur.get_u8() != 0;
        let port = cur.get_u16_le();
        let raw_status = cur.get_u16_le();
        let status = if raw_status == 0 {
            None
        } else {
            Some(raw_status)
        };
        let scheme = get_str(&mut cur)?;
        let method = get_str(&mut cur)?;
        let host = get_str(&mut cur)?;
        let path = get_str(&mut cur)?;
        let content_type = get_opt_str(&mut cur)?;
        ensure_remaining(cur, 8 + 8 + 8 + 8)?;
        let req_bytes = cur.get_u64_le();
        let res_bytes = cur.get_u64_le();
        let started_at_ms = cur.get_u64_le();
        let duration_ms = cur.get_f64_le();
        let error = get_opt_str(&mut cur)?;
        rows.push(FlowSummary {
            id,
            state,
            scheme,
            method,
            host,
            port,
            path,
            status,
            content_type,
            req_bytes,
            res_bytes,
            started_at_ms,
            duration_ms,
            mitm,
            error,
        });
    }

    Ok(ViewportSnapshot {
        revision,
        total_flows,
        matched_flows,
        other_hosts_count,
        offset,
        host_tree,
        rows,
    })
}

fn ensure_remaining(cur: &[u8], needed: usize) -> Result<(), OchError> {
    if cur.remaining() < needed {
        return Err(OchError::protocol("truncated viewport frame payload"));
    }
    Ok(())
}

fn put_str(buf: &mut BytesMut, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u32::MAX as usize);
    buf.put_u32_le(len as u32);
    buf.put_slice(&bytes[..len]);
}

fn put_opt_str(buf: &mut BytesMut, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.put_u8(1);
            put_str(buf, s);
        }
        None => buf.put_u8(0),
    }
}

fn get_str(cur: &mut &[u8]) -> Result<String, OchError> {
    ensure_remaining(cur, 4)?;
    let len = cur.get_u32_le() as usize;
    ensure_remaining(cur, len)?;
    let slice = &cur[..len];
    cur.advance(len);
    String::from_utf8(slice.to_vec())
        .map_err(|e| OchError::protocol(format!("invalid UTF-8 in viewport frame: {e}")))
}

fn get_opt_str(cur: &mut &[u8]) -> Result<Option<String>, OchError> {
    ensure_remaining(cur, 1)?;
    if cur.get_u8() == 0 {
        Ok(None)
    } else {
        Ok(Some(get_str(cur)?))
    }
}

fn state_to_u8(state: FlowState) -> u8 {
    match state {
        FlowState::Pending => 0,
        FlowState::Streaming => 1,
        FlowState::Completed => 2,
        FlowState::Tunneled => 3,
        FlowState::Blocked => 4,
        FlowState::Failed => 5,
    }
}

fn u8_to_state(v: u8) -> Result<FlowState, OchError> {
    match v {
        0 => Ok(FlowState::Pending),
        1 => Ok(FlowState::Streaming),
        2 => Ok(FlowState::Completed),
        3 => Ok(FlowState::Tunneled),
        4 => Ok(FlowState::Blocked),
        5 => Ok(FlowState::Failed),
        _ => Err(OchError::protocol(format!("unknown flow state tag: {v}"))),
    }
}
