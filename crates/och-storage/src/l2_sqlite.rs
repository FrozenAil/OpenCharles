use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use och_core::{
    BlobHandle, FlowDetail, FlowId, FlowLifecycleEvent, FlowState, FlowSummary, HeaderPair,
    OchError, ProcessInfo, TimingMetrics, TlsMetadata,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::oneshot;

const MICRO_BATCH_INTERVAL: Duration = Duration::from_millis(30);
const MICRO_BATCH_SIZE: usize = 256;

enum WriteCmd {
    Event(Box<FlowLifecycleEvent>),
    Clear(oneshot::Sender<Result<(), String>>),
    Flush(oneshot::Sender<Result<(), String>>),
    Shutdown(oneshot::Sender<Result<(), String>>),
}

/// L2 SQLite WAL + FTS5 index driven by a single background micro-batch writer thread.
pub struct SqliteIndex {
    db_path: PathBuf,
    tx: mpsc::Sender<WriteCmd>,
    worker: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

impl SqliteIndex {
    pub fn open(base_dir: &Path) -> Result<Self, OchError> {
        fs::create_dir_all(base_dir)?;
        let db_path = base_dir.join("index.sqlite3");

        let conn = open_write_connection(&db_path)?;
        init_schema(&conn)?;

        let (tx, rx) = mpsc::channel::<WriteCmd>();
        let worker = std::thread::Builder::new()
            .name("och-sqlite-writer".to_string())
            .spawn(move || writer_loop(conn, rx))
            .map_err(|e| OchError::storage(format!("failed to spawn sqlite writer thread: {e}")))?;

        Ok(Self {
            db_path,
            tx,
            worker: parking_lot::Mutex::new(Some(worker)),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn enqueue(&self, event: FlowLifecycleEvent) -> Result<(), OchError> {
        self.tx
            .send(WriteCmd::Event(Box::new(event)))
            .map_err(|_| OchError::storage("sqlite writer thread has stopped"))
    }

    pub async fn clear_all(&self) -> Result<(), OchError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::Clear(reply_tx))
            .map_err(|_| OchError::storage("sqlite writer thread has stopped"))?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(msg)) => Err(OchError::storage(msg)),
            Err(_) => Err(OchError::storage("sqlite clear reply channel dropped")),
        }
    }

    pub async fn flush(&self) -> Result<(), OchError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::Flush(reply_tx))
            .map_err(|_| OchError::storage("sqlite writer thread has stopped"))?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(msg)) => Err(OchError::storage(msg)),
            Err(_) => Err(OchError::storage("sqlite flush reply channel dropped")),
        }
    }

    pub async fn shutdown(&self) -> Result<(), OchError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(WriteCmd::Shutdown(reply_tx)).is_ok() {
            match reply_rx.await {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => return Err(OchError::storage(msg)),
                Err(_) => return Err(OchError::storage("sqlite shutdown reply channel dropped")),
            }
        }
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
        Ok(())
    }

    pub fn journal_mode(&self) -> Result<String, OchError> {
        let conn = open_read_connection(&self.db_path)?;
        conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .map_err(|e| OchError::storage(format!("failed to query journal_mode: {e}")))
    }

    pub fn get_flow_detail(&self, id: FlowId) -> Result<Option<FlowDetail>, OchError> {
        let conn = open_read_connection(&self.db_path)?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, state, scheme, method, host, port, path, url, http_version,
                        status, content_type, req_bytes, res_bytes, started_at_ms, duration_ms,
                        mitm, error, request_headers, response_headers, request_body, response_body,
                        request_preview, response_preview, timing, tls, process, response_trailers_json
                 FROM flows WHERE id = ?1",
            )
            .map_err(sqlite_err)?;

        stmt.query_row(params![id.as_u64() as i64], row_to_flow_detail)
            .optional()
            .map_err(sqlite_err)
    }

    pub fn list_recent_details(&self, limit: usize) -> Result<Vec<FlowDetail>, OchError> {
        let conn = open_read_connection(&self.db_path)?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, state, scheme, method, host, port, path, url, http_version,
                        status, content_type, req_bytes, res_bytes, started_at_ms, duration_ms,
                        mitm, error, request_headers, response_headers, request_body, response_body,
                        request_preview, response_preview, timing, tls, process, response_trailers_json
                 FROM flows ORDER BY id ASC LIMIT ?1",
            )
            .map_err(sqlite_err)?;

        let rows = stmt
            .query_map(params![limit as i64], row_to_flow_detail)
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(sqlite_err)?);
        }
        Ok(out)
    }

    /// Executes an FTS5 search over URL, host, path, headers, and body previews.
    /// Automatically falls back to double-quoted phrase matching on FTS5 syntax errors.
    pub fn search_fts(&self, query: &str, limit: usize) -> Result<Vec<FlowId>, OchError> {
        let trimmed = query.trim();
        if trimmed.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = open_read_connection(&self.db_path)?;
        match run_fts_query(&conn, trimmed, limit) {
            Ok(ids) => Ok(ids),
            Err(first_err) => {
                let escaped = format!("\"{}\"", trimmed.replace('"', "\"\""));
                run_fts_query(&conn, &escaped, limit).map_err(|_| first_err)
            }
        }
    }
}

fn run_fts_query(conn: &Connection, match_expr: &str, limit: usize) -> Result<Vec<FlowId>, OchError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT rowid FROM flows_fts WHERE flows_fts MATCH ?1 ORDER BY rowid DESC LIMIT ?2",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![match_expr, limit as i64], |r| r.get::<_, i64>(0))
        .map_err(sqlite_err)?;
    let mut ids = Vec::new();
    for row in rows {
        ids.push(FlowId(row.map_err(sqlite_err)? as u64));
    }
    Ok(ids)
}

fn open_write_connection(path: &Path) -> Result<Connection, OchError> {
    let conn = Connection::open(path).map_err(sqlite_err)?;
    conn.busy_timeout(Duration::from_secs(5)).map_err(sqlite_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY;",
    )
    .map_err(sqlite_err)?;
    Ok(conn)
}

fn open_read_connection(path: &Path) -> Result<Connection, OchError> {
    let conn = Connection::open(path).map_err(sqlite_err)?;
    conn.busy_timeout(Duration::from_secs(5)).map_err(sqlite_err)?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<(), OchError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY,
            state TEXT NOT NULL,
            scheme TEXT NOT NULL,
            method TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            path TEXT NOT NULL,
            url TEXT NOT NULL,
            http_version TEXT NOT NULL,
            status INTEGER,
            content_type TEXT,
            req_bytes INTEGER NOT NULL DEFAULT 0,
            res_bytes INTEGER NOT NULL DEFAULT 0,
            started_at_ms INTEGER NOT NULL,
            duration_ms REAL NOT NULL DEFAULT 0,
            mitm INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            request_headers TEXT NOT NULL DEFAULT '[]',
            response_headers TEXT NOT NULL DEFAULT '[]',
            request_body TEXT,
            response_body TEXT,
            request_preview TEXT NOT NULL DEFAULT '',
            response_preview TEXT NOT NULL DEFAULT '',
            timing TEXT NOT NULL DEFAULT '{}',
            tls TEXT,
            process TEXT,
            response_trailers_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(host);
        CREATE INDEX IF NOT EXISTS idx_flows_started ON flows(started_at_ms);
        CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(
            url,
            host,
            path,
            request_headers,
            response_headers,
            request_preview,
            response_preview
        );",
    )
    .map_err(sqlite_err)?;

    // Idempotent migration for pre-Phase 2A databases missing response_trailers_json.
    let mut has_trailers_col = false;
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info(flows)")
            .map_err(sqlite_err)?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(sqlite_err)?;
        for col in cols {
            if col.map_err(sqlite_err)? == "response_trailers_json" {
                has_trailers_col = true;
                break;
            }
        }
    }
    if !has_trailers_col {
        conn.execute(
            "ALTER TABLE flows ADD COLUMN response_trailers_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )
        .map_err(sqlite_err)?;
    }
    Ok(())
}

fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<WriteCmd>) {
    let mut batch: Vec<FlowLifecycleEvent> = Vec::with_capacity(MICRO_BATCH_SIZE);
    let mut deadline: Option<Instant> = None;

    loop {
        let timeout = deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(60));

        match rx.recv_timeout(timeout) {
            Ok(WriteCmd::Event(ev)) => {
                if batch.is_empty() {
                    deadline = Some(Instant::now() + MICRO_BATCH_INTERVAL);
                }
                batch.push(*ev);
                if batch.len() >= MICRO_BATCH_SIZE {
                    let _ = commit_batch(&mut conn, &mut batch);
                    deadline = None;
                }
            }
            Ok(WriteCmd::Clear(reply)) => {
                batch.clear();
                deadline = None;
                let res = conn
                    .execute_batch("DELETE FROM flows; DELETE FROM flows_fts;")
                    .map_err(|e| format!("sqlite clear failed: {e}"));
                let _ = reply.send(res);
            }
            Ok(WriteCmd::Flush(reply)) => {
                let res = commit_batch(&mut conn, &mut batch);
                deadline = None;
                let _ = reply.send(res);
            }
            Ok(WriteCmd::Shutdown(reply)) => {
                let mut res = commit_batch(&mut conn, &mut batch);
                if res.is_ok() {
                    res = conn
                        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                        .map_err(|e| format!("wal checkpoint failed: {e}"));
                }
                let _ = reply.send(res);
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !batch.is_empty() {
                    let _ = commit_batch(&mut conn, &mut batch);
                    deadline = None;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = commit_batch(&mut conn, &mut batch);
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                return;
            }
        }
    }
}

fn commit_batch(conn: &mut Connection, batch: &mut Vec<FlowLifecycleEvent>) -> Result<(), String> {
    if batch.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .map_err(|e| format!("failed to begin sqlite batch tx: {e}"))?;

    let mut dirty_fts: HashSet<FlowId> = HashSet::with_capacity(batch.len().min(64));
    for ev in batch.drain(..) {
        match apply_event_tx(&tx, &ev) {
            Ok(Some(id)) => {
                dirty_fts.insert(id);
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(error = %err, "sqlite event write failed");
            }
        }
    }

    // Deduplicate FTS5 index refreshes to at most once per FlowId per micro-batch.
    for id in dirty_fts {
        if let Err(err) = refresh_fts_row(&tx, id) {
            tracing::warn!(error = %err, flow_id = %id, "sqlite FTS refresh failed");
        }
    }

    tx.commit()
        .map_err(|e| format!("failed to commit sqlite batch tx: {e}"))
}

fn apply_event_tx(
    tx: &rusqlite::Transaction<'_>,
    event: &FlowLifecycleEvent,
) -> Result<Option<FlowId>, OchError> {
    match event {
        FlowLifecycleEvent::Started {
            meta,
            request_headers,
            is_tunnel,
        } => {
            let state = if *is_tunnel {
                FlowState::Tunneled
            } else {
                FlowState::Pending
            };
            let state_str = state_to_str(state);
            let req_headers_json =
                serde_json::to_string(request_headers).unwrap_or_else(|_| "[]".to_string());
            let mitm = meta.tls.as_ref().is_some_and(|t| t.mitm_applied) as i64;
            let timing = TimingMetrics {
                started_at_ms: meta.started_at_ms,
                ..TimingMetrics::default()
            };
            let timing_json = serde_json::to_string(&timing).unwrap_or_else(|_| "{}".to_string());
            let tls_json = meta
                .tls
                .as_ref()
                .and_then(|t| serde_json::to_string(t).ok());
            let proc_json = meta
                .process
                .as_ref()
                .and_then(|p| serde_json::to_string(p).ok());

            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO flows (
                        id, state, scheme, method, host, port, path, url, http_version,
                        started_at_ms, mitm, request_headers, timing, tls, process
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                     ON CONFLICT(id) DO UPDATE SET
                        state = excluded.state,
                        mitm = excluded.mitm,
                        request_headers = excluded.request_headers,
                        tls = excluded.tls,
                        process = excluded.process",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![
                meta.id.as_u64() as i64,
                state_str,
                meta.scheme,
                meta.method,
                meta.host,
                meta.port as i64,
                meta.path,
                meta.url,
                meta.http_version,
                meta.started_at_ms as i64,
                mitm,
                req_headers_json,
                timing_json,
                tls_json,
                proc_json,
            ])
            .map_err(sqlite_err)?;
            Ok(Some(meta.id))
        }
        FlowLifecycleEvent::RequestBodyRecorded { id, body, preview } => {
            let body_json = serde_json::to_string(body).ok();
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE flows SET req_bytes = ?1, request_body = ?2, request_preview = ?3 WHERE id = ?4",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![
                body.raw_size as i64,
                body_json,
                preview,
                id.as_u64() as i64,
            ])
            .map_err(sqlite_err)?;
            Ok(Some(*id))
        }
        FlowLifecycleEvent::ResponseHead {
            id,
            status,
            http_version,
            headers,
            content_type,
            ttfb_ms,
        } => {
            let headers_json =
                serde_json::to_string(headers).unwrap_or_else(|_| "[]".to_string());
            let mut timing = load_timing(tx, *id)?;
            timing.ttfb_ms = Some(*ttfb_ms);
            let timing_json = serde_json::to_string(&timing).unwrap_or_else(|_| "{}".to_string());

            let mut stmt = tx
                .prepare_cached(
                    "UPDATE flows SET state = 'streaming', status = ?1, http_version = ?2,
                     response_headers = ?3, content_type = ?4, timing = ?5 WHERE id = ?6",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![
                *status as i64,
                http_version,
                headers_json,
                content_type,
                timing_json,
                id.as_u64() as i64,
            ])
            .map_err(sqlite_err)?;
            Ok(Some(*id))
        }
        FlowLifecycleEvent::Completed {
            id,
            status,
            req_bytes,
            res_bytes,
            response_body,
            response_preview,
            timing,
        } => {
            let body_json = response_body
                .as_ref()
                .and_then(|b| serde_json::to_string(b).ok());
            let timing_json = serde_json::to_string(timing).unwrap_or_else(|_| "{}".to_string());

            let mut stmt = tx
                .prepare_cached(
                    "UPDATE flows SET state = 'completed',
                        status = COALESCE(?1, status),
                        req_bytes = ?2,
                        res_bytes = ?3,
                        duration_ms = ?4,
                        response_body = ?5,
                        response_preview = ?6,
                        timing = ?7
                     WHERE id = ?8",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![
                status.map(|s| s as i64),
                *req_bytes as i64,
                *res_bytes as i64,
                timing.total_ms,
                body_json,
                response_preview,
                timing_json,
                id.as_u64() as i64,
            ])
            .map_err(sqlite_err)?;
            Ok(Some(*id))
        }
        FlowLifecycleEvent::TunnelClosed {
            id,
            tx_bytes,
            rx_bytes,
            duration_ms,
        } => {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE flows SET state = 'tunneled', req_bytes = ?1, res_bytes = ?2, duration_ms = ?3 WHERE id = ?4",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![
                *tx_bytes as i64,
                *rx_bytes as i64,
                *duration_ms,
                id.as_u64() as i64,
            ])
            .map_err(sqlite_err)?;
            Ok(None)
        }
        FlowLifecycleEvent::Failed {
            id,
            error,
            duration_ms,
        } => {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE flows SET state = 'failed', error = ?1, duration_ms = ?2 WHERE id = ?3",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![error, *duration_ms, id.as_u64() as i64])
                .map_err(sqlite_err)?;
            Ok(None)
        }
        FlowLifecycleEvent::ResponseTrailersRecorded { id, trailers } => {
            let trailers_json =
                serde_json::to_string(trailers).unwrap_or_else(|_| "[]".to_string());
            let mut stmt = tx
                .prepare_cached("UPDATE flows SET response_trailers_json = ?1 WHERE id = ?2")
                .map_err(sqlite_err)?;
            stmt.execute(params![trailers_json, id.as_u64() as i64])
                .map_err(sqlite_err)?;
            Ok(Some(*id))
        }
        FlowLifecycleEvent::BreakpointStateChanged { id, paused } => {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE flows SET state = CASE WHEN ?1 != 0 THEN 'paused' ELSE CASE WHEN state = 'paused' THEN 'pending' ELSE state END END WHERE id = ?2",
                )
                .map_err(sqlite_err)?;
            stmt.execute(params![i64::from(*paused), id.as_u64() as i64])
                .map_err(sqlite_err)?;
            Ok(None)
        }
        FlowLifecycleEvent::ProcessAttributed { id, process } => {
            if let Ok(proc_json) = serde_json::to_string(process) {
                tx.prepare_cached("UPDATE flows SET process = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![proc_json, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
            }
            Ok(None)
        }
        FlowLifecycleEvent::MetadataAnnotated {
            id,
            method,
            scheme,
            host,
            port,
            path,
            url,
            request_headers,
            ..
        } => {
            let mut changed_fts = false;
            if let Some(m) = method {
                tx.prepare_cached("UPDATE flows SET method = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![m, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
            }
            if let Some(s) = scheme {
                tx.prepare_cached("UPDATE flows SET scheme = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![s, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
            }
            if let Some(h) = host {
                tx.prepare_cached("UPDATE flows SET host = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![h, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
                changed_fts = true;
            }
            if let Some(p) = port {
                tx.prepare_cached("UPDATE flows SET port = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![*p as i64, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
            }
            if let Some(p) = path {
                tx.prepare_cached("UPDATE flows SET path = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![p, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
                changed_fts = true;
            }
            if let Some(u) = url {
                tx.prepare_cached("UPDATE flows SET url = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![u, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
                changed_fts = true;
            }
            if let Some(hdrs) = request_headers {
                let hdrs_json = serde_json::to_string(hdrs).unwrap_or_else(|_| "[]".to_string());
                tx.prepare_cached("UPDATE flows SET request_headers = ?1 WHERE id = ?2")
                    .map_err(sqlite_err)?
                    .execute(params![hdrs_json, id.as_u64() as i64])
                    .map_err(sqlite_err)?;
                changed_fts = true;
            }
            Ok(changed_fts.then_some(*id))
        }
    }
}

fn load_timing(tx: &rusqlite::Transaction<'_>, id: FlowId) -> Result<TimingMetrics, OchError> {
    let mut stmt = tx
        .prepare_cached("SELECT timing FROM flows WHERE id = ?1")
        .map_err(sqlite_err)?;
    let raw: Option<String> = stmt
        .query_row(params![id.as_u64() as i64], |r| r.get(0))
        .optional()
        .map_err(sqlite_err)?;
    Ok(raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

fn refresh_fts_row(tx: &rusqlite::Transaction<'_>, id: FlowId) -> Result<(), OchError> {
    let mut sel = tx
        .prepare_cached(
            "SELECT url, host, path, request_headers, response_headers, request_preview, response_preview, response_trailers_json
             FROM flows WHERE id = ?1",
        )
        .map_err(sqlite_err)?;
    type FtsRow = (String, String, String, String, String, String, String, String);
    let row: Option<FtsRow> = sel
        .query_row(params![id.as_u64() as i64], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .optional()
        .map_err(sqlite_err)?;

    let Some((url, host, path, req_h_json, res_h_json, req_prev, res_prev, trailers_json)) = row else {
        return Ok(());
    };
    let req_h: Vec<HeaderPair> = serde_json::from_str(&req_h_json).unwrap_or_default();
    let mut res_h: Vec<HeaderPair> = serde_json::from_str(&res_h_json).unwrap_or_default();
    let trailers: Vec<HeaderPair> = serde_json::from_str(&trailers_json).unwrap_or_default();
    res_h.extend(trailers);

    let mut del = tx
        .prepare_cached("DELETE FROM flows_fts WHERE rowid = ?1")
        .map_err(sqlite_err)?;
    del.execute(params![id.as_u64() as i64])
        .map_err(sqlite_err)?;

    let mut ins = tx
        .prepare_cached(
            "INSERT INTO flows_fts (rowid, url, host, path, request_headers, response_headers, request_preview, response_preview)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .map_err(sqlite_err)?;
    ins.execute(params![
        id.as_u64() as i64,
        url,
        host,
        path,
        flatten_headers(&req_h),
        flatten_headers(&res_h),
        req_prev,
        res_prev,
    ])
    .map_err(sqlite_err)?;
    Ok(())
}

fn row_to_flow_detail(row: &rusqlite::Row<'_>) -> rusqlite::Result<FlowDetail> {
    let id = FlowId(row.get::<_, i64>(0)? as u64);
    let state_str: String = row.get(1)?;
    let scheme: String = row.get(2)?;
    let method: String = row.get(3)?;
    let host: String = row.get(4)?;
    let port = row.get::<_, i64>(5)? as u16;
    let path: String = row.get(6)?;
    let url: String = row.get(7)?;
    let http_version: String = row.get(8)?;
    let status: Option<i64> = row.get(9)?;
    let content_type: Option<String> = row.get(10)?;
    let req_bytes = row.get::<_, i64>(11)? as u64;
    let res_bytes = row.get::<_, i64>(12)? as u64;
    let started_at_ms = row.get::<_, i64>(13)? as u64;
    let duration_ms: f64 = row.get(14)?;
    let mitm = row.get::<_, i64>(15)? != 0;
    let error: Option<String> = row.get(16)?;
    let req_headers_json: String = row.get(17)?;
    let res_headers_json: String = row.get(18)?;
    let req_body_json: Option<String> = row.get(19)?;
    let res_body_json: Option<String> = row.get(20)?;
    let request_preview: String = row.get(21)?;
    let response_preview: String = row.get(22)?;
    let timing_json: String = row.get(23)?;
    let tls_json: Option<String> = row.get(24)?;
    let proc_json: Option<String> = row.get(25)?;
    let trailers_json: String = row.get(26)?;

    let request_headers: Vec<HeaderPair> =
        serde_json::from_str(&req_headers_json).unwrap_or_default();
    let response_headers: Vec<HeaderPair> =
        serde_json::from_str(&res_headers_json).unwrap_or_default();
    let response_trailers: Vec<HeaderPair> =
        serde_json::from_str(&trailers_json).unwrap_or_default();
    let request_body: Option<BlobHandle> =
        req_body_json.and_then(|s| serde_json::from_str(&s).ok());
    let response_body: Option<BlobHandle> =
        res_body_json.and_then(|s| serde_json::from_str(&s).ok());
    let timing: TimingMetrics = serde_json::from_str(&timing_json).unwrap_or_default();
    let tls: Option<TlsMetadata> = tls_json.and_then(|s| serde_json::from_str(&s).ok());
    let process: Option<ProcessInfo> = proc_json.and_then(|s| serde_json::from_str(&s).ok());
    let paused = state_str == "paused";
    let process_name = process.as_ref().map(ProcessInfo::display_label);
    let mut row_flags_ext = 0u8;
    if tls.as_ref().is_some_and(|t| t.pinned_bypass) {
        row_flags_ext |= och_core::ROW_FLAG_PINNED_BYPASS;
    }
    if status == Some(101) {
        row_flags_ext |= och_core::ROW_FLAG_IS_WEBSOCKET;
    }
    if och_core::is_grpc_or_connect_content_type(content_type.as_deref())
        || response_trailers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("grpc-status"))
    {
        row_flags_ext |= och_core::ROW_FLAG_IS_GRPC;
    }

    Ok(FlowDetail {
        summary: FlowSummary {
            id,
            state: str_to_state(&state_str),
            scheme,
            method,
            host,
            port,
            path,
            status: status.map(|s| s as u16),
            content_type,
            req_bytes,
            res_bytes,
            started_at_ms,
            duration_ms,
            mitm,
            error,
            paused,
            row_flags_ext,
            ai_model: None,
            rule_badge: None,
            process_name,
        },
        url,
        http_version,
        request_headers,
        response_headers,
        response_trailers,
        request_body,
        response_body,
        request_preview,
        response_preview,
        timing,
        tls,
        process,
    })
}

fn flatten_headers(headers: &[HeaderPair]) -> String {
    let mut out = String::new();
    for h in headers {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&h.name);
        out.push_str(": ");
        out.push_str(&h.value);
    }
    out
}

fn state_to_str(state: FlowState) -> &'static str {
    match state {
        FlowState::Pending => "pending",
        FlowState::Streaming => "streaming",
        FlowState::Completed => "completed",
        FlowState::Tunneled => "tunneled",
        FlowState::Blocked => "blocked",
        FlowState::Failed => "failed",
    }
}

fn str_to_state(s: &str) -> FlowState {
    match s {
        "pending" => FlowState::Pending,
        "streaming" => FlowState::Streaming,
        "completed" => FlowState::Completed,
        "tunneled" => FlowState::Tunneled,
        "blocked" => FlowState::Blocked,
        "failed" => FlowState::Failed,
        _ => FlowState::Pending,
    }
}

fn sqlite_err(err: rusqlite::Error) -> OchError {
    OchError::storage(err.to_string())
}
