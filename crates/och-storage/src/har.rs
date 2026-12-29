use och_core::{FlowDetail, FlowSummary};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Builds a simplified HAR 1.2 JSON document from persisted [`FlowDetail`] records.
pub fn build_har_1_2(details: &[FlowDetail]) -> Value {
    let entries: Vec<Value> = details
        .iter()
        .map(|d| {
            let started = OffsetDateTime::from_unix_timestamp_nanos(
                i128::from(d.summary.started_at_ms) * 1_000_000,
            )
            .ok()
            .and_then(|dt| dt.format(&Rfc3339).ok())
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());

            let req_headers: Vec<Value> = d
                .request_headers
                .iter()
                .map(|h| json!({ "name": h.name, "value": h.value }))
                .collect();
            let res_headers: Vec<Value> = d
                .response_headers
                .iter()
                .map(|h| json!({ "name": h.name, "value": h.value }))
                .collect();

            let mut request_obj = json!({
                "method": d.summary.method,
                "url": d.url,
                "httpVersion": d.http_version,
                "headers": req_headers,
                "queryString": [],
                "cookies": [],
                "headersSize": -1,
                "bodySize": d.summary.req_bytes,
            });
            if !d.request_preview.is_empty() {
                request_obj["postData"] = json!({
                    "mimeType": header_value(&d.request_headers, "content-type").unwrap_or("application/octet-stream"),
                    "text": d.request_preview,
                });
            }

            json!({
                "startedDateTime": started,
                "time": d.summary.duration_ms,
                "request": request_obj,
                "response": {
                    "status": d.summary.status.unwrap_or(0),
                    "statusText": "",
                    "httpVersion": d.http_version,
                    "headers": res_headers,
                    "cookies": [],
                    "content": {
                        "size": d.summary.res_bytes,
                        "mimeType": d.summary.content_type.as_deref().unwrap_or(""),
                        "text": d.response_preview,
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": d.summary.res_bytes,
                },
                "cache": {},
                "timings": {
                    "send": 0,
                    "wait": d.timing.ttfb_ms.unwrap_or(0.0),
                    "receive": (d.summary.duration_ms - d.timing.ttfb_ms.unwrap_or(0.0)).max(0.0),
                }
            })
        })
        .collect();

    json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "OpenCharles",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "entries": entries,
        }
    })
}

/// Serializes lightweight flow summaries as pretty JSON.
pub fn build_json_summaries(summaries: &[FlowSummary]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(summaries)
}

fn header_value<'a>(headers: &'a [och_core::HeaderPair], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}
