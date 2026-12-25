use http::{Method, Request, Response, StatusCode, header};
use och_core::{BodyPart, FlowId};
use percent_encoding::percent_decode_str;
use tauri::{Manager, UriSchemeContext, UriSchemeResponder};

use crate::state::{DesktopHostState, HostBackend};

const SANDBOX_CSP: &str = "sandbox; default-src 'none'";
const EXPOSED_HEADERS: &str =
    "X-Och-Raw-Size, X-Och-Captured-Size, X-Och-Truncated, Content-Range, Accept-Ranges";

pub fn handle(
    ctx: UriSchemeContext<'_, tauri::Wry>,
    request: Request<Vec<u8>>,
    responder: UriSchemeResponder,
) {
    let state = ctx.app_handle().state::<DesktopHostState>();
    let backend = state.backend();
    tauri::async_runtime::spawn(async move {
        let resp = serve_blob_request_backend(backend, &request).await;
        responder.respond(resp);
    });
}

/// Pure testable HTTP request handler backing `och-blob://` for Embedded hosts.
pub async fn serve_blob_request(
    host_arc: std::sync::Arc<tokio::sync::RwLock<Option<och_host::OpenCharlesHost>>>,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    serve_blob_request_backend(HostBackend::Embedded(host_arc), request).await
}

/// Dual-mode HTTP request handler backing `och-blob://` for both Embedded and Attached backends.
pub async fn serve_blob_request_backend(
    backend: HostBackend,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    if request.method() == Method::OPTIONS {
        return with_security_headers(
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, HEAD, OPTIONS")
                .header(header::ACCESS_CONTROL_ALLOW_HEADERS, "Range, Content-Type"),
            Vec::new(),
        );
    }

    let path = request.uri().path().trim_start_matches('/');
    let query_map = parse_query(request.uri().query().unwrap_or(""));
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    match segments.as_slice() {
        ["flow", flow_id_str, part_str] => {
            let Ok(flow_id_num) = flow_id_str.parse::<u64>() else {
                return error_response(StatusCode::BAD_REQUEST, "invalid flow id");
            };
            let part = match *part_str {
                "request" => BodyPart::Request,
                "response" => BodyPart::Response,
                _ => return error_response(StatusCode::BAD_REQUEST, "invalid body part"),
            };
            let offset = query_map
                .get("offset")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = query_map
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(65_536);
            let redact = query_map.get("redact").map(String::as_str) == Some("1");

            let win_res = match backend {
                HostBackend::Embedded(host_arc) => {
                    let guard = host_arc.read().await;
                    let Some(host) = guard.as_ref() else {
                        return error_response(StatusCode::SERVICE_UNAVAILABLE, "host unavailable");
                    };
                    host.read_flow_blob_window(FlowId(flow_id_num), part, offset, limit, redact)
                        .await
                }
                HostBackend::Attached(client) => {
                    client
                        .read_flow_blob_window(FlowId(flow_id_num), part, offset, limit, redact)
                        .await
                }
            };

            match win_res {
                Ok(win) => with_security_headers(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, win.content_type)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header("X-Och-Raw-Size", win.raw_size.to_string())
                        .header("X-Och-Captured-Size", win.captured_size.to_string())
                        .header("X-Och-Truncated", if win.truncated { "true" } else { "false" }),
                    win.bytes.to_vec(),
                ),
                Err(err) => error_response(StatusCode::NOT_FOUND, &err.to_string()),
            }
        }
        ["cas", hash_hex] => {
            let mime = query_map
                .get("mime")
                .cloned()
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let range_hdr = request
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok());
            let (offset, limit, is_partial) = parse_range_header(range_hdr);

            let win_res = match backend {
                HostBackend::Embedded(host_arc) => {
                    let guard = host_arc.read().await;
                    let Some(host) = guard.as_ref() else {
                        return error_response(StatusCode::SERVICE_UNAVAILABLE, "host unavailable");
                    };
                    host.read_cas_blob_window(hash_hex, offset, limit)
                }
                HostBackend::Attached(client) => {
                    client.read_cas_blob_window(hash_hex, offset, limit).await
                }
            };

            match win_res {
                Ok(win) => {
                    let total = win.total_size;
                    let len = win.bytes.len() as u64;
                    if is_partial && total > 0 && offset < total {
                        let end_inclusive = offset.saturating_add(len.saturating_sub(1));
                        with_security_headers(
                            Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(header::CONTENT_TYPE, mime)
                                .header(header::ACCEPT_RANGES, "bytes")
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {offset}-{end_inclusive}/{total}"),
                                )
                                .header(
                                    header::CACHE_CONTROL,
                                    "public, max-age=31536000, immutable",
                                ),
                            win.bytes.to_vec(),
                        )
                    } else {
                        with_security_headers(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, mime)
                                .header(header::ACCEPT_RANGES, "bytes")
                                .header("X-Och-Raw-Size", total.to_string())
                                .header(
                                    header::CACHE_CONTROL,
                                    "public, max-age=31536000, immutable",
                                ),
                            win.bytes.to_vec(),
                        )
                    }
                }
                Err(err) => error_response(StatusCode::NOT_FOUND, &err.to_string()),
            }
        }
        _ => error_response(StatusCode::NOT_FOUND, "unknown och-blob route"),
    }
}

fn parse_range_header(raw: Option<&str>) -> (u64, usize, bool) {
    let default_limit = 2 * 1024 * 1024;
    let Some(val) = raw.and_then(|s| s.strip_prefix("bytes=")) else {
        return (0, default_limit, false);
    };
    let Some((start_s, end_s)) = val.split_once('-') else {
        return (0, default_limit, false);
    };
    let Ok(start) = start_s.trim().parse::<u64>() else {
        return (0, default_limit, false);
    };
    if let Ok(end_inclusive) = end_s.trim().parse::<u64>()
        && end_inclusive >= start
    {
        let span = end_inclusive - start + 1;
        return (start, (span as usize).min(4 * 1024 * 1024), true);
    }
    (start, default_limit, true)
}

fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_str(k).decode_utf8_lossy().into_owned();
        let val = percent_decode_str(v).decode_utf8_lossy().into_owned();
        map.insert(key, val);
    }
    map
}

fn with_security_headers(builder: http::response::Builder, body: Vec<u8>) -> Response<Vec<u8>> {
    builder
        .header(header::CONTENT_SECURITY_POLICY, SANDBOX_CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(header::ACCESS_CONTROL_EXPOSE_HEADERS, EXPOSED_HEADERS)
        .body(body)
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Vec::new())
                .expect("fallback response")
        })
}

fn error_response(status: StatusCode, message: &str) -> Response<Vec<u8>> {
    with_security_headers(
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        message.as_bytes().to_vec(),
    )
}
