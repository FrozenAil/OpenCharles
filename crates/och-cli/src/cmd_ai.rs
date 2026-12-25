use std::path::PathBuf;

use clap::Args;
use och_ai::{
    AiTraceRecord, AiTraceStore, SseLlmReassembler, detect_ai_traffic, parse_normalized_prompt,
};
use och_core::FlowMeta;
use och_storage::{CasBlobStore, DEFAULT_MAX_BODY_BYTES, SqliteIndex};

#[derive(Debug, Args)]
pub struct AiSummaryArgs {
    #[arg(long, default_value = ".opencharles")]
    pub data_dir: PathBuf,

    #[arg(long)]
    pub limit: Option<usize>,

    #[arg(long)]
    pub json: bool,
}

pub fn run_ai_summary(args: AiSummaryArgs) -> i32 {
    let index = match SqliteIndex::open(&args.data_dir) {
        Ok(idx) => idx,
        Err(err) => {
            eprintln!("error: failed to open SQLite index at {}: {err}", args.data_dir.display());
            return 1;
        }
    };
    let blobs = match CasBlobStore::open(&args.data_dir, DEFAULT_MAX_BODY_BYTES) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: failed to open blob store at {}: {err}", args.data_dir.display());
            return 1;
        }
    };
    let details = match index.list_recent_details(args.limit.unwrap_or(5_000)) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: failed to read stored flows: {err}");
            return 1;
        }
    };

    let store = AiTraceStore::default();
    let pricing = store.pricing();

    for d in details {
        let meta = FlowMeta {
            id: d.summary.id,
            scheme: d.summary.scheme.clone(),
            method: d.summary.method.clone(),
            host: d.summary.host.clone(),
            port: d.summary.port,
            path: d.summary.path.clone(),
            url: d.url.clone(),
            http_version: d.http_version.clone(),
            client_addr: None,
            process: d.process.clone(),
            tls: d.tls.clone(),
            started_at_ms: d.summary.started_at_ms,
        };
        let req_bytes = d
            .request_body
            .as_ref()
            .and_then(|h| blobs.read_slice(h, 0, h.raw_size.min(2 * 1024 * 1024) as usize).ok());
        let Some(provider) = detect_ai_traffic(
            &meta,
            &d.request_headers,
            req_bytes.as_deref(),
            d.summary.content_type.as_deref(),
        ) else {
            continue;
        };
        let prompt = req_bytes
            .as_deref()
            .and_then(|b| parse_normalized_prompt(provider, &meta.path, b));
        let mut asm = SseLlmReassembler::new(
            provider,
            meta.started_at_ms,
            prompt.as_ref(),
            d.summary.content_type.as_deref(),
        );
        let end_ms = meta.started_at_ms.saturating_add(d.summary.duration_ms.max(0.0) as u64);
        if let Some(ref res_handle) = d.response_body
            && let Ok(res_bytes) =
                blobs.read_slice(res_handle, 0, res_handle.raw_size.min(4 * 1024 * 1024) as usize)
        {
            asm.feed_chunk(&res_bytes, end_ms);
        }
        let reassembled = asm.finish(end_ms, &pricing);
        store.upsert(AiTraceRecord {
            flow_id: meta.id,
            provider: reassembled.provider,
            model: reassembled.model,
            status: d.summary.status,
            stream: reassembled.stream,
            prompt,
            assistant_text: reassembled.assistant_text,
            thinking_text: reassembled.thinking_text,
            tool_calls: reassembled.tool_calls,
            stop_reason: reassembled.stop_reason,
            sse_event_count: reassembled.sse_event_count,
            metrics: reassembled.metrics,
        });
    }

    let summary = store.summarize();
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).expect("serialize AI summary")
        );
    } else {
        println!("=== OpenCharles AI Session Summary ===");
        println!("Traces        : {}", summary.trace_count);
        println!(
            "Tokens        : input={} output={} cached={}",
            summary.total_input_tokens,
            summary.total_output_tokens,
            summary.total_cached_tokens
        );
        println!("Est. Cost USD : ${:.6}", summary.total_estimated_cost_usd);
        if let Some(ttft) = summary.avg_ttft_ms {
            println!("Avg TTFT (ms) : {:.2}", ttft);
        }
        if let Some(tps) = summary.avg_tps {
            println!("Avg TPS       : {:.2}", tps);
        }
        for m in &summary.by_model {
            println!(
                "  - {:<28} calls={} in={} out={} cached={} cost=${:.6}",
                m.model, m.calls, m.input_tokens, m.output_tokens, m.cached_tokens, m.cost_usd
            );
        }
    }
    0
}
