use std::sync::Arc;

use och_ai::{
    AiProviderKind, AiTraceRecord, AiTraceStore, NormalizedPrompt, SseLlmReassembler,
    detect_ai_traffic, might_be_ai_candidate, parse_normalized_prompt,
};
use och_core::{FlowId, FlowLifecycleEvent, FlowMeta, HeaderPair, ROW_FLAG_IS_AI};
use och_storage::StorageSink;

use crate::body::BodySideTap;

/// Passive side-channel tap that feeds response chunks incrementally into [`SseLlmReassembler`]
/// without ever buffering or stalling the forwarded response stream.
pub struct AiResponseTap {
    flow_id: FlowId,
    status: u16,
    prompt: Option<NormalizedPrompt>,
    assembler: Option<SseLlmReassembler>,
    store: Arc<AiTraceStore>,
    storage: Option<Arc<dyn StorageSink>>,
}

impl AiResponseTap {
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_create(
        store: Option<&Arc<AiTraceStore>>,
        storage: Option<&Arc<dyn StorageSink>>,
        meta: &FlowMeta,
        req_headers: &[HeaderPair],
        req_body_sample: Option<&[u8]>,
        status: u16,
        res_content_type: Option<&str>,
        detected_hint: Option<AiProviderKind>,
    ) -> Option<Box<dyn BodySideTap>> {
        let store = store?;
        if detected_hint.is_none()
            && meta.method.eq_ignore_ascii_case("GET")
            && !res_content_type.is_some_and(|ct| ct.contains("event-stream"))
            && !might_be_ai_candidate(&meta.method, &meta.path, req_headers)
        {
            return None;
        }
        let provider =
            detected_hint.or_else(|| detect_ai_traffic(meta, req_headers, req_body_sample, res_content_type))?;
        let prompt = req_body_sample
            .and_then(|bytes| parse_normalized_prompt(provider, &meta.path, bytes));
        if let Some(sink) = storage
            && let Some(model) = prompt.as_ref().and_then(|p| p.model.clone())
        {
            let _ = sink.record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
                id: meta.id,
                add_flags: ROW_FLAG_IS_AI,
                ai_model: Some(model),
                rule_badge: None,
                method: None,
                scheme: None,
                host: None,
                port: None,
                path: None,
                url: None,
                request_headers: None,
            });
        }
        let assembler = SseLlmReassembler::new(
            provider,
            meta.started_at_ms,
            prompt.as_ref(),
            res_content_type,
        );
        Some(Box::new(Self {
            flow_id: meta.id,
            status,
            prompt,
            assembler: Some(assembler),
            store: Arc::clone(store),
            storage: storage.map(Arc::clone),
        }))
    }

    pub fn is_candidate(method: &str, path: &str, req_headers: &[HeaderPair]) -> bool {
        might_be_ai_candidate(method, path, req_headers)
    }

    fn finalize(&mut self, end_ms: u64) {
        let Some(assembler) = self.assembler.take() else {
            return;
        };
        let pricing = self.store.pricing();
        let reassembled = assembler.finish(end_ms, &pricing);
        if let Some(sink) = self.storage.as_ref()
            && let Some(model) = reassembled.model.clone()
        {
            let _ = sink.record_flow_event_fast(FlowLifecycleEvent::MetadataAnnotated {
                id: self.flow_id,
                add_flags: ROW_FLAG_IS_AI,
                ai_model: Some(model),
                rule_badge: None,
                method: None,
                scheme: None,
                host: None,
                port: None,
                path: None,
                url: None,
                request_headers: None,
            });
        }
        self.store.upsert(AiTraceRecord {
            flow_id: self.flow_id,
            provider: reassembled.provider,
            model: reassembled.model,
            status: Some(self.status),
            stream: reassembled.stream,
            prompt: self.prompt.take(),
            assistant_text: reassembled.assistant_text,
            thinking_text: reassembled.thinking_text,
            tool_calls: reassembled.tool_calls,
            stop_reason: reassembled.stop_reason,
            sse_event_count: reassembled.sse_event_count,
            metrics: reassembled.metrics,
        });
    }
}

impl BodySideTap for AiResponseTap {
    fn on_chunk(&mut self, chunk: &[u8], now_ms: u64) {
        if let Some(asm) = self.assembler.as_mut() {
            asm.feed_chunk(chunk, now_ms);
        }
    }

    fn on_finish(mut self: Box<Self>, end_ms: u64) {
        self.finalize(end_ms);
    }

    fn on_error(mut self: Box<Self>, end_ms: u64) {
        self.finalize(end_ms);
    }
}
