use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::body::{Body, Frame, SizeHint};
use och_core::OchError;
use och_storage::{BlobStreamWriter, FinishedBlob};
use parking_lot::Mutex;

/// Callback invoked once when a streaming body reaches EOF or errors.
pub type OnBodyFinish = Box<dyn FnOnce(Result<FinishedBlob, OchError>) + Send + 'static>;

struct RecordingState {
    writer: Option<BlobStreamWriter>,
    on_finish: Option<OnBodyFinish>,
    raw_bytes: u64,
}

impl RecordingState {
    fn record_chunk(&mut self, chunk: &[u8]) {
        self.raw_bytes = self.raw_bytes.saturating_add(chunk.len() as u64);
        if let Some(writer) = self.writer.as_mut()
            && let Err(err) = writer.write_chunk(chunk)
        {
            tracing::warn!(error = %err, "L3 blob chunk write failed");
            self.writer = None;
            if let Some(cb) = self.on_finish.take() {
                cb(Err(err));
            }
        }
    }

    fn finish_ok(&mut self) {
        if let Some(writer) = self.writer.take() {
            let res = writer.finish();
            if let Some(cb) = self.on_finish.take() {
                cb(res);
            }
        } else if let Some(cb) = self.on_finish.take() {
            cb(Err(OchError::storage("blob writer unavailable at EOF")));
        }
    }

    fn finish_err(&mut self, msg: String) {
        self.writer = None;
        if let Some(cb) = self.on_finish.take() {
            cb(Err(OchError::proxy(msg)));
        }
    }
}

impl Drop for RecordingState {
    fn drop(&mut self) {
        // Ensure zero-byte or dropped bodies still finalize deterministically.
        if self.writer.is_some() || self.on_finish.is_some() {
            self.finish_ok();
        }
    }
}

/// Pass-through [`Body`] wrapper that streams every forwarded frame into L3 [`BlobStreamWriter`]
/// without buffering the entire payload in memory.
pub struct RecordingBody {
    inner: BoxBody<Bytes, hyper::Error>,
    state: Arc<Mutex<RecordingState>>,
}

impl RecordingBody {
    pub fn new(
        inner: BoxBody<Bytes, hyper::Error>,
        writer: Option<BlobStreamWriter>,
        on_finish: OnBodyFinish,
    ) -> Self {
        Self {
            inner,
            state: Arc::new(Mutex::new(RecordingState {
                writer,
                on_finish: Some(on_finish),
                raw_bytes: 0,
            })),
        }
    }
}

impl Body for RecordingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.state.lock().record_chunk(data);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.state.lock().finish_err(err.to_string());
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.state.lock().finish_ok();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        let ended = self.inner.is_end_stream();
        if ended {
            let mut guard = self.state.lock();
            if guard.on_finish.is_some() {
                guard.finish_ok();
            }
        }
        ended
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
