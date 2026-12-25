use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::body::{Body, Frame, SizeHint};
use och_core::{HeaderPair, OchError, now_epoch_ms};
use och_storage::{AsyncBlobRecorder, FinishedBlob};

use parking_lot::Mutex;

/// Callback invoked once when a streaming body reaches EOF, errors, or is dropped.
/// Receives the finished blob result and the exact network duration in milliseconds.
pub type OnBodyFinish = Box<dyn FnOnce(Result<FinishedBlob, OchError>, f64) + Send + 'static>;

/// Optional zero-blocking side-channel tap invoked per forwarded frame (e.g. `och-ai`, `och-proto`).
pub trait BodySideTap: Send + 'static {
    fn on_chunk(&mut self, chunk: &[u8], now_ms: u64);
    fn on_trailers(&mut self, _trailers: &http::HeaderMap, _now_ms: u64) {}
    fn on_finish(self: Box<Self>, end_ms: u64);
    fn on_error(self: Box<Self>, end_ms: u64);
}

struct RecordingInner {
    recorder: Option<AsyncBlobRecorder>,
    side_tap: Option<Box<dyn BodySideTap>>,
    on_finish: Option<OnBodyFinish>,
    trailers: Vec<HeaderPair>,
    start: Instant,
}

impl RecordingInner {
    fn finish_ok(&mut self) {
        let elapsed_ms = self.start.elapsed().as_secs_f64() * 1000.0;
        let trailers = std::mem::take(&mut self.trailers);
        if let Some(tap) = self.side_tap.take() {
            tap.on_finish(now_epoch_ms());
        }
        let Some(on_finish) = self.on_finish.take() else {
            return;
        };
        if let Some(recorder) = self.recorder.take() {
            recorder.finish(Box::new(move |mut res| {
                if let Ok(ref mut finished) = res {
                    finished.trailers = trailers;
                }
                on_finish(res, elapsed_ms);
            }));
        } else {
            on_finish(Err(OchError::storage("blob recorder unavailable at EOF")), elapsed_ms);
        }
    }

    fn finish_err(&mut self, msg: String) {
        let elapsed_ms = self.start.elapsed().as_secs_f64() * 1000.0;
        if let Some(tap) = self.side_tap.take() {
            tap.on_error(now_epoch_ms());
        }
        self.recorder = None;
        if let Some(on_finish) = self.on_finish.take() {
            on_finish(Err(OchError::proxy(msg)), elapsed_ms);
        }
    }
}

/// Pass-through [`Body`] wrapper that keeps `0..=4 KiB` bodies in memory and streams
/// larger frames to dedicated L3 OS spill threads without blocking Tokio workers.
///
/// The inline `Mutex` satisfies `hyper`'s `Sync` bound without an extra `Arc` allocation;
/// `poll_frame` and `Drop` always have exclusive `&mut self` access so it is never contended.
pub struct RecordingBody {
    inner: BoxBody<Bytes, hyper::Error>,
    state: Mutex<RecordingInner>,
}

impl RecordingBody {
    pub fn new(
        inner: BoxBody<Bytes, hyper::Error>,
        recorder: Option<AsyncBlobRecorder>,
        start: Instant,
        on_finish: OnBodyFinish,
    ) -> Self {
        Self {
            inner,
            state: Mutex::new(RecordingInner {
                recorder,
                side_tap: None,
                on_finish: Some(on_finish),
                trailers: Vec::new(),
                start,
            }),
        }
    }

    pub fn with_side_tap(self, side_tap: Option<Box<dyn BodySideTap>>) -> Self {
        self.state.lock().side_tap = side_tap;
        self
    }
}

impl Drop for RecordingBody {
    fn drop(&mut self) {
        let inner = self.state.get_mut();
        if inner.on_finish.is_some() || inner.recorder.is_some() || inner.side_tap.is_some() {
            inner.finish_ok();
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
                    let inner = self.state.get_mut();
                    if let Some(recorder) = inner.recorder.as_mut() {
                        recorder.feed_chunk(data);
                    }
                    if let Some(tap) = inner.side_tap.as_mut() {
                        tap.on_chunk(data, now_epoch_ms());
                    }
                } else if let Some(trailers) = frame.trailers_ref() {
                    let now_ms = now_epoch_ms();
                    let inner = self.state.get_mut();
                    for (k, v) in trailers {
                        inner.trailers.push(HeaderPair::new(
                            k.as_str(),
                            v.to_str().unwrap_or("<binary>"),
                        ));
                    }
                    if let Some(tap) = inner.side_tap.as_mut() {
                        tap.on_trailers(trailers, now_ms);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.state.get_mut().finish_err(err.to_string());
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.state.get_mut().finish_ok();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
