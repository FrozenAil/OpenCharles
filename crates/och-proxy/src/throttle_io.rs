use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use och_rules::CompiledThrottleHandle;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

const MTU_STEP_BYTES: usize = 1_460;
static DELAY_SEED_SEQ: AtomicU64 = AtomicU64::new(1);

/// Async stream wrapper applying shared [`CompiledThrottleHandle`] bandwidth + half-RTT jitter.
///
/// Only instantiated when a host actually matches an enabled Throttle rule (unmatched hosts
/// never pay any wrapper or timer cost).
pub struct ThrottledIo<S> {
    inner: S,
    handle: Arc<CompiledThrottleHandle>,
    read_delay_pending: bool,
    write_delay_pending: bool,
    read_sleep: Option<Pin<Box<Sleep>>>,
    write_sleep: Option<Pin<Box<Sleep>>>,
}

impl<S> ThrottledIo<S> {
    pub fn new(inner: S, handle: Arc<CompiledThrottleHandle>) -> Self {
        Self {
            inner,
            handle,
            read_delay_pending: true,
            write_delay_pending: true,
            read_sleep: None,
            write_sleep: None,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

fn poll_sleep_slot(slot: &mut Option<Pin<Box<Sleep>>>, cx: &mut Context<'_>) -> Poll<()> {
    if let Some(sleep) = slot.as_mut() {
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                *slot = None;
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    } else {
        Poll::Ready(())
    }
}

fn arm_sleep_slot(slot: &mut Option<Pin<Box<Sleep>>>, dur: Duration) {
    let deadline = Instant::now() + dur;
    if let Some(sleep) = slot.as_mut() {
        sleep.as_mut().reset(deadline);
    } else {
        *slot = Some(Box::pin(tokio::time::sleep_until(deadline)));
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ThrottledIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_sleep.is_some()
            && poll_sleep_slot(&mut self.read_sleep, cx).is_pending()
        {
            return Poll::Pending;
        }
        if self.read_delay_pending {
            self.read_delay_pending = false;
            let delay = self
                .handle
                .sample_half_rtt_delay(DELAY_SEED_SEQ.fetch_add(1, Ordering::Relaxed));
            if !delay.is_zero() {
                arm_sleep_slot(&mut self.read_sleep, delay);
                if poll_sleep_slot(&mut self.read_sleep, cx).is_pending() {
                    return Poll::Pending;
                }
            }
        }

        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = res {
            let read_len = buf.filled().len().saturating_sub(before);
            if read_len > 0
                && let Some(ref bucket) = self.handle.downlink
            {
                let wait = bucket.reserve(read_len);
                if !wait.is_zero() {
                    arm_sleep_slot(&mut self.read_sleep, wait);
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ThrottledIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_sleep.is_some()
            && poll_sleep_slot(&mut self.write_sleep, cx).is_pending()
        {
            return Poll::Pending;
        }
        if self.write_delay_pending {
            self.write_delay_pending = false;
            let delay = self
                .handle
                .sample_half_rtt_delay(DELAY_SEED_SEQ.fetch_add(1, Ordering::Relaxed));
            if !delay.is_zero() {
                arm_sleep_slot(&mut self.write_sleep, delay);
                if poll_sleep_slot(&mut self.write_sleep, cx).is_pending() {
                    return Poll::Pending;
                }
            }
        }

        let max_chunk = if self.handle.uplink.is_some() {
            buf.len().min(MTU_STEP_BYTES)
        } else {
            buf.len()
        };
        let res = Pin::new(&mut self.inner).poll_write(cx, &buf[..max_chunk]);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
            && let Some(ref bucket) = self.handle.uplink
        {
            let wait = bucket.reserve(n);
            if !wait.is_zero() {
                arm_sleep_slot(&mut self.write_sleep, wait);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_sleep.is_some() && poll_sleep_slot(&mut self.write_sleep, cx).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Direction selector for [`ThrottledBody`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleDir {
    Uplink,
    Downlink,
}

/// HTTP body wrapper applying shared [`TokenBucket`] pacing on plain HTTP/1.1 pooled connections.
pub struct ThrottledBody<B> {
    inner: B,
    handle: Arc<CompiledThrottleHandle>,
    dir: ThrottleDir,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<B> ThrottledBody<B> {
    pub fn new(inner: B, handle: Arc<CompiledThrottleHandle>, dir: ThrottleDir) -> Self {
        Self {
            inner,
            handle,
            dir,
            sleep: None,
        }
    }
}

impl<B> Body for ThrottledBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.sleep.is_some() && poll_sleep_slot(&mut self.sleep, cx).is_pending() {
            return Poll::Pending;
        }
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(ref frame))) = poll
            && let Some(data) = frame.data_ref()
            && !data.is_empty()
        {
            let bucket_opt = match self.dir {
                ThrottleDir::Uplink => self.handle.uplink.as_ref(),
                ThrottleDir::Downlink => self.handle.downlink.as_ref(),
            };
            if let Some(bucket) = bucket_opt {
                let wait = bucket.reserve(data.len());
                if !wait.is_zero() {
                    arm_sleep_slot(&mut self.sleep, wait);
                }
            }
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Sleeps for a single half-RTT delay sample on plain HTTP/1.1 requests matching a throttle rule.
pub async fn sleep_half_rtt(handle: &CompiledThrottleHandle) {
    let delay = handle.sample_half_rtt_delay(DELAY_SEED_SEQ.fetch_add(1, Ordering::Relaxed));
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}
