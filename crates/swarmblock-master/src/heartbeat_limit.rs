//! Size limit of the heartbeat request, checked before the message is decoded.
//!
//! The client service has one decoding limit for all its calls (`max_push_bytes` + 16 KiB, up to
//! about 16 MiB). A heartbeat carries at most 20 small cases, so a legitimate one is well below
//! 2 KiB. With the shared limit, a client with a valid certificate could make the master decode
//! about 25 MiB per request, before the case count and the rate limit apply.
//!
//! [`HeartbeatSizeLimit`] wraps the client service. It reads the body of a `Heartbeat` request up
//! to [`MAX_HEARTBEAT_BODY_LEN`] bytes and answers a larger one with `RESOURCE_EXHAUSTED` without
//! handing it to the generated decoder. All other calls pass through unchanged.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use tonic::body::Body;
use tonic::codegen::{http, Service};
use tonic::server::NamedService;
use tonic::Status;

/// Largest gRPC message of a heartbeat. A legitimate report is under 2 KiB.
pub const MAX_HEARTBEAT_MESSAGE_LEN: usize = 16 * 1024;
/// Largest request body: the message and its 5-byte gRPC message prefix (flag and length).
pub const MAX_HEARTBEAT_BODY_LEN: usize = MAX_HEARTBEAT_MESSAGE_LEN + 5;

/// Name of the heartbeat method within the service (last path segment).
const HEARTBEAT_METHOD: &str = "Heartbeat";

/// Wraps a gRPC service; only the `Heartbeat` method gets the smaller request limit.
#[derive(Debug, Clone)]
pub struct HeartbeatSizeLimit<S> {
    inner: S,
    /// Full path of the heartbeat method, `/<service>/Heartbeat`.
    path: Arc<str>,
}

impl<S: NamedService> HeartbeatSizeLimit<S> {
    /// Wraps `inner`, the service the heartbeat method belongs to.
    #[must_use]
    pub fn new(inner: S) -> Self {
        let path = format!("/{}/{HEARTBEAT_METHOD}", S::NAME).into();
        Self { inner, path }
    }
}

impl<S: NamedService> NamedService for HeartbeatSizeLimit<S> {
    const NAME: &'static str = S::NAME;
}

impl<S> Service<http::Request<Body>> for HeartbeatSizeLimit<S>
where
    S: Service<http::Request<Body>, Response = http::Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        // Standard tower pattern: the ready clone is kept in `self`, the used one is called.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        if req.uri().path() != &*self.path {
            return Box::pin(async move { inner.call(req).await });
        }
        let path = Arc::clone(&self.path);
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            match Limited::new(body, MAX_HEARTBEAT_BODY_LEN).collect().await {
                Ok(collected) => {
                    let body = Body::new(Full::new(collected.to_bytes()));
                    inner.call(http::Request::from_parts(parts, body)).await
                }
                Err(e) if e.is::<LengthLimitError>() => {
                    crate::metrics::heartbeat_rejected("too_large");
                    tracing::warn!(
                        path = &*path,
                        limit = MAX_HEARTBEAT_BODY_LEN,
                        "heartbeat rejected: request larger than the heartbeat limit"
                    );
                    Ok(Status::resource_exhausted("heartbeat too large").into_http())
                }
                Err(e) => {
                    tracing::warn!(error = %e, path = &*path, "heartbeat body cannot be read");
                    Ok(Status::cancelled("request body cannot be read").into_http())
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Stands in for the client service: counts the calls and echoes the request body.
    #[derive(Clone, Default)]
    struct Echo {
        calls: Arc<AtomicUsize>,
    }

    impl NamedService for Echo {
        const NAME: &'static str = "swarmblock.v1.ClientService";
    }

    impl Service<http::Request<Body>> for Echo {
        type Response = http::Response<Body>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<Body>) -> Self::Future {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                Ok(http::Response::new(Body::new(Full::new(bytes))))
            })
        }
    }

    fn request(path: &str, len: usize) -> http::Request<Body> {
        http::Request::builder()
            .uri(path)
            .body(Body::new(Full::new(vec![7u8; len].into())))
            .unwrap()
    }

    async fn body_len(resp: http::Response<Body>) -> usize {
        resp.into_body().collect().await.unwrap().to_bytes().len()
    }

    const HEARTBEAT: &str = "/swarmblock.v1.ClientService/Heartbeat";

    #[tokio::test]
    async fn oversized_heartbeat_is_rejected_before_the_inner_service_runs() {
        let echo = Echo::default();
        let calls = Arc::clone(&echo.calls);
        let mut svc = HeartbeatSizeLimit::new(echo);
        let resp = svc
            .call(request(HEARTBEAT, MAX_HEARTBEAT_BODY_LEN + 1))
            .await
            .unwrap();
        let status = Status::from_header_map(resp.headers()).expect("grpc status");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn heartbeat_at_the_limit_reaches_the_inner_service_unchanged() {
        let echo = Echo::default();
        let calls = Arc::clone(&echo.calls);
        let mut svc = HeartbeatSizeLimit::new(echo);
        let resp = svc
            .call(request(HEARTBEAT, MAX_HEARTBEAT_BODY_LEN))
            .await
            .unwrap();
        assert!(Status::from_header_map(resp.headers()).is_none());
        assert_eq!(body_len(resp).await, MAX_HEARTBEAT_BODY_LEN);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn other_methods_keep_the_larger_limit() {
        let echo = Echo::default();
        let calls = Arc::clone(&echo.calls);
        let mut svc = HeartbeatSizeLimit::new(echo);
        let big = MAX_HEARTBEAT_BODY_LEN * 10;
        let resp = svc
            .call(request("/swarmblock.v1.ClientService/PushSignals", big))
            .await
            .unwrap();
        assert_eq!(body_len(resp).await, big);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
