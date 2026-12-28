#![forbid(unsafe_code)]
//! Zero-`unsafe`, minimal-dependency async HTTP/1.1, SSE, RFC 6455 WebSocket, pure-Rust
//! DEFLATE/gzip, TLS, and strict WHATWG URL stack over `tokio` + `rustls`.
//!
//! `barehttp` replaces `hyper`, `reqwest`, `tungstenite`, `flate2`, `url`, and `http` with a
//! small, auditable codebase built directly on `tokio`, `rustls`, and `aws-lc-rs`.

pub mod gzip;
pub mod headers;
pub mod http;
pub mod tls;
pub mod url;
pub mod ws;

pub use headers::{HeaderMap, HeaderName, HeaderValue, InvalidHeader, Method, StatusCode, header};
pub use http::{
    Client, ClientBuilder, DEFAULT_MAX_BODY_BYTES, Error, ErrorKind, IntoUrl, Proxy,
    RedirectAction, RedirectAttempt, RedirectPolicy, Request, RequestBuilder, Response, redirect,
};
pub use tls::{Certificate, MaybeTlsStream, pinned_client_config, platform_client_config};
pub use url::{Host, ParseError, Url};

/// Computes the SHA-256 digest of `bytes` using AWS-LC.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Computes the lowercase hex-encoded SHA-256 digest of `bytes` using AWS-LC.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Fills `out` with cryptographically secure random bytes from AWS-LC.
pub fn random_bytes(out: &mut [u8]) -> Result<(), &'static str> {
    aws_lc_rs::rand::fill(out).map_err(|_| "AWS-LC CSPRNG failure")
}

/// Polls `fut` once immediately without registering a waker.
pub fn now_or_never<F: std::future::Future>(fut: F) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(val) => Some(val),
        std::task::Poll::Pending => None,
    }
}

/// Polls `fut` inside `std::panic::catch_unwind`, returning `Err(payload)` if polling panics.
pub fn catch_unwind<F>(fut: F) -> CatchUnwind<F>
where
    F: std::future::Future + std::panic::UnwindSafe,
{
    CatchUnwind(Box::pin(fut))
}

pub struct CatchUnwind<F>(std::pin::Pin<Box<F>>);

impl<F> std::future::Future for CatchUnwind<F>
where
    F: std::future::Future + std::panic::UnwindSafe,
{
    type Output = Result<F::Output, Box<dyn std::any::Any + Send>>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let inner = self.0.as_mut();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(val)) => std::task::Poll::Ready(Ok(val)),
            Err(err) => std::task::Poll::Ready(Err(err)),
        }
    }
}
