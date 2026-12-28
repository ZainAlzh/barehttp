//! Pure-Rust HTTP/1.1 client with keep-alive pooling, streaming chunk reads, gzip decompression,
//! proxy support (HTTP absolute-form and HTTPS `CONNECT`), configurable redirect policies, and
//! pinned or platform TLS.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::gzip;
use crate::headers::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use crate::tls::{self, Certificate, MaybeTlsStream};
use crate::url::Url;

/// Maximum response header block size (64 KiB).
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Maximum number of response headers.
const MAX_HEADERS: usize = 128;
/// Default safety cap on response body bytes (both wire and decompressed, 128 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum idle connections retained per `(scheme, host, port, proxy)` key.
const MAX_IDLE_PER_HOST: usize = 8;

/// Error kind for HTTP client operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Builder,
    Url,
    Connect,
    Timeout,
    Redirect,
    Status,
    Body,
    Decode,
    Request,
}

/// An HTTP client error with structured classification matching `reqwest::Error` predicates.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    status: Option<StatusCode>,
    message: String,
    /// A body refused at the request's byte cap (on the wire, compressed, or decoded).
    over_limit: bool,
}

impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            status: None,
            message: message.into(),
            over_limit: false,
        }
    }

    /// A body refused at its byte cap: `kind` and `message` as before, and
    /// [`is_over_limit`](Self::is_over_limit).
    fn over_limit(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            over_limit: true,
            ..Self::new(kind, message)
        }
    }

    fn with_status(status: StatusCode, url: &Url) -> Self {
        let kind_word = if status.is_client_error() {
            "client error"
        } else if status.is_server_error() {
            "server error"
        } else {
            "error"
        };
        Self {
            kind: ErrorKind::Status,
            status: Some(status),
            message: format!("HTTP status {kind_word} ({status}) for url ({url})"),
            over_limit: false,
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == ErrorKind::Timeout
    }

    pub fn is_connect(&self) -> bool {
        self.kind == ErrorKind::Connect
    }

    pub fn is_body(&self) -> bool {
        self.kind == ErrorKind::Body
    }

    pub fn is_decode(&self) -> bool {
        self.kind == ErrorKind::Decode
    }

    pub fn is_status(&self) -> bool {
        self.kind == ErrorKind::Status
    }

    pub fn is_request(&self) -> bool {
        self.kind == ErrorKind::Request
    }

    /// The body was refused at the request's byte cap ([`RequestBuilder::max_body_bytes`], or
    /// the client's): past it on the wire, compressed, or once decoded. A caller with a budget of
    /// its own words this refusal as its own.
    pub fn is_over_limit(&self) -> bool {
        self.over_limit
    }

    pub fn status(&self) -> Option<StatusCode> {
        self.status
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// An explicit HTTP proxy address.
#[derive(Debug, Clone)]
pub struct Proxy {
    url: Url,
}

impl Proxy {
    /// Routes all HTTP and HTTPS requests through `proxy_url` (`http://host:port`).
    pub fn all(proxy_url: impl AsRef<str>) -> Result<Self, Error> {
        let url = Url::parse(proxy_url.as_ref())
            .map_err(|e| Error::new(ErrorKind::Builder, format!("invalid proxy URL: {e}")))?;
        if url.scheme() != "http" {
            return Err(Error::new(
                ErrorKind::Builder,
                "only http:// proxies are supported",
            ));
        }
        Ok(Self { url })
    }
}

/// Information passed to a custom redirect callback.
pub struct RedirectAttempt<'a> {
    status: StatusCode,
    next: &'a Url,
    previous: &'a [Url],
}

impl<'a> RedirectAttempt<'a> {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn url(&self) -> &'a Url {
        self.next
    }

    pub fn previous(&self) -> &'a [Url] {
        self.previous
    }

    pub fn follow(self) -> RedirectAction {
        RedirectAction::Follow
    }

    pub fn stop(self) -> RedirectAction {
        RedirectAction::Stop
    }

    pub fn error(self, msg: impl Into<String>) -> RedirectAction {
        RedirectAction::Error(msg.into())
    }
}

/// Decision returned by a custom redirect callback.
#[derive(Debug, Clone)]
pub enum RedirectAction {
    Follow,
    Stop,
    Error(String),
}

type CustomRedirectFn = Arc<dyn Fn(RedirectAttempt<'_>) -> RedirectAction + Send + Sync>;

/// Redirect policy for [`Client`].
#[derive(Clone)]
pub enum RedirectPolicy {
    None,
    Limited(usize),
    Custom(CustomRedirectFn),
}

impl RedirectPolicy {
    pub fn none() -> Self {
        Self::None
    }

    pub fn limited(max: usize) -> Self {
        Self::Limited(max)
    }

    pub fn custom<F>(policy: F) -> Self
    where
        F: Fn(RedirectAttempt<'_>) -> RedirectAction + Send + Sync + 'static,
    {
        Self::Custom(Arc::new(policy))
    }

    fn decide(&self, status: StatusCode, next: &Url, previous: &[Url]) -> RedirectAction {
        match self {
            RedirectPolicy::None => RedirectAction::Stop,
            RedirectPolicy::Limited(max) => {
                if previous.len() >= *max {
                    RedirectAction::Error("too many redirects".into())
                } else {
                    RedirectAction::Follow
                }
            }
            RedirectPolicy::Custom(f) => f(RedirectAttempt {
                status,
                next,
                previous,
            }),
        }
    }
}

/// Re-exported module namespace matching `reqwest::redirect::Policy`.
pub mod redirect {
    pub use super::RedirectPolicy as Policy;
}

#[derive(Clone)]
enum ProxyConfig {
    Env,
    None,
    Explicit(Box<Proxy>),
}

/// Builder for [`Client`].
pub struct ClientBuilder {
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    pool_idle_timeout: Duration,
    max_body_bytes: usize,
    user_agent: Option<String>,
    default_headers: HeaderMap,
    redirect: RedirectPolicy,
    proxy: ProxyConfig,
    pinned_certs: Option<Vec<Certificate>>,
    overrides: HashMap<String, std::net::SocketAddr>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self {
            timeout: None,
            connect_timeout: None,
            pool_idle_timeout: Duration::from_secs(60),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            user_agent: None,
            default_headers: HeaderMap::new(),
            redirect: RedirectPolicy::Limited(10),
            proxy: ProxyConfig::Env,
            pinned_certs: None,
            overrides: HashMap::new(),
        }
    }
}

impl ClientBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    pub fn pool_idle_timeout(mut self, timeout: Duration) -> Self {
        self.pool_idle_timeout = timeout;
        self
    }

    /// Sets the default maximum response body size in bytes (wire and decompressed) for requests
    /// made by this client.
    pub fn max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_body_bytes = max_bytes;
        self
    }

    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        self.default_headers = headers;
        self
    }

    pub fn redirect(mut self, policy: RedirectPolicy) -> Self {
        self.redirect = policy;
        self
    }

    pub fn proxy(mut self, proxy: Proxy) -> Self {
        self.proxy = ProxyConfig::Explicit(Box::new(proxy));
        self
    }

    pub fn no_proxy(mut self) -> Self {
        self.proxy = ProxyConfig::None;
        self
    }

    /// Trust only the supplied DER certificates (empty iterator trusts nothing — fails closed).
    pub fn tls_certs_only(mut self, certs: impl IntoIterator<Item = Certificate>) -> Self {
        self.pinned_certs = Some(certs.into_iter().collect());
        self
    }

    /// Override DNS resolution for `domain` with `addr` (testing).
    pub fn resolve(mut self, domain: impl Into<String>, addr: std::net::SocketAddr) -> Self {
        self.overrides
            .insert(domain.into().to_ascii_lowercase(), addr);
        self
    }

    pub fn build(self) -> Result<Client, Error> {
        let user_agent = match self.user_agent {
            Some(ua) => Some(
                HeaderValue::from_str(&ua)
                    .map_err(|_| Error::new(ErrorKind::Builder, "invalid User-Agent header"))?,
            ),
            None => None,
        };
        let tls_config = match self.pinned_certs {
            Some(certs) => {
                tls::pinned_client_config(certs).map_err(|e| Error::new(ErrorKind::Builder, e))?
            }
            None => tls::platform_client_config().map_err(|e| Error::new(ErrorKind::Builder, e))?,
        };
        Ok(Client {
            inner: Arc::new(ClientInner {
                timeout: self.timeout,
                connect_timeout: self.connect_timeout,
                pool_idle_timeout: self.pool_idle_timeout,
                max_body_bytes: self.max_body_bytes,
                user_agent,
                default_headers: self.default_headers,
                redirect: self.redirect,
                proxy: self.proxy,
                tls_config,
                overrides: self.overrides,
                pool: Arc::new(ConnPool::new(self.pool_idle_timeout)),
            }),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    scheme: String,
    host: String,
    port: u16,
    proxy: Option<(String, u16)>,
}

struct IdleConn {
    stream: MaybeTlsStream,
    idle_since: Instant,
}

struct ConnPool {
    idle_timeout: Duration,
    conns: Mutex<HashMap<PoolKey, Vec<IdleConn>>>,
}

impl ConnPool {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            idle_timeout,
            conns: Mutex::new(HashMap::new()),
        }
    }

    /// The newest idle connection for `key` that is inside the idle timeout and still open,
    /// dropping the ones that are not.
    fn take(&self, key: &PoolKey) -> Option<MaybeTlsStream> {
        let mut guard = self.conns.lock().unwrap_or_else(|p| p.into_inner());
        let list = guard.get_mut(key)?;
        let now = Instant::now();
        while let Some(mut entry) = list.pop() {
            if now.duration_since(entry.idle_since) < self.idle_timeout
                && idle_and_open(&mut entry.stream)
            {
                return Some(entry.stream);
            }
        }
        if list.is_empty() {
            guard.remove(key);
        }
        None
    }

    fn put(&self, key: PoolKey, stream: MaybeTlsStream) {
        if self.idle_timeout.is_zero() {
            return;
        }
        let mut guard = self.conns.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        if guard.len() > 64 {
            let idle_timeout = self.idle_timeout;
            guard.retain(|_, entries| {
                entries.retain(|e| now.duration_since(e.idle_since) < idle_timeout);
                !entries.is_empty()
            });
        }
        let list = guard.entry(key).or_default();
        list.retain(|e| now.duration_since(e.idle_since) < self.idle_timeout);
        if list.len() < MAX_IDLE_PER_HOST {
            list.push(IdleConn {
                stream,
                idle_since: now,
            });
        }
    }
}

/// Checks whether an idle pooled connection is still open and free of unsolicited application
/// data without blocking.
///
/// For plain TCP, a single non-blocking `poll_peek` confirms the socket is quiet (`Pending`).
/// For TLS, a `Pending` peek means quiet and open; if bytes are waiting on the TCP socket, they
/// are drained non-blockingly into `rustls` so legitimate TLS 1.3 post-handshake records
/// (`NewSessionTicket`, `KeyUpdate`) keep the pooled connection alive while TLS `close_notify`
/// alerts and unsolicited plaintext bytes still cause immediate eviction.
fn idle_and_open(stream: &mut MaybeTlsStream) -> bool {
    const MAX_POST_HANDSHAKE_DRAIN: usize = 16 * 1024;
    match stream {
        MaybeTlsStream::Plain(tcp) => {
            let mut byte = [0u8; 1];
            let mut buf = tokio::io::ReadBuf::new(&mut byte);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            tcp.poll_peek(&mut cx, &mut buf).is_pending()
        }
        MaybeTlsStream::Tls(tls) => {
            let (tcp, conn) = tls.get_mut();
            // Check already-buffered TLS state first: a server can piggyback a TLS `close_notify`
            // (without TCP FIN) or unsolicited data into the same TCP segment drained during the
            // prior response read.
            match conn.process_new_packets() {
                Ok(state) => {
                    if state.peer_has_closed() || state.plaintext_bytes_to_read() > 0 {
                        return false;
                    }
                }
                Err(_) => return false,
            }
            let mut byte = [0u8; 1];
            let mut buf = tokio::io::ReadBuf::new(&mut byte);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match tcp.poll_peek(&mut cx, &mut buf) {
                std::task::Poll::Pending => true,
                std::task::Poll::Ready(Ok(0)) | std::task::Poll::Ready(Err(_)) => false,
                std::task::Poll::Ready(Ok(_)) => {
                    let mut raw = [0u8; 4096];
                    let mut total = 0usize;
                    loop {
                        if total >= MAX_POST_HANDSHAKE_DRAIN {
                            return false;
                        }
                        match tcp.try_read(&mut raw) {
                            Ok(0) => return false,
                            Ok(n) => {
                                total += n;
                                let mut slice = &raw[..n];
                                while !slice.is_empty() {
                                    match conn.read_tls(&mut slice) {
                                        Ok(0) | Err(_) => return false,
                                        Ok(_) => {}
                                    }
                                    match conn.process_new_packets() {
                                        Ok(state) => {
                                            if state.peer_has_closed()
                                                || state.plaintext_bytes_to_read() > 0
                                            {
                                                return false;
                                            }
                                        }
                                        Err(_) => return false,
                                    }
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                            Err(_) => return false,
                        }
                    }
                }
            }
        }
    }
}

struct ClientInner {
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    #[allow(dead_code)]
    pool_idle_timeout: Duration,
    max_body_bytes: usize,
    user_agent: Option<HeaderValue>,
    default_headers: HeaderMap,
    redirect: RedirectPolicy,
    proxy: ProxyConfig,
    tls_config: Arc<ClientConfig>,
    overrides: HashMap<String, std::net::SocketAddr>,
    pool: Arc<ConnPool>,
}

/// Reusable async HTTP/1.1 client with internal connection pooling.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub fn new() -> Self {
        Self::builder().build().expect("default HTTP client")
    }

    pub fn request(&self, method: Method, url: impl IntoUrl) -> RequestBuilder {
        RequestBuilder {
            client: self.clone(),
            method,
            url: url.into_url(),
            headers: HeaderMap::new(),
            body: Vec::new(),
            timeout: None,
            max_body_bytes: None,
            header_err: None,
        }
    }

    pub fn get(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::Get, url)
    }

    pub fn post(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::Post, url)
    }

    pub fn put(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::Put, url)
    }

    pub fn delete(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::Delete, url)
    }

    pub fn head(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::Head, url)
    }

    pub async fn execute(&self, request: Request) -> Result<Response, Error> {
        let timeout = request.timeout.or(self.inner.timeout);
        let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
        let fut = self.execute_inner(request, deadline);
        match deadline {
            Some(dl) => tokio::time::timeout_at(dl, fut)
                .await
                .map_err(|_| Error::new(ErrorKind::Timeout, "operation timed out"))?,
            None => fut.await,
        }
    }

    async fn execute_inner(
        &self,
        mut request: Request,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Response, Error> {
        // Merge client-level default headers and User-Agent once before redirects so cross-origin
        // redirect stripping removes sensitive default headers too and never re-emits them.
        for (name, val) in self.inner.default_headers.iter() {
            if !request.headers.contains_key(name.as_str()) {
                request.headers.insert(name.clone(), val.clone());
            }
        }
        if !request.headers.contains_key(header::USER_AGENT)
            && let Some(ua) = &self.inner.user_agent
        {
            request
                .headers
                .insert(HeaderName::from_static(header::USER_AGENT), ua.clone());
        }

        let mut previous: Vec<Url> = Vec::new();
        loop {
            let resp = self.send_once(&request, deadline).await?;
            if resp.status.is_redirection()
                && let Some(loc) = resp
                    .headers
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
            {
                let next_url = request.url.join(loc).map_err(|e| {
                    Error::new(ErrorKind::Redirect, format!("invalid redirect URL: {e}"))
                })?;
                match self
                    .inner
                    .redirect
                    .decide(resp.status, &next_url, &previous)
                {
                    RedirectAction::Stop => return Ok(resp),
                    RedirectAction::Error(msg) => {
                        return Err(Error::new(ErrorKind::Redirect, msg));
                    }
                    RedirectAction::Follow => {
                        let cross_origin = !request.url.same_origin(&next_url);
                        previous.push(request.url.clone());
                        request.url = next_url;
                        if cross_origin {
                            request.headers.retain(|k, v| {
                                !v.is_sensitive()
                                    && !matches!(
                                        k.as_str(),
                                        header::AUTHORIZATION
                                            | header::PROXY_AUTHORIZATION
                                            | header::HOST
                                            | "cookie"
                                    )
                            });
                        }
                        if matches!(resp.status.as_u16(), 301..=303)
                            && !matches!(request.method, Method::Get | Method::Head)
                        {
                            request.method = Method::Get;
                            request.body.clear();
                            request.headers.remove(header::CONTENT_LENGTH);
                            request.headers.remove(header::CONTENT_TYPE);
                        }
                        continue;
                    }
                }
            }
            return Ok(resp);
        }
    }

    async fn send_once(
        &self,
        request: &Request,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Response, Error> {
        let scheme = request.url.scheme();
        if !matches!(scheme, "http" | "https") {
            return Err(Error::new(
                ErrorKind::Url,
                format!("unsupported scheme: {scheme}"),
            ));
        }
        let (host, port) = request
            .url
            .connect_target()
            .map_err(|e| Error::new(ErrorKind::Url, e.to_string()))?;
        let proxy = self.resolve_proxy(&request.url);
        let proxy_key = match &proxy {
            Some(p) => Some(
                p.connect_target()
                    .map_err(|e| Error::new(ErrorKind::Connect, format!("invalid proxy: {e}")))?,
            ),
            None => None,
        };
        let pool_key = PoolKey {
            scheme: scheme.to_owned(),
            host: host.clone(),
            port,
            proxy: proxy_key.clone(),
        };

        let proxy_auth = proxy.as_ref().and_then(proxy_basic_auth);
        let wire_head = self.encode_request(
            request,
            scheme == "http" && proxy.is_some(),
            if scheme == "http" {
                proxy_auth.as_deref()
            } else {
                None
            },
        )?;

        // Try a pooled keep-alive connection first (the pool drops one the peer has already
        // closed, before anything is written to it); if the server closes it as the request goes
        // out, fall back once to a fresh connection only for idempotent methods so non-idempotent
        // mutations (such as rotating refresh token POSTs) are never silently sent twice.
        if let Some(stream) = self.inner.pool.take(&pool_key) {
            match send_and_read_head(stream, &wire_head, &request.body).await {
                Ok(parsed) => {
                    return self.build_response(parsed, request, pool_key, deadline);
                }
                Err(WireHeadErr::RetryableIdle) if request.method.is_idempotent() => {}
                Err(WireHeadErr::RetryableIdle) => {
                    return Err(Error::new(
                        ErrorKind::Body,
                        "connection closed before response",
                    ));
                }
                Err(WireHeadErr::Fatal(err)) => return Err(err),
            }
        }

        let stream = self
            .dial(
                scheme,
                &host,
                port,
                proxy_key.as_ref(),
                proxy_auth.as_deref(),
            )
            .await?;
        match send_and_read_head(stream, &wire_head, &request.body).await {
            Ok(parsed) => self.build_response(parsed, request, pool_key, deadline),
            Err(WireHeadErr::RetryableIdle) => Err(Error::new(
                ErrorKind::Body,
                "connection closed before response",
            )),
            Err(WireHeadErr::Fatal(err)) => Err(err),
        }
    }

    fn resolve_proxy(&self, target: &Url) -> Option<Url> {
        match &self.inner.proxy {
            ProxyConfig::None => None,
            ProxyConfig::Explicit(p) => Some(p.url.clone()),
            ProxyConfig::Env => env_proxy_for(target),
        }
    }

    async fn dial(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        proxy: Option<&(String, u16)>,
        proxy_auth: Option<&str>,
    ) -> Result<MaybeTlsStream, Error> {
        let connect_timeout = self.inner.connect_timeout;
        let dial_fut = self.dial_inner(scheme, host, port, proxy, proxy_auth);
        match connect_timeout {
            Some(dur) => tokio::time::timeout(dur, dial_fut)
                .await
                .map_err(|_| Error::new(ErrorKind::Timeout, "connect timed out"))?,
            None => dial_fut.await,
        }
    }

    async fn dial_inner(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        proxy: Option<&(String, u16)>,
        proxy_auth: Option<&str>,
    ) -> Result<MaybeTlsStream, Error> {
        let overrides = &self.inner.overrides;
        let dial_tcp = |h: String, p: u16| async move {
            let override_addr = overrides.get(&h.to_ascii_lowercase()).copied();
            let tcp = match override_addr {
                Some(addr) => TcpStream::connect(addr).await,
                None => TcpStream::connect((h.as_str(), p)).await,
            }
            .map_err(|e| Error::new(ErrorKind::Connect, format!("connect error: {e}")))?;
            let _ = tcp.set_nodelay(true);
            Ok::<_, Error>(tcp)
        };

        if let Some((proxy_host, proxy_port)) = proxy {
            let mut tcp = dial_tcp(proxy_host.clone(), *proxy_port).await?;
            if scheme == "https" {
                let authority = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
                if let Some(auth) = proxy_auth {
                    req.push_str("Proxy-Authorization: ");
                    req.push_str(auth);
                    req.push_str("\r\n");
                }
                req.push_str("\r\n");
                tcp.write_all(req.as_bytes()).await.map_err(|e| {
                    Error::new(ErrorKind::Connect, format!("proxy write error: {e}"))
                })?;
                let (status, _, leftover) = read_head_bytes(&mut tcp).await.map_err(|e| {
                    Error::new(ErrorKind::Connect, format!("proxy CONNECT error: {e}"))
                })?;
                if !status.is_success() {
                    return Err(Error::new(
                        ErrorKind::Connect,
                        format!("proxy CONNECT refused with HTTP {}", status.as_u16()),
                    ));
                }
                if !leftover.is_empty() {
                    return Err(Error::new(
                        ErrorKind::Connect,
                        "proxy sent unexpected data after CONNECT response",
                    ));
                }
                let tls = tls::connect_tls(tcp, host, self.inner.tls_config.clone())
                    .await
                    .map_err(|e| Error::new(ErrorKind::Connect, format!("TLS error: {e}")))?;
                return Ok(MaybeTlsStream::Tls(Box::new(tls)));
            }
            return Ok(MaybeTlsStream::Plain(tcp));
        }

        let tcp = dial_tcp(host.to_owned(), port).await?;
        if scheme == "https" {
            let tls = tls::connect_tls(tcp, host, self.inner.tls_config.clone())
                .await
                .map_err(|e| Error::new(ErrorKind::Connect, format!("TLS error: {e}")))?;
            Ok(MaybeTlsStream::Tls(Box::new(tls)))
        } else {
            Ok(MaybeTlsStream::Plain(tcp))
        }
    }

    fn encode_request(
        &self,
        request: &Request,
        use_absolute_target: bool,
        proxy_auth: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        if !request.method.is_valid() {
            return Err(Error::new(ErrorKind::Request, "invalid HTTP method"));
        }
        let target = if use_absolute_target {
            request
                .url
                .absolute_request_target()
                .map_err(|e| Error::new(ErrorKind::Url, e.to_string()))?
        } else {
            request.url.request_target()
        };
        if target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(Error::new(ErrorKind::Url, "invalid HTTP request target"));
        }
        let host_hdr = request
            .url
            .host_header()
            .map_err(|e| Error::new(ErrorKind::Url, e.to_string()))?;

        let mut head = Vec::with_capacity(256);
        head.extend_from_slice(request.method.as_str().as_bytes());
        head.push(b' ');
        head.extend_from_slice(target.as_bytes());
        head.extend_from_slice(b" HTTP/1.1\r\n");

        if !request.headers.contains_key(header::HOST) {
            head.extend_from_slice(b"host: ");
            head.extend_from_slice(host_hdr.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        if let Some(auth) = proxy_auth
            && !request.headers.contains_key(header::PROXY_AUTHORIZATION)
        {
            head.extend_from_slice(b"proxy-authorization: ");
            head.extend_from_slice(auth.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        if !request.headers.contains_key(header::ACCEPT_ENCODING) {
            head.extend_from_slice(b"accept-encoding: gzip\r\n");
        }
        if !request.headers.contains_key(header::CONNECTION) {
            head.extend_from_slice(b"connection: keep-alive\r\n");
        }
        if !request.headers.contains_key(header::CONTENT_LENGTH)
            && (!request.body.is_empty()
                || matches!(request.method, Method::Post | Method::Put | Method::Patch))
        {
            head.extend_from_slice(b"content-length: ");
            head.extend_from_slice(request.body.len().to_string().as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        for (name, val) in request.headers.iter() {
            head.extend_from_slice(name.as_str().as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(val.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        Ok(head)
    }

    fn build_response(
        &self,
        parsed: ParsedHead,
        request: &Request,
        pool_key: PoolKey,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Response, Error> {
        let server_close = parsed.headers.get_all(header::CONNECTION).any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            })
        });
        let server_keep_alive = parsed.headers.get_all(header::CONNECTION).any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("keep-alive"))
            })
        });
        let req_close = request.headers.get_all(header::CONNECTION).any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            })
        });
        // HTTP/1.1 keeps connections alive by default; HTTP/1.0 closes unless explicitly keep-alive.
        let keep_alive = if parsed.http_11 {
            !server_close && !req_close
        } else {
            server_keep_alive && !server_close && !req_close
        };

        let mut last_ce: Option<&str> = None;
        for v in parsed.headers.get_all(header::CONTENT_ENCODING) {
            if let Ok(s) = v.to_str() {
                for tok in s.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        last_ce = Some(t);
                    }
                }
            }
        }
        // Only auto-decompress when gzip/x-gzip is the outermost (final) content coding.
        let is_gzip = last_ce
            .is_some_and(|t| t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip"));

        let no_body = request.method == Method::Head
            || matches!(parsed.status.as_u16(), 100..=199 | 204 | 304);

        let mut has_te = false;
        let mut last_te: Option<&str> = None;
        for v in parsed.headers.get_all(header::TRANSFER_ENCODING) {
            if let Ok(s) = v.to_str() {
                for tok in s.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        has_te = true;
                        last_te = Some(t);
                    }
                }
            }
        }
        // RFC 9112 §6.3: chunked framing applies only when chunked is the final transfer coding.
        let is_chunked = last_te.is_some_and(|t| t.eq_ignore_ascii_case("chunked"));
        let has_cl = parsed.headers.contains_key(header::CONTENT_LENGTH);
        // Never reuse a connection when both Transfer-Encoding and Content-Length are present
        // (RFC 9112 §6.3 anti-smuggling defense).
        let keep_alive = keep_alive && !(has_te && has_cl);

        let wire_content_length = if !has_te {
            parse_content_length(&parsed.headers)?
        } else {
            None
        };

        let mode = if no_body {
            BodyMode::Empty
        } else if is_chunked {
            BodyMode::Chunked(ChunkedState::SizeLine)
        } else if let Some(len) = wire_content_length {
            BodyMode::Fixed(len)
        } else {
            BodyMode::UntilEof
        };

        let max_body_bytes = request.max_body_bytes.unwrap_or(self.inner.max_body_bytes);

        let mut raw = RawBody {
            stream: Some(parsed.stream),
            buf: parsed.leftover,
            mode,
            keep_alive,
            pool: Some((self.inner.pool.clone(), pool_key)),
            deadline,
            max_body_bytes,
            bytes_read: 0,
        };
        if matches!(raw.mode, BodyMode::Empty | BodyMode::Fixed(0)) {
            raw.finish_to_pool();
        }

        let content_length = if is_gzip { None } else { wire_content_length };
        let body = if is_gzip && !no_body {
            ResponseBody::GzipPending(raw)
        } else {
            ResponseBody::Plain(raw)
        };

        Ok(Response {
            url: request.url.clone(),
            status: parsed.status,
            headers: parsed.headers,
            content_length,
            max_body_bytes,
            body,
        })
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// Trait for values convertible to a [`Url`].
pub trait IntoUrl {
    fn into_url(self) -> Result<Url, Error>;
}

impl IntoUrl for Url {
    fn into_url(self) -> Result<Url, Error> {
        Ok(self)
    }
}

impl IntoUrl for &Url {
    fn into_url(self) -> Result<Url, Error> {
        Ok(self.clone())
    }
}

impl IntoUrl for &str {
    fn into_url(self) -> Result<Url, Error> {
        Url::parse(self).map_err(|e| Error::new(ErrorKind::Url, e.to_string()))
    }
}

impl IntoUrl for String {
    fn into_url(self) -> Result<Url, Error> {
        Url::parse(&self).map_err(|e| Error::new(ErrorKind::Url, e.to_string()))
    }
}

impl IntoUrl for &String {
    fn into_url(self) -> Result<Url, Error> {
        Url::parse(self).map_err(|e| Error::new(ErrorKind::Url, e.to_string()))
    }
}

/// A built HTTP request ready for execution.
#[derive(Clone)]
pub struct Request {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Vec<u8>,
    timeout: Option<Duration>,
    max_body_bytes: Option<usize>,
}

impl Request {
    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub fn max_body_bytes(&self) -> Option<usize> {
        self.max_body_bytes
    }
}

/// Ergonomic builder for an HTTP request.
pub struct RequestBuilder {
    client: Client,
    method: Method,
    url: Result<Url, Error>,
    headers: HeaderMap,
    body: Vec<u8>,
    timeout: Option<Duration>,
    max_body_bytes: Option<usize>,
    header_err: Option<Error>,
}

impl RequestBuilder {
    pub fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        V: TryInto<HeaderValue>,
    {
        match (key.try_into(), value.try_into()) {
            (Ok(k), Ok(v)) => self.headers.insert(k, v),
            _ => {
                if self.header_err.is_none() {
                    self.header_err = Some(Error::new(ErrorKind::Request, "invalid HTTP header"));
                }
            }
        }
        self
    }

    pub fn bearer_auth(mut self, token: impl fmt::Display) -> Self {
        match HeaderValue::from_str(&format!("Bearer {token}")) {
            Ok(mut v) => {
                v.set_sensitive(true);
                self.headers.insert(header::authorization(), v);
            }
            Err(_) => {
                if self.header_err.is_none() {
                    self.header_err = Some(Error::new(ErrorKind::Request, "invalid bearer token"));
                }
            }
        }
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Caps the response body size in bytes (both wire bytes and decompressed gzip output) for
    /// this request, overriding the client's default cap.
    pub fn max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_body_bytes = Some(max_bytes);
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn json<T: Serialize + ?Sized>(mut self, json: &T) -> Self {
        match serde_json::to_vec(json) {
            Ok(bytes) => {
                self.body = bytes;
                self.headers.insert(
                    HeaderName::from_static(header::CONTENT_TYPE),
                    HeaderValue::from_static("application/json"),
                );
            }
            Err(e) => {
                if self.header_err.is_none() {
                    self.header_err = Some(Error::new(
                        ErrorKind::Request,
                        format!("JSON encode error: {e}"),
                    ));
                }
            }
        }
        self
    }

    pub fn try_clone(&self) -> Option<Self> {
        if self.header_err.is_some() {
            return None;
        }
        let url = self.url.as_ref().ok()?.clone();
        Some(Self {
            client: self.client.clone(),
            method: self.method.clone(),
            url: Ok(url),
            headers: self.headers.clone(),
            body: self.body.clone(),
            timeout: self.timeout,
            max_body_bytes: self.max_body_bytes,
            header_err: None,
        })
    }

    pub fn build(self) -> Result<Request, Error> {
        if let Some(err) = self.header_err {
            return Err(err);
        }
        let url = self.url?;
        Ok(Request {
            method: self.method,
            url,
            headers: self.headers,
            body: self.body,
            timeout: self.timeout,
            max_body_bytes: self.max_body_bytes,
        })
    }

    pub async fn send(self) -> Result<Response, Error> {
        let client = self.client.clone();
        let req = self.build()?;
        client.execute(req).await
    }
}

/// An HTTP response whose body streams incrementally.
pub struct Response {
    url: Url,
    status: StatusCode,
    headers: HeaderMap,
    content_length: Option<u64>,
    max_body_bytes: usize,
    body: ResponseBody,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("url", &self.url.as_str())
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish()
    }
}

enum ResponseBody {
    Plain(RawBody),
    GzipPending(RawBody),
    Buffered { data: Vec<u8>, pos: usize },
    Done,
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub fn error_for_status(self) -> Result<Self, Error> {
        if self.status.is_client_error() || self.status.is_server_error() {
            Err(Error::with_status(self.status, &self.url))
        } else {
            Ok(self)
        }
    }

    /// Reads the next chunk of decoded response bytes, or `Ok(None)` at EOF.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match &mut self.body {
            ResponseBody::Done => Ok(None),
            ResponseBody::Plain(raw) => raw.next_chunk().await,
            ResponseBody::Buffered { data, pos } => {
                if *pos >= data.len() {
                    self.body = ResponseBody::Done;
                    return Ok(None);
                }
                let end = (*pos + 64 * 1024).min(data.len());
                let slice = data[*pos..end].to_vec();
                *pos = end;
                Ok(Some(slice))
            }
            ResponseBody::GzipPending(_) => {
                let ResponseBody::GzipPending(raw) =
                    std::mem::replace(&mut self.body, ResponseBody::Done)
                else {
                    unreachable!()
                };
                let max_bytes = self.max_body_bytes;
                let decoded = gunzip_body(raw, max_bytes, max_bytes).await?;
                if decoded.is_empty() {
                    return Ok(None);
                }
                let end = decoded.len().min(64 * 1024);
                let first = decoded[..end].to_vec();
                if end < decoded.len() {
                    self.body = ResponseBody::Buffered {
                        data: decoded,
                        pos: end,
                    };
                }
                Ok(Some(first))
            }
        }
    }

    /// The whole decoded body, refused past the request's byte cap.
    pub async fn bytes(self) -> Result<Vec<u8>, Error> {
        let cap = self.max_body_bytes;
        self.bytes_within(cap).await
    }

    /// The whole decoded body, refused past `limit` bytes or the request's own cap, the lower
    /// ([`Error::is_over_limit`]). A gzip body is inflated no further than that and handed over
    /// as decoded, in one buffer and with no copy; a plain one is read into one buffer reserved
    /// from its declared length, at most 8 MiB up front.
    pub async fn bytes_within(mut self, limit: usize) -> Result<Vec<u8>, Error> {
        let limit = limit.min(self.max_body_bytes);
        let over = || {
            Error::over_limit(
                ErrorKind::Body,
                format!("response body exceeds {limit}-byte limit"),
            )
        };
        match std::mem::replace(&mut self.body, ResponseBody::Done) {
            ResponseBody::Done => Ok(Vec::new()),
            ResponseBody::Buffered { mut data, pos } => {
                data.drain(..pos);
                if data.len() > limit {
                    return Err(over());
                }
                Ok(data)
            }
            ResponseBody::GzipPending(raw) => gunzip_body(raw, self.max_body_bytes, limit).await,
            ResponseBody::Plain(mut raw) => {
                let mut out = Vec::with_capacity(plain_reserve(self.content_length, limit));
                while let Some(c) = raw.next_chunk().await? {
                    if out.len().saturating_add(c.len()) > limit {
                        return Err(over());
                    }
                    out.extend_from_slice(&c);
                }
                Ok(out)
            }
        }
    }

    pub async fn text(self) -> Result<String, Error> {
        let bytes = self.bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub async fn json<T: DeserializeOwned>(self) -> Result<T, Error> {
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| Error::new(ErrorKind::Decode, format!("JSON decode error: {e}")))
    }
}

/// The most a plain body's declared length reserves before any of its bytes arrive; a longer
/// body grows past it as its bytes do.
const PLAIN_RESERVE_MAX: usize = 8 * 1024 * 1024;

/// What a plain body read whole reserves up front: its declared length, never past
/// [`PLAIN_RESERVE_MAX`] (the length is the server's word, not bytes in hand), and nothing for a
/// length past `limit`, which is never read whole.
fn plain_reserve(content_length: Option<u64>, limit: usize) -> usize {
    let declared = content_length.filter(|&n| n <= limit as u64).unwrap_or(0);
    usize::try_from(declared)
        .unwrap_or(0)
        .min(PLAIN_RESERVE_MAX)
}

/// A gzip body read whole (refused past `wire_cap` compressed bytes) and inflated to at most
/// `limit` bytes.
async fn gunzip_body(mut raw: RawBody, wire_cap: usize, limit: usize) -> Result<Vec<u8>, Error> {
    let mut compressed = Vec::new();
    while let Some(c) = raw.next_chunk().await? {
        if compressed.len().saturating_add(c.len()) > wire_cap {
            return Err(Error::over_limit(
                ErrorKind::Decode,
                format!("compressed response exceeds {wire_cap}-byte limit"),
            ));
        }
        compressed.extend_from_slice(&c);
    }
    if compressed.is_empty() {
        return Ok(Vec::new());
    }
    gzip::gunzip_capped(&compressed, limit).map_err(gzip_error)
}

/// A gzip body that would not decode, in the transport's words; one past its output cap is
/// [`Error::is_over_limit`].
fn gzip_error(e: gzip::GzipError) -> Error {
    let message = format!("gzip decode error: {e}");
    if e == gzip::GzipError::OutputLimitExceeded {
        Error::over_limit(ErrorKind::Decode, message)
    } else {
        Error::new(ErrorKind::Decode, message)
    }
}

enum BodyMode {
    Empty,
    Exceeded,
    Fixed(u64),
    Chunked(ChunkedState),
    UntilEof,
}

enum ChunkedState {
    SizeLine,
    Data(usize),
    DataCrlf,
    Trailers(usize),
    Done,
}

struct RawBody<S = MaybeTlsStream> {
    stream: Option<S>,
    buf: Vec<u8>,
    mode: BodyMode,
    keep_alive: bool,
    pool: Option<(Arc<ConnPool>, PoolKey)>,
    deadline: Option<tokio::time::Instant>,
    max_body_bytes: usize,
    bytes_read: usize,
}

impl RawBody<MaybeTlsStream> {
    fn finish_to_pool(&mut self) {
        if self.keep_alive
            && self.buf.is_empty()
            && let (Some(stream), Some((pool, key))) = (self.stream.take(), self.pool.take())
        {
            pool.put(key, stream);
        } else {
            self.stream = None;
        }
    }

    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match self.mode {
            BodyMode::Empty => Ok(None),
            BodyMode::Exceeded => Err(Error::over_limit(
                ErrorKind::Body,
                format!("response body exceeds {}-byte limit", self.max_body_bytes),
            )),
            BodyMode::Fixed(rem) => {
                if rem == 0 {
                    self.finish_to_pool();
                    return Ok(None);
                }
                let remaining_budget = self.max_body_bytes.saturating_sub(self.bytes_read) as u64;
                if rem > remaining_budget {
                    return Err(self.body_limit_err());
                }
                if self.buf.is_empty() {
                    let n = self.read_more().await?;
                    if n == 0 {
                        return Err(Error::new(
                            ErrorKind::Body,
                            "unexpected EOF reading fixed-length body",
                        ));
                    }
                }
                let take = (rem as usize).min(self.buf.len());
                let out: Vec<u8> = self.buf.drain(..take).collect();
                self.bytes_read = self.bytes_read.saturating_add(take);
                let left = rem - take as u64;
                self.mode = BodyMode::Fixed(left);
                if left == 0 {
                    self.finish_to_pool();
                }
                Ok(Some(out))
            }
            BodyMode::UntilEof => {
                if self.buf.is_empty() {
                    let n = self.read_more().await?;
                    if n == 0 {
                        self.stream = None;
                        self.mode = BodyMode::Empty;
                        return Ok(None);
                    }
                }
                let remaining_budget = self.max_body_bytes.saturating_sub(self.bytes_read);
                if self.buf.len() > remaining_budget {
                    return Err(self.body_limit_err());
                }
                let out = std::mem::take(&mut self.buf);
                self.bytes_read = self.bytes_read.saturating_add(out.len());
                Ok(Some(out))
            }
            BodyMode::Chunked(_) => {
                let out = self.next_chunked_inner().await?;
                if out.is_none() {
                    self.finish_to_pool();
                }
                Ok(out)
            }
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> RawBody<S> {
    fn body_limit_err(&mut self) -> Error {
        self.stream = None;
        self.buf.clear();
        self.mode = BodyMode::Exceeded;
        Error::over_limit(
            ErrorKind::Body,
            format!("response body exceeds {}-byte limit", self.max_body_bytes),
        )
    }

    async fn read_more(&mut self) -> Result<usize, Error> {
        let Some(stream) = self.stream.as_mut() else {
            return Ok(0);
        };
        let mut tmp = [0u8; 16 * 1024];
        let n = match self.deadline {
            Some(dl) => tokio::time::timeout_at(dl, stream.read(&mut tmp))
                .await
                .map_err(|_| Error::new(ErrorKind::Timeout, "body read timed out"))?
                .map_err(|e| Error::new(ErrorKind::Body, format!("body read error: {e}")))?,
            None => stream
                .read(&mut tmp)
                .await
                .map_err(|e| Error::new(ErrorKind::Body, format!("body read error: {e}")))?,
        };
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn next_chunked_inner(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            let state = match &self.mode {
                BodyMode::Chunked(ChunkedState::Done) => {
                    return Ok(None);
                }
                BodyMode::Chunked(ChunkedState::SizeLine) => 0,
                BodyMode::Chunked(ChunkedState::Data(n)) => {
                    let need = *n;
                    if self.buf.is_empty() {
                        let got = self.read_more().await?;
                        if got == 0 {
                            return Err(Error::new(
                                ErrorKind::Body,
                                "unexpected EOF inside chunked body",
                            ));
                        }
                    }
                    let take = need.min(self.buf.len());
                    if take > self.max_body_bytes.saturating_sub(self.bytes_read) {
                        return Err(self.body_limit_err());
                    }
                    let out: Vec<u8> = self.buf.drain(..take).collect();
                    self.bytes_read = self.bytes_read.saturating_add(take);
                    let left = need - take;
                    self.mode = BodyMode::Chunked(if left == 0 {
                        ChunkedState::DataCrlf
                    } else {
                        ChunkedState::Data(left)
                    });
                    return Ok(Some(out));
                }
                BodyMode::Chunked(ChunkedState::DataCrlf) => 2,
                BodyMode::Chunked(ChunkedState::Trailers(_)) => 3,
                _ => unreachable!(),
            };

            match state {
                0 => {
                    // SizeLine: read up to \r\n
                    if let Some(pos) = find_crlf(&self.buf) {
                        let line = std::str::from_utf8(&self.buf[..pos])
                            .map_err(|_| Error::new(ErrorKind::Body, "invalid chunk size UTF-8"))?;
                        let hex_part = line.split(';').next().unwrap_or("").trim();
                        let size = usize::from_str_radix(hex_part, 16)
                            .map_err(|_| Error::new(ErrorKind::Body, "invalid chunk size"))?;
                        if size > self.max_body_bytes.saturating_sub(self.bytes_read) {
                            return Err(self.body_limit_err());
                        }
                        self.buf.drain(..pos + 2);
                        self.mode = BodyMode::Chunked(if size == 0 {
                            ChunkedState::Trailers(0)
                        } else {
                            ChunkedState::Data(size)
                        });
                    } else {
                        if self.buf.len() > 8192 {
                            return Err(Error::new(ErrorKind::Body, "chunk size line too long"));
                        }
                        if self.read_more().await? == 0 {
                            return Err(Error::new(
                                ErrorKind::Body,
                                "unexpected EOF reading chunk size",
                            ));
                        }
                    }
                }
                2 => {
                    // DataCrlf: expect \r\n after chunk payload
                    if self.buf.len() >= 2 {
                        if &self.buf[..2] != b"\r\n" {
                            return Err(Error::new(ErrorKind::Body, "missing CRLF after chunk"));
                        }
                        self.buf.drain(..2);
                        self.mode = BodyMode::Chunked(ChunkedState::SizeLine);
                    } else if self.read_more().await? == 0 {
                        return Err(Error::new(
                            ErrorKind::Body,
                            "unexpected EOF after chunk data",
                        ));
                    }
                }
                3 => {
                    // Trailers: consume lines until empty line \r\n, enforcing cumulative cap.
                    let seen = match self.mode {
                        BodyMode::Chunked(ChunkedState::Trailers(n)) => n,
                        _ => unreachable!(),
                    };
                    if let Some(pos) = find_crlf(&self.buf) {
                        let next_seen = seen.saturating_add(pos + 2);
                        if next_seen > MAX_HEAD_BYTES {
                            return Err(Error::new(ErrorKind::Body, "chunk trailers too large"));
                        }
                        self.buf.drain(..pos + 2);
                        if pos == 0 {
                            self.mode = BodyMode::Chunked(ChunkedState::Done);
                        } else {
                            self.mode = BodyMode::Chunked(ChunkedState::Trailers(next_seen));
                        }
                    } else {
                        if seen.saturating_add(self.buf.len()) > MAX_HEAD_BYTES {
                            return Err(Error::new(ErrorKind::Body, "chunk trailers too large"));
                        }
                        if self.read_more().await? == 0 {
                            return Err(Error::new(
                                ErrorKind::Body,
                                "unexpected EOF in chunk trailers",
                            ));
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

struct ParsedHead {
    http_11: bool,
    status: StatusCode,
    headers: HeaderMap,
    leftover: Vec<u8>,
    stream: MaybeTlsStream,
}

enum WireHeadErr {
    RetryableIdle,
    Fatal(Error),
}

async fn send_and_read_head(
    mut stream: MaybeTlsStream,
    wire_head: &[u8],
    body: &[u8],
) -> Result<ParsedHead, WireHeadErr> {
    if let Err(e) = write_request(&mut stream, wire_head, body).await {
        return Err(if is_idle_close(&e) {
            WireHeadErr::RetryableIdle
        } else {
            WireHeadErr::Fatal(Error::new(ErrorKind::Request, format!("write error: {e}")))
        });
    }
    let mut buf = Vec::with_capacity(2048);
    for _ in 0..=8 {
        match read_head_bytes_from(&mut stream, buf).await {
            Ok((http_11, status, headers, leftover)) => {
                // Skip 1xx informational responses (except 101 Switching Protocols) and read the
                // final response head from the remaining bytes on the stream.
                if (100..200).contains(&status.as_u16())
                    && status != StatusCode::SWITCHING_PROTOCOLS
                {
                    buf = leftover;
                    continue;
                }
                return Ok(ParsedHead {
                    http_11,
                    status,
                    headers,
                    leftover,
                    stream,
                });
            }
            Err(ReadHeadErr::EmptyEof) => return Err(WireHeadErr::RetryableIdle),
            Err(ReadHeadErr::Io(e)) if is_idle_close(&e) => return Err(WireHeadErr::RetryableIdle),
            Err(ReadHeadErr::Io(e)) => {
                return Err(WireHeadErr::Fatal(Error::new(
                    ErrorKind::Body,
                    format!("read error: {e}"),
                )));
            }
            Err(ReadHeadErr::Parse(msg)) => {
                return Err(WireHeadErr::Fatal(Error::new(ErrorKind::Decode, msg)));
            }
        }
    }
    Err(WireHeadErr::Fatal(Error::new(
        ErrorKind::Decode,
        "too many 1xx informational responses",
    )))
}

async fn write_request(
    stream: &mut MaybeTlsStream,
    wire_head: &[u8],
    body: &[u8],
) -> io::Result<()> {
    // Coalesce typical requests into one write so `TCP_NODELAY` sockets transmit headers and body
    // in a single segment rather than splitting them across two syscalls.
    if !body.is_empty() && body.len() <= 64 * 1024 {
        let mut buf = Vec::with_capacity(wire_head.len() + body.len());
        buf.extend_from_slice(wire_head);
        buf.extend_from_slice(body);
        stream.write_all(&buf).await?;
    } else {
        stream.write_all(wire_head).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
    }
    stream.flush().await
}

fn is_idle_close(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

enum ReadHeadErr {
    EmptyEof,
    Io(io::Error),
    Parse(String),
}

impl fmt::Display for ReadHeadErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadHeadErr::EmptyEof => f.write_str("connection closed before response"),
            ReadHeadErr::Io(e) => write!(f, "{e}"),
            ReadHeadErr::Parse(msg) => f.write_str(msg),
        }
    }
}

async fn read_head_bytes<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), ReadHeadErr> {
    let (_, status, headers, leftover) =
        read_head_bytes_from(stream, Vec::with_capacity(2048)).await?;
    Ok((status, headers, leftover))
}

async fn read_head_bytes_from<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Result<(bool, StatusCode, HeaderMap, Vec<u8>), ReadHeadErr> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(ReadHeadErr::Parse("response headers exceed 64 KiB".into()));
        }
        let n = stream.read(&mut tmp).await.map_err(ReadHeadErr::Io)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(ReadHeadErr::EmptyEof);
            }
            return Err(ReadHeadErr::Parse(
                "unexpected EOF in response headers".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &buf[..head_end];
    let leftover = buf[head_end + 4..].to_vec();
    let (http_11, status, headers) = parse_response_head(head_bytes).map_err(ReadHeadErr::Parse)?;
    Ok((http_11, status, headers, leftover))
}

pub(crate) fn decode_chunked_bytes(
    input: &[u8],
    read_step: usize,
    max_body_bytes: usize,
) -> Result<Vec<u8>, Error> {
    let mut raw = RawBody {
        stream: Some(crate::_fuzz::SliceReader::new(input, read_step)),
        buf: Vec::new(),
        mode: BodyMode::Chunked(ChunkedState::SizeLine),
        keep_alive: false,
        pool: None,
        deadline: None,
        max_body_bytes,
        bytes_read: 0,
    };
    let mut out = Vec::new();
    loop {
        let chunk = crate::now_or_never(raw.next_chunked_inner())
            .expect("in-memory SliceReader never returns Pending")?;
        match chunk {
            Some(bytes) => out.extend_from_slice(&bytes),
            None => return Ok(out),
        }
    }
}

pub(crate) fn parse_content_length(headers: &HeaderMap) -> Result<Option<u64>, Error> {
    let mut resolved: Option<u64> = None;
    for val in headers.get_all(header::CONTENT_LENGTH) {
        let s = val
            .to_str()
            .map_err(|_| Error::new(ErrorKind::Decode, "invalid Content-Length header"))?;
        for part in s.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::new(
                    ErrorKind::Decode,
                    "invalid Content-Length value",
                ));
            }
            let n = trimmed
                .parse::<u64>()
                .map_err(|_| Error::new(ErrorKind::Decode, "Content-Length overflow"))?;
            if let Some(prev) = resolved
                && prev != n
            {
                return Err(Error::new(
                    ErrorKind::Decode,
                    "conflicting Content-Length headers",
                ));
            }
            resolved = Some(n);
        }
    }
    Ok(resolved)
}

pub(crate) fn parse_response_head(head: &[u8]) -> Result<(bool, StatusCode, HeaderMap), String> {
    let text =
        std::str::from_utf8(head).map_err(|_| "response head is not valid UTF-8".to_owned())?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or("missing HTTP version")?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP version: {version}"));
    }
    let http_11 = version == "HTTP/1.1";
    let code_str = parts.next().ok_or("missing HTTP status code")?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid status code: {code_str}"))?;
    let status = StatusCode::from_u16(code).map_err(|e| e.to_string())?;

    let mut headers = HeaderMap::new();
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err("too many HTTP response headers".into());
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err("malformed HTTP response header".into());
        };
        // RFC 9112 §5.1 forbids whitespace between the header field-name and colon.
        let name = HeaderName::try_from_str(raw_name)
            .map_err(|_| format!("invalid header name: {raw_name}"))?;
        let val =
            HeaderValue::from_str(raw_val.trim()).map_err(|_| "invalid header value".to_owned())?;
        headers.append(name, val);
    }
    Ok((http_11, status, headers))
}

fn proxy_basic_auth(proxy: &Url) -> Option<String> {
    if proxy.username().is_empty() && proxy.password().is_none() {
        return None;
    }
    let creds = format!("{}:{}", proxy.username(), proxy.password().unwrap_or(""));
    Some(format!(
        "Basic {}",
        crate::ws::encode_base64(creds.as_bytes())
    ))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads standard `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` and `NO_PROXY` environment variables.
fn env_proxy_for(target: &Url) -> Option<Url> {
    if is_no_proxy(target) {
        return None;
    }
    let keys: &[&str] = match target.scheme() {
        "https" => &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
        "http" => &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
        _ => return None,
    };
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty()
                && let Ok(u) = Url::parse(trimmed)
                && u.scheme() == "http"
            {
                return Some(u);
            }
        }
    }
    None
}

fn is_no_proxy(target: &Url) -> bool {
    let Some(host) = target.host_str() else {
        return false;
    };
    let bare = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let val = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy"));
    let Ok(list) = val else {
        return false;
    };
    for entry in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" {
            return true;
        }
        let host_part = if let Some(rest) = entry.strip_prefix('[') {
            rest.split_once(']').map_or(rest, |(h, _)| h)
        } else if entry.matches(':').count() == 1 {
            entry.split_once(':').map_or(entry, |(h, _)| h)
        } else {
            entry
        };
        let pat = host_part.trim_start_matches('.').to_ascii_lowercase();
        if bare == pat || bare.ends_with(&format!(".{pat}")) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn serve_once(reply: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(reply).await;
                let _ = s.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    /// A plain body's declared length reserves no more than 8 MiB before its bytes arrive: a
    /// server that declares the 128 MiB default cap and sends nothing costs no 128 MiB buffer.
    /// Within that, the declared length is reserved whole; past the limit, nothing.
    #[test]
    fn a_declared_length_reserves_no_more_than_eight_mib_up_front() {
        let cap = 128 * 1024 * 1024;
        assert_eq!(plain_reserve(Some(cap as u64), cap), PLAIN_RESERVE_MAX);
        assert_eq!(PLAIN_RESERVE_MAX, 8 * 1024 * 1024);
        assert_eq!(
            plain_reserve(Some(PLAIN_RESERVE_MAX as u64 + 1), cap),
            PLAIN_RESERVE_MAX
        );
        assert_eq!(plain_reserve(Some(1_500_000), cap), 1_500_000);
        assert_eq!(plain_reserve(Some(1024), 1024), 1024);
        assert_eq!(
            plain_reserve(Some(1025), 1024),
            0,
            "past the limit: never read whole"
        );
        assert_eq!(plain_reserve(None, cap), 0);
    }

    #[tokio::test]
    async fn reads_chunked_and_fixed_bodies_and_respects_no_redirect() {
        let chunked = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await;
        let client = Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .build()
            .unwrap();
        let resp = client.get(format!("{chunked}/test")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "hello world");

        let redir = serve_once(
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let resp = client.get(format!("{redir}/go")).send().await.unwrap();
        assert_eq!(resp.status(), 302);
    }

    #[tokio::test]
    async fn reuses_keep_alive_connection_and_recovers_from_idle_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        tokio::spawn(async move {
            // First connection serves 2 requests then closes.
            let (mut s, _) = listener.accept().await.unwrap();
            accepts_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            for _ in 0..2 {
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
            drop(s);
            // Second connection serves the 3rd request after the stale pooled socket closed.
            if let Ok((mut s2, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s2.read(&mut buf).await;
                let _ = s2
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes")
                    .await;
            }
        });
        let client = Client::builder().no_proxy().build().unwrap();
        assert_eq!(
            client
                .get(format!("http://{addr}/1"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
        assert_eq!(
            client
                .get(format!("http://{addr}/2"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            client
                .get(format!("http://{addr}/3"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "yes"
        );
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn decodes_gzip_response_and_applies_custom_redirect_and_proxy() {
        // Real gzip response over HTTP
        let gz_body: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xab, 0x56, 0x4a, 0xce,
            0xcf, 0xcc, 0x53, 0xb2, 0x52, 0x72, 0x0a, 0x71, 0x56, 0xd2, 0x51, 0x2a, 0xa8, 0x50,
            0xb2, 0xb2, 0x34, 0x35, 0x30, 0x30, 0xd0, 0x33, 0xad, 0xad, 0x1e, 0x95, 0x1a, 0xd9,
            0x52, 0x00, 0x28, 0x3a, 0x5d, 0xa2, 0x1c, 0x02, 0x00, 0x00,
        ];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gz_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                    gz_body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(gz_body).await;
            }
        });
        let client = Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("http://{gz_addr}/gz"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.content_length(), None);
        let text = resp.text().await.unwrap();
        assert_eq!(text, r#"{"coin":"BTC","px":95000.5}"#.repeat(20));

        // Custom redirect policy rejects blocked target
        let redir = serve_once(
            b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/payload\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let guarded = Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::custom(|attempt| {
                if attempt.url().scheme() != "https" {
                    attempt.error("redirect must be https")
                } else {
                    attempt.follow()
                }
            }))
            .build()
            .unwrap();
        let err = guarded
            .get(format!("{redir}/start"))
            .send()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("redirect must be https"), "{err}");

        // Explicit HTTP proxy receives absolute-form request target
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let seen_line = Arc::new(Mutex::new(String::new()));
        let seen_bg = seen_line.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = proxy_listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some(first) = req.lines().next() {
                    *seen_bg.lock().unwrap() = first.to_owned();
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied")
                    .await;
            }
        });
        let proxied = Client::builder()
            .proxy(Proxy::all(format!("http://{proxy_addr}")).unwrap())
            .build()
            .unwrap();
        let body = proxied
            .get("http://api.example/api/ping")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "proxied");
        assert_eq!(
            *seen_line.lock().unwrap(),
            "GET http://api.example/api/ping HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn blocks_header_method_injection_and_strips_sensitive_default_headers_on_cross_origin_redirect()
     {
        // Reject CRLF in User-Agent
        assert!(
            Client::builder()
                .user_agent("BareHttp\r\nX-Injected: 1")
                .build()
                .is_err()
        );
        // Reject unsupported https:// proxy scheme
        assert!(Proxy::all("https://proxy.example:8443").is_err());
        // Reject invalid Method::Custom
        let plain = Client::builder().no_proxy().build().unwrap();
        let err = plain
            .request(
                Method::Custom("GET /smuggled HTTP/1.1\r\nX-Bad: 1".into()),
                "http://127.0.0.1:1/",
            )
            .send()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid HTTP method"), "{err}");

        // Cross-origin redirect must strip sensitive default_headers
        let origin_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = origin_b.local_addr().unwrap();
        let seen_b = Arc::new(Mutex::new(String::new()));
        let seen_b_bg = seen_b.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = origin_b.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                *seen_b_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let origin_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = origin_a.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = origin_a.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{addr_b}/land\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        let mut defaults = HeaderMap::new();
        defaults.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer s1"),
        );
        defaults.insert(
            HeaderName::from_static("proxy-authorization"),
            HeaderValue::from_static("Basic c2VjcmV0"),
        );
        defaults.insert(
            HeaderName::from_static("cookie"),
            HeaderValue::from_static("sid=s4"),
        );
        let mut custom_secret = HeaderValue::from_static("s5");
        custom_secret.set_sensitive(true);
        defaults.insert(HeaderName::from_static("x-custom-secret"), custom_secret);
        let client = Client::builder()
            .no_proxy()
            .default_headers(defaults)
            .build()
            .unwrap();
        let body = client
            .get(format!("http://{addr_a}/start"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");
        let got = seen_b.lock().unwrap().clone();
        for forbidden in [
            "authorization:",
            "proxy-authorization:",
            "cookie:",
            "x-custom-secret:",
        ] {
            assert!(!got.contains(forbidden), "leaked {forbidden} in {got}");
        }
    }

    #[tokio::test]
    async fn enforces_http11_framing_100_continue_conflicting_cl_and_trailer_cap() {
        let client = Client::builder().no_proxy().build().unwrap();

        // 100 Continue followed by 200 OK
        let cont = serve_once(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
        )
        .await;
        let resp = client.get(format!("{cont}/c")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "done");

        // Conflicting Content-Length headers rejected
        let conflict =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n12345")
                .await;
        let err = client
            .get(format!("{conflict}/cl"))
            .send()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Content-Length"), "{err}");

        // Cumulative chunked trailers > 64 KiB rejected
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n")
                    .await;
                for _ in 0..8000 {
                    if s.write_all(b"X-T: 123456\r\n").await.is_err() {
                        break;
                    }
                }
                let _ = s.write_all(b"\r\n").await;
            }
        });
        let err = client
            .get(format!("http://{addr}/trailers"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("trailers too large"), "{err}");
    }

    #[tokio::test]
    async fn enforces_per_request_streaming_body_caps_for_fixed_chunked_and_eof() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Oversized Content-Length rejected before reading full body; exact cap & HEAD succeed.
        let cl_sent = Arc::new(AtomicUsize::new(0));
        let cl_sent_bg = cl_sent.clone();
        let cl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cl_addr = cl_listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = cl_listener.accept().await else {
                    return;
                };
                let mut req_buf = [0u8; 2048];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("HEAD ") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if req.starts_with("GET /exact ") {
                    let body = vec![b'x'; 1024];
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = s.write_all(&body).await;
                } else {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let block = [b'z'; 16 * 1024];
                    for _ in 0..6400 {
                        if s.write_all(&block).await.is_err() {
                            break;
                        }
                        cl_sent_bg.fetch_add(block.len(), Ordering::SeqCst);
                    }
                }
            }
        });
        let client = Client::builder().no_proxy().build().unwrap();
        let err = client
            .get(format!("http://{cl_addr}/big"))
            .max_body_bytes(1024)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("1024-byte limit"), "{err}");
        assert!(
            cl_sent.load(Ordering::SeqCst) < 10 * 1024 * 1024,
            "server should not stream full 100 MiB payload"
        );

        let exact = client
            .get(format!("http://{cl_addr}/exact"))
            .max_body_bytes(1024)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(exact.len(), 1024);

        let head = client
            .head(format!("http://{cl_addr}/head"))
            .max_body_bytes(1024)
            .send()
            .await
            .unwrap();
        assert_eq!(head.content_length(), Some(104_857_600));
        assert!(head.bytes().await.unwrap().is_empty());

        // 2. Oversized chunked response rejected mid-stream (both huge single chunk & many small chunks).
        let huge_chunk = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n100000\r\n",
        )
        .await;
        let err = client
            .get(format!("{huge_chunk}/huge"))
            .max_body_bytes(1024)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("1024-byte limit"), "{err}");

        let chunks_written = Arc::new(AtomicUsize::new(0));
        let chunks_bg = chunks_written.clone();
        let ch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ch_addr = ch_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ch_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let chunk = format!("100\r\n{}\r\n", "a".repeat(256));
                for _ in 0..4000 {
                    if s.write_all(chunk.as_bytes()).await.is_err() {
                        break;
                    }
                    chunks_bg.fetch_add(1, Ordering::SeqCst);
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
            }
        });
        let err = client
            .get(format!("http://{ch_addr}/stream"))
            .max_body_bytes(1024)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("1024-byte limit"), "{err}");
        assert!(
            chunks_written.load(Ordering::SeqCst) < 4000,
            "client should stop reading chunked stream well before 4000 chunks"
        );

        // 3. Close-delimited (UntilEof) body honors ClientBuilder::max_body_bytes & per-request override.
        let eof_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = eof_listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.write_all(&vec![b'b'; 2048]).await;
                let _ = s.shutdown().await;
            }
        });
        let tight = Client::builder()
            .no_proxy()
            .max_body_bytes(1024)
            .build()
            .unwrap();
        let err = tight
            .get(format!("http://{eof_addr}/eof"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");
        let ok = tight
            .get(format!("http://{eof_addr}/eof"))
            .max_body_bytes(4096)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(ok.len(), 2048);
    }

    #[tokio::test]
    async fn rejects_gzip_bomb_at_per_request_max_body_bytes() {
        let bomb = Arc::new(gzip::tests::repeat_bomb(b'A', 8_000));
        assert!(bomb.len() < 16 * 1024);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bomb_bg = bomb.clone();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bomb_bg.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&bomb_bg).await;
            }
        });

        let client = Client::builder().no_proxy().build().unwrap();
        // Wire size (~13 KiB) fits inside 16 KiB, but decompressed size (~2 MiB) trips gzip cap.
        let err = client
            .get(format!("http://{addr}/bomb"))
            .max_body_bytes(16 * 1024)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(err.is_decode() && err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("size limit"), "{err}");

        // Wire size (~13 KiB) exceeds 1 KiB cap, so wire reader rejects before decompression.
        let err = client
            .get(format!("http://{addr}/bomb"))
            .max_body_bytes(1024)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("1024-byte limit"), "{err}");
    }

    /// A compressed body past the cap with no declared length is refused at the cap too, and
    /// marked so; a gzip body that is merely broken, or cut off on the wire, is not a refusal at
    /// the cap.
    #[tokio::test]
    async fn only_a_body_past_its_cap_is_marked_over_the_limit() {
        let client = Client::builder().no_proxy().build().unwrap();
        let read = |base: String, cap: usize| {
            let client = client.clone();
            async move {
                client
                    .get(format!("{base}/x"))
                    .max_body_bytes(cap)
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
            }
        };
        let bomb = gzip::tests::repeat_bomb(b'A', 8_000);
        let mut chunked =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                .to_vec();
        chunked.extend_from_slice(format!("{:x}\r\n", bomb.len()).as_bytes());
        chunked.extend_from_slice(&bomb);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let chunked: &'static [u8] = Box::leak(chunked.into_boxed_slice());
        let err = read(serve_once(chunked).await, 1024).await.unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");

        let mut bad_crc = bomb.clone();
        let at = bad_crc.len() - 8;
        bad_crc[at] ^= 0xFF;
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bad_crc.len()
        )
        .into_bytes();
        reply.extend_from_slice(&bad_crc);
        let reply: &'static [u8] = Box::leak(reply.into_boxed_slice());
        let err = read(serve_once(reply).await, 16 * 1024 * 1024)
            .await
            .unwrap_err();
        assert!(err.is_decode() && !err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("CRC-32"), "{err}");

        let cut =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc")
                .await;
        let err = read(cut, 1024).await.unwrap_err();
        assert!(err.is_body() && !err.is_over_limit(), "{err:?}");
    }

    /// The whole body at once below the request's cap: a gzip body is handed over as decoded
    /// (the same bytes the chunks carry, and the rest of it after a chunk was taken), and a body
    /// past the lower limit is refused at it, marked over the limit, gzip or plain.
    #[tokio::test]
    async fn bytes_within_hands_the_body_over_whole_and_refuses_past_its_limit() {
        let client = Client::builder().no_proxy().build().unwrap();
        let len = 1 + 800 * 258;
        let bomb = gzip::tests::repeat_bomb(b'A', 800);
        let gz_reply = || -> &'static [u8] {
            let mut reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bomb.len()
            )
            .into_bytes();
            reply.extend_from_slice(&bomb);
            Box::leak(reply.into_boxed_slice())
        };
        let get = |base: String| client.get(format!("{base}/x")).send();
        let whole = get(serve_once(gz_reply()).await)
            .await
            .unwrap()
            .bytes_within(len)
            .await;
        assert_eq!(whole.unwrap(), vec![b'A'; len]);
        let mut resp = get(serve_once(gz_reply()).await).await.unwrap();
        let first = resp.chunk().await.unwrap().unwrap();
        assert_eq!(first.len(), 64 * 1024);
        let rest = resp.bytes_within(len).await.unwrap();
        assert_eq!(first.len() + rest.len(), len);
        assert!(rest.iter().all(|&b| b == b'A'));
        let err = get(serve_once(gz_reply()).await)
            .await
            .unwrap()
            .bytes_within(len - 1)
            .await;
        let err = err.unwrap_err();
        assert!(err.is_decode() && err.is_over_limit(), "{err:?}");
        let plain = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await;
        let err = get(plain)
            .await
            .unwrap()
            .bytes_within(10)
            .await
            .unwrap_err();
        assert!(err.is_body() && err.is_over_limit(), "{err:?}");
        assert!(err.to_string().contains("10-byte limit"), "{err}");
        let fixed = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
        )
        .await;
        assert_eq!(
            get(fixed).await.unwrap().bytes_within(11).await.unwrap(),
            b"hello world"
        );
    }

    #[tokio::test]
    async fn non_idempotent_post_does_not_retry_on_idle_pool_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_hits = Arc::new(AtomicUsize::new(0));
        let post_hits_srv = post_hits.clone();
        tokio::spawn(async move {
            // Connection 1: serve a keep-alive GET, then read the POST and close without replying.
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                    )
                    .await;
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n > 0
                    && std::str::from_utf8(&buf[..n])
                        .unwrap_or("")
                        .starts_with("POST ")
                {
                    post_hits_srv.fetch_add(1, Ordering::SeqCst);
                }
                drop(s);
            }
            // Connection 2: if a retry arrives, count it.
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n > 0
                    && std::str::from_utf8(&buf[..n])
                        .unwrap_or("")
                        .starts_with("POST ")
                {
                    post_hits_srv.fetch_add(1, Ordering::SeqCst);
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let client = Client::builder().no_proxy().build().unwrap();
        let warm = client
            .get(format!("http://{addr}/warm"))
            .send()
            .await
            .unwrap();
        assert_eq!(warm.text().await.unwrap(), "ok");
        let err = client
            .post(format!("http://{addr}/refresh"))
            .body(b"token=1".to_vec())
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Body, "{err}");
        assert_eq!(
            post_hits.load(Ordering::SeqCst),
            1,
            "POST must not be re-sent on idle close"
        );
    }

    /// Throwaway loopback P-256 certificates generated by `tests/fixtures/make.sh`.
    fn tls_fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/{name}.der", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// One request read off `s`, its head and then its body by its content-length: its first
    /// line, or None once the client closed the connection.
    async fn read_request<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<String> {
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        let end = loop {
            if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        };
        let head = String::from_utf8_lossy(&got[..end]).into_owned();
        let length = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while got.len() < end + length {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        head.lines().next().map(str::to_owned)
    }

    /// Answer up to `limit` requests on `s` with 200 "ok", keeping each one's first line.
    async fn answer_requests<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        s: &mut S,
        limit: usize,
        lines: &Mutex<Vec<String>>,
    ) {
        for _ in 0..limit {
            let Some(line) = read_request(s).await else {
                return;
            };
            lines.lock().unwrap().push(line);
            if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// A keep-alive server on 127.0.0.1, over TLS with `tests/fixtures`'s test leaf when `tls`. Its
    /// first connection answers `first` requests and is then closed by the server as it goes idle
    /// (a TLS close_notify first); every later connection answers until the client closes it. It
    /// counts the connections and keeps each request's first line.
    async fn keep_alive_server(
        tls: bool,
        first: usize,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<Mutex<Vec<String>>>,
    ) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let acceptor = tls.then(|| {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_fixture("test-leaf.key")));
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(tls_fixture("test-leaf"))], key)
            .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (accepts_bg, lines_bg) = (accepts.clone(), lines.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                let n = accepts_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let limit = if n == 0 { first } else { usize::MAX };
                let (acceptor, lines) = (acceptor.clone(), lines_bg.clone());
                tokio::spawn(async move {
                    match acceptor {
                        Some(acceptor) => {
                            let Ok(mut tls) = acceptor.accept(tcp).await else {
                                return;
                            };
                            answer_requests(&mut tls, limit, &lines).await;
                            let _ = tls.shutdown().await;
                        }
                        None => {
                            answer_requests(&mut tcp, limit, &lines).await;
                            let _ = tcp.shutdown().await;
                        }
                    }
                });
            }
        });
        (addr, accepts, lines)
    }

    /// A client of [`keep_alive_server`] and its base URL.
    fn loopback_client(tls: bool, addr: std::net::SocketAddr) -> (Client, String) {
        let builder = Client::builder().no_proxy();
        if tls {
            let root = Certificate::from_der(&tls_fixture("test-root")).unwrap();
            (
                builder.tls_certs_only([root]).build().unwrap(),
                format!("https://{addr}"),
            )
        } else {
            (builder.build().unwrap(), format!("http://{addr}"))
        }
    }

    /// A POST after the server closed the pooled connection while it sat idle (a server restart,
    /// a keep-alive shorter than the pool's) goes on a fresh connection and is sent once: the
    /// closed connection is dropped before anything is written to it. Plain and over TLS.
    #[tokio::test]
    async fn a_post_after_the_server_closed_the_idle_pooled_connection_goes_on_a_fresh_one() {
        for tls in [false, true] {
            let (addr, accepts, lines) = keep_alive_server(tls, 1).await;
            let (client, base) = loopback_client(tls, addr);
            let warm = client.get(format!("{base}/warm")).send().await.unwrap();
            assert_eq!(warm.text().await.unwrap(), "ok");
            // the server closes the connection as it goes idle, and the client's runtime sees it
            tokio::time::sleep(Duration::from_millis(50)).await;
            let post = client
                .post(format!("{base}/tool"))
                .body(b"{}".to_vec())
                .send()
                .await;
            let post = post.unwrap_or_else(|e| panic!("tls {tls}: {e}"));
            assert_eq!(post.text().await.unwrap(), "ok", "tls {tls}");
            assert_eq!(
                accepts.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "tls {tls}"
            );
            assert_eq!(
                *lines.lock().unwrap(),
                ["GET /warm HTTP/1.1", "POST /tool HTTP/1.1"],
                "tls {tls}: the POST was sent once"
            );
        }
    }

    /// An open idle pooled connection is still reused after a pause, by a POST and a GET, plain
    /// and over TLS: the check before reuse finds it open and reads nothing off it.
    #[tokio::test]
    async fn an_open_idle_pooled_connection_is_still_reused() {
        for tls in [false, true] {
            let (addr, accepts, lines) = keep_alive_server(tls, usize::MAX).await;
            let (client, base) = loopback_client(tls, addr);
            let warm = client.get(format!("{base}/warm")).send().await.unwrap();
            assert_eq!(warm.text().await.unwrap(), "ok");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let post = client
                .post(format!("{base}/tool"))
                .body(b"{}".to_vec())
                .send()
                .await;
            assert_eq!(post.unwrap().text().await.unwrap(), "ok", "tls {tls}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let again = client.get(format!("{base}/again")).send().await.unwrap();
            assert_eq!(again.text().await.unwrap(), "ok", "tls {tls}");
            assert_eq!(
                accepts.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "tls {tls}"
            );
            assert_eq!(lines.lock().unwrap().len(), 3, "tls {tls}");
        }
    }

    #[tokio::test]
    async fn connect_timeout_covers_stalled_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            if let Ok((_s, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let client = Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(150))
            .build()
            .unwrap();
        let t0 = Instant::now();
        let err = client
            .get(format!("https://{addr}/stall"))
            .send()
            .await
            .unwrap_err();
        assert!(
            err.is_timeout(),
            "expected connect timeout during TLS stall, got {err}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "took {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn cross_origin_redirect_replaces_explicit_host_header() {
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let seen_host = Arc::new(Mutex::new(String::new()));
        let seen_b = seen_host.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener_b.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(line) = head
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                {
                    *seen_b.lock().unwrap() = line.to_owned();
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let resp_a = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr_b}/dest\r\nContent-Length: 0\r\n\r\n"
        );
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener_a.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(resp_a.as_bytes()).await;
            }
        });
        let client = Client::builder().no_proxy().build().unwrap();
        let body = client
            .get(format!("http://{addr_a}/start"))
            .header(header::HOST, "origin-a.example")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");
        assert_eq!(
            seen_host.lock().unwrap().to_ascii_lowercase(),
            format!("host: {addr_b}"),
        );
    }

    #[tokio::test]
    async fn rejects_whitespace_before_header_colon_per_rfc9112() {
        let base = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nok").await;
        let client = Client::builder().no_proxy().build().unwrap();
        let err = client.get(format!("{base}/bad")).send().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Decode, "{err:?}");
    }

    #[tokio::test]
    async fn non_final_gzip_content_encoding_is_not_corrupted_and_te_plus_cl_disables_pooling() {
        // Outermost encoding is `br`, not `gzip`: must return raw wire bytes intact.
        let base = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\nContent-Length: 4\r\nConnection: close\r\n\r\nraw!",
        )
        .await;
        let client = Client::builder().no_proxy().build().unwrap();
        let body = client
            .get(format!("{base}/br"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(body, b"raw!");

        // Both Transfer-Encoding and Content-Length present -> anti-smuggling disables keep-alive.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                accepts_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                    )
                    .await;
            }
        });
        assert_eq!(
            client
                .get(format!("http://{addr}/1"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
        assert_eq!(
            client
                .get(format!("http://{addr}/2"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tls13_post_handshake_key_update_keeps_pooled_connection_alive() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_fixture("test-leaf.key")));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(tls_fixture("test-leaf"))], key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let _ = read_request(&mut tls).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    // Force a TLS 1.3 post-handshake KeyUpdate while the connection sits idle.
                    let _ = tls.get_mut().1.refresh_traffic_keys();
                    let _ = tls.flush().await;
                    if read_request(&mut tls).await.is_some() {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nagain")
                            .await;
                    }
                });
            }
        });

        let (client, base) = loopback_client(true, addr);
        assert_eq!(
            client
                .get(format!("{base}/1"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            client
                .post(format!("{base}/2"))
                .body(b"{}".to_vec())
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "again"
        );
        assert_eq!(
            accepts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "TLS 1.3 post-handshake KeyUpdate must not evict a healthy pooled connection"
        );
    }
}
