//! Pure-Rust RFC 6455 WebSocket client and server over `tokio` + `rustls` + `aws-lc-rs`.
//!
//! Uses `aws-lc-rs` for CSPRNG (`Sec-WebSocket-Key` and 4-byte client frame masks) and SHA-1
//! (`Sec-WebSocket-Accept`), with zero external WebSocket or `futures-util` crates.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand as aws_rand;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::headers::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use crate::tls::{self, MaybeTlsStream};
use crate::url::Url;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_BYTES: usize = 32 * 1024;
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IDLE_READ_BUF_CAP: usize = 64 * 1024;

/// Default connect + upgrade handshake timeout for [`connect_async`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// A WebSocket close frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseFrame {
    pub code: u16,
    pub reason: String,
}

/// A WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<CloseFrame>),
}

impl Message {
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }

    pub fn binary(b: impl Into<Vec<u8>>) -> Self {
        Self::Binary(b.into())
    }

    pub fn ping(b: impl Into<Vec<u8>>) -> Self {
        Self::Ping(b.into())
    }

    pub fn pong(b: impl Into<Vec<u8>>) -> Self {
        Self::Pong(b.into())
    }
}

/// WebSocket client/server error.
#[derive(Debug)]
pub enum WsError {
    Io(io::Error),
    Http {
        status: StatusCode,
        reason: String,
        headers: HeaderMap,
        body: Vec<u8>,
    },
    Protocol(String),
    InvalidUrl(String),
    Closed,
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::Io(e) => write!(f, "IO error: {e}"),
            WsError::Http { status, reason, .. } => {
                if reason.is_empty() {
                    write!(f, "HTTP error: {status}")
                } else {
                    write!(f, "HTTP error: {} {reason}", status.as_u16())
                }
            }
            WsError::Protocol(msg) => write!(f, "WebSocket protocol error: {msg}"),
            WsError::InvalidUrl(msg) => write!(f, "invalid WebSocket URL: {msg}"),
            WsError::Closed => f.write_str("WebSocket connection closed"),
        }
    }
}

impl std::error::Error for WsError {}

impl From<io::Error> for WsError {
    fn from(e: io::Error) -> Self {
        WsError::Io(e)
    }
}

/// Client WebSocket handshake request.
#[derive(Debug, Clone)]
pub struct ClientRequest {
    pub url: Url,
    pub headers: HeaderMap,
}

impl ClientRequest {
    pub fn new(url: &str) -> Result<Self, WsError> {
        let parsed = Url::parse(url).map_err(|e| WsError::InvalidUrl(e.to_string()))?;
        if !matches!(parsed.scheme(), "ws" | "wss") {
            return Err(WsError::InvalidUrl(format!(
                "unsupported scheme: {}",
                parsed.scheme()
            )));
        }
        Ok(Self {
            url: parsed,
            headers: HeaderMap::new(),
        })
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub fn header(&mut self, name: &str, value: HeaderValue) -> Result<(), WsError> {
        let name = HeaderName::try_from_str(name)
            .map_err(|_| WsError::Protocol("invalid header name".into()))?;
        self.headers.insert(name, value);
        Ok(())
    }
}

/// Incoming WebSocket upgrade request inspected by a server's `admit` callback.
#[derive(Debug, Clone)]
pub struct UpgradeRequest {
    pub target: String,
    pub headers: HeaderMap,
}

impl UpgradeRequest {
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn query(&self) -> Option<&str> {
        self.target.split_once('?').map(|(_, q)| q)
    }

    pub fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target.as_str(), |(p, _)| p)
    }
}

/// Error reply returned by a server upgrade callback to refuse a WebSocket handshake.
#[derive(Debug, Clone)]
pub struct RejectResponse {
    pub status: StatusCode,
    pub body: String,
}

impl RejectResponse {
    pub fn new(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }
}

/// Connects a WebSocket client over TCP (and TLS when `url` is `wss://`) with
/// [`DEFAULT_CONNECT_TIMEOUT`].
///
/// When `tls_config` is `None` for a `wss://` address, uses [`tls::platform_client_config`].
pub async fn connect_async(
    request: ClientRequest,
    tls_config: Option<Arc<ClientConfig>>,
) -> Result<(WsStream<MaybeTlsStream>, HeaderMap), WsError> {
    connect_async_with_timeout(request, tls_config, DEFAULT_CONNECT_TIMEOUT).await
}

/// Connects a WebSocket client over TCP (and TLS when `url` is `wss://`), bounding the TCP
/// connect, TLS handshake, and HTTP 101 upgrade by `timeout`.
pub async fn connect_async_with_timeout(
    request: ClientRequest,
    tls_config: Option<Arc<ClientConfig>>,
    timeout: Duration,
) -> Result<(WsStream<MaybeTlsStream>, HeaderMap), WsError> {
    tokio::time::timeout(timeout, connect_async_inner(request, tls_config))
        .await
        .map_err(|_| {
            WsError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "WebSocket connect timed out",
            ))
        })?
}

async fn connect_async_inner(
    request: ClientRequest,
    tls_config: Option<Arc<ClientConfig>>,
) -> Result<(WsStream<MaybeTlsStream>, HeaderMap), WsError> {
    let (host, port) = request
        .url
        .connect_target()
        .map_err(|e| WsError::InvalidUrl(e.to_string()))?;
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let _ = tcp.set_nodelay(true);
    let stream = if request.url.scheme() == "wss" {
        let cfg = match tls_config {
            Some(c) => c,
            None => tls::platform_client_config().map_err(WsError::Protocol)?,
        };
        let tls_stream = tls::connect_tls(tcp, &host, cfg).await?;
        MaybeTlsStream::Tls(Box::new(tls_stream))
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    client_handshake(stream, &request).await
}

/// Performs the RFC 6455 client upgrade handshake on an already-connected stream.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &ClientRequest,
) -> Result<(WsStream<S>, HeaderMap), WsError> {
    let mut key_raw = [0u8; 16];
    aws_rand::fill(&mut key_raw).map_err(|_| WsError::Protocol("CSPRNG failure".into()))?;
    let key_b64 = encode_base64(&key_raw);
    let expected_accept = compute_accept(&key_b64);

    let target = request.url.request_target();
    if target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(WsError::InvalidUrl("invalid request target".into()));
    }
    let host_hdr = request
        .url
        .host_header()
        .map_err(|e| WsError::InvalidUrl(e.to_string()))?;

    let mut wire = Vec::with_capacity(256);
    wire.extend_from_slice(b"GET ");
    wire.extend_from_slice(target.as_bytes());
    wire.extend_from_slice(b" HTTP/1.1\r\n");
    if !request.headers.contains_key("host") {
        wire.extend_from_slice(b"Host: ");
        wire.extend_from_slice(host_hdr.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    wire.extend_from_slice(key_b64.as_bytes());
    wire.extend_from_slice(b"\r\nSec-WebSocket-Version: 13\r\n");
    for (name, val) in request.headers.iter() {
        let n = name.as_str();
        if matches!(
            n,
            "upgrade" | "connection" | "sec-websocket-key" | "sec-websocket-version"
        ) {
            continue;
        }
        wire.extend_from_slice(n.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(val.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");

    stream.write_all(&wire).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HANDSHAKE_BYTES {
            return Err(WsError::Protocol("handshake response too large".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(WsError::Protocol("EOF during WebSocket handshake".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| WsError::Protocol("non-UTF-8 handshake response".into()))?;
    let mut leftover = buf[head_end + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WsError::Protocol("empty handshake".into()))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(WsError::Protocol(format!(
            "unexpected HTTP version: {version}"
        )));
    }
    let code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| WsError::Protocol("invalid HTTP status".into()))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| WsError::Protocol("invalid HTTP status code".into()))?;
    let reason = parts.next().unwrap_or("").to_owned();

    let mut headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(name), Ok(val)) =
                (HeaderName::try_from_str(k), HeaderValue::from_str(v.trim()))
        {
            headers.append(name, val);
        }
    }

    if status != StatusCode::SWITCHING_PROTOCOLS {
        // Read bounded error body if Content-Length is present (useful for venue 403/429 bodies).
        if let Some(cl) = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        {
            let cap = cl.min(16 * 1024);
            while leftover.len() < cap {
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                leftover.extend_from_slice(&tmp[..n]);
            }
            leftover.truncate(cap);
        }
        return Err(WsError::Http {
            status,
            reason,
            headers,
            body: leftover,
        });
    }

    let upgrade_ok = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection_ok = header_has_token(&headers, "connection", "upgrade");
    let accept_ok = headers
        .get("sec-websocket-accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == expected_accept);
    if !upgrade_ok || !connection_ok || !accept_ok {
        return Err(WsError::Protocol(
            "invalid WebSocket 101 handshake headers".into(),
        ));
    }

    Ok((WsStream::new(stream, true, leftover), headers))
}

/// Accepts an incoming server-side WebSocket connection unconditionally.
pub async fn accept_async<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
) -> Result<WsStream<S>, WsError> {
    accept_hdr_async(stream, |_| Ok(())).await
}

/// Accepts an incoming server-side WebSocket connection after calling `admit` on the HTTP upgrade.
pub async fn accept_hdr_async<S, F>(mut stream: S, admit: F) -> Result<WsStream<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&UpgradeRequest) -> Result<(), RejectResponse>,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HANDSHAKE_BYTES {
            return Err(WsError::Protocol("client handshake too large".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(WsError::Protocol("EOF reading client handshake".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| WsError::Protocol("non-UTF-8 client handshake".into()))?;
    let leftover = buf[head_end + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| WsError::Protocol("empty request".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("").to_owned();
    if method != "GET" || target.is_empty() {
        write_http_reject(&mut stream, StatusCode::BAD_REQUEST, "bad request").await;
        return Err(WsError::Protocol("invalid upgrade request line".into()));
    }

    let mut headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(name), Ok(val)) =
                (HeaderName::try_from_str(k), HeaderValue::from_str(v.trim()))
        {
            headers.append(name, val);
        }
    }

    let req = UpgradeRequest { target, headers };
    if let Err(reject) = admit(&req) {
        write_http_reject(&mut stream, reject.status, &reject.body).await;
        return Err(WsError::Http {
            status: reject.status,
            reason: reject.status.canonical_reason().unwrap_or("").to_owned(),
            headers: HeaderMap::new(),
            body: reject.body.into_bytes(),
        });
    }

    let upgrade_ok = req
        .headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection_ok = header_has_token(&req.headers, "connection", "upgrade");
    if !upgrade_ok || !connection_ok {
        write_http_reject(
            &mut stream,
            StatusCode::BAD_REQUEST,
            "missing WebSocket upgrade headers",
        )
        .await;
        return Err(WsError::Protocol(
            "missing WebSocket upgrade headers".into(),
        ));
    }

    let version_ok = req
        .headers
        .get("sec-websocket-version")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "13");
    if !version_ok {
        let resp = "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return Err(WsError::Protocol(
            "unsupported Sec-WebSocket-Version".into(),
        ));
    }

    let Some(key) = req
        .headers
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
    else {
        write_http_reject(
            &mut stream,
            StatusCode::BAD_REQUEST,
            "missing Sec-WebSocket-Key",
        )
        .await;
        return Err(WsError::Protocol("missing Sec-WebSocket-Key".into()));
    };
    let accept = compute_accept(key.trim());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    Ok(WsStream::new(stream, false, leftover))
}

async fn write_http_reject<S: AsyncWrite + Unpin>(stream: &mut S, status: StatusCode, body: &str) {
    let reason = status.canonical_reason().unwrap_or("Error");
    let resp = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        status.as_u16(),
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Bidirectional RFC 6455 WebSocket stream.
pub struct WsStream<S> {
    reader: WsReader<ReadHalf<S>>,
    writer: WsWriter<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn new(stream: S, is_client: bool, leftover: Vec<u8>) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: WsReader {
                stream: r,
                buf: leftover,
                pos: 0,
                expect_masked: !is_client,
                frag_opcode: None,
                frag_buf: Vec::new(),
            },
            writer: WsWriter {
                stream: w,
                mask_outgoing: is_client,
            },
        }
    }

    pub fn split(self) -> (WsWriter<WriteHalf<S>>, WsReader<ReadHalf<S>>) {
        (self.writer, self.reader)
    }

    pub async fn send(&mut self, msg: Message) -> Result<(), WsError> {
        self.writer.send(msg).await
    }

    pub async fn next(&mut self) -> Option<Result<Message, WsError>> {
        self.reader.next().await
    }

    /// Sends a Close frame and shuts down the write half immediately.
    pub async fn close(&mut self, frame: Option<CloseFrame>) -> Result<(), WsError> {
        self.writer.close(frame).await
    }

    /// Performs a graceful RFC 6455 close handshake: sends a Close frame, drains incoming frames
    /// until the peer echoes a Close frame or `timeout` expires, and then shuts down the socket.
    pub async fn close_handshake(
        &mut self,
        frame: Option<CloseFrame>,
        timeout: Duration,
    ) -> Result<Option<CloseFrame>, WsError> {
        self.writer.send(Message::Close(frame)).await?;
        let peer_close = tokio::time::timeout(timeout, async {
            while let Some(item) = self.reader.next().await {
                match item {
                    Ok(Message::Close(cf)) => return Ok(cf),
                    Ok(_) => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(None)
        })
        .await;
        let _ = self.writer.stream.shutdown().await;
        match peer_close {
            Ok(res) => res,
            Err(_) => Ok(None),
        }
    }
}

/// Write half of a split [`WsStream`].
pub struct WsWriter<W> {
    stream: W,
    mask_outgoing: bool,
}

impl<W: AsyncWrite + Unpin> WsWriter<W> {
    pub async fn send(&mut self, msg: Message) -> Result<(), WsError> {
        let (opcode, payload): (u8, Vec<u8>) = match msg {
            Message::Text(s) => (0x1, s.into_bytes()),
            Message::Binary(b) => (0x2, b),
            Message::Ping(b) => {
                if b.len() > 125 {
                    return Err(WsError::Protocol("control frame > 125 bytes".into()));
                }
                (0x9, b)
            }
            Message::Pong(b) => {
                if b.len() > 125 {
                    return Err(WsError::Protocol("control frame > 125 bytes".into()));
                }
                (0xA, b)
            }
            Message::Close(frame) => {
                let mut data = Vec::new();
                if let Some(cf) = frame {
                    data.extend_from_slice(&cf.code.to_be_bytes());
                    let mut end = cf.reason.len().min(123);
                    while end > 0 && !cf.reason.is_char_boundary(end) {
                        end -= 1;
                    }
                    data.extend_from_slice(&cf.reason.as_bytes()[..end]);
                }
                (0x8, data)
            }
        };
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | opcode); // FIN=1
        let mask_bit = if self.mask_outgoing { 0x80 } else { 0x00 };
        let len = payload.len();
        if len < 126 {
            frame.push(mask_bit | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        if self.mask_outgoing {
            let mut mask = [0u8; 4];
            aws_rand::fill(&mut mask).map_err(|_| WsError::Protocol("CSPRNG failure".into()))?;
            frame.extend_from_slice(&mask);
            let start = frame.len();
            frame.extend_from_slice(&payload);
            for (i, b) in frame[start..].iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        } else {
            frame.extend_from_slice(&payload);
        }
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn close(&mut self, frame: Option<CloseFrame>) -> Result<(), WsError> {
        let _ = self.send(Message::Close(frame)).await;
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}

/// Read half of a split [`WsStream`].
pub struct WsReader<R> {
    stream: R,
    buf: Vec<u8>,
    pos: usize,
    expect_masked: bool,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    /// Reads the next complete WebSocket message, returning `None` on clean stream end.
    pub async fn next(&mut self) -> Option<Result<Message, WsError>> {
        loop {
            match self.read_frame().await {
                Ok(None) => return None,
                Err(e) => return Some(Err(e)),
                Ok(Some((fin, opcode, payload))) => match opcode {
                    // Control frames (may appear interleaved inside fragmented messages)
                    0x8 => {
                        if !fin || payload.len() > 125 {
                            return Some(Err(WsError::Protocol("invalid Close frame".into())));
                        }
                        if payload.is_empty() {
                            return Some(Ok(Message::Close(None)));
                        }
                        if payload.len() == 1 {
                            return Some(Err(WsError::Protocol("truncated Close frame".into())));
                        }
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        if !is_valid_close_code(code) {
                            return Some(Err(WsError::Protocol(format!(
                                "invalid RFC 6455 Close status code: {code}"
                            ))));
                        }
                        let reason = match String::from_utf8(payload[2..].to_vec()) {
                            Ok(s) => s,
                            Err(_) => {
                                return Some(Err(WsError::Protocol(
                                    "Close reason is not UTF-8".into(),
                                )));
                            }
                        };
                        return Some(Ok(Message::Close(Some(CloseFrame { code, reason }))));
                    }
                    0x9 => {
                        if !fin || payload.len() > 125 {
                            return Some(Err(WsError::Protocol("invalid Ping frame".into())));
                        }
                        return Some(Ok(Message::Ping(payload)));
                    }
                    0xA => {
                        if !fin || payload.len() > 125 {
                            return Some(Err(WsError::Protocol("invalid Pong frame".into())));
                        }
                        return Some(Ok(Message::Pong(payload)));
                    }
                    // Data frames
                    0x1 | 0x2 => {
                        if self.frag_opcode.is_some() {
                            return Some(Err(WsError::Protocol(
                                "new data frame before fragmented message finished".into(),
                            )));
                        }
                        if fin {
                            return Some(finish_data(opcode, payload));
                        }
                        self.frag_opcode = Some(opcode);
                        self.frag_buf = payload;
                    }
                    0x0 => {
                        let Some(op) = self.frag_opcode else {
                            return Some(Err(WsError::Protocol(
                                "unexpected continuation frame".into(),
                            )));
                        };
                        if self.frag_buf.len().saturating_add(payload.len()) > MAX_MESSAGE_BYTES {
                            self.frag_opcode = None;
                            self.frag_buf.clear();
                            return Some(Err(WsError::Protocol(
                                "fragmented message exceeds 64 MiB".into(),
                            )));
                        }
                        self.frag_buf.extend_from_slice(&payload);
                        if fin {
                            self.frag_opcode = None;
                            let full = std::mem::take(&mut self.frag_buf);
                            return Some(finish_data(op, full));
                        }
                    }
                    other => {
                        return Some(Err(WsError::Protocol(format!(
                            "unknown WebSocket opcode {other:#x}"
                        ))));
                    }
                },
            }
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            if self.buf.capacity() > MAX_IDLE_READ_BUF_CAP {
                self.buf = Vec::new();
            }
        } else if self.pos >= 64 * 1024 && self.pos * 2 >= self.buf.len() {
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(self.buf.len() - self.pos);
            self.pos = 0;
        }
    }

    async fn ensure_bytes(&mut self, needed: usize) -> Result<bool, WsError> {
        let mut tmp = [0u8; 8192];
        while self.buffered().len() < needed {
            if self.pos > 0 && self.buf.len() - self.pos < 1024 {
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(self.buf.len() - self.pos);
                self.pos = 0;
            }
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(false);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(true)
    }

    async fn read_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, WsError> {
        if self.buffered().is_empty() && !self.ensure_bytes(1).await? {
            return Ok(None);
        }
        if !self.ensure_bytes(2).await? {
            return Err(WsError::Protocol("truncated WebSocket frame header".into()));
        }
        let b0 = self.buffered()[0];
        let b1 = self.buffered()[1];
        let fin = (b0 & 0x80) != 0;
        let rsv = b0 & 0x70;
        if rsv != 0 {
            return Err(WsError::Protocol(
                "non-zero RSV bits without extension".into(),
            ));
        }
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        if masked != self.expect_masked {
            return Err(WsError::Protocol(
                "WebSocket frame mask bit mismatch".into(),
            ));
        }
        let len_code = b1 & 0x7F;
        let mut header_len = 2usize;
        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                header_len += 2;
                if !self.ensure_bytes(header_len).await? {
                    return Err(WsError::Protocol("truncated 16-bit frame length".into()));
                }
                let s = self.buffered();
                usize::from(u16::from_be_bytes([s[2], s[3]]))
            }
            127 => {
                header_len += 8;
                if !self.ensure_bytes(header_len).await? {
                    return Err(WsError::Protocol("truncated 64-bit frame length".into()));
                }
                let s = self.buffered();
                let raw = u64::from_be_bytes(s[2..10].try_into().unwrap());
                if raw > MAX_MESSAGE_BYTES as u64 {
                    return Err(WsError::Protocol("WebSocket frame exceeds 64 MiB".into()));
                }
                raw as usize
            }
            _ => unreachable!(),
        };
        if (opcode & 0x08) != 0 && (!fin || payload_len > 125) {
            return Err(WsError::Protocol("invalid WebSocket control frame".into()));
        }
        if payload_len > MAX_MESSAGE_BYTES {
            return Err(WsError::Protocol("WebSocket frame exceeds 64 MiB".into()));
        }
        let mask_offset = header_len;
        if masked {
            header_len += 4;
        }
        let total = header_len + payload_len;
        if !self.ensure_bytes(total).await? {
            return Err(WsError::Protocol(
                "truncated WebSocket frame payload".into(),
            ));
        }
        let mask = if masked {
            let s = self.buffered();
            Some([
                s[mask_offset],
                s[mask_offset + 1],
                s[mask_offset + 2],
                s[mask_offset + 3],
            ])
        } else {
            None
        };
        let mut payload = self.buffered()[header_len..total].to_vec();
        self.consume(total);
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
        Ok(Some((fin, opcode, payload)))
    }
}

fn header_has_token(headers: &HeaderMap, name: &str, token: &str) -> bool {
    headers.get_all(name).any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case(token))
        })
    })
}

/// Validates RFC 6455 §7.4.1 wire Close status codes.
fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn finish_data(opcode: u8, payload: Vec<u8>) -> Result<Message, WsError> {
    if opcode == 0x1 {
        let s = String::from_utf8(payload)
            .map_err(|_| WsError::Protocol("text frame is not valid UTF-8".into()))?;
        Ok(Message::Text(s))
    } else {
        Ok(Message::Binary(payload))
    }
}

pub(crate) fn read_ws_messages(
    input: &[u8],
    expect_masked: bool,
    read_step: usize,
) -> Result<Vec<Message>, WsError> {
    let mut reader = WsReader {
        stream: crate::_fuzz::SliceReader::new(input, read_step),
        buf: Vec::new(),
        pos: 0,
        expect_masked,
        frag_opcode: None,
        frag_buf: Vec::new(),
    };
    let mut msgs = Vec::new();
    while let Some(res) =
        crate::now_or_never(reader.next()).expect("in-memory SliceReader never returns Pending")
    {
        msgs.push(res?);
    }
    Ok(msgs)
}

/// Computes `base64(SHA-1(key || WS_GUID))` per RFC 6455 §4.2.2.
pub fn compute_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    encode_base64(hash.as_ref())
}

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ABC[((n >> 18) & 63) as usize]));
        out.push(char::from(ABC[((n >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(ABC[((n >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(ABC[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn rfc_6455_accept_vector() {
        assert_eq!(
            compute_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn client_and_server_exchange_text_binary_ping_and_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(tcp, |req| {
                if req.query() == Some("token=ok") {
                    Ok(())
                } else {
                    Err(RejectResponse::new(StatusCode::UNAUTHORIZED, "no"))
                }
            })
            .await
            .unwrap();
            let msg = ws.next().await.unwrap().unwrap();
            assert_eq!(msg, Message::Text("hello".into()));
            ws.send(Message::Binary(vec![1, 2, 3, 4])).await.unwrap();
            let ping = ws.next().await.unwrap().unwrap();
            assert_eq!(ping, Message::Ping(b"p1".to_vec()));
            ws.send(Message::Pong(b"p1".to_vec())).await.unwrap();
            ws.close(Some(CloseFrame {
                code: 4004,
                reason: "expired".into(),
            }))
            .await
            .unwrap();
        });

        let req = ClientRequest::new(&format!("ws://{addr}/ws?token=ok")).unwrap();
        let (mut ws, _) = connect_async(req, None).await.unwrap();
        ws.send(Message::Text("hello".into())).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Binary(vec![1, 2, 3, 4])
        );
        ws.send(Message::Ping(b"p1".to_vec())).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Pong(b"p1".to_vec())
        );
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Close(Some(CloseFrame {
                code: 4004,
                reason: "expired".into()
            }))
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn server_rejects_unauthorized_upgrade_with_http_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = accept_hdr_async(tcp, |_| {
                Err(RejectResponse::new(StatusCode::FORBIDDEN, "denied"))
            })
            .await;
        });
        let req = ClientRequest::new(&format!("ws://{addr}/ws")).unwrap();
        let err = connect_async(req, None).await.err().unwrap();
        assert!(
            err.to_string().contains("HTTP error: 403 Forbidden"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn multibyte_close_reason_truncates_cleanly_and_oversized_control_frame_rejects_early() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let long_reason = "—".repeat(60); // 180 bytes of 3-byte UTF-8 em-dashes
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let frame = ws.next().await.unwrap().unwrap();
            match frame {
                Message::Close(Some(cf)) => {
                    assert_eq!(cf.code, 1000);
                    assert!(cf.reason.len() <= 123);
                    assert!(cf.reason.chars().all(|c| c == '—'));
                }
                other => panic!("expected Close frame, got {other:?}"),
            }
        });
        let req = ClientRequest::new(&format!("ws://{addr}/ws")).unwrap();
        let (mut ws, _) = connect_async(req, None).await.unwrap();
        ws.send(Message::Close(Some(CloseFrame {
            code: 1000,
            reason: long_reason,
        })))
        .await
        .unwrap();
        server.await.unwrap();

        // Unmasked server Ping claiming 16-bit payload length 200 (> 125) with 0 payload bytes sent:
        // must fail immediately on the frame header without waiting for 200 bytes.
        let (mut server_side, client_side) = tokio::io::duplex(64);
        server_side
            .write_all(&[0x89, 126, 0x00, 200])
            .await
            .unwrap();
        let mut reader = WsReader {
            stream: client_side,
            buf: Vec::new(),
            pos: 0,
            expect_masked: false,
            frag_opcode: None,
            frag_buf: Vec::new(),
        };
        let err = reader.next().await.unwrap().unwrap_err();
        assert!(err.to_string().contains("control frame"), "{err}");
    }

    #[tokio::test]
    async fn connect_timeout_and_rfc6455_validation_and_close_handshake() {
        // 1. Stalled server triggers connect timeout
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            if let Ok((_s, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let req = ClientRequest::new(&format!("ws://{addr}/stall")).unwrap();
        let err = connect_async_with_timeout(req, None, Duration::from_millis(120))
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("timed out"), "{err}");

        // 2. Server rejects missing Connection: Upgrade and wrong Sec-WebSocket-Version
        let (mut cli, srv) = tokio::io::duplex(256);
        cli.write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        let err = accept_async(srv).await.err().unwrap();
        assert!(err.to_string().contains("Sec-WebSocket-Version"), "{err}");

        // 3. Invalid RFC 6455 wire Close code (1005) is rejected
        let (mut srv_raw, cli_raw) = tokio::io::duplex(64);
        srv_raw.write_all(&[0x88, 0x02, 0x03, 0xED]).await.unwrap(); // code 1005
        let mut reader = WsReader {
            stream: cli_raw,
            buf: Vec::new(),
            pos: 0,
            expect_masked: false,
            frag_opcode: None,
            frag_buf: Vec::new(),
        };
        let err = reader.next().await.unwrap().unwrap_err();
        assert!(err.to_string().contains("1005"), "{err}");

        // 4. Graceful close_handshake waits for peer Close echo
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            if let Some(Ok(Message::Close(cf))) = ws.next().await {
                ws.send(Message::Close(cf)).await.unwrap();
            }
        });
        let req2 = ClientRequest::new(&format!("ws://{addr2}/ws")).unwrap();
        let (mut ws, _) = connect_async(req2, None).await.unwrap();
        let echoed = ws
            .close_handshake(
                Some(CloseFrame {
                    code: 1000,
                    reason: "bye".into(),
                }),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            echoed,
            Some(CloseFrame {
                code: 1000,
                reason: "bye".into()
            })
        );
        srv_task.await.unwrap();
    }
}
