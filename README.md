# barehttp

A `#![forbid(unsafe_code)]` async HTTP/1.1, SSE, RFC 6455 WebSocket (client and server), pure-Rust DEFLATE/gzip, TLS, and WHATWG URL crate built directly on `tokio`, `rustls`, and `aws-lc-rs`. Extracted from [Cohorra Desk](https://app.cohorra.com).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-bench-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-bench-light.png">
  <img alt="barehttp dependency collapse from ~400 crates to 7 direct dependencies and verified loopback throughput benchmarks" src="assets/architecture-bench-dark.png">
</picture>

## Why I built this

When we generated the third-party license notices for our desktop client, the Rust binary was linking roughly 400 crates. Nearly half of that dependency graph came from pulling in `hyper`, `reqwest`, `tokio-tungstenite`, `flate2`, `url`, and `http` just to make HTTP/1.1 requests, read SSE streams, keep a WebSocket open, and decompress gzip responses.

`barehttp` replaces all of those layers with one small, readable crate (~7.4k lines including inline tests and a reference decoder) on top of 7 direct dependencies: `tokio`, `rustls`, `tokio-rustls`, `aws-lc-rs`, `rustls-platform-verifier`, `serde`, and `serde_json`. One engineer can read the entire transport from socket to JSON parser in an afternoon.

## What's inside

- **HTTP/1.1 client (`src/http.rs`):** Keep-alive connection pool, streaming `chunk()` reads for SSE/large bodies, chunked transfer decoding, HTTP and HTTPS `CONNECT` proxy support (including `Proxy-Authorization`), configurable redirect policies, and per-request caps on both wire and decompressed bytes.
- **Pure-Rust DEFLATE/gzip (`src/gzip.rs`, `src/gzip_reference.rs`):** Stored, fixed-Huffman, and dynamic-Huffman RFC 1951/1952 decompression with a 9-bit fast lookup table, slice-by-8 CRC-32, period-doubling overlapping match copies, concatenated members, and hard output caps. Tested against Python `zlib` vectors and 5,000+ differential bitflip and truncation checks against an independent reference decoder.
- **RFC 6455 WebSocket client and server (`src/ws.rs`):** `connect_async`, `connect_async_with_timeout`, `accept_async`, and `accept_hdr_async` with fragmented message reassembly, interleaved control frames, graceful `close_handshake`, cursor-buffered framing (with idle capacity shrinking), and strict Close code validation.
- **WHATWG URL parser (`src/url.rs`):** Full-width ASCII and ideographic dot folding, percent-decoded host canonicalization, 1-to-4-part decimal/octal/hex IPv4 literals, CRLF/control rejection, and RFC 3986 relative resolution.
- **Headers and TLS (`src/headers.rs`, `src/tls.rs`):** RFC 9110 `tchar` header validation, `HeaderValue::set_sensitive(true)` redaction, native OS trust via `platform_client_config()`, and fail-closed DER pinning via `pinned_client_config()`. Every `rustls::ClientConfig` binds `aws-lc-rs` explicitly so it never depends on a process-global crypto provider.

## Real transport traps handled here

Most of the defensive code in this crate exists because we hit the failure mode in practice:

- **TLS 1.3 keep-alive sockets killing `POST`s after a server restart:** Checking only connection age lets a stale pooled socket fail a non-idempotent `POST` with `"connection closed before response"`. A naive TCP `poll_peek` fixes plain HTTP, but breaks TLS 1.3 because servers legitimately send post-handshake `NewSessionTicket` and `KeyUpdate` records on idle sockets. `barehttp` checks `rustls` state first, then drains waiting encrypted records non-blockingly through `rustls`: post-handshake tickets keep the connection pooled, while `close_notify` alerts and unsolicited plaintext evict the socket before a single request byte goes out.
- **Gzip bombs and untrusted length headers:** A server can send a `Content-Length: 134217728` header on a 0-byte reply or a tiny gzip payload with `ISIZE = 0xFFFFFFFF`. `barehttp` caps initial plain-body reservations at 8 MiB, validates gzip magic and method before touching `ISIZE`, bounds initial inflate allocation, and enforces `max_body_bytes` on both compressed wire bytes and inflated output (`Error::is_over_limit()`).
- **RFC 9112 smuggling and redirect leaks:** Rejects whitespace before header colons (`Content-Length : 5`), rejects conflicting `Content-Length` headers, requires `chunked` to be the final `Transfer-Encoding`, disables keep-alive if both `Transfer-Encoding` and `Content-Length` appear, and strips `Authorization`, `Proxy-Authorization`, `Host`, `Cookie`, and any `set_sensitive(true)` header on cross-origin redirects.
- **WebSocket handshake and close edge cases:** Enforces a default 30s connect/upgrade timeout (configurable via `connect_async_with_timeout`), checks `Connection: Upgrade` on both client and server, replies `426 Upgrade Required` on unsupported `Sec-WebSocket-Version`, rejects reserved RFC 6455 wire Close codes (`1005`, `1006`, etc.), and truncates oversized close reasons on valid UTF-8 char boundaries.

## Quickstart

### HTTP/1.1 client

```rust
use std::time::Duration;
use barehttp::{Client, HeaderValue};

#[tokio::main]
async fn main() -> Result<(), barehttp::Error> {
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .max_body_bytes(4 * 1024 * 1024)
        .user_agent("my-service/0.1")
        .build()?;

    let mut token = HeaderValue::from_str("Bearer secret-token").unwrap();
    token.set_sensitive(true); // redacted in Debug and stripped on cross-origin redirects

    let body = client
        .get("https://example.com/")
        .header("authorization", token)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;

    println!("received {} bytes", body.len());
    Ok(())
}
```

### WebSocket client

```rust
use std::time::Duration;
use barehttp::ws::{self, ClientRequest, CloseFrame, Message};

let req = ClientRequest::new("wss://echo.example.com/ws")?;
let (mut stream, _headers) =
    ws::connect_async_with_timeout(req, None, Duration::from_secs(5)).await?;

stream.send(Message::text("ping")).await?;
if let Some(msg) = stream.next().await {
    println!("got: {:?}", msg?);
}
let _peer = stream
    .close_handshake(
        Some(CloseFrame { code: 1000, reason: "done".into() }),
        Duration::from_secs(2),
    )
    .await?;
```

Run the self-contained loopback HTTP + WebSocket example (no external network required):

```sh
cargo run --example fetch_and_ws
```

## Benchmarks

Measured on Linux x86_64 (`cargo run --release --example bench`, single-connection loopback, Rust 1.98):

| Workload | Throughput | Latency |
| :--- | ---: | ---: |
| HTTP/1.1 keep-alive (5,000 sequential reqs, 1 conn) | **94,926 req/s** | **10.5 us/req** |
| RFC 6455 WebSocket 256 B binary RTT (10,000 msgs) | **98,367 rtt/s** | **10.2 us/rtt** |
| Pure-Rust DEFLATE dynamic-Huffman (122.5 MiB) | **630.1 MiB/s** | |
| Pure-Rust gzip stored + slice-by-8 CRC-32 (200.0 MiB) | **2,798.5 MiB/s** | |

Reproduce locally:

```sh
cargo run --release --example bench
```

## Running checks and fuzzing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

The test suite combines unit tests, loopback TLS/HTTP/WebSocket integration tests, Python `zlib` differential gzip vectors (regenerated with `testdata/gzip/gen_vectors.py`), and deterministic randomized property and mutation regression tests in `tests/fuzz_regression.rs` covering gzip decompression, HTTP/1.1 response heads, chunked framing, WebSocket framing, WHATWG URL parsing, and header validation.

For coverage-guided fuzzing with libFuzzer, `fuzz/` provides six `cargo-fuzz` targets (`gzip_diff`, `http_head`, `http_chunked`, `ws_frame`, `url_parse`, and `headers_parse`) with seed gzip inputs in `fuzz/corpus/gzip_diff/`:

```sh
cargo +nightly fuzz run gzip_diff -- -max_total_time=15
```

GitHub Actions runs a 15-second-per-target `fuzz-smoke` job weekly and on `workflow_dispatch`, while push and pull-request CI stays fast on stable Rust.

## Tradeoffs and limits

- **HTTP/1.1 only:** No HTTP/2 or HTTP/3 framing. That is the main reason the whole crate stays small and auditable.
- **Buffered gzip:** `Response::chunk()` streams plain bodies directly off the socket, while `Content-Encoding: gzip` responses are bounded-read and inflated up to `max_body_bytes` before yielding chunks.
- **No `permessage-deflate`:** WebSocket transport covers core RFC 6455 framing without compressed frame extensions.

## Deep dive

Read the full engineering write-up on the TLS 1.3 `idle_and_open()` 3-stage liveness probe and the five zero-unsafe DEFLATE/CRC-32 optimizations at [zainalzh.github.io/writing/barehttp-tls13-deflate.html](https://zainalzh.github.io/writing/barehttp-tls13-deflate.html).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
