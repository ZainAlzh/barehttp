# barehttp

Zero-`unsafe`, minimal-dependency async **HTTP/1.1**, **SSE**, **RFC 6455 WebSocket** (client + server), **pure-Rust DEFLATE/gzip**, **TLS**, and **WHATWG URL** stack built directly on `tokio` + `rustls` + `aws-lc-rs`.

No `hyper`. No `reqwest`. No `tungstenite`. No `flate2`. No `url`. No `http`. No `futures-util`.

```rust
#![forbid(unsafe_code)]
```

---

## Why `barehttp`?

Standard Rust HTTP + WebSocket stacks pull in 150–250+ transitive crates across `hyper`, `reqwest`, `tokio-tungstenite`, `flate2`/`miniz_oxide`, `url`, and `http`. `barehttp` implements the core wire protocols in **~7,400 lines of `#![forbid(unsafe_code)]` Rust** (including inline unit tests and reference decoder) on top of **7 direct dependencies**:

| Direct dependency | Role |
| :--- | :--- |
| `tokio` | Async TCP runtime, timers, and I/O traits |
| `rustls` + `tokio-rustls` | TLS 1.2 / 1.3 transport (explicit `aws-lc-rs` provider, zero global default) |
| `aws-lc-rs` | CSPRNG, SHA-1 (`Sec-WebSocket-Accept`), SHA-256, TLS crypto |
| `rustls-platform-verifier` | Native OS root-certificate verification |
| `serde` + `serde_json` | JSON request/response helpers |

---

## Architecture & Module Map

| Module | LOC | What it implements |
| :--- | ---: | :--- |
| `src/http.rs` | 3,155 | Async HTTP/1.1 client, keep-alive connection pool with TLS 1.3 post-handshake awareness, streaming `chunk()` / SSE reads, chunked transfer decoding, HTTP & HTTPS `CONNECT` proxies (with `Proxy-Authorization`), configurable redirect policies, and per-request wire + decompressed byte caps |
| `src/gzip.rs` | 1,149 | Pure-Rust RFC 1952 (gzip) & RFC 1951 (DEFLATE) bounded decompressor: stored, fixed-Huffman, and dynamic-Huffman blocks with 9-bit fast LUT, slice-by-8 CRC-32, period-doubling overlapping-match copy, concatenated members, and anti-zip-bomb caps |
| `src/ws.rs` | 1,133 | RFC 6455 WebSocket client & server (`connect_async`, `connect_async_with_timeout`, `accept_async`, `accept_hdr_async`), fragmented message reassembly with interleaved control frames, graceful `close_handshake`, cursor-buffered framing, and strict Close code validation |
| `src/url.rs` | 808 | Strict ASCII / WHATWG-compatible URL parser: full-width ASCII & ideographic-dot folding, percent-decoded host normalization, 1–4 part decimal/octal/hex IPv4 canonicalization, CRLF/control rejection, and RFC 3986 relative resolution |
| `src/gzip_reference.rs` | 525 | Independent reference DEFLATE decoder used exclusively in `#[cfg(test)]` for 5,000+ differential fuzz, bitflip, and truncation checks |
| `src/headers.rs` | 452 | `Method`, `StatusCode`, `HeaderName`, `HeaderValue` (with `set_sensitive(true)` redaction), and `HeaderMap` enforcing RFC 9110 `tchar` tokens |
| `src/tls.rs` | 144 | `MaybeTlsStream`, `platform_client_config()`, and fail-closed DER `pinned_client_config()` (explicit `aws-lc-rs` provider) |
| `src/lib.rs` | 85 | Public exports, `#![forbid(unsafe_code)]`, AWS-LC SHA-256 & CSPRNG helpers, `now_or_never`, `catch_unwind` |

---

## Security & Protocol Invariants

- **`#![forbid(unsafe_code)]`** crate-wide.
- **TLS 1.3-safe keep-alive pooling:** Idle plain sockets are checked via non-blocking `poll_peek`. Idle TLS sockets drain waiting records non-blockingly through `rustls` (`read_tls` + `process_new_packets`), so legitimate TLS 1.3 post-handshake `NewSessionTicket` / `KeyUpdate` records keep pooled connections alive while TLS `close_notify` alerts and unsolicited plaintext cause immediate eviction *before* any non-idempotent request (such as `POST`) is written.
- **Anti-smuggling & strict RFC 9112 framing:** Rejects whitespace before header colons (`Content-Length : 5`), rejects conflicting `Content-Length` headers, applies chunked decoding only when `chunked` is the final `Transfer-Encoding`, disables connection reuse when both `Transfer-Encoding` and `Content-Length` appear, and skips `1xx` informational responses.
- **Cross-origin redirect protection:** Automatically strips `Authorization`, `Proxy-Authorization`, `Host`, `Cookie`, and any header marked `HeaderValue::set_sensitive(true)` across origin changes.
- **Gzip bomb & heap-amplification defense:** Validates gzip magic/method *before* reading untrusted trailer `ISIZE`, bounds initial buffer reservation, and enforces hard caps on both wire bytes and inflated output bytes (`Error::is_over_limit()`).
- **Explicit TLS provider pinning:** Every `rustls::ClientConfig` binds `aws-lc-rs` directly, never relying on `CryptoProvider::install_default`. `pinned_client_config()` fails closed on malformed DER or empty root sets.
- **RFC 6455 WebSocket hardening:** Bounded connect/upgrade timeouts (`DEFAULT_CONNECT_TIMEOUT = 30s`), strict `Upgrade`/`Connection`/`Sec-WebSocket-Version: 13` verification (with `426 Upgrade Required`), RFC 6455 §7.4.1 Close code validation, UTF-8 char-boundary truncation on close reasons, and 64 MiB frame/message caps.

---

## Quickstart

### HTTP/1.1 Keep-Alive Client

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
    token.set_sensitive(true); // redacted in Debug and stripped on cross-origin redirect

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

### RFC 6455 WebSocket Client & Server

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
    .close_handshake(Some(CloseFrame { code: 1000, reason: "done".into() }), Duration::from_secs(2))
    .await?;
```

Run the self-contained loopback example (no external network required):

```sh
cargo run --example fetch_and_ws
```

---

## Local Loopback Benchmarks

Measured on Linux x86_64 (`cargo run --release --example bench`, single-connection loopback, Rust 1.98):

| Benchmark | Measured Throughput | Latency |
| :--- | ---: | ---: |
| HTTP/1.1 keep-alive (`5,000` sequential reqs, 1 conn) | **94,926 req/s** | **10.5 µs/req** |
| RFC 6455 WebSocket 256 B binary RTT (`10,000` msgs) | **98,367 rtt/s** | **10.2 µs/rtt** |
| Pure-Rust DEFLATE dynamic-Huffman (`122.5 MiB`) | **630.1 MiB/s** | — |
| Pure-Rust gzip stored + slice-by-8 CRC-32 (`200.0 MiB`) | **2,798.5 MiB/s** | — |

Reproduce locally:

```sh
cargo run --release --example bench
```

---

## Verification & Differential Testing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

`src/gzip.rs` includes deterministic differential vectors generated by Python's `zlib` (`testdata/gzip/gen_vectors.py`) across stored, fixed-Huffman, dynamic-Huffman, long overlapping runs, Huffman-only, empty, concatenated-member, and `FHCRC`/`FEXTRA`/`FNAME`/`FCOMMENT` headers, plus 5,000+ bitflip and truncation tests checked against `src/gzip_reference.rs`.

---

## Intentional Scope & Non-Goals

- **HTTP/1.1 only:** No HTTP/2 or HTTP/3 framing (by design, to keep the transport small, auditable, and zero-`hyper`).
- **Buffered gzip:** `Response::chunk()` streams plain responses directly off the socket, while `Content-Encoding: gzip` responses are bounded-read and inflated once up to `max_body_bytes` before yielding chunks.
- **No `permessage-deflate`:** WebSocket transport implements core RFC 6455 framing without compressed frame extensions.

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
