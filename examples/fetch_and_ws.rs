//! End-to-end loopback showcase: HTTP/1.1 keep-alive JSON client + RFC 6455 WebSocket echo.
//!
//! Run with: `cargo run --example fetch_and_ws`

use std::time::Duration;

use barehttp::ws::{self, ClientRequest, CloseFrame, Message};
use barehttp::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Serialize, Deserialize)]
struct PingReply {
    ok: bool,
    transport: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Minimal loopback HTTP/1.1 keep-alive server
    let http_listener = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = http_listener.local_addr()?;
    tokio::spawn(async move {
        let Ok((mut sock, _)) = http_listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 2048];
        for _ in 0..2 {
            let Ok(n) = sock.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let body = r#"{"ok":true,"transport":"barehttp/http1.1"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            if sock.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
        }
    });

    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .user_agent("barehttp-example/0.1")
        .build()?;

    let reply: PingReply = client
        .get(format!("http://{http_addr}/ping"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("HTTP/1.1 JSON reply: {reply:?}");

    // 2. Minimal loopback RFC 6455 WebSocket server + client
    let ws_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ws_addr = ws_listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (tcp, _) = ws_listener.accept().await.unwrap();
        let mut ws = ws::accept_hdr_async(tcp, |req| {
            if req.path() == "/ws" {
                Ok(())
            } else {
                Err(ws::RejectResponse::new(StatusCode::NOT_FOUND, "not found"))
            }
        })
        .await
        .unwrap();
        if let Some(Ok(Message::Text(text))) = ws.next().await {
            ws.send(Message::Text(format!("echo:{text}")))
                .await
                .unwrap();
        }
        if let Some(Ok(Message::Close(cf))) = ws.next().await {
            let _ = ws.send(Message::Close(cf)).await;
        }
    });

    let req = ClientRequest::new(&format!("ws://{ws_addr}/ws"))?;
    let (mut stream, _) = ws::connect_async(req, None).await?;
    stream.send(Message::text("hello barehttp")).await?;
    if let Some(msg) = stream.next().await {
        println!("WebSocket reply: {:?}", msg?);
    }
    let peer_close = stream
        .close_handshake(
            Some(CloseFrame {
                code: 1000,
                reason: "done".into(),
            }),
            Duration::from_secs(2),
        )
        .await?;
    println!("WebSocket close echo: {peer_close:?}");
    srv.await?;
    Ok(())
}
