#![forbid(unsafe_code)]

use barehttp::ws::{CloseFrame, Message};
use barehttp::{_fuzz, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Url, gzip, header};

/// Deterministic SplitMix64 PRNG so randomized property and mutation tests are 100% reproducible
/// across runs and require zero external dev-dependencies.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.next_u8());
        }
        out
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        const INTERESTING: [u8; 16] = [
            0x00, 0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x20, 0x25, 0x2F, 0x3A, 0x5C, 0x7E, 0x7F, 0x80,
            0x8B, 0xFF,
        ];
        let mut buf = seed.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] ^= 1u8 << self.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] = INTERESTING[self.next_usize(INTERESTING.len())];
                }
                2 if !buf.is_empty() => {
                    let cut = self.next_usize(buf.len());
                    buf.truncate(cut);
                }
                3 if buf.len() < 4096 => {
                    let i = self.next_usize(buf.len() + 1);
                    let extra = 1 + self.next_usize(8);
                    for _ in 0..extra {
                        let b = if self.gen_bool() {
                            INTERESTING[self.next_usize(INTERESTING.len())]
                        } else {
                            self.next_u8()
                        };
                        buf.insert(i, b);
                    }
                }
                4 if buf.len() > 1 => {
                    let start = self.next_usize(buf.len());
                    let max_del = (buf.len() - start).min(16);
                    let del = 1 + self.next_usize(max_del);
                    buf.drain(start..start + del);
                }
                _ if !buf.is_empty() && buf.len() < 2048 => {
                    let start = self.next_usize(buf.len());
                    let max_len = (buf.len() - start).min(24);
                    let len = 1 + self.next_usize(max_len);
                    let slice = buf[start..start + len].to_vec();
                    let at = self.next_usize(buf.len() + 1);
                    buf.splice(at..at, slice);
                }
                _ => {
                    buf.push(self.next_u8());
                }
            }
        }
        buf
    }
}

fn encode_chunked(chunks: &[&[u8]], rng: &mut Rng, trailers: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        let hex = if rng.gen_bool() {
            format!("{:x}", chunk.len())
        } else {
            format!("{:X}", chunk.len())
        };
        if rng.gen_bool() {
            out.extend_from_slice(b"  ");
        }
        out.extend_from_slice(hex.as_bytes());
        if rng.gen_bool() {
            out.extend_from_slice(b";ext=1");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n");
    for t in trailers {
        out.extend_from_slice(t.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn encode_ws_frame(
    fin: bool,
    opcode: u8,
    payload: &[u8],
    mask: Option<[u8; 4]>,
    len_encoding: u8,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    let len = payload.len();
    if len_encoding == 2 || len > u16::MAX as usize {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    } else if len_encoding == 1 || len >= 126 {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | (len as u8));
    }
    if let Some(m) = mask {
        frame.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ m[i & 3]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}

#[test]
fn gzip_diff_property_and_mutation() {
    let seeds: &[&[u8]] = &[
        include_bytes!("../testdata/gzip/empty.gz"),
        include_bytes!("../testdata/gzip/members.gz"),
        include_bytes!("../testdata/gzip/header_flags.gz"),
        include_bytes!("../testdata/gzip/fixed.gz"),
        include_bytes!("../testdata/gzip/dynamic_fixture.gz"),
    ];
    let mut rng = Rng::new(0xBA7E_6219_0001);

    let check = |input: &[u8], cap: usize| {
        assert_eq!(gzip::crc32(input), _fuzz::gzip_reference_crc32(input));
        assert_eq!(
            gzip::decompress(input, cap),
            _fuzz::gzip_reference_decompress(input, cap),
            "differential mismatch on {} bytes with cap={cap}",
            input.len()
        );
    };

    for &seed in seeds {
        check(seed, 256 * 1024);
        check(seed, 0);
        check(seed, 17);
    }

    // Mutate valid gzip streams (including concatenations) and compare against reference decoder.
    for i in 0..1_200 {
        let base = seeds[i % seeds.len()];
        let mut mutated = rng.mutate(base);
        if i % 7 == 0 {
            mutated.extend_from_slice(seeds[(i + 1) % 3]);
        }
        check(&mutated, 256 * 1024);
        let tight = rng.next_usize(128);
        check(&mutated, tight);
    }

    // Pure random bytes (plus valid gzip header prefix) to probe parser error paths.
    for _ in 0..500 {
        let mut raw = rng.gen_bytes(256);
        if rng.gen_bool() && raw.len() >= 4 {
            raw[0] = 0x1F;
            raw[1] = 0x8B;
            raw[2] = 8;
        }
        check(&raw, 16 * 1024);
    }
}

#[test]
fn http_head_property_and_mutation() {
    let mut rng = Rng::new(0xBA7E_4E4D_0002);

    let verify_head = |bytes: &[u8]| {
        if let Ok((_, status, headers)) = _fuzz::parse_response_head(bytes) {
            assert!((100..=999).contains(&status.as_u16()));
            for (name, val) in headers.iter() {
                assert_eq!(HeaderName::try_from_str(name.as_str()).as_ref(), Ok(name));
                assert!(
                    !val.as_bytes()
                        .iter()
                        .any(|&b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7F)
                );
            }
            if let Ok(Some(cl)) = _fuzz::parse_content_length(&headers) {
                for val in headers.get_all(header::CONTENT_LENGTH) {
                    let s = val.to_str().expect("validated content-length is UTF-8");
                    for part in s.split(',') {
                        assert_eq!(part.trim().parse::<u64>().ok(), Some(cl));
                    }
                }
            }
        }
    };

    // Structured valid heads + known smuggling edge cases.
    let mut corpus: Vec<Vec<u8>> = vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nContent-Type: application/json".to_vec(),
        b"HTTP/1.0 301 Moved\r\nLocation: /next\r\nConnection: keep-alive".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\nContent-Length: 5".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length : 5".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked".to_vec(),
        b"HTTP/2.0 200 OK\r\nContent-Length: 0".to_vec(),
    ];

    // Confirm specific RFC 9112 invariants on structured inputs.
    let (h11, st, hdrs) = _fuzz::parse_response_head(&corpus[2]).expect("matching multi-CL");
    assert!(h11);
    assert_eq!(st, StatusCode::OK);
    assert_eq!(_fuzz::parse_content_length(&hdrs).unwrap(), Some(5));

    let (_, _, bad_cl_hdrs) = _fuzz::parse_response_head(&corpus[3]).expect("parsed head");
    assert!(_fuzz::parse_content_length(&bad_cl_hdrs).is_err());
    assert!(_fuzz::parse_response_head(&corpus[4]).is_err());

    // Header count cap boundary (128 allowed, 129 rejected).
    let mut exact_128 = String::from("HTTP/1.1 200 OK");
    for i in 0..128 {
        exact_128.push_str(&format!("\r\nx-hdr-{i}: v{i}"));
    }
    assert!(_fuzz::parse_response_head(exact_128.as_bytes()).is_ok());
    exact_128.push_str("\r\nx-hdr-128: overflow");
    assert!(_fuzz::parse_response_head(exact_128.as_bytes()).is_err());

    // Generate randomized structured response heads and mutated variants.
    for i in 0..1_500 {
        let ver = if rng.gen_bool() {
            "HTTP/1.1"
        } else {
            "HTTP/1.0"
        };
        let code = 100 + rng.next_usize(500);
        let mut head = format!("{ver} {code} Reason\r\n").into_bytes();
        let n_hdrs = rng.next_usize(12);
        for h in 0..n_hdrs {
            if h == 0 && rng.gen_bool() {
                let cl = rng.next_usize(100_000);
                head.extend_from_slice(format!("Content-Length: {cl}\r\n").as_bytes());
            } else {
                head.extend_from_slice(format!("X-Fuzz-{h}: val-{}\r\n", rng.next_u8()).as_bytes());
            }
        }
        if i < 64 {
            corpus.push(head.clone());
        }
        verify_head(&head);
        let mutated = rng.mutate(&head);
        verify_head(&mutated);
    }

    for i in 0..800 {
        let base = &corpus[i % corpus.len()];
        let mutated = rng.mutate(base);
        verify_head(&mutated);
        let random = rng.gen_bytes(256);
        verify_head(&random);
    }
}

#[test]
fn http_chunked_property_and_mutation() {
    let mut rng = Rng::new(0xBA7E_C400_0003);
    const CAP: usize = 64 * 1024;

    let check_equivalence = |wire: &[u8], cap: usize, step: usize| {
        let whole = _fuzz::decode_chunked(wire, wire.len().max(1), cap);
        if let Ok(ref out) = whole {
            assert!(out.len() <= cap);
        }
        let streamed = _fuzz::decode_chunked(wire, step, cap);
        match (&whole, &streamed) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.kind(), eb.kind());
                assert_eq!(ea.is_over_limit(), eb.is_over_limit());
            }
            _ => panic!("chunked decode mismatch for step={step}, cap={cap}"),
        }
        whole
    };

    // Valid randomized multi-chunk payloads round-trip cleanly across chunking and read steps.
    let mut seeds = Vec::new();
    for i in 0..500 {
        let n_chunks = rng.next_usize(8);
        let mut owned_chunks = Vec::with_capacity(n_chunks);
        let mut expected = Vec::new();
        for _ in 0..n_chunks {
            let chunk = rng.gen_bytes(128);
            expected.extend_from_slice(&chunk);
            owned_chunks.push(chunk);
        }
        let slices: Vec<&[u8]> = owned_chunks.iter().map(Vec::as_slice).collect();
        let trailers: &[&str] = if i % 3 == 0 {
            &["X-Trailer-A: 1", "X-Trailer-B: ok"]
        } else {
            &[]
        };
        let wire = encode_chunked(&slices, &mut rng, trailers);
        let step = 1 + (i % 7);
        let decoded = check_equivalence(&wire, CAP, step).expect("valid chunked stream");
        assert_eq!(decoded, expected);

        if !expected.is_empty() {
            let tight_err = check_equivalence(&wire, expected.len() - 1, step)
                .expect_err("must enforce max_body_bytes");
            assert!(tight_err.is_over_limit());
        }
        if seeds.len() < 64 {
            seeds.push(wire);
        }
    }

    // Mutated chunked streams + random bytes must never panic and must agree across read steps.
    for i in 0..1_500 {
        let base = &seeds[i % seeds.len()];
        let mutated = rng.mutate(base);
        let step = 1 + (i % 7);
        let _ = check_equivalence(&mutated, CAP, step);
        let _ = check_equivalence(&mutated, rng.next_usize(64), step);
    }

    for i in 0..600 {
        let random = rng.gen_bytes(256);
        let step = 1 + (i % 5);
        let _ = check_equivalence(&random, CAP, step);
    }
}

#[test]
fn ws_frame_property_and_mutation() {
    let mut rng = Rng::new(0xBA7E_5F5F_0004);

    let verify_ws = |wire: &[u8], expect_masked: bool, step: usize| {
        let whole = _fuzz::read_ws_messages(wire, expect_masked, wire.len().max(1));
        if let Ok(ref msgs) = whole {
            for msg in msgs {
                match msg {
                    Message::Ping(b) | Message::Pong(b) => assert!(b.len() <= 125),
                    Message::Close(Some(cf)) => {
                        assert!(matches!(cf.code, 1000..=1003 | 1007..=1014 | 3000..=4999));
                        assert!(cf.reason.len() <= 123);
                    }
                    Message::Text(_) | Message::Binary(_) | Message::Close(None) => {}
                }
            }
        }
        let streamed = _fuzz::read_ws_messages(wire, expect_masked, step);
        match (&whole, &streamed) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(_), Err(_)) => {}
            _ => panic!("ws streaming mismatch masked={expect_masked} step={step}"),
        }
        whole
    };

    // Valid single and fragmented WebSocket message sequences (both masked and unmasked).
    let mut seeds = Vec::new();
    for i in 0..400 {
        let masked = rng.gen_bool();
        let make_mask = |rng: &mut Rng| -> Option<[u8; 4]> {
            if masked {
                Some([rng.next_u8(), rng.next_u8(), rng.next_u8(), rng.next_u8()])
            } else {
                None
            }
        };
        let mut wire = Vec::new();
        let mut expected = Vec::new();

        // Fragmented text/binary with interleaved Ping control frame.
        if i % 3 == 0 {
            let p1 = b"hello ".to_vec();
            let p2 = b"fragmented".to_vec();
            let ping = b"hb".to_vec();
            wire.extend_from_slice(&encode_ws_frame(false, 0x1, &p1, make_mask(&mut rng), 0));
            wire.extend_from_slice(&encode_ws_frame(true, 0x9, &ping, make_mask(&mut rng), 0));
            wire.extend_from_slice(&encode_ws_frame(
                true,
                0x0,
                &p2,
                make_mask(&mut rng),
                (i % 3) as u8,
            ));
            expected.push(Message::Ping(ping));
            expected.push(Message::Text("hello fragmented".into()));
        } else {
            let payload = rng.gen_bytes(if i % 5 == 0 { 200 } else { 64 });
            wire.extend_from_slice(&encode_ws_frame(
                true,
                0x2,
                &payload,
                make_mask(&mut rng),
                (i % 3) as u8,
            ));
            expected.push(Message::Binary(payload));
        }

        // Valid Close frame at end.
        let valid_codes: [u16; 6] = [1000, 1001, 1002, 1008, 3000, 4999];
        let code = valid_codes[i % valid_codes.len()];
        let mut close_payload = code.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"bye");
        wire.extend_from_slice(&encode_ws_frame(
            true,
            0x8,
            &close_payload,
            make_mask(&mut rng),
            0,
        ));
        expected.push(Message::Close(Some(CloseFrame {
            code,
            reason: "bye".into(),
        })));

        let step = 1 + (i % 7);
        let decoded = verify_ws(&wire, masked, step).expect("valid WS frames");
        assert_eq!(decoded, expected);
        // Flipping expect_masked must reject non-empty streams due to mask mismatch.
        assert!(_fuzz::read_ws_messages(&wire, !masked, step).is_err());

        if seeds.len() < 64 {
            seeds.push(wire);
        }
    }

    // Explicitly verify reserved Close codes are always rejected.
    for reserved in [0u16, 999, 1004, 1005, 1006, 1015, 2999, 5000] {
        let wire = encode_ws_frame(true, 0x8, &reserved.to_be_bytes(), None, 0);
        assert!(verify_ws(&wire, false, 1).is_err());
    }

    // Mutated frames + random bytes across both masked and unmasked modes.
    for i in 0..1_500 {
        let base = &seeds[i % seeds.len()];
        let mutated = rng.mutate(base);
        let step = 1 + (i % 7);
        let _ = verify_ws(&mutated, false, step);
        let _ = verify_ws(&mutated, true, step);
    }

    for i in 0..600 {
        let random = rng.gen_bytes(160);
        let step = 1 + (i % 5);
        let _ = verify_ws(&random, false, step);
        let _ = verify_ws(&random, true, step);
    }
}

#[test]
fn url_parse_property_and_mutation() {
    let mut rng = Rng::new(0xBA7E_0011_0005);
    let base = Url::parse("https://example.com/a/b/c?x=1#frag").expect("static base URL");

    let check_url = |raw: &str, rel: &str| {
        if let Ok(url) = Url::parse(raw) {
            assert!(!url.as_str().bytes().any(|b| b < 0x20 || b == 0x7F));
            let target = url.request_target();
            assert!(!target.bytes().any(|b| b <= 0x20 || b >= 0x7F));
            let _ = url.host_header();
            let _ = url.absolute_request_target();
            let _ = url.connect_target();
            let _ = url.same_origin(&url);
            let _ = Url::parse(url.as_str());

            if matches!(url.scheme(), "http" | "https" | "ws" | "wss")
                && url.username().is_empty()
                && url.password().is_none()
                && !url.host_str().unwrap_or("").contains('%')
            {
                assert_eq!(Url::parse(url.as_str()).as_ref(), Ok(&url));
            }

            if let Ok(joined) = url.join(rel) {
                assert!(!joined.as_str().bytes().any(|b| b < 0x20 || b == 0x7F));
                assert!(
                    !joined
                        .request_target()
                        .bytes()
                        .any(|b| b <= 0x20 || b >= 0x7F)
                );
            }
        }
    };

    let seed_urls = [
        "https://example.com/path/to/resource?a=1&b=2#sec",
        "http://127.0.0.1:8080/v1/health",
        "http://0x7f.0.0.1/octal-hex",
        "http://2130706433/single-int-ipv4",
        "https://[::1]:443/v6",
        "wss://user:pass@stream.example.com:8443/ws?ch=all",
        "http://example\u{3002}com/ideographic-dot",
        "http://\u{FF45}\u{FF58}\u{FF41}\u{FF4D}\u{FF50}\u{FF4C}\u{FF45}.com/fullwidth",
        "https://example.com\\win\\path?q=a b#f",
        "http://%65xample.com/%2e%2e/test",
        "custom+scheme://host.local/opaque?k=v",
        "mailto:user@example.com",
    ];
    let rels = [
        "",
        "/",
        "../up?x=2#h",
        "//other.example.com/p",
        "https://third.example.com:9000/z",
        "?only-query=1",
        "#only-frag",
        "/space path/\u{00E9}",
    ];

    for u in seed_urls {
        for r in rels {
            check_url(u, r);
        }
    }

    for i in 0..2_000 {
        let seed = seed_urls[i % seed_urls.len()].as_bytes();
        let mutated = rng.mutate(seed);
        let s = String::from_utf8_lossy(&mutated);
        let rel = rels[i % rels.len()];
        check_url(&s, rel);
        let _ = base.join(&s);
    }

    for _ in 0..600 {
        let raw = rng.gen_bytes(96);
        let s = String::from_utf8_lossy(&raw);
        check_url(&s, "../rel");
        let _ = base.join(&s);
    }
}

#[test]
fn headers_parse_property_and_mutation() {
    let mut rng = Rng::new(0xBA7E_4EAD_0006);

    // Exhaustive single-byte checks for HeaderName and HeaderValue.
    for b in 0u8..=255 {
        let slice = [b];
        let val_res = HeaderValue::from_bytes(&slice);
        let expect_val_ok =
            !(b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F);
        assert_eq!(val_res.is_ok(), expect_val_ok, "HeaderValue byte {b:#x}");

        if let Ok(s) = std::str::from_utf8(&slice) {
            let name_res = HeaderName::try_from_str(s);
            let method_ok = Method::Custom(s.to_owned()).is_valid();
            assert_eq!(name_res.is_ok(), method_ok, "tchar byte {b:#x}");
        }
    }

    // StatusCode boundary sweep.
    for code in [0u16, 99, 100, 200, 304, 426, 599, 999, 1000, u16::MAX] {
        assert_eq!(
            StatusCode::from_u16(code).is_ok(),
            (100..=999).contains(&code)
        );
    }

    // Randomized byte and UTF-8 mutations on HeaderName, HeaderValue, and HeaderMap.
    let name_seeds = [
        "Content-Type",
        "X-Custom-Header",
        "Authorization",
        "Sec-WebSocket-Key",
        "bad header",
        "bad:header",
    ];
    let val_seeds = [
        "application/json; charset=utf-8",
        "Bearer secret-token",
        "value\twith\ttabs",
        "inject\r\nX-Evil: 1",
    ];

    for i in 0..2_000 {
        let raw_val = if i % 3 == 0 {
            rng.gen_bytes(64)
        } else {
            rng.mutate(val_seeds[i % val_seeds.len()].as_bytes())
        };
        if let Ok(mut val) = HeaderValue::from_bytes(&raw_val) {
            assert!(!val.as_bytes().iter().any(|&b| {
                b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F
            }));
            val.set_sensitive(true);
            assert!(val.is_sensitive());
            assert_eq!(format!("{val:?}"), "\"Sensitive\"");
        }

        let raw_name = rng.mutate(name_seeds[i % name_seeds.len()].as_bytes());
        if let Ok(s) = std::str::from_utf8(&raw_name) {
            let name_res = HeaderName::try_from_str(s);
            assert_eq!(name_res.is_ok(), Method::Custom(s.to_owned()).is_valid());
            if let Ok(name) = name_res {
                assert!(!name.as_str().is_empty());
                assert!(name.as_str().bytes().all(|b| !b.is_ascii_uppercase()));
                assert_eq!(HeaderName::try_from_str(name.as_str()), Ok(name.clone()));

                if let Ok(val) = HeaderValue::from_bytes(&raw_val) {
                    let mut map = HeaderMap::new();
                    map.append(name.clone(), val.clone());
                    map.append(name.clone(), val.clone());
                    assert_eq!(map.get_all(name.as_str()).count(), 2);
                    map.insert(name.clone(), val);
                    assert_eq!(map.get_all(name.as_str()).count(), 1);
                    map.remove(name.as_str());
                    assert!(map.is_empty());
                }
            }
        }
    }
}
