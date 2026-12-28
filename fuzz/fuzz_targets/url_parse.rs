#![no_main]

use barehttp::Url;
use libfuzzer_sys::fuzz_target;

fn check_url(raw: &str, rel: &str) {
    if let Ok(url) = Url::parse(raw) {
        assert!(!url.as_str().bytes().any(|b| b < 0x20 || b == 0x7F));
        let target = url.request_target();
        assert!(!target.bytes().any(|b| b <= 0x20 || b >= 0x7F));
        let _ = url.host_header();
        let _ = url.absolute_request_target();
        let _ = url.connect_target();
        let _ = url.same_origin(&url);
        let _ = Url::parse(url.as_str());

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
}

fuzz_target!(|data: &[u8]| {
    let base = Url::parse("https://example.com/a/b/c?x=1#frag").expect("static base URL");
    if let Ok(s) = std::str::from_utf8(data) {
        let mut idx = s.len() / 2;
        while idx > 0 && !s.is_char_boundary(idx) {
            idx -= 1;
        }
        check_url(s, &s[idx..]);
        check_url(&s[..idx], &s[idx..]);
        if let Ok(joined) = base.join(s) {
            assert!(!joined.as_str().bytes().any(|b| b < 0x20 || b == 0x7F));
        }
    } else {
        let lossy = String::from_utf8_lossy(data);
        check_url(&lossy, "/next");
    }
});
