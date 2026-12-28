#![no_main]

use barehttp::HeaderName;
use libfuzzer_sys::fuzz_target;

fn check_head(bytes: &[u8]) {
    if let Ok((_, status, headers)) = barehttp::_fuzz::parse_response_head(bytes) {
        assert!((100..=999).contains(&status.as_u16()));
        for (name, val) in headers.iter() {
            assert_eq!(HeaderName::try_from_str(name.as_str()).as_ref(), Ok(name));
            assert!(
                !val.as_bytes()
                    .iter()
                    .any(|&b| b == b'\r' || b == b'\n' || b == 0 || b == 0x7F)
            );
        }
        if let Ok(Some(cl)) = barehttp::_fuzz::parse_content_length(&headers) {
            for val in headers.get_all(barehttp::header::CONTENT_LENGTH) {
                let s = val.to_str().expect("validated content-length is UTF-8");
                for part in s.split(',') {
                    assert_eq!(part.trim().parse::<u64>().ok(), Some(cl));
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check_head(data);
    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
        check_head(&data[..pos]);
    }
});
