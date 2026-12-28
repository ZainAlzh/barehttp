#![no_main]

use libfuzzer_sys::fuzz_target;

const MAX_BODY_BYTES: usize = 64 * 1024;

fn check_chunked(data: &[u8], cap: usize) {
    let whole = barehttp::_fuzz::decode_chunked(data, data.len().max(1), cap);
    if let Ok(ref body) = whole {
        assert!(body.len() <= cap);
    }

    if data.len() <= 2048 {
        let step = data.first().map_or(1, |&b| (usize::from(b) % 7) + 1);
        let streamed = barehttp::_fuzz::decode_chunked(data, step, cap);
        match (&whole, &streamed) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.kind(), eb.kind());
                assert_eq!(ea.is_over_limit(), eb.is_over_limit());
            }
            _ => panic!("chunked streaming mismatch for step={step}, cap={cap}"),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check_chunked(data, MAX_BODY_BYTES);
    let small_cap = data.first().map_or(0, |&b| usize::from(b));
    check_chunked(data, small_cap);
});
