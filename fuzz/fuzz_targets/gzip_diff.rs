#![no_main]

use libfuzzer_sys::fuzz_target;

const MAX_OUTPUT: usize = 256 * 1024;

fuzz_target!(|data: &[u8]| {
    assert_eq!(
        barehttp::gzip::crc32(data),
        barehttp::_fuzz::gzip_reference_crc32(data)
    );

    let fast = barehttp::gzip::decompress(data, MAX_OUTPUT);
    let reference = barehttp::_fuzz::gzip_reference_decompress(data, MAX_OUTPUT);
    assert_eq!(fast, reference);

    let small_cap = data.first().map_or(0, |&b| usize::from(b));
    let fast_small = barehttp::gzip::decompress(data, small_cap);
    let ref_small = barehttp::_fuzz::gzip_reference_decompress(data, small_cap);
    assert_eq!(fast_small, ref_small);
});
