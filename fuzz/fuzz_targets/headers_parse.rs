#![no_main]

use barehttp::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() >= 2 {
        let code = u16::from_be_bytes([data[0], data[1]]);
        assert_eq!(
            StatusCode::from_u16(code).is_ok(),
            (100..=999).contains(&code)
        );
    }

    if let Ok(mut val) = HeaderValue::from_bytes(data) {
        assert!(!val.as_bytes().iter().any(|&b| {
            b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F
        }));
        val.set_sensitive(true);
        assert_eq!(format!("{val:?}"), "\"Sensitive\"");
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let name_res = HeaderName::try_from_str(s);
        let method_ok = Method::Custom(s.to_owned()).is_valid();
        assert_eq!(name_res.is_ok(), method_ok);
        if let Ok(name) = name_res {
            assert!(!name.as_str().is_empty());
            assert!(name.as_str().bytes().all(|b| !b.is_ascii_uppercase()));
            assert_eq!(HeaderName::try_from_str(name.as_str()), Ok(name));
        }

        let _ = HeaderValue::from_str(s);

        let mut map = HeaderMap::new();
        for line in s.split('\n').take(32) {
            if let Some((k, v)) = line.split_once(':')
                && let (Ok(name), Ok(val)) =
                    (HeaderName::try_from_str(k.trim()), HeaderValue::from_str(v))
            {
                map.append(name.clone(), val.clone());
                assert!(map.contains_key(name.as_str()));
                assert!(map.get(name.as_str()).is_some());
            }
        }
        let keys: Vec<String> = map.iter().map(|(k, _)| k.as_str().to_owned()).collect();
        for k in keys {
            map.remove(&k);
            assert!(!map.contains_key(&k));
        }
        assert!(map.is_empty());
    }
});
