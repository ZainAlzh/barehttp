#![no_main]

use barehttp::ws::Message;
use libfuzzer_sys::fuzz_target;

fn check_messages(msgs: &[Message]) {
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

fn check_mode(data: &[u8], expect_masked: bool) {
    let whole = barehttp::_fuzz::read_ws_messages(data, expect_masked, data.len().max(1));
    if let Ok(ref msgs) = whole {
        check_messages(msgs);
    }

    if data.len() <= 2048 {
        let step = data.first().map_or(1, |&b| (usize::from(b) % 7) + 1);
        let streamed = barehttp::_fuzz::read_ws_messages(data, expect_masked, step);
        match (&whole, &streamed) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(_), Err(_)) => {}
            _ => panic!("ws streaming mismatch for masked={expect_masked}, step={step}"),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check_mode(data, false);
    check_mode(data, true);
});
