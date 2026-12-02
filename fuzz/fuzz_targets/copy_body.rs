#![no_main]
use libfuzzer_sys::fuzz_target;

// The first byte picks the framing, so the fuzzer spends its time on bodies, not on finding a head
// parse_head accepts.
fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let head = if mode & 1 == 0 {
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_string()
    } else {
        format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", mode >> 1)
    };
    if let Ok(out) = pazz_proxy::fuzz_api::copy_body(head.as_bytes(), body) {
        // what reaches the host is framed canonically: copying it again changes nothing
        assert_eq!(pazz_proxy::fuzz_api::copy_body(head.as_bytes(), &out).unwrap(), out);
    }
});
