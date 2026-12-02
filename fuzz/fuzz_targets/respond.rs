#![no_main]
use libfuzzer_sys::fuzz_target;

// The first byte is the value's length, the value comes next, the rest is the host's response.
fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let (value, response) = rest.split_at((n as usize).min(rest.len()));
    let Ok(value) = std::str::from_utf8(value) else {
        return;
    };
    let _ = pazz_proxy::fuzz_api::respond(response, value);
});
