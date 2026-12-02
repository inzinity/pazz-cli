#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pazz_proxy::fuzz_api::parse_head(data);
});
