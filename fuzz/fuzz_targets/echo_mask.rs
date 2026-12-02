#![no_main]
use libfuzzer_sys::fuzz_target;

// Bytes: value length, value, three read boundaries, then the stream.
fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let (value, rest) = rest.split_at((n as usize).min(rest.len()));
    let Ok(value) = std::str::from_utf8(value) else {
        return;
    };
    let Some((cuts, stream)) = rest.split_first_chunk::<3>() else {
        return;
    };
    let out = pazz_proxy::fuzz_api::mask(value, stream, &cuts.map(usize::from));
    assert_eq!(out.len(), stream.len(), "masking keeps lengths");
    // values shorter than 4 aren't masked, and one with `*` could be rebuilt from the mask itself
    if value.len() >= 4 && value.trim() == value && !value.contains(['*', '\n', '\r']) {
        assert!(
            !out.windows(value.len()).any(|w| w == value.as_bytes()),
            "value survived masking"
        );
    }
});
