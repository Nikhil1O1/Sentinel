#![no_main]
use libfuzzer_sys::fuzz_target;

// Redaction runs over whatever an agent put on its command line or in a
// header; it must not panic on any text, and must keep one output per input.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let parts: Vec<&str> = text.split('\u{1f}').collect();
    let _ = sentinel_model::mask(&text);
    let _ = sentinel_model::redact_target(&text);
    if let [name, value, ..] = parts.as_slice() {
        let _ = sentinel_model::redact_header(name, value);
    }
    assert_eq!(sentinel_model::redact_command(&parts).len(), parts.len());
});
