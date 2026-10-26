#![no_main]
use libfuzzer_sys::fuzz_target;

// One line of `eslogger --format json`: any bytes must parse or be refused.
fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = sentinel_sensor::eslogger::parse_line(line);
    }
});
