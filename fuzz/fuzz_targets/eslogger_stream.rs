#![no_main]
use libfuzzer_sys::fuzz_target;

// A whole stream, as read from the pipe: invalid UTF-8, huge lines, gaps in
// the sequence numbers. It must always read to the end.
fuzz_target!(|data: &[u8]| {
    let mut events = 0u64;
    let stats = sentinel_sensor::read_eslogger_lines(std::io::Cursor::new(data), |_| events += 1, |_| {})
        .expect("an in-memory reader can't fail");
    assert_eq!(stats.events, events);
});
