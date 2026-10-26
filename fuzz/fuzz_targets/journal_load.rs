#![no_main]
use libfuzzer_sys::fuzz_target;

// A journal damaged any way a crash or a full disk could: it must load what
// it can and count the rest as skipped.
fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join(format!("sentinel-fuzz-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("journal.jsonl");
    if std::fs::write(&path, data).is_ok() {
        let mut engine = sentinel_core::Engine::new(sentinel_core::Config::defaults("/home/fuzz").unwrap());
        let _ = sentinel_core::journal::load(&path, |e| engine.apply(&e));
        let _ = engine.close_restored();
    }
});
