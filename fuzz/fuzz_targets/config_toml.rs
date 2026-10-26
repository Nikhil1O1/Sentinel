#![no_main]
use libfuzzer_sys::fuzz_target;

// A user's config file: any text must load or be refused with an error, and
// a config that loads must be safe to query with any path.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(file) = toml::from_str::<sentinel_core::ConfigFile>(text) else { return };
    if let Ok(config) = sentinel_core::Config::compile(file, "/home/fuzz") {
        let _ = config.protected("/home/fuzz/.ssh/id_rsa");
        let _ = config.protected_inside("/home/fuzz");
        let _ = config.network_allow();
    }
});
