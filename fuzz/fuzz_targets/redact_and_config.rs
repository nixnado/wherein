#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = wherein::redact::secrets(text);
        let _ = wherein::credential_like(text);
        if let Ok(cfg) = wherein::Config::from_toml(text) {
            let _ = cfg.ignores_path(text);
            let _ = cfg.redact(text);
        }
    }
});
