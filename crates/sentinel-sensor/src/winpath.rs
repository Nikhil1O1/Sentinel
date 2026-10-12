//! Windows kernel paths, kept OS-independent so they can be tested anywhere.
#![cfg_attr(not(windows), allow(dead_code))]

/// Map a kernel path (`\Device\HarddiskVolume3\…`) to a drive path with
/// forward slashes, using `(device, drive)` pairs sorted longest device first.
pub(crate) fn to_dos_path(drives: &[(String, String)], kernel: &str) -> String {
    for (device, drive) in drives {
        if let Some(rest) = kernel.strip_prefix(device.as_str()) {
            if rest.is_empty() || rest.starts_with('\\') {
                return slashes(&format!("{drive}{rest}"));
            }
        }
    }
    slashes(kernel)
}

pub(crate) fn slashes(path: &str) -> String {
    path.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_become_drive_paths() {
        let drives = vec![
            (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume1".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            to_dos_path(&drives, r"\Device\HarddiskVolume1\Users\me\.ssh\id_rsa"),
            "C:/Users/me/.ssh/id_rsa"
        );
        assert_eq!(to_dos_path(&drives, r"\Device\HarddiskVolume10\x"), "D:/x");
        assert_eq!(
            to_dos_path(&drives, r"\Device\Mup\server\share"),
            "/Device/Mup/server/share"
        );
    }
}
