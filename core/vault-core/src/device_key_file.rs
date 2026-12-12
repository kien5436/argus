use std::io::Write;
use std::path::Path;

use crate::crypto::device_key::{change_password, DeviceKeyError};
use crate::crypto::kdf::Kdf;
use crate::crypto::secrets::MasterPassword;

pub fn read(path: &Path) -> Result<Vec<u8>, DeviceKeyError> {
    std::fs::read(path).map_err(|_| DeviceKeyError::Io("read device.key"))
}

pub fn write(path: &Path, bytes: &[u8]) -> Result<(), DeviceKeyError> {
    write_synced(path, bytes, "write device.key")?;
    sync_parent(path);
    Ok(())
}

pub fn change_password_file(
    path: &Path,
    old_password: &MasterPassword,
    new_password: &MasterPassword,
    rng: &mut impl rand::CryptoRng,
    kdf: &impl Kdf,
) -> Result<(), DeviceKeyError> {
    let bytes = read(path)?;
    let replacement = change_password(&bytes, old_password, new_password, rng, kdf)?;
    replace(path, &replacement)
}

fn replace(path: &Path, bytes: &[u8]) -> Result<(), DeviceKeyError> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let result = (|| {
        write_synced(&tmp, bytes, "write temp")?;
        std::fs::rename(&tmp, path).map_err(|_| DeviceKeyError::Io("replace device.key"))?;
        sync_parent(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_synced(path: &Path, bytes: &[u8], what: &'static str) -> Result<(), DeviceKeyError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|_| DeviceKeyError::Io(what))?;
    file.write_all(bytes)
        .map_err(|_| DeviceKeyError::Io(what))?;
    file.sync_all().map_err(|_| DeviceKeyError::Io(what))?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| DeviceKeyError::Io(what))?;
    }
    Ok(())
}

fn sync_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_failure_cleans_up_its_temp_file() {
        let missing = std::env::temp_dir().join("argus-no-such-dir-device-key");
        let path = missing.join("device.key");
        assert_eq!(
            replace(&path, b"data").unwrap_err(),
            DeviceKeyError::Io("write temp")
        );
        assert!(!missing.exists());
    }

    #[test]
    fn sync_parent_ignores_bare_file_names() {
        sync_parent(std::path::Path::new("device.key"));
    }
}
