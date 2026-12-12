use vault_core::crypto::device_key::{change_password, create, open, DeviceKeyError};
use vault_core::crypto::kdf::{Kdf, KdfError};
use vault_core::crypto::secrets::MasterPassword;
use vault_core::device_key_file::{change_password_file, read, write};

struct FixedRng(u64);

impl FixedRng {
    fn step(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

impl FixedRng {
    fn fill(&mut self, dest: &mut [u8]) {
        let mut i = 0;
        while i < dest.len() {
            let v = self.step().to_le_bytes();
            let n = (dest.len() - i).min(8);
            dest[i..i + n].copy_from_slice(&v[..n]);
            i += n;
        }
    }
}

impl rand::TryRng for FixedRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.step() as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.step())
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dest);
        Ok(())
    }
}

impl rand::TryCryptoRng for FixedRng {}

struct ScriptedKdf;

impl Kdf for ScriptedKdf {
    fn derive(
        &self,
        out: &mut [u8],
        password: &[u8],
        salt: &[u8],
        opslimit: u64,
        memlimit: usize,
    ) -> Result<(), KdfError> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(password);
        h.update(salt);
        h.update(opslimit.to_le_bytes());
        h.update(memlimit.to_le_bytes());
        let d = h.finalize();
        for (i, b) in out.iter_mut().enumerate() {
            *b = d[i % d.len()];
        }
        Ok(())
    }
}

fn pw(s: &str) -> MasterPassword {
    MasterPassword::new(s.as_bytes().to_vec())
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn test_dir(name: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("argus-{name}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn only_entry(dir: &std::path::Path) -> bool {
    let names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names == [std::ffi::OsString::from("device.key")]
}

#[test]
fn write_then_read_round_trips() {
    let dir = test_dir("roundtrip");
    let path = dir.join("device.key");
    let kdf = ScriptedKdf;
    let created = create(&pw("password"), &mut FixedRng(1), &kdf).unwrap();
    write(&path, &created.file_bytes).unwrap();
    assert_eq!(read(&path).unwrap(), created.file_bytes);
    open(&read(&path).unwrap(), &pw("password"), &kdf).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn write_refuses_existing_file() {
    let dir = test_dir("exists");
    let path = dir.join("device.key");
    std::fs::write(&path, b"original").unwrap();
    let kdf = ScriptedKdf;
    let created = create(&pw("password"), &mut FixedRng(2), &kdf).unwrap();
    assert!(write(&path, &created.file_bytes).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_missing_file_fails() {
    let dir = test_dir("missing");
    let err = read(&dir.join("device.key")).unwrap_err();
    assert!(matches!(err, DeviceKeyError::Io(_)));
    assert!(!format!("{err}").is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn change_password_file_rekeys_atomically() {
    let dir = test_dir("passwd");
    let path = dir.join("device.key");
    let kdf = ScriptedKdf;
    let created = create(&pw("old password"), &mut FixedRng(3), &kdf).unwrap();
    write(&path, &created.file_bytes).unwrap();
    change_password_file(
        &path,
        &pw("old password"),
        &pw("new password"),
        &mut FixedRng(4),
        &kdf,
    )
    .unwrap();
    let after = read(&path).unwrap();
    open(&after, &pw("new password"), &kdf).unwrap();
    assert_eq!(
        open(&after, &pw("old password"), &kdf).unwrap_err(),
        DeviceKeyError::WrongPassword
    );
    let in_memory = change_password(
        &created.file_bytes,
        &pw("old password"),
        &pw("new password"),
        &mut FixedRng(4),
        &kdf,
    )
    .unwrap();
    assert_eq!(after, in_memory);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(only_entry(&dir));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn change_password_file_failures_leave_bytes_intact() {
    let dir = test_dir("passwd-fail");
    let path = dir.join("device.key");
    let kdf = ScriptedKdf;
    let created = create(&pw("old password"), &mut FixedRng(5), &kdf).unwrap();
    write(&path, &created.file_bytes).unwrap();
    assert_eq!(
        change_password_file(
            &path,
            &pw("nope"),
            &pw("new password"),
            &mut FixedRng(6),
            &kdf
        )
        .unwrap_err(),
        DeviceKeyError::WrongPassword
    );
    assert_eq!(
        change_password_file(&path, &pw("old password"), &pw(""), &mut FixedRng(6), &kdf)
            .unwrap_err(),
        DeviceKeyError::EmptyPassword
    );
    assert_eq!(read(&path).unwrap(), created.file_bytes);
    assert!(only_entry(&dir));
    std::fs::remove_dir_all(&dir).unwrap();
}
