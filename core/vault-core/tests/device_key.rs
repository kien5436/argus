use rand::SeedableRng;
use subtle::ConstantTimeEq;
use vault_core::crypto::device_key::{
    change_password, create, open, MEMLIMIT, OPSLIMIT_FALLBACK, OPSLIMIT_PRIMARY,
};
use vault_core::crypto::kdf::{Kdf, KdfError, RealKdf};
use vault_core::crypto::secrets::MasterPassword;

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

struct ScriptedKdf {
    fail_primary: bool,
    dead: bool,
    calls: std::cell::RefCell<Vec<(u64, usize)>>,
}

impl ScriptedKdf {
    fn ok() -> Self {
        Self {
            fail_primary: false,
            dead: false,
            calls: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl Kdf for ScriptedKdf {
    fn derive(
        &self,
        out: &mut [u8],
        password: &[u8],
        salt: &[u8],
        opslimit: u64,
        memlimit: usize,
    ) -> Result<(), KdfError> {
        self.calls.borrow_mut().push((opslimit, memlimit));
        if self.dead || (self.fail_primary && opslimit == OPSLIMIT_PRIMARY) {
            return Err(KdfError::Failed);
        }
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

fn opslimit_of(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[23..27].try_into().unwrap())
}

fn memlimit_of(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[27..31].try_into().unwrap())
}

#[test]
fn create_then_open_returns_same_keys() {
    let kdf = ScriptedKdf::ok();
    let created = create(&pw("correct horse battery staple"), &mut FixedRng(1), &kdf).unwrap();
    let opened = open(
        &created.file_bytes,
        &pw("correct horse battery staple"),
        &kdf,
    )
    .unwrap();
    assert_eq!(opened.device_id, created.keys.device_id);
    assert_eq!(opened.enc_public, created.keys.enc_public);
    assert_eq!(opened.sign_public, created.keys.sign_public);
    assert!(
        opened
            .enc_secret
            .ct_eq(&created.keys.enc_secret)
            .unwrap_u8()
            == 1
    );
    assert!(opened.sign_seed.ct_eq(&created.keys.sign_seed).unwrap_u8() == 1);
    assert_ne!(opened.enc_public, [0u8; 32]);
    assert_ne!(opened.sign_public, [0u8; 32]);
}

#[test]
fn wrong_password_fails() {
    let kdf = ScriptedKdf::ok();
    let created = create(&pw("right password"), &mut FixedRng(2), &kdf).unwrap();
    assert_eq!(
        open(&created.file_bytes, &pw("wrong password"), &kdf).unwrap_err(),
        vault_core::crypto::device_key::DeviceKeyError::WrongPassword
    );
}

#[test]
fn damaged_bytes_fail_without_a_wrong_key() {
    use vault_core::crypto::device_key::DeviceKeyError;
    let kdf = ScriptedKdf::ok();
    let created = create(&pw("password"), &mut FixedRng(3), &kdf).unwrap();
    assert_eq!(
        open(&created.file_bytes[..10], &pw("password"), &kdf).unwrap_err(),
        DeviceKeyError::Corrupt("truncated")
    );
    let mut bad = created.file_bytes.clone();
    bad[0] ^= 0x01;
    assert_eq!(
        open(&bad, &pw("password"), &kdf).unwrap_err(),
        DeviceKeyError::Corrupt("magic")
    );
    let mut bad = created.file_bytes.clone();
    bad[6] = 0x02;
    assert_eq!(
        open(&bad, &pw("password"), &kdf).unwrap_err(),
        DeviceKeyError::Corrupt("version")
    );
    let mut bad = created.file_bytes.clone();
    bad[27..31].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        open(&bad, &pw("password"), &kdf).unwrap_err(),
        DeviceKeyError::Corrupt("params")
    );
    let mut bad = created.file_bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert_eq!(
        open(&bad, &pw("password"), &kdf).unwrap_err(),
        DeviceKeyError::WrongPassword
    );
}

#[test]
fn header_records_primary_params() {
    let kdf = ScriptedKdf::ok();
    let created = create(&pw("password"), &mut FixedRng(4), &kdf).unwrap();
    assert_eq!(&created.file_bytes[..6], b"ARGUSK");
    assert_eq!(created.file_bytes[6], 0x01);
    assert_eq!(opslimit_of(&created.file_bytes), 3);
    assert_eq!(memlimit_of(&created.file_bytes), 256 * 1024 * 1024);
    assert_eq!(*kdf.calls.borrow(), [(OPSLIMIT_PRIMARY, MEMLIMIT)]);
}

#[test]
fn primary_failure_falls_back_and_reopens() {
    let kdf = ScriptedKdf {
        fail_primary: true,
        ..ScriptedKdf::ok()
    };
    let created = create(&pw("password"), &mut FixedRng(5), &kdf).unwrap();
    assert_eq!(opslimit_of(&created.file_bytes), 2);
    assert_eq!(memlimit_of(&created.file_bytes), 256 * 1024 * 1024);
    assert_eq!(
        *kdf.calls.borrow(),
        [(OPSLIMIT_PRIMARY, MEMLIMIT), (OPSLIMIT_FALLBACK, MEMLIMIT)]
    );
    open(&created.file_bytes, &pw("password"), &kdf).unwrap();
}

#[test]
fn total_kdf_failure_surfaces() {
    use vault_core::crypto::device_key::DeviceKeyError;
    let kdf = ScriptedKdf {
        dead: true,
        ..ScriptedKdf::ok()
    };
    assert_eq!(
        create(&pw("password"), &mut FixedRng(6), &kdf).unwrap_err(),
        DeviceKeyError::Kdf
    );
    let ok = ScriptedKdf::ok();
    let created = create(&pw("password"), &mut FixedRng(6), &ok).unwrap();
    assert_eq!(
        open(&created.file_bytes, &pw("password"), &kdf).unwrap_err(),
        DeviceKeyError::Kdf
    );
}

#[test]
fn empty_and_non_utf8_passwords_are_refused() {
    use vault_core::crypto::device_key::DeviceKeyError;
    let kdf = ScriptedKdf::ok();
    assert_eq!(
        create(&pw(""), &mut FixedRng(7), &kdf).unwrap_err(),
        DeviceKeyError::EmptyPassword
    );
    let raw = MasterPassword::new(vec![0xff, 0xfe]);
    assert_eq!(
        create(&raw, &mut FixedRng(7), &kdf).unwrap_err(),
        DeviceKeyError::InvalidPassword
    );
}

#[test]
fn unicode_passwords_round_trip() {
    let kdf = ScriptedKdf::ok();
    for password in ["pässwörd-🔑-test", "é"] {
        let created = create(&pw(password), &mut FixedRng(8), &kdf).unwrap();
        open(&created.file_bytes, &pw(password), &kdf).unwrap();
    }
    let created = create(&pw("é"), &mut FixedRng(8), &kdf).unwrap();
    open(&created.file_bytes, &pw("é"), &kdf).unwrap();
}

#[test]
fn two_devices_differ() {
    let kdf = ScriptedKdf::ok();
    let a = create(&pw("same"), &mut FixedRng(9), &kdf).unwrap();
    let b = create(&pw("same"), &mut FixedRng(10), &kdf).unwrap();
    assert_ne!(a.file_bytes, b.file_bytes);
    assert_ne!(a.keys.device_id, b.keys.device_id);
    assert_ne!(a.keys.enc_public, b.keys.enc_public);
}

#[test]
fn change_password_rekeys_to_new_password() {
    use vault_core::crypto::device_key::DeviceKeyError;
    let kdf = ScriptedKdf::ok();
    let created = create(&pw("old password"), &mut FixedRng(11), &kdf).unwrap();
    let changed = change_password(
        &created.file_bytes,
        &pw("old password"),
        &pw("new password"),
        &mut FixedRng(12),
        &kdf,
    )
    .unwrap();
    assert_ne!(changed, created.file_bytes);
    let after = open(&changed, &pw("new password"), &kdf).unwrap();
    assert_eq!(
        open(&changed, &pw("old password"), &kdf).unwrap_err(),
        DeviceKeyError::WrongPassword
    );
    assert_eq!(after.device_id, created.keys.device_id);
    assert_eq!(after.enc_public, created.keys.enc_public);
    assert_eq!(after.sign_public, created.keys.sign_public);
    assert!(after.enc_secret.ct_eq(&created.keys.enc_secret).unwrap_u8() == 1);
    assert!(after.sign_seed.ct_eq(&created.keys.sign_seed).unwrap_u8() == 1);
    assert_ne!(&changed[7..23], &created.file_bytes[7..23]);
    assert_ne!(&changed[31..55], &created.file_bytes[31..55]);
}

#[test]
fn change_password_failures_change_nothing() {
    use vault_core::crypto::device_key::DeviceKeyError;
    let kdf = ScriptedKdf::ok();
    let created = create(&pw("old password"), &mut FixedRng(13), &kdf).unwrap();
    assert_eq!(
        change_password(
            &created.file_bytes,
            &pw("nope"),
            &pw("new password"),
            &mut FixedRng(14),
            &kdf
        )
        .unwrap_err(),
        DeviceKeyError::WrongPassword
    );
    assert_eq!(
        change_password(
            &created.file_bytes,
            &pw("old password"),
            &pw(""),
            &mut FixedRng(14),
            &kdf
        )
        .unwrap_err(),
        DeviceKeyError::EmptyPassword
    );
    let dead = ScriptedKdf {
        dead: true,
        ..ScriptedKdf::ok()
    };
    assert_eq!(
        change_password(
            &created.file_bytes,
            &pw("old password"),
            &pw("new password"),
            &mut FixedRng(14),
            &dead
        )
        .unwrap_err(),
        DeviceKeyError::Kdf
    );
    open(&created.file_bytes, &pw("old password"), &kdf).unwrap();
}

#[test]
fn errors_carry_no_secrets() {
    use vault_core::crypto::device_key::DeviceKeyError;
    for err in [
        DeviceKeyError::WrongPassword,
        DeviceKeyError::Corrupt("magic"),
        DeviceKeyError::EmptyPassword,
        DeviceKeyError::InvalidPassword,
        DeviceKeyError::Kdf,
        DeviceKeyError::Io("read device.key"),
    ] {
        let shown = format!("{err}");
        assert!(!shown.is_empty());
        assert!(!shown.contains("hunter2"), "leak in {shown:?}");
    }
}

#[test]
fn real_kdf_round_trip() {
    let created = create(
        &pw("real kdf password"),
        &mut rand::rngs::StdRng::seed_from_u64(99),
        &RealKdf,
    )
    .unwrap();
    assert_eq!(opslimit_of(&created.file_bytes), 3);
    open(&created.file_bytes, &pw("real kdf password"), &RealKdf).unwrap();
}
