//! T6.1 vault tests: open from password, identity and verified list.
use std::fs;
use std::path::PathBuf;
use vault_core::device_key::Kdf;
use vault_core::git::{Author, Libgit2Backend};
use vault_core::secrets::MasterPassword;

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
struct FastKdf;
impl Kdf for FastKdf {
    fn derive(
        &self,
        out: &mut [u8],
        password: &[u8],
        salt: &[u8],
        _o: u64,
        _m: usize,
    ) -> Result<(), vault_core::device_key::Error> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(password);
        h.update(salt);
        let d = h.finalize();
        for (i, b) in out.iter_mut().enumerate() {
            *b = d[i % 32];
        }
        Ok(())
    }
}
fn author() -> Author {
    Author::new("Argus Test", "argus-test@example.com").unwrap()
}
fn pw() -> MasterPassword {
    MasterPassword::new(b"correct horse battery staple".to_vec())
}
fn tmp(s: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!(
        "argus-t61-{}-{}-{}",
        std::process::id(),
        s,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn bare(p: &std::path::Path) {
    std::process::Command::new("git")
        .args(["init", "--bare", "-b", "master"])
        .arg(p)
        .status()
        .unwrap();
}
const NOW: &str = "2026-11-19T09:00:00Z";

struct Seed {
    work: PathBuf,
    data: PathBuf,
    store_id: String,
    device_id: String,
}
fn seed_first(s: &str) -> Seed {
    let remote = tmp(&format!("{s}-remote"));
    bare(&remote);
    let work = tmp(&format!("{s}-work"));
    let data = tmp(&format!("{s}-data"));
    let backend = Libgit2Backend;
    let mut rng = FixedRng(0xaaaa);
    let out = vault_core::init::init(
        &work,
        &data,
        remote.to_str().unwrap(),
        vault_core::git::InitSource::Empty,
        "laptop",
        &pw(),
        &mut rng,
        &FastKdf,
        &backend,
        &author(),
        NOW,
        &mut |_| {},
    )
    .unwrap();
    let (store_id, device_id) = match out {
        vault_core::init::Outcome::Created {
            store_id,
            device_id,
        } => (store_id, device_id),
        _ => panic!("created"),
    };
    Seed {
        work,
        data,
        store_id,
        device_id,
    }
}

#[test]
fn vault_open_returns_identity_and_verified_list() {
    let seed = seed_first("vopen");
    let vault = vault_core::vault::Vault::open(&seed.work, &seed.data, &pw(), &FastKdf).unwrap();
    assert_eq!(vault.device_id(), seed.device_id);
    assert_eq!(vault.list().version(), 1);
    assert_eq!(vault.list().recipient_keys().len(), 1);
    assert_eq!(vault.store_id(), seed.store_id);
}

#[test]
fn vault_open_with_wrong_password_fails() {
    let seed = seed_first("vpw");
    let bad = MasterPassword::new(b"wrong password".to_vec());
    let err = vault_core::vault::Vault::open(&seed.work, &seed.data, &bad, &FastKdf).unwrap_err();
    assert!(matches!(
        err,
        vault_core::vault::Error::DeviceKey(vault_core::device_key::Error::WrongPassword)
    ));
}

#[test]
fn vault_open_with_tampered_list_fails() {
    let seed = seed_first("vtamper");
    fs::write(seed.work.join("devices.json"), b"{}").unwrap();
    let err = vault_core::vault::Vault::open(&seed.work, &seed.data, &pw(), &FastKdf).unwrap_err();
    assert!(matches!(
        err,
        vault_core::vault::Error::VerificationFailed(_)
    ));
}
