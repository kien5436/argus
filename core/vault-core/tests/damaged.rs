//! T6.4 damaged entries (spec 04 section 4.8; 03 section 3.4).
use std::fs;
use std::path::PathBuf;
use vault_core::device_key::Kdf;
use vault_core::entry::Entry;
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
        "argus-t64-{}-{}-{}",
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
const NOW2: &str = "2026-11-19T10:00:00Z";

struct Seed {
    work: PathBuf,
    data: PathBuf,
}
fn seed_first(s: &str) -> Seed {
    let remote = tmp(&format!("{s}-remote"));
    bare(&remote);
    let work = tmp(&format!("{s}-work"));
    let data = tmp(&format!("{s}-data"));
    let backend = Libgit2Backend;
    let mut rng = FixedRng(0x64);
    vault_core::init::init(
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
    Seed { work, data }
}
fn vault(seed: &Seed) -> vault_core::vault::Vault<'_> {
    vault_core::vault::Vault::open(&seed.work, &seed.data, &pw(), &FastKdf).unwrap()
}
fn credential() -> Entry {
    Entry::new_credential(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        NOW,
        "https://example.com",
        "me@example.com",
        "s3cret",
        "note",
    )
}

/// Write an entry signed by an outsider (not in the verified list),
/// encrypted to the real recipients so it decrypts but the signer is unknown.
fn write_foreign_signed(seed: &Seed, rng: &mut FixedRng) -> String {
    use vault_core::signatures::SigningKey;
    let v = vault(seed);
    let id = vault_core::encodings::generate_id(rng);
    let foreign_key = SigningKey::from_seed([9u8; 32]);
    let mut entry = credential();
    entry.set_id(&id);
    entry
        .sign("ffffffffffffffffffffffff00", &foreign_key)
        .unwrap();
    let plaintext = entry.encode().unwrap();
    let env = v.list().encrypt(&plaintext).unwrap();
    fs::write(seed.work.join(format!("{id}.arg")), &env).unwrap();
    id
}

#[test]
fn t64_01_corrupt_envelope_is_listed_as_damaged() {
    let seed = seed_first("t6401");
    let v = vault(&seed);
    let mut rng = FixedRng(0x01);
    let id = v.entries().create(&mut credential(), &mut rng).unwrap();
    let path = seed.work.join(format!("{id}.arg"));
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 0xFF; // bad magic
    fs::write(&path, &bytes).unwrap();
    drop(v);
    let v = vault(&seed);
    let entries = v.entries();
    assert_eq!(
        entries.get(&id).unwrap_err(),
        vault_core::entries::Error::Damaged("envelope")
    );
    let damaged = entries.damaged();
    assert_eq!(damaged.len(), 1);
    assert_eq!(damaged[0].id, id);
}

#[test]
fn t64_02_id_mismatch_is_damaged() {
    let seed = seed_first("t6402");
    let v = vault(&seed);
    let mut rng = FixedRng(0x02);
    let id = v.entries().create(&mut credential(), &mut rng).unwrap();
    let other = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
    fs::rename(
        seed.work.join(format!("{id}.arg")),
        seed.work.join(format!("{other}.arg")),
    )
    .unwrap();
    drop(v);
    let v = vault(&seed);
    let entries = v.entries();
    assert_eq!(
        entries.get(other).unwrap_err(),
        vault_core::entries::Error::Damaged("id")
    );
    let damaged = entries.damaged();
    assert!(damaged.iter().any(|d| d.id == other));
}

#[test]
fn t64_03_unknown_signer_is_security_alert_not_damaged() {
    let seed = seed_first("t6403");
    let mut rng = FixedRng(0x31);
    let id = write_foreign_signed(&seed, &mut rng);
    let v = vault(&seed);
    let entries = v.entries();
    assert_eq!(
        entries.get(&id).unwrap_err(),
        vault_core::entries::Error::UnknownSigner
    );
    // Never marked damaged.
    assert!(entries.damaged().is_empty());
}

#[test]
fn t64_04_damaged_never_deleted_by_any_operation() {
    let seed = seed_first("t6404");
    let v = vault(&seed);
    let mut rng = FixedRng(0x04);
    let healthy = v.entries().create(&mut credential(), &mut rng).unwrap();
    let good2 = v.entries().create(&mut credential(), &mut rng).unwrap();
    let id = v.entries().create(&mut credential(), &mut rng).unwrap();
    let path = seed.work.join(format!("{id}.arg"));
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 0xFF;
    fs::write(&path, &bytes).unwrap();
    drop(v);
    let v = vault(&seed);
    // Each operation must leave the damaged file alone.
    let _ = v.entries().get(&healthy);
    let _ = v.entries().damaged();
    let _ = v.entries().load_all();
    let _ = v.build_index();
    let mut index = v.build_index();
    index.refresh(&v.entries(), std::slice::from_ref(&healthy), &[]);
    let _ = v.entries().update(&healthy, NOW2, |e| e.set_rotate(true));
    v.entries().delete(&good2).unwrap();
    let mut e = credential();
    v.entries().create(&mut e, &mut rng).unwrap();
    assert!(path.is_file(), "damaged file must never be deleted");
    assert!(v.entries().damaged().iter().any(|d| d.id == id));
}

#[test]
fn t64_05_damaged_does_not_stop_rest_loading() {
    let seed = seed_first("t6405");
    let v = vault(&seed);
    let mut rng = FixedRng(0x05);
    let id1 = v.entries().create(&mut credential(), &mut rng).unwrap();
    let bad = v.entries().create(&mut credential(), &mut rng).unwrap();
    let id2 = v.entries().create(&mut credential(), &mut rng).unwrap();
    let path = seed.work.join(format!("{bad}.arg"));
    let mut bytes = fs::read(&path).unwrap();
    bytes[7] ^= 0xFF; // corrupt plen
    fs::write(&path, &bytes).unwrap();
    drop(v);
    let v = vault(&seed);
    let (good, damaged) = v.entries().load_all();
    assert_eq!(good.len(), 2);
    assert!(good.iter().any(|e| e.id() == id1));
    assert!(good.iter().any(|e| e.id() == id2));
    assert_eq!(damaged.len(), 1);
    assert_eq!(damaged[0].id, bad);
}
