//! T6.1 entry tests: create, read, update, delete (spec 03 section 3.4).
use std::fs;
use std::path::PathBuf;
use vault_core::device_key::Kdf;
use vault_core::entry::Entry;
use vault_core::git::{Author, Backend, Libgit2Backend};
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
        "argus-t61e-{}-{}-{}",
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
    let mut rng = FixedRng(0xaaaa);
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

#[test]
fn t61_01_create_writes_arg_file_with_random_id() {
    let seed = seed_first("t6101");
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = credential();
    let mut rng = FixedRng(0x01);
    let id = entries.create(&mut entry, &mut rng).unwrap();
    // Fresh random id, unrelated to any metadata; the entry carries it.
    assert_eq!(id.len(), 26);
    assert!(id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b"234567".contains(&b)));
    assert_ne!(id, "aaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(entry.id(), id);
    let path = seed.work.join(format!("{id}.arg"));
    assert!(path.is_file());
    // One sealed key: the single verified device.
    let bytes = fs::read(&path).unwrap();
    assert_eq!(vault_core::envelope::recipient_count(&bytes).unwrap(), 1);
}

#[test]
fn t61_02_read_returns_same_plaintext() {
    let seed = seed_first("t6102");
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = credential();
    let mut rng = FixedRng(0x02);
    let id = entries.create(&mut entry, &mut rng).unwrap();
    let back = entries.get(&id).unwrap();
    assert_eq!(
        back.as_credential().unwrap(),
        ("https://example.com", "me@example.com", "s3cret", "note")
    );
    assert_eq!(back.rev(), 1);
}

#[test]
fn t61_03_update_increments_rev_and_changes_updated() {
    let seed = seed_first("t6103");
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = credential();
    let mut rng = FixedRng(0x03);
    let id = entries.create(&mut entry, &mut rng).unwrap();
    let updated = entries.update(&id, NOW2, |e| e.set_rotate(true)).unwrap();
    assert_eq!(updated.rev(), 2);
    assert_eq!(updated.updated(), NOW2);
    assert!(updated.rotate());
    let back = entries.get(&id).unwrap();
    assert_eq!(back.rev(), 2);
    assert_eq!(back.updated(), NOW2);
    assert!(back.rotate());
}

#[test]
fn t61_04_delete_removes_file_but_keeps_history() {
    let seed = seed_first("t6104");
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = credential();
    let mut rng = FixedRng(0x04);
    let id = entries.create(&mut entry, &mut rng).unwrap();
    let name = format!("{id}.arg");
    // Commit the creation so history holds the ciphertext.
    Libgit2Backend
        .commit(&seed.work, &author(), "update")
        .unwrap();
    let head = Libgit2Backend.history(&seed.work).unwrap()[0].id.clone();
    entries.delete(&id).unwrap();
    assert!(!seed.work.join(&name).exists());
    assert_eq!(
        entries.get(&id).unwrap_err(),
        vault_core::entries::Error::NotFound
    );
    // Old ciphertext remains in git history.
    assert!(!Libgit2Backend
        .file_at(&seed.work, &head, &name)
        .unwrap()
        .is_empty());
}

#[test]
fn t61_05_reading_missing_id_returns_not_found() {
    let seed = seed_first("t6105");
    let v = vault(&seed);
    let entries = v.entries();
    assert_eq!(
        entries.get("aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap_err(),
        vault_core::entries::Error::NotFound
    );
    assert_eq!(
        entries.delete("aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap_err(),
        vault_core::entries::Error::NotFound
    );
}

#[test]
fn t61_06_filename_id_mismatch_is_damaged_and_kept() {
    let seed = seed_first("t6106");
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = credential();
    let mut rng = FixedRng(0x06);
    let id = entries.create(&mut entry, &mut rng).unwrap();
    let other = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
    fs::rename(
        seed.work.join(format!("{id}.arg")),
        seed.work.join(format!("{other}.arg")),
    )
    .unwrap();
    assert_eq!(
        entries.get(other).unwrap_err(),
        vault_core::entries::Error::Damaged("id")
    );
    // Never deleted automatically: the file is left alone.
    assert!(seed.work.join(format!("{other}.arg")).is_file());
}

#[test]
fn t61_07_entry_over_1mib_is_refused() {
    let seed = seed_first("t6107");
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = Entry::new_note(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        NOW,
        "n",
        &"x".repeat(1_048_577),
    );
    let mut rng = FixedRng(0x07);
    assert_eq!(
        entries.create(&mut entry, &mut rng).unwrap_err(),
        vault_core::entries::Error::TooLarge
    );
    // Nothing was written.
    let args: Vec<_> = fs::read_dir(&seed.work)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".arg"))
        .collect();
    assert!(args.is_empty());
}

#[test]
fn t61_08_writes_do_not_commit() {
    let seed = seed_first("t6108");
    let before = Libgit2Backend.history(&seed.work).unwrap().len();
    let v = vault(&seed);
    let entries = v.entries();
    let mut entry = credential();
    let mut rng = FixedRng(0x08);
    let id = entries.create(&mut entry, &mut rng).unwrap();
    entries.update(&id, NOW2, |e| e.set_rotate(true)).unwrap();
    entries.delete(&id).unwrap();
    assert_eq!(Libgit2Backend.history(&seed.work).unwrap().len(), before);
}

/// T6.5-08 (saving half): the generator never blocks saving and no layer
/// imposes password rules. A 1-character generated password, a unicode
/// password (emoji and combining characters), and a password with
/// trailing spaces (the entry padding byte) all save through the real
/// encrypted store and decrypt back byte-identical.
#[test]
fn t65_08_weak_unicode_trailing_passwords_save_and_round_trip() {
    let seed = seed_first("t6508");
    let v = vault(&seed);
    let entries = v.entries();
    let mut rng = FixedRng(0x6508);

    // Weakest possible generator output is accepted.
    let weak = vault_core::generator::generate(1, vault_core::generator::Charset::all(), &mut rng)
        .unwrap();
    assert_eq!(weak.expose().len(), 1);

    for password in [
        std::str::from_utf8(weak.expose()).unwrap(),
        "pässwörd-🔑-é",
        "hunter2   ",
    ] {
        let mut entry = Entry::new_credential(
            "aaaaaaaaaaaaaaaaaaaaaaaaaa",
            NOW,
            "https://example.com",
            "me@example.com",
            password,
            "note",
        );
        let id = entries.create(&mut entry, &mut rng).unwrap();
        let back = entries.get(&id).unwrap();
        let (_, _, got, _) = back.as_credential().unwrap();
        assert_eq!(got, password);
    }
}
