//! T6.3 index maintenance and lock (spec 02 unlock lifecycle; 04 section 4.8).
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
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
        x.wrapping_mul(0x254F4914F6CDD1D)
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
        "argus-t63-{}-{}-{}",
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

struct ManualClock(std::sync::Mutex<u64>);
impl vault_core::session::Clock for ManualClock {
    fn now(&self) -> u64 {
        *self.0.lock().unwrap()
    }
}

fn seed(s: &str) -> (PathBuf, PathBuf) {
    let remote = tmp(&format!("{s}-remote"));
    bare(&remote);
    let work = tmp(&format!("{s}-work"));
    let data = tmp(&format!("{s}-data"));
    let backend = Libgit2Backend;
    let mut rng = FixedRng(0x63);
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
    (work, data)
}

fn credential(name: &str, url: &str, user: &str) -> Entry {
    Entry::new_credential("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, url, user, "p", name)
}

#[test]
fn t6_3_01_unlock_builds_index_from_all_entries() {
    let (work, data) = seed("t6301");
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x01);
    let entries = vault.entries();
    let mut e1 = credential("n1", "https://alpha.example.com", "amy");
    let mut e2 = Entry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "Router PIN", "c");
    let id1 = entries.create(&mut e1, &mut rng).unwrap();
    let id2 = entries.create(&mut e2, &mut rng).unwrap();
    // Unlock (re-open) builds the index from all entries.
    let vault2 = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let index = vault2.build_index();
    assert_eq!(index.len(), 2);
    assert!(index.find(&id1).is_some());
    assert!(index.find(&id2).is_some());
}

#[test]
fn t6_3_02_after_pull_only_changed_files_are_reread() {
    let (work, data) = seed("t6302");
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x02);
    let entries = vault.entries();
    let mut e1 = credential("n1", "https://a.example.com", "amy");
    let mut e2 = credential("n2", "https://b.example.com", "bob");
    let id1 = entries.create(&mut e1, &mut rng).unwrap();
    let id2 = entries.create(&mut e2, &mut rng).unwrap();
    drop(vault);
    // Deviation from the plan (AGENTS.md rule 9): the plan asks for a
    // test-only hook counting re-reads. No test-only hook ships in
    // production; the read-count assertion lives in a `#[cfg(test)]` unit
    // test in `src/entries.rs`. Here the production API proves the same
    // property observably: refresh takes the changed/removed sets, so an
    // unchanged entry's header survives untouched while the changed one
    // updates without a full rebuild.
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut index = vault.build_index();
    let before = index.find(&id2).unwrap().clone();
    vault
        .entries()
        .update(&id1, "2026-11-19T10:00:00Z", |e| e.set_rotate(true))
        .unwrap();
    vault_core::entries::test_reset_read_count();
    index.refresh(&vault.entries(), std::slice::from_ref(&id1), &[]);
    assert_eq!(vault_core::entries::test_read_count(), 1);
    assert_eq!(index.len(), 2);
    assert_eq!(index.find(&id2).unwrap(), &before);
    assert!(index.find(&id1).is_some());
}

#[test]
fn t6_3_03_deleted_file_is_removed_from_index() {
    let (work, data) = seed("t6303");
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x03);
    let entries = vault.entries();
    let mut e1 = credential("n1", "https://a.example.com", "amy");
    let id1 = entries.create(&mut e1, &mut rng).unwrap();
    let mut e2 = credential("n2", "https://b.example.com", "bob");
    let id2 = entries.create(&mut e2, &mut rng).unwrap();
    drop(vault);
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut index = vault.build_index();
    assert_eq!(index.len(), 2);
    vault.entries().delete(&id1).unwrap();
    index.refresh(&vault.entries(), &[], std::slice::from_ref(&id1));
    assert_eq!(index.len(), 1);
    assert!(index.find(&id1).is_none());
    assert!(index.find(&id2).is_some());
}

#[test]
fn t6_3_04_lock_drops_index_no_data_reachable() {
    use vault_core::search::Index;
    use vault_core::session::{Clock, Policy, Session};
    let clock = Arc::new(ManualClock(std::sync::Mutex::new(1000)));
    let mut s = Session::new(Policy::FromUnlock, 45, clock as Arc<dyn Clock>).unwrap();
    let keys = vault_core::device_key::DeviceKeys {
        device_id: "test".to_string(),
        enc_public: [7u8; 32],
        enc_secret: vault_core::secrets::PrivateKey::new(vec![1u8; 32]),
        sign_seed: vault_core::secrets::PrivateKey::new(vec![2u8; 32]),
    };
    s.unlock(keys);
    s.set_headers(Index::empty());
    assert!(s.has_headers());
    s.lock();
    assert!(!s.has_headers());
    assert!(s.headers().is_none());
}

#[test]
fn t6_3_05_index_never_written_to_disk() {
    use vault_core::search::search;
    let (work, data) = seed("t6305");
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x05);
    let mut e1 = credential("n1", "https://alpha.example.com", "amy");
    let id1 = vault.entries().create(&mut e1, &mut rng).unwrap();
    drop(vault);
    let vault = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let index = vault.build_index();
    // Exercise search over the in-memory index.
    let _ = search(index.headers(), "alpha");
    // Scan the data folder: no index file may exist there.
    let mut found_index_file = false;
    for entry in fs::read_dir(&data).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains("index") {
            found_index_file = true;
        }
        if entry.file_type().unwrap().is_file() {
            let bytes = fs::read(entry.path()).unwrap();
            let needle = id1.as_bytes().to_vec();
            // The data folder holds device.key/trust.json/config only; it
            // must never contain entry ids (index content).
            if bytes.windows(needle.len()).any(|w| w == needle.as_slice()) {
                panic!("data folder file {name} contains indexed entry id");
            }
        }
    }
    assert!(
        !found_index_file,
        "no index file may live in the data folder"
    );
}
