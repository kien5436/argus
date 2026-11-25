//! T7.1 commit timing (spec 04 section 4.8; 08 test 18).
//! Changes sit in the working tree until just before push/pull.
use std::fs;
use std::path::PathBuf;
use vault_core::device_key::Kdf;
use vault_core::entry::Entry;
use vault_core::git::{Author, Backend, Libgit2Backend, SystemBackend};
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
        "argus-t71-{}-{}-{}",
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
}
fn seed_first(s: &str) -> Seed {
    let remote = tmp(&format!("{s}-remote"));
    bare(&remote);
    let work = tmp(&format!("{s}-work"));
    let data = tmp(&format!("{s}-data"));
    let backend = Libgit2Backend;
    let mut rng = FixedRng(0x71aa);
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
fn cred(url: &str, user: &str) -> Entry {
    Entry::new_credential("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, url, user, "p", "")
}
fn history_len(work: &std::path::Path) -> usize {
    Libgit2Backend.history(work).unwrap().len()
}

#[test]
fn t7_1_01_entry_ops_create_no_commit() {
    let seed = seed_first("t7101");
    let before = history_len(&seed.work);
    let v = vault(&seed);
    let e = v.entries();
    let mut rng = FixedRng(0x7101);
    let mut c = cred("https://example.com", "ann");
    let id = e.create(&mut c, &mut rng).unwrap();
    assert_eq!(history_len(&seed.work), before, "create committed");
    e.update(&id, NOW, |_| {}).unwrap();
    assert_eq!(history_len(&seed.work), before, "update committed");
    e.delete(&id).unwrap();
    // Delete removes the file; with create+update uncommitted, nothing may
    // remain to commit — either way no commit was made by the ops themselves.
    assert_eq!(history_len(&seed.work), before, "delete committed");
}

#[test]
fn t7_1_02_commit_pending_then_push() {
    let seed = seed_first("t7102");
    let before = history_len(&seed.work);
    let v = vault(&seed);
    let mut rng = FixedRng(0x7102);
    let mut c = cred("https://example.com", "ann");
    v.entries().create(&mut c, &mut rng).unwrap();
    let oid = vault_core::sync::commit_pending(&seed.work, &Libgit2Backend, &author())
        .unwrap()
        .expect("pending changes must commit");
    assert!(!oid.is_empty());
    let after = Libgit2Backend.history(&seed.work).unwrap();
    assert_eq!(after.len(), before + 1);
    assert_eq!(after[0].message, "update");
}

#[test]
fn t7_1_03_pull_path_commits_first() {
    let seed = seed_first("t7103");
    let before = history_len(&seed.work);
    let v = vault(&seed);
    let mut rng = FixedRng(0x7103);
    let mut c = cred("https://example.com", "ann");
    v.entries().create(&mut c, &mut rng).unwrap();
    // The pull prelude (T7.2) is: commit pending as `update`, then pull.
    let committed =
        vault_core::sync::commit_pending(&seed.work, &Libgit2Backend, &author()).unwrap();
    assert!(committed.is_some());
    assert_eq!(history_len(&seed.work), before + 1);
    // Second call with a clean tree commits nothing.
    let none = vault_core::sync::commit_pending(&seed.work, &Libgit2Backend, &author()).unwrap();
    assert!(none.is_none());
    assert_eq!(history_len(&seed.work), before + 1);
}

#[test]
fn t7_1_04_message_is_update() {
    let seed = seed_first("t7104");
    let v = vault(&seed);
    let mut rng = FixedRng(0x7104);
    let mut c = cred("https://example.com", "ann");
    v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&seed.work, &Libgit2Backend, &author()).unwrap();
    let h = Libgit2Backend.history(&seed.work).unwrap();
    assert_eq!(h[0].message, "update");
    // System backend path also uses `update`.
    let v2 = vault(&seed);
    let mut c2 = cred("https://example.org", "bob");
    v2.entries().create(&mut c2, &mut rng).unwrap();
    vault_core::sync::commit_pending(&seed.work, &SystemBackend, &author()).unwrap();
    let h2 = SystemBackend.history(&seed.work).unwrap();
    assert_eq!(h2[0].message, "update");
}

#[test]
fn t7_1_05_crash_leaves_tree_for_next_commit() {
    let seed = seed_first("t7105");
    let before = history_len(&seed.work);
    let id = {
        let v = vault(&seed);
        let mut rng = FixedRng(0x7105);
        let mut c = cred("https://example.com", "ann");
        v.entries().create(&mut c, &mut rng).unwrap()
        // `v` (and its keys) drops here: simulates a kill after write,
        // before commit. The file stays in the working tree.
    };
    assert!(seed.work.join(format!("{id}.arg")).is_file());
    assert_eq!(history_len(&seed.work), before);
    // Next operation commits the leftover.
    let oid = vault_core::sync::commit_pending(&seed.work, &Libgit2Backend, &author())
        .unwrap()
        .expect("leftover must commit");
    assert!(!oid.is_empty());
    assert_eq!(history_len(&seed.work), before + 1);
}
