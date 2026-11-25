//! T7.4 offline unlock RED (spec 02 unlock; 04 section 4.8 unreachable).
//!
//! Unlock and local reads must work with no network; pending changes stay
//! in the working tree; a push while offline retries 3 times (T3.4) then
//! returns `RemoteUnreachable` (a decision request: `should_ask`).
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use vault_core::device_key::Kdf;
use vault_core::entry::Entry;
use vault_core::git::{Author, Backend, Libgit2Backend};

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
fn pw() -> vault_core::secrets::MasterPassword {
    vault_core::secrets::MasterPassword::new(b"correct horse battery staple".to_vec())
}
fn tmp(s: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!(
        "argus-t74-{}-{}-{}",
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
fn bare(p: &Path) {
    std::process::Command::new("git")
        .args(["init", "--bare", "-b", "master"])
        .arg(p)
        .status()
        .unwrap();
}
const NOW: &str = "2026-11-19T09:00:00Z";

fn seed(tag: &str) -> (PathBuf, PathBuf, PathBuf, String) {
    let remote = tmp(&format!("{tag}-remote"));
    bare(&remote);
    let work = tmp(&format!("{tag}-work"));
    let data = tmp(&format!("{tag}-data"));
    let mut rng = FixedRng(0x74aa);
    vault_core::init::init(
        &work,
        &data,
        remote.to_str().unwrap(),
        vault_core::git::InitSource::Empty,
        "laptop",
        &pw(),
        &mut rng,
        &FastKdf,
        &Libgit2Backend,
        &author(),
        NOW,
        &mut |_| {},
    )
    .unwrap();
    // One committed entry so reads have something to find.
    let v = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7401);
    let mut c = Entry::new_credential("seed", NOW, "https://example.com", "ann", "p", "");
    let id = v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work, &Libgit2Backend, &author()).unwrap();
    Libgit2Backend.push(&work, "origin").unwrap();
    (remote, work, data, id)
}

/// Backend with no network: every remote operation reports unreachable.
// Delegates all local operations to libgit2.
struct Offline {
    pushes: Arc<AtomicUsize>,
    fetches: Arc<AtomicUsize>,
}
impl Backend for Offline {
    fn init(&self, p: &Path) -> Result<(), vault_core::git::Error> {
        Libgit2Backend.init(p)
    }
    fn commit(&self, p: &Path, a: &Author, m: &str) -> Result<String, vault_core::git::Error> {
        Libgit2Backend.commit(p, a, m)
    }
    fn history(
        &self,
        p: &Path,
    ) -> Result<Vec<vault_core::git::CommitInfo>, vault_core::git::Error> {
        Libgit2Backend.history(p)
    }
    fn is_repo(&self, p: &Path) -> bool {
        Libgit2Backend.is_repo(p)
    }
    fn clone_repo(&self, s: &Path, d: &Path) -> Result<(), vault_core::git::Error> {
        Libgit2Backend.clone_repo(s, d)
    }
    fn clone_shallow(&self, s: &Path, d: &Path) -> Result<(), vault_core::git::Error> {
        Libgit2Backend.clone_shallow(s, d)
    }
    fn add_remote(&self, p: &Path, n: &str, u: &str) -> Result<(), vault_core::git::Error> {
        Libgit2Backend.add_remote(p, n, u)
    }
    fn fetch(&self, p: &Path, _r: &str) -> Result<(), vault_core::git::Error> {
        let _ = p;
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Err(vault_core::git::Error::Unreachable)
    }
    fn push(&self, p: &Path, _r: &str) -> Result<(), vault_core::git::Error> {
        let _ = p;
        self.pushes.fetch_add(1, Ordering::SeqCst);
        Err(vault_core::git::Error::Unreachable)
    }
    fn file_at(&self, p: &Path, c: &str, f: &str) -> Result<Vec<u8>, vault_core::git::Error> {
        Libgit2Backend.file_at(p, c, f)
    }
    fn fast_forward(&self, p: &Path, r: &str) -> Result<(), vault_core::git::Error> {
        Libgit2Backend.fast_forward(p, r)
    }
    fn is_shallow(&self, p: &Path) -> bool {
        Libgit2Backend.is_shallow(p)
    }
    fn reset_hard(&self, p: &Path, r: &str) -> Result<(), vault_core::git::Error> {
        Libgit2Backend.reset_hard(p, r)
    }
    fn merge(&self, p: &Path, r: &str, m: &str) -> Result<Vec<String>, vault_core::git::Error> {
        Libgit2Backend.merge(p, r, m)
    }
}

fn offline() -> (Offline, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let pushes = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    let b = Offline {
        pushes: pushes.clone(),
        fetches: fetches.clone(),
    };
    (b, pushes, fetches)
}

#[test]
fn t7_4_01_unlock_with_remote_unreachable_succeeds() {
    let (_remote, work, data, _id) = seed("t7401");
    let (b, _, _) = offline();
    // Unlock performs no network I/O: it succeeds while offline.
    let v = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let _ = &b;
    assert_eq!(v.store_id().len(), 26);
}

#[test]
fn t7_4_02_reading_searching_generating_work_offline() {
    let (_remote, work, data, seed_id) = seed("t7402");
    let v = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    // Read.
    let got = v.entries().get(&seed_id).unwrap();
    assert_eq!(got.id(), seed_id);
    // Search over the unlock-built index.
    let index = v.build_index();
    let result = vault_core::search::search(index.headers(), "example");
    assert!(
        matches!(
            result,
            vault_core::search::SearchResult::Selected(_)
                | vault_core::search::SearchResult::Candidates(_)
        ),
        "offline search must find the entry, got {result:?}"
    );
    // Generate (OS RNG in production; fixed RNG here exercises the path).
    let mut rng = FixedRng(0x7402);
    let secret = vault_core::generator::generate(
        20,
        vault_core::generator::Charset {
            letters: true,
            digits: true,
            symbols: false,
        },
        &mut rng,
    )
    .unwrap();
    assert_eq!(secret.expose().len(), 20);
}

#[test]
fn t7_4_03_pending_local_changes_kept_while_offline() {
    let (_remote, work, data, _seed) = seed("t7403");
    // Local edit while offline: staged in the working tree, uncommitted.
    let v = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7403);
    let mut c = Entry::new_credential("pending", NOW, "https://offline.example", "bob", "pw2", "");
    let pending_id = v.entries().create(&mut c, &mut rng).unwrap();
    drop(v);
    // Push fails (offline) but the pending entry stays readable on disk.
    let (b, _, _) = offline();
    let err = vault_core::sync::push(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap_err();
    assert!(err.should_ask(), "offline push must ask to retry later");
    let v2 = vault_core::vault::Vault::open(&work, &data, &pw(), &FastKdf).unwrap();
    let kept = v2.entries().get(&pending_id).unwrap();
    assert_eq!(kept.id(), pending_id);
}

#[test]
fn offline_pull_fetch_retries_three_times_then_asks() {
    // 04 section 4.8: the unreachable policy covers fetch as well as push.
    let (_remote, work, data, _s) = seed("t7405");
    let (b, _pushes, fetches) = offline();
    let err = vault_core::sync::pull(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap_err();
    assert_eq!(
        err,
        vault_core::sync::Error::RemoteUnreachable { attempts: 3 },
        "got {err:?}"
    );
    assert!(err.should_ask(), "must be a decision request");
    assert!(
        format!("{err}").contains("unreachable"),
        "Display must not leak secrets, got {err}"
    );
    assert_eq!(
        fetches.load(Ordering::SeqCst),
        3,
        "exactly 3 attempts per T3.4, then ask"
    );
}

#[test]
fn t7_4_04_push_while_offline_retries_3_times_then_unreachable() {
    let (_remote, work, data, _s4) = seed("t7404");
    let (b, pushes, _) = offline();
    let err = vault_core::sync::push(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap_err();
    assert_eq!(
        err,
        vault_core::sync::Error::RemoteUnreachable { attempts: 3 },
        "got {err:?}"
    );
    assert!(err.should_ask(), "must be a decision request");
    assert_eq!(
        pushes.load(Ordering::SeqCst),
        3,
        "exactly 3 attempts per T3.4, then ask"
    );
}
