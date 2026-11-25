//! T7.3 push and retry RED.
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
        "argus-t73-{}-{}-{}",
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

fn seed(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
    let remote = tmp(&format!("{tag}-remote"));
    bare(&remote);
    let work = tmp(&format!("{tag}-work"));
    let data = tmp(&format!("{tag}-data"));
    let mut rng = FixedRng(0x73aa);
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
    (remote, work, data)
}

fn clone_same(tag: &str, remote: &Path, data_a: &Path) -> (PathBuf, PathBuf) {
    let work_b = tmp(&format!("{tag}-workb"));
    let _ = fs::remove_dir_all(&work_b);
    Libgit2Backend.clone_repo(remote, &work_b).unwrap();
    let data_b = tmp(&format!("{tag}-datab"));
    for f in ["device.key", "trust.json"] {
        fs::copy(data_a.join(f), data_b.join(f)).unwrap();
    }
    (work_b, data_b)
}

/// Wrapper backend: delegates everything to libgit2 except push, which fails
/// with Rejected the first `fail_first` calls.
struct FlakyPush {
    pushes: Arc<AtomicUsize>,
    fetches: Arc<AtomicUsize>,
    fail_first: usize,
}
impl Backend for FlakyPush {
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
    fn fetch(&self, p: &Path, r: &str) -> Result<(), vault_core::git::Error> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Libgit2Backend.fetch(p, r)
    }
    fn push(&self, p: &Path, r: &str) -> Result<(), vault_core::git::Error> {
        let n = self.pushes.fetch_add(1, Ordering::SeqCst);
        if n < self.fail_first {
            return Err(vault_core::git::Error::Rejected);
        }
        Libgit2Backend.push(p, r)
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

fn add_entry(work: &Path, data: &Path, url: &str) {
    let v = vault_core::vault::Vault::open(work, data, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7301);
    let mut c = Entry::new_credential("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, url, "ann", "p", "");
    v.entries().create(&mut c, &mut rng).unwrap();
}

#[test]
fn t7_3_01_push_with_no_remote_change_succeeds_first_attempt() {
    let (_remote, work, data) = seed("t7301");
    add_entry(&work, &data, "https://example.com");
    let pushes = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    let b = FlakyPush {
        pushes: pushes.clone(),
        fetches,
        fail_first: 0,
    };
    vault_core::sync::push(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap();
    assert_eq!(pushes.load(Ordering::SeqCst), 1, "must push exactly once");
}

#[test]
fn t7_3_02_push_rejected_once_then_accepted() {
    let (_remote, work, data) = seed("t7302");
    add_entry(&work, &data, "https://example.com");
    let pushes = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    // First push attempt is rejected; retry must succeed on attempt 2.
    let b = FlakyPush {
        pushes: pushes.clone(),
        fetches: fetches.clone(),
        fail_first: 1,
    };
    vault_core::sync::push(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap();
    assert_eq!(pushes.load(Ordering::SeqCst), 2, "one retry");
    assert!(
        fetches.load(Ordering::SeqCst) >= 1,
        "retry must fetch+verify"
    );
}

#[test]
fn t7_3_03_push_rejected_every_time_retried_3_times_then_decision() {
    let (_remote, work, data) = seed("t7303");
    add_entry(&work, &data, "https://example.com");
    let pushes = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    let b = FlakyPush {
        pushes: pushes.clone(),
        fetches,
        fail_first: 99,
    };
    let err = vault_core::sync::push(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap_err();
    assert_eq!(
        pushes.load(Ordering::SeqCst),
        3,
        "exactly 3 attempts, then ask"
    );
    assert!(err.should_ask(), "must be a decision request, got {err:?}");
}

#[test]
fn t7_3_04_verification_failure_stops_retry_at_once() {
    let (_remote, work, data) = seed("t7304");
    add_entry(&work, &data, "https://example.com");
    // Corrupt the local device list signature: verification must abort
    // the retry immediately instead of pushing again.
    let sig_path = work.join("devices.sig");
    let mut raw = fs::read(&sig_path).unwrap();
    raw[10] = raw[10].wrapping_add(1);
    fs::write(&sig_path, &raw).unwrap();
    let pushes = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    let b = FlakyPush {
        pushes: pushes.clone(),
        fetches,
        fail_first: 99,
    };
    let err = vault_core::sync::push(&work, &data, &pw(), &FastKdf, &b, &author(), &mut |_| {
        Some(true)
    })
    .unwrap_err();
    assert!(
        matches!(err, vault_core::sync::Error::VerificationFailed(_)),
        "verification must stop retry, got {err:?}"
    );
}

#[test]
fn t7_3_05_each_retry_reverifies_device_list() {
    // Remote advances with a forked (re-signed, tampered) list while our
    // push keeps being rejected: the retry must re-verify and abort.
    let (remote, work_a, data_a) = seed("t7305");
    let (work_b, data_b) = clone_same("t7305", &remote, &data_a);
    // B adds a local entry (unpushed).
    add_entry(&work_b, &data_b, "https://b.example");
    // A tampers its list (same version, different bytes, re-signed) and pushes.
    let va = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let raw = fs::read_to_string(work_a.join("devices.json")).unwrap();
    let mut list: serde_json::Value = serde_json::from_str(&raw).unwrap();
    list["devices"][0]["name"] = serde_json::Value::from("renamed");
    let canon = vault_core::canonical_json::canonicalize(&list.to_string()).unwrap();
    let key = va.signing_key().unwrap();
    let sig = vault_core::signatures::sign(
        &key,
        vault_core::signatures::Domain::Devices,
        canon.as_bytes(),
    );
    let sig_b64 = vault_core::encodings::b64u_encode(&sig.to_bytes());
    fs::write(work_a.join("devices.json"), &canon).unwrap();
    let sig_json = serde_json::json!({"signer": va.device_id(), "sig": sig_b64}).to_string();
    fs::write(
        work_a.join("devices.sig"),
        vault_core::canonical_json::canonicalize(&sig_json).unwrap(),
    )
    .unwrap();
    vault_core::sync::commit_pending(&work_a, &Libgit2Backend, &author()).unwrap();
    Libgit2Backend.push(&work_a, "origin").unwrap();
    // B's push: rejected (diverged), fetch pulls the forked list, retry
    // must re-verify and fail with fork instead of succeeding.
    let err = vault_core::sync::push(
        &work_b,
        &data_b,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap_err();
    assert_eq!(
        err,
        vault_core::sync::Error::VerificationFailed("fork"),
        "got {err:?}"
    );
}
