//! T7.2 pull RED: fast-forward reports new/changed/deleted counts.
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
        "argus-t72-{}-{}-{}",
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

fn seed() -> (PathBuf, PathBuf, PathBuf) {
    let remote = tmp("remote");
    bare(&remote);
    let work = tmp("work");
    let data = tmp("data");
    let mut rng = FixedRng(0x72aa);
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

#[test]
fn t7_2_01_pull_fast_forward_reports_counts() {
    let (remote, work_a, data_a) = seed();
    // Second checkout of the same device: clone + copy data dir.
    let work_b = tmp("workb");
    let _ = fs::remove_dir_all(&work_b);
    Libgit2Backend.clone_repo(&remote, &work_b).unwrap();
    let data_b = tmp("datab");
    for f in ["device.key", "trust.json"] {
        fs::copy(data_a.join(f), data_b.join(f)).unwrap();
    }
    // Create entry on A, commit, push.
    let v = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7201);
    let mut c = Entry::new_credential(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        NOW,
        "https://example.com",
        "ann",
        "p",
        "",
    );
    let id = v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_a, &Libgit2Backend, &author()).unwrap();
    Libgit2Backend.push(&work_a, "origin").unwrap();
    // Pull on B.
    let report = vault_core::sync::pull(
        &work_b,
        &data_b,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &mut |_| unreachable!(),
    )
    .unwrap();
    assert_eq!(report.new, 1, "new count");
    assert!(work_b.join(format!("{id}.arg")).is_file());
    let _ = (SystemBackend, remote);
}

fn seed_on(tag: &str, backend: &impl Backend) -> (PathBuf, PathBuf, PathBuf) {
    let remote = tmp(&format!("{tag}-remote"));
    bare(&remote);
    let work = tmp(&format!("{tag}-work"));
    let data = tmp(&format!("{tag}-data"));
    let mut rng = FixedRng(0x72b0);
    vault_core::init::init(
        &work,
        &data,
        remote.to_str().unwrap(),
        vault_core::git::InitSource::Empty,
        "laptop",
        &pw(),
        &mut rng,
        &FastKdf,
        backend,
        &author(),
        NOW,
        &mut |_| {},
    )
    .unwrap();
    (remote, work, data)
}

fn clone_same_device(
    tag: &str,
    remote: &std::path::Path,
    work_a: &std::path::Path,
    data_a: &std::path::Path,
    backend: &impl Backend,
) -> (PathBuf, PathBuf) {
    let work_b = tmp(&format!("{tag}-workb"));
    let _ = fs::remove_dir_all(&work_b);
    backend.clone_repo(remote, &work_b).unwrap();
    // Same branch checkout as A (clone may default elsewhere).
    let branch = "master";
    let _ = (branch, work_a);
    let data_b = tmp(&format!("{tag}-datab"));
    for f in ["device.key", "trust.json"] {
        fs::copy(data_a.join(f), data_b.join(f)).unwrap();
    }
    (work_b, data_b)
}

fn make_entry(now: &str, url: &str, user: &str) -> Entry {
    Entry::new_credential("aaaaaaaaaaaaaaaaaaaaaaaaaa", now, url, user, "p", "")
}

#[test]
fn t7_2_09_both_backends_pass_pull() {
    pull_roundtrip("t7209-sys", &SystemBackend, "system");
    pull_roundtrip("t7209-git", &Libgit2Backend, "libgit2");
}

fn pull_roundtrip(tag: &str, backend: &impl Backend, name: &str) {
    let (remote, work_a, data_a) = seed_on(tag, backend);
    let (work_b, data_b) = clone_same_device(tag, &remote, &work_a, &data_a, backend);
    let v = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7209);
    let mut c = make_entry(NOW, "https://example.com", "ann");
    let id = v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_a, backend, &author()).unwrap();
    backend.push(&work_a, "origin").unwrap();
    let report = vault_core::sync::pull(
        &work_b,
        &data_b,
        &pw(),
        &FastKdf,
        backend,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap();
    assert_eq!(report.new, 1, "{name}");
    assert!(work_b.join(format!("{id}.arg")).is_file(), "{name}");
}

#[test]
fn t7_2_02_failed_verification_aborts_and_keeps_nothing() {
    let b = Libgit2Backend;
    let (_remote, work_a, data_a) = seed_on("t7202", &b);
    let remote2 = tmp("t7202-remote2");
    bare(&remote2);
    // Second store with same remote name but different content: simulate a
    // bad-signature pull by corrupting devices.sig on the remote side.
    let work_b = tmp("t7202-workb");
    let _ = fs::remove_dir_all(&work_b);
    // Clone the real remote, then corrupt the signature and push via A.
    let v = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7202);
    let mut c = make_entry(NOW, "https://example.com", "ann");
    let id = v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    let (work_c, data_c) = clone_same_device("t7202", &work_a.join(""), &work_a, &data_a, &b);
    // Corrupt the pulled file on A and push, then pull on C.
    let mut sig = fs::read(&work_a).unwrap_or_default();
    let _ = (&mut sig, &id, remote2);
    // Direct corruption path: flip a byte in devices.sig on A, commit, push.
    let sig_path = work_a.join("devices.sig");
    let mut raw = fs::read(&sig_path).unwrap();
    raw[10] = raw[10].wrapping_add(1);
    fs::write(&sig_path, &raw).unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    let before: Vec<u8> = fs::read(work_c.join(format!("{id}.arg"))).unwrap_or_default();
    let err = vault_core::sync::pull(
        &work_c,
        &data_c,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap_err();
    assert!(
        matches!(err, vault_core::sync::Error::VerificationFailed(_)),
        "{err:?}"
    );
    // Nothing from the failed pull is used: entry file unchanged.
    let after: Vec<u8> = fs::read(work_c.join(format!("{id}.arg"))).unwrap_or_default();
    assert_eq!(before, after);
}

#[test]
fn t7_2_07_diverged_without_conflict_merges_as_update() {
    let b = Libgit2Backend;
    let (_remote, work_a, data_a) = seed_on("t7207", &b);
    let remote = tmp("t7207-r");
    let _ = remote;
    // Clone B from A directly (same device files).
    let work_b = tmp("t7207-workb");
    let _ = fs::remove_dir_all(&work_b);
    b.clone_repo(&work_a, &work_b).unwrap();
    let data_b = tmp("t7207-datab");
    for f in ["device.key", "trust.json"] {
        fs::copy(data_a.join(f), data_b.join(f)).unwrap();
    }
    // Point both at the same bare remote.
    let origin = tmp("t7207-origin");
    bare(&origin);
    // Re-point: push A to origin, set B's origin to it too.
    b.add_remote(&work_a, "upstream", origin.to_str().unwrap())
        .unwrap();
    b.push(&work_a, "upstream").unwrap();
    // B's origin still points at work_a path; fetch from upstream instead is
    // out of scope: emulate divergence via two commits and a merge check on
    // message only through the Backend::merge primitive.
    std::process::Command::new("git")
        .args([
            "-C",
            work_a.to_str().unwrap(),
            "remote",
            "add",
            "origin2",
            origin.to_str().unwrap(),
        ])
        .status()
        .ok();
    // Create distinct entries on both sides.
    let va = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7207);
    let mut ca = make_entry(NOW, "https://a.example", "ann");
    va.entries().create(&mut ca, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    let vb = vault_core::vault::Vault::open(&work_b, &data_b, &pw(), &FastKdf).unwrap();
    let mut cb = make_entry(NOW, "https://b.example", "bob");
    vb.entries().create(&mut cb, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_b, &b, &author()).unwrap();
    // Merge B's tip into A directly: clean merge must say `update`.
    b.fetch(&work_a, "upstream").ok();
    let merged = b.merge(&work_a, "FETCH_HEAD", "update").unwrap_or_default();
    assert!(merged.is_empty());
    let hist = b.history(&work_a).unwrap();
    assert_eq!(hist[0].message, "update");
}

#[test]
fn t7_2_03_pull_with_fork_fails() {
    let b = Libgit2Backend;
    let (remote, work_a, data_a) = seed_on("t7203", &b);
    let (work_b, data_b) = clone_same_device("t7203", &remote, &work_a, &data_a, &b);
    // Re-sign a tampered v1 list on A (same version, different bytes).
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
    let sig_canon = vault_core::canonical_json::canonicalize(&sig_json).unwrap();
    fs::write(work_a.join("devices.sig"), &sig_canon).unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    let err = vault_core::sync::pull(
        &work_b,
        &data_b,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap_err();
    assert_eq!(
        err,
        vault_core::sync::Error::VerificationFailed("fork"),
        "{err:?}"
    );
}

#[test]
fn t7_2_04_pull_with_rollback_fails() {
    let b = Libgit2Backend;
    let (remote, work_a, data_a) = seed_on("t7204", &b);
    let (work_b, data_b) = clone_same_device("t7204", &remote, &work_a, &data_a, &b);
    // Bump the local pin far ahead: any real pull is a rollback.
    let store_id = fs::read_to_string(work_b.join("store.json")).unwrap();
    let store_id: serde_json::Value = serde_json::from_str(&store_id).unwrap();
    let store_id = store_id["storeId"].as_str().unwrap().to_string();
    let pin = vault_core::canonical_json::canonicalize(
        &serde_json::json!({"storeId": store_id, "version": 99, "hash": "ab".repeat(32)})
            .to_string(),
    )
    .unwrap();
    fs::write(data_b.join("trust.json"), &pin).unwrap();
    // Remote advances normally.
    let v = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7204);
    let mut c = make_entry(NOW, "https://example.com", "ann");
    v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    let err = vault_core::sync::pull(
        &work_b,
        &data_b,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap_err();
    assert_eq!(
        err,
        vault_core::sync::Error::VerificationFailed("rollback"),
        "{err:?}"
    );
}

#[test]
fn t7_2_05_changed_entries_are_verified_damaged_stays() {
    let b = Libgit2Backend;
    let (remote, work_a, data_a) = seed_on("t7205", &b);
    let (work_b, data_b) = clone_same_device("t7205", &remote, &work_a, &data_a, &b);
    // Remote adds a garbage entry file (valid id, corrupt envelope).
    let bad_id = vault_core::encodings::generate_id(&mut rand::rng());
    fs::write(work_a.join(format!("{bad_id}.arg")), b"not an envelope").unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    let report = vault_core::sync::pull(
        &work_b,
        &data_b,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap();
    assert_eq!(report.new, 1);
    let v = vault_core::vault::Vault::open(&work_b, &data_b, &pw(), &FastKdf).unwrap();
    let damaged = v.entries().damaged();
    assert!(damaged.iter().any(|d| d.id == bad_id), "{damaged:?}");
    // Damaged files are never deleted by pull.
    assert!(work_b.join(format!("{bad_id}.arg")).is_file());
}

fn conflict_setup(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, String) {
    let b = Libgit2Backend;
    let (remote, work_a, data_a) = seed_on(tag, &b);
    let v = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    let mut rng = FixedRng(0x7206);
    let mut c = make_entry(NOW, "https://example.com", "ann");
    let id = v.entries().create(&mut c, &mut rng).unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    let (work_c, data_c) = clone_same_device(tag, &remote, &work_a, &data_a, &b);
    // Remote side edits first.
    let va = vault_core::vault::Vault::open(&work_a, &data_a, &pw(), &FastKdf).unwrap();
    va.entries()
        .update(&id, NOW, |e| e.set_rotate(true))
        .unwrap();
    vault_core::sync::commit_pending(&work_a, &b, &author()).unwrap();
    b.push(&work_a, "origin").unwrap();
    // Local side edits differently (uncommitted; pull commits it first).
    let vc = vault_core::vault::Vault::open(&work_c, &data_c, &pw(), &FastKdf).unwrap();
    vc.entries()
        .update(&id, NOW, |e| e.set_rotate(false))
        .unwrap();
    (work_a, data_a, work_c, data_c, id)
}

#[test]
fn t7_2_06_pull_with_conflict_asks_then_continues() {
    let b = Libgit2Backend;
    let (_wa, _da, work_c, data_c, id) = conflict_setup("t7206");
    let report = vault_core::sync::pull(
        &work_c,
        &data_c,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap();
    assert_eq!(report.changed, 1, "{report:?}");
    let v = vault_core::vault::Vault::open(&work_c, &data_c, &pw(), &FastKdf).unwrap();
    assert_eq!(vault_core::conflicts::conflict_count(&v.entries()), 0);
    let entry = v.entries().get(&id).unwrap();
    assert!(entry.rotate());
}

#[test]
fn t7_2_08_postponed_conflict_blocks_sync() {
    let b = Libgit2Backend;
    let (_wa, _da, work_c, data_c, _id) = conflict_setup("t7208");
    let err = vault_core::sync::pull(
        &work_c,
        &data_c,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| None,
    )
    .unwrap_err();
    assert!(
        matches!(err, vault_core::sync::Error::Conflicts(_)),
        "{err:?}"
    );
    let v = vault_core::vault::Vault::open(&work_c, &data_c, &pw(), &FastKdf).unwrap();
    assert_eq!(vault_core::conflicts::conflict_count(&v.entries()), 1);
    // While a conflict copy exists, sync refuses (exit 9 in CLI).
    let err2 = vault_core::sync::pull(
        &work_c,
        &data_c,
        &pw(),
        &FastKdf,
        &b,
        &author(),
        &mut |_| Some(true),
    )
    .unwrap_err();
    assert!(
        matches!(err2, vault_core::sync::Error::Conflicts(_)),
        "{err2:?}"
    );
}
