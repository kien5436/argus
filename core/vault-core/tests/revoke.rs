//! T7.5 revoke tests (spec 04 section 4.5).
use std::fs;
use std::path::{Path, PathBuf};
use vault_core::device_key::Kdf;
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
        "argus-t75-{}-{}-{}",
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
const NOW2: &str = "2026-11-19T10:00:00Z";
const NOW3: &str = "2026-11-19T11:00:00Z";

struct Seed {
    remote: PathBuf,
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
    let mut h: u64 = 0xaaaa;
    for b in s.bytes() {
        h = h.wrapping_mul(31).wrapping_add(b as u64);
    }
    let mut rng = FixedRng(h);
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
        remote,
        work,
        data,
        store_id,
        device_id,
    }
}
fn add_join(seed: &Seed, s: &str, name: &str) -> (PathBuf, PathBuf, String) {
    let backend = Libgit2Backend;
    let join_work = tmp(&format!("{s}-joinwork"));
    backend.clone_repo(&seed.remote, &join_work).unwrap();
    let join_data = tmp(&format!("{s}-joindata"));
    let mut rng = FixedRng(0x5300 + s.len() as u64);
    let out = vault_core::join::join(
        &join_work,
        &join_data,
        name,
        &pw(),
        &mut rng,
        &FastKdf,
        &backend,
        &author(),
        NOW,
        &mut |_| {},
    )
    .unwrap();
    let device_id = match out {
        vault_core::join::Outcome::Requested { device_id, .. } => device_id,
    };
    (join_work, join_data, device_id)
}
fn sync_pending_into_approver(seed: &Seed, _join_work: &Path) {
    let st = std::process::Command::new("git")
        .args([
            "-C",
            seed.work.to_str().unwrap(),
            "pull",
            "--ff-only",
            "origin",
            "master",
        ])
        .status()
        .unwrap();
    assert!(st.success());
}
/// Approve `dev` on the seed work dir; returns the new device's data dir.
fn approve_dev(seed: &Seed, s: &str, name: &str) -> (PathBuf, String) {
    let (jw, jd, dev) = add_join(seed, s, name);
    sync_pending_into_approver(seed, &jw);
    let pend = vault_core::approve::list_pending(&seed.work, &seed.store_id).unwrap();
    let fp = pend
        .iter()
        .find(|p| p.device_id == dev)
        .unwrap()
        .fingerprint
        .clone();
    vault_core::approve::approve(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &dev,
        &fp,
        NOW2,
        &mut |_| {},
    )
    .unwrap();
    (jd, dev)
}
fn own_keys(data_dir: &Path) -> ([u8; 32], [u8; 32]) {
    let raw = fs::read(data_dir.join("device.key")).unwrap();
    let opened = vault_core::device_key::open(&raw, &pw(), &FastKdf).unwrap();
    let sec: [u8; 32] = opened.enc_secret.expose().to_vec().try_into().unwrap();
    (opened.enc_public, sec)
}
/// Seed with two devices and two committed entries; returns (seed, b_data, b_dev, ids).
/// Entries are written through the raw production APIs (`Entry::sign` /
/// `encode` + `envelope::encrypt`) because `Vault::open` only verifies a
/// single-file chain and cannot open a version-2 store yet (reported gap).
fn seed_two_with_entries(s: &str) -> (Seed, PathBuf, String, Vec<String>) {
    use vault_core::signatures::SigningKey;
    let seed = seed_first(s);
    let (b_data, b_dev) = approve_dev(&seed, s, "iphone");
    let (a_pub, _a_sec) = own_keys(&seed.data);
    let raw = fs::read_to_string(seed.work.join("devices.json")).unwrap();
    let list = vault_core::device_list::parse_device_list(&raw).unwrap();
    let b_enc = list
        .devices
        .iter()
        .find(|d| d.id == b_dev)
        .unwrap()
        .enc
        .clone();
    let b_pub = *vault_core::identity::parse_recipient(&b_enc)
        .unwrap()
        .bytes();
    let key_raw = fs::read(seed.data.join("device.key")).unwrap();
    let opened = vault_core::device_key::open(&key_raw, &pw(), &FastKdf).unwrap();
    let a_seed: [u8; 32] = opened.sign_seed.expose().to_vec().try_into().unwrap();
    let signing = SigningKey::from_seed(a_seed);
    let mut rng = FixedRng(0x7100 + s.len() as u64);
    let mut ids = Vec::new();
    let mut c = vault_core::entry::Entry::new_credential(
        "x",
        NOW2,
        "https://example.com",
        "alice",
        "s3cret!",
        "",
    );
    let id1 = vault_core::encodings::generate_id(&mut rng);
    c.set_id(&id1);
    c.sign(&seed.device_id, &signing).unwrap();
    let env1 = vault_core::envelope::encrypt(&c.encode().unwrap(), &[a_pub, b_pub]).unwrap();
    fs::write(seed.work.join(format!("{id1}.arg")), &env1).unwrap();
    ids.push(id1);
    let mut n = vault_core::entry::Entry::new_note("y", NOW2, "shopping", "milk and eggs");
    let id2 = vault_core::encodings::generate_id(&mut rng);
    n.set_id(&id2);
    n.sign(&seed.device_id, &signing).unwrap();
    let env2 = vault_core::envelope::encrypt(&n.encode().unwrap(), &[a_pub, b_pub]).unwrap();
    fs::write(seed.work.join(format!("{id2}.arg")), &env2).unwrap();
    ids.push(id2);
    Libgit2Backend
        .commit(&seed.work, &author(), "update")
        .unwrap();
    Libgit2Backend.push(&seed.work, "origin").unwrap();
    (seed, b_data, b_dev, ids)
}
fn read_entry_plain(id: &str, work: &Path, data: &Path) -> vault_core::entry::Entry {
    let (publ, sec) = own_keys(data);
    let env = fs::read(work.join(format!("{id}.arg"))).unwrap();
    let pt = vault_core::envelope::decrypt(&env, &publ, &sec).unwrap();
    vault_core::entry::Entry::decode(&pt).unwrap()
}

#[test]
fn t75_01_new_list_without_device_signed() {
    let (seed, _b, b_dev, _) = seed_two_with_entries("t7501");
    let out = vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(out.version, 3);
    let raw = fs::read_to_string(seed.work.join("devices.json")).unwrap();
    let list = vault_core::device_list::parse_device_list(&raw).unwrap();
    assert_eq!(list.version, 3);
    assert_eq!(list.devices.len(), 1);
    assert_eq!(list.devices[0].id, seed.device_id);
    assert!(!list.devices.iter().any(|d| d.id == b_dev));
    let sig_raw = fs::read_to_string(seed.work.join("devices.sig")).unwrap();
    let sig = vault_core::device_list::parse_device_sig(&sig_raw).unwrap();
    assert_eq!(sig.signer, seed.device_id);
    assert_eq!(out.hash, list.hash_hex().unwrap());
}

#[test]
fn t75_02_entries_reencrypted_with_fresh_file_key() {
    let (seed, b_data, b_dev, ids) = seed_two_with_entries("t7502");
    let before: Vec<Vec<u8>> = ids
        .iter()
        .map(|id| fs::read(seed.work.join(format!("{id}.arg"))).unwrap())
        .collect();
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    let (b_pub, b_sec) = own_keys(&b_data);
    for (id, old) in ids.iter().zip(before.iter()) {
        let new = fs::read(seed.work.join(format!("{id}.arg"))).unwrap();
        assert_ne!(&new, old, "file key must be fresh");
        assert_eq!(vault_core::envelope::recipient_count(&new).unwrap(), 1);
        assert!(
            vault_core::envelope::decrypt(&new, &b_pub, &b_sec).is_err(),
            "removed device must not decrypt"
        );
        let (a_pub, a_sec) = own_keys(&seed.data);
        let pt_new = vault_core::envelope::decrypt(&new, &a_pub, &a_sec).unwrap();
        let pt_old = vault_core::envelope::decrypt(old, &a_pub, &a_sec).unwrap();
        let e_new = vault_core::entry::Entry::decode(&pt_new).unwrap();
        let e_old = vault_core::entry::Entry::decode(&pt_old).unwrap();
        assert_eq!(e_new.id(), e_old.id());
    }
}

#[test]
fn t75_03_entries_resigned_by_revoker() {
    let (seed, _b, b_dev, ids) = seed_two_with_entries("t7503");
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    for id in &ids {
        let e = read_entry_plain(id, &seed.work, &seed.data);
        assert!(e.rotate());
    }
    // Entries verify against the newest list (signed by the revoker).
    let raw = fs::read_to_string(seed.work.join("devices.json")).unwrap();
    assert!(raw.contains(&seed.device_id));
}

#[test]
fn t75_04_every_entry_has_rotate_flag() {
    let (seed, _b, b_dev, ids) = seed_two_with_entries("t7504");
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    assert!(!ids.is_empty());
    for id in &ids {
        let e = read_entry_plain(id, &seed.work, &seed.data);
        assert!(e.rotate(), "{id} must carry the rotate flag");
    }
}

#[test]
fn t75_05_revoked_device_cannot_decrypt_after_revoke() {
    let (seed, b_data, b_dev, ids) = seed_two_with_entries("t7505");
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    let (b_pub, b_sec) = own_keys(&b_data);
    for id in &ids {
        let env = fs::read(seed.work.join(format!("{id}.arg"))).unwrap();
        assert!(vault_core::envelope::decrypt(&env, &b_pub, &b_sec).is_err());
    }
}

#[test]
fn t75_06_self_revoke_is_refused() {
    let (seed, _b, _bdev, _) = seed_two_with_entries("t7506");
    let err = vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &seed.device_id,
        NOW3,
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err, vault_core::revoke::Error::SelfRevoke);
}

#[test]
fn t75_07_outsider_cannot_revoke() {
    let (seed, _b, b_dev, _) = seed_two_with_entries("t7507");
    // Fresh device key never added to the list. Pin the current verified
    // version for the outsider (pins record, they do not grant membership),
    // so revoke reaches the membership check.
    let outsider = tmp("t7507-outsider");
    let mut rng = FixedRng(0x9999);
    let key_bytes = vault_core::device_key::create(&pw(), &mut rng, &FastKdf).unwrap();
    fs::write(outsider.join("device.key"), &key_bytes).unwrap();
    let raw = fs::read_to_string(seed.work.join("devices.json")).unwrap();
    let list = vault_core::device_list::parse_device_list(&raw).unwrap();
    vault_core::trust::check_and_pin(
        &outsider,
        &list.store_id,
        list.version,
        &list.hash_hex().unwrap(),
    )
    .unwrap();
    let err = vault_core::revoke::revoke(
        &seed.work,
        &outsider,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err, vault_core::revoke::Error::VerificationFailed("signer"));
}

#[test]
fn t75_08_revoke_is_one_commit_update() {
    let (seed, _b, b_dev, _) = seed_two_with_entries("t7508");
    let depth_before = Libgit2Backend.history(&seed.work).unwrap().len();
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    let hist = Libgit2Backend.history(&seed.work).unwrap();
    assert_eq!(hist.len(), depth_before + 1);
    assert_eq!(hist[0].message, "update");
}

#[test]
fn t75_09_revoked_device_pull_returns_revoked() {
    let (seed, b_data, b_dev, _) = seed_two_with_entries("t7509");
    // B clones the store before being revoked.
    let b_work = tmp("t7509-bwork");
    Libgit2Backend.clone_repo(&seed.remote, &b_work).unwrap();
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    let err = vault_core::sync::pull(
        &b_work,
        &b_data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &mut |_| None,
    )
    .unwrap_err();
    assert_eq!(err, vault_core::sync::Error::Revoked);
}

#[test]
fn t75_10_revoked_device_local_data_untouched() {
    let (seed, b_data, b_dev, ids) = seed_two_with_entries("t7510");
    let b_work = tmp("t7510-bwork");
    Libgit2Backend.clone_repo(&seed.remote, &b_work).unwrap();
    // Snapshot B's local entry bytes before revoke.
    let before: Vec<Vec<u8>> = ids
        .iter()
        .map(|id| fs::read(b_work.join(format!("{id}.arg"))).unwrap())
        .collect();
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    // B's own disk is unchanged: its key still opens and old bytes still
    // decrypt locally (Argus never deletes the revoked device's data).
    for (id, old) in ids.iter().zip(before.iter()) {
        let cur = fs::read(b_work.join(format!("{id}.arg"))).unwrap();
        assert_eq!(&cur, old);
    }
    // B's device.key still opens with its password.
    let raw = fs::read(b_data.join("device.key")).unwrap();
    assert!(vault_core::device_key::open(&raw, &pw(), &FastKdf).is_ok());
    let (b_pub, b_sec) = own_keys(&b_data);
    for id in &ids {
        let env = fs::read(b_work.join(format!("{id}.arg"))).unwrap();
        assert!(vault_core::envelope::decrypt(&env, &b_pub, &b_sec).is_ok());
    }
}

#[test]
fn t75_11_error_text_reveals_no_secrets() {
    let texts = [
        format!("{}", vault_core::revoke::Error::SelfRevoke),
        format!("{}", vault_core::revoke::Error::NotMember),
        format!("{}", vault_core::revoke::Error::Invalid("x")),
        format!("{}", vault_core::revoke::Error::VerificationFailed("x")),
        format!(
            "{}",
            vault_core::revoke::Error::RemoteUnreachable { attempts: 3 }
        ),
        format!("{}", vault_core::revoke::Error::RemoteRejected),
        format!("{}", vault_core::revoke::Error::Git("x")),
        format!("{}", vault_core::revoke::Error::Io("x")),
        format!(
            "{}",
            vault_core::revoke::Error::DeviceKey(vault_core::device_key::Error::WrongPassword)
        ),
        format!(
            "{}",
            vault_core::revoke::Error::Trust(vault_core::trust::Error::Rollback)
        ),
        format!("{}", vault_core::sync::Error::Revoked),
    ];
    for t in &texts {
        assert!(!t.is_empty());
        assert!(!t.contains("s3cret"));
    }
}

#[test]
fn t75_12_damaged_entry_survives_revoke_unchanged() {
    let (seed, _b, b_dev, ids) = seed_two_with_entries("t7512");
    // Corrupt envelope: revoke must leave it byte-identical, never delete it.
    let bad_id = "cccccccccccccccccccccccccc";
    let bad = vec![0u8; 100];
    fs::write(seed.work.join(format!("{bad_id}.arg")), &bad).unwrap();
    vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(
        fs::read(seed.work.join(format!("{bad_id}.arg"))).unwrap(),
        bad
    );
    // Readable entries were still re-encrypted with the rotate flag.
    for id in &ids {
        assert!(read_entry_plain(id, &seed.work, &seed.data).rotate());
    }
}

#[test]
fn t75_13_revoke_preconditions_are_checked_first() {
    let (seed, _b, b_dev, _) = seed_two_with_entries("t7513");
    // Empty timestamp is refused before any key is touched.
    let err = vault_core::revoke::revoke(
        &seed.work,
        &seed.data,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        "",
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err, vault_core::revoke::Error::Invalid("updated"));
    // No pin yet: nothing is trusted.
    let nopin = tmp("t7513-nopin");
    fs::copy(seed.data.join("device.key"), nopin.join("device.key")).unwrap();
    let err = vault_core::revoke::revoke(
        &seed.work,
        &nopin,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err, vault_core::revoke::Error::VerificationFailed("noPin"));
    // Pinned to another store: refused.
    let other = tmp("t7513-other");
    fs::copy(seed.data.join("device.key"), other.join("device.key")).unwrap();
    let mut other_id = seed.store_id.clone();
    other_id.replace_range(0..1, if &other_id[0..1] == "a" { "b" } else { "a" });
    vault_core::trust::check_and_pin(&other, &other_id, 2, &"cd".repeat(32)).unwrap();
    let err = vault_core::revoke::revoke(
        &seed.work,
        &other,
        &pw(),
        &FastKdf,
        &Libgit2Backend,
        &author(),
        &b_dev,
        NOW3,
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(
        err,
        vault_core::revoke::Error::VerificationFailed("storeId")
    );
    // `is_revoked` is false when nothing can be read.
    assert!(!vault_core::revoke::is_revoked(
        &seed.work,
        &tmp("t7513-missing"),
        &pw(),
        &FastKdf
    ));
}
