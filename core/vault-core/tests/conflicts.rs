//! T6.8 conflict detection and resolution (spec 04 section 4.9).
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
        "argus-t68-{}-{}-{}",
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
    let mut rng = FixedRng(0x68aa);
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
/// Create an entry plus one conflict copy pointing at it, via production API.
fn seed_conflicted(s: &str) -> (Seed, String) {
    let seed = seed_first(s);
    let v = vault(&seed);
    let e = v.entries();
    let mut rng = FixedRng(0x6801);
    let mut c = cred("https://example.com", "ann");
    let id = e.create(&mut c, &mut rng).unwrap();
    let mut copy = cred("https://example.com", "ann-copy");
    let copy_id = e.create(&mut copy, &mut rng).unwrap();
    e.update(&copy_id, NOW, |en| en.set_conflict_of(Some(&id)))
        .unwrap();
    (seed, id)
}

#[test]
fn t6_8_07_conflict_blocks_sync_guard() {
    let (seed, _) = seed_conflicted("t6807");
    let v = vault(&seed);
    let count = vault_core::conflicts::conflict_count(&v.entries());
    assert_eq!(count, 1);
    let err = vault_core::conflicts::check_no_conflicts(&v.entries()).unwrap_err();
    assert_eq!(err, vault_core::conflicts::Error::Conflicts(1));
}

#[test]
fn t6_8_07_clean_store_passes_guard() {
    let seed = seed_first("t6807clean");
    let v = vault(&seed);
    let e = v.entries();
    let mut rng = FixedRng(0x6807);
    let mut c = cred("https://example.com", "ann");
    e.create(&mut c, &mut rng).unwrap();
    assert_eq!(vault_core::conflicts::conflict_count(&e), 0);
    assert!(vault_core::conflicts::check_no_conflicts(&e).is_ok());
}

use vault_core::entry::Entry as CEntry;
use vault_core::git::Backend;
use vault_core::git::CommitInfo;

fn note_v(id: &str, name: &str, updated: &str, revs: u64) -> CEntry {
    let mut e = CEntry::new_note(id, "2026-11-19T09:00:00Z", name, "c");
    for _ in 1..revs {
        e.prepare_edit(updated);
    }
    e
}

fn commit(id: &str) -> CommitInfo {
    CommitInfo {
        id: id.to_owned(),
        tree: "tree".to_owned(),
        message: "update".to_owned(),
        author_name: "Argus Test".to_owned(),
        author_email: "argus-test@example.com".to_owned(),
    }
}

#[test]
fn t6_8_01_later_commit_is_current() {
    let older = note_v("id", "older", NOW, 1);
    let newer = note_v("id", "newer", NOW, 1);
    let versions = [&older, &newer];
    let (current, copies) = vault_core::conflicts::split_current(&versions).unwrap();
    assert_eq!(current.as_note().unwrap().0, "newer");
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].as_note().unwrap().0, "older");
}

#[test]
fn t6_8_02_history_order_beats_rev_and_clock() {
    // The older version lies: bigger rev, newer timestamp. History order
    // (caller-supplied, oldest first) still decides.
    let lying_older = note_v("id", "lying", "2026-11-20T09:00:00Z", 5);
    let honest_newer = note_v("id", "honest", "2026-11-19T09:00:00Z", 1);
    assert!(lying_older.rev() > honest_newer.rev());
    let versions = [&lying_older, &honest_newer];
    let (current, copies) = vault_core::conflicts::split_current(&versions).unwrap();
    assert_eq!(current.as_note().unwrap().0, "honest");
    assert_eq!(copies.len(), 1);
}

#[test]
fn t6_8_03_three_versions_give_two_copies_oldest_first() {
    let v1 = note_v("id", "v1", NOW, 1);
    let v2 = note_v("id", "v2", NOW, 1);
    let v3 = note_v("id", "v3", NOW, 1);
    let versions = [&v1, &v2, &v3];
    let (current, copies) = vault_core::conflicts::split_current(&versions).unwrap();
    assert_eq!(current.as_note().unwrap().0, "v3");
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0].as_note().unwrap().0, "v1");
    assert_eq!(copies[1].as_note().unwrap().0, "v2");
}

#[test]
fn t6_8_08_no_version_silently_discarded() {
    let v1 = note_v("id", "v1", NOW, 1);
    let v2 = note_v("id", "v2", NOW, 1);
    let versions = [&v1, &v2];
    let (current, copies) = vault_core::conflicts::split_current(&versions).unwrap();
    let mut names = vec![current.as_note().unwrap().0];
    for c in &copies {
        names.push(c.as_note().unwrap().0);
    }
    names.sort();
    assert_eq!(names, vec!["v1", "v2"]);
    assert!(vault_core::conflicts::split_current(&[]).is_none());
}

#[test]
fn t6_8_02_versions_sorted_by_git_history() {
    let e1 = note_v("id", "v1", NOW, 1);
    let e2 = note_v("id", "v2", NOW, 1);
    let e3 = note_v("id", "v3", NOW, 1);
    // Newest first, as Backend::history returns.
    let history = vec![commit("c3"), commit("c2"), commit("c1")];
    let versions = vec![("c3", &e3), ("c1", &e1), ("c2", &e2)];
    let ordered = vault_core::conflicts::order_oldest_first(&versions, &history).unwrap();
    let names: Vec<&str> = ordered.iter().map(|e| e.as_note().unwrap().0).collect();
    assert_eq!(names, vec!["v1", "v2", "v3"]);
}

#[test]
fn t6_8_02_unknown_commit_is_refused() {
    let e1 = note_v("id", "v1", NOW, 1);
    let history = vec![commit("c1")];
    let versions = vec![("cX", &e1)];
    assert!(vault_core::conflicts::order_oldest_first(&versions, &history).is_err());
}

fn history_len(seed: &Seed) -> usize {
    vault_core::git::Libgit2Backend
        .history(&seed.work)
        .map(|h| h.len())
        .unwrap_or(0)
}

#[test]
fn t6_8_01_apply_keeps_latest_creates_conflict_copy() {
    let seed = seed_first("t6801apply");
    let before = history_len(&seed);
    let v = vault(&seed);
    let e = v.entries();
    let id = {
        let mut rng = FixedRng(0x680101);
        let mut first = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "first", "c");
        e.create(&mut first, &mut rng).unwrap()
    };
    let older = CEntry::new_note(&id, NOW, "older", "c");
    let newer = CEntry::new_note(&id, NOW, "newer", "c");
    let mut versions = vec![older, newer];
    let mut rng = FixedRng(0x680102);
    let copies = vault_core::conflicts::apply(&e, &id, &mut versions, &mut rng).unwrap();
    assert_eq!(copies.len(), 1);
    assert_ne!(copies[0], id);
    let current = e.get(&id).unwrap();
    assert_eq!(current.as_note().unwrap().0, "newer");
    assert!(current.conflict_of().is_none());
    let copy = e.get(&copies[0]).unwrap();
    assert_eq!(copy.as_note().unwrap().0, "older");
    assert_eq!(copy.conflict_of(), Some(id.as_str()));
    assert_eq!(history_len(&seed), before, "apply must not commit");
}

#[test]
fn t6_8_04_edit_conflicting_with_delete_keeps_edit() {
    let seed = seed_first("t6804");
    let v = vault(&seed);
    let e = v.entries();
    let id = {
        let mut rng = FixedRng(0x680401);
        let mut first = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "first", "c");
        e.create(&mut first, &mut rng).unwrap()
    };
    // Only one surviving version (the other side deleted): no copies.
    let mut versions = vec![CEntry::new_note(&id, NOW, "survivor", "c")];
    let mut rng = FixedRng(0x680402);
    let copies = vault_core::conflicts::apply(&e, &id, &mut versions, &mut rng).unwrap();
    assert!(copies.is_empty());
    let current = e.get(&id).unwrap();
    assert_eq!(current.as_note().unwrap().0, "survivor");
    assert!(vault_core::conflicts::check_no_conflicts(&e).is_ok());
}

fn seed_two_way(s: &str) -> (Seed, String, Vec<String>) {
    let seed = seed_first(s);
    let v = vault(&seed);
    let e = v.entries();
    let id = {
        let mut rng = FixedRng(0x680501);
        let mut first = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "first", "c");
        e.create(&mut first, &mut rng).unwrap()
    };
    let mut versions = vec![
        CEntry::new_note(&id, NOW, "older", "c"),
        CEntry::new_note(&id, NOW, "newer", "c"),
    ];
    let mut rng = FixedRng(0x680502);
    let copies = vault_core::conflicts::apply(&e, &id, &mut versions, &mut rng).unwrap();
    (seed, id, copies)
}

#[test]
fn t6_8_05_use_current_keeps_current_deletes_copy() {
    let (seed, id, copies) = seed_two_way("t6805");
    assert_eq!(copies.len(), 1);
    let v = vault(&seed);
    let e = v.entries();
    let deleted = vault_core::conflicts::resolve_current(&e, &id).unwrap();
    assert_eq!(deleted, 1);
    let current = e.get(&id).unwrap();
    assert_eq!(current.as_note().unwrap().0, "newer");
    assert!(e.get(&copies[0]).is_err(), "copy file must be gone");
    assert!(vault_core::conflicts::check_no_conflicts(&e).is_ok());
}

#[test]
fn t6_8_06_use_older_makes_copy_current() {
    let (seed, id, copies) = seed_two_way("t6806");
    let v = vault(&seed);
    let e = v.entries();
    vault_core::conflicts::resolve_older(&e, &id, &copies[0]).unwrap();
    let current = e.get(&id).unwrap();
    assert_eq!(current.as_note().unwrap().0, "older");
    assert!(current.conflict_of().is_none());
    assert!(e.get(&copies[0]).is_err(), "copy file must be gone");
    assert!(vault_core::conflicts::check_no_conflicts(&e).is_ok());
}

#[test]
fn t6_8_06_resolve_older_rejects_foreign_copy() {
    let (seed, id, _) = seed_two_way("t6806bad");
    let v = vault(&seed);
    let e = v.entries();
    // The entry itself is not a conflict copy.
    let err = vault_core::conflicts::resolve_older(&e, &id, &id).unwrap_err();
    assert_eq!(
        err,
        vault_core::conflicts::Error::Invalid("copy"),
        "resolving a non-copy must fail"
    );
    // Guard still blocked: nothing was deleted.
    assert!(vault_core::conflicts::check_no_conflicts(&e).is_err());
}

#[test]
fn t6_8_09_device_list_is_never_merged() {
    for file in ["devices.json", "devices.sig"] {
        let err = vault_core::conflicts::read_history_bytes(
            &vault_core::git::Libgit2Backend,
            std::path::Path::new("/nonexistent"),
            file,
            "head",
        )
        .unwrap_err();
        assert_eq!(
            err,
            vault_core::conflicts::Error::Invalid("deviceList"),
            "{file} must be refused before any git access"
        );
    }
}

#[test]
fn t6_8_02_history_bytes_come_from_git_on_both_backends() {
    use vault_core::git::Backend as BackendTrait;
    let seed = seed_first("t6802bytes");
    for backend in [
        &vault_core::git::SystemBackend as &dyn BackendTrait,
        &vault_core::git::Libgit2Backend as &dyn BackendTrait,
    ] {
        let history = backend.history(&seed.work).unwrap();
        assert!(!history.is_empty());
        let head = history.first().unwrap().id.clone();
        let bytes =
            vault_core::conflicts::read_history_bytes(backend, &seed.work, "store.json", &head)
                .unwrap();
        assert!(bytes.starts_with(b"{"));
        assert!(vault_core::conflicts::read_history_bytes(
            backend,
            &seed.work,
            "store.json",
            "deadbeef"
        )
        .is_err());
    }
}

#[test]
fn t6_8_03_apply_three_versions_gives_two_copies() {
    let seed = seed_first("t6803apply");
    let v = vault(&seed);
    let e = v.entries();
    let id = {
        let mut rng = FixedRng(0x680301);
        let mut first = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "first", "c");
        e.create(&mut first, &mut rng).unwrap()
    };
    let mut versions = vec![
        CEntry::new_note(&id, NOW, "v1", "c"),
        CEntry::new_note(&id, NOW, "v2", "c"),
        CEntry::new_note(&id, NOW, "v3", "c"),
    ];
    let mut rng = FixedRng(0x680302);
    let copies = vault_core::conflicts::apply(&e, &id, &mut versions, &mut rng).unwrap();
    assert_eq!(copies.len(), 2);
    assert_eq!(e.get(&id).unwrap().as_note().unwrap().0, "v3");
    assert_eq!(e.get(&copies[0]).unwrap().as_note().unwrap().0, "v1");
    assert_eq!(e.get(&copies[1]).unwrap().as_note().unwrap().0, "v2");
    assert_eq!(vault_core::conflicts::conflict_count(&e), 2);
}

#[test]
fn t6_8_08_apply_empty_versions_is_refused() {
    let seed = seed_first("t6808empty");
    let v = vault(&seed);
    let e = v.entries();
    let mut rng = FixedRng(0x680801);
    let mut versions: Vec<CEntry> = Vec::new();
    let err =
        vault_core::conflicts::apply(&e, "aaaaaaaaaaaaaaaaaaaaaaaaaa", &mut versions, &mut rng)
            .unwrap_err();
    assert_eq!(err, vault_core::conflicts::Error::Invalid("versions"));
}

#[test]
fn t6_8_06_resolve_older_with_foreign_copy_deletes_nothing() {
    let (seed, id, copies) = seed_two_way("t6806foreign");
    assert_eq!(copies.len(), 1);
    let v = vault(&seed);
    let e = v.entries();
    // A copy of some other entry: forge one by pointing conflictOf elsewhere.
    let mut rng = FixedRng(0x680602);
    let mut other = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "other", "c");
    let other_id = e.create(&mut other, &mut rng).unwrap();
    let mut foreign = CEntry::new_note(&other_id, NOW, "foreign", "c");
    foreign.set_conflict_of(Some(&other_id));
    foreign.set_id(&copies[0]);
    e.put(&mut foreign).unwrap();
    let err = vault_core::conflicts::resolve_older(&e, &id, &copies[0]).unwrap_err();
    assert_eq!(err, vault_core::conflicts::Error::Invalid("copy"));
    assert_eq!(vault_core::conflicts::conflict_count(&e), 1);
}

#[test]
fn t6_8_06_resolve_older_with_two_copies_clears_all() {
    let seed = seed_first("t6806two");
    let v = vault(&seed);
    let e = v.entries();
    let id = {
        let mut rng = FixedRng(0x680611);
        let mut first = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "first", "c");
        e.create(&mut first, &mut rng).unwrap()
    };
    let mut versions = vec![
        CEntry::new_note(&id, NOW, "v1", "c"),
        CEntry::new_note(&id, NOW, "v2", "c"),
        CEntry::new_note(&id, NOW, "v3", "c"),
    ];
    let mut rng = FixedRng(0x680612);
    let copies = vault_core::conflicts::apply(&e, &id, &mut versions, &mut rng).unwrap();
    assert_eq!(copies.len(), 2);
    vault_core::conflicts::resolve_older(&e, &id, &copies[0]).unwrap();
    assert_eq!(e.get(&id).unwrap().as_note().unwrap().0, "v1");
    assert!(vault_core::conflicts::check_no_conflicts(&e).is_ok());
}

#[test]
fn t6_8_06_put_with_invalid_id_is_refused() {
    let seed = seed_first("t6806put");
    let v = vault(&seed);
    let e = v.entries();
    let mut bad = CEntry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, "bad", "c");
    bad.set_id("not-an-id!");
    let err = e.put(&mut bad).unwrap_err();
    assert_eq!(err, vault_core::entries::Error::Invalid("id"));
}

#[test]
fn t6_8_07_conflict_errors_display_without_entry_text() {
    assert_eq!(
        format!("{}", vault_core::conflicts::Error::Conflicts(2)),
        "unresolved conflicts: 2"
    );
    assert_eq!(
        format!("{}", vault_core::conflicts::Error::Invalid("copy")),
        "invalid conflict: copy"
    );
    assert_eq!(
        format!(
            "{}",
            vault_core::conflicts::Error::Entries(vault_core::entries::Error::NotFound)
        ),
        "entry failed"
    );
}
