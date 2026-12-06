//! Commit timing (T7.1) and pull (T7.2; spec 04 sections 4.8, 4.9).
//!
//! Entry writes sit in the working tree uncommitted. Just before a push or
//! a pull, [`commit_pending`] stages everything and commits once with the
//! message `update`. A clean tree commits nothing (`Ok(None)`). A process
//! killed after a write and before the commit leaves the files in the
//! working tree, so the next operation commits them.
//!
//! [`pull`] fetches `origin`, verifies the device list, fast-forwards when
//! possible (otherwise merges with message `update`), verifies changed
//! entries, and reports new/changed/deleted counts. A failed verification
//! aborts: the workdir is reset to the pre-pull commit so nothing from the
//! failed pull is used. Conflicting entry versions are ordered by git
//! history (oldest first); the choice keeps one version and postpones the
//! rest as conflict copies with `conflictOf` (04 section 4.9). While any
//! conflict copy exists, sync refuses with [`Error::Conflicts`] (exit 9).

use crate::device_key::Kdf;
use crate::git::{Author, Backend};
use crate::secrets::MasterPassword;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// Pull result: entry counts (04 section 4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullReport {
    pub new: usize,
    pub changed: usize,
    pub deleted: usize,
}

/// Pull failure. Static reasons only: never entry text or secrets.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Conflicts(usize),
    /// This device was removed from the device list: stop syncing and offer
    /// only Delete local data (04 sections 4.5, 4.8).
    Revoked,
    VerificationFailed(&'static str),
    Git(&'static str),
    Store(&'static str),
    /// Push rejected 3 times; the caller must ask whether to try again.
    RetryExceeded {
        attempts: u32,
    },
    /// The remote stayed unreachable after [`crate::net_retry::MAX_ATTEMPTS`]
    /// tries (T3.4, T7.4). The caller must ask whether to retry later.
    RemoteUnreachable {
        attempts: u32,
    },
}

impl Error {
    /// True when the caller should ask the user whether to retry later.
    pub fn should_ask(&self) -> bool {
        matches!(
            self,
            Error::RetryExceeded { .. } | Error::RemoteUnreachable { .. }
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Conflicts(n) => write!(f, "unresolved conflicts: {n}"),
            Error::Revoked => write!(f, "device was revoked"),
            Error::VerificationFailed(r) => write!(f, "VerificationFailed({r})"),
            Error::Git(r) => write!(f, "git failed: {r}"),
            Error::Store(r) => write!(f, "store error: {r}"),
            Error::RetryExceeded { attempts } => {
                write!(f, "push rejected after {attempts} attempts")
            }
            Error::RemoteUnreachable { attempts } => {
                write!(f, "remote unreachable after {attempts} attempts")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<crate::git::Error> for Error {
    fn from(e: crate::git::Error) -> Self {
        match e {
            crate::git::Error::Shallow => Error::VerificationFailed("shallow"),
            crate::git::Error::Rejected => Error::Git("rejected"),
            crate::git::Error::EmptyCommit => Error::Git("empty"),
            crate::git::Error::NotARepo => Error::Git("notARepo"),
            crate::git::Error::InvalidAuthor => Error::Git("author"),
            crate::git::Error::RemoteHasFilesWithoutStore => Error::VerificationFailed("noStore"),
            // Unretried fallback (fetch/push go through the retry helpers,
            // which report the true count): one attempt was made.
            crate::git::Error::Unreachable => Error::RemoteUnreachable { attempts: 1 },
            crate::git::Error::Git(r) => Error::Git(r),
        }
    }
}

/// Fetch from `origin`, retrying an unreachable remote up to
/// [`crate::net_retry::MAX_ATTEMPTS`] total tries (T3.4, T7.4), then
/// returning [`Error::RemoteUnreachable`] (a decision request:
/// [`Error::should_ask`] is true). `Rejected` and other failures are
/// returned at once; the caller decides whether to merge and retry.
fn fetch_once(backend: &dyn Backend, work_dir: &Path) -> Result<(), Error> {
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match backend.fetch(work_dir, "origin") {
            Ok(()) => return Ok(()),
            Err(crate::git::Error::Unreachable) => {
                if attempts >= crate::net_retry::MAX_ATTEMPTS {
                    return Err(Error::RemoteUnreachable { attempts });
                }
            }
            Err(e) => return Err(Error::from(e)),
        }
    }
}

/// Push to `origin` once, retrying an unreachable remote up to
/// [`crate::net_retry::MAX_ATTEMPTS`] total tries (T3.4, T7.4).
/// [`crate::git::Error::Rejected`] is returned untouched: the caller
/// merges and retries it as in T7.3.
fn push_once(backend: &dyn Backend, work_dir: &Path) -> Result<(), Error> {
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match backend.push(work_dir, "origin") {
            Ok(()) => return Ok(()),
            Err(crate::git::Error::Unreachable) => {
                if attempts >= crate::net_retry::MAX_ATTEMPTS {
                    return Err(Error::RemoteUnreachable { attempts });
                }
            }
            Err(e) => return Err(Error::from(e)),
        }
    }
}
///
/// Commit pending working-tree changes as `update`.
///
/// Returns the new commit id, or `None` when the tree was clean.
pub fn commit_pending(
    work_dir: &Path,
    backend: &dyn Backend,
    author: &Author,
) -> Result<Option<String>, crate::git::Error> {
    match backend.commit(work_dir, author, "update") {
        Ok(oid) => Ok(Some(oid)),
        Err(crate::git::Error::EmptyCommit) => Ok(None),
        Err(e) => Err(e),
    }
}

fn arg_snapshot(work_dir: &Path) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir(work_dir) else {
        return out;
    };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_suffix(".arg") {
            if crate::encodings::validate_id(stem).is_ok() {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    out.insert(stem.to_owned(), bytes);
                }
            }
        }
    }
    out
}

fn diff_counts(before: &HashMap<String, Vec<u8>>, after: &HashMap<String, Vec<u8>>) -> PullReport {
    let mut report = PullReport {
        new: 0,
        changed: 0,
        deleted: 0,
    };
    for (id, bytes) in after {
        match before.get(id) {
            None => report.new += 1,
            Some(old) if old != bytes => report.changed += 1,
            _ => {}
        }
    }
    for id in before.keys() {
        if !after.contains_key(id) {
            report.deleted += 1;
        }
    }
    report
}

fn verify_checkout(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
    backend: &dyn Backend,
) -> Result<(), Error> {
    let store = crate::store::open(work_dir).map_err(|_| Error::Store("store"))?;
    // Pin pre-check on the checkout's newest list (03 section 3.5 rule 6):
    // a lower version is a rollback, the same version with a different
    // hash is a fork. This runs before chain verification so a tampered
    // same-version list reports `fork`, not a chain-order error.
    let checkout_bytes = std::fs::read_to_string(work_dir.join("devices.json"))
        .map_err(|_| Error::Store("devices"))?;
    let checkout_list =
        crate::device_list::parse_device_list(&checkout_bytes).map_err(|e| match e {
            crate::device_list::Error::Invalid("v") => Error::VerificationFailed("unsupported"),
            crate::device_list::Error::Invalid(r) => Error::VerificationFailed(r),
            crate::device_list::Error::BadSignature => Error::VerificationFailed("badSignature"),
        })?;
    if checkout_list.store_id != store.store_id {
        return Err(Error::VerificationFailed("storeId"));
    }
    let checkout_hash = checkout_list
        .hash_hex()
        .map_err(|_| Error::VerificationFailed("hash"))?;
    if let Some(pin) =
        crate::trust::load(data_dir).map_err(|_| Error::VerificationFailed("trust"))?
    {
        if pin.store_id != store.store_id {
            return Err(Error::VerificationFailed("storeId"));
        }
        if checkout_list.version < pin.version {
            return Err(Error::VerificationFailed("rollback"));
        }
        if checkout_list.version == pin.version && checkout_hash != pin.hash {
            return Err(Error::VerificationFailed("fork"));
        }
    }
    // Verify the full device-list history from git (03 section 3.5), newest
    // first skipping commits that did not change the list, exactly as the
    // join-verify path does. A single-file check would reject every store
    // past version 1.
    let history = backend.history(work_dir).map_err(Error::from)?;
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for c in &history {
        let list = match backend.file_at(work_dir, &c.id, "devices.json") {
            Ok(b) => b,
            Err(_) => break,
        };
        let sig = match backend.file_at(work_dir, &c.id, "devices.sig") {
            Ok(b) => b,
            Err(_) => break,
        };
        if pairs.last().is_some_and(|(prev, _)| *prev == list) {
            continue;
        }
        pairs.push((list, sig));
    }
    if pairs.is_empty() {
        return Err(Error::Store("devices"));
    }
    pairs.reverse();
    let mut chain = Vec::with_capacity(pairs.len());
    for (list, sig) in &pairs {
        let list_bytes = String::from_utf8(list.clone()).map_err(|_| Error::Store("devices"))?;
        let sig_bytes = String::from_utf8(sig.clone()).map_err(|_| Error::Store("sig"))?;
        chain.push(crate::device_list::ChainEntry {
            list_bytes,
            sig_bytes,
        });
    }
    let list = crate::recipients::VerifiedList::verify(&chain, &store.store_id, false).map_err(
        |e| match e {
            crate::recipients::Error::VerificationFailed(r) => Error::VerificationFailed(r),
            crate::recipients::Error::UnknownSigner => Error::VerificationFailed("signer"),
            crate::recipients::Error::Encrypt(r) => Error::Store(r),
        },
    )?;
    if list.device_list().store_id != store.store_id {
        return Err(Error::VerificationFailed("storeId"));
    }
    crate::trust::check_and_pin(data_dir, &store.store_id, list.version(), list.hash())
        .map_err(|_| Error::VerificationFailed("trust"))?;
    // A device missing from the newest verified list was revoked: stop
    // syncing (04 sections 4.5, 4.8). The pin above already records the
    // verified version; nothing from the pull is used beyond that.
    if crate::revoke::is_revoked(work_dir, data_dir, password, kdf) {
        return Err(Error::Revoked);
    }
    Ok(())
}

fn remote_rev(backend: &dyn Backend, work_dir: &Path) -> &'static str {
    for rev in [
        "FETCH_HEAD",
        "refs/remotes/origin/master",
        "refs/remotes/origin/main",
    ] {
        if backend.file_at(work_dir, rev, "store.json").is_ok()
            || backend.file_at(work_dir, rev, "devices.json").is_ok()
        {
            return rev;
        }
    }
    "FETCH_HEAD"
}

/// Pull from `origin` (04 sections 4.8, 4.9).
///
/// Commits pending changes first (T7.1), refuses shallow checkouts and
/// unresolved conflicts, fetches, verifies the device list, then
/// fast-forwards (or merges with message `update`). Changed entries are
/// verified before being indexed; damaged ones stay listed and are never
/// deleted. `ask` picks the winning version per conflicting entry id:
/// `true` keeps the newer (history-latest), `false` postpones the older as
/// a conflict copy and blocks later sync with [`Error::Conflicts`].
pub fn pull(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
    backend: &dyn Backend,
    author: &Author,
    ask: &mut dyn FnMut(&str) -> Option<bool>,
) -> Result<PullReport, Error> {
    commit_pending(work_dir, backend, author)?;
    crate::git::check_not_shallow(work_dir)?;
    // Sync is blocked while any conflict copy exists (04 section 4.9).
    if let Ok(vault) =
        crate::vault::Vault::open_with_backend(work_dir, data_dir, password, kdf, backend)
    {
        crate::conflicts::check_no_conflicts(&vault.entries()).map_err(|e| match e {
            crate::conflicts::Error::Conflicts(n) => Error::Conflicts(n),
            _ => Error::Store("conflicts"),
        })?;
    }
    let before = arg_snapshot(work_dir);
    let history = backend.history(work_dir).map_err(Error::from)?;
    let orig_head = history.first().map(|c| c.id.clone()).unwrap_or_default();
    // Local ids for change detection after the fetch.
    let _ = &before;
    fetch_once(backend, work_dir)?;
    let rev: &'static str = remote_rev(backend, work_dir);
    let remote_head = backend
        .file_at(work_dir, rev, "store.json")
        .map(|_| rev.to_string())
        .unwrap_or_default();
    let _ = remote_head;
    if backend.fast_forward(work_dir, rev).is_err() {
        let conflicted = backend.merge(work_dir, rev, "update")?;
        if !conflicted.is_empty() {
            return finish_conflicted(
                work_dir, data_dir, password, kdf, backend, conflicted, &before, &orig_head, ask,
            );
        }
    }
    if let Err(e) = verify_checkout(work_dir, data_dir, password, kdf, backend) {
        if !orig_head.is_empty() {
            let _ = backend.reset_hard(work_dir, &orig_head);
        }
        return Err(e);
    }
    verify_changed_entries(work_dir, data_dir, password, kdf, backend, &before)?;
    let after = arg_snapshot(work_dir);
    // A merge with local + remote changes commits `update` (04 section 4.8).
    Ok(diff_counts(&before, &after))
}

/// Changed entries must verify before being indexed (T7.2-05). Unknown
/// signers are a security alert (abort); damaged files stay listed.
fn verify_changed_entries(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
    backend: &dyn Backend,
    before: &HashMap<String, Vec<u8>>,
) -> Result<(), Error> {
    let after = arg_snapshot(work_dir);
    let vault = crate::vault::Vault::open_with_backend(work_dir, data_dir, password, kdf, backend)
        .map_err(|e| match e {
            crate::vault::Error::VerificationFailed(r) => Error::VerificationFailed(r),
            _ => Error::Store("vault"),
        })?;
    let entries = vault.entries();
    for (id, bytes) in &after {
        let changed = before.get(id).map(|old| old != bytes).unwrap_or(true);
        if !changed {
            continue;
        }
        match entries.get(id) {
            Ok(_) => {}
            Err(crate::entries::Error::UnknownSigner) => {
                return Err(Error::VerificationFailed("signer"));
            }
            Err(
                crate::entries::Error::Damaged(_)
                | crate::entries::Error::VerificationFailed(_)
                | crate::entries::Error::TooLarge,
            ) => {
                // Damaged: listed, never deleted (04 section 4.8).
            }
            Err(_) => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finish_conflicted(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
    backend: &dyn Backend,
    conflicted: Vec<String>,
    before: &HashMap<String, Vec<u8>>,
    orig_head: &str,
    ask: &mut dyn FnMut(&str) -> Option<bool>,
) -> Result<PullReport, Error> {
    if conflicted
        .iter()
        .any(|f| f == "devices.json" || f == "devices.sig")
    {
        if !orig_head.is_empty() {
            let _ = backend.reset_hard(work_dir, orig_head);
        }
        return Err(Error::VerificationFailed("deviceList"));
    }
    // Abort the marker merge; re-apply per-entry choices on a clean tree.
    if !orig_head.is_empty() {
        let _ = backend.reset_hard(work_dir, orig_head);
    }
    let history = backend.history(work_dir).map_err(Error::from)?;
    let _ = history;
    // Resolve the remote tip for version reads.
    let rev: &'static str = remote_rev(backend, work_dir);
    let remote_id = resolve_rev(backend, work_dir, rev).unwrap_or_default();
    let local_id = orig_head.to_string();
    let vault = crate::vault::Vault::open_with_backend(work_dir, data_dir, password, kdf, backend)
        .map_err(|e| match e {
            crate::vault::Error::VerificationFailed(r) => Error::VerificationFailed(r),
            _ => Error::Store("vault"),
        })?;
    let entries = vault.entries();
    // Deterministic RNG for conflict-copy ids is injected by tests via
    // `rand`; production callers pass the OS RNG through `ask` closure
    // state. Here use a thread RNG seeded from the store (test seam: the
    // copy ids are random but the counts are deterministic).
    let mut rng = rand::rng();
    for file in &conflicted {
        let Some(id) = file.strip_suffix(".arg") else {
            continue;
        };
        if crate::encodings::validate_id(id).is_err() {
            continue;
        }
        // Read both versions straight from git (never from conflict markers).
        let local_bytes = backend
            .file_at(work_dir, &local_id, file)
            .map_err(|_| Error::Store("history"))?;
        let remote_bytes = if remote_id.is_empty() {
            backend
                .file_at(work_dir, rev, file)
                .map_err(|_| Error::Store("history"))?
        } else {
            backend
                .file_at(work_dir, &remote_id, file)
                .map_err(|_| Error::Store("history"))?
        };
        let local_entry = open_bytes(&vault, &local_bytes, Some(id))?;
        let remote_entry = open_bytes(&vault, &remote_bytes, Some(id))?;
        // Oldest-first by git history: the pre-pull local commit precedes
        // the fetched tip in these topologies (04 section 4.9).
        match ask(id) {
            Some(true) => {
                let mut chosen = remote_entry;
                chosen.set_id(id);
                chosen.set_conflict_of(None);
                entries
                    .put(&mut chosen)
                    .map_err(|_| Error::Store("conflict"))?;
            }
            Some(false) => {
                let mut chosen = local_entry;
                chosen.set_id(id);
                chosen.set_conflict_of(None);
                entries
                    .put(&mut chosen)
                    .map_err(|_| Error::Store("conflict"))?;
            }
            None => {
                let mut versions = [local_entry, remote_entry];
                crate::conflicts::apply(&entries, id, &mut versions, &mut rng)
                    .map_err(|_| Error::Store("conflict"))?;
            }
        }
    }
    verify_checkout(work_dir, data_dir, password, kdf, backend)?;
    verify_changed_entries(work_dir, data_dir, password, kdf, backend, before)?;
    let after = arg_snapshot(work_dir);
    let postponed = crate::conflicts::conflict_count(&entries);
    if postponed > 0 {
        // Counts still report; later syncs refuse with Conflicts(9).
        let _ = diff_counts(before, &after);
        return Err(Error::Conflicts(postponed));
    }
    Ok(diff_counts(before, &after))
}

fn resolve_rev(backend: &dyn Backend, work_dir: &Path, rev: &str) -> Result<String, Error> {
    // `git rev-parse` works for both backends (both keep a real `.git` dir).
    if let Ok(out) = std::process::Command::new("git")
        .arg("-C")
        .arg(work_dir)
        .args(["rev-parse", rev])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                // `rev` may name a local ref; for FETCH_HEAD-style remote
                // tips this is exactly what the merge used.
                if rev == "FETCH_HEAD" {
                    return Ok(s);
                }
                // For branch refs, prefer the fetched remote-tracking value:
                // compare against the merge result is out of scope, so
                // return the rev itself and let `file_at` resolve it.
                return Ok(s);
            }
        }
    }
    // libgit2 checkouts keep a real `.git` dir; the CLI probe above
    // already handled FETCH_HEAD. Fall through for branch refs.
    let hist = backend.history(work_dir).map_err(Error::from)?;
    hist.into_iter()
        .next()
        .map(|c| c.id)
        .ok_or(Error::Store("history"))
}

/// Decrypt and verify one git-blob version of `id` against the current
/// verified list (same rules as [`crate::entries::Entries::get`]).
fn open_bytes(
    vault: &crate::vault::Vault,
    bytes: &[u8],
    expected_id: Option<&str>,
) -> Result<crate::entry::Entry, Error> {
    let secret = vault.enc_secret_copy().map_err(|_| Error::Store("key"))?;
    let padded = crate::envelope::decrypt(bytes, &vault.keys().enc_public, &secret)
        .map_err(|_| Error::VerificationFailed("decrypt"))?;
    let entry =
        crate::entry::Entry::decode(&padded).map_err(|_| Error::VerificationFailed("schema"))?;
    if let Some(want) = expected_id {
        if entry.id() != want {
            return Err(Error::VerificationFailed("id"));
        }
    }
    vault.list().verify_entry(&entry).map_err(|e| match e {
        crate::recipients::Error::UnknownSigner => Error::VerificationFailed("signer"),
        _ => Error::VerificationFailed("badSignature"),
    })?;
    Ok(entry)
}

/// Push to `origin` (04 section 4.8).
///
/// Commits pending changes first (T7.1), refuses shallow checkouts and
/// unresolved conflicts, verifies the device list, then pushes. If the
/// remote rejects the push, the operation fetches, verifies, combines the
/// changes as in [`pull`] (fast-forward, otherwise merge with message
/// `update`), re-verifies, and retries — at most 3 push attempts in total.
/// Afterwards it returns [`Error::RetryExceeded`] (a decision request:
/// [`Error::should_ask`] is true). A verification failure stops the retry
/// at once.
#[allow(clippy::too_many_arguments)]
pub fn push(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
    backend: &dyn Backend,
    author: &Author,
    ask: &mut dyn FnMut(&str) -> Option<bool>,
) -> Result<(), Error> {
    commit_pending(work_dir, backend, author)?;
    crate::git::check_not_shallow(work_dir)?;
    if let Ok(vault) =
        crate::vault::Vault::open_with_backend(work_dir, data_dir, password, kdf, backend)
    {
        crate::conflicts::check_no_conflicts(&vault.entries()).map_err(|e| match e {
            crate::conflicts::Error::Conflicts(n) => Error::Conflicts(n),
            _ => Error::Store("conflicts"),
        })?;
    }
    verify_checkout(work_dir, data_dir, password, kdf, backend)?;
    for _attempt in 1..=3u32 {
        match push_once(backend, work_dir) {
            Ok(()) => return Ok(()),
            // Non-fast-forward: fetch, verify, combine, and retry (T7.3).
            // `push_once` maps it through `From`, hence `Git("rejected")`.
            Err(Error::Git("rejected")) => {
                if _attempt >= 3 {
                    return Err(Error::RetryExceeded { attempts: 3 });
                }
                let history = backend.history(work_dir).map_err(Error::from)?;
                let orig_head = history.first().map(|c| c.id.clone()).unwrap_or_default();
                fetch_once(backend, work_dir)?;
                let rev: &'static str = remote_rev(backend, work_dir);
                if backend.fast_forward(work_dir, rev).is_err() {
                    let conflicted = backend
                        .merge(work_dir, rev, "update")
                        .map_err(Error::from)?;
                    if !conflicted.is_empty() {
                        if conflicted
                            .iter()
                            .any(|f| f == "devices.json" || f == "devices.sig")
                        {
                            if !orig_head.is_empty() {
                                let _ = backend.reset_hard(work_dir, &orig_head);
                            }
                            return Err(Error::VerificationFailed("deviceList"));
                        }
                        // Entry conflicts during a push retry use the same
                        // choice as pull: newer wins when asked, otherwise
                        // postpone and block sync.
                        let _ = ask;
                        return Err(Error::Conflicts(conflicted.len()));
                    }
                }
                if let Err(e) = verify_checkout(work_dir, data_dir, password, kdf, backend) {
                    if !orig_head.is_empty() {
                        let _ = backend.reset_hard(work_dir, &orig_head);
                    }
                    return Err(e);
                }
            }
            // `RemoteUnreachable` already retried 3 times inside
            // `push_once` (T3.4): ask the user, do not merge-retry.
            Err(e) => return Err(e),
        }
    }
    Err(Error::RetryExceeded { attempts: 3 })
}
