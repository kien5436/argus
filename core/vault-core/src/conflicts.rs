//! Conflict detection and resolution (T6.8; spec 04 section 4.9).
//!
//! When the same entry changed on both sides, versions are ordered by git
//! history (oldest first), the latest is kept as the entry, and older
//! versions are kept as conflict copies with `conflictOf`. Resolution keeps
//! one version and deletes the rest. While any copy exists, sync is blocked
//! (`Error::Conflicts`). The device list never enters this flow (T6.8-09).

use crate::encodings::generate_id;
use crate::entries::Entries;
use crate::entry::Entry;
use crate::git::{Backend, CommitInfo};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// Conflict failure. Static reasons only: never entry text or secrets.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Unresolved conflicts remain; sync must refuse (exit 9 in CLI).
    Conflicts(usize),
    Entries(crate::entries::Error),
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Conflicts(n) => write!(f, "unresolved conflicts: {n}"),
            Error::Entries(_) => write!(f, "entry failed"),
            Error::Invalid(r) => write!(f, "invalid conflict: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// Number of conflict copies in the store (entries with `conflictOf` set).
pub fn conflict_count(entries: &Entries) -> usize {
    let (good, _) = entries.load_all();
    good.iter().filter(|e| e.conflict_of().is_some()).count()
}

/// Refuse sync while any conflict is unresolved (04 section 4.9).
pub fn check_no_conflicts(entries: &Entries) -> Result<(), Error> {
    let n = conflict_count(entries);
    if n == 0 {
        Ok(())
    } else {
        Err(Error::Conflicts(n))
    }
}

/// Split history-ordered versions (oldest first) into the current version
/// and its conflict copies, oldest first. The order is decided by the
/// caller from git history (see [`order_oldest_first`]); `rev` and
/// timestamps are never consulted. `None` for an empty input.
pub fn split_current<'e>(
    versions_oldest_first: &[&'e Entry],
) -> Option<(&'e Entry, Vec<&'e Entry>)> {
    let (current, copies) = versions_oldest_first.split_last()?;
    Some((current, copies.to_vec()))
}

/// Order versions oldest-first using git history positions. `history` is
/// newest-first, exactly as [`crate::git::Backend::history`] returns. A
/// version whose commit is absent from history is refused rather than
/// guessed (order must never come from `rev` or timestamps).
pub fn order_oldest_first<'e>(
    versions: &[(&str, &'e Entry)],
    history_newest_first: &[CommitInfo],
) -> Result<Vec<&'e Entry>, Error> {
    let mut pos: HashMap<&str, usize> = HashMap::new();
    let n = history_newest_first.len();
    for (i, c) in history_newest_first.iter().enumerate() {
        pos.insert(c.id.as_str(), n - i);
    }
    let mut ranked: Vec<(usize, &'e Entry)> = Vec::with_capacity(versions.len());
    for (commit, entry) in versions {
        match pos.get(commit) {
            Some(p) => ranked.push((*p, entry)),
            None => return Err(Error::Invalid("history")),
        }
    }
    ranked.sort_by_key(|(p, _)| *p);
    Ok(ranked.into_iter().map(|(_, e)| e).collect())
}

/// Read one version of `file` at `commit` for conflict ordering. The
/// device list is never merged this way (04 section 4.9): `devices.json`
/// and `devices.sig` are refused before any git access. Anything else is
/// read verbatim; decryption and ordering belong to the caller (T7.2).
pub fn read_history_bytes(
    backend: &dyn Backend,
    work_dir: &Path,
    file: &str,
    commit: &str,
) -> Result<Vec<u8>, Error> {
    if file == "devices.json" || file == "devices.sig" {
        return Err(Error::Invalid("deviceList"));
    }
    backend
        .file_at(work_dir, commit, file)
        .map_err(|_| Error::Invalid("history"))
}
/// "Use current" (04 section 4.9): keep `<id>.arg`, delete every conflict
/// copy with `conflictOf == id`. Returns the number of copies deleted.
pub fn resolve_current(entries: &Entries, id: &str) -> Result<usize, Error> {
    entries.get(id).map_err(Error::Entries)?;
    let (good, _) = entries.load_all();
    let mut deleted = 0;
    for entry in &good {
        if entry.conflict_of() == Some(id) {
            entries.delete(entry.id()).map_err(Error::Entries)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// "Use older" (04 section 4.9): the conflict copy `<copy_id>.arg` becomes
/// the current `<id>.arg` (same bytes, `conflictOf` cleared, re-signed);
/// the previous current and every other copy are deleted by this explicit
/// choice. A `copy_id` that is not a copy of `id` is refused and nothing
/// is deleted.
pub fn resolve_older(entries: &Entries, id: &str, copy_id: &str) -> Result<(), Error> {
    if copy_id == id {
        return Err(Error::Invalid("copy"));
    }
    let mut promoted = entries.get(copy_id).map_err(Error::Entries)?;
    if promoted.conflict_of() != Some(id) {
        return Err(Error::Invalid("copy"));
    }
    promoted.set_id(id);
    promoted.set_conflict_of(None);
    entries.put(&mut promoted).map_err(Error::Entries)?;
    entries.delete(copy_id).map_err(Error::Entries)?;
    let (good, _) = entries.load_all();
    for entry in &good {
        if entry.conflict_of() == Some(id) {
            entries.delete(entry.id()).map_err(Error::Entries)?;
        }
    }
    Ok(())
}
/// Write history-ordered versions (oldest first, see
/// [`order_oldest_first`]) to the workdir: the latest becomes `<id>.arg`,
/// each older version becomes a new `<copyid>.arg` file with `conflictOf`
/// set to `id`. One surviving version (edit-vs-delete, 04 section 4.9)
/// is written with no copies. Nothing is committed (T7.1 owns timing).
/// Returns the new copy ids, oldest first.
pub fn apply(
    entries: &Entries,
    id: &str,
    versions_oldest_first: &mut [Entry],
    rng: &mut impl rand::Rng,
) -> Result<Vec<String>, Error> {
    let Some((current, older)) = versions_oldest_first.split_last_mut() else {
        return Err(Error::Invalid("versions"));
    };
    current.set_id(id);
    current.set_conflict_of(None);
    entries.put(current).map_err(Error::Entries)?;
    let mut copies = Vec::with_capacity(older.len());
    for version in older.iter_mut() {
        version.set_conflict_of(Some(id));
        let copy_id = generate_id(rng);
        version.set_id(&copy_id);
        entries.put(version).map_err(Error::Entries)?;
        copies.push(copy_id);
    }
    Ok(copies)
}
