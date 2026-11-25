//! Commit timing (T7.1; spec 04 section 4.8).
//!
//! Entry writes sit in the working tree uncommitted. Just before a push or
//! a pull, [`commit_pending`] stages everything and commits once with the
//! message `update`. A clean tree commits nothing (`Ok(None)`). A process
//! killed after a write and before the commit leaves the files in the
//! working tree, so the next operation commits them.

use crate::git::{Author, Backend};
use std::path::Path;

/// Commit pending working-tree changes as `update`.
///
/// Returns the new commit id, or `None` when the tree was clean.
pub fn commit_pending(
    work_dir: &Path,
    backend: &impl Backend,
    author: &Author,
) -> Result<Option<String>, crate::git::Error> {
    match backend.commit(work_dir, author, "update") {
        Ok(oid) => Ok(Some(oid)),
        Err(crate::git::Error::EmptyCommit) => Ok(None),
        Err(e) => Err(e),
    }
}
