//! In-memory header-only search index (T6.2; spec 03 section 3.4, 06 section 6.3).
//!
//! Headers hold name fields only: URL host and username (credential), name
//! (note), label and issuer (OTP). Passwords and note content never enter the
//! index. Matching is case-insensitive; URL matching compares host names
//! only (lowercased, scheme/`www.`/path dropped).

use crate::entry::Entry;

/// Entry kind, for later listing separation (T6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Credential,
    Note,
    Otp,
    Unsupported,
}

/// Searchable header for one entry. Holds no secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryHeader {
    pub id: String,
    pub kind: EntryKind,
    /// Display name: `host (username)`, note name, or OTP label.
    pub name: String,
    /// Lowercased searchable fields.
    pub fields: Vec<String>,
}

impl EntryHeader {
    /// Build a header from an entry using its public typed accessors, so
    /// secret fields (password, note content) are unreachable by construction.
    pub fn from_entry(entry: &Entry) -> Self {
        if let Ok((url, username, _, _)) = entry.as_credential() {
            let host = normalize_host(url);
            return Self {
                id: entry.id().to_owned(),
                kind: EntryKind::Credential,
                name: format!("{host} ({username})"),
                fields: vec![host, username.to_lowercase()],
            };
        }
        if let Ok((name, _)) = entry.as_note() {
            return Self {
                id: entry.id().to_owned(),
                kind: EntryKind::Note,
                name: name.to_owned(),
                fields: vec![name.to_lowercase()],
            };
        }
        if let Ok(otp) = entry.as_otp() {
            return Self {
                id: entry.id().to_owned(),
                kind: EntryKind::Otp,
                name: otp.label.clone(),
                fields: vec![otp.label.to_lowercase(), otp.issuer.to_lowercase()],
            };
        }
        Self {
            id: entry.id().to_owned(),
            kind: EntryKind::Unsupported,
            name: entry.id().to_owned(),
            fields: Vec::new(),
        }
    }
}

/// In-memory header index (T6.3). Holds no secrets: headers carry only
/// names (host/username, note name, OTP label/issuer). The index lives only
/// in memory; it is built on unlock, refreshed for changed files after a
/// pull, and dropped on lock. It is never written to disk.
#[derive(Debug, Clone, Default)]
pub struct Index {
    headers: Vec<EntryHeader>,
}

impl Index {
    /// Empty index (e.g. a fresh session before unlock builds it).
    pub fn empty() -> Self {
        Self {
            headers: Vec::new(),
        }
    }

    /// Number of indexed entries.
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    /// True when no entry is indexed.
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Borrow the indexed headers (for [`search`]).
    pub fn headers(&self) -> &[EntryHeader] {
        &self.headers
    }

    /// Find one indexed header by entry id.
    pub fn find(&self, id: &str) -> Option<&EntryHeader> {
        self.headers.iter().find(|h| h.id == id)
    }

    /// Insert or replace the header for its id.
    pub fn upsert(&mut self, header: EntryHeader) {
        if let Some(slot) = self.headers.iter_mut().find(|h| h.id == header.id) {
            *slot = header;
        } else {
            self.headers.push(header);
        }
    }

    /// Drop the header for `id`. No-op when absent.
    pub fn remove(&mut self, id: &str) {
        self.headers.retain(|h| h.id != id);
    }

    /// Apply a pull's file changes: re-read only `changed` ids and drop
    /// `removed` ids. Unreadable entries (damaged; T6.4) are skipped, never
    /// deleted, and never stop the refresh.
    pub fn refresh(
        &mut self,
        entries: &crate::entries::Entries<'_>,
        changed: &[String],
        removed: &[String],
    ) {
        for id in changed {
            match entries.get(id) {
                Ok(entry) => self.upsert(EntryHeader::from_entry(&entry)),
                Err(crate::entries::Error::NotFound) => self.remove(id),
                Err(_) => {}
            }
        }
        for id in removed {
            self.remove(id);
        }
    }
}
/// Case-insensitive subsequence match: every character of `query` appears in
/// `field` in order, not necessarily contiguously.
pub fn is_subsequence(query: &str, field: &str) -> bool {
    let query = query.to_lowercase();
    let mut chars = field.chars();
    query
        .chars()
        .all(|q| chars.any(|c| c.to_ascii_lowercase() == q))
}

/// Outcome of a keyword search (06 section 6.3): a single match is
/// auto-selected, several matches are returned as a sorted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchResult {
    Selected(EntryHeader),
    Candidates(Vec<EntryHeader>),
    NoMatch,
}

/// Words a note cannot be named, so `argus <name>` never runs a command
/// (06 section 6.3). Matched case-insensitively.
pub fn is_reserved_name(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "add"
            | "ls"
            | "rm"
            | "edit"
            | "push"
            | "pull"
            | "mfa"
            | "device"
            | "lock"
            | "passwd"
            | "config"
            | "promote"
    )
}

/// Search headers for `keyword`. An exact whole-field match is preferred over
/// fuzzy matches; within each group results are sorted by name ascending,
/// case-insensitive (06 sections 6.3, 6.5.3).
pub fn search(headers: &[EntryHeader], keyword: &str) -> SearchResult {
    if keyword.is_empty() {
        let mut all: Vec<EntryHeader> = headers.to_vec();
        all.sort_by_key(|h| h.name.to_lowercase());
        return match all.len() {
            0 => SearchResult::NoMatch,
            _ => SearchResult::Candidates(all),
        };
    }
    let query = keyword.to_lowercase();
    let mut exact: Vec<&EntryHeader> = Vec::new();
    let mut fuzzy: Vec<&EntryHeader> = Vec::new();
    for h in headers {
        let mut is_exact = false;
        let mut is_fuzzy = false;
        for f in &h.fields {
            if *f == query {
                is_exact = true;
                break;
            }
            if subsequence_pos(&query, f).is_some() {
                is_fuzzy = true;
            }
        }
        if is_exact {
            exact.push(h);
        } else if is_fuzzy {
            fuzzy.push(h);
        }
    }
    let name_key = |h: &&EntryHeader| h.name.to_lowercase();
    exact.sort_by_key(name_key);
    fuzzy.sort_by_key(name_key);
    let mut ranked: Vec<EntryHeader> = exact
        .into_iter()
        .chain(fuzzy)
        .map(|h| (*h).clone())
        .collect();
    match ranked.len() {
        0 => SearchResult::NoMatch,
        1 => SearchResult::Selected(ranked.pop().unwrap()),
        _ => SearchResult::Candidates(ranked),
    }
}

/// Byte position of the first query character matched in order, if `query` is
/// a subsequence of `field`. Both must already be lowercased.
fn subsequence_pos(query: &str, field: &str) -> Option<usize> {
    let mut qi = query.chars();
    let mut want = qi.next()?;
    for (i, c) in field.char_indices() {
        if c == want {
            match qi.next() {
                None => return Some(i),
                Some(n) => want = n,
            }
        }
    }
    None
}

/// Lowercase the URL host, dropping scheme, `www.` and path (06 section 6.3).
pub fn normalize_host(url: &str) -> String {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let host = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host = host.split(['?', '#']).next().unwrap_or(host);
    let lower = host.to_lowercase();
    lower.strip_prefix("www.").unwrap_or(&lower).to_owned()
}
