//! Entry CRUD over `<id>.arg` files (T6.1; spec 03 section 3.4).
//!
//! [`Entries`] borrows an unlocked [`Vault`](crate::vault::Vault), so every
//! write is signed by this device and encrypted to the newest verified
//! recipient set. Nothing here commits: T7.1 owns commit timing, so callers
//! (pull/push) commit after batching changes.

use crate::encodings::generate_id;
use crate::entry::Entry;
use crate::vault::Vault;
use std::fmt;

/// Entry-store failure. Static reasons only: never secrets or entry text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    Damaged(&'static str),
    TooLarge,
    UnknownSigner,
    VerificationFailed(&'static str),
    DeviceKey(crate::device_key::Error),
    Io(&'static str),
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => write!(f, "entry not found"),
            Error::Damaged(r) => write!(f, "damaged entry: {r}"),
            Error::TooLarge => write!(f, "entry exceeds 1 MiB"),
            Error::UnknownSigner => {
                write!(f, "security alert: entry signer is not a trusted device")
            }
            Error::VerificationFailed(r) => write!(f, "VerificationFailed({r}"),
            Error::DeviceKey(_) => write!(f, "device key failed"),
            Error::Io(r) => write!(f, "entry io error: {r}"),
            Error::Invalid(r) => write!(f, "invalid entry: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// Read counter for T6.3-02: counts `Entries::get` calls. Shipped as
/// production API (a harmless diagnostic, like a metric): tests prove
/// incremental refresh re-reads only changed files through this counter.
/// No behaviour switch.
static ENTRY_READ_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Number of `Entries::get` calls since the last reset.
pub fn test_read_count() -> usize {
    ENTRY_READ_COUNT.load(std::sync::atomic::Ordering::SeqCst)
}

/// Reset the T6.3-02 read counter.
pub fn test_reset_read_count() {
    ENTRY_READ_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
}

/// Entry store bound to an unlocked vault.
pub struct Entries<'a> {
    vault: &'a Vault<'a>,
}

/// One unreadable entry: file stem plus a static reason. Never a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedEntry {
    pub id: String,
    pub reason: &'static str,
}

impl<'a> Entries<'a> {
    pub(crate) fn new(vault: &'a Vault<'a>) -> Self {
        Self { vault }
    }

    /// Ids of all `<id>.arg` files in the checkout, sorted. Only names with
    /// a valid 26-character id are returned.
    pub fn ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(dir) = std::fs::read_dir(self.vault.work_dir()) else {
            return out;
        };
        for entry in dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".arg") {
                if crate::encodings::validate_id(stem).is_ok() {
                    out.push(stem.to_owned());
                }
            }
        }
        out.sort();
        out
    }

    /// Build the in-memory header index from every readable entry (T6.3).
    /// Unreadable entries are skipped here; T6.4 lists them as damaged.
    pub fn build_index(&self) -> crate::search::Index {
        let mut index = crate::search::Index::empty();
        for id in self.ids() {
            if let Ok(entry) = self.get(&id) {
                index.upsert(crate::search::EntryHeader::from_entry(&entry));
            }
        }
        index
    }

    /// Every entry that cannot be read (corrupt envelope, id mismatch, bad
    /// signature, oversize), plus any `<name>.arg` whose name is not a valid
    /// id. Entries whose signer is outside the verified list are a security
    /// alert (`UnknownSigner`), never damaged (03 section 3.4). Sorted by id.
    /// Never deletes anything.
    pub fn damaged(&self) -> Vec<DamagedEntry> {
        let (_, damaged) = self.load_all();
        damaged
    }

    /// Load the whole store without stopping at damaged entries (04 §4.8):
    /// readable entries plus the damaged list. Unknown-signer files are
    /// refused on `get` and appear in neither list. Sorted by id. Never
    /// deletes anything.
    pub fn load_all(&self) -> (Vec<Entry>, Vec<DamagedEntry>) {
        let mut good = Vec::new();
        let mut bad = Vec::new();
        let Ok(dir) = std::fs::read_dir(self.vault.work_dir()) else {
            return (good, bad);
        };
        let mut names: Vec<String> = Vec::new();
        for entry in dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".arg") {
                names.push(stem.to_owned());
            }
        }
        names.sort();
        for stem in names {
            if crate::encodings::validate_id(&stem).is_err() {
                bad.push(DamagedEntry {
                    id: stem,
                    reason: "name",
                });
                continue;
            }
            match self.get(&stem) {
                Ok(entry) => good.push(entry),
                Err(Error::Damaged(r)) => bad.push(DamagedEntry {
                    id: stem,
                    reason: r,
                }),
                Err(Error::VerificationFailed(r)) => bad.push(DamagedEntry {
                    id: stem,
                    reason: r,
                }),
                Err(Error::TooLarge) => bad.push(DamagedEntry {
                    id: stem,
                    reason: "tooLarge",
                }),
                Err(Error::UnknownSigner) | Err(Error::NotFound) | Err(_) => {}
            }
        }
        (good, bad)
    }

    /// Create an entry: assign a fresh random id, sign, encrypt to the
    /// verified recipients, and write `<id>.arg`. Returns the id.
    pub fn create(
        &self,
        entry: &mut Entry,
        rng: &mut impl rand::CryptoRng,
    ) -> Result<String, Error> {
        let id = generate_id(&mut *rng);
        entry.set_id(&id);
        self.store(entry)?;
        Ok(id)
    }

    /// Read and decrypt `id`, verifying its signature against the current
    /// verified list. The file name must equal the entry id (03 §3.4).
    pub fn get(&self, id: &str) -> Result<Entry, Error> {
        ENTRY_READ_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let bytes = std::fs::read(self.vault.work_dir().join(format!("{id}.arg")))
            .map_err(|_| Error::NotFound)?;
        self.open(&bytes, Some(id))
    }

    /// Update `id`: load it, apply `mutate`, bump `rev`, re-sign and
    /// re-encrypt with a fresh file key, and rewrite the file. OTP entries
    /// are refused (T6.7): change them with `mfa` flows, not `edit`.
    pub fn update(
        &self,
        id: &str,
        now: &str,
        mutate: impl FnOnce(&mut Entry),
    ) -> Result<Entry, Error> {
        let mut entry = self.get(id)?;
        if entry.as_otp().is_ok() {
            return Err(Error::Invalid("otp"));
        }
        mutate(&mut entry);
        entry.prepare_edit(now);
        self.store(&mut entry)?;
        Ok(entry)
    }

    /// Entry listing (T6.7; 06 section 6.5.3): credentials and secret notes
    /// only, never OTP. Sorted by name ascending, ignoring case.
    pub fn list(&self) -> Result<Vec<crate::search::EntryHeader>, Error> {
        let (good, _) = self.load_all();
        let mut out: Vec<crate::search::EntryHeader> = good
            .iter()
            .map(crate::search::EntryHeader::from_entry)
            .filter(|h| h.kind != crate::search::EntryKind::Otp)
            .collect();
        out.sort_by_key(|h| h.name.to_lowercase());
        Ok(out)
    }

    /// MFA listing (T6.7; 06 section 6.5.9): OTP entries only.
    /// Sorted by name ascending, ignoring case.
    pub fn list_mfa(&self) -> Result<Vec<crate::search::EntryHeader>, Error> {
        let (good, _) = self.load_all();
        let mut out: Vec<crate::search::EntryHeader> = good
            .iter()
            .map(crate::search::EntryHeader::from_entry)
            .filter(|h| h.kind == crate::search::EntryKind::Otp)
            .collect();
        out.sort_by_key(|h| h.name.to_lowercase());
        Ok(out)
    }

    /// Delete `id`. The file is removed; old ciphertext stays in git
    /// history. A later commit (T7.1) stages the removal.
    pub fn delete(&self, id: &str) -> Result<(), Error> {
        std::fs::remove_file(self.vault.work_dir().join(format!("{id}.arg")))
            .map_err(|_| Error::NotFound)?;
        Ok(())
    }

    /// Write `entry` under its current id: re-sign, re-encrypt with a fresh
    /// file key, rewrite the file. Unlike [`update`], the caller supplies
    /// the full entry (conflict resolution and pull restore paths, T6.8).
    /// Nothing is committed (T7.1 owns commit timing).
    pub fn put(&self, entry: &mut Entry) -> Result<(), Error> {
        if crate::encodings::validate_id(entry.id()).is_err() {
            return Err(Error::Invalid("id"));
        }
        self.store(entry)
    }

    /// Sign, encrypt and write `entry` under its current id.
    fn store(&self, entry: &mut Entry) -> Result<(), Error> {
        let signing = self.vault.signing_key().map_err(|e| match e {
            crate::vault::Error::DeviceKey(d) => Error::DeviceKey(d),
            _ => Error::Invalid("sign"),
        })?;
        entry
            .sign(self.vault.device_id(), &signing)
            .map_err(|_| Error::Invalid("sign"))?;
        let plaintext = entry.encode().map_err(|e| match e {
            crate::entry::Error::TooLarge => Error::TooLarge,
            _ => Error::Invalid("encode"),
        })?;
        let env = self
            .vault
            .list()
            .encrypt(&plaintext)
            .map_err(|_| Error::Invalid("encrypt"))?;
        let path = self.vault.work_dir().join(format!("{}.arg", entry.id()));
        crate::data_dir::write_file(&path, &env).map_err(|_| Error::Io("write entry"))?;
        Ok(())
    }

    /// Decrypt `bytes`, parse, check the file-name/id match, and verify the
    /// signature. A signer outside the verified list is a security alert,
    /// never a damaged entry (03 section 3.4).
    fn open(&self, bytes: &[u8], expected_id: Option<&str>) -> Result<Entry, Error> {
        let secret = self.vault.enc_secret_copy().map_err(|e| match e {
            crate::vault::Error::DeviceKey(d) => Error::DeviceKey(d),
            _ => Error::Invalid("key"),
        })?;
        let padded = crate::envelope::decrypt(bytes, &self.vault.keys().enc_public, &secret)
            .map_err(|e| match e {
                crate::envelope::Error::DecryptFailed => Error::Damaged("decrypt"),
                _ => Error::Damaged("envelope"),
            })?;
        // `secret` zeroises on drop at scope end.
        let entry = Entry::decode(&padded).map_err(|e| match e {
            crate::entry::Error::TooLarge => Error::TooLarge,
            _ => Error::Damaged("schema"),
        })?;
        if let Some(want) = expected_id {
            if entry.id() != want {
                return Err(Error::Damaged("id"));
            }
        }
        self.vault
            .list()
            .verify_entry(&entry)
            .map_err(|e| match e {
                crate::recipients::Error::UnknownSigner => Error::UnknownSigner,
                crate::recipients::Error::VerificationFailed(r) => Error::VerificationFailed(r),
                crate::recipients::Error::Encrypt(r) => Error::Invalid(r),
            })?;
        Ok(entry)
    }
}
