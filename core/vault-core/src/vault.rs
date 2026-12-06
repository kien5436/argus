//! Unlocked vault: identity plus newest verified device list (T6.1).
//!
//! A [`Vault`] can only be built by verifying the checkout's `devices.json`
//! history against the trust pin, so entries created through it are always
//! encrypted to a verified recipient set (spec 02 invariants, 03 section
//! 3.5 rule 7). [`Vault::open_with_backend`] verifies the full history
//! through the git backend; [`Vault::open`] and [`Vault::from_keys`] are
//! retained for v1 callers and verify only the checkout's single file.

use crate::device_key::{DeviceKeys, Kdf};
use crate::device_list::ChainEntry;
use crate::recipients::VerifiedList;
use crate::secrets::MasterPassword;
use crate::signatures::SigningKey;
use std::fmt;
use std::path::Path;

/// Vault failure. Static reasons only: never secrets or key text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    VerificationFailed(&'static str),
    DeviceKey(crate::device_key::Error),
    Trust(crate::trust::Error),
    Git(&'static str),
    Io(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(r) => write!(f, "invalid vault: {r}"),
            Error::VerificationFailed(r) => write!(f, "VerificationFailed({r}"),
            Error::DeviceKey(_) => write!(f, "device key failed"),
            Error::Trust(_) => write!(f, "trust pin failed"),
            Error::Git(r) => write!(f, "git failed: {r}"),
            Error::Io(r) => write!(f, "vault io error: {r}"),
        }
    }
}

impl std::error::Error for Error {}
impl From<crate::device_key::Error> for Error {
    fn from(e: crate::device_key::Error) -> Self {
        Error::DeviceKey(e)
    }
}

impl From<crate::trust::Error> for Error {
    fn from(e: crate::trust::Error) -> Self {
        Error::Trust(e)
    }
}

/// This device's unlocked identity plus the newest verified device list.
pub struct Vault<'a> {
    work_dir: &'a Path,
    data_dir: &'a Path,
    keys: DeviceKeys,
    list: VerifiedList,
}

impl fmt::Debug for Vault<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("device_id", &self.keys.device_id)
            .field("version", &self.list.version())
            .finish_non_exhaustive()
    }
}

impl<'a> Vault<'a> {
    /// Open `device.key` with `password` and verify the checkout's device
    /// list against the trust pin. `kdf` is a genuine dependency:
    /// production passes `RealKdf`, tests pass `FastKdf`.
    ///
    /// Verifies the full `devices.json` history through `backend`, so
    /// stores at list version 2 and above open. New code should prefer
    /// [`Vault::open_with_backend`]; this wrapper exists for callers that
    /// do not have a backend handle yet.
    pub fn open_with_backend(
        work_dir: &'a Path,
        data_dir: &'a Path,
        password: &MasterPassword,
        kdf: &impl Kdf,
        backend: &dyn crate::git::Backend,
    ) -> Result<Self, Error> {
        let raw =
            std::fs::read(data_dir.join("device.key")).map_err(|_| Error::Io("read device.key"))?;
        let keys = crate::device_key::open(&raw, password, kdf)?;
        Self::from_keys_with_backend(work_dir, data_dir, keys, backend)
    }

    /// Build from already-unlocked keys (the session/agent path): the list
    /// is still verified, never trusted blindly.
    ///
    /// Verifies the full history through `backend`. New code should prefer
    /// this over [`Vault::from_keys`].
    pub fn from_keys_with_backend(
        work_dir: &'a Path,
        data_dir: &'a Path,
        keys: DeviceKeys,
        backend: &dyn crate::git::Backend,
    ) -> Result<Self, Error> {
        let store = crate::store::open(work_dir).map_err(|_| Error::Invalid("store"))?;
        let pin = crate::trust::load(data_dir)?.ok_or(Error::VerificationFailed("noPin"))?;
        if pin.store_id != store.store_id {
            return Err(Error::VerificationFailed("storeId"));
        }
        let history = backend
            .history(work_dir)
            .map_err(|_| Error::Git("history failed"))?;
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
            return Err(Error::Io("read devices"));
        }
        pairs.reverse();
        let mut chain = Vec::with_capacity(pairs.len());
        for (list, sig) in &pairs {
            let list_bytes =
                String::from_utf8(list.clone()).map_err(|_| Error::VerificationFailed("schema"))?;
            let sig_bytes =
                String::from_utf8(sig.clone()).map_err(|_| Error::VerificationFailed("sig"))?;
            chain.push(ChainEntry {
                list_bytes,
                sig_bytes,
            });
        }
        let list = VerifiedList::verify(&chain, &pin.store_id, false).map_err(|e| match e {
            crate::recipients::Error::VerificationFailed(r) => Error::VerificationFailed(r),
            crate::recipients::Error::Encrypt(r) => Error::Invalid(r),
            crate::recipients::Error::UnknownSigner => Error::VerificationFailed("signer"),
        })?;
        if !list
            .device_list()
            .devices
            .iter()
            .any(|d| d.id == keys.device_id)
        {
            return Err(Error::VerificationFailed("signer"));
        }
        Ok(Self {
            work_dir,
            data_dir,
            keys,
            list,
        })
    }

    /// Open `device.key` with `password` and verify the checkout's device
    /// list against the trust pin. `kdf` is a genuine dependency:
    /// production passes `RealKdf`, tests pass `FastKdf`.
    ///
    /// Deprecated: verifies only a single-file chain and cannot open
    /// stores past device-list version 1; prefer `open_with_backend`.
    pub fn open(
        work_dir: &'a Path,
        data_dir: &'a Path,
        password: &MasterPassword,
        kdf: &impl Kdf,
    ) -> Result<Self, Error> {
        let raw =
            std::fs::read(data_dir.join("device.key")).map_err(|_| Error::Io("read device.key"))?;
        let keys = crate::device_key::open(&raw, password, kdf)?;
        Self::from_keys(work_dir, data_dir, keys)
    }

    /// Build from already-unlocked keys (the session/agent path): the list
    /// is still verified, never trusted blindly.
    ///
    /// Deprecated: verifies only a single-file chain and cannot open
    /// stores past device-list version 1; prefer `from_keys_with_backend`.
    pub fn from_keys(
        work_dir: &'a Path,
        data_dir: &'a Path,
        keys: DeviceKeys,
    ) -> Result<Self, Error> {
        let store = crate::store::open(work_dir).map_err(|_| Error::Invalid("store"))?;
        let pin = crate::trust::load(data_dir)?.ok_or(Error::VerificationFailed("noPin"))?;
        if pin.store_id != store.store_id {
            return Err(Error::VerificationFailed("storeId"));
        }
        let list_bytes = std::fs::read_to_string(work_dir.join("devices.json"))
            .map_err(|_| Error::Io("read devices"))?;
        let sig_bytes = std::fs::read_to_string(work_dir.join("devices.sig"))
            .map_err(|_| Error::Io("read sig"))?;
        let chain = [ChainEntry {
            list_bytes,
            sig_bytes,
        }];
        let list = VerifiedList::verify(&chain, &pin.store_id, false).map_err(|e| match e {
            crate::recipients::Error::VerificationFailed(r) => Error::VerificationFailed(r),
            crate::recipients::Error::Encrypt(r) => Error::Invalid(r),
            crate::recipients::Error::UnknownSigner => Error::VerificationFailed("signer"),
        })?;
        if !list
            .device_list()
            .devices
            .iter()
            .any(|d| d.id == keys.device_id)
        {
            return Err(Error::VerificationFailed("signer"));
        }
        Ok(Self {
            work_dir,
            data_dir,
            keys,
            list,
        })
    }

    /// This device's id.
    pub fn device_id(&self) -> &str {
        &self.keys.device_id
    }

    /// The pinned store id (equals the checkout's `store.json` id).
    pub fn store_id(&self) -> &str {
        &self.list.device_list().store_id
    }

    /// The newest verified device list.
    pub fn list(&self) -> &VerifiedList {
        &self.list
    }

    /// The unlocked keys.
    pub fn keys(&self) -> &DeviceKeys {
        &self.keys
    }

    /// Checkout root (store files live here directly, 03 section 3.3).
    pub fn work_dir(&self) -> &'a Path {
        self.work_dir
    }

    /// This device's data folder.
    pub fn data_dir(&self) -> &'a Path {
        self.data_dir
    }

    /// This device's Ed25519 signing key, derived from the stored seed.
    pub fn signing_key(&self) -> Result<SigningKey, Error> {
        let seed: [u8; 32] = self
            .keys
            .sign_seed
            .expose()
            .try_into()
            .map_err(|_| Error::DeviceKey(crate::device_key::Error::Corrupt("seed")))?;
        Ok(SigningKey::from_seed(seed))
    }

    /// This device's X25519 secret, copied out for one envelope operation.
    /// Zeroised on drop; never keep it in a long-lived structure.
    pub fn enc_secret_copy(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        let arr: [u8; 32] = self
            .keys
            .enc_secret
            .expose()
            .try_into()
            .map_err(|_| Error::DeviceKey(crate::device_key::Error::Corrupt("enc")))?;
        Ok(zeroize::Zeroizing::new(arr))
    }

    /// Entry store bound to this vault (T6.1).
    pub fn entries(&self) -> crate::entries::Entries<'_> {
        crate::entries::Entries::new(self)
    }

    /// Build the in-memory header index from every entry (T6.3: unlock
    /// builds the index). Holds no secrets and is never written to disk.
    pub fn build_index(&self) -> crate::search::Index {
        self.entries().build_index()
    }
}
