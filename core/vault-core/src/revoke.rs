//! Revoke a device (spec 04 section 4.5).
//!
//! A trusted device builds list version n+1 without the removed device,
//! signs it, decrypts every entry and encrypts it again with a fresh file
//! key to the remaining devices, re-signs each entry, sets its rotate
//! flag, commits once as `update`, and pushes. Sealed-key appends are not
//! enough, because the revoked device may have kept file keys.

use crate::device_key::Kdf;
use crate::device_list::{self, DeviceList};
use crate::encodings::b64u_decode;
use crate::git::{self, Author, Backend};
use crate::identity::parse_recipient;
use crate::net_retry::{self, Attempt};
use crate::secrets::MasterPassword;
use crate::signatures::SigningKey;
use std::fmt;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Revoke result: the new list version and its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub version: u64,
    pub hash: String,
}

/// Revoke failure. Static reasons only: never secrets or key text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    SelfRevoke,
    NotMember,
    Invalid(&'static str),
    VerificationFailed(&'static str),
    RemoteUnreachable { attempts: u32 },
    RemoteRejected,
    DeviceKey(crate::device_key::Error),
    Trust(crate::trust::Error),
    Git(&'static str),
    Io(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::SelfRevoke => write!(f, "cannot revoke this device"),
            Error::NotMember => write!(f, "device is not in the list"),
            Error::Invalid(r) => write!(f, "invalid revoke: {r}"),
            Error::VerificationFailed(r) => write!(f, "VerificationFailed({r})"),
            Error::RemoteUnreachable { attempts } => {
                write!(f, "remote unreachable after {attempts} attempts")
            }
            Error::RemoteRejected => write!(f, "remote rejected the request"),
            Error::DeviceKey(_) => write!(f, "device key failed"),
            Error::Trust(_) => write!(f, "trust pin failed"),
            Error::Git(r) => write!(f, "git failed: {r}"),
            Error::Io(r) => write!(f, "revoke io error: {r}"),
        }
    }
}
impl std::error::Error for Error {}

/// Remove `target_device_id` from the device list and re-encrypt every
/// entry to the remaining devices (spec 04 section 4.5).
///
/// - The new list is version n+1 with `prev` set to the hash of version n,
///   signed by this device.
/// - Every readable entry is decrypted, given a fresh file key for the
///   remaining recipients, re-signed by this device, and flagged `rotate`.
///   Files that cannot be read (damaged envelopes) are left byte-identical:
///   a damaged entry never blocks a revoke and is never deleted.
/// - One commit with the message `update`, then a push with retry
///   (T3.4 policy: rejection surfaces at once, unreachable retries).
#[allow(clippy::too_many_arguments)]
pub fn revoke(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
    backend: &impl Backend,
    author: &Author,
    target_device_id: &str,
    now: &str,
    on_backoff: &mut impl FnMut(u32),
) -> Result<Outcome, Error> {
    if now.is_empty() {
        return Err(Error::Invalid("updated"));
    }
    let own = own_keys(data_dir, password, kdf)?;
    if target_device_id == own.id {
        return Err(Error::SelfRevoke);
    }
    let store = crate::store::open(work_dir).map_err(|_| Error::Invalid("store"))?;
    let pin = crate::trust::load(data_dir)
        .map_err(Error::Trust)?
        .ok_or(Error::VerificationFailed("noPin"))?;
    if pin.store_id != store.store_id {
        return Err(Error::VerificationFailed("storeId"));
    }
    let list_bytes = std::fs::read_to_string(work_dir.join("devices.json"))
        .map_err(|_| Error::Io("read devices"))?;
    let sig_bytes =
        std::fs::read_to_string(work_dir.join("devices.sig")).map_err(|_| Error::Io("read sig"))?;
    let list = device_list::parse_device_list(&list_bytes)
        .map_err(|_| Error::VerificationFailed("schema"))?;
    if list.store_id != pin.store_id
        || list.version != pin.version
        || list
            .hash_hex()
            .map_err(|_| Error::VerificationFailed("hash"))?
            != pin.hash
    {
        return Err(Error::VerificationFailed("pin"));
    }
    let sig =
        device_list::parse_device_sig(&sig_bytes).map_err(|_| Error::VerificationFailed("sig"))?;
    {
        let signer = list
            .devices
            .iter()
            .find(|d| d.id == sig.signer)
            .ok_or(Error::VerificationFailed("signer"))?;
        let raw = b64u_decode(&signer.sign).map_err(|_| Error::VerificationFailed("sign"))?;
        let kb: [u8; 32] = raw
            .try_into()
            .map_err(|_| Error::VerificationFailed("sign"))?;
        let vk = crate::signatures::VerifyingKey::from_bytes(&kb)
            .map_err(|_| Error::VerificationFailed("sign"))?;
        list.verify(&sig, &vk)
            .map_err(|_| Error::VerificationFailed("badSignature"))?;
    }
    if !list.devices.iter().any(|d| d.id == own.id) {
        return Err(Error::VerificationFailed("signer"));
    }
    if !list.devices.iter().any(|d| d.id == target_device_id) {
        return Err(Error::NotMember);
    }

    let prev_hash = list
        .hash_hex()
        .map_err(|_| Error::VerificationFailed("hash"))?;
    let remaining: Vec<_> = list
        .devices
        .iter()
        .filter(|d| d.id != target_device_id)
        .cloned()
        .collect();
    let new_list = DeviceList {
        store_id: list.store_id.clone(),
        version: list.version + 1,
        prev: prev_hash,
        updated: now.to_owned(),
        devices: remaining,
    };
    let new_bytes = new_list
        .canonical_json()
        .map_err(|_| Error::Invalid("list"))?;
    let new_hash = new_list.hash_hex().map_err(|_| Error::Invalid("list"))?;
    let new_sig = new_list
        .sign(&own.id, &own.signing)
        .map_err(|_| Error::Invalid("sign"))?;
    let new_sig_bytes = new_sig
        .to_canonical_json()
        .map_err(|_| Error::Invalid("sig"))?;
    let recipients = recipient_keys(&new_list)?;

    let mut names: Vec<String> = Vec::new();
    for e in std::fs::read_dir(work_dir)
        .map_err(|_| Error::Io("read dir"))?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".arg") {
            names.push(name);
        }
    }
    names.sort();
    for name in &names {
        let path = work_dir.join(name);
        let bytes = std::fs::read(&path).map_err(|_| Error::Io("read entry"))?;
        let mut pt = match crate::envelope::decrypt(&bytes, &own.public, &own.secret) {
            Ok(p) => p,
            // Damaged or not openable: left byte-identical, never deleted.
            Err(_) => continue,
        };
        let mut entry = match crate::entry::Entry::decode(&pt) {
            Ok(e) => e,
            Err(_) => {
                pt.zeroize();
                continue;
            }
        };
        pt.zeroize();
        entry.set_rotate(true);
        if entry.sign(&own.id, &own.signing).is_err() {
            continue;
        }
        let padded = match entry.encode() {
            Ok(p) => p,
            Err(_) => continue,
        };
        // Fresh file key to the remaining devices only.
        let new_env = match crate::envelope::encrypt(&padded, &recipients) {
            Ok(e) => e,
            Err(_) => continue,
        };
        std::fs::write(&path, &new_env).map_err(|_| Error::Io("write entry"))?;
    }

    std::fs::write(work_dir.join("devices.json"), new_bytes.as_bytes())
        .map_err(|_| Error::Io("write devices"))?;
    std::fs::write(work_dir.join("devices.sig"), new_sig_bytes.as_bytes())
        .map_err(|_| Error::Io("write sig"))?;

    match backend.commit(work_dir, author, "update") {
        Ok(_) => {}
        Err(git::Error::EmptyCommit) => {}
        Err(_) => return Err(Error::Git("commit failed")),
    }
    push_with_retry(work_dir, backend, on_backoff)?;
    crate::trust::check_and_pin(data_dir, &new_list.store_id, new_list.version, &new_hash)
        .map_err(Error::Trust)?;
    Ok(Outcome {
        version: new_list.version,
        hash: new_hash,
    })
}

/// True when `data_dir` belongs to a device missing from the checkout's
/// `devices.json`: the device was revoked and must stop syncing (04 §4.8).
/// Returns `false` when the key or the list cannot be read.
pub fn is_revoked(
    work_dir: &Path,
    data_dir: &Path,
    password: &MasterPassword,
    kdf: &impl Kdf,
) -> bool {
    let own = match own_keys(data_dir, password, kdf) {
        Ok(o) => o,
        Err(_) => return false,
    };
    let list_bytes = match std::fs::read_to_string(work_dir.join("devices.json")) {
        Ok(b) => b,
        Err(_) => return false,
    };
    match device_list::parse_device_list(&list_bytes) {
        Ok(list) => !list.devices.iter().any(|d| d.id == own.id),
        Err(_) => false,
    }
}

fn push_with_retry(
    work_dir: &Path,
    backend: &impl Backend,
    on_backoff: &mut impl FnMut(u32),
) -> Result<(), Error> {
    net_retry::retry(
        || match backend.push(work_dir, "origin") {
            Ok(()) => Ok(()),
            Err(git::Error::Rejected) => Err(Attempt::Rejected),
            Err(_) => Err(Attempt::Unreachable),
        },
        on_backoff,
    )
    .map_err(|e| match e {
        net_retry::Error::RemoteUnreachable { attempts } => Error::RemoteUnreachable { attempts },
        net_retry::Error::RemoteRejected => Error::RemoteRejected,
    })
}

/// X25519 recipient keys of `list`, in device-list order.
fn recipient_keys(list: &DeviceList) -> Result<Vec<[u8; 32]>, Error> {
    let mut out = Vec::with_capacity(list.devices.len());
    for d in &list.devices {
        let r = parse_recipient(&d.enc).map_err(|_| Error::VerificationFailed("enc"))?;
        out.push(*r.bytes());
    }
    Ok(out)
}

struct OwnKeys {
    id: String,
    public: [u8; 32],
    secret: Zeroizing<[u8; 32]>,
    signing: SigningKey,
}

fn own_keys(data_dir: &Path, password: &MasterPassword, kdf: &impl Kdf) -> Result<OwnKeys, Error> {
    let key_bytes =
        std::fs::read(data_dir.join("device.key")).map_err(|_| Error::Io("read device.key"))?;
    let opened = crate::device_key::open(&key_bytes, password, kdf).map_err(Error::DeviceKey)?;
    let secret: [u8; 32] = opened
        .enc_secret
        .expose()
        .try_into()
        .map_err(|_| Error::DeviceKey(crate::device_key::Error::Corrupt("enc")))?;
    let seed: [u8; 32] = opened
        .sign_seed
        .expose()
        .try_into()
        .map_err(|_| Error::DeviceKey(crate::device_key::Error::Corrupt("seed")))?;
    Ok(OwnKeys {
        id: opened.device_id,
        public: opened.enc_public,
        secret: Zeroizing::new(secret),
        signing: SigningKey::from_seed(seed),
    })
}
