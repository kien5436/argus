use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::crypto::backend::{self, KEY_LEN, NONCE_LEN, SALT_LEN};
use crate::crypto::device_id::DeviceId;
use crate::crypto::kdf::Kdf;
use crate::crypto::secrets::{MasterPassword, PrivateKey};
use crate::utils::encodings;

pub const OPSLIMIT_PRIMARY: u64 = 3;
pub const OPSLIMIT_FALLBACK: u64 = 2;
pub const MEMLIMIT: usize = 256 * 1024 * 1024;
const MAGIC: [u8; 6] = *b"ARGUSK";
const VERSION: u8 = 0x01;
const HEADER_LEN: usize = 6 + 1 + SALT_LEN + 4 + 4 + NONCE_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKeyError {
    WrongPassword,
    Corrupt(&'static str),
    EmptyPassword,
    InvalidPassword,
    Kdf,
    Io(&'static str),
}

impl std::fmt::Display for DeviceKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceKeyError::WrongPassword => write!(f, "wrong password"),
            DeviceKeyError::Corrupt(reason) => write!(f, "damaged device key: {reason}"),
            DeviceKeyError::EmptyPassword => write!(f, "empty master password"),
            DeviceKeyError::InvalidPassword => write!(f, "invalid master password"),
            DeviceKeyError::Kdf => write!(f, "key derivation failed"),
            DeviceKeyError::Io(reason) => write!(f, "device key io error: {reason}"),
        }
    }
}

impl std::error::Error for DeviceKeyError {}

impl crate::ErrorKind for DeviceKeyError {
    fn kind(&self) -> &'static str {
        "device_key"
    }

    fn reason(&self) -> &'static str {
        match self {
            DeviceKeyError::WrongPassword => "wrong-password",
            DeviceKeyError::Corrupt(reason) => reason,
            DeviceKeyError::EmptyPassword => "empty-password",
            DeviceKeyError::InvalidPassword => "invalid-password",
            DeviceKeyError::Kdf => "kdf",
            DeviceKeyError::Io(reason) => reason,
        }
    }
}

#[derive(Debug)]
pub struct DeviceKeys {
    pub device_id: DeviceId,
    pub enc_public: [u8; KEY_LEN],
    pub sign_public: [u8; KEY_LEN],
    pub enc_secret: PrivateKey,
    pub sign_seed: PrivateKey,
}

#[derive(Debug)]
pub struct CreatedDevice {
    pub file_bytes: Vec<u8>,
    pub keys: DeviceKeys,
}

fn normalized(password: &MasterPassword) -> Result<Zeroizing<Vec<u8>>, DeviceKeyError> {
    let s = std::str::from_utf8(password.expose()).map_err(|_| DeviceKeyError::InvalidPassword)?;
    let n: String = s.nfc().collect();
    if n.is_empty() {
        return Err(DeviceKeyError::EmptyPassword);
    }
    Ok(Zeroizing::new(n.into_bytes()))
}

fn derive_with_fallback(
    kdf: &impl Kdf,
    password: &[u8],
    salt: &[u8],
    opslimit: &mut u64,
) -> Result<Zeroizing<[u8; KEY_LEN]>, DeviceKeyError> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if kdf
        .derive(&mut key[..], password, salt, OPSLIMIT_PRIMARY, MEMLIMIT)
        .is_ok()
    {
        *opslimit = OPSLIMIT_PRIMARY;
        return Ok(key);
    }
    kdf.derive(&mut key[..], password, salt, OPSLIMIT_FALLBACK, MEMLIMIT)
        .map(|_| {
            *opslimit = OPSLIMIT_FALLBACK;
            key
        })
        .map_err(|_| DeviceKeyError::Kdf)
}

fn seal_envelope(
    device_id: &DeviceId,
    enc_secret: &[u8],
    sign_seed: &[u8],
    password: &MasterPassword,
    rng: &mut impl rand::CryptoRng,
    kdf: &impl Kdf,
) -> Result<Vec<u8>, DeviceKeyError> {
    let pw = normalized(password)?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "deviceId": device_id.as_str(),
            "encSecret": encodings::b64u_encode(enc_secret),
            "signSeed": encodings::b64u_encode(sign_seed),
        }))
        .map_err(|_| DeviceKeyError::Corrupt("plaintext"))?,
    );
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);
    let mut opslimit = OPSLIMIT_PRIMARY;
    let key = derive_with_fallback(kdf, &pw, &salt, &mut opslimit)?;
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let mut payload = vec![0u8; plaintext.len() + 16];
    backend::seal(&mut payload, &plaintext, &nonce, &key).map_err(|_| DeviceKeyError::Kdf)?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&(opslimit as u32).to_be_bytes());
    out.extend_from_slice(&(MEMLIMIT as u32).to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn create(
    password: &MasterPassword,
    rng: &mut impl rand::CryptoRng,
    kdf: &impl Kdf,
) -> Result<CreatedDevice, DeviceKeyError> {
    normalized(password)?;
    let device_id =
        DeviceId::parse(&encodings::generate_id(rng)).map_err(|_| DeviceKeyError::Corrupt("id"))?;
    let mut enc_seed = Zeroizing::new([0u8; KEY_LEN]);
    rng.fill_bytes(&mut enc_seed[..]);
    let mut sign_seed = Zeroizing::new([0u8; KEY_LEN]);
    rng.fill_bytes(&mut sign_seed[..]);
    let enc = backend::enc_keypair(&enc_seed);
    let signed_public = backend::sign_public(&sign_seed);
    let keys = DeviceKeys {
        device_id,
        enc_public: enc.public,
        sign_public: signed_public,
        enc_secret: PrivateKey::new(enc.secret.to_vec()),
        sign_seed: PrivateKey::new(sign_seed.to_vec()),
    };
    let file_bytes = seal_envelope(
        &keys.device_id,
        keys.enc_secret.expose(),
        keys.sign_seed.expose(),
        password,
        rng,
        kdf,
    )?;
    Ok(CreatedDevice { file_bytes, keys })
}

pub fn open(
    bytes: &[u8],
    password: &MasterPassword,
    kdf: &impl Kdf,
) -> Result<DeviceKeys, DeviceKeyError> {
    if bytes.len() < HEADER_LEN + 16 {
        return Err(DeviceKeyError::Corrupt("truncated"));
    }
    if bytes[..6] != MAGIC {
        return Err(DeviceKeyError::Corrupt("magic"));
    }
    if bytes[6] != VERSION {
        return Err(DeviceKeyError::Corrupt("version"));
    }
    let salt = &bytes[7..7 + SALT_LEN];
    let opslimit = u32::from_be_bytes(bytes[23..27].try_into().unwrap()) as u64;
    let memlimit = u32::from_be_bytes(bytes[27..31].try_into().unwrap()) as usize;
    if memlimit != MEMLIMIT || (opslimit != OPSLIMIT_PRIMARY && opslimit != OPSLIMIT_FALLBACK) {
        return Err(DeviceKeyError::Corrupt("params"));
    }
    let nonce: [u8; NONCE_LEN] = bytes[31..HEADER_LEN].try_into().unwrap();
    let ciphertext = &bytes[HEADER_LEN..];
    let pw = normalized(password)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    kdf.derive(&mut key[..], &pw, salt, opslimit, memlimit)
        .map_err(|_| DeviceKeyError::Kdf)?;
    let mut plaintext = Zeroizing::new(vec![0u8; ciphertext.len() - 16]);
    backend::unseal(&mut plaintext[..], ciphertext, &nonce, &key)
        .map_err(|_| DeviceKeyError::WrongPassword)?;
    let v: serde_json::Value =
        serde_json::from_slice(&plaintext[..]).map_err(|_| DeviceKeyError::WrongPassword)?;
    let obj = v.as_object().ok_or(DeviceKeyError::WrongPassword)?;
    if obj.len() != 4 || obj.get("v") != Some(&serde_json::Value::from(1)) {
        return Err(DeviceKeyError::WrongPassword);
    }
    let device_id = DeviceId::parse(
        obj.get("deviceId")
            .and_then(|x| x.as_str())
            .ok_or(DeviceKeyError::WrongPassword)?,
    )
    .map_err(|_| DeviceKeyError::WrongPassword)?;
    let enc_secret_bytes: [u8; KEY_LEN] = encodings::b64u_decode(
        obj.get("encSecret")
            .and_then(|x| x.as_str())
            .ok_or(DeviceKeyError::WrongPassword)?,
    )
    .map_err(|_| DeviceKeyError::WrongPassword)?
    .as_slice()
    .try_into()
    .map_err(|_| DeviceKeyError::WrongPassword)?;
    let sign_seed_bytes: [u8; KEY_LEN] = encodings::b64u_decode(
        obj.get("signSeed")
            .and_then(|x| x.as_str())
            .ok_or(DeviceKeyError::WrongPassword)?,
    )
    .map_err(|_| DeviceKeyError::WrongPassword)?
    .as_slice()
    .try_into()
    .map_err(|_| DeviceKeyError::WrongPassword)?;
    Ok(DeviceKeys {
        device_id,
        enc_public: backend::enc_public(&enc_secret_bytes),
        sign_public: backend::sign_public(&sign_seed_bytes),
        enc_secret: PrivateKey::new(enc_secret_bytes.to_vec()),
        sign_seed: PrivateKey::new(sign_seed_bytes.to_vec()),
    })
}

pub fn change_password(
    bytes: &[u8],
    old_password: &MasterPassword,
    new_password: &MasterPassword,
    rng: &mut impl rand::CryptoRng,
    kdf: &impl Kdf,
) -> Result<Vec<u8>, DeviceKeyError> {
    let opened = open(bytes, old_password, kdf)?;
    seal_envelope(
        &opened.device_id,
        opened.enc_secret.expose(),
        opened.sign_seed.expose(),
        new_password,
        rng,
        kdf,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    struct TestKdf;

    impl Kdf for TestKdf {
        fn derive(
            &self,
            out: &mut [u8],
            password: &[u8],
            salt: &[u8],
            opslimit: u64,
            memlimit: usize,
        ) -> Result<(), crate::crypto::kdf::KdfError> {
            backend::derive_key(out, password, salt, opslimit, memlimit)
                .map_err(|_| crate::crypto::kdf::KdfError::Failed)
        }
    }

    fn envelopes(password: &str, seed: u64) -> Vec<u8> {
        let pw = MasterPassword::new(password.as_bytes().to_vec());
        create(&pw, &mut rand::rngs::StdRng::seed_from_u64(seed), &TestKdf)
            .unwrap()
            .file_bytes
    }

    #[test]
    fn plaintext_has_exactly_the_documented_fields() {
        let bytes = envelopes("password", 1);
        let salt = &bytes[7..7 + SALT_LEN];
        let mut key = [0u8; KEY_LEN];
        TestKdf
            .derive(&mut key, b"password", salt, OPSLIMIT_PRIMARY, MEMLIMIT)
            .unwrap();
        let nonce: [u8; NONCE_LEN] = bytes[31..HEADER_LEN].try_into().unwrap();
        let ct = &bytes[HEADER_LEN..];
        let mut plain = vec![0u8; ct.len() - 16];
        backend::unseal(&mut plain, ct, &nonce, &key).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        let keys: std::collections::BTreeSet<&str> =
            v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["deviceId", "encSecret", "signSeed", "v"].into());
    }

    #[test]
    fn extra_plaintext_fields_are_rejected() {
        let bytes = envelopes("password", 2);
        let salt = &bytes[7..7 + SALT_LEN];
        let mut key = [0u8; KEY_LEN];
        TestKdf
            .derive(&mut key, b"password", salt, OPSLIMIT_PRIMARY, MEMLIMIT)
            .unwrap();
        let nonce: [u8; NONCE_LEN] = bytes[31..HEADER_LEN].try_into().unwrap();
        let ct = &bytes[HEADER_LEN..];
        let mut plain = vec![0u8; ct.len() - 16];
        backend::unseal(&mut plain, ct, &nonce, &key).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), serde_json::Value::from("nope"));
        let forged = serde_json::to_vec(&v).unwrap();
        let mut payload = vec![0u8; forged.len() + 16];
        backend::seal(&mut payload, &forged, &nonce, &key).unwrap();
        let mut bad = bytes[..HEADER_LEN].to_vec();
        bad.extend_from_slice(&payload);
        let pw = MasterPassword::new(b"password".to_vec());
        assert_eq!(
            open(&bad, &pw, &TestKdf).unwrap_err(),
            DeviceKeyError::WrongPassword
        );
    }
}
