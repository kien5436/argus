//! Sole dryoc boundary for `vault-core` (docs/02-security-model.md §Known risks).
//!
//! Every libsodium-compatible primitive the core needs enters through these
//! wrappers. Callers never import dryoc directly, so the backend can be
//! swapped without touching them. Signatures use plain byte slices and
//! arrays; no dryoc type crosses this boundary.

use dryoc::classic::crypto_box::{crypto_box_seed_keypair, PublicKey, SecretKey};
use dryoc::classic::crypto_pwhash::{crypto_pwhash, PasswordHashAlgorithm};
use dryoc::classic::crypto_secretbox::{crypto_secretbox_easy, crypto_secretbox_open_easy};
use dryoc::classic::crypto_sign::crypto_sign_seed_keypair;
use dryoc::keypair::KeyPair;
use dryoc::types::{ByteArray, MutByteArray, NewByteArray};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackendError {
    Derive,
    Seal,
    Unseal,
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::Derive => write!(f, "key derivation failed"),
            BackendError::Seal => write!(f, "encryption failed"),
            BackendError::Unseal => write!(f, "decryption failed"),
        }
    }
}

impl std::error::Error for BackendError {}

/// Lengths of the primitive parameters. The store format (docs/03 section
/// 3.6) pins these on disk, so they are the backend's contract.
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const SALT_LEN: usize = 16;

pub(crate) fn derive_key(
    out: &mut [u8],
    password: &[u8],
    salt: &[u8],
    opslimit: u64,
    memlimit: usize,
) -> Result<(), BackendError> {
    crypto_pwhash(
        out,
        password,
        salt,
        opslimit,
        memlimit,
        PasswordHashAlgorithm::Argon2id13,
    )
    .map_err(|_| BackendError::Derive)
}

pub(crate) fn seal(
    ciphertext: &mut [u8],
    message: &[u8],
    nonce: &[u8; NONCE_LEN],
    key: &[u8; KEY_LEN],
) -> Result<(), BackendError> {
    crypto_secretbox_easy(ciphertext, message, nonce, key).map_err(|_| BackendError::Seal)
}

pub(crate) fn unseal(
    message: &mut [u8],
    ciphertext: &[u8],
    nonce: &[u8; NONCE_LEN],
    key: &[u8; KEY_LEN],
) -> Result<(), BackendError> {
    crypto_secretbox_open_easy(message, ciphertext, nonce, key).map_err(|_| BackendError::Unseal)
}

pub(crate) struct EncKeypair {
    pub public: [u8; KEY_LEN],
    pub secret: Zeroizing<[u8; KEY_LEN]>,
}

pub(crate) fn enc_public(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut sk = SecretKey::new_byte_array();
    sk.as_mut_array().copy_from_slice(secret);
    let kp = KeyPair::<PublicKey, SecretKey>::from_secret_key(sk);
    *kp.public_key.as_array()
}

pub(crate) fn enc_keypair(seed: &[u8; KEY_LEN]) -> EncKeypair {
    let (public, secret) = crypto_box_seed_keypair(seed);
    EncKeypair {
        public,
        secret: Zeroizing::new(secret),
    }
}

pub(crate) fn sign_public(seed: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    crypto_sign_seed_keypair(seed).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_are_deterministic_for_same_inputs() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let salt = [7u8; SALT_LEN];
        derive_key(&mut a, b"password", &salt, 2, 8 * 1024).unwrap();
        derive_key(&mut b, b"password", &salt, 2, 8 * 1024).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn seal_open_round_trips() {
        let key = [1u8; KEY_LEN];
        let nonce = [2u8; NONCE_LEN];
        let message = b"device key plaintext";
        let mut ciphertext = vec![0u8; message.len() + 16];
        seal(&mut ciphertext, message, &nonce, &key).unwrap();
        assert_ne!(&ciphertext[16..], message);
        let mut plain = vec![0u8; message.len()];
        unseal(&mut plain, &ciphertext, &nonce, &key).unwrap();
        assert_eq!(&plain, message);
    }

    #[test]
    fn seal_rejects_mis_sized_buffer() {
        let key = [1u8; KEY_LEN];
        let nonce = [2u8; NONCE_LEN];
        let mut short = vec![0u8; 4];
        assert_eq!(
            seal(&mut short, b"device key plaintext", &nonce, &key).unwrap_err(),
            BackendError::Seal
        );
    }

    #[test]
    fn unseal_rejects_truncated_ciphertext() {
        let key = [1u8; KEY_LEN];
        let nonce = [2u8; NONCE_LEN];
        let mut plain = vec![0u8; 4];
        assert_eq!(
            unseal(&mut plain, &[0u8; 4], &nonce, &key).unwrap_err(),
            BackendError::Unseal
        );
    }
    #[test]
    fn unseal_rejects_tampered_ciphertext() {
        let key = [1u8; KEY_LEN];
        let nonce = [2u8; NONCE_LEN];
        let message = b"device key plaintext";
        let mut ciphertext = vec![0u8; message.len() + 16];
        seal(&mut ciphertext, message, &nonce, &key).unwrap();
        ciphertext[20] ^= 0x01;
        let mut plain = vec![0u8; message.len()];
        assert_eq!(
            unseal(&mut plain, &ciphertext, &nonce, &key).unwrap_err(),
            BackendError::Unseal
        );
    }

    #[test]
    fn seed_keypairs_are_deterministic_and_nontrivial() {
        let seed = [9u8; KEY_LEN];
        let enc = enc_keypair(&seed);
        let signed_public = sign_public(&seed);
        assert_eq!(enc_keypair(&seed).public, enc.public);
        assert_eq!(sign_public(&seed), signed_public);
        assert_ne!(enc.public, [0u8; KEY_LEN]);
        assert!(enc.secret.iter().any(|b| *b != 0));
        assert_ne!(signed_public, [0u8; KEY_LEN]);
        assert_ne!(enc.public, signed_public);
    }
}
