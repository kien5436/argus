//! Password generator (T6.5; 06 section 6.5.2, 01 generator).
//!
//! Generates passwords from selected character sets and a length (default
//! 20) using rejection sampling over the injected RNG, so every character
//! is uniform even when the alphabet size is not a power of two.
//! Production passes the OS RNG (`rand::rng()`); tests pass a seeded RNG.
//! Output is [`SecretBytes`](crate::secrets::SecretBytes). Strength is
//! informational only: generation never refuses or scores a password, and
//! nothing here gates saving.

use crate::secrets::SecretBytes;
use std::fmt;

/// Default password length (06 section 6.5.2).
pub const DEFAULT_LENGTH: usize = 20;

/// Maximum password length.
pub const MAX_LENGTH: i64 = 256;

/// Symbol set (ASCII punctuation, no space: padding is trailing spaces).
pub const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>/?~|";

const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";

/// Generation failure. Static reasons only, never password text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidInput(r) => write!(f, "invalid generator input: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// Which character sets to draw from. All on by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Charset {
    pub letters: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Charset {
    /// All sets on.
    pub fn all() -> Self {
        Self {
            letters: true,
            digits: true,
            symbols: true,
        }
    }

    /// Letters only.
    pub fn letters() -> Self {
        Self {
            letters: true,
            digits: false,
            symbols: false,
        }
    }

    /// Digits only.
    pub fn digits() -> Self {
        Self {
            letters: false,
            digits: true,
            symbols: false,
        }
    }

    /// No set selected: refused by [`generate`].
    pub fn none() -> Self {
        Self {
            letters: false,
            digits: false,
            symbols: false,
        }
    }

    /// The alphabet bytes for the selected sets, in fixed order.
    pub fn chars(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.letters {
            out.extend_from_slice(LETTERS);
        }
        if self.digits {
            out.extend_from_slice(DIGITS);
        }
        if self.symbols {
            out.extend_from_slice(SYMBOLS);
        }
        out
    }
}

/// Generate a password of `length` characters (1 to 256) from `charset`,
/// using rejection sampling: draw a byte, retry while it falls in the
/// partial range, so the index (`byte % alphabet_len`) is uniform.
pub fn generate(
    length: i64,
    charset: Charset,
    rng: &mut impl rand::CryptoRng,
) -> Result<SecretBytes, Error> {
    if !(1..=MAX_LENGTH).contains(&length) {
        return Err(Error::InvalidInput("length"));
    }
    let alphabet = charset.chars();
    if alphabet.is_empty() {
        return Err(Error::InvalidInput("charset"));
    }
    let n = alphabet.len();
    debug_assert!(n < 256, "alphabet must fit in one byte");
    if n >= 256 {
        return Err(Error::InvalidInput("charset"));
    }
    let limit = 256u16 - (256u16 % n as u16);
    let mut out = Vec::with_capacity(length as usize);
    let mut byte = [0u8; 1];
    for _ in 0..length {
        loop {
            rng.fill_bytes(&mut byte);
            if (byte[0] as u16) < limit {
                out.push(alphabet[byte[0] as usize % n]);
                break;
            }
        }
    }
    Ok(SecretBytes::new(out))
}
