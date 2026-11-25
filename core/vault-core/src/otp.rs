//! OTP parsing and codes (T6.6; 03 section 3.4, 06 section 6.5.9).
//!
//! Parses `otpauth://` URLs for TOTP and HOTP, computes codes per RFC 4226
//! (HOTP) and RFC 6238 (TOTP), and advances the HOTP counter. Time is always
//! injected (`unix_time`); nothing here reads the clock. Secrets travel as
//! [`OtpSecret`] and codes as [`OtpCode`]; errors carry static reasons only,
//! never secret text.

use crate::entry::Algorithm;
use crate::secrets::{OtpCode, OtpSecret};
use hmac::{Hmac, KeyInit, Mac};
use std::fmt;

/// Default TOTP step (seconds) when the URL omits `period`.
pub const DEFAULT_PERIOD: u64 = 30;
/// Default digit count when the URL omits `digits`.
pub const DEFAULT_DIGITS: u8 = 6;

/// An OTP failure. Static reasons only: never secret text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(reason) => write!(f, "invalid OTP: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// A parsed `otpauth://` URL. `period` is `Some` for TOTP (default 30),
/// `counter` is `Some` for HOTP (default 0); never both.
#[derive(Debug)]
pub struct ParsedOtp {
    pub label: String,
    pub issuer: String,
    pub secret: OtpSecret,
    pub algorithm: Algorithm,
    pub digits: u8,
    pub period: Option<u64>,
    pub counter: Option<u64>,
}

/// Decode a base32 OTP secret (RFC 4648, case-insensitive, padding optional)
/// into an [`OtpSecret`].
pub fn decode_secret(base32: &str) -> Result<OtpSecret, Error> {
    let clean: String = base32
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| b.to_ascii_uppercase())
        .map(char::from)
        .collect();
    if clean.is_empty()
        || clean
            .bytes()
            .any(|b| !matches!(b, b'2'..=b'7' | b'A'..=b'Z' | b'='))
    {
        return Err(Error::Invalid("secret"));
    }
    let padded = match clean.len() % 8 {
        0 => clean,
        r => clean + &"=".repeat(8 - r),
    };
    data_encoding::BASE32
        .decode(padded.as_bytes())
        .map(OtpSecret::new)
        .map_err(|_| Error::Invalid("secret"))
}

/// Parse an `otpauth://totp/...` or `otpauth://hotp/...` URL.
pub fn parse_otpauth_url(url: &str) -> Result<ParsedOtp, Error> {
    let rest = url
        .strip_prefix("otpauth://")
        .ok_or(Error::Invalid("url"))?;
    let (host, rest) = rest.split_once('/').ok_or(Error::Invalid("url"))?;
    let is_totp = match host.to_ascii_lowercase().as_str() {
        "totp" => true,
        "hotp" => false,
        _ => return Err(Error::Invalid("url")),
    };
    let (path, query) = rest.split_once('?').ok_or(Error::Invalid("secret"))?;
    if path.is_empty() {
        return Err(Error::Invalid("label"));
    }
    // Path is `issuer:label` or just `label`.
    let (path_issuer, label) = match path.split_once(':') {
        Some((i, l)) => (Some(form_decode(i)?), form_decode(l)?),
        None => (None, form_decode(path)?),
    };
    if label.is_empty() {
        return Err(Error::Invalid("label"));
    }
    let mut secret = None;
    let mut issuer_param = None;
    let mut algorithm = Algorithm::Sha1;
    let mut digits = DEFAULT_DIGITS;
    let mut period = None;
    let mut counter = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').ok_or(Error::Invalid("url"))?;
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_secret(&form_decode(v)?)?),
            "issuer" => issuer_param = Some(form_decode(v)?),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => return Err(Error::Invalid("algorithm")),
                };
            }
            "digits" => {
                let d: u8 = v.parse().map_err(|_| Error::Invalid("digits"))?;
                if !(6..=8).contains(&d) {
                    return Err(Error::Invalid("digits"));
                }
                digits = d;
            }
            "period" => {
                let p: u64 = v.parse().map_err(|_| Error::Invalid("period"))?;
                if p == 0 {
                    return Err(Error::Invalid("period"));
                }
                period = Some(p);
            }
            "counter" => {
                let c: u64 = v.parse().map_err(|_| Error::Invalid("counter"))?;
                counter = Some(c);
            }
            _ => {}
        }
    }
    let secret = secret.ok_or(Error::Invalid("secret"))?;
    if is_totp {
        if counter.is_some() {
            return Err(Error::Invalid("period/counter"));
        }
        let issuer = match (path_issuer, issuer_param) {
            (Some(pi), Some(qi)) if pi != qi => return Err(Error::Invalid("issuer")),
            (Some(pi), _) => pi,
            (None, Some(qi)) => qi,
            (None, None) => String::new(),
        };
        Ok(ParsedOtp {
            label,
            issuer,
            secret,
            algorithm,
            digits,
            period: Some(period.unwrap_or(DEFAULT_PERIOD)),
            counter: None,
        })
    } else {
        if period.is_some() {
            return Err(Error::Invalid("period/counter"));
        }
        let issuer = match (path_issuer, issuer_param) {
            (Some(pi), Some(qi)) if pi != qi => return Err(Error::Invalid("issuer")),
            (Some(pi), _) => pi,
            (None, Some(qi)) => qi,
            (None, None) => String::new(),
        };
        Ok(ParsedOtp {
            label,
            issuer,
            secret,
            algorithm,
            digits,
            period: None,
            counter: Some(counter.unwrap_or(0)),
        })
    }
}

/// `%XX` and `+`-as-space decoding for URL path and query values.
fn form_decode(s: &str) -> Result<String, Error> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let hi = bytes.next().ok_or(Error::Invalid("url"))?;
                let lo = bytes.next().ok_or(Error::Invalid("url"))?;
                let hex = |c: u8| {
                    c.is_ascii_hexdigit()
                        .then(|| (c as char).to_digit(16).unwrap() as u8)
                };
                match (hex(hi), hex(lo)) {
                    (Some(h), Some(l)) => out.push(h << 4 | l),
                    _ => return Err(Error::Invalid("url")),
                }
            }
            b'+' => out.push(b' '),
            _ => out.push(b),
        }
    }
    String::from_utf8(out).map_err(|_| Error::Invalid("url"))
}

fn check_digits(digits: u8) -> Result<(), Error> {
    if !(6..=8).contains(&digits) {
        return Err(Error::Invalid("digits"));
    }
    Ok(())
}

fn hmac_digest(secret: &OtpSecret, msg: &[u8], algorithm: Algorithm) -> Vec<u8> {
    match algorithm {
        Algorithm::Sha1 => {
            let mut m = Hmac::<sha1::Sha1>::new_from_slice(secret.expose())
                .expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        Algorithm::Sha256 => {
            let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret.expose())
                .expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        Algorithm::Sha512 => {
            let mut m = Hmac::<sha2::Sha512>::new_from_slice(secret.expose())
                .expect("HMAC accepts any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// Dynamic truncation (RFC 4226 section 5.3) and zero-padded formatting.
fn truncate(mac: &[u8], digits: u8) -> OtpCode {
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let code = ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let code = code % 10u32.pow(digits as u32);
    OtpCode::new(format!("{code:0width$}", width = digits as usize).into_bytes())
}

/// HOTP code for `counter` (RFC 4226).
pub fn hotp(
    secret: &OtpSecret,
    counter: u64,
    algorithm: Algorithm,
    digits: u8,
) -> Result<OtpCode, Error> {
    check_digits(digits)?;
    let mac = hmac_digest(secret, &counter.to_be_bytes(), algorithm);
    Ok(truncate(&mac, digits))
}

/// TOTP code for `unix_time` (RFC 6238) plus seconds remaining in the period.
pub fn totp(
    secret: &OtpSecret,
    unix_time: u64,
    period: u64,
    algorithm: Algorithm,
    digits: u8,
) -> Result<(OtpCode, u64), Error> {
    check_digits(digits)?;
    if period == 0 {
        return Err(Error::Invalid("period"));
    }
    let counter = unix_time / period;
    let remaining = period - (unix_time % period);
    Ok((hotp(secret, counter, algorithm, digits)?, remaining))
}
