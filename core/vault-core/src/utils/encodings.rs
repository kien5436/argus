use rand::Rng;

#[derive(Debug, PartialEq, Eq)]
pub enum EncodingError {
    Id(&'static str),
    Base64,
}

impl std::fmt::Display for EncodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncodingError::Id(reason) => write!(f, "invalid id (26 chars, a-z2-7): {reason}"),
            EncodingError::Base64 => write!(f, "invalid base64url: undecodable string"),
        }
    }
}

impl std::error::Error for EncodingError {}

impl crate::ErrorKind for EncodingError {
    fn kind(&self) -> &'static str {
        "encodings"
    }

    fn reason(&self) -> &'static str {
        match self {
            EncodingError::Id(reason) => reason,
            EncodingError::Base64 => "base64url",
        }
    }
}

const ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn generate_id(rng: &mut impl Rng) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    encode_base32_lower(&bytes)
}

pub fn validate_id(id: &str) -> Result<(), EncodingError> {
    if id.len() != 26 {
        return Err(EncodingError::Id("length"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(EncodingError::Id("alphabet"));
    }
    Ok(())
}

fn encode_base32_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(26);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ID_ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ID_ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn b64u_encode(data: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(data)
}

pub fn b64u_decode(input: &str) -> Result<Vec<u8>, EncodingError> {
    data_encoding::BASE64URL_NOPAD
        .decode(input.as_bytes())
        .map_err(|_| EncodingError::Base64)
}
