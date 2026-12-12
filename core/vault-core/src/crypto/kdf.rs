use crate::crypto::backend::{self, BackendError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfError {
    Failed,
}

impl std::fmt::Display for KdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KdfError::Failed => write!(f, "key derivation failed"),
        }
    }
}

impl std::error::Error for KdfError {}

impl crate::ErrorKind for KdfError {
    fn kind(&self) -> &'static str {
        "kdf"
    }

    fn reason(&self) -> &'static str {
        "failed"
    }
}

pub trait Kdf {
    fn derive(
        &self,
        out: &mut [u8],
        password: &[u8],
        salt: &[u8],
        opslimit: u64,
        memlimit: usize,
    ) -> Result<(), KdfError>;
}

pub struct RealKdf;

impl Kdf for RealKdf {
    fn derive(
        &self,
        out: &mut [u8],
        password: &[u8],
        salt: &[u8],
        opslimit: u64,
        memlimit: usize,
    ) -> Result<(), KdfError> {
        backend::derive_key(out, password, salt, opslimit, memlimit)
            .map_err(|_: BackendError| KdfError::Failed)
    }
}
