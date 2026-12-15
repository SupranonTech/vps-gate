use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const GENESIS_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const GENESIS_SHA384: &str =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
pub const GENESIS_SHA512: &str =
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    #[default]
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    pub fn genesis_hash(self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => GENESIS_SHA256,
            HashAlgorithm::Sha384 => GENESIS_SHA384,
            HashAlgorithm::Sha512 => GENESIS_SHA512,
        }
    }

    pub fn digest_bytes(self, data: &[u8]) -> String {
        match self {
            HashAlgorithm::Sha256 => hex_encode(&Sha256::digest(data)),
            HashAlgorithm::Sha384 => hex_encode(&Sha384::digest(data)),
            HashAlgorithm::Sha512 => hex_encode(&Sha512::digest(data)),
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashAlgorithm::Sha256 => write!(f, "sha256"),
            HashAlgorithm::Sha384 => write!(f, "sha384"),
            HashAlgorithm::Sha512 => write!(f, "sha512"),
        }
    }
}

pub enum StreamHasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl StreamHasher {
    pub fn new(alg: HashAlgorithm) -> Self {
        match alg {
            HashAlgorithm::Sha256 => StreamHasher::Sha256(Sha256::new()),
            HashAlgorithm::Sha384 => StreamHasher::Sha384(Sha384::new()),
            HashAlgorithm::Sha512 => StreamHasher::Sha512(Sha512::new()),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            StreamHasher::Sha256(h) => h.update(data),
            StreamHasher::Sha384(h) => h.update(data),
            StreamHasher::Sha512(h) => h.update(data),
        }
    }

    pub fn finalize_hex(self) -> String {
        match self {
            StreamHasher::Sha256(h) => hex_encode(&h.finalize()),
            StreamHasher::Sha384(h) => hex_encode(&h.finalize()),
            StreamHasher::Sha512(h) => hex_encode(&h.finalize()),
        }
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
