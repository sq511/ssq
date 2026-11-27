//! Cryptographic primitives used by ssq (format v2).
//!
//! Deterministic file encryption with AES-256-GCM-SIV (RFC 8452).
//! The nonce is derived from the plaintext with keyed BLAKE3, so
//! encrypting the same content with the same key always produces the
//! same ciphertext, which transparent git filtering requires.  GCM-SIV
//! authenticates the plaintext with its 128-bit tag, so no separate
//! MAC is needed.

use aes_gcm_siv::aead::{Aead, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Error};

pub const MAGIC: &[u8; 5] = b"\0SSQ\0";
pub const KEYFILE_MAGIC: &[u8; 8] = b"\0SSQKEY\0";
/// Version of the key format and of the key version recorded in the
/// encrypted file header.
pub const KEY_VERSION: u32 = 1;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
/// Size of the encrypted file header: magic + be32 key version + nonce.
pub const HEADER_LEN: usize = MAGIC.len() + 4 + NONCE_LEN;
pub const MAX_CRYPT_BYTES: u64 = (1u64 << 32) * 16; // 2^36

const SIV_KEY_CONTEXT: &str = "ssq v1: AES-256-GCM-SIV file encryption key";
const NONCE_KEY_CONTEXT: &str = "ssq v1: file nonce derivation key (BLAKE3)";

/// Keys derived from the repository master key.
pub struct FileKeys {
    siv_key: [u8; KEY_LEN],
    nonce_key: [u8; KEY_LEN],
}

impl FileKeys {
    pub fn from_master(master: &[u8; KEY_LEN]) -> Self {
        FileKeys {
            siv_key: blake3::derive_key(SIV_KEY_CONTEXT, master),
            nonce_key: blake3::derive_key(NONCE_KEY_CONTEXT, master),
        }
    }

    /// Deterministic nonce for the given plaintext.
    fn derive_nonce(&self, plaintext: &[u8]) -> [u8; NONCE_LEN] {
        let hash = blake3::keyed_hash(&self.nonce_key, plaintext);
        hash.as_bytes()[..NONCE_LEN].try_into().unwrap()
    }

    /// Encrypts `plaintext`, returning `nonce || ciphertext || tag`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = self.derive_nonce(plaintext);
        let cipher = Aes256GcmSiv::new(&self.siv_key.into());
        let ciphertext = cipher.encrypt(&nonce.into(), plaintext)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts `ciphertext` (`ciphertext || tag`) with the given
    /// nonce, verifying the tag.
    pub fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let cipher = Aes256GcmSiv::new(&self.siv_key.into());
        cipher.decrypt(&(*nonce).into(), ciphertext)
    }
}

pub fn random_bytes(buf: &mut [u8]) {
    use rand::RngCore;
    rand::rng().fill_bytes(buf);
}

pub fn load_be32(p: &[u8]) -> u32 {
    ((p[0] as u32) << 24) | ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | (p[3] as u32)
}

pub fn store_be32(p: &mut [u8], v: u32) {
    p[0] = (v >> 24) as u8;
    p[1] = (v >> 16) as u8;
    p[2] = (v >> 8) as u8;
    p[3] = v as u8;
}