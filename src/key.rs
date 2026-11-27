//! Key file format (v2).
//!
//! A key file holds a single 32-byte master key:
//!
//! ```text
//! "\0SSQKEY\0" | be32 version (1) | master key (32 bytes)
//! ```
//!
//! All file-encryption keys are derived from the master key with
//! BLAKE3 (see crypto.rs).

use std::io::{Read, Write};

use crate::crypto::{load_be32, random_bytes, store_be32, KEYFILE_MAGIC, KEY_LEN, KEY_VERSION};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    Malformed,
    Incompatible,
    Io(String),
}

impl From<std::io::Error> for KeyFileError {
    fn from(e: std::io::Error) -> Self {
        KeyFileError::Io(e.to_string())
    }
}

#[derive(Default)]
pub struct KeyFile {
    master_key: [u8; KEY_LEN],
}

impl KeyFile {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn master_key(&self) -> &[u8; KEY_LEN] {
        &self.master_key
    }

    pub fn generate(&mut self) {
        random_bytes(&mut self.master_key);
    }

    pub fn load(&mut self, r: &mut impl Read) -> Result<(), KeyFileError> {
        let mut buf = [0u8; KEYFILE_MAGIC.len() + 4 + KEY_LEN];
        r.read_exact(&mut buf).map_err(|_| KeyFileError::Malformed)?;
        if &buf[..KEYFILE_MAGIC.len()] != KEYFILE_MAGIC {
            if buf.starts_with(b"\0GITCRYPTKEY") {
                // Key file in the old, incompatible git-crypt format.
                return Err(KeyFileError::Incompatible);
            }
            return Err(KeyFileError::Malformed);
        }
        if load_be32(&buf[KEYFILE_MAGIC.len()..KEYFILE_MAGIC.len() + 4]) != KEY_VERSION {
            return Err(KeyFileError::Incompatible);
        }
        self.master_key
            .copy_from_slice(&buf[KEYFILE_MAGIC.len() + 4..]);
        Ok(())
    }

    pub fn store(&self, w: &mut impl Write) -> Result<(), KeyFileError> {
        w.write_all(KEYFILE_MAGIC)?;
        let mut version = [0u8; 4];
        store_be32(&mut version, KEY_VERSION);
        w.write_all(&version)?;
        w.write_all(&self.master_key)?;
        Ok(())
    }

    pub fn load_from_file(&mut self, filename: &str) -> Result<(), KeyFileError> {
        let mut f = std::fs::File::open(filename)?;
        self.load(&mut f)
    }

    pub fn store_to_file(&self, filename: &str) -> Result<(), KeyFileError> {
        let mut f = create_protected_file(filename)?;
        self.store(&mut f)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn store_to_string(&self) -> Result<Vec<u8>, KeyFileError> {
        let mut buf = Vec::new();
        self.store(&mut buf)?;
        Ok(buf)
    }
}

fn create_protected_file(filename: &str) -> Result<std::fs::File, KeyFileError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(filename)
        .map_err(|e| KeyFileError::Io(e.to_string()))
}