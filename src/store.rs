//! Sequoia key store integration.
//!
//! Port of gpg.cpp: replaces the `gpg` binary with the Sequoia key
//! store (the same store used by the `sq` CLI) and the sequoia-openpgp
//! crate for encryption/decryption.

use std::io::Write;
use std::path::PathBuf;

use sequoia_cert_store::Store as CertStoreTrait;
use sequoia_cert_store::CertStore;
use sequoia_keystore::sequoia_directories::{Component, Home};
use sequoia_keystore::sequoia_ipc::IPCPolicy;
use sequoia_keystore::{Context, Keystore};
use sequoia_openpgp as openpgp;
use openpgp::cert::Cert;
use openpgp::crypto::Password;
use openpgp::packet::{Packet, PKESK};
use openpgp::parse::{Parse, PacketParser, PacketParserResult};
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::{Encryptor, LiteralWriter, Message};
use openpgp::Fingerprint;

use crate::commands::AppError;
use crate::process::our_exe_path;

pub struct Store {
    keystore: Keystore,
    cert_store: CertStore<'static>,
}

impl Store {
    /// Opens the Sequoia key store and certificate store.
    ///
    /// Like `sq`, the locations honor `SEQUOIA_HOME`:
    /// - keystore: $SEQUOIA_HOME/data/keystore
    /// - cert store: $SEQUOIA_HOME/data/pgp.cert.d
    ///
    /// The keystore server is run in-process if no `sequoia-keystore`
    /// binary is installed next to ssq (IPCPolicy::Robust).
    pub fn open() -> Result<Store, AppError> {
        let home = Home::new(None::<PathBuf>)
            .map_err(|e| AppError::GpgError(format!("cannot determine Sequoia home: {}", e)))?;

        let keystore_home = home.data_dir(Component::Keystore);
        let lib_dir = std::path::Path::new(&our_exe_path())
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));

        let context = Context::configure()
            .home(&keystore_home)
            .lib(&lib_dir)
            .ipc_policy(IPCPolicy::Robust)
            .build()
            .map_err(|e| AppError::GpgError(format!("cannot configure keystore: {}", e)))?;
        let keystore = Keystore::connect(&context)
            .map_err(|e| AppError::GpgError(format!("cannot connect to keystore: {}", e)))?;

        let cert_store_path = home.data_dir(Component::CertD);
        let cert_store = CertStore::open(&cert_store_path)
            .map_err(|e| AppError::GpgError(format!("cannot open cert store: {}", e)))?;

        Ok(Store { keystore, cert_store })
    }

    /// Returns the fingerprints of all secret keys in the keystore.
    pub fn list_secret_keys(&mut self) -> Result<Vec<Fingerprint>, AppError> {
        let mut fingerprints = Vec::new();
        for mut backend in self
            .keystore
            .backends()
            .map_err(|e| AppError::GpgError(format!("keystore backends: {}", e)))?
        {
            for mut device in backend
                .devices()
                .map_err(|e| AppError::GpgError(format!("keystore devices: {}", e)))?
            {
                for key in device
                    .keys()
                    .map_err(|e| AppError::GpgError(format!("keystore keys: {}", e)))?
                {
                    fingerprints.push(key.fingerprint());
                }
            }
        }
        Ok(fingerprints)
    }

    /// Returns the fingerprints of public keys matching the given
    /// search query (email address, fingerprint, key id, or user id).
    pub fn lookup_key(&self, query: &str) -> Result<Vec<Fingerprint>, AppError> {
        let q = query.strip_prefix("0x").unwrap_or(query);
        // Fingerprint (40 hex digits for v4 keys, 64 for v6/RFC 9580
        // keys) or key id (16 hex digits)?
        if (q.len() == 40 || q.len() == 64) && q.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(fpr) = q.parse::<Fingerprint>() {
                if let Ok(cert) = self.cert_store.lookup_by_cert_fpr(&fpr) {
                    return Ok(vec![cert.fingerprint()]);
                }
            }
        } else if q.len() == 16 && q.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(kh) = q.parse::<openpgp::KeyHandle>() {
                if let Ok(certs) = self.cert_store.lookup_by_cert(&kh) {
                    return Ok(certs.iter().map(|c| c.fingerprint()).collect());
                }
            }
        }
        // Email address?
        if query.contains('@') {
            if let Ok(certs) = self.cert_store.lookup_by_email(query) {
                return Ok(certs.iter().map(|c| c.fingerprint()).collect());
            }
        }
        // Anything else: match against user ids (like gpg does).
        let certs = self
            .cert_store
            .grep_userid(query)
            .map_err(|_| AppError::Error(format!("public key for '{}' not found", query)))?;
        Ok(certs.iter().map(|c| c.fingerprint()).collect())
    }

    /// Returns the user id of the certificate with the given
    /// fingerprint (e.g. "John Smith <jsmith@example.com>").
    /// Returns "" if the certificate is not in the cert store.
    pub fn get_uid(&self, fingerprint: &Fingerprint) -> Result<String, AppError> {
        match self.cert_store.lookup_by_cert_fpr(fingerprint) {
            Ok(cert) => Ok(cert
                .userids()
                .next()
                .map(|uid| uid.to_string())
                .unwrap_or_default()),
            Err(_) => Ok(String::new()),
        }
    }

    /// Encrypts `data` to the given recipient and writes it to
    /// `filename` (created with mode 0600).
    pub fn encrypt_to_file(
        &self,
        filename: &str,
        recipient_fpr: &Fingerprint,
        data: &[u8],
    ) -> Result<(), AppError> {
        let lazy = self
            .cert_store
            .lookup_by_cert_fpr(recipient_fpr)
            .map_err(|e| AppError::GpgError(format!("no public key for {}: {}", recipient_fpr, e)))?;
        let cert: &Cert = (&*lazy)
            .try_into()
            .map_err(|e| AppError::GpgError(format!("cannot parse certificate: {}", e)))?;

        let policy = StandardPolicy::new();
        let recipients = cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_storage_encryption();

        let mut sink = Vec::new();
        let message = Message::new(&mut sink);
        let message = Encryptor::for_recipients(message, recipients)
            .build()
            .map_err(|e| AppError::GpgError(format!("cannot encrypt: {}", e)))?;
        let mut message = LiteralWriter::new(message)
            .build()
            .map_err(|e| AppError::GpgError(format!("cannot encrypt: {}", e)))?;
        message
            .write_all(data)
            .map_err(|e| AppError::GpgError(format!("cannot encrypt: {}", e)))?;
        message
            .finalize()
            .map_err(|e| AppError::GpgError(format!("cannot encrypt: {}", e)))?;

        let mut f = create_protected_file(filename)?;
        f.write_all(&sink)
            .map_err(|e| AppError::GpgError(format!("cannot write {}: {}", filename, e)))?;
        Ok(())
    }

    /// Unlocks the secret keys that are recipients of any of the
    /// given PKESKs with `passphrase`.
    ///
    /// Keys imported into the softkeys backend keep their original
    /// protection: if the OpenPGP key is password-protected,
    /// `Keystore::decrypt` cannot use it (the server reports it as
    /// inaccessible).  Unlock the recipients first, then retry
    /// decryption.  Errors are ignored unless no key could be
    /// unlocked at all, since the passphrase may not match keys of
    /// other certificates in the keystore.
    fn unlock_pkesk_recipients(
        &mut self,
        pkesks: &[PKESK],
        passphrase: &str,
    ) -> Result<(), AppError> {
        let password = Password::from(passphrase.to_string());
        let mut last_error: Option<AppError> = None;
        let mut unlocked_any = false;
        for pkesk in pkesks {
            let Some(recipient) = pkesk.recipient() else {
                continue;
            };
            let (keys, _) = match self.keystore.find_keys(&[recipient.clone()]) {
                Ok(r) => r,
                Err(e) => {
                    last_error = Some(AppError::GpgError(format!(
                        "cannot find key {}: {}",
                        recipient, e
                    )));
                    continue;
                }
            };
            for mut key in keys {
                match key.unlock(password.clone()) {
                    Ok(()) => unlocked_any = true,
                    Err(e) => {
                        last_error = Some(AppError::GpgError(format!(
                            "cannot unlock {}: {} (is the passphrase correct?)",
                            recipient, e
                        )));
                    }
                }
            }
        }
        if unlocked_any || last_error.is_none() {
            Ok(())
        } else {
            Err(last_error.unwrap())
        }
    }

    /// Decrypts the OpenPGP message in `filename` like
    /// [`decrypt_from_file`](Self::decrypt_from_file), but if the
    /// first attempt fails and `passphrase` is given, unlocks the
    /// recipient keys with it and retries.
    pub fn decrypt_from_file_with_passphrase(
        &mut self,
        filename: &str,
        passphrase: Option<&str>,
    ) -> Result<Vec<u8>, AppError> {
        let data = std::fs::read(filename)
            .map_err(|e| AppError::GpgError(format!("cannot read {}: {}", filename, e)))?;
        self.decrypt_with_passphrase(&data, passphrase)
    }

    /// Decrypts an OpenPGP message using a secret key from the
    /// keystore, but if no key can decrypt it and `passphrase` is
    /// given, the recipient keys are unlocked with it and decryption
    /// is retried.
    pub fn decrypt_with_passphrase(
        &mut self,
        data: &[u8],
        passphrase: Option<&str>,
    ) -> Result<Vec<u8>, AppError> {
        // First pass: collect all PKESK packets.  These precede the
        // SEIPD packet, so stop recursing once we reach it.
        let mut ppr = PacketParser::from_bytes(data)
            .map_err(|e| AppError::GpgError(format!("cannot parse message: {}", e)))?;
        let mut pkesks: Vec<PKESK> = Vec::new();
        while let PacketParserResult::Some(pp) = ppr {
            match &pp.packet {
                Packet::PKESK(pkesk) => pkesks.push(pkesk.clone()),
                Packet::SEIP(_) => break,
                _ => {}
            }
            ppr = pp
                .recurse()
                .map_err(|e| AppError::GpgError(format!("cannot parse message: {}", e)))?
                .1;
        }

        // Ask the keystore to decrypt a PKESK.
        let (_idx, _fpr, algo, session_key) = match self.keystore.decrypt(&pkesks) {
            Ok(r) => r,
            Err(e) => match passphrase {
                Some(passphrase) => {
                    self.unlock_pkesk_recipients(&pkesks, passphrase)?;
                    self.keystore
                        .decrypt(&pkesks)
                        .map_err(|e| AppError::GpgError(format!("cannot decrypt: {}", e)))?
                }
                None => {
                    // For the softkeys backend an inaccessible key
                    // means it is locked with a passphrase.  Say so
                    // explicitly instead of dumping the keystore
                    // error.
                    let locked = e
                        .chain()
                        .find_map(|c| c.downcast_ref::<sequoia_keystore::Error>())
                        .map(|e| {
                            matches!(
                                e,
                                sequoia_keystore::Error::InaccessibleDecryptionKey(_)
                            )
                        })
                        .unwrap_or(false);
                    if locked {
                        return Err(AppError::GpgError(
                            "cannot decrypt: the secret key is password-protected; \
                             use 'ssq unlock --passphrase-file FILE' to provide \
                             the passphrase"
                                .to_string(),
                        ));
                    }
                    return Err(AppError::GpgError(format!("cannot decrypt: {}", e)));
                }
            },
        };

        // Second pass: decrypt the SEIPD packet with the session key
        // and extract the literal data.
        let mut ppr = PacketParser::from_bytes(data)
            .map_err(|e| AppError::GpgError(format!("cannot parse message: {}", e)))?;
        let mut content = Vec::new();
        while let PacketParserResult::Some(mut pp) = ppr {
            if let Packet::SEIP(_) = &pp.packet {
                pp.decrypt(algo, &session_key)
                    .map_err(|e| AppError::GpgError(format!("cannot decrypt: {}", e)))?;
            }
            if let Packet::Literal(_) = &pp.packet {
                let body = pp
                    .buffer_unread_content()
                    .map_err(|e| AppError::GpgError(format!("cannot read message: {}", e)))?;
                content.extend_from_slice(body);
                break;
            }
            ppr = pp
                .recurse()
                .map_err(|e| AppError::GpgError(format!("cannot parse message: {}", e)))?
                .1;
        }
        if content.is_empty() {
            return Err(AppError::GpgError(
                "cannot decrypt: no literal data found".to_string(),
            ));
        }
        Ok(content)
    }
}

fn create_protected_file(filename: &str) -> Result<std::fs::File, AppError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(filename)
        .map_err(|e| AppError::Error(format!("{}: unable to create file: {}", filename, e)))
}