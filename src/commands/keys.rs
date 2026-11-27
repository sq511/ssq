//! Symmetric key commands (export-key, keygen) and the OpenPGP
//! wrapping of the repo key.

use super::{key_file_error, load_key, AppError};
use crate::crypto::KEY_VERSION;
use crate::key::{KeyFile, KeyFileError};
use crate::process::mkdir_parent;
use crate::store::Store;

fn key_file_err(e: KeyFileError) -> String {
    match e {
        KeyFileError::Io(msg) => msg,
        _ => "malformed key file".to_string(),
    }
}

pub fn help_export_key() -> String {
    "Usage: ssq export-key [OPTIONS] FILENAME\n\nWhen FILENAME is -, export to standard out.\n".to_string()
}

pub fn export_key(args: &[String]) -> Result<i32, AppError> {
    if args.len() != 1 {
        eprintln!("Error: no filename specified");
        eprint!("{}", help_export_key());
        return Ok(2);
    }

    let mut key_file = KeyFile::new();
    load_key(&mut key_file, None)?;

    let out_file_name = &args[0];
    if out_file_name == "-" {
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        key_file
            .store(&mut stdout)
            .map_err(|e| AppError::Error(format!("write: {}", key_file_err(e))))?;
    } else {
        if key_file.store_to_file(out_file_name).is_err() {
            eprintln!("Error: {}: unable to write key file", out_file_name);
            return Ok(1);
        }
    }
    Ok(0)
}

pub fn help_keygen() -> String {
    "Usage: ssq keygen FILENAME\n\nWhen FILENAME is -, write to standard out.\n".to_string()
}

pub fn keygen(args: &[String]) -> Result<i32, AppError> {
    if args.len() != 1 {
        eprintln!("Error: no filename specified");
        eprint!("{}", help_keygen());
        return Ok(2);
    }

    let key_file_name = &args[0];
    if key_file_name != "-" && std::path::Path::new(key_file_name).exists() {
        eprintln!("{}: File already exists", key_file_name);
        return Ok(1);
    }

    eprintln!("Generating key...");
    let mut key_file = KeyFile::new();
    key_file.generate();

    if key_file_name == "-" {
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        key_file
            .store(&mut stdout)
            .map_err(|e| AppError::Error(format!("write: {}", key_file_err(e))))?;
    } else {
        if key_file.store_to_file(key_file_name).is_err() {
            eprintln!("Error: {}: unable to write key file", key_file_name);
            return Ok(1);
        }
    }
    Ok(0)
}

/// Encrypts the repo key file to every collaborator and writes
/// `.ssq/keys/<version>/<FPR>.gpg` (skipping files that already exist).
pub(crate) fn encrypt_repo_key(
    key_file_data: &[u8],
    collab_keys: &[(String, bool)],
    keys_path: &str,
    new_files: &mut Vec<String>,
    store: &Store,
) -> Result<(), AppError> {
    for (fingerprint, _key_is_trusted) in collab_keys {
        // Note: with Sequoia there is no trust model, so key_is_trusted is ignored.
        let path = format!("{}/{}/{}.gpg", keys_path, KEY_VERSION, fingerprint);
        if std::path::Path::new(&path).exists() {
            continue;
        }
        mkdir_parent(&path)?;
        let fpr = fingerprint
            .parse::<sequoia_openpgp::Fingerprint>()
            .map_err(|e| AppError::GpgError(format!("invalid fingerprint {}: {}", fingerprint, e)))?;
        store.encrypt_to_file(&path, &fpr, key_file_data)?;
        new_files.push(path);
    }
    Ok(())
}

/// Tries to decrypt `.ssq/keys/<version>/<FPR>.gpg` with every secret
/// key in the keystore, loading the first key file that decrypts.
///
/// If `passphrase` is given, keys that cannot be decrypted because
/// they are password-protected are unlocked with it and retried.
pub(crate) fn decrypt_repo_key(
    key_file: &mut KeyFile,
    secret_keys: &[sequoia_openpgp::Fingerprint],
    keys_path: &str,
    store: &mut Store,
    passphrase: Option<&str>,
) -> Result<bool, AppError> {
    let mut gpg_error: Option<AppError> = None;

    for seckey in secret_keys {
        let path = format!("{}/{}/{}.gpg", keys_path, KEY_VERSION, seckey);
        if !std::path::Path::new(&path).exists() {
            continue;
        }
        let decrypted_contents = match store.decrypt_from_file_with_passphrase(&path, passphrase) {
            Ok(c) => c,
            Err(e) => {
                gpg_error = Some(e);
                continue;
            }
        };
        key_file
            .load(&mut &decrypted_contents[..])
            .map_err(key_file_error)?;
        return Ok(true);
    }

    if let Some(e) = gpg_error {
        return Err(e);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::KeyFile;
    use sequoia_openpgp::cert::{CertBuilder, CipherSuite};
    use sequoia_openpgp::crypto::Password;
    use sequoia_openpgp::policy::StandardPolicy;
    use sequoia_openpgp::serialize::stream::{Encryptor, LiteralWriter, Message};
    use sequoia_openpgp::serialize::Serialize;
    use sequoia_openpgp::types::KeyFlags;
    use std::io::Write;

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ssq-test-{}-{}-{}", tag, std::process::id(), nanos))
    }

    /// A passphrase-protected secret key must be unlockable via
    /// `decrypt_repo_key` when a passphrase is supplied, and must
    /// fail without one.
    #[test]
    fn unlock_with_passphrase() -> Result<(), String> {
        // Isolate the Sequoia home for this test.  Safety: this test
        // is the only user of SEQUOIA_HOME in this process, and it is
        // set before any keystore is opened.
        let home = unique_tmp_dir("keystore");
        let softkeys_dir = home.join("data/keystore/softkeys");
        let certs_dir = home.join("data/pgp.cert.d");
        std::fs::create_dir_all(&softkeys_dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&certs_dir).map_err(|e| e.to_string())?;
        unsafe { std::env::set_var("SEQUOIA_HOME", &home) };

        // Generate a passphrase-protected secret key and install it
        // in the softkeys backend, as `sq key import` would.
        let (cert, _sig) = CertBuilder::new()
            .set_cipher_suite(CipherSuite::Cv25519)
            .set_password(Some(Password::from("sekrit".to_string())))
            .add_subkey(KeyFlags::empty().set_storage_encryption(), None, None)
            .add_userid("alice@example.com")
            .generate()
            .map_err(|e| e.to_string())?;
        let fpr = cert.fingerprint();
        let mut tsk = std::fs::File::create(softkeys_dir.join(format!("{}.pgp", fpr)))
            .map_err(|e| e.to_string())?;
        cert.as_tsk()
            .serialize(&mut tsk)
            .map_err(|e| e.to_string())?;

        // A symmetric repo key, encrypted to alice's public key, as
        // `add-gpg-user` would write it under `.ssq/keys/1/`.
        let mut repo_key = KeyFile::new();
        repo_key.generate();
        let key_data = repo_key.store_to_string().map_err(|e| format!("{:?}", e))?;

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
            .map_err(|e| e.to_string())?;
        let mut message = LiteralWriter::new(message)
            .build()
            .map_err(|e| e.to_string())?;
        message.write_all(&key_data).map_err(|e| e.to_string())?;
        message.finalize().map_err(|e| e.to_string())?;

        let keys_dir = home.join("keys");
        let keys_path = keys_dir.join("1");
        std::fs::create_dir_all(&keys_path).map_err(|e| e.to_string())?;
        std::fs::write(keys_path.join(format!("{}.gpg", fpr)), &sink)
            .map_err(|e| e.to_string())?;

        let mut store = Store::open().map_err(|e| format!("{:?}", e))?;
        let secret_keys = store.list_secret_keys().map_err(|e| format!("{:?}", e))?;
        // The keystore holds the primary key and the encryption
        // subkey; the repo key file is named after the certificate
        // fingerprint.
        assert!(secret_keys.contains(&fpr), "secret key not found in keystore");

        // Without the passphrase the password-protected key cannot be
        // decrypted.
        let mut kf = KeyFile::new();
        let r = decrypt_repo_key(
            &mut kf,
            &secret_keys,
            &keys_dir.to_str().unwrap(),
            &mut store,
            None,
        );
        assert!(r.is_err(), "decrypt without passphrase should fail");

        // With the passphrase the repo key is recovered.
        let mut kf = KeyFile::new();
        let r = decrypt_repo_key(
            &mut kf,
            &secret_keys,
            &keys_dir.to_str().unwrap(),
            &mut store,
            Some("sekrit"),
        )
        .map_err(|e| format!("{:?}", e))?;
        assert!(r, "decrypt with passphrase should succeed");
        assert_eq!(kf.master_key(), repo_key.master_key());

        std::fs::remove_dir_all(&home).ok();
        Ok(())
    }
}