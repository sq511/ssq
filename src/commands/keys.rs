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
pub(crate) fn decrypt_repo_key(
    key_file: &mut KeyFile,
    secret_keys: &[sequoia_openpgp::Fingerprint],
    keys_path: &str,
    store: &mut Store,
) -> Result<bool, AppError> {
    let mut gpg_error: Option<AppError> = None;

    for seckey in secret_keys {
        let path = format!("{}/{}/{}.gpg", keys_path, KEY_VERSION, seckey);
        if !std::path::Path::new(&path).exists() {
            continue;
        }
        let decrypted_contents = match store.decrypt_from_file(&path) {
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