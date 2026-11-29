//! Repository lifecycle commands (init, unlock, lock, refresh).

use super::{key_file_error, keys::decrypt_repo_key, load_key, AppError};
use crate::git::{
    configure_git_filters, deconfigure_git_filters, get_encrypted_files, get_git_status,
    get_internal_key_path, get_repo_keys_path, get_repo_state_path, git_add, git_checkout,
};
use crate::key::{KeyFile, KeyFileError};
use crate::parse_options::{parse_options, OptionDef};
use crate::process::{
    exec_command_capture, mkdir_parent, remove_file, successful_exit, touch_file,
};
use crate::store::Store;

pub fn help_init() -> String {
    "Usage: ssq init\n".to_string()
}

pub fn init(args: &[String]) -> Result<i32, AppError> {
    if !args.is_empty() {
        eprintln!("Error: ssq init takes no arguments");
        eprint!("{}", help_init());
        return Ok(2);
    }

    let internal_key_path = get_internal_key_path()?;
    if std::path::Path::new(&internal_key_path).exists() {
        eprintln!("Error: this repository has already been initialized with ssq.");
        return Ok(1);
    }

    // 1. Generate a key and install it
    eprintln!("Generating key...");
    let mut key_file = KeyFile::new();
    key_file.generate();

    mkdir_parent(&internal_key_path)?;
    if key_file.store_to_file(&internal_key_path).is_err() {
        eprintln!("Error: {}: unable to write key file", internal_key_path);
        return Ok(1);
    }

    // 2. Configure git for ssq
    configure_git_filters()?;

    Ok(0)
}

pub fn help_unlock() -> String {
    "Usage: ssq unlock [OPTIONS]\n   or: ssq unlock KEY_FILE ...\n\n    --passphrase-file FILE    Unlock a password-protected secret key with the\n                             passphrase read from FILE.  The entire file\n                             content is used as the passphrase, including a\n                             trailing newline (like 'sq key generate\n                             --new-password-file').\n".to_string()
}

/// Reads the passphrase from a file.
///
/// Like `sq key generate --new-password-file`, the entire file
/// content is the passphrase, including a trailing newline.  (This
/// differs from `gpg --passphrase-file`, which uses only the first
/// line; ssq keys live in the Sequoia keystore, so match `sq`.)
fn read_passphrase_file(file: &str) -> Result<String, AppError> {
    std::fs::read_to_string(file)
        .map_err(|e| AppError::Error(format!("{}: unable to read passphrase file: {}", file, e)))
}

/// True if this repository was created by the original git-crypt
/// (whose format is incompatible with ssq).
fn is_old_git_crypt_repo() -> bool {
    let args = vec![
        "git".to_string(),
        "rev-parse".to_string(),
        "--show-toplevel".to_string(),
    ];
    if let Ok((status, output)) = exec_command_capture(&args) {
        if successful_exit(status) {
            let path = String::from_utf8_lossy(&output)
                .trim_end_matches('\n')
                .to_string();
            return std::path::Path::new(&format!("{}/.git-crypt", path)).exists();
        }
    }
    false
}

pub fn unlock(args: &[String]) -> Result<i32, AppError> {
    // 0. Parse options
    let defs = [
        OptionDef { name: "--passphrase-file", canonical: "passphrase-file", takes_value: true },
    ];
    let (argi, options) = parse_options(args, &defs)?;
    let args = &args[argi..];
    let passphrase_file = options.value("passphrase-file");

    if passphrase_file.is_some() && !args.is_empty() {
        eprintln!("Error: --passphrase-file cannot be used together with key file arguments");
        return Ok(2);
    }
    let passphrase: Option<String> = match passphrase_file {
        Some(file) => Some(read_passphrase_file(file)?),
        None => None,
    };

    // 1. Make sure working directory is clean (ignoring untracked files)
    let status_output = get_git_status()?;
    if !status_output.is_empty() {
        eprintln!("Error: Working directory not clean.");
        eprintln!("Please commit your changes or 'git stash' them before running 'ssq unlock'.");
        return Ok(1);
    }

    // 2. Load the key(s)
    let mut key_files: Vec<KeyFile> = Vec::new();
    if !args.is_empty() {
        for symmetric_key_file in args {
            let mut key_file = KeyFile::new();
            if symmetric_key_file == "-" {
                if let Err(e) = key_file.load(&mut std::io::stdin().lock()) {
                    return Err(key_file_error(e));
                }
            } else {
                match key_file.load_from_file(symmetric_key_file) {
                    Ok(()) => {}
                    Err(KeyFileError::Incompatible) => {
                        eprintln!("Error: {} is in an incompatible format", symmetric_key_file);
                        eprintln!("Please upgrade to a newer version of ssq.");
                        return Ok(1);
                    }
                    Err(KeyFileError::Malformed) => {
                        eprintln!("Error: {}: not a valid ssq key file", symmetric_key_file);
                        return Ok(1);
                    }
                    Err(KeyFileError::Io(_)) => {
                        eprintln!("Error: {}: unable to read key file", symmetric_key_file);
                        return Ok(1);
                    }
                }
            }
            key_files.push(key_file);
        }
    } else {
        // Decrypt the OpenPGP-encrypted key from the root of the repo
        let repo_keys_path = get_repo_keys_path()?;
        let mut store = Store::open()?;
        let secret_keys = store.list_secret_keys()?;
        let mut key_file = KeyFile::new();
        if !decrypt_repo_key(
            &mut key_file,
            &secret_keys,
            &repo_keys_path,
            &mut store,
            passphrase.as_deref(),
        )? {
            if is_old_git_crypt_repo() {
                eprintln!("Error: this repository was created by git-crypt, whose file format");
                eprintln!("is not compatible with ssq.  Initialize a new repository with");
                eprintln!("'ssq init' instead.");
                return Ok(1);
            }
            eprintln!("Error: no GPG secret key available to unlock this repository.");
            eprintln!("To unlock with a shared symmetric key instead, specify the path to the symmetric key as an argument to 'ssq unlock'.");
            return Ok(1);
        }
        key_files.push(key_file);
    }

    // 3. Install the key(s) and configure the git filters
    let mut encrypted_files: Vec<String> = Vec::new();
    for key_file in &key_files {
        let internal_key_path = get_internal_key_path()?;
        mkdir_parent(&internal_key_path)?;
        if key_file.store_to_file(&internal_key_path).is_err() {
            eprintln!("Error: {}: unable to write key file", internal_key_path);
            return Ok(1);
        }
        configure_git_filters()?;
        get_encrypted_files(&mut encrypted_files)?;
    }

    // 4. Check out the files that are currently encrypted
    for file in &encrypted_files {
        touch_file(file)?;
    }
    if !git_checkout(&encrypted_files)? {
        eprintln!("Error: 'git checkout' failed");
        eprintln!("ssq has been set up but existing encrypted files have not been decrypted");
        return Ok(1);
    }

    Ok(0)
}

pub fn help_lock() -> String {
    "Usage: ssq lock [OPTIONS]\n\n    -f, --force              Lock even if unclean (you may lose uncommited work)\n\n".to_string()
}

pub fn lock(args: &[String]) -> Result<i32, AppError> {
    let defs = [
        OptionDef { name: "-f", canonical: "force", takes_value: false },
        OptionDef { name: "--force", canonical: "force", takes_value: false },
    ];
    let (argi, options) = parse_options(args, &defs)?;
    let force = options.is_set("force");

    if args.len() - argi != 0 {
        eprintln!("Error: ssq lock takes no arguments");
        eprint!("{}", help_lock());
        return Ok(2);
    }

    // 1. Make sure working directory is clean (ignoring untracked files)
    let status_output = get_git_status()?;
    if !force && !status_output.is_empty() {
        eprintln!("Error: Working directory not clean.");
        eprintln!("Please commit your changes or 'git stash' them before running 'ssq lock'.");
        eprintln!("Or, use 'ssq lock --force' and possibly lose uncommitted changes.");
        return Ok(1);
    }

    // 2. deconfigure the git filters and remove the decrypted key
    let internal_key_path = get_internal_key_path()?;
    if !std::path::Path::new(&internal_key_path).exists() {
        eprintln!("Error: this repository is already locked.");
        return Ok(1);
    }
    remove_file(&internal_key_path)?;
    deconfigure_git_filters()?;
    let mut encrypted_files: Vec<String> = Vec::new();
    get_encrypted_files(&mut encrypted_files)?;

    // 3. Check out the files that are currently decrypted but should be encrypted
    for file in &encrypted_files {
        touch_file(file)?;
    }
    if !git_checkout(&encrypted_files)? {
        eprintln!("Error: 'git checkout' failed");
        eprintln!("ssq has been locked up but existing decrypted files have not been encrypted");
        return Ok(1);
    }

    Ok(0)
}

pub fn help_refresh() -> String {
    "Usage: ssq refresh\n".to_string()
}

pub fn refresh(args: &[String]) -> Result<i32, AppError> {
    if !args.is_empty() {
        eprintln!("Error: ssq refresh takes no arguments");
        eprint!("{}", help_refresh());
        return Ok(2);
    }

    let repo_state_path = get_repo_state_path()?;
    if !std::path::Path::new(&repo_state_path).exists() {
        eprintln!("Error: this repository is not encrypted yet");
        return Ok(1);
    }

    // The key must be installed, i.e. the repository must be unlocked.
    let mut key_file = KeyFile::new();
    load_key(&mut key_file, None)?;

    let mut encrypted_files: Vec<String> = Vec::new();
    get_encrypted_files(&mut encrypted_files)?;

    eprintln!("Refreshing files...");

    // Re-stage every encrypted file so the clean filter re-encrypts it
    // with the latest key version.  Touching the file first forces git
    // to re-run the filter on 'git add'.
    for file in &encrypted_files {
        touch_file(file)?;
    }
    if !git_add(&encrypted_files)? {
        eprintln!("Error: 'git add' failed");
        return Ok(1);
    }

    println!(
        "Refreshed {} file{}",
        encrypted_files.len(),
        if encrypted_files.len() == 1 { "" } else { "s" }
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::read_passphrase_file;

    /// The entire file content is the passphrase, including a
    /// trailing newline, like `sq key generate --new-password-file`.
    #[test]
    fn passphrase_file_uses_entire_content() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "ssq-test-passphrase-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        // A file written by `echo`/an editor ends with a newline; the
        // newline is part of the passphrase.
        let with_newline = dir.join("with-newline");
        std::fs::write(&with_newline, "sekrit\n").map_err(|e| e.to_string())?;
        assert_eq!(
            read_passphrase_file(&with_newline.to_string_lossy()).map_err(|e| format!("{:?}", e))?,
            "sekrit\n"
        );

        // A file without a trailing newline (`printf '%s' ...`) is
        // used verbatim.
        let without_newline = dir.join("without-newline");
        std::fs::write(&without_newline, "sekrit").map_err(|e| e.to_string())?;
        assert_eq!(
            read_passphrase_file(&without_newline.to_string_lossy())
                .map_err(|e| format!("{:?}", e))?,
            "sekrit"
        );

        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }
}
