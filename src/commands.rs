//! Command implementations.
//!
//! Dispatcher: error types, shared helpers and help lookup.  The
//! commands live in the submodules and are re-exported here so that
//! main.rs can call them as `commands::<name>`.

pub mod collaborators;
pub mod keys;
pub mod plumbing;
pub mod repo;
pub mod status;

pub use collaborators::{add_gpg_user, ls_gpg_users, rm_gpg_user};
pub use keys::{export_key, keygen};
pub use plumbing::{clean, diff, smudge};
pub use repo::{init, lock, refresh, unlock};
pub use status::status;

use crate::git::get_internal_key_path;
use crate::key::{KeyFile, KeyFileError};
use crate::parse_options::OptionError;

#[derive(Debug)]
pub enum AppError {
    Error(String),
    GpgError(String),
    OptionError { option_name: String, message: String },
    KeyFileIncompatible,
    KeyFileMalformed,
}

impl From<OptionError> for AppError {
    fn from(e: OptionError) -> Self {
        AppError::OptionError { option_name: e.option_name, message: e.message }
    }
}

pub fn key_file_error(e: KeyFileError) -> AppError {
    match e {
        KeyFileError::Malformed => AppError::KeyFileMalformed,
        KeyFileError::Incompatible => AppError::KeyFileIncompatible,
        KeyFileError::Io(msg) => AppError::Error(msg),
    }
}

fn load_key(
    key_file: &mut KeyFile,
    key_path: Option<&str>,
) -> Result<(), AppError> {
    if let Some(key_path) = key_path {
        let mut f = std::fs::File::open(key_path)
            .map_err(|_| AppError::Error(format!("Unable to open key file: {}", key_path)))?;
        key_file.load(&mut f).map_err(key_file_error)
    } else {
        let internal_key_path = get_internal_key_path()?;
        let mut f = std::fs::File::open(&internal_key_path).map_err(|_| {
            AppError::Error(
                "Unable to open key file - have you unlocked/initialized this repository yet?"
                    .to_string(),
            )
        })?;
        key_file.load(&mut f).map_err(key_file_error)
    }
}

pub fn help_for_command(command: &str) -> Option<String> {
    let help = match command {
        "init" => repo::help_init(),
        "unlock" => repo::help_unlock(),
        "lock" => repo::help_lock(),
        "add-gpg-user" => collaborators::help_add_gpg_user(),
        "rm-gpg-user" => collaborators::help_rm_gpg_user(),
        "ls-gpg-users" => collaborators::help_ls_gpg_users(),
        "export-key" => keys::help_export_key(),
        "keygen" => keys::help_keygen(),
        "refresh" => repo::help_refresh(),
        "status" => status::help_status(),
        _ => return None,
    };
    Some(help)
}