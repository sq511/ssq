//! Git configuration, paths and batched operations.
//!
//! Attribute helpers (check-attr, encrypted blobs) live in the
//! `attributes` submodule and are re-exported here.

pub mod attributes;

pub use attributes::{
    check_if_blob_is_encrypted, check_if_file_is_encrypted, get_encrypted_files,
    get_file_attributes, is_git_file_mode,
};

use crate::commands::AppError;
use crate::process::{
    exec_command, exec_command_capture, escape_shell_arg, our_exe_path, successful_exit,
};

pub fn attribute_name() -> String {
    "ssq".to_string()
}

pub fn git_config(name: &str, value: &str) -> Result<(), AppError> {
    let args = vec![
        "git".to_string(),
        "config".to_string(),
        name.to_string(),
        value.to_string(),
    ];
    if !successful_exit(exec_command(&args)?) {
        return Err(AppError::Error("'git config' failed".to_string()));
    }
    Ok(())
}

pub fn git_has_config(name: &str) -> Result<bool, AppError> {
    let args = vec![
        "git".to_string(),
        "config".to_string(),
        "--get-all".to_string(),
        name.to_string(),
    ];
    let (status, _) = exec_command_capture(&args)?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(AppError::Error("'git config' failed".to_string())),
    }
}

pub fn git_deconfig(name: &str) -> Result<(), AppError> {
    let args = vec![
        "git".to_string(),
        "config".to_string(),
        "--remove-section".to_string(),
        name.to_string(),
    ];
    if !successful_exit(exec_command(&args)?) {
        return Err(AppError::Error("'git config' failed".to_string()));
    }
    Ok(())
}

pub fn get_git_config(name: &str) -> Result<String, AppError> {
    let args = vec![
        "git".to_string(),
        "config".to_string(),
        "--get".to_string(),
        name.to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(format!(
            "'git config' missing value for key '{}'",
            name
        )));
    }
    Ok(String::from_utf8_lossy(&output).trim_end_matches('\n').to_string())
}

pub fn configure_git_filters() -> Result<(), AppError> {
    let escaped_ssq_path = escape_shell_arg(&our_exe_path());
    let attr = attribute_name();
    git_config(
        &format!("filter.{}.smudge", attr),
        &format!("{} smudge", escaped_ssq_path),
    )?;
    git_config(
        &format!("filter.{}.clean", attr),
        &format!("{} clean", escaped_ssq_path),
    )?;
    git_config(&format!("filter.{}.required", attr), "true")?;
    git_config(
        &format!("diff.{}.textconv", attr),
        &format!("{} diff", escaped_ssq_path),
    )?;
    Ok(())
}

pub fn deconfigure_git_filters() -> Result<(), AppError> {
    let attr = attribute_name();
    let filter_section = format!("filter.{}", attr);
    if git_has_config(&format!("{}.smudge", filter_section))?
        || git_has_config(&format!("{}.clean", filter_section))?
        || git_has_config(&format!("{}.required", filter_section))?
    {
        git_deconfig(&filter_section)?;
    }
    let diff_section = format!("diff.{}", attr);
    if git_has_config(&format!("{}.textconv", diff_section))? {
        git_deconfig(&diff_section)?;
    }
    Ok(())
}

/// .git/ssq
pub fn get_internal_state_path() -> Result<String, AppError> {
    let args = vec![
        "git".to_string(),
        "rev-parse".to_string(),
        "--git-dir".to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git rev-parse --git-dir' failed - is this a Git repository?".to_string(),
        ));
    }
    let path = String::from_utf8_lossy(&output).trim_end_matches('\n').to_string();
    Ok(format!("{}/ssq", path))
}

pub fn get_internal_key_path() -> Result<String, AppError> {
    Ok(format!("{}/key", get_internal_state_path()?))
}

/// <toplevel>/.ssq (or configured ssq.repoStateDir)
pub fn get_repo_state_path() -> Result<String, AppError> {
    let args = vec![
        "git".to_string(),
        "rev-parse".to_string(),
        "--show-toplevel".to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git rev-parse --show-toplevel' failed - is this a Git repository?".to_string(),
        ));
    }
    let mut path = String::from_utf8_lossy(&output).trim_end_matches('\n').to_string();
    if path.is_empty() {
        return Err(AppError::Error(
            "Could not determine Git working tree - is this a non-bare repo?".to_string(),
        ));
    }
    if git_has_config("ssq.repoStateDir")? {
        let repo_state_dir = get_git_config("ssq.repoStateDir")?;
        path.push('/');
        path.push_str(&repo_state_dir);
    } else {
        path.push_str("/.ssq");
    }
    Ok(path)
}

pub fn get_repo_keys_path() -> Result<String, AppError> {
    Ok(format!("{}/keys", get_repo_state_path()?))
}

/// git rev-parse --show-cdup
pub fn get_path_to_top() -> Result<String, AppError> {
    let args = vec![
        "git".to_string(),
        "rev-parse".to_string(),
        "--show-cdup".to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git rev-parse --show-cdup' failed - is this a Git repository?".to_string(),
        ));
    }
    Ok(String::from_utf8_lossy(&output).trim_end_matches('\n').to_string())
}

/// git status -uno --porcelain; returns output (empty if clean)
pub fn get_git_status() -> Result<String, AppError> {
    let args = vec![
        "git".to_string(),
        "status".to_string(),
        "-uno".to_string(),
        "--porcelain".to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git status' failed - is this a Git repository?".to_string(),
        ));
    }
    Ok(String::from_utf8_lossy(&output).to_string())
}

const GIT_CHECKOUT_BATCH_SIZE: usize = 100;

pub fn git_checkout(paths: &[String]) -> Result<bool, AppError> {
    let mut begin = 0;
    while paths.len() - begin >= GIT_CHECKOUT_BATCH_SIZE {
        if !git_checkout_batch(&paths[begin..begin + GIT_CHECKOUT_BATCH_SIZE])? {
            return Ok(false);
        }
        begin += GIT_CHECKOUT_BATCH_SIZE;
    }
    git_checkout_batch(&paths[begin..])
}

fn git_checkout_batch(paths: &[String]) -> Result<bool, AppError> {
    if paths.is_empty() {
        return Ok(true);
    }
    let mut args = vec!["git".to_string(), "checkout".to_string(), "--".to_string()];
    args.extend_from_slice(paths);
    Ok(successful_exit(exec_command(&args)?))
}

/// git add -- paths, batched by 100 like git_checkout.
pub fn git_add(paths: &[String]) -> Result<bool, AppError> {
    let mut begin = 0;
    while paths.len() - begin >= GIT_CHECKOUT_BATCH_SIZE {
        if !git_add_batch(&paths[begin..begin + GIT_CHECKOUT_BATCH_SIZE])? {
            return Ok(false);
        }
        begin += GIT_CHECKOUT_BATCH_SIZE;
    }
    git_add_batch(&paths[begin..])
}

fn git_add_batch(paths: &[String]) -> Result<bool, AppError> {
    if paths.is_empty() {
        return Ok(true);
    }
    let mut args = vec!["git".to_string(), "add".to_string(), "--".to_string()];
    args.extend_from_slice(paths);
    Ok(successful_exit(exec_command(&args)?))
}