//! Git attribute helpers (filter/diff attributes, encrypted blobs).

use crate::commands::AppError;
use crate::process::{
    exec_command_capture, exec_command_with_input_capture, successful_exit,
};

use super::{attribute_name, get_path_to_top};

pub fn is_git_file_mode(mode: &str) -> bool {
    match u32::from_str_radix(mode, 8) {
        Ok(m) => (m & 0o170000) == 0o100000,
        Err(_) => false,
    }
}

/// Returns the filter and diff attributes of a file as a pair.
///
/// Port of the C++ get_file_attributes(filename): runs
/// `git check-attr filter diff -- filename` and parses the
/// "filename: attr_name: attr_value" lines from the right, since the
/// filename itself may contain ": ".
pub fn get_file_attributes(filename: &str) -> Result<(String, String), AppError> {
    let args = vec![
        "git".to_string(),
        "check-attr".to_string(),
        "filter".to_string(),
        "diff".to_string(),
        "--".to_string(),
        filename.to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git check-attr' failed - is this a Git repository?".to_string(),
        ));
    }

    let mut filter_attr = String::new();
    let mut diff_attr = String::new();
    for line in String::from_utf8_lossy(&output).lines() {
        // Example output: "filename: filter: ssq"
        let Some(value_pos) = line.rfind(": ") else { continue };
        if value_pos == 0 {
            continue;
        }
        let Some(name_pos) = line[..value_pos].rfind(": ") else { continue };
        let attr_name = &line[name_pos + 2..value_pos];
        let attr_value = &line[value_pos + 2..];
        if attr_value != "unspecified" && attr_value != "unset" && attr_value != "set" {
            if attr_name == "filter" {
                filter_attr = attr_value.to_string();
            } else if attr_name == "diff" {
                diff_attr = attr_value.to_string();
            }
        }
    }
    Ok((filter_attr, diff_attr))
}

/// Whether the blob with the given object id starts with the ssq
/// magic number (i.e. is encrypted).
///
/// Port of the C++ check_if_blob_is_encrypted (git cat-file blob).
pub fn check_if_blob_is_encrypted(object_id: &str) -> Result<bool, AppError> {
    let args = vec![
        "git".to_string(),
        "cat-file".to_string(),
        "blob".to_string(),
        object_id.to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git cat-file' failed - is this a Git repository?".to_string(),
        ));
    }
    Ok(output.len() >= crate::crypto::MAGIC.len() && &output[..crate::crypto::MAGIC.len()] == crate::crypto::MAGIC)
}

/// Whether the staged version of the given file is encrypted.
///
/// Port of the C++ check_if_file_is_encrypted (git ls-files -sz).
pub fn check_if_file_is_encrypted(filename: &str) -> Result<bool, AppError> {
    let args = vec![
        "git".to_string(),
        "ls-files".to_string(),
        "-sz".to_string(),
        "--".to_string(),
        filename.to_string(),
    ];
    let (status, output) = exec_command_capture(&args)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git ls-files' failed - is this a Git repository?".to_string(),
        ));
    }
    let mut fields = output
        .split(|&b| b == b' ' || b == b'\t' || b == 0)
        .filter(|f| !f.is_empty());
    let (Some(_mode), Some(object_id)) = (fields.next(), fields.next()) else {
        return Ok(false);
    };
    check_if_blob_is_encrypted(&String::from_utf8_lossy(object_id))
}

/// Collects tracked files with the given ssq filter attribute.
///
/// Port of C++ get_encrypted_files (which uses a `git ls-files -csz`
/// coprocess piped into `git check-attr --stdin -z`).
pub fn get_encrypted_files(files: &mut Vec<String>) -> Result<(), AppError> {
    let path_to_top = get_path_to_top()?;
    let mut ls_files_command = vec![
        "git".to_string(),
        "ls-files".to_string(),
        "-csz".to_string(),
        "--".to_string(),
    ];
    if !path_to_top.is_empty() {
        ls_files_command.push(path_to_top);
    }
    let (status, output) = exec_command_capture(&ls_files_command)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git ls-files' failed - is this a Git repository?".to_string(),
        ));
    }

    // Parse records: "mode oid stage\tfilename\0"
    let mut filenames: Vec<String> = Vec::new();
    for record in output.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let mut fields = record.splitn(4, |&b| b == b' ' || b == b'\t');
        let (Some(mode), Some(_oid), Some(_stage), Some(filename)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let mode = String::from_utf8_lossy(mode);
        if !is_git_file_mode(&mode) {
            continue;
        }
        filenames.push(String::from_utf8_lossy(filename).into_owned());
    }

    if filenames.is_empty() {
        return Ok(());
    }

    // git check-attr --stdin -z filter diff
    let mut input = Vec::new();
    for f in &filenames {
        input.extend_from_slice(f.as_bytes());
        input.push(0);
    }
    let check_attr_command = vec![
        "git".to_string(),
        "check-attr".to_string(),
        "--stdin".to_string(),
        "-z".to_string(),
        "filter".to_string(),
        "diff".to_string(),
    ];
    let (status, attr_output) = exec_command_with_input_capture(&check_attr_command, &input)?;
    if !successful_exit(status) {
        return Err(AppError::Error(
            "'git check-attr' failed - is this a Git repository?".to_string(),
        ));
    }

    // Output: per file, per attr: file\0attr\0value\0
    let fields: Vec<&[u8]> = attr_output.split(|&b| b == 0).collect();
    let attr_name = attribute_name();
    for i in 0..filenames.len() {
        let base = i * 6;
        if base + 6 > fields.len() {
            break;
        }
        // fields[base] = filename, fields[base+1] = "filter", fields[base+2] = value
        let filter_value = fields[base + 2];
        if filter_value != b"unspecified" && filter_value != b"unset" && filter_value != b"set" {
            if filter_value == attr_name.as_bytes() {
                files.push(filenames[i].clone());
            }
        }
    }
    Ok(())
}