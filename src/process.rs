//! Process and filesystem helpers.
//!
//! Spawning commands (usually git), capturing their output, and small
//! filesystem utilities.  Port of util.cpp/util-unix.cpp.

use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};

use crate::commands::AppError;

pub fn exec_command(args: &[String]) -> Result<ExitStatus, AppError> {
    Command::new(&args[0])
        .args(&args[1..])
        .status()
        .map_err(|e| AppError::Error(format!("failed to execute '{}': {}", args[0], e)))
}

/// Like C++ exec_command(args, output): captures stdout, inherits stderr.
pub fn exec_command_capture(args: &[String]) -> Result<(ExitStatus, Vec<u8>), AppError> {
    let mut child = Command::new(&args[0])
        .args(&args[1..])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Error(format!("failed to execute '{}': {}", args[0], e)))?;
    let mut out = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut out)
        .map_err(|e| AppError::Error(format!("failed to read output of '{}': {}", args[0], e)))?;
    let status = child
        .wait()
        .map_err(|e| AppError::Error(format!("failed to wait for '{}': {}", args[0], e)))?;
    Ok((status, out))
}

pub fn exec_command_with_input_capture(
    args: &[String],
    input: &[u8],
) -> Result<(ExitStatus, Vec<u8>), AppError> {
    let mut child = Command::new(&args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Error(format!("failed to execute '{}': {}", args[0], e)))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input)
        .map_err(|e| AppError::Error(format!("failed to write to '{}': {}", args[0], e)))?;
    let mut out = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut out)
        .map_err(|e| AppError::Error(format!("failed to read output of '{}': {}", args[0], e)))?;
    let status = child
        .wait()
        .map_err(|e| AppError::Error(format!("failed to wait for '{}': {}", args[0], e)))?;
    Ok((status, out))
}

pub fn successful_exit(status: ExitStatus) -> bool {
    status.code() == Some(0)
}

pub fn escape_shell_arg(s: &str) -> String {
    let mut new_str = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' || c == '$' || c == '`' {
            new_str.push('\\');
        }
        new_str.push(c);
    }
    new_str.push('"');
    new_str
}

/// Creates all parent directories of `path` (not the final component).
pub fn mkdir_parent(path: &str) -> Result<(), AppError> {
    let bytes = path.as_bytes();
    let mut slash = 1;
    while let Some(rel) = bytes[slash..].iter().position(|&b| b == b'/') {
        let pos = slash + rel;
        let prefix = &path[..pos];
        match std::fs::metadata(prefix) {
            Ok(m) => {
                if !m.is_dir() {
                    return Err(AppError::Error(format!(
                        "mkdir_parent: {}: Not a directory",
                        prefix
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(prefix)
                    .map_err(|e| AppError::Error(format!("mkdir: {}: {}", prefix, e)))?;
            }
            Err(e) => {
                return Err(AppError::Error(format!(
                    "mkdir_parent: {}: {}",
                    prefix, e
                )));
            }
        }
        slash = pos + 1;
    }
    Ok(())
}

pub fn our_exe_path() -> String {
    let argv0 = crate::ARGV0.get().cloned().unwrap_or_default();
    if argv0.starts_with('/') {
        // absolute path
        argv0
    } else if argv0.contains('/') {
        // relative path - resolve
        match std::fs::canonicalize(&argv0) {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => argv0,
        }
    } else {
        // bare filename - not much we can do
        argv0
    }
}

pub fn touch_file(filename: &str) -> Result<(), AppError> {
    match std::fs::File::open(filename) {
        Ok(f) => {
            f.set_modified(std::time::SystemTime::now())
                .map_err(|e| AppError::Error(format!("utimes: {}: {}", filename, e)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AppError::Error(format!("utimes: {}: {}", filename, e))),
    }
}

pub fn remove_file(filename: &str) -> Result<(), AppError> {
    match std::fs::remove_file(filename) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AppError::Error(format!("unlink: {}: {}", filename, e))),
    }
}

/// Sorted directory listing, excluding "." and "..".
pub fn get_directory_contents(path: &str) -> Result<Vec<String>, AppError> {
    let mut contents: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(path)
        .map_err(|e| AppError::Error(format!("opendir: {}: {}", path, e)))?
    {
        let entry = entry.map_err(|e| AppError::Error(format!("readdir: {}: {}", path, e)))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            contents.push(name);
        }
    }
    contents.sort();
    Ok(contents)
}