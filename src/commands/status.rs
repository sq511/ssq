//! status command.

use super::AppError;
use crate::git::{
    self, attribute_name, check_if_blob_is_encrypted, check_if_file_is_encrypted,
    get_file_attributes, get_path_to_top, is_git_file_mode,
};
use crate::parse_options::{parse_options, OptionDef};
use crate::process::{exec_command_capture, successful_exit, touch_file};

fn is_ws_byte(c: &u8) -> bool {
    *c == b' ' || *c == b'\t'
}

fn trim_start_ws(mut b: &[u8]) -> &[u8] {
    while let Some((first, rest)) = b.split_first() {
        if *first == b' ' || *first == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    b
}

/// Parses `git ls-files -cotsz` output into (tag, mode, object_id,
/// filename) tuples.  mode and object_id are empty for untracked
/// ("?") entries.
///
/// Port of the C++ parsing in status_command.  Records look like
/// "H 100644 <oid> 0\t<filename>\0" (tag "?" for untracked files),
/// and the filename may contain spaces.
fn parse_ls_files_cotsz(output: &[u8]) -> Vec<(String, String, String, String)> {
    let mut entries = Vec::new();
    for record in output.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let mut fields = record.splitn(2, is_ws_byte);
        let (Some(tag), Some(rest)) = (fields.next(), fields.next()) else {
            continue;
        };
        if tag == b"?" {
            // "? FILENAME" - untracked file
            let filename = String::from_utf8_lossy(trim_start_ws(rest)).into_owned();
            entries.push((
                String::from_utf8_lossy(tag).into_owned(),
                String::new(),
                String::new(),
                filename,
            ));
        } else {
            // "TAG MODE OBJECT_ID STAGE\tFILENAME"
            let mut fields = trim_start_ws(rest).splitn(3, is_ws_byte);
            let (Some(mode), Some(object_id)) = (fields.next(), fields.next()) else {
                continue;
            };
            let tail = fields.next().unwrap_or_default(); // "STAGE\tFILENAME"
            let filename = match tail.splitn(2, is_ws_byte).nth(1) {
                Some(name) => trim_start_ws(name),
                None => tail,
            };
            entries.push((
                String::from_utf8_lossy(tag).into_owned(),
                String::from_utf8_lossy(mode).into_owned(),
                String::from_utf8_lossy(object_id).into_owned(),
                String::from_utf8_lossy(filename).into_owned(),
            ));
        }
    }
    entries
}

pub fn help_status() -> String {
    "Usage: ssq status [OPTIONS] [FILE ...]\n\n    -e             Show encrypted files only\n    -u             Show unencrypted files only\n    -f, --fix      Fix problems with the repository\n\n".to_string()
}

pub fn status(args: &[String]) -> Result<i32, AppError> {
    let defs = [
        OptionDef { name: "-r", canonical: "repo-status", takes_value: false },
        OptionDef { name: "-e", canonical: "encrypted-only", takes_value: false },
        OptionDef { name: "-u", canonical: "unencrypted-only", takes_value: false },
        OptionDef { name: "-f", canonical: "fix", takes_value: false },
        OptionDef { name: "--fix", canonical: "fix", takes_value: false },
        OptionDef { name: "-z", canonical: "machine-output", takes_value: false },
    ];
    let (argi, options) = parse_options(args, &defs)?;
    let repo_status_only = options.is_set("repo-status");
    let show_encrypted_only = options.is_set("encrypted-only");
    let show_unencrypted_only = options.is_set("unencrypted-only");
    let fix_problems = options.is_set("fix");
    let machine_output = options.is_set("machine-output");

    if repo_status_only {
        if show_encrypted_only || show_unencrypted_only {
            eprintln!("Error: -e and -u options cannot be used with -r");
            return Ok(2);
        }
        if fix_problems {
            eprintln!("Error: -f option cannot be used with -r");
            return Ok(2);
        }
        if args.len() - argi != 0 {
            eprintln!("Error: filenames cannot be specified when -r is used");
            return Ok(2);
        }
    }
    if show_encrypted_only && show_unencrypted_only {
        eprintln!("Error: -e and -u options are mutually exclusive");
        return Ok(2);
    }
    if fix_problems && (show_encrypted_only || show_unencrypted_only) {
        eprintln!("Error: -e and -u options cannot be used with -f");
        return Ok(2);
    }
    if machine_output {
        eprintln!("Sorry, machine-parseable output is not yet implemented");
        return Ok(2);
    }
    if args.len() - argi == 0 && repo_status_only {
        return Ok(0);
    }

    // git ls-files -cotsz --exclude-standard -- [path_to_top | FILE ...]
    let mut ls_args = vec![
        "git".to_string(),
        "ls-files".to_string(),
        "-cotsz".to_string(),
        "--exclude-standard".to_string(),
        "--".to_string(),
    ];
    if args.len() - argi == 0 {
        let path_to_top = get_path_to_top()?;
        if !path_to_top.is_empty() {
            ls_args.push(path_to_top);
        }
    } else {
        ls_args.extend_from_slice(&args[argi..]);
    }
    let (ls_status, output) = exec_command_capture(&ls_args)?;
    if !successful_exit(ls_status) {
        return Err(AppError::Error(
            "'git ls-files' failed - is this a Git repository?".to_string(),
        ));
    }

    let mut attribute_errors = false;
    let mut unencrypted_blob_errors = false;
    let mut nbr_of_fixed_blobs: u32 = 0;
    let mut nbr_of_fix_errors: u32 = 0;

    for (tag, mode, object_id, filename) in parse_ls_files_cotsz(&output) {
        if tag != "?" && !is_git_file_mode(&mode) {
            continue;
        }

        let (filter_attr, diff_attr) = get_file_attributes(&filename)?;

        if filter_attr == attribute_name() {
            // File is encrypted
            let blob_is_unencrypted =
                !object_id.is_empty() && !check_if_blob_is_encrypted(&object_id)?;

            if fix_problems && blob_is_unencrypted {
                if !std::path::Path::new(&filename).exists() {
                    eprintln!("Error: {}: cannot stage encrypted version because not present in working tree - please 'git rm' or 'git checkout' it", filename);
                    nbr_of_fix_errors += 1;
                } else {
                    touch_file(&filename)?;
                    if !git::git_add(&[filename.clone()])? {
                        return Err(AppError::Error("'git-add' failed".to_string()));
                    }
                    if check_if_file_is_encrypted(&filename)? {
                        println!("{}: staged encrypted version", filename);
                        nbr_of_fixed_blobs += 1;
                    } else {
                        eprintln!("Error: {}: still unencrypted even after staging", filename);
                        nbr_of_fix_errors += 1;
                    }
                }
            } else if !fix_problems && !show_unencrypted_only {
                // TODO: output the key name used to encrypt this file
                print!("    encrypted: {}", filename);
                if diff_attr != filter_attr {
                    print!(" *** WARNING: diff={} attribute not set ***", filter_attr);
                    attribute_errors = true;
                }
                if blob_is_unencrypted {
                    print!(" *** WARNING: staged/committed version is NOT ENCRYPTED! ***");
                    unencrypted_blob_errors = true;
                }
                println!();
            }
        } else if !fix_problems && !show_encrypted_only {
            // File not encrypted
            println!("not encrypted: {}", filename);
        }
    }

    let mut exit_status = 0;

    if attribute_errors {
        println!();
        println!("Warning: one or more files has a ssq filter attribute but not a");
        println!("corresponding ssq diff attribute.  For proper 'git diff' operation");
        println!("you should fix the .gitattributes file to specify the correct diff attribute.");
        println!("Consult the ssq documentation for help.");
        exit_status = 1;
    }
    if unencrypted_blob_errors {
        println!();
        println!("Warning: one or more files is marked for encryption via .gitattributes but");
        println!("was staged and/or committed before the .gitattributes file was in effect.");
        println!("Run 'ssq status' with the '-f' option to stage an encrypted version.");
        exit_status = 1;
    }
    if nbr_of_fixed_blobs != 0 {
        println!(
            "Staged {} encrypted file{}.",
            nbr_of_fixed_blobs,
            if nbr_of_fixed_blobs != 1 { "s" } else { "" }
        );
        println!("Warning: if these files were previously committed, unencrypted versions still exist in the repository's history.");
    }
    if nbr_of_fix_errors != 0 {
        println!(
            "Unable to stage {} file{}.",
            nbr_of_fix_errors,
            if nbr_of_fix_errors != 1 { "s" } else { "" }
        );
        exit_status = 1;
    }

    Ok(exit_status)
}