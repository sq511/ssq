//! ssq: transparent file encryption in git.
//!
//! A rewrite of git-crypt with its own file format (v2) and the
//! Sequoia key store instead of GPG.

mod commands;
mod crypto;
mod git;
mod key;
mod parse_options;
mod process;
mod store;

use std::io::Write;
use std::sync::OnceLock;

pub static ARGV0: OnceLock<String> = OnceLock::new();

fn print_usage(out: &mut dyn std::io::Write) {
    let argv0 = ARGV0.get().cloned().unwrap_or_else(|| "ssq".to_string());
    let _ = writeln!(out, "Usage: {} COMMAND [ARGS ...]", argv0);
    let _ = writeln!(out);
    let _ = writeln!(out, "Common commands:");
    let _ = writeln!(out, "  init                 generate a key and prepare repo to use ssq");
    let _ = writeln!(out, "  status               display which files are encrypted");
    let _ = writeln!(out, "  lock                 de-configure ssq and re-encrypt files in work tree");
    let _ = writeln!(out, "  refresh              re-encrypt files with the latest key");
    let _ = writeln!(out);
    let _ = writeln!(out, "Sequoia commands:");
    let _ = writeln!(out, "  add-gpg-user USERID  add the user with the given OpenPGP user ID as a collaborator");
    let _ = writeln!(out, "  rm-gpg-user USERID   remove the user with the given OpenPGP user ID as a collaborator");
    let _ = writeln!(out, "  ls-gpg-users         list the OpenPGP user IDs of all collaborators");
    let _ = writeln!(out, "  unlock               decrypt this repo using the in-repo OpenPGP-encrypted key");
    let _ = writeln!(out);
    let _ = writeln!(out, "Symmetric key commands:");
    let _ = writeln!(out, "  export-key FILE      export this repo's symmetric key to the given file");
    let _ = writeln!(out, "  unlock KEYFILE       decrypt this repo using the given symmetric key");
    let _ = writeln!(out, "  keygen KEYFILE       generate a ssq key in the given file");
    let _ = writeln!(out);
    let _ = writeln!(out, "See 'ssq help COMMAND' for more information on a specific command.");
}

fn print_version(out: &mut dyn std::io::Write) {
    let _ = writeln!(out, "ssq {}", env!("CARGO_PKG_VERSION"));
}

fn help(args: &[String]) -> i32 {
    if args.is_empty() {
        print_usage(&mut std::io::stdout().lock());
    } else {
        match commands::help_for_command(&args[0]) {
            Some(help) => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(help.as_bytes());
            }
            None => {
                eprintln!(
                    "Error: '{}' is not a ssq command. See 'ssq help'.",
                    args[0]
                );
                return 1;
            }
        }
    }
    0
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let _ = ARGV0.set(args.first().cloned().unwrap_or_else(|| "ssq".to_string()));

    /*
     * Parse command line arguments
     */
    let mut arg_index = 1;
    while arg_index < args.len() && args[arg_index].starts_with('-') {
        if args[arg_index] == "--help" {
            print_usage(&mut std::io::stderr().lock());
            return 0;
        } else if args[arg_index] == "--version" {
            print_version(&mut std::io::stderr().lock());
            return 0;
        } else if args[arg_index] == "--" {
            arg_index += 1;
            break;
        } else {
            eprintln!("{}: {}: Unknown option", args[0], args[arg_index]);
            print_usage(&mut std::io::stderr().lock());
            return 2;
        }
    }

    let Some(command) = args.get(arg_index) else {
        print_usage(&mut std::io::stderr().lock());
        return 2;
    };
    let cmd_args: Vec<String> = args[arg_index + 1..].to_vec();

    /*
     * Pass off to command handler
     */
    let result = match command.as_str() {
        "help" => Ok(help(&cmd_args)),
        "version" => {
            print_version(&mut std::io::stdout().lock());
            Ok(0)
        }
        "init" => commands::init(&cmd_args),
        "unlock" => commands::unlock(&cmd_args),
        "lock" => commands::lock(&cmd_args),
        "add-gpg-user" => commands::add_gpg_user(&cmd_args),
        "rm-gpg-user" => commands::rm_gpg_user(&cmd_args),
        "ls-gpg-users" => commands::ls_gpg_users(&cmd_args),
        "export-key" => commands::export_key(&cmd_args),
        "keygen" => commands::keygen(&cmd_args),
        "refresh" => commands::refresh(&cmd_args),
        "status" => commands::status(&cmd_args),
        // Plumbing commands (executed by git, not by user):
        "clean" => commands::clean(&cmd_args),
        "smudge" => commands::smudge(&cmd_args),
        "diff" => commands::diff(&cmd_args),
        _ => {
            eprintln!(
                "Error: '{}' is not a ssq command. See 'ssq help'.",
                command
            );
            return 2;
        }
    };

    match result {
        Ok(code) => code,
        Err(commands::AppError::OptionError { option_name, message }) => {
            eprintln!("ssq: Error: {}: {}", option_name, message);
            if let Some(help) = commands::help_for_command(command) {
                eprint!("{}", help);
            }
            2
        }
        Err(commands::AppError::Error(message)) => {
            eprintln!("ssq: Error: {}", message);
            1
        }
        Err(commands::AppError::GpgError(message)) => {
            eprintln!("ssq: GPG error: {}", message);
            1
        }
        Err(commands::AppError::KeyFileIncompatible) => {
            eprintln!(
                "ssq: This repository contains a incompatible key file.  Please upgrade ssq."
            );
            1
        }
        Err(commands::AppError::KeyFileMalformed) => {
            eprintln!(
                "ssq: This repository contains a malformed key file.  It may be corrupted."
            );
            1
        }
    }
}

fn main() {
    std::process::exit(run());
}