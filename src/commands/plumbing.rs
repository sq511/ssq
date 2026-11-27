//! Plumbing commands (clean/smudge/diff), executed by git filters.

use std::io::{Read, Write};

use super::{load_key, AppError};
use crate::crypto::{self, FileKeys, HEADER_LEN, KEY_VERSION, MAGIC, NONCE_LEN};
use crate::key::KeyFile;
use crate::parse_options::{parse_options, OptionDef};

const MAX_CRYPT_BYTES: u64 = crypto::MAX_CRYPT_BYTES;

fn parse_plumbing_options(
    key_file: &mut Option<String>,
    args: &[String],
) -> Result<usize, AppError> {
    let defs = [OptionDef { name: "--key-file", canonical: "key-file", takes_value: true }];
    let (argi, options) = parse_options(args, &defs)?;
    *key_file = options.value("key-file").map(|s| s.to_string());
    Ok(argi)
}

/// Encrypt contents of stdin and write to stdout.
pub fn clean(args: &[String]) -> Result<i32, AppError> {
    let mut key_path: Option<String> = None;

    let argi = parse_plumbing_options(&mut key_path, args)?;
    if args.len() - argi != 0 {
        eprintln!("Usage: ssq clean [--key-file=PATH]");
        return Ok(2);
    }

    let mut key_file = KeyFile::new();
    load_key(&mut key_file, key_path.as_deref())?;

    // GCM-SIV needs the whole plaintext up front to compute the tag.
    let mut file_contents: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 1024];
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    loop {
        let bytes_read = match stdin.read(&mut buffer) {
            Ok(n) => n,
            Err(e) => return Err(AppError::Error(format!("read: {}", e))),
        };
        if bytes_read == 0 {
            break;
        }
        if file_contents.len() as u64 + bytes_read as u64 > MAX_CRYPT_BYTES {
            eprintln!("ssq: error: file too long to encrypt securely");
            return Ok(1);
        }
        file_contents.extend_from_slice(&buffer[..bytes_read]);
    }

    let keys = FileKeys::from_master(key_file.master_key());
    let encrypted = match keys.encrypt(&file_contents) {
        Ok(e) => e,
        Err(e) => return Err(AppError::Error(format!("encrypt: {}", e))),
    };

    // Write header: magic, key version, then nonce || ciphertext || tag.
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    stdout
        .write_all(MAGIC)
        .map_err(|e| AppError::Error(format!("write: {}", e)))?;
    stdout
        .write_all(&KEY_VERSION.to_be_bytes())
        .map_err(|e| AppError::Error(format!("write: {}", e)))?;
    stdout
        .write_all(&encrypted)
        .map_err(|e| AppError::Error(format!("write: {}", e)))?;

    Ok(0)
}

fn read_fully(r: &mut dyn Read, buf: &mut [u8]) -> Result<usize, AppError> {
    let mut total = 0;
    while total < buf.len() {
        let n = r
            .read(&mut buf[total..])
            .map_err(|e| AppError::Error(format!("read: {}", e)))?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn decrypt_file_to_stdout(
    key_file: &KeyFile,
    header: &[u8],
    input: &mut dyn Read,
) -> Result<i32, AppError> {
    let key_version = crypto::load_be32(&header[MAGIC.len()..MAGIC.len() + 4]);
    if key_version != KEY_VERSION {
        eprintln!(
            "ssq: error: key version {} not available - please unlock with the latest version of the key.",
            key_version
        );
        return Ok(1);
    }
    let nonce: [u8; NONCE_LEN] = header[MAGIC.len() + 4..HEADER_LEN].try_into().unwrap();

    let mut ciphertext: Vec<u8> = Vec::new();
    input
        .read_to_end(&mut ciphertext)
        .map_err(|e| AppError::Error(format!("read: {}", e)))?;

    let keys = FileKeys::from_master(key_file.master_key());
    let plaintext = match keys.decrypt(&nonce, &ciphertext) {
        Ok(p) => p,
        Err(_) => {
            eprintln!("ssq: error: encrypted file has been tampered with!");
            return Ok(1);
        }
    };

    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    stdout
        .write_all(&plaintext)
        .map_err(|e| AppError::Error(format!("write: {}", e)))?;
    Ok(0)
}

/// Decrypt contents of stdin and write to stdout.
pub fn smudge(args: &[String]) -> Result<i32, AppError> {
    let mut key_path: Option<String> = None;

    let argi = parse_plumbing_options(&mut key_path, args)?;
    if args.len() - argi != 0 {
        eprintln!("Usage: ssq smudge [--key-file=PATH]");
        return Ok(2);
    }

    let mut key_file = KeyFile::new();
    load_key(&mut key_file, key_path.as_deref())?;

    // Read the header: magic, key version, nonce - and make sure it's
    // actually encrypted.
    let mut header = [0u8; HEADER_LEN];
    let mut stdin = std::io::stdin().lock();
    let header_len = read_fully(&mut stdin, &mut header)?;
    if header_len != HEADER_LEN || &header[..MAGIC.len()] != MAGIC {
        // File not encrypted - just copy it out to stdout
        eprintln!("ssq: Warning: file not encrypted");
        eprintln!("ssq: Run 'ssq status' to make sure all files are properly encrypted.");
        eprintln!("ssq: If 'ssq status' reports no problems, then an older version of");
        eprintln!("ssq: this file may be unencrypted in the repository's history.  If this");
        eprintln!("ssq: file contains sensitive information, you can use 'git filter-branch'");
        eprintln!("ssq: to remove its old versions from the history.");
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        stdout
            .write_all(&header[..header_len])
            .map_err(|e| AppError::Error(format!("write: {}", e)))?;
        std::io::copy(&mut stdin, &mut stdout)
            .map_err(|e| AppError::Error(format!("write: {}", e)))?;
        return Ok(0);
    }

    decrypt_file_to_stdout(&key_file, &header, &mut stdin)
}

pub fn diff(args: &[String]) -> Result<i32, AppError> {
    let mut key_path: Option<String> = None;

    let argi = parse_plumbing_options(&mut key_path, args)?;
    let filename = if args.len() - argi == 1 {
        Some(args[argi].clone())
    } else {
        eprintln!("Usage: ssq diff [--key-file=PATH] FILENAME");
        return Ok(2);
    };

    let mut key_file = KeyFile::new();
    load_key(&mut key_file, key_path.as_deref())?;

    let filename = filename.unwrap();
    let mut f = match std::fs::File::open(&filename) {
        Ok(f) => f,
        Err(_) => {
            eprintln!("ssq: {}: unable to open for reading", filename);
            return Ok(1);
        }
    };

    // Read the header: magic, key version, nonce - and determine if
    // it's actually encrypted.
    let mut header = [0u8; HEADER_LEN];
    let header_len = read_fully(&mut f, &mut header)?;
    if header_len != HEADER_LEN || &header[..MAGIC.len()] != MAGIC {
        // File not encrypted - just copy it out to stdout
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        stdout
            .write_all(&header[..header_len])
            .map_err(|e| AppError::Error(format!("write: {}", e)))?;
        std::io::copy(&mut f, &mut stdout)
            .map_err(|e| AppError::Error(format!("write: {}", e)))?;
        return Ok(0);
    }

    decrypt_file_to_stdout(&key_file, &header, &mut f)
}