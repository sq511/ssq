//! Command line option parsing.
//!
//! Port of the original C++ parse_options.cpp.

use std::collections::{HashMap, HashSet};

pub struct OptionError {
    pub option_name: String,
    pub message: String,
}

pub struct OptionDef {
    pub name: &'static str,
    /// Canonical name used to look up the value/flag (e.g. both "-f"
    /// and "--force" map to "force").
    pub canonical: &'static str,
    pub takes_value: bool,
}

#[derive(Default)]
pub struct ParsedOptions {
    values: HashMap<String, String>,
    flags: HashSet<String>,
}

impl ParsedOptions {
    pub fn value(&self, canonical: &str) -> Option<&str> {
        self.values.get(canonical).map(|s| s.as_str())
    }

    pub fn is_set(&self, canonical: &str) -> bool {
        self.flags.contains(canonical)
    }
}

fn find_option<'a>(defs: &'a [OptionDef], name: &str) -> Option<&'a OptionDef> {
    defs.iter().find(|def| def.name == name)
}

/// Parses options at the beginning of `args`, returning the index of
/// the first non-option argument and the parsed options.
pub fn parse_options(
    args: &[String],
    defs: &[OptionDef],
) -> Result<(usize, ParsedOptions), OptionError> {
    let mut options = ParsedOptions::default();
    let mut argi = 0;

    while argi < args.len() && args[argi].starts_with('-') && args[argi].len() > 1 {
        if args[argi] == "--" {
            argi += 1;
            break;
        } else if args[argi].starts_with("--") {
            // Long option, possibly with =value
            let arg = &args[argi];
            let (option_name, option_value) = match arg.find('=') {
                Some(eq) => (arg[..eq].to_string(), Some(arg[eq + 1..].to_string())),
                None => (arg.clone(), None),
            };
            argi += 1;

            let def = match find_option(defs, &option_name) {
                Some(def) => def,
                None => {
                    return Err(OptionError {
                        option_name,
                        message: "Invalid option".to_string(),
                    });
                }
            };

            if def.takes_value {
                let value = if let Some(v) = option_value {
                    v
                } else {
                    if argi >= args.len() {
                        return Err(OptionError {
                            option_name,
                            message: "Option requires a value".to_string(),
                        });
                    }
                    let v = args[argi].clone();
                    argi += 1;
                    v
                };
                options.values.insert(def.canonical.to_string(), value);
            } else {
                if option_value.is_some() {
                    return Err(OptionError {
                        option_name,
                        message: "Option takes no value".to_string(),
                    });
                }
                options.flags.insert(def.canonical.to_string());
            }
        } else {
            // Short option(s), possibly bundled
            let arg = args[argi].clone();
            argi += 1;
            let mut chars = arg[1..].chars().peekable();
            while let Some(c) = chars.next() {
                let option_name = format!("-{}", c);
                let def = match find_option(defs, &option_name) {
                    Some(def) => def,
                    None => {
                        return Err(OptionError {
                            option_name,
                            message: "Invalid option".to_string(),
                        });
                    }
                };
                if def.takes_value {
                    let rest: String = chars.collect();
                    let value = if !rest.is_empty() {
                        rest
                    } else {
                        if argi >= args.len() {
                            return Err(OptionError {
                                option_name,
                                message: "Option requires a value".to_string(),
                            });
                        }
                        let v = args[argi].clone();
                        argi += 1;
                        v
                    };
                    options.values.insert(def.canonical.to_string(), value);
                    break;
                } else {
                    options.flags.insert(def.canonical.to_string());
                }
            }
        }
    }

    Ok((argi, options))
}