// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! SigmaOS-apt-key — manage the SigmaOS APT keyring.
//!
//! `apt-key [--keyring PATH] <command>`:
//!   list                      list all keys
//!   add <fingerprint> <trust> [comment]   trust: ultimate|full|marginal|never
//!   remove <fingerprint>
//!   trust <fingerprint> <trust>
//!   stats
//!
//! Keyring: `--keyring PATH`, `$SIGMAOS_APT_KEYRING`, else
//! `$XDG_STATE_HOME/sigmaos/apt-keyring.db` (default `~/.local/state/...`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use apt_key::{Keyring, Trust};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("apt-key: {msg}");
    ExitCode::FAILURE
}

const USAGE: &str = "usage: apt-key [--keyring PATH] <command>\n\
         \n\
         commands:\n\
         \x20 list                                   list keys\n\
         \x20 add <fingerprint> <trust> [comment]    add a key\n\
         \x20 remove <fingerprint>                   remove a key\n\
         \x20 trust <fingerprint> <trust>            change trust\n\
         \x20 stats                                  keyring statistics";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn split_args(args: &[String]) -> Result<(PathBuf, Vec<String>), ExitCode> {
    let mut path = std::env::var("SIGMAOS_APT_KEYRING")
        .map(PathBuf::from)
        .ok()
        .or_else(|| {
            std::env::var("XDG_STATE_HOME")
                .ok()
                .map(|d| PathBuf::from(d).join("sigmaos/apt-keyring.db"))
        })
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local/state/sigmaos/apt-keyring.db"))
        })
        .unwrap_or_else(|| PathBuf::from("apt-keyring.db"));
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--keyring" {
            match it.next() {
                Some(p) => path = PathBuf::from(p),
                None => return Err(fail("--keyring requires a path")),
            }
        } else {
            rest.push(a.clone());
        }
    }
    Ok((path, rest))
}

fn parse_trust(s: &str) -> Result<Trust, ExitCode> {
    Trust::from_str(s).map_err(|_| fail(format!("invalid trust level: {s}")))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        help();
    }
    let (path, rest) = match split_args(&args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (cmd, rest) = match rest.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => usage(),
    };
    let mut ring = match Keyring::load_from(&path) {
        Ok(r) => r,
        Err(e) => return fail(format!("cannot load {}: {e}", path.display())),
    };

    let mut dirty = false;
    match cmd {
        "list" => {
            for k in ring.list() {
                let kid = k.key_id.as_deref().unwrap_or("");
                println!("{} {} {} {}", k.fingerprint, kid, k.trust, k.comment);
            }
        }
        "stats" => println!("keys: {}", ring.len()),
        "add" => {
            let fp = match rest.first() {
                Some(f) => f.clone(),
                None => usage(),
            };
            let trust = match rest.get(1) {
                Some(t) => match parse_trust(t) {
                    Ok(v) => v,
                    Err(code) => return code,
                },
                None => usage(),
            };
            let comment = rest.get(2).cloned().unwrap_or_default();
            match ring.add(&fp, trust, &comment) {
                Ok(_) => dirty = true,
                Err(e) => return fail(e),
            }
        }
        "remove" => {
            let fp = match rest.first() {
                Some(f) => f.clone(),
                None => usage(),
            };
            match ring.remove(&fp) {
                Ok(()) => dirty = true,
                Err(e) => return fail(e),
            }
        }
        "trust" => {
            let fp = match rest.first() {
                Some(f) => f.clone(),
                None => usage(),
            };
            let trust = match rest.get(1) {
                Some(t) => match parse_trust(t) {
                    Ok(v) => v,
                    Err(code) => return code,
                },
                None => usage(),
            };
            match ring.set_trust(&fp, trust) {
                Ok(()) => dirty = true,
                Err(e) => return fail(e),
            }
        }
        _ => usage(),
    }

    if dirty {
        if let Err(e) = ring.save_to(&path) {
            return fail(format!("cannot save {}: {e}", path.display()));
        }
    }
    ExitCode::SUCCESS
}
