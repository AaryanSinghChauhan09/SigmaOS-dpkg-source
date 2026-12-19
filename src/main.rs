// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! dpkg-source — build SigmaOS Debian-format source packages (.dsc + tarballs).
//! Implements the `-b/--build` direction; `-x` extraction is not yet
//! supported (reported honestly).

use sigmaos_dpkg_source::{build_source_package, SourceError};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: dpkg-source -b <source-dir> [-o <out-dir>]";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn main() -> ExitCode {
    let mut src: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut build = false;
    let mut args = std::env::args().skip(1).peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "-b" | "--build" => build = true,
            "-o" | "--output-dir" => {
                out = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())));
            }
            "-x" | "--extract" => {
                eprintln!("dpkg-source: -x/--extract not yet supported");
                return ExitCode::FAILURE;
            }
            "-h" | "--help" => help(),
            s if s.starts_with('-') => usage(),
            s => {
                if src.is_none() {
                    src = Some(PathBuf::from(s));
                }
            }
        }
    }
    if !build {
        // Default action with a dir arg is --build (like real dpkg-source
        // requires an action flag; we accept bare dir as build for ergonomics).
    }
    let src = match src {
        Some(s) => s,
        None => usage(),
    };
    let out = out.unwrap_or_else(|| src.join(".."));
    match build_source_package(&src, &out) {
        Ok(r) => {
            println!("{}", r.dsc_path.display());
            println!("{}", r.tarball.display());
            if let Some(o) = &r.orig_tarball {
                println!("{}", o.display());
            }
            ExitCode::SUCCESS
        }
        Err(SourceError::MissingTarball(m)) => {
            eprintln!("dpkg-source: {}", m);
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("dpkg-source: {}", e);
            ExitCode::FAILURE
        }
    }
}
