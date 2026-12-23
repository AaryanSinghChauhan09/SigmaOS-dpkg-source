//! `Dpkg::Source::Package::V3::Native` — source format "3.0 (native)".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V3/Native.pm`.

use std::fs;

use crate::archive::Archive;
use crate::compression;
use crate::functions;
use crate::package::{CmdlineOpt, Package};
use crate::pathutil::{catfile, fileparse};
use crate::proc;
use sigmaos_dpkg_checkbuilddeps as cbd;
use sigmaos_dpkg_shlibs as dp;

/// `do_extract`.
pub fn do_extract(pkg: &mut Package, newdirectory: &str) {
    let basenamerev = pkg.get_basename(true);

    let re_ext = format!(
        "(?:{})",
        compression::compression_get_file_extension_regex()
    );
    let tar_re = regex::Regex::new(&format!(
        r"^{}\.tar\.{}$",
        regex::escape(&basenamerev),
        re_ext
    ))
    .unwrap();

    let mut tarfile: Option<String> = None;
    for file in pkg.get_files().to_vec() {
        if tar_re.is_match(&file) {
            if tarfile.is_some() {
                proc::error("multiple tarfiles in native source package");
            }
            tarfile = Some(file);
        } else {
            proc::errorf(
                "unrecognized file for a native source package: %s",
                &[&file],
            );
        }
    }

    let Some(tarfile) = tarfile else {
        proc::error("no tarfile in Files field");
    };

    if pkg.options.no_overwrite_dir && proc::perl_e(newdirectory) {
        proc::errorf("unpack target exists: %s", &[newdirectory]);
    } else {
        functions::erasedir(newdirectory);
    }

    proc::info(&proc::sprintf("unpacking %s", &[&tarfile]));
    let mut tar = Archive::new(&catfile(&[&pkg.basedir, &tarfile]), None, None);
    tar.extract(newdirectory, &[], false, false);
}

/// `can_build`.
pub fn can_build(pkg: &Package, _dir: &str) -> (bool, String) {
    let v = cbd::DpkgVersion::new(pkg.fields.get("Version").unwrap_or(""));
    if !v.is_native() {
        proc::warning("native package version may not have a revision");
    }
    (true, String::new())
}

/// `do_build`.
pub fn do_build(pkg: &mut Package, dir: &str) {
    let argv = pkg.options.argv.clone();
    if !argv.is_empty() {
        proc::usageerrf(
            "-b takes only one parameter with format '%s'",
            &[pkg.fields.get("Format").unwrap_or("")],
        );
    }

    let sourcepackage = pkg.fields.get("Source").unwrap_or("").to_string();
    let basenamerev = pkg.get_basename(true);
    let tarname = format!(
        "{basenamerev}.tar.{}",
        pkg.options.comp_ext.clone().unwrap_or_default()
    );

    proc::info(&proc::sprintf(
        "building %s in %s",
        &[&sourcepackage, &tarname],
    ));

    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    let newtar = proc::tempfile(&format!("{tarname}.new.XXXXXX"), &cwd);
    let nt_for_handler = newtar.clone();
    proc::push_exit_handler(move || {
        let _ = fs::remove_file(&nt_for_handler);
    });

    let (_dirname, dirbase) = fileparse(dir);
    let mut tar = Archive::new(
        &newtar,
        compression::compression_guess_from_filename(&tarname),
        pkg.options.comp_level.as_deref(),
    );
    let tar_ignore: Vec<String> = pkg
        .options
        .tar_ignore
        .iter()
        .map(|p| format!("--exclude={p}"))
        .collect();
    tar.create(&tar_ignore, Some(&dirbase), None);
    tar.add_directory(&_dirname);
    tar.finish();
    if let Err(e) = fs::rename(&newtar, &tarname) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf(
            "unable to rename '%s' (newly created) to '%s'",
            &[&newtar, &tarname],
        ));
    }
    proc::pop_exit_handler();
    let mode = 0o666 & !functions::umask();
    if let Err(e) = fs::set_permissions(&tarname, fs::Permissions::from_mode(mode)) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf(
            "unable to change permission of '%s'",
            &[&tarname],
        ));
    }

    pkg.add_file(&tarname);
}

use std::os::unix::fs::PermissionsExt;

/// `describe_cmdline_options` — Native has none of its own.
pub fn describe_cmdline_options() -> Vec<CmdlineOpt> {
    Vec::new()
}

/// `parse_cmdline_option` — Native inherits Package's (returns false).
pub fn parse_cmdline_option(_pkg: &mut Package, _opt: &str) -> bool {
    false
}
