//! `Dpkg::Source::Package::V3::Bzr` — source format "3.0 (bzr)".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V3/Bzr.pm`.

use std::fs;

use crate::archive::Archive;
use crate::compression;
use crate::functions;
use crate::package::{CmdlineOpt, Package};
use crate::pathutil::{self, catfile};
use crate::proc;
use sigmaos_dpkg_shlibs as dp;

/// `_check_workdir($srcdir)` — .bzr presence + no symlinks escaping.
fn check_workdir(srcdir: &str) {
    if !proc::perl_d(&format!("{srcdir}/.bzr")) {
        proc::errorf(
            "source directory is not the top directory of a bzr repository (%s/.bzr not present), but Format bzr was specified",
            &[srcdir],
        );
    }

    // Symlinks from .bzr to outside could cause unpack failures, or
    // point to files they shouldn't, so check for and don't allow.
    let bzr_dir = format!("{srcdir}/.bzr");
    if proc::perl_l(&bzr_dir) {
        proc::errorf("%s is a symlink", &[&bzr_dir]);
    }
    let abs_srcdir = pathutil::realpath(srcdir).unwrap_or_else(|| srcdir.to_string());
    let root = format!("{srcdir}/.bzr");
    check_bzr_symlinks(&root, &abs_srcdir);
}

/// File::Find traversal of .bzr checking each symlink resolves inside.
fn check_bzr_symlinks(root: &str, abs_srcdir: &str) {
    let mut stack = vec![root.to_string()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let path_str = path.display().to_string();
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_symlink() {
                // perl: Cwd::abs_path(readlink) — resolves relative to
                // the process CWD (File::Find does not chdir); undef
                // on failure which fails the !~ test → error.
                let target = fs::read_link(&path)
                    .map(|t| t.display().to_string())
                    .unwrap_or_default();
                let resolved = pathutil::realpath(&target);
                let inside = resolved
                    .as_deref()
                    .is_some_and(|r| r == abs_srcdir || r.starts_with(&format!("{abs_srcdir}/")));
                if !inside {
                    proc::errorf("%s is a symlink to outside %s", &[&path_str, abs_srcdir]);
                }
            } else if ft.is_dir() {
                stack.push(path_str);
            }
        }
    }
}

/// `describe_cmdline_options` — none of its own.
pub fn describe_cmdline_options() -> Vec<CmdlineOpt> {
    Vec::new()
}

/// `parse_cmdline_option` — inherits Package base (false).
pub fn parse_cmdline_option(_pkg: &mut Package, _opt: &str) -> bool {
    false
}

/// `can_build`.
pub fn can_build(_pkg: &Package, dir: &str) -> (bool, String) {
    if !proc::perl_d(&format!("{dir}/.bzr")) {
        return (false, "doesn't contain a bzr repository".to_string());
    }
    (true, String::new())
}

/// `do_build`.
pub fn do_build(pkg: &mut Package, dir: &str) {
    let argv = pkg.options.argv.clone();
    let diff_ignore_regex = pkg.options.diff_ignore_regex.clone();

    let dir = dir.trim_end_matches('/').to_string();
    let (dirname, updir) = crate::pathutil::fileparse(&dir);

    if !argv.is_empty() {
        proc::usageerrf(
            "-b takes only one parameter with format '%s'",
            &[pkg.fields.get("Format").unwrap_or("")],
        );
    }

    let sourcepackage = pkg.fields.get("Source").unwrap_or("").to_string();
    let basenamerev = pkg.get_basename(true);
    let _basename = pkg.get_basename(false);
    let _basedirname = _basename.replace('_', "-");

    check_workdir(&dir);

    let old_cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    if let Err(e) = std::env::set_current_dir(&dir) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&dir]));
    }

    // Check for uncommitted files.
    // To support dpkg-source -i, remove any ignored files from the
    // output of bzr status.
    let child = std::process::Command::new("bzr")
        .arg("status")
        .stdout(std::process::Stdio::piped())
        .spawn();
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            dp::set_errno(&e);
            proc::subprocerr("bzr status");
        }
    };
    let output = child.wait_with_output().unwrap_or_else(|e| {
        dp::set_errno(&e);
        proc::syserr("error reading bzr status output");
    });
    if !output.status.success() {
        proc::syserr("bzr status exited nonzero");
    }
    let mut files: Vec<String> = Vec::new();
    for line in output.stdout.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let raw = String::from_utf8_lossy(line).into_owned();
        // perl: chomp; next unless s/^ +//
        if !raw.starts_with(' ') {
            continue;
        }
        let name = raw.trim_start_matches(' ').to_string();
        if diff_ignore_regex.is_empty()
            || !regex::Regex::new(&diff_ignore_regex)
                .unwrap_or_else(|e| proc::error(&e.to_string()))
                .is_match(&name)
        {
            files.push(name);
        }
    }
    if !files.is_empty() {
        proc::errorf(
            "uncommitted, not-ignored changes in working directory: %s",
            &[&files.join(" ")],
        );
    }

    if let Err(e) = std::env::set_current_dir(&old_cwd) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&old_cwd]));
    }

    let tmp = proc::tempdir(&format!("{dirname}.bzr.XXXXXX"), &updir);
    let tmp_for_handler = tmp.clone();
    proc::push_exit_handler(move || {
        functions::erasedir(&tmp_for_handler);
    });
    let tardir = format!("{tmp}/{dirname}");

    proc::perl_system(&["bzr".into(), "branch".into(), dir.clone(), tardir.clone()]);
    if !proc::wait_status().is_success() {
        proc::subprocerr(&format!("bzr branch {dir} {tardir}"));
    }

    // Remove the working tree.
    proc::perl_system(&["bzr".into(), "remove-tree".into(), tardir.clone()]);
    if !proc::wait_status().is_success() {
        proc::subprocerr(&format!("bzr remove-tree {tardir}"));
    }

    // Some branch metadata files are unhelpful.
    let _ = fs::remove_file(format!("{tardir}/.bzr/branch/branch-name"));
    let _ = fs::remove_file(format!("{tardir}/.bzr/branch/parent"));

    // Create the tar file.
    let debianfile = format!(
        "{basenamerev}.bzr.tar.{}",
        pkg.options.comp_ext.clone().unwrap_or_default()
    );
    proc::info(&proc::sprintf(
        "building %s in %s",
        &[&sourcepackage, &debianfile],
    ));
    let mut tar = Archive::new(
        &debianfile,
        pkg.options.compression.as_deref(),
        pkg.options.comp_level.as_deref(),
    );
    tar.create(&[], Some(&tmp), None);
    tar.add_directory(&dirname);
    tar.finish();

    functions::erasedir(&tmp);
    proc::pop_exit_handler();

    pkg.add_file(&debianfile);
}

/// `do_extract`.
pub fn do_extract(pkg: &mut Package, newdirectory: &str) {
    let basenamerev = pkg.get_basename(true);

    let files = pkg.get_files().to_vec();
    if files.len() > 1 {
        proc::error("format v3.0 (bzr) uses only one source file");
    }
    let tarfile = files.first().cloned().unwrap_or_default();
    let re_ext = format!(
        "(?:{})",
        compression::compression_get_file_extension_regex()
    );
    let expected_re = regex::Regex::new(&format!(
        r"^{}\.bzr\.tar\.{}$",
        regex::escape(&basenamerev),
        re_ext
    ))
    .unwrap();
    if !expected_re.is_match(&tarfile) {
        proc::errorf(
            "expected %s, got %s",
            &[&format!("{basenamerev}.bzr.tar.{re_ext}"), &tarfile],
        );
    }

    if pkg.options.no_overwrite_dir && proc::perl_e(newdirectory) {
        proc::errorf("unpack target exists: %s", &[newdirectory]);
    } else {
        functions::erasedir(newdirectory);
    }

    // Extract main tarball.
    proc::info(&proc::sprintf("unpacking %s", &[&tarfile]));
    let mut tar = Archive::new(&catfile(&[&pkg.basedir, &tarfile]), None, None);
    tar.extract(newdirectory, &[], false, false);

    check_workdir(newdirectory);

    let old_cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    if let Err(e) = std::env::set_current_dir(newdirectory) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[newdirectory]));
    }

    // Reconstitute the working tree.
    proc::perl_system(&["bzr".into(), "checkout".into()]);
    if !proc::wait_status().is_success() {
        proc::subprocerr("bzr checkout");
    }

    if let Err(e) = std::env::set_current_dir(&old_cwd) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&old_cwd]));
    }
}
