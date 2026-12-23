//! `Dpkg::Source::Package::V1` — source format "1.0".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V1.pm`: `-s[aAkPpUuRrSsNn]`
//! sourcestyle handling, gzip-only tarball/diff generation, and the
//! `.orig` directory dance during extraction.

use std::fs;

use crate::archive::Archive;
use crate::compression;
use crate::functions;
use crate::package::{CmdlineOpt, Package};
use crate::patch::{DiffOpts, Patch};
use crate::pathutil::{catdir, catfile, fileparse};
use crate::proc;
use sigmaos_dpkg_checkbuilddeps as cbd;
use sigmaos_dpkg_shlibs as dp;

/// perl `y/SEARCH/REPLACE/` transliteration (equal-length maps,
/// unmapped chars kept).
fn tr(s: &str, from: &str, to: &str) -> String {
    let map: Vec<(char, char)> = from
        .chars()
        .zip(to.chars().chain(std::iter::repeat('\0')))
        .collect();
    s.chars()
        .map(|c| {
            map.iter()
                .find(|(f, _)| *f == c)
                .map(|(_, t)| *t)
                .unwrap_or(c)
        })
        .collect()
}

fn sourcestyle(pkg: &Package) -> String {
    pkg.options
        .sourcestyle
        .clone()
        .unwrap_or_else(|| "X".to_string())
}

/// `init_options` — deliberately does NOT call SUPER (V1 has no
/// default ignore regex).
pub fn init_options(pkg: &mut Package) {
    if !pkg.options.diff_ignore_regex.is_empty() {
        pkg.options
            .diff_ignore_regex
            .push_str("|(?:^|/)debian/source/local-.*$");
    } else {
        pkg.options.diff_ignore_regex = "(?:^|/)debian/source/local-.*$".to_string();
    }
    pkg.options
        .diff_ignore_regex
        .push_str("|(?:^|/)debian/files(?:\\.new)?$");
    pkg.options.tar_ignore.extend([
        "debian/source/local-options".to_string(),
        "debian/source/local-patch-header".to_string(),
        "debian/files".to_string(),
        "debian/files.new".to_string(),
    ]);
    if pkg.options.sourcestyle.is_none() {
        pkg.options.sourcestyle = Some("X".to_string());
    }
    // skip_debianization/ignore_bad_version/abort_on_upstream_changes
    // //= 0 — already false.
    // require_valid_signature/require_strong_checksums //= 0.
    if pkg.options.compression.is_none() {
        pkg.options.compression = Some("gzip".to_string());
    }
    if pkg.options.comp_level.is_none() {
        pkg.options.comp_level = Some(compression::compression_get_level("gzip"));
    }
    if pkg.options.comp_ext.is_none() {
        pkg.options.comp_ext =
            Some(compression::compression_get_file_extension("gzip").to_string());
    }
}

/// `describe_cmdline_options`.
pub fn describe_cmdline_options() -> Vec<CmdlineOpt> {
    vec![
        CmdlineOpt {
            name: "-sa",
            help: "auto select original source",
            when: "build",
        },
        CmdlineOpt {
            name: "-sk",
            help: "use packed original source (unpack and keep)",
            when: "build",
        },
        CmdlineOpt {
            name: "-sp",
            help: "use packed original source (unpack and remove)",
            when: "build",
        },
        CmdlineOpt {
            name: "-su",
            help: "use unpacked original source (pack and keep)",
            when: "build",
        },
        CmdlineOpt {
            name: "-sr",
            help: "use unpacked original source (pack and remove)",
            when: "build",
        },
        CmdlineOpt {
            name: "-ss",
            help: "trust packed and unpacked original sources are same",
            when: "build",
        },
        CmdlineOpt {
            name: "-sn",
            help: "there is no diff, do main tarfile only",
            when: "build",
        },
        CmdlineOpt {
            name: "-sA, -sK, -sP, -sU, -sR",
            help: "like -sa, -sk, -sp, -su, -sr but may overwrite",
            when: "build",
        },
        CmdlineOpt {
            name: "--abort-on-upstream-changes",
            help: "abort if generated diff has upstream files changes",
            when: "build",
        },
        CmdlineOpt {
            name: "-sp",
            help: "leave original source packed in current directory",
            when: "extract",
        },
        CmdlineOpt {
            name: "-su",
            help: "do not copy original source to current directory",
            when: "extract",
        },
        CmdlineOpt {
            name: "-sn",
            help: "unpack original source tree too",
            when: "extract",
        },
        CmdlineOpt {
            name: "--skip-debianization",
            help: "do not apply debian diff to upstream sources",
            when: "extract",
        },
    ]
}

/// `parse_cmdline_option`.
pub fn parse_cmdline_option(pkg: &mut Package, opt: &str) -> bool {
    let re = regex::Regex::new(r"^-s([akpursnAKPUR])$").unwrap();
    if let Some(c) = re.captures(opt) {
        let c = c[1].to_string();
        let old = pkg
            .options
            .sourcestyle
            .clone()
            .unwrap_or_else(|| "X".into());
        if old != "X" {
            proc::warningf("-s%s option overrides earlier -s%s option", &[&c, &old]);
        }
        pkg.options.sourcestyle = Some(c.clone());
        if c == "n" {
            pkg.options.copy_orig_tarballs = false;
        }
        return true;
    }
    match opt {
        "--skip-debianization" => {
            pkg.options.skip_debianization = true;
            true
        }
        "--ignore-bad-version" => {
            pkg.options.ignore_bad_version = true;
            true
        }
        "--abort-on-upstream-changes" => {
            pkg.options.abort_on_upstream_changes = true;
            true
        }
        _ => false,
    }
}

/// `do_extract`.
pub fn do_extract(pkg: &mut Package, newdirectory: &str) {
    let s = tr(&sourcestyle(pkg), "X", "p");
    if !s.chars().any(|c| matches!(c, 'p' | 'u' | 'n')) {
        proc::usageerrf(
            &format!("source handling style -s{} not allowed with -x", s),
            &[],
        );
    }

    let basename = pkg.get_basename(false);
    let basenamerev = pkg.get_basename(true);

    // V1.0 only supports gzip compression.
    let mut tarfile: Option<String> = None;
    let mut difffile: Option<String> = None;
    let mut tarsign: Option<String> = None;
    for file in pkg.get_files().to_vec() {
        let tar_re = regex::Regex::new(&format!(
            r"^(?:{}\.orig|{})\.tar\.gz$",
            regex::escape(&basename),
            regex::escape(&basenamerev)
        ))
        .unwrap();
        if tar_re.is_match(&file) {
            if tarfile.is_some() {
                proc::error("multiple tarfiles in v1.0 source package");
            }
            tarfile = Some(file);
        } else if file == format!("{basename}.orig.tar.gz.asc") {
            tarsign = Some(file);
        } else if file == format!("{basenamerev}.diff.gz") {
            difffile = Some(file);
        } else {
            proc::errorf(
                "unrecognized file for a %s source package: %s",
                &["v1.0", &file],
            );
        }
    }
    let _ = tarsign; // collected but unused, like perl

    let Some(tarfile) = tarfile else {
        proc::error("no tarfile in Files field");
    };
    let mut native = difffile.is_none();
    if native && tarfile.ends_with(".orig.tar.gz") {
        proc::warning("native package with .orig.tar");
        native = false; // V3::Native doesn't handle orig.tar
    }

    if native {
        crate::pkg_v3::native::do_extract(pkg, newdirectory);
    } else {
        let expectprefix = format!("{newdirectory}.orig");
        let tmp_keep = format!("{newdirectory}.tmp-keep");

        if pkg.options.no_overwrite_dir && proc::perl_e(newdirectory) {
            proc::errorf("unpack target exists: %s", &[newdirectory]);
        } else {
            functions::erasedir(newdirectory);
        }
        if proc::perl_e(&expectprefix) {
            if let Err(e) = fs::rename(&expectprefix, &tmp_keep) {
                dp::set_errno(&e);
                proc::syserr(&proc::sprintf(
                    "unable to rename '%s' to '%s'",
                    &[&expectprefix, &tmp_keep],
                ));
            }
        }

        proc::info(&proc::sprintf("unpacking %s", &[&tarfile]));
        let mut tar = Archive::new(&catfile(&[&pkg.basedir, &tarfile]), None, None);
        tar.extract(&expectprefix, &[], false, false);

        if s.contains('u') {
            // -su: keep .orig directory unpacked
            if proc::perl_e(&tmp_keep) {
                proc::error("unable to keep orig directory (already exists)");
            }
            proc::perl_system(&[
                "cp".into(),
                "-ar".into(),
                "--".into(),
                expectprefix.clone(),
                tmp_keep.clone(),
            ]);
            if !proc::wait_status().is_success() {
                proc::subprocerr(&format!("cp {expectprefix} to {tmp_keep}"));
            }
        }

        if let Err(e) = fs::rename(&expectprefix, newdirectory) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "failed to rename newly-extracted %s to %s",
                &[&expectprefix, newdirectory],
            ));
        }

        // rename the copied .orig directory
        if proc::perl_e(&tmp_keep) {
            if let Err(e) = fs::rename(&tmp_keep, &expectprefix) {
                dp::set_errno(&e);
                proc::syserr(&proc::sprintf(
                    "failed to rename saved %s to %s",
                    &[&tmp_keep, &expectprefix],
                ));
            }
        }
    }

    if let Some(difffile) = difffile {
        if !pkg.options.skip_debianization {
            let patch = catfile(&[&pkg.basedir, &difffile]);
            proc::info(&proc::sprintf("applying %s", &[&difffile]));
            let mut patch_obj = Patch::new(&patch);
            let mut popts = DiffOpts {
                force_timestamp: Some(true),
                ..Default::default()
            };
            let analysis = patch_obj.apply(newdirectory, &mut popts);
            let mut files: Vec<String> = analysis
                .filepatched
                .keys()
                .filter(|f| !f.starts_with(&format!("{newdirectory}/debian/")))
                .cloned()
                .collect();
            files.sort();
            if !files.is_empty() {
                proc::info(&proc::sprintf(
                    "upstream files that have been modified: %s",
                    &[&format!("\n {}", files.join("\n "))],
                ));
            }
        }
    }
    let _ = s;
}

/// `can_build`.
pub fn can_build(pkg: &Package, _dir: &str) -> (bool, String) {
    // As long as we can use gzip, we can do it as we have
    // native packages as fallback.
    if pkg.options.compression.as_deref() != Some("gzip") {
        return (false, "only supports gzip compression".to_string());
    }
    (true, String::new())
}

/// `do_build`.
pub fn do_build(pkg: &mut Package, dir: &str) {
    let mut argv = pkg.options.argv.clone();
    let tar_ignore: Vec<String> = pkg
        .options
        .tar_ignore
        .iter()
        .map(|p| format!("--exclude={p}"))
        .collect();
    let diff_ignore_regex = pkg.options.diff_ignore_regex.clone();

    if argv.len() > 1 {
        proc::usageerr(
            "-b takes at most a directory and an orig source argument (with v1.0 source package)",
        );
    }

    let mut s = tr(&sourcestyle(pkg), "X", "a");
    if !s.chars().any(|c| {
        matches!(
            c,
            'a' | 'k' | 'p' | 'u' | 'r' | 's' | 'n' | 'A' | 'K' | 'P' | 'U' | 'R'
        )
    }) {
        proc::usageerrf(
            &format!("source handling style -s{s} not allowed with -b"),
            &[],
        );
    }

    let sourcepackage = pkg.fields.get("Source").unwrap_or("").to_string();
    let basenamerev = pkg.get_basename(true);
    let basename = pkg.get_basename(false);
    let basedirname = basename.replace('_', "-");

    // Try to find a .orig tarball for the package
    let mut origdir = format!("{dir}.orig");
    let mut origtargz = format!("{basename}.orig.tar.gz");
    if proc::perl_e(&origtargz) {
        if !proc::perl_f(&origtargz) {
            proc::errorf(
                "packed orig '%s' exists but is not a plain file",
                &[&origtargz],
            );
        }
    } else {
        origtargz = String::new(); // undef
    }

    if !argv.is_empty() {
        // We have a second-argument <orig-dir> or <orig-targz>
        let origarg = argv.remove(0);
        if !origarg.is_empty() {
            match fs::metadata(&origarg) {
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf("cannot stat orig argument %s", &[&origarg]));
                }
                Ok(md) => {
                    if md.is_dir() {
                        origdir = catdir(&[&origarg]);
                        s = tr(&s, "aA", "rR");
                        if !s
                            .chars()
                            .any(|c| matches!(c, 'u' | 'r' | 's' | 'U' | 'R' | 'S'))
                        {
                            proc::errorf(
                                "orig argument is unpacked but source handling style -s{} calls for packed (.orig.tar.<ext>)",
                                &[&s],
                            );
                        }
                    } else if md.is_file() {
                        origtargz = origarg.clone();
                        s = tr(&s, "aA", "pP");
                        if !s
                            .chars()
                            .any(|c| matches!(c, 'k' | 'p' | 's' | 'K' | 'P' | 'S'))
                        {
                            proc::errorf(
                                "orig argument is packed but source handling style -s{} calls for unpacked (.orig/)",
                                &[&s],
                            );
                        }
                    } else {
                        proc::errorf(
                            "orig argument %s is not a plain file or directory",
                            &[&origarg],
                        );
                    }
                }
            }
        } else {
            s = tr(&s, "aA", "nn");
            if !s.contains('n') {
                proc::errorf(
                    "orig argument is empty (means no orig, no diff) but source handling style -s{} wants something",
                    &[&s],
                );
            }
        }
    } else if s.chars().any(|c| matches!(c, 'a' | 'A')) {
        // We have no explicit <orig-dir> or <orig-targz>, try to use
        // a .orig tarball first, then a .orig directory and fall back
        // to creating a native .tar.gz
        if !origtargz.is_empty() {
            s = tr(&s, "aA", "pP"); // .orig.tar.<ext>
        } else {
            match fs::metadata(&origdir) {
                Ok(md) => {
                    if !md.is_dir() {
                        proc::errorf(
                            "unpacked orig '%s' exists but is not a directory",
                            &[&origdir],
                        );
                    }
                    s = tr(&s, "aA", "rR"); // .orig directory
                }
                Err(e) => {
                    if e.raw_os_error() == Some(2) {
                        s = tr(&s, "aA", "nn"); // Native tar.gz
                    } else {
                        dp::set_errno(&e);
                        proc::syserr(&proc::sprintf(
                            "unable to stat putative unpacked orig '%s'",
                            &[&origdir],
                        ));
                    }
                }
            }
        }
    }
    let v = cbd::DpkgVersion::new(pkg.fields.get("Version").unwrap_or(""));
    if s.chars()
        .any(|c| matches!(c, 'k' | 'p' | 'u' | 'r' | 's' | 'K' | 'P' | 'U' | 'R'))
    {
        if v.is_native() {
            proc::error("non-native package version does not contain a revision");
        }
    } else {
        // TODO: This will become fatal in the near future.
        if !v.is_native() {
            proc::warning("native package version may not have a revision");
        }
    }

    let (_dirname, _dirbase) = fileparse(dir);
    if _dirname != basedirname {
        proc::warningf(
            "source directory '%s' is not <sourcepackage>-<upstreamversion> '%s'",
            &[dir, &basedirname],
        );
    }

    let mut tarname = String::new();
    let mut tarsign = String::new();
    let mut tardirname = String::new();
    let mut tardirbase = String::new();
    if s != "n" {
        let (origdirname, origdirbase) = fileparse(&origdir);
        if origdirname != format!("{basedirname}.orig") {
            proc::warningf(
                ".orig directory name %s is not <package>-<upstreamversion> (wanted %s)",
                &[&origdirname, &format!("{basedirname}.orig")],
            );
        }
        tardirbase = origdirbase;
        tardirname = origdirname;

        tarname = if !origtargz.is_empty() {
            origtargz.clone()
        } else {
            format!("{basename}.orig.tar.gz")
        };
        tarsign = format!("{tarname}.asc");
        // perl: $tarname =~ /\Q$basename\E\.orig\.tar\.gz/ (unanchored)
        if !tarname.contains(&format!("{basename}.orig.tar.gz")) {
            proc::warningf(
                ".orig.tar name %s is not <package>_<upstreamversion>.orig.tar (wanted %s)",
                &[&tarname, &format!("{basename}.orig.tar.gz")],
            );
        }
    }

    if s == "n" {
        pkg.options.argv.clear(); // ensure we have no error
        crate::pkg_v3::native::do_build(pkg, dir);
    } else if s.chars().any(|c| matches!(c, 'u' | 'r' | 'U' | 'R')) {
        // stat($tarname)
        match fs::metadata(&tarname) {
            Ok(_) => {
                if !s.chars().any(|c| matches!(c, 'U' | 'R')) {
                    proc::errorf(
                        "tarfile '%s' already exists, not overwriting, giving up; use -sU or -sR to override",
                        &[&tarname],
                    );
                }
            }
            Err(e) => {
                if e.raw_os_error() != Some(2) {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf(
                        "unable to check for existence of '%s'",
                        &[&tarname],
                    ));
                }
            }
        }

        proc::info(&proc::sprintf(
            "building %s in %s",
            &[&sourcepackage, &tarname],
        ));

        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".to_string());
        let newtar = proc::tempfile(&format!("{tarname}.new.XXXXXX"), &cwd);
        let mut tar = Archive::new(
            &newtar,
            compression::compression_guess_from_filename(&tarname),
            pkg.options.comp_level.as_deref(),
        );
        tar.create(&tar_ignore, Some(&tardirbase), None);
        tar.add_directory(&tardirname);
        tar.finish();
        if let Err(e) = fs::rename(&newtar, &tarname) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "unable to rename '%s' (newly created) to '%s'",
                &[&newtar, &tarname],
            ));
        }
        let mode = 0o666 & !functions::umask();
        if let Err(e) = fs::set_permissions(&tarname, fs::Permissions::from_mode(mode)) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "unable to change permission of '%s'",
                &[&tarname],
            ));
        }
    } else {
        proc::info(&proc::sprintf(
            "building %s using existing %s",
            &[&sourcepackage, &tarname],
        ));
    }

    if !tarname.is_empty() {
        pkg.add_file(&tarname);
        let sig = format!("{tarname}.sig");
        let asc = format!("{tarname}.asc");
        if proc::perl_e(&sig) && !proc::perl_e(&asc) {
            pkg.armor_original_tarball_signature(&sig, &asc);
        }
    }
    if !tarsign.is_empty() && proc::perl_e(&tarsign) {
        pkg.check_original_tarball_signature(dir, &[tarsign.clone()]);
        proc::info(&proc::sprintf(
            "building %s using existing %s",
            &[&sourcepackage, &tarsign],
        ));
        pkg.add_file(&tarsign);
    } else {
        let key = pkg.get_upstream_signing_key(dir);
        if proc::perl_e(&key) {
            proc::warning("upstream signing key but no upstream tarball signature");
        }
    }

    if s.chars().any(|c| matches!(c, 'k' | 'p' | 'K' | 'P')) {
        match fs::metadata(&origdir) {
            Ok(_) => {
                if !s.chars().any(|c| matches!(c, 'K' | 'P')) {
                    proc::errorf(
                        "orig directory '%s' already exists, not overwriting, giving up; use -sA, -sK or -sP to override",
                        &[&origdir],
                    );
                }
                functions::erasedir(&origdir);
            }
            Err(e) => {
                if e.raw_os_error() != Some(2) {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf(
                        "unable to check for existence of orig directory '%s'",
                        &[&origdir],
                    ));
                }
            }
        }

        let origtargz_eff = if !origtargz.is_empty() {
            origtargz.clone()
        } else {
            format!("{basename}.orig.tar.gz")
        };
        let mut tar = Archive::new(&origtargz_eff, None, None);
        tar.extract(&origdir, &[], false, false);
    }

    let mut ur = false; // Unrepresentable changes
    if s.chars()
        .any(|c| matches!(c, 'k' | 'p' | 'u' | 'r' | 's' | 'K' | 'P' | 'U' | 'R'))
    {
        let diffname = format!("{basenamerev}.diff.gz");
        proc::info(&proc::sprintf(
            "building %s in %s",
            &[&sourcepackage, &diffname],
        ));
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".to_string());
        let newdiffgz = proc::tempfile(&format!("{diffname}.new.XXXXXX"), &cwd);
        let newdiffgz_cleanup = newdiffgz.clone();
        proc::push_exit_handler(move || {
            let _ = fs::remove_file(&newdiffgz_cleanup);
        });
        let mut diff = Patch::new_opts(&newdiffgz, Some("gzip"), pkg.options.comp_level.as_deref());
        diff.create(&DiffOpts::default());
        let dopts = DiffOpts {
            basedirname: Some(basedirname.clone()),
            diff_ignore_regex: Some(
                regex::Regex::new(&diff_ignore_regex)
                    .unwrap_or_else(|e| proc::error(&e.to_string())),
            ),
            options: Some(Vec::new()), // Force empty set of options to drop the default -p option
            ..Default::default()
        };
        diff.add_diff_directory(&origdir, dir, &dopts);
        if !diff.finish() {
            ur = true;
        }
        proc::pop_exit_handler();

        let analysis = diff.analyze(&origdir, true, false);
        // perl: sort keys, then map s{^[^/]+/+}{}, then grep !^debian/
        let mut keys: Vec<String> = analysis.filepatched.keys().cloned().collect();
        keys.sort();
        let mut files: Vec<String> = keys
            .iter()
            .map(|f| {
                // s{^[^/]+/+}{} — strip first path component + slashes
                let bytes = f.as_bytes();
                let mut i = 0;
                while i < bytes.len() && bytes[i] != b'/' {
                    i += 1;
                }
                let mut j = i;
                while j < bytes.len() && bytes[j] == b'/' {
                    j += 1;
                }
                f[j..].to_string()
            })
            .filter(|f| !f.starts_with("debian/"))
            .collect();
        files.dedup();
        if !files.is_empty() {
            proc::warningf(
                "the diff modifies the following upstream files: %s",
                &[&format!("\n {}", files.join("\n "))],
            );
            proc::info(
                "use the '3.0 (quilt)' format to have separate and documented changes to upstream files, see dpkg-source(1)",
            );
            if pkg.options.abort_on_upstream_changes {
                proc::error("aborting due to --abort-on-upstream-changes");
            }
        }

        if let Err(e) = fs::rename(&newdiffgz, &diffname) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "unable to rename '%s' (newly created) to '%s'",
                &[&newdiffgz, &diffname],
            ));
        }
        let mode = 0o666 & !functions::umask();
        if let Err(e) = fs::set_permissions(&diffname, fs::Permissions::from_mode(mode)) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "unable to change permission of '%s'",
                &[&diffname],
            ));
        }

        pkg.add_file(&diffname);
    }

    if s.chars().any(|c| matches!(c, 'p' | 'r' | 'P' | 'R')) {
        functions::erasedir(&origdir);
    }

    if ur {
        proc::errormsg("unrepresentable changes to source");
        proc::run_exit_handlers();
        std::process::exit(1);
    }
}

use std::os::unix::fs::PermissionsExt;
