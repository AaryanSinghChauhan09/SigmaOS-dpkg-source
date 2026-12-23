//! `Dpkg::Source::Package::V2` — source format "2.0".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V2.pm`: orig.tar +
//! debian.tar extraction, `debian/patches/` application via
//! `.dpkg-source-applied`, `_generate_patch` autopatch flow, binary-file
//! detection, `--commit` support, and the V3::Quilt override points
//! (dispatched through [`crate::package::Package`] methods).

use std::collections::HashMap;
use std::fs;

use crate::archive::Archive;
use crate::binaryfiles::BinaryFiles;
use crate::compression;
use crate::control::{field_transfer_single, Control, CTRL_UNKNOWN};
use crate::functions;
use crate::package::{CmdlineOpt, DiffConfig, FormatKind, Package};
use crate::patch::{DiffOpts, HandleBinaryFn, Patch, PatchHeader};
use crate::pathutil::{self, catdir, catfile, fileparse};
use crate::proc;
use crate::vendor;
use sigmaos_dpkg_shlibs as dp;

/// `init_options` — SUPER + V2 defaults.
pub fn init_options(pkg: &mut Package) {
    pkg.init_options_base();
    pkg.options.include_timestamp = pkg.options.include_timestamp || false;
    pkg.options.include_binaries = pkg.options.include_binaries || false;
    if pkg.options.preparation.is_none() {
        pkg.options.preparation = Some(true);
    }
    pkg.options.skip_patches = pkg.options.skip_patches || false;
    if pkg.options.unapply_patches.is_none() {
        pkg.options.unapply_patches = Some("auto".to_string());
    }
    pkg.options.skip_debianization = pkg.options.skip_debianization || false;
    pkg.options.create_empty_orig = pkg.options.create_empty_orig || false;
    pkg.options.auto_commit = pkg.options.auto_commit || false;
    pkg.options.ignore_bad_version = pkg.options.ignore_bad_version || false;
}

/// `describe_cmdline_options`.
pub fn describe_cmdline_options() -> Vec<CmdlineOpt> {
    vec![
        CmdlineOpt {
            name: "--include-removal",
            help: "include removed files in the patch",
            when: "build",
        },
        CmdlineOpt {
            name: "--include-timestamp",
            help: "include timestamp in the patch",
            when: "build",
        },
        CmdlineOpt {
            name: "--include-binaries",
            help: "include binary files in the tarball",
            when: "build",
        },
        CmdlineOpt {
            name: "--no-preparation",
            help: "do not prepare build tree by applying patches",
            when: "build",
        },
        CmdlineOpt {
            name: "--no-unapply-patches",
            help: "do not unapply patches if previously applied",
            when: "build",
        },
        CmdlineOpt {
            name: "--unapply-patches",
            help: "unapply patches if previously applied (default)",
            when: "build",
        },
        CmdlineOpt {
            name: "--create-empty-orig",
            help: "create an empty original tarball if missing",
            when: "build",
        },
        CmdlineOpt {
            name: "--abort-on-upstream-changes",
            help: "abort if generated diff has upstream files changes",
            when: "build",
        },
        CmdlineOpt {
            name: "--auto-commit",
            help: "record generated patches, instead of aborting",
            when: "build",
        },
        CmdlineOpt {
            name: "--skip-debianization",
            help: "do not extract debian tarball into upstream sources",
            when: "extract",
        },
        CmdlineOpt {
            name: "--skip-patches",
            help: "do not apply patches at the end of the extraction",
            when: "extract",
        },
    ]
}

/// `parse_cmdline_option`.
pub fn parse_cmdline_option(pkg: &mut Package, opt: &str) -> bool {
    match opt {
        "--include-removal" => pkg.options.include_removal = true,
        "--include-timestamp" => pkg.options.include_timestamp = true,
        "--include-binaries" => pkg.options.include_binaries = true,
        "--no-preparation" => pkg.options.preparation = Some(false),
        "--skip-patches" => pkg.options.skip_patches = true,
        "--unapply-patches" => pkg.options.unapply_patches = Some("yes".into()),
        "--no-unapply-patches" => pkg.options.unapply_patches = Some("no".into()),
        "--skip-debianization" => pkg.options.skip_debianization = true,
        "--create-empty-orig" => pkg.options.create_empty_orig = true,
        "--abort-on-upstream-changes" => pkg.options.auto_commit = false,
        "--auto-commit" => pkg.options.auto_commit = true,
        "--ignore-bad-version" => pkg.options.ignore_bad_version = true,
        _ => return false,
    }
    true
}

// ---------------------------------------------------------------------
// do_extract
// ---------------------------------------------------------------------

/// `do_extract`.
pub fn do_extract(pkg: &mut Package, newdirectory: &str) {
    let basename = pkg.get_basename(false);
    let basenamerev = pkg.get_basename(true);

    let re_ext = format!(
        "(?:{})",
        compression::compression_get_file_extension_regex()
    );
    let tar_re = regex::Regex::new(&format!(
        r"^{}\.orig\.tar\.{}$",
        regex::escape(&basename),
        re_ext
    ))
    .unwrap();
    let tarsign_re = regex::Regex::new(&format!(
        r"^{}\.orig\.tar\.{}\.asc$",
        regex::escape(&basename),
        re_ext
    ))
    .unwrap();
    let addon_re = regex::Regex::new(&format!(
        r"^{}\.orig-([[:alnum:]-]+)\.tar\.{}$",
        regex::escape(&basename),
        re_ext
    ))
    .unwrap();
    let addonsign_re = regex::Regex::new(&format!(
        r"^{}\.orig-([[:alnum:]-]+)\.tar\.{}\.asc$",
        regex::escape(&basename),
        re_ext
    ))
    .unwrap();
    let debian_re = regex::Regex::new(&format!(
        r"^{}\.debian\.tar\.{}$",
        regex::escape(&basenamerev),
        re_ext
    ))
    .unwrap();
    // dedup key transform: s/\.$re_ext$/.*/ then s/\.$re_ext\.asc$/.*.asc/
    let ext_re = regex::Regex::new(&format!(r"\.{}$", re_ext)).unwrap();
    let ext_asc_re = regex::Regex::new(&format!(r"\.{}\.asc$", re_ext)).unwrap();

    let mut tarfile: Option<String> = None;
    let mut debianfile: Option<String> = None;
    let mut addonfile: HashMap<String, String> = HashMap::new();
    let mut addonsign: HashMap<String, String> = HashMap::new();
    let mut tarsign: Option<String> = None;
    let mut seen: HashMap<String, bool> = HashMap::new();

    for file in pkg.get_files().to_vec() {
        let mut uncompressed = file.clone();
        uncompressed = ext_re.replace(&uncompressed, ".*").to_string();
        uncompressed = ext_asc_re.replace(&uncompressed, ".*.asc").to_string();
        if seen.contains_key(&uncompressed) {
            proc::errorf(
                "duplicate files in %s source package: %s",
                &["v2.0", &uncompressed],
            );
        }
        seen.insert(uncompressed, true);

        if tar_re.is_match(&file) {
            tarfile = Some(file);
        } else if tarsign_re.is_match(&file) {
            tarsign = Some(file);
        } else if let Some(c) = addon_re.captures(&file) {
            addonfile.insert(c[1].to_string(), file);
        } else if let Some(c) = addonsign_re.captures(&file) {
            addonsign.insert(c[1].to_string(), file);
        } else if debian_re.is_match(&file) {
            debianfile = Some(file);
        } else {
            proc::errorf(
                "unrecognized file for a %s source package: %s",
                &["v2.0", &file],
            );
        }
    }

    let (Some(tarfile), Some(debianfile)) = (tarfile, debianfile) else {
        proc::error("missing orig.tar or debian.tar file in v2.0 source package");
    };
    if let Some(ts) = &tarsign {
        // $tarfile ne substr $tarsign, 0, -4
        let stripped = ts[..ts.len() - 4].to_string();
        if tarfile != stripped {
            proc::errorf(
                "mismatched orig.tar %s for signature %s in source package",
                &[&tarfile, ts],
            );
        }
    }
    for (name, asign) in &addonsign {
        let Some(afile) = addonfile.get(name) else {
            proc::errorf(
                "missing addon orig.tar for signature %s in source package",
                &[asign],
            );
        };
        let stripped = asign[..asign.len() - 4].to_string();
        if *afile != stripped {
            proc::errorf(
                "mismatched addon orig.tar %s for signature %s in source package",
                &[afile, asign],
            );
        }
    }

    if pkg.options.no_overwrite_dir && proc::perl_e(newdirectory) {
        proc::errorf("unpack target exists: %s", &[newdirectory]);
    } else {
        functions::erasedir(newdirectory);
    }

    // Extract main tarball.
    proc::info(&proc::sprintf("unpacking %s", &[&tarfile]));
    let mut tar = Archive::new(&catfile(&[&pkg.basedir, &tarfile]), None, None);
    // The ".pc" exclusion is only needed for 3.0 (quilt) and to avoid
    // having an upstream or debian tarball provide a directory with
    // symlinks that would be blindly followed when applying patches.
    let tar_options: Vec<String> = [
        "--anchored",
        "--no-wildcards-match-slash",
        "--exclude",
        "*/.pc",
        "--exclude",
        ".pc",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    tar.extract(newdirectory, &tar_options, false, false);

    // Extract additional orig tarballs.
    let mut subdirs: Vec<String> = addonfile.keys().cloned().collect();
    subdirs.sort();
    for subdir in subdirs {
        let file = &addonfile[&subdir];
        proc::info(&proc::sprintf("unpacking %s", &[file]));

        // If the pathname is an empty directory, just silently remove
        // it, as it might be part of a git repository, as a submodule
        // for example.
        let _ = fs::remove_dir(catfile(&[newdirectory, &subdir]));
        let sub_path = catfile(&[newdirectory, &subdir]);
        if proc::perl_e(&sub_path) {
            proc::warningf(
                "required removal of '%s' installed by original tarball",
                &[&subdir],
            );
            functions::erasedir(&sub_path);
        }
        let mut tar = Archive::new(&catfile(&[&pkg.basedir, file]), None, None);
        tar.extract(&sub_path, &[], false, false);
    }

    // Stop here if debianization is not wanted.
    if pkg.options.skip_debianization {
        return;
    }

    // Extract debian tarball after removing the debian directory.
    proc::info(&proc::sprintf("unpacking %s", &[&debianfile]));
    functions::erasedir(&catfile(&[newdirectory, "debian"]));
    let mut tar = Archive::new(&catfile(&[&pkg.basedir, &debianfile]), None, None);
    tar.extract(newdirectory, &tar_options, true, false);

    // Apply patches (in a separate method as it might be overridden).
    if !pkg.options.skip_patches {
        let opts = PatchOpts {
            usage: Some("unpack".to_string()),
            ..Default::default()
        };
        pkg.apply_patches(newdirectory, &opts);
    }
}

// ---------------------------------------------------------------------
// patches
// ---------------------------------------------------------------------

/// Options hash for apply/unapply/check_patches_applied.
#[derive(Default, Clone)]
pub struct PatchOpts {
    pub skip_auto: bool,
    pub usage: Option<String>,
    pub verbose: Option<bool>,
    pub warn_options: bool,
    pub quiet: bool,
    pub timestamp: Option<i64>,
    pub skip_auto_patch: Option<String>,
}

/// `get_autopatch_name` — V2 returns the fixed name; V3::Quilt
/// overrides (dispatched via `Package::get_autopatch_name`).
pub fn get_autopatch_name(pkg: &Package) -> String {
    match pkg.kind {
        FormatKind::V3Quilt => {
            if pkg.options.single_debian_patch {
                "debian-changes".to_string()
            } else {
                format!("debian-changes-{}", pkg.fields.get("Version").unwrap_or(""))
            }
        }
        _ => "zz_debian-diff-auto".to_string(),
    }
}

/// `_get_patches($dir, %opts)`.
pub fn get_patches(pkg: &Package, dir: &str, skip_auto: bool) -> Vec<String> {
    let mut patches = Vec::new();
    let pd = catfile(&[dir, "debian", "patches"]);
    let auto_patch = get_autopatch_name(pkg);
    if proc::perl_d(&pd) {
        let rd = match fs::read_dir(&pd) {
            Ok(r) => r,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&proc::sprintf("cannot opendir %s", &[&pd]));
            }
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let patch_name_re = regex::Regex::new(r"^[\w-]+$").unwrap();
        for patch in names {
            // patches match same rules as run-parts
            if !patch_name_re.is_match(&patch) {
                continue;
            }
            if !proc::perl_f(&catfile(&[&pd, &patch])) {
                continue;
            }
            if skip_auto && patch == auto_patch {
                continue;
            }
            patches.push(patch);
        }
    }
    patches
}

/// `apply_patches($dir, %opts)` — V2 implementation.
pub fn apply_patches(pkg: &mut Package, dir: &str, opts: &PatchOpts) {
    let patches = get_patches(pkg, dir, opts.skip_auto);
    if patches.is_empty() {
        return;
    }
    let applied = catfile(&[dir, "debian", "patches", ".dpkg-source-applied"]);
    // open '>' + print "# During $usage\n"
    let usage = opts.usage.clone().unwrap_or_default();
    if let Err(e) = fs::write(&applied, format!("# During {usage}\n")) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("cannot write %s", &[&applied]));
    }
    let timestamp = functions::fs_time(&applied);
    for patch in get_patches(pkg, dir, opts.skip_auto) {
        let path = catfile(&[dir, "debian", "patches", &patch]);
        if !opts.skip_auto {
            proc::info(&proc::sprintf("applying %s", &[&patch]));
        }
        let mut patch_obj = Patch::new(&path);
        let mut popts = DiffOpts {
            force_timestamp: Some(true),
            timestamp: Some(timestamp),
            add_options: vec!["-E".to_string()],
            ..Default::default()
        };
        patch_obj.apply(dir, &mut popts);
        // append "$patch\n" to applied file
        use std::io::Write;
        if let Ok(mut f) = fs::OpenOptions::new().append(true).open(&applied) {
            let _ = writeln!(f, "{patch}");
        }
    }
    // close($applied_fh) — unchecked in perl
}

/// `unapply_patches($dir, %opts)` — V2 implementation.
pub fn unapply_patches(pkg: &mut Package, dir: &str, opts: &PatchOpts) {
    let mut patches = get_patches(pkg, dir, opts.skip_auto);
    patches.reverse();
    if patches.is_empty() {
        return;
    }
    let applied = catfile(&[dir, "debian", "patches", ".dpkg-source-applied"]);
    let timestamp = functions::fs_time(&applied);
    for patch in patches {
        let path = catfile(&[dir, "debian", "patches", &patch]);
        if !opts.quiet {
            proc::info(&proc::sprintf("unapplying %s", &[&patch]));
        }
        let mut patch_obj = Patch::new(&path);
        let mut popts = DiffOpts {
            force_timestamp: Some(true),
            verbose: Some(false),
            timestamp: Some(timestamp),
            add_options: vec!["-E".to_string(), "-R".to_string()],
            ..Default::default()
        };
        patch_obj.apply(dir, &mut popts);
    }
    let _ = fs::remove_file(&applied); // unlink unchecked
}

/// `_upstream_tarball_template`.
pub fn upstream_tarball_template(pkg: &Package) -> String {
    let mut exts: Vec<String> = compression::compression_get_list()
        .iter()
        .map(|c| compression::compression_get_file_extension(c).to_string())
        .collect();
    exts.sort();
    catfile(&[
        "..",
        &format!(
            "{}.orig.tar.{{{}}}",
            pkg.get_basename(false),
            exts.join(",")
        ),
    ])
}

/// `can_build`.
pub fn can_build(pkg: &mut Package, _dir: &str) -> (bool, String) {
    if !pkg.find_original_tarballs(true, false, None).is_empty() {
        return (true, String::new());
    }
    if pkg.options.create_empty_orig && !pkg.find_original_tarballs(false, true, None).is_empty() {
        return (true, String::new());
    }
    (
        false,
        proc::sprintf(
            "no upstream tarball found at %s",
            &[&upstream_tarball_template(pkg)],
        ),
    )
}

/// `before_build`.
pub fn before_build(pkg: &mut Package, dir: &str) {
    if pkg.options.preparation.unwrap_or(false) {
        pkg.check_patches_applied(dir);
    }
}

/// `after_build` — V2 implementation (V3::Quilt overrides).
pub fn after_build(pkg: &mut Package, dir: &str) {
    let applied = catfile(&[dir, "debian", "patches", ".dpkg-source-applied"]);
    let mut reason = String::new();
    if proc::perl_e(&applied) {
        reason = functions::file_slurp(&applied);
    }
    let opt_unapply = pkg.options.unapply_patches.clone().unwrap_or_default();
    if (opt_unapply == "auto" && reason.starts_with("# During preparation")) || opt_unapply == "yes"
    {
        let opts = PatchOpts::default();
        pkg.unapply_patches(dir, &opts);
    }
}

/// `prepare_build`.
pub fn prepare_build(pkg: &mut Package, dir: &str) {
    let _ = dir;
    let regex_part = format!(
        "{}|(^|/)debian/patches/.dpkg-source-applied$",
        pkg.options.diff_ignore_regex
    );
    pkg.diff_options = Some(DiffConfig {
        diff_ignore_regex: regex_part,
        include_removal: pkg.options.include_removal,
        include_timestamp: pkg.options.include_timestamp,
        use_dev_null: true,
        diff_ignore_func: None,
    });
    pkg.options
        .tar_ignore
        .push("debian/patches/.dpkg-source-applied".to_string());
    if pkg.options.preparation.unwrap_or(false) {
        pkg.check_patches_applied(dir);
    }
    if pkg.options.create_empty_orig && pkg.find_original_tarballs(true, false, None).is_empty() {
        // No main orig.tar, create a dummy one.
        let filename = format!(
            "{}.orig.tar.{}",
            pkg.get_basename(false),
            pkg.options.comp_ext.clone().unwrap_or_default()
        );
        let mut tar = Archive::new(
            &filename,
            compression::compression_guess_from_filename(&filename),
            pkg.options.comp_level.as_deref(),
        );
        tar.create(&[], None, None);
        tar.finish();
    }
}

/// `check_patches_applied` — V2 implementation.
pub fn check_patches_applied(pkg: &mut Package, dir: &str) {
    let applied = catfile(&[dir, "debian", "patches", ".dpkg-source-applied"]);
    if !proc::perl_e(&applied) {
        proc::info("patches are not applied, applying them now");
        let opts = PatchOpts {
            usage: Some("preparation".to_string()),
            ..Default::default()
        };
        pkg.apply_patches(dir, &opts);
    }
}

// ---------------------------------------------------------------------
// _generate_patch
// ---------------------------------------------------------------------

/// Result of `_generate_patch` — the tmpdiff path (kept alive by
/// caller's exit handler).
pub fn generate_patch(
    pkg: &mut Package,
    dir: &str,
    order_from: Option<&str>,
    header_from: Option<&str>,
    handle_binary: Option<HandleBinaryFn>,
    skip_auto: bool,
    usage: &str,
) -> String {
    let (dirname, updir) = fileparse(dir);
    let basedirname = pkg.get_basename(false).replace('_', "-");

    // Identify original tarballs.
    let mut tarfile: Option<String> = None;
    let mut addonfile: HashMap<String, String> = HashMap::new();
    let re_ext = format!(
        "(?:{})",
        compression::compression_get_file_extension_regex()
    );
    let main_re = regex::Regex::new(&format!(r"\.orig\.tar\.{}$", re_ext)).unwrap();
    let addon_re =
        regex::Regex::new(&format!(r"\.orig-([[:alnum:]-]+)\.tar\.{}$", re_ext)).unwrap();

    let mut origtarfiles: Vec<String> = Vec::new();
    let mut origtarsigns: Vec<String> = Vec::new();
    let mut files = pkg.find_original_tarballs(true, true, None);
    files.sort();
    for file in files {
        if main_re.is_match(&file) {
            if let Some(prev) = &tarfile {
                proc::errorf(
                    "several orig.tar files found (%s and %s) but only one is allowed",
                    &[prev, &file],
                );
            }
            tarfile = Some(file.clone());
        } else if let Some(c) = addon_re.captures(&file) {
            addonfile.insert(c[1].to_string(), file.clone());
        } else {
            continue;
        }
        origtarfiles.push(file.clone());
        pkg.add_file(&file);

        // Check for an upstream signature.
        let sig = format!("{file}.sig");
        let asc = format!("{file}.asc");
        if proc::perl_e(&sig) && !proc::perl_e(&asc) {
            pkg.armor_original_tarball_signature(&sig, &asc);
        }
        if proc::perl_e(&asc) {
            origtarfiles.push(asc.clone());
            origtarsigns.push(asc.clone());
            pkg.add_file(&asc);
        }
    }

    let Some(tarfile) = tarfile else {
        proc::errorf(
            "no upstream tarball found at %s",
            &[&upstream_tarball_template(pkg)],
        );
    };

    if usage == "build" {
        if !origtarsigns.is_empty() {
            pkg.check_original_tarball_signature(dir, &origtarsigns);
        } else {
            let key = pkg.get_upstream_signing_key(dir);
            if proc::perl_e(&key) {
                proc::warning("upstream signing key but no upstream tarball signature");
            }
        }
        for origtarfile in &origtarfiles {
            proc::info(&proc::sprintf(
                "building %s using existing %s",
                &[pkg.fields.get("Source").unwrap_or(""), origtarfile],
            ));
        }
    }

    // Unpack a second copy for comparison.
    let tmp = proc::tempdir(&format!("{dirname}.orig.XXXXXX"), &updir);
    let tmp_for_handler = tmp.clone();
    proc::push_exit_handler(move || {
        functions::erasedir(&tmp_for_handler);
    });

    // Extract main tarball.
    let mut tar = Archive::new(&tarfile, None, None);
    tar.extract(&tmp, &[], false, false);

    // Extract additional orig tarballs.
    for (subdir, file) in &addonfile {
        let mut tar = Archive::new(file, None, None);
        tar.extract(&catfile(&[&tmp, subdir]), &[], false, false);
    }

    // Copy over the debian directory.
    functions::erasedir(&catfile(&[&tmp, "debian"]));
    proc::perl_system(&[
        "cp".into(),
        "-a".into(),
        "--".into(),
        catfile(&[dir, "debian"]),
        format!("{tmp}/"),
    ]);
    if !proc::wait_status().is_success() {
        proc::subprocerr("copy of the debian directory");
    }

    // Apply all patches except the last automatic one.
    let popts = PatchOpts {
        skip_auto,
        usage: Some("build".to_string()),
        ..Default::default()
    };
    pkg.apply_patches(&tmp, &popts);

    // Create a patch.
    let tmpdiff = proc::tempfile_tmpdir(&format!("{}.diff.XXXXXX", pkg.get_basename(true)));
    let tmpdiff_for_handler = tmpdiff.clone();
    proc::push_exit_handler(move || {
        let _ = fs::remove_file(&tmpdiff_for_handler);
    });
    let mut diff = Patch::new_opts(&tmpdiff, Some("none"), None);
    diff.create(&DiffOpts::default());

    // Header: computed eagerly (perl defers via closure to finish();
    // content is deterministic either way).
    let header_text = if let Some(hf) = header_from {
        if proc::perl_e(hf) {
            let mut header_patch = Patch::new(hf);
            let analysis = header_patch.analyze(dir, false, false);
            analysis.patchheader
        } else {
            get_patch_header(pkg, dir)
        }
    } else {
        get_patch_header(pkg, dir)
    };
    diff.set_header(PatchHeader::Text(header_text));

    let mut dopts = DiffOpts {
        basedirname: Some(basedirname.clone()),
        order_from: order_from.map(|s| s.to_string()),
        handle_binary_func: handle_binary,
        ..DiffOpts::default()
    };
    if let Some(d) = &pkg.diff_options {
        dopts.diff_ignore_regex = if d.diff_ignore_regex.is_empty() {
            None
        } else {
            Some(
                regex::Regex::new(&d.diff_ignore_regex)
                    .unwrap_or_else(|e| proc::error(&e.to_string())),
            )
        };
        dopts.diff_ignore_func = d.diff_ignore_func.clone();
        dopts.include_removal = Some(d.include_removal);
        dopts.include_timestamp = Some(d.include_timestamp);
        dopts.use_dev_null = d.use_dev_null;
    }
    diff.add_diff_directory(&tmp, dir, &dopts);
    if !diff.finish() {
        proc::error("unrepresentable changes to source");
    }

    if proc::perl_s(&tmpdiff) {
        proc::info("local changes detected, the modified files are:");
        let analysis = diff.analyze(dir, false, false);
        let mut keys: Vec<String> = analysis.filepatched.keys().cloned().collect();
        keys.sort();
        for fn_ in keys {
            println!(" {fn_}");
        }
    }

    // Remove the temporary directory.
    functions::erasedir(&tmp);
    proc::pop_exit_handler();
    proc::pop_exit_handler();

    tmpdiff
}

// ---------------------------------------------------------------------
// _get_patch_header
// ---------------------------------------------------------------------

/// `_get_patch_header($dir)`.
pub fn get_patch_header(pkg: &Package, dir: &str) -> String {
    let mut ph = catfile(&[dir, "debian", "source", "local-patch-header"]);
    if !proc::perl_f(&ph) {
        ph = catfile(&[dir, "debian", "source", "patch-header"]);
    }
    if proc::perl_f(&ph) {
        return functions::file_slurp(&ph);
    }

    if pkg.options.single_debian_patch {
        return "Description: Autogenerated patch header for a single-debian-patch file.\n The delta against upstream is either kept as a single patch, or maintained\n in some VCS, and exported as a single patch instead of more manageable\n atomic patches.\nForwarded: not-needed\n\n---\n".to_string();
    }

    let ch_file = pkg.options.changelog_file.clone();
    let ch_info = sigmaos_dpkg_genchanges::changelog_parse_fields(
        ch_file.as_deref().unwrap_or("debian/changelog"),
        None,
        15,
    );
    if ch_info.items.is_empty() {
        return String::new();
    }
    let mut header = Control::new(CTRL_UNKNOWN);
    let changes = ch_info.get("Changes").unwrap_or("").to_string();
    let maintainer = ch_info.get("Maintainer").unwrap_or("").to_string();
    header.set(
        "Description",
        &format!(
            "<short summary of the patch>\nTODO: Put a short summary on the line above and replace this paragraph\nwith a longer explanation of this change. Complete the meta-information\nwith other relevant fields (see below for details). To make it easier, the\ninformation below has been extracted from the changelog. Adjust it or drop\nit.\n{changes}\n"
        ),
    );
    header.set("Author", &maintainer);
    let mut text = header.output();
    // run_vendor_hook('extend-patch-header', \$text, $ch_info)
    let ch_map: HashMap<String, String> = ch_info.items.iter().cloned().collect();
    vendor::extend_patch_header(&mut text, &ch_map);
    let yyyy_mm_dd = chrono::Utc::now().format("%Y-%m-%d").to_string();
    text.push_str(&format!(
        "\n---\nThe information above should follow the Patch Tagging Guidelines, please\ncheckout https://dep.debian.net/deps/dep3/ to learn about the format. Here\nare templates for supplementary fields that you might want to add:\n\nOrigin: (upstream|backport|vendor|other), (<patch-url>|commit:<commit-id>)\nBug: <upstream-bugtracker-url>\nBug-Debian: https://bugs.debian.org/<bugnumber>\nBug-Ubuntu: https://launchpad.net/bugs/<bugnumber>\nForwarded: (no|not-needed|<patch-forwarded-url>)\nApplied-Upstream: <version>, (<commit-url>|commit:<commid-id>)\nReviewed-By: <name and email of someone who approved/reviewed the patch>\nLast-Update: {yyyy_mm_dd}\n\n"
    ));
    text
}

// ---------------------------------------------------------------------
// register_patch / _is_bad_patch_name / do_commit
// ---------------------------------------------------------------------

/// `register_patch($dir, $patch_file, $patch_name)` — V2 implementation
/// (V3::Quilt overrides series registration).
pub fn register_patch(pkg: &mut Package, dir: &str, patch_file: &str, patch_name: &str) -> String {
    if pkg.kind == FormatKind::V3Quilt {
        return crate::pkg_v3::quilt::register_patch(pkg, dir, patch_file, patch_name);
    }
    let patch = catfile(&[dir, "debian", "patches", patch_name]);
    if proc::perl_s(patch_file) {
        if let Err(e) = fs::copy(patch_file, &patch) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "failed to copy %s to %s",
                &[patch_file, &patch],
            ));
        }
        let mode = 0o666 & !functions::umask();
        if !functions::chmod_if_needed(mode, &patch) {
            proc::syserr(&proc::sprintf(
                "unable to change permission of '%s'",
                &[&patch],
            ));
        }
        let applied = catfile(&[dir, "debian", "patches", ".dpkg-source-applied"]);
        use std::io::Write;
        let mut f = match fs::OpenOptions::new().append(true).open(&applied) {
            Ok(f) => f,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&proc::sprintf("cannot write %s", &[&applied]));
            }
        };
        if writeln!(f, "{patch}").is_err() {
            // print failure — perl doesn't check print here
        }
        if let Err(e) = f.flush() {
            let _ = e;
        }
        drop(f);
        // close or syserr
        // (File close errors are not observable; match common path)
    } else if proc::perl_e(&patch) {
        proc::unlink(&patch);
    }
    patch
}

/// `_is_bad_patch_name($dir, $patch_name)`.
fn is_bad_patch_name(dir: &str, patch_name: Option<&str>) -> bool {
    let Some(name) = patch_name else { return true };
    if name.is_empty() {
        return true;
    }
    let patch = catfile(&[dir, "debian", "patches", name]);
    if proc::perl_e(&patch) {
        proc::warningf(
            "cannot register changes in %s, this patch already exists",
            &[&patch],
        );
        return true;
    }
    false
}

/// `do_commit` — shared by V2 and V3::Quilt (inherits).
pub fn do_commit(pkg: &mut Package, dir: &str) {
    let argv = pkg.options.argv.clone();
    let mut patch_name = argv.first().cloned();
    let mut tmpdiff = argv.get(1).cloned();

    pkg.prepare_build(dir);

    // Try to fix up a broken relative filename for the patch.
    if let Some(td) = &tmpdiff {
        if !proc::perl_e(td) {
            let mut fixed = td.clone();
            if !std::path::Path::new(td).is_absolute() {
                fixed = catfile(&[dir, td]);
            }
            if !proc::perl_e(&fixed) {
                proc::errorf("patch file '%s' doesn't exist", &[&fixed]);
            }
            tmpdiff = Some(fixed);
        }
    }

    let mut binaryfiles = BinaryFiles::new(dir);
    let bf_for_cb = std::rc::Rc::new(std::cell::RefCell::new(BinaryFiles::new(dir)));
    let _ = &mut binaryfiles;
    let bf2 = bf_for_cb.clone();
    let dir_for_cb = dir.to_string();
    let handle_binary: HandleBinaryFn = std::rc::Rc::new(move |_p, _old, new, _file| {
        let fn_ = pathutil::abs2rel(new, &dir_for_cb);
        bf2.borrow_mut().new_binary_found(&fn_);
    });

    if tmpdiff.is_none() {
        let td = generate_patch(
            pkg,
            dir,
            None,
            None,
            Some(handle_binary.clone()),
            false,
            "commit",
        );
        tmpdiff = Some(td);
        bf_for_cb
            .borrow_mut()
            .update_debian_source_include_binaries();
    }
    let tmpdiff = tmpdiff.unwrap();
    let td_for_handler = tmpdiff.clone();
    proc::push_exit_handler(move || {
        let _ = fs::remove_file(&td_for_handler);
    });
    if !proc::perl_s(&tmpdiff) {
        proc::unlink(&tmpdiff);
        proc::info("there are no local changes to record");
        proc::pop_exit_handler();
        return;
    }
    while is_bad_patch_name(dir, patch_name.as_deref()) {
        // Ask the patch name interactively.
        print!("Enter the desired patch name: ");
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => {
                proc::error("no patch name given; cannot proceed");
            }
            Ok(_) => {}
        }
        let mut name = line.trim_end_matches('\n').to_string();
        // chomp removes only trailing newline (and \r\n on some
        // platforms — perl chomp removes $/ = "\n" plus preceding \r)
        if name.ends_with('\r') {
            name.pop();
        }
        name = name.split_whitespace().collect::<Vec<_>>().join("-");
        name = name.replace('/', "");
        patch_name = Some(name);
    }
    let patch_dir = catdir(&[dir, "debian", "patches"]);
    functions::make_path(&patch_dir, 0o777);
    let patch = pkg.register_patch(dir, &tmpdiff, patch_name.as_deref().unwrap_or(""));

    let editors = [
        Some("sensible-editor".to_string()),
        std::env::var("VISUAL").ok(),
        std::env::var("EDITOR").ok(),
        Some("vi".to_string()),
    ];
    let editor = editors
        .iter()
        .flatten()
        .find(|e| pathutil::find_command(e).is_some())
        .cloned();
    let Some(editor) = editor else {
        proc::error("cannot find an editor");
    };
    proc::perl_system(&[editor.clone(), patch.clone()]);
    if !proc::wait_status().is_success() {
        proc::subprocerr(&editor);
    }
    proc::unlink(&tmpdiff);
    proc::pop_exit_handler();
    proc::info(&proc::sprintf(
        "local changes have been recorded in a new patch: %s",
        &[&patch],
    ));
}

// silence: field_transfer_single imported for main-script parity use
#[allow(dead_code)]
fn _ft(from: &Control, to: &mut Control, f: &str) -> Option<String> {
    field_transfer_single(from, to, f)
}

// ---------------------------------------------------------------------
// do_build
// ---------------------------------------------------------------------

/// `do_build`.
pub fn do_build(pkg: &mut Package, dir: &str) {
    let argv = pkg.options.argv.clone();
    if !argv.is_empty() {
        proc::usageerrf(
            "-b takes only one parameter with format '%s'",
            &[pkg.fields.get("Format").unwrap_or("")],
        );
    }
    pkg.prepare_build(dir);

    let include_binaries = pkg.options.include_binaries;
    let tar_ignore: Vec<String> = pkg
        .options
        .tar_ignore
        .iter()
        .map(|p| format!("--exclude={p}"))
        .collect();

    let sourcepackage = pkg.fields.get("Source").unwrap_or("").to_string();
    let basenamerev = pkg.get_basename(true);

    // Check if the debian directory contains unwanted binary files.
    let mut binaryfiles = BinaryFiles::new(dir);
    binaryfiles.detect_binary_files(include_binaries, &pkg.options.tar_ignore);

    // perl shares $binaryfiles between do_build and the handle_binary
    // closure — model with Rc<RefCell>.
    let bf = std::rc::Rc::new(std::cell::RefCell::new(binaryfiles));
    let bf_cb = bf.clone();
    let handle_binary: HandleBinaryFn = std::rc::Rc::new(move |p, _old, _new, file| {
        {
            let mut bf = bf_cb.borrow_mut();
            bf.new_binary_found(file);
            if include_binaries || bf.binary_is_allowed(file) {
                return;
            }
        }
        proc::errormsg(&proc::sprintf(
            "cannot represent change to %s: %s",
            &[file, "binary file contents changed"],
        ));
        proc::errormsg(&proc::sprintf(
                "add %s in debian/source/include-binaries if you want to store the modified binary in the debian tarball",
                &[file],
            ));
        p.register_error();
    });

    // Create a patch.
    let autopatch = catfile(&[dir, "debian", "patches", &get_autopatch_name(pkg)]);
    let auto_commit = pkg.options.auto_commit;
    let tmpdiff = generate_patch(
        pkg,
        dir,
        Some(&autopatch),
        Some(&autopatch),
        Some(handle_binary),
        auto_commit,
        "build",
    );
    let empty = !proc::perl_s(&tmpdiff);
    if !(empty || auto_commit) {
        proc::info(
            "Hint: make sure the version in debian/changelog matches the unpacked source tree",
        );
        proc::info("you can integrate the local changes with dpkg-source --commit");
        proc::errorf(
            "aborting due to unexpected upstream changes, see %s",
            &[&tmpdiff],
        );
    }
    let td_for_handler = tmpdiff.clone();
    proc::push_exit_handler(move || {
        let _ = fs::remove_file(&td_for_handler);
    });
    if include_binaries {
        bf.borrow_mut().update_debian_source_include_binaries();
    }

    // Install the diff as the new autopatch.
    if auto_commit {
        let patches_dir = catdir(&[dir, "debian", "patches"]);
        functions::make_path(&patches_dir, 0o777);
        let name = get_autopatch_name(pkg);
        let patch = pkg.register_patch(dir, &tmpdiff, &name);
        if proc::perl_e(&patch) {
            proc::info(&proc::sprintf(
                "local changes have been recorded in a new patch: %s",
                &[&patch],
            ));
        }
        // rmdir — no check on purpose
        let _ = fs::remove_dir(&patches_dir);
    }
    proc::unlink(&tmpdiff);
    proc::pop_exit_handler();

    // Create the debian.tar.
    let debianfile = format!(
        "{basenamerev}.debian.tar.{}",
        pkg.options.comp_ext.clone().unwrap_or_default()
    );
    proc::info(&proc::sprintf(
        "building %s in %s",
        &[&sourcepackage, &debianfile],
    ));
    let mut tar = Archive::new(&debianfile, None, pkg.options.comp_level.as_deref());
    tar.create(&tar_ignore, Some(dir), None);
    tar.add_directory("debian");
    for binary in bf.borrow().get_seen_binaries() {
        if !binary.starts_with("debian/") {
            tar.add_file(&binary);
        }
    }
    tar.finish();

    pkg.add_file(&debianfile);
}
