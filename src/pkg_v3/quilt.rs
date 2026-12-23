//! `Dpkg::Source::Package::V3::Quilt` — source format "3.0 (quilt)".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V3/Quilt.pm`:
//! quilt `.pc` metadata management on top of the V2 machinery.

use std::fs;

use crate::functions;
use crate::package::{CmdlineOpt, Package};
use crate::patch::Patch;
use crate::pathutil::{self, catfile};
use crate::proc;
use crate::quilt::Quilt;
use sigmaos_dpkg_shlibs as dp;

use crate::pkg_v2::{self, PatchOpts};

/// `init_options` — own defaults then SUPER (V2).
pub fn init_options(pkg: &mut Package) {
    pkg.options.single_debian_patch = pkg.options.single_debian_patch || false;
    // allow_version_of_quilt_db //= [] — Vec already empty.
    pkg_v2::init_options(pkg);
}

/// `describe_cmdline_options` — SUPER list + quilt's own.
pub fn describe_cmdline_options(_pkg: &Package) -> Vec<CmdlineOpt> {
    let mut v = pkg_v2::describe_cmdline_options();
    v.push(CmdlineOpt {
        name: "--single-debian-patch",
        help: "use a single debianization patch",
        when: "build",
    });
    v.push(CmdlineOpt {
        name: "--allow-version-of-quilt-db=<version>",
        help: "accept quilt metadata <version> even if unknown",
        when: "build",
    });
    v
}

/// `parse_cmdline_option` — SUPER first, then quilt options.
pub fn parse_cmdline_option(pkg: &mut Package, opt: &str) -> bool {
    if pkg_v2::parse_cmdline_option(pkg, opt) {
        return true;
    }
    if opt == "--single-debian-patch" {
        pkg.options.single_debian_patch = true;
        // For backwards compatibility.
        pkg.options.auto_commit = true;
        return true;
    }
    if let Some(v) = opt.strip_prefix("--allow-version-of-quilt-db=") {
        pkg.options.allow_version_of_quilt_db.push(v.to_string());
        return true;
    }
    false
}

/// `_build_quilt_object` — cached per dir.
pub fn build_quilt_object<'a>(pkg: &'a mut Package, dir: &str) -> &'a mut Quilt {
    pkg.quilt
        .entry(dir.to_string())
        .or_insert_with(|| Quilt::new(dir))
}

/// `can_build` — SUPER then quilt checks.
pub fn can_build(pkg: &mut Package, dir: &str) -> (bool, String) {
    let (ok, msg) = pkg_v2::can_build(pkg, dir);
    if !ok {
        // perl: return ($code, $msg) if $code == 0
        return (false, msg);
    }
    let v = sigmaos_dpkg_checkbuilddeps::DpkgVersion::new(pkg.fields.get("Version").unwrap_or(""));
    if v.is_native() {
        proc::warning("non-native package version does not contain a revision");
    }
    let problems = {
        let quilt = build_quilt_object(pkg, dir);
        quilt.find_problems()
    };
    if let Some(msg) = problems {
        return (false, msg);
    }
    (true, String::new())
}

/// `apply_patches` — quilt implementation.
pub fn apply_patches(pkg: &mut Package, dir: &str, opts: &PatchOpts) {
    let mut opts = opts.clone();
    let usage = opts.usage.clone().unwrap_or_default();
    if usage == "unpack" {
        opts.verbose = Some(true);
    } else if usage == "build" {
        opts.warn_options = true;
        opts.verbose = Some(false);
    }

    if usage == "unpack" {
        // When unpacking, make sure we have no quilt db, which would
        // be coming from a potentially untrusted origin.
        functions::erasedir(&catfile(&[dir, ".pc"]));
    }
    // Pre-fetch everything needed from pkg before borrowing quilt
    // (which holds &mut pkg).
    let unapply_auto = pkg.options.unapply_patches.as_deref() == Some("auto");
    let auto_patch = pkg_v2::get_autopatch_name(pkg);
    {
        let quilt = build_quilt_object(pkg, dir);
        if opts.warn_options {
            quilt.load_series(true); // Trigger warnings
        }

        // Always create the quilt db so that if the maintainer calls
        // quilt to create a patch, it's stored in the right directory.
        quilt.save_db();

        // Update debian/patches/series symlink if needed.
        let series = quilt.get_series_file();
        let basename = pathutil::basename(&series);
        if basename != "series" {
            let dest = quilt.get_patch_file("series");
            // unlink($dest) if -l $dest; unless (-f _) don't overwrite
            let lst = fs::symlink_metadata(&dest).ok();
            let was_symlink = lst
                .as_ref()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            if was_symlink {
                let _ = fs::remove_file(&dest);
            }
            // perl `-f _` uses the lstat buffer from the -l test.
            let is_plain = lst
                .as_ref()
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            if !is_plain {
                if let Err(e) = std::os::unix::fs::symlink(&basename, &dest) {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf("can't create symlink %s", &[&dest]));
                }
            }
        }

        if quilt.series().is_empty() {
            return;
        }

        proc::info(&proc::sprintf(
            "using patch list from %s",
            &[&format!("debian/patches/{basename}")],
        ));

        if usage == "preparation" && unapply_auto {
            // We're applying the patches in --before-build, remember
            // to unapply them afterwards in --after-build.
            let pc_unapply = quilt.get_db_file(".dpkg-source-unapply");
            functions::file_touch(&pc_unapply);
        }

        // Apply patches.
        let pc_applied = quilt.get_db_file("applied-patches");
        let timestamp = functions::fs_time(&pc_applied);
        loop {
            let next = quilt.next().map(|s| s.to_string());
            match next {
                None => break,
                Some(n) => {
                    if opts.skip_auto && n == auto_patch {
                        break;
                    }
                    quilt.push(&mut crate::quilt::PushOpts {
                        verbose: opts.verbose,
                        timestamp: Some(timestamp),
                    });
                }
            }
        }
    }
}

/// `unapply_patches` — quilt implementation.
pub fn unapply_patches(pkg: &mut Package, dir: &str, opts: &PatchOpts) {
    let mut opts = opts.clone();
    if opts.verbose.is_none() {
        opts.verbose = Some(true);
    }
    let quilt = build_quilt_object(pkg, dir);
    let pc_applied = quilt.get_db_file("applied-patches");
    let applied_empty = quilt.applied().is_empty();
    let timestamp = if applied_empty {
        None
    } else {
        Some(functions::fs_time(&pc_applied))
    };
    while quilt.top().is_some() {
        quilt.pop(&mut crate::quilt::PopOpts {
            verbose: opts.verbose,
            timestamp,
            reverse_apply: false,
        });
    }
    functions::erasedir(&quilt.get_db_dir());
}

/// `prepare_build` — SUPER + quilt diff_ignore_func.
pub fn prepare_build(pkg: &mut Package, dir: &str) {
    pkg_v2::prepare_build(pkg, dir);
    // Skip .pc directories of quilt by default and ignore difference
    // on debian/patches/series symlinks and d/p/.dpkg-source-applied
    // stamp file created by ourselves.
    let regex_src = pkg
        .diff_options
        .as_ref()
        .map(|d| d.diff_ignore_regex.clone())
        .unwrap_or_default();
    let re = regex::Regex::new(&regex_src).unwrap_or_else(|e| proc::error(&e.to_string()));
    let func: crate::patch::IgnoreFn = std::rc::Rc::new(move |pathname| {
        if pathname == "debian/patches/series" && proc::perl_l(pathname) {
            return true;
        }
        if pathname.starts_with(".pc/") || pathname == ".pc" {
            return true;
        }
        if re.is_match(pathname) {
            return true;
        }
        false
    });
    if let Some(d) = &mut pkg.diff_options {
        d.diff_ignore_func = Some(func);
    }
}

/// `do_build` — quilt db version check then SUPER.
pub fn do_build(pkg: &mut Package, dir: &str) {
    let db_version = {
        let quilt = build_quilt_object(pkg, dir);
        quilt.get_db_version()
    };
    if let Some(version) = db_version {
        if version != "2" {
            if pkg
                .options
                .allow_version_of_quilt_db
                .iter()
                .any(|v| v == &version)
            {
                proc::warningf("unsupported version of the quilt metadata: %s", &[&version]);
            } else {
                proc::errorf("unsupported version of the quilt metadata: %s", &[&version]);
            }
        }
    }
    pkg_v2::do_build(pkg, dir);
}

/// `after_build` — quilt implementation.
pub fn after_build(pkg: &mut Package, dir: &str) {
    let opt_unapply = pkg.options.unapply_patches.clone().unwrap_or_default();
    let pc_unapply = {
        let quilt = build_quilt_object(pkg, dir);
        quilt.get_db_file(".dpkg-source-unapply")
    };
    if (opt_unapply == "auto" && proc::perl_e(&pc_unapply)) || opt_unapply == "yes" {
        let _ = fs::remove_file(&pc_unapply);
        let opts = PatchOpts::default();
        pkg.unapply_patches(dir, &opts);
    }
}

/// `check_patches_applied` — quilt implementation.
pub fn check_patches_applied(pkg: &mut Package, dir: &str) {
    let next = {
        let quilt = build_quilt_object(pkg, dir);
        quilt.next().map(|s| s.to_string())
    };
    let Some(next) = next else {
        return;
    };
    let first_patch = catfile(&[dir, "debian", "patches", &next]);
    let mut patch_obj = Patch::new(&first_patch);
    let mut copts = crate::patch::DiffOpts {
        fatal_dupes: true,
        ..Default::default()
    };
    if !patch_obj.check_apply(dir, &mut copts) {
        return;
    }
    let opts = PatchOpts {
        usage: Some("preparation".to_string()),
        verbose: Some(true),
        ..Default::default()
    };
    pkg.apply_patches(dir, &opts);
}

/// `register_patch` — quilt implementation.
pub fn register_patch(pkg: &mut Package, dir: &str, tmpdiff: &str, patch_name: &str) -> String {
    let patch = {
        let quilt = build_quilt_object(pkg, dir);
        quilt.get_patch_file(patch_name)
    };

    if proc::perl_s(tmpdiff) {
        if let Err(e) = fs::copy(tmpdiff, &patch) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf(
                "failed to copy %s to %s",
                &[tmpdiff, &patch],
            ));
        }
        let mode = 0o666 & !functions::umask();
        if !functions::chmod_if_needed(mode, &patch) {
            proc::syserr(&proc::sprintf(
                "unable to change permission of '%s'",
                &[&patch],
            ));
        }
    } else if proc::perl_e(&patch) {
        proc::unlink(&patch);
    }

    {
        let quilt = build_quilt_object(pkg, dir);
        if proc::perl_e(&patch) {
            // Add patch to series file.
            quilt.register(patch_name);
        } else {
            // Remove auto_patch from series.
            quilt.unregister(patch_name);
        }
    }
    patch
}

/// V3::Quilt inherits V2's do_extract — no override.
pub fn do_extract(pkg: &mut Package, newdirectory: &str) {
    pkg_v2::do_extract(pkg, newdirectory);
}
