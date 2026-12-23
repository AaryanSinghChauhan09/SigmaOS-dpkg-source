//! `Dpkg::Source::Package::V3::Git` — source format "3.0 (git)".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V3/Git.pm`.

use crate::functions;
use crate::package::{CmdlineOpt, Package};
use crate::pathutil::{self, catfile, fileparse};
use crate::proc;
use sigmaos_dpkg_shlibs as dp;

/// Git.pm deletes these env vars at module load — replicate by
/// removing them lazily before each git invocation via env_remove
/// in the spawned commands (perl deletes process-wide at `use` time;
/// we scrub in do_build/do_extract which are the only entry points).
fn scrub_git_env() {
    for v in [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_WORK_TREE",
    ] {
        std::env::remove_var(v);
    }
}

fn git(args: &[&str]) -> proc::WaitStatus {
    scrub_git_env();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    proc::perl_system(&argv)
}

fn git_owned(args: &[String]) -> proc::WaitStatus {
    scrub_git_env();
    proc::perl_system(args)
}

/// `_check_workdir($srcdir)`.
fn check_workdir(srcdir: &str) {
    if !proc::perl_d(&format!("{srcdir}/.git")) {
        proc::errorf(
            "source directory is not the top directory of a git repository (%s/.git not present), but Format git was specified",
            &[srcdir],
        );
    }
    if proc::perl_s(&format!("{srcdir}/.gitmodules")) {
        proc::errorf(
            "git repository %s uses submodules; this is not yet supported",
            &[srcdir],
        );
    }
}

/// `_parse_vcs_git($vcs_git)` → (url, Option<branch>).
fn parse_vcs_git(vcs_git: &str) -> (String, Option<String>) {
    // perl: my ($url, $opt, $branch) = split ' ', $vcs_git
    let parts: Vec<&str> = vcs_git.split_whitespace().collect();
    if parts.len() >= 3 && parts[1] == "-b" {
        (parts[0].to_string(), Some(parts[2].to_string()))
    } else {
        (parts.first().copied().unwrap_or("").to_string(), None)
    }
}

/// `describe_cmdline_options` — Package (V3 base) has none; Git's own.
pub fn describe_cmdline_options() -> Vec<CmdlineOpt> {
    vec![
        CmdlineOpt {
            name: "--git-ref=<ref>",
            help: "specify a git <ref> to include in the git bundle",
            when: "build",
        },
        CmdlineOpt {
            name: "--git-depth=<number>",
            help: "create a shallow clone with <number> depth",
            when: "build",
        },
    ]
}

/// `parse_cmdline_option`.
pub fn parse_cmdline_option(pkg: &mut Package, opt: &str) -> bool {
    if let Some(r) = opt.strip_prefix("--git-ref=") {
        pkg.options.git_ref.push(r.to_string());
        return true;
    }
    if let Some(d) = opt.strip_prefix("--git-depth=") {
        if !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()) {
            pkg.options.git_depth = d.parse().ok();
            return true;
        }
        return false;
    }
    false
}

/// `can_build`.
pub fn can_build(_pkg: &Package, dir: &str) -> (bool, String) {
    if !proc::perl_d(&format!("{dir}/.git")) {
        return (false, "doesn't contain a git repository".to_string());
    }
    (true, String::new())
}

/// `do_build`.
pub fn do_build(pkg: &mut Package, dir: &str) {
    let diff_ignore_regex = pkg.options.diff_ignore_regex.clone();

    let dir = dir.trim_end_matches('/').to_string();
    let (dirname, updir) = fileparse(&dir);
    let basenamerev = pkg.get_basename(true);

    check_workdir(&dir);

    let old_cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    if let Err(e) = std::env::set_current_dir(&dir) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&dir]));
    }

    // Check for uncommitted files.
    // To support dpkg-source -i, get a list of files equivalent to the
    // ones git status finds, and remove any ignored files from it.
    let mut ignores: Vec<String> = vec!["--exclude-per-directory=.gitignore".to_string()];
    let core_excludesfile = {
        scrub_git_env();
        let out = proc::qx_capture("git config --get core.excludesfile");
        out.strip_suffix('\n').unwrap_or(&out).to_string()
    };
    if !core_excludesfile.is_empty() && proc::perl_e(&core_excludesfile) {
        ignores.push(format!("--exclude-from={core_excludesfile}"));
    }
    if proc::perl_e(".git/info/exclude") {
        ignores.push("--exclude-from=.git/info/exclude".to_string());
    }
    // open '-|' git ls-files --modified --deleted -z --others @ignores
    let mut ls_args: Vec<String> = vec![
        "ls-files".into(),
        "--modified".into(),
        "--deleted".into(),
        "-z".into(),
        "--others".into(),
    ];
    ls_args.extend(ignores);
    scrub_git_env();
    let child = std::process::Command::new("git")
        .args(&ls_args)
        .stdout(std::process::Stdio::piped())
        .spawn();
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            dp::set_errno(&e);
            proc::subprocerr("git ls-files");
        }
    };
    let output = child.wait_with_output().unwrap_or_else(|e| {
        dp::set_errno(&e);
        proc::syserr("error reading git ls-files output");
    });
    if !output.status.success() {
        proc::syserr("git ls-files exited nonzero");
    }
    let mut files: Vec<String> = Vec::new();
    for entry in output.stdout.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let name = String::from_utf8_lossy(entry).into_owned();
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

    // If a depth was specified, need to create a shallow clone and
    // bundle that.
    let mut tmp: Option<String> = None;
    let mut shallowfile: Option<String> = None;
    if let Some(depth) = pkg.options.git_depth {
        if let Err(e) = std::env::set_current_dir(&old_cwd) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&old_cwd]));
        }
        let t = proc::tempdir(&format!("{dirname}.git.XXXXXX"), &updir);
        let t_for_handler = t.clone();
        proc::push_exit_handler(move || {
            functions::erasedir(&t_for_handler);
        });
        tmp = Some(t.clone());
        let clone_dir = format!("{t}/repo.git");
        // file:// is needed to avoid local cloning, which does not
        // create a shallow clone.
        proc::info(&proc::sprintf(
            "creating shallow clone with depth %s",
            &[&depth.to_string()],
        ));
        let abs = pathutil::realpath(&dir).unwrap_or_else(|| dir.clone());
        git(&[
            "clone",
            &format!("--depth={depth}"),
            "--quiet",
            "--bare",
            &format!("file://{abs}"),
            &clone_dir,
        ]);
        if !proc::wait_status().is_success() {
            proc::subprocerr("git clone");
        }
        if let Err(e) = std::env::set_current_dir(&clone_dir) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&clone_dir]));
        }
        shallowfile = Some(format!("{basenamerev}.gitshallow"));
        proc::perl_system(&[
            "cp".into(),
            "-f".into(),
            "shallow".into(),
            format!("{old_cwd}/{}", shallowfile.as_ref().unwrap()),
        ]);
        if !proc::wait_status().is_success() {
            proc::subprocerr("cp shallow");
        }
    }

    // Create the git bundle.
    let bundlefile = format!("{basenamerev}.git");
    let bundle_arg: Vec<String> = if !pkg.options.git_ref.is_empty() {
        pkg.options.git_ref.clone()
    } else {
        vec!["--all".to_string()]
    };
    proc::info(&proc::sprintf("bundling: %s", &[&bundle_arg.join(" ")]));
    let mut bargs: Vec<String> = vec![
        "bundle".into(),
        "create".into(),
        format!("{old_cwd}/{bundlefile}"),
    ];
    bargs.extend(bundle_arg.iter().cloned());
    // ensure HEAD is included no matter what; '--' avoids ambiguity
    // error when referring to eg, a debian branch.
    bargs.push("HEAD".into());
    bargs.push("--".into());
    git_owned(&bargs);
    if !proc::wait_status().is_success() {
        proc::subprocerr("git bundle");
    }

    if let Err(e) = std::env::set_current_dir(&old_cwd) {
        dp::set_errno(&e);
        proc::syserr(&proc::sprintf("unable to chdir to '%s'", &[&old_cwd]));
    }

    if let Some(t) = &tmp {
        functions::erasedir(t);
        proc::pop_exit_handler();
    }

    pkg.add_file(&bundlefile);
    if let Some(sf) = &shallowfile {
        pkg.add_file(sf);
    }
}

/// `do_extract`.
pub fn do_extract(pkg: &mut Package, newdirectory: &str) {
    let basenamerev = pkg.get_basename(true);

    let mut bundle: Option<String> = None;
    let mut shallow: Option<String> = None;
    for file in pkg.get_files().to_vec() {
        if file == format!("{basenamerev}.git") {
            if bundle.is_some() {
                proc::error("format v3.0 (git) uses only one .git file");
            }
            bundle = Some(file);
        } else if file == format!("{basenamerev}.gitshallow") {
            if shallow.is_some() {
                proc::error("format v3.0 (git) uses only one .gitshallow file");
            }
            shallow = Some(file);
        } else {
            proc::errorf("format v3.0 (git) unknown file: %s", &[&file]);
        }
    }
    let Some(bundle) = bundle else {
        proc::errorf(
            "format v3.0 (git) expected %s",
            &[&format!("{basenamerev}.git")],
        );
    };

    if pkg.options.no_overwrite_dir && proc::perl_e(newdirectory) {
        proc::errorf("unpack target exists: %s", &[newdirectory]);
    } else {
        functions::erasedir(newdirectory);
    }

    // Extract git bundle.
    proc::info(&proc::sprintf("cloning %s", &[&bundle]));
    let bundle_path = catfile(&[&pkg.basedir, &bundle]);
    git(&[
        "clone",
        "--quiet",
        "--origin=bundle",
        &bundle_path,
        newdirectory,
    ]);
    if !proc::wait_status().is_success() {
        proc::subprocerr("git bundle");
    }

    if let Some(shallow) = &shallow {
        // Move shallow info file into place, so git does not try to
        // follow parents of shallow refs.
        proc::info("setting up shallow clone");
        let shallow_orig = catfile(&[&pkg.basedir, shallow]);
        let shallow_dest = catfile(&[newdirectory, ".git", "shallow"]);
        proc::perl_system(&["cp".into(), "-f".into(), shallow_orig, shallow_dest]);
        if !proc::wait_status().is_success() {
            proc::subprocerr("cp");
        }
    }

    check_workdir(newdirectory);

    if let Some(vcs_git) = pkg.fields.get("Vcs-Git") {
        let vcs_git = vcs_git.to_string();
        let remote = "origin";
        let (url, head) = parse_vcs_git(&vcs_git);

        proc::info(&proc::sprintf("setting remote %s to %s", &[remote, &url]));
        let mut args: Vec<String> = vec![
            "-C".into(),
            newdirectory.to_string(),
            "remote".into(),
            "add".into(),
        ];
        if let Some(h) = &head {
            args.push("-m".into());
            args.push(h.clone());
        }
        args.push(remote.to_string());
        args.push(url);
        let mut full: Vec<String> = vec!["git".into()];
        full.extend(args);
        git_owned(&full);
        if !proc::wait_status().is_success() {
            proc::subprocerr("git remote add");
        }
    }
}
