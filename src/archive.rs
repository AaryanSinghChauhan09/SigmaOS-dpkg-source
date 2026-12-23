//! `Dpkg::Source::Archive` port — tar creation/extraction piped through
//! the compression subprocesses (fd-level chaining like perl's
//! FileHandle + Dpkg::IPC::spawn).

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};

use sigmaos_dpkg_shlibs as dp;

use crate::compression::{self, Input};
use crate::functions;
use crate::pathutil;
use crate::proc;
use crate::proc::WaitStatus;

pub struct Archive {
    filename: String,
    /// compression override; "none"/"auto"/method name.
    compression: Option<String>,
    // create() state
    tar_child: Option<Child>,
    tar_stdin: Option<ChildStdin>,
    comp_child: Option<Child>,
    comp_cmdline: String,
    cwd: Option<String>,
    chdir: Option<String>,
}

impl Archive {
    /// `Dpkg::Source::Archive->new(%opts)` — FileHandle::new equivalent:
    /// Process->new() fixes the default compressor's level, then an
    /// explicit compression_level overrides it on the default comp.
    pub fn new(filename: &str, compression: Option<&str>, compression_level: Option<&str>) -> Self {
        // Dpkg::Compression::Process->new()
        compression::process_new();
        if let Some(l) = compression_level {
            compression::compression_set_level(compression::compression_get_default(), Some(l));
        }
        Archive {
            filename: filename.to_string(),
            compression: compression.map(|s| s.to_string()),
            tar_child: None,
            tar_stdin: None,
            comp_child: None,
            comp_cmdline: String::new(),
            cwd: None,
            chdir: None,
        }
    }

    pub fn get_filename(&self) -> &str {
        &self.filename
    }

    /// `use_compression()` — resolve 'auto' via filename extension.
    fn use_compression(&self) -> Option<String> {
        let comp = self
            .compression
            .clone()
            .unwrap_or_else(|| "auto".to_string());
        if comp == "none" {
            return None;
        }
        if comp == "auto" {
            return compression::compression_guess_from_filename(&self.filename)
                .map(|s| s.to_string());
        }
        Some(comp)
    }

    /// `create(%opts)` — spawn compressor (if any) then tar; the tar
    /// stdin pipe is held for `_add_entry`/`finish`.
    pub fn create(&mut self, options: &[String], chdir: Option<&str>, source_date: Option<i64>) {
        if self.tar_child.is_some() {
            proc::error("create() called twice");
        }

        // ensure_open('w')
        let tar_stdout: Stdio = match self.use_compression() {
            Some(c) => {
                // compressor->compress(from_pipe => \$fh, to_file => fn)
                let prog = compression::compression_get_cmdline_compress(&c);
                self.comp_cmdline = prog.join(" ");
                let mut cmd = Command::new(&prog[0]);
                cmd.args(&prog[1..]);
                cmd.stdin(Stdio::piped());
                cmd.stdout(Stdio::from(
                    fs::File::create(&self.filename).unwrap_or_else(|e| {
                        dp::set_errno(&e);
                        proc::syserr(&format!("cannot write {}", self.filename));
                    }),
                ));
                cmd.stderr(Stdio::inherit());
                let mut child = cmd.spawn().unwrap_or_else(|e| {
                    dp::set_errno(&e);
                    proc::syserr(&format!("unable to execute {}", prog.join(" ")));
                });
                let comp_stdin = child.stdin.take().unwrap();
                self.comp_child = Some(child);
                Stdio::from(comp_stdin)
            }
            None => Stdio::from(fs::File::create(&self.filename).unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot write {}", self.filename));
            })),
        };

        if let Some(d) = chdir {
            self.chdir = Some(d.to_string());
        }
        // $mtime = $opts{source_date} // $ENV{SOURCE_DATE_EPOCH} || time
        // (perl: first truthy of source_date, SOURCE_DATE_EPOCH, time)
        let mtime: i64 = match source_date {
            Some(v) if v != 0 => v,
            _ => match std::env::var("SOURCE_DATE_EPOCH") {
                Ok(v) if !v.is_empty() && v != "0" => v.parse().unwrap_or_else(|_| {
                    // perl would interpolate the raw string; tar would
                    // fail on "@abc". Keep numeric fallback.
                    proc::error(&format!("invalid SOURCE_DATE_EPOCH value '{v}'"))
                }),
                _ => std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            },
        };

        let mut argv: Vec<String> = vec![
            "-cf".into(),
            "-".into(),
            "--format=gnu".into(),
            "--sort=name".into(),
            "--mtime".into(),
            format!("@{mtime}"),
            "--clamp-mtime".into(),
            "--null".into(),
            "--numeric-owner".into(),
            "--owner=0".into(),
            "--group=0".into(),
        ];
        argv.extend(options.iter().cloned());
        argv.push("-T".into());
        argv.push("-".into());

        let mut cmd = Command::new("tar");
        cmd.args(&argv);
        cmd.env_remove("TAR_OPTIONS");
        if let Some(d) = &self.chdir {
            cmd.current_dir(d);
        }
        cmd.stdin(Stdio::piped());
        cmd.stdout(tar_stdout);
        cmd.stderr(Stdio::inherit());
        let mut child = cmd.spawn().unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr("unable to execute tar -cf -");
        });
        self.tar_stdin = child.stdin.take();
        self.tar_child = Some(child);
        self.cwd = std::env::current_dir()
            .ok()
            .map(|p| p.display().to_string());
    }

    /// `_add_entry($file)` — NUL-terminated name to tar's -T - stdin.
    fn add_entry(&mut self, file: &str) {
        let Some(stdin) = self.tar_stdin.as_mut() else {
            proc::error("call create() first");
        };
        let cwd = self.cwd.clone().unwrap_or_default();
        let mut f = file.to_string();
        if !cwd.is_empty() {
            let prefix = format!("{cwd}/");
            if let Some(rest) = f.strip_prefix(&prefix) {
                f = rest.to_string();
            }
        }
        if stdin.write_all(f.as_bytes()).is_err() || stdin.write_all(b"\0").is_err() {
            proc::syserr("write on tar input");
        }
    }

    /// `add_file($file)` — rejects directories.
    pub fn add_file(&mut self, file: &str) {
        let testfile = match &self.chdir {
            Some(d) => pathutil::catfile(&[d, file]),
            None => file.to_string(),
        };
        let is_dir = fs::symlink_metadata(&testfile)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let is_link = fs::symlink_metadata(&testfile)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_dir && !is_link {
            proc::error("add_file() does not handle directories");
        }
        self.add_entry(file);
    }

    /// `add_directory($file)` — requires a real directory.
    pub fn add_directory(&mut self, file: &str) {
        let testfile = match &self.chdir {
            Some(d) => pathutil::catdir(&[d.as_str(), file]),
            None => file.to_string(),
        };
        let md = fs::symlink_metadata(&testfile);
        let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let is_link = md
            .as_ref()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_link || !is_dir {
            proc::error("add_directory() only handles directories");
        }
        self.add_entry(file);
    }

    /// `finish()` — close tar input, wait tar, then close the
    /// FileHandle (waits the compressor).
    pub fn finish(&mut self) {
        if let Some(stdin) = self.tar_stdin.take() {
            drop(stdin);
        }
        if let Some(mut child) = self.tar_child.take() {
            let st = child.wait().unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr("wait for tar -cf -");
            });
            let w = from_exit(st);
            proc::pipe_wait_errno(&w);
            proc::set_wait(w);
            if !w.is_success() {
                proc::subprocerr("tar -cf -");
            }
        }
        self.cwd = None;
        self.chdir = None;
        self.close_handle();
    }

    /// FileHandle::close → _cleanup: wait compressor (write mode has
    /// allow_sigpipe=0 → plain wait_child check).
    fn close_handle(&mut self) {
        if let Some(mut child) = self.comp_child.take() {
            let cmdline = self.comp_cmdline.clone();
            let st = child.wait().unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("wait for {cmdline}"));
            });
            let w = from_exit(st);
            proc::pipe_wait_errno(&w);
            proc::set_wait(w);
            if !w.is_success() {
                proc::subprocerr(&cmdline);
            }
        }
    }

    /// `extract($dest, %opts)`.
    pub fn extract(&mut self, dest: &str, options: &[String], in_place: bool, no_fixperms: bool) {
        let template = format!("{}.tmp-extract.XXXXX", pathutil::basename(&self.filename));
        if !proc::perl_e(dest) {
            if let Err(e) = fs::create_dir(dest) {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot create directory {dest}"));
            }
        }
        let parent = pathutil::catfile(&[dest, ".."]);
        let real_parent = pathutil::realpath(&parent).unwrap_or(parent);
        let tmp = proc::tempdir(&template, &real_parent);

        // ensure_open('r') + spawn tar -xf - ... (wait_child => 1)
        let input = Input::open(&self.filename);
        let (decomp_child, decomp_cmdline, tar_stdin) = compression::input_into_stdio(input);

        let mut argv: Vec<String> = vec![
            "-xf".into(),
            "-".into(),
            "--no-same-permissions".into(),
            "--no-same-owner".into(),
        ];
        argv.extend(options.iter().cloned());

        let mut cmd = Command::new("tar");
        cmd.args(&argv);
        cmd.env_remove("TAR_OPTIONS");
        cmd.current_dir(&tmp);
        cmd.stdin(tar_stdin);
        cmd.stderr(Stdio::inherit());
        let mut child = cmd.spawn().unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr(&format!("unable to execute {}", argv.join(" ")));
        });
        let st = child.wait().unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr("wait for tar -xf -");
        });
        let w = from_exit(st);
        proc::set_wait(w);
        // wait_child(cmdline => "tar -xf - ...")
        let cmdline = format!("tar {}", argv.join(" "));
        if !w.is_success() {
            proc::subprocerr(&cmdline);
        }
        // $self->close() → decompressor wait (allow_sigpipe)
        if let Some(mut dc) = decomp_child {
            let st = dc.wait().unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("wait for {decomp_cmdline}"));
            });
            let w = from_exit(st);
            proc::pipe_wait_errno(&w);
            proc::set_wait(w);
            let ok = w.is_success() || matches!(w, WaitStatus::Signaled(13));
            if !ok {
                proc::subprocerr(&decomp_cmdline);
            }
        }

        if !no_fixperms {
            functions::fixperms(&tmp);
        }

        if in_place {
            self.move_in_place(&tmp, dest);
        } else {
            self.rename_extracted(&tmp, dest);
        }
        functions::erasedir(&tmp);
    }

    /// The File::Find wanted callback loop for in_place extraction.
    fn move_in_place(&self, tmp: &str, dest: &str) {
        let canon_basedir = pathutil::realpath(dest).unwrap_or_else(|| dest.to_string());
        let canon_devnull = pathutil::realpath("/dev/null").unwrap_or_default();

        let check_symlink = |pathname: &str| {
            match pathutil::realpath(pathname) {
                None => {
                    // ENOENT (or other error) → perl returns only on
                    // ENOENT; other errnos syserr. realpath_result gives
                    // errno; approximate: treat missing as ENOENT.
                    if !Path::new(pathname).exists() && !pathutil::is_symlink_path(pathname) {
                        return;
                    }
                    proc::syserr(&format!("pathname '{pathname}' cannot be canonicalized"));
                }
                Some(canon) => {
                    if canon == canon_devnull
                        || canon == canon_basedir
                        || canon.starts_with(&format!("{canon_basedir}/"))
                    {
                        return;
                    }
                    proc::warningf(
                        "pathname '%s' points outside source root (to '%s')",
                        &[pathname, &canon],
                    );
                }
            }
        };

        // File::Find calls wanted() on $tmp itself first: abs2rel gives
        // "." → destpath "dest/." → both dirs → chmod/utime dest, then
        // children are walked.
        self.move_one(tmp, tmp, dest, &check_symlink);
        self.find_move(tmp, dest, tmp, &check_symlink);
    }

    fn find_move(&self, root: &str, dest: &str, dir: &str, check_symlink: &dyn Fn(&str)) {
        let mut entries: Vec<_> = match fs::read_dir(dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read directory {dir}"));
            }
        };
        // File::Find uses readdir order; keep it.
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.path().display().to_string();
            self.move_one(&name, root, dest, check_symlink);
            // recurse into real directories (src_is_dir && not pruned)
            let md = fs::symlink_metadata(&name).ok();
            if md.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
                // move_one prunes when it renames a dir; detect by
                // whether the source path still exists.
                if Path::new(&name).exists() || pathutil::is_symlink_path(&name) {
                    self.find_move(root, dest, &name, check_symlink);
                }
            }
        }
    }

    /// One File::Find wanted() invocation.
    fn move_one(&self, name: &str, tmp: &str, dest: &str, check_symlink: &dyn Fn(&str)) {
        let relpath = pathutil::abs2rel(name, tmp);
        let destpath = pathutil::catfile(&[dest, &relpath]);

        let lstat = match fs::symlink_metadata(name) {
            Ok(m) => m,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot get source pathname {name} metadata"));
            }
        };
        let mode = lstat.mode() & 0o7777;
        let (atime, mtime) = (lstat.atime(), lstat.mtime());
        let src_is_dir = lstat.is_dir(); // lstat: symlink→dir is false

        // lstat $destpath — ENOENT → doesn't exist
        let dest_lstat = fs::symlink_metadata(&destpath);
        let dest_exists = match &dest_lstat {
            Ok(_) => true,
            Err(e) if e.raw_os_error() == Some(2) => false,
            Err(e) => {
                dp::set_errno(e);
                proc::syserr(&format!("cannot get target pathname {destpath} metadata"));
            }
        };
        let dest_is_dir = dest_lstat.as_ref().map(|m| m.is_dir()).unwrap_or(false);

        if dest_exists {
            if dest_is_dir && src_is_dir {
                // Refresh destination dir attrs; children still walked.
                if let Err(e) = fs::set_permissions(&destpath, fs::Permissions::from_mode(mode)) {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot change directory {name} mode"));
                }
                if let Err(e) = set_times(&destpath, atime, mtime) {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot change directory {name} times"));
                }
                return;
            } else if dest_is_dir {
                if let Err(e) = fs::remove_dir(&destpath) {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot remove destination directory {destpath}"));
                }
            } else {
                check_symlink(&destpath);
                if let Err(e) = fs::remove_file(&destpath) {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot remove destination file {destpath}"));
                }
            }
        }
        // src_is_dir → prune (handled by caller checking existence)
        if let Err(e) = fs::rename(name, &destpath) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot move {name} to {destpath}"));
        }
    }

    /// Non-in-place: erasedir(dest), then rename single top dir or tmp.
    fn rename_extracted(&self, tmp: &str, dest: &str) {
        let mut entries: Vec<String> = fs::read_dir(tmp)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n != "." && n != "..")
                    .collect()
            })
            .unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot opendir {tmp}"));
            });
        functions::erasedir(dest);

        let single = entries.len() == 1;
        let entry_path = if single {
            pathutil::catfile(&[tmp, &entries[0]])
        } else {
            String::new()
        };
        let entry_is_dir = single
            && !pathutil::is_symlink_path(&entry_path)
            && fs::symlink_metadata(&entry_path)
                .map(|m| m.is_dir())
                .unwrap_or(false);
        if entry_is_dir {
            if let Err(e) = fs::rename(&entry_path, dest) {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to rename {entry_path} to {dest}"));
            }
        } else {
            if let Err(e) = fs::rename(tmp, dest) {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to rename {tmp} to {dest}"));
            }
        }
        entries.clear();
    }
}

fn from_exit(st: std::process::ExitStatus) -> WaitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(c) = st.code() {
            WaitStatus::Exited(c)
        } else {
            WaitStatus::Signaled(st.signal().unwrap_or(0))
        }
    }
    #[cfg(not(unix))]
    {
        st.code().map_or(WaitStatus::Failed, WaitStatus::Exited)
    }
}

/// utime($atime, $mtime, $path) — two touch calls for distinct values.
fn set_times(path: &str, atime: i64, mtime: i64) -> std::io::Result<()> {
    for (flag, t) in [("-a", atime), ("-m", mtime)] {
        let st = Command::new("touch")
            .args([flag, "-d", &format!("@{t}")])
            .arg(path)
            .status()?;
        if !st.success() {
            return Err(std::io::Error::other(format!("touch exited {st}")));
        }
    }
    Ok(())
}
