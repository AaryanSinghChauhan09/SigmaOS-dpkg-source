//! `Dpkg::Source::Patch` port — unified-diff patch creation,
//! analysis and application via the `patch` binary.
//!
//! Perl streams through `Dpkg::Compression::FileHandle`; here the
//! write path accumulates into a buffer flushed through
//! `compression::write_auto` at `finish`, and the read path uses
//! `compression::read_auto` — byte-equivalent content.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use crate::compression;
use crate::functions;
use crate::pathutil;
use crate::proc::{self, WaitStatus};
use sigmaos_dpkg_shlibs as dp;

/// Header stored by `set_header` — literal text or a generator
/// (perl's CODE ref).
pub enum PatchHeader {
    Text(String),
    Gen(Rc<dyn Fn() -> String>),
}

#[derive(Default, Clone)]
pub struct Analysis {
    pub dirtocreate: HashMap<String, bool>,
    pub filepatched: HashMap<String, usize>,
    pub patchorder: Vec<String>,
    pub patchheader: String,
}

pub struct Patch {
    filename: String,
    /// FileHandle `compression` option — None = "auto" (guess from
    /// filename), Some("none") = plain, Some(name) = forced.
    compression: Option<String>,
    /// FileHandle `compression_level` option.
    compression_level: Option<String>,
    // write side
    buf: String,
    errors: usize,
    empty: bool,
    header: Option<PatchHeader>,
    // read side
    content: Option<String>,
    analyses: HashMap<String, Analysis>,
}

/// Options shared by create/add_diff_*/apply/check_apply.
/// `handle_binary` callback — invoked for binary file diffs.
pub type HandleBinaryFn = Rc<dyn Fn(&mut Patch, &str, &str, &str)>;
/// `diff_ignore` predicate — returns true to skip a path.
pub type IgnoreFn = Rc<dyn Fn(&str) -> bool>;

#[derive(Default)]
pub struct DiffOpts {
    pub old: Option<String>,
    pub new: Option<String>,
    pub filename: Option<String>,
    pub nofinish: bool,
    pub include_timestamp: Option<bool>,
    pub handle_binary_func: Option<HandleBinaryFn>,
    pub options: Option<Vec<String>>,
    pub label_old: Option<String>,
    pub label_new: Option<String>,
    pub basedirname: Option<String>,
    pub diff_ignore_func: Option<IgnoreFn>,
    pub diff_ignore_regex: Option<regex::Regex>,
    pub use_dev_null: bool,
    pub include_removal: Option<bool>,
    pub order_from: Option<String>,
    /// analyze() verbose flag (perl %opts{verbose}, default 1).
    pub verbose: Option<bool>,
    pub fatal_dupes: bool,
    // apply/check_apply
    pub force_timestamp: Option<bool>,
    pub remove_backup: Option<bool>,
    pub create_dirs: Option<bool>,
    pub add_options: Vec<String>,
    pub timestamp: Option<i64>,
}

impl Patch {
    /// `Dpkg::Source::Patch->new(filename => ...)` — auto compression.
    pub fn new(filename: &str) -> Self {
        Self::new_opts(filename, None, None)
    }

    /// `new(filename => ..., compression => ..., compression_level => ...)`.
    pub fn new_opts(
        filename: &str,
        compression: Option<&str>,
        compression_level: Option<&str>,
    ) -> Self {
        Patch {
            filename: filename.to_string(),
            compression: compression.map(|s| s.to_string()),
            compression_level: compression_level.map(|s| s.to_string()),
            buf: String::new(),
            errors: 0,
            empty: true,
            header: None,
            content: None,
            analyses: HashMap::new(),
        }
    }

    pub fn get_filename(&self) -> &str {
        &self.filename
    }

    // -- header ---------------------------------------------------------

    pub fn set_header(&mut self, header: PatchHeader) {
        self.header = Some(header);
    }

    fn get_header(&self) -> String {
        match &self.header {
            Some(PatchHeader::Text(t)) => t.clone(),
            Some(PatchHeader::Gen(f)) => f(),
            None => String::new(),
        }
    }

    // -- write side -----------------------------------------------------

    /// `create(%opts)`.
    pub fn create(&mut self, opts: &DiffOpts) {
        // ensure_open('w') — create the file eagerly (perl creates the
        // compressed stream immediately; we create the raw file and
        // write compressed content at finish).
        if let Err(e) = fs::File::create(&self.filename) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot write {}", self.filename));
        }
        self.errors = 0;
        self.empty = true;
        if let (Some(old), Some(new), Some(_)) = (&opts.old, &opts.new, &opts.filename) {
            let old_owned = if proc::perl_e(old) {
                old.clone()
            } else {
                "/dev/null".to_string()
            };
            let new_owned = if proc::perl_e(new) {
                new.clone()
            } else {
                "/dev/null".to_string()
            };
            let old_is_dir = proc::perl_d(&old_owned);
            let new_is_dir = proc::perl_d(&new_owned);
            let old_is_file = proc::perl_f(&old_owned);
            let new_is_file = proc::perl_f(&new_owned);
            if old_is_dir && new_is_dir {
                self.add_diff_directory(&old_owned, &new_owned, opts);
            } else if old_is_file && new_is_file {
                self.add_diff_file(&old_owned, &new_owned, opts);
            } else {
                self.fail_not_same_type(
                    &old_owned,
                    &new_owned,
                    opts.filename.as_deref().unwrap_or(""),
                );
            }
            if !opts.nofinish {
                self.finish();
            }
        }
    }

    fn print_patch(&mut self, s: &str) {
        if self.empty && self.header.is_some() {
            self.buf.push_str(&self.get_header());
            self.empty = false;
        }
        self.buf.push_str(s);
    }

    /// `add_diff_file($old, $new, %opts)` → bool success.
    pub fn add_diff_file(&mut self, old: &str, new: &str, opts: &DiffOpts) -> bool {
        let include_timestamp = opts.include_timestamp.unwrap_or(false);
        let file = opts.filename.clone().unwrap_or_default();

        // Optimization: identical files → no diff.
        if compare_files(old, new) == 0 {
            return true;
        }

        let mut options: Vec<String> = match &opts.options {
            Some(o) => o.clone(),
            None => vec!["-p".into()],
        };
        if let (Some(lo), Some(ln)) = (&opts.label_old, &opts.label_new) {
            let mut lo = lo.clone();
            let mut ln = ln.clone();
            if include_timestamp {
                let ts = fs_time_nsec(old);
                let (t, frac) = gmtime_str(ts);
                lo.push_str(&format!("\t{t}.{frac:09} +0000"));
                let ts = fs_time_nsec(new);
                let (t, frac) = gmtime_str(ts);
                ln.push_str(&format!("\t{t}.{frac:09} +0000"));
            } else {
                if lo.contains(' ') {
                    lo.push('\t');
                }
                if ln.contains(' ') {
                    ln.push('\t');
                }
            }
            options.push("-L".into());
            options.push(lo);
            options.push("-L".into());
            options.push(ln);
        }

        let mut argv: Vec<String> = vec!["diff".into(), "-u".into()];
        argv.extend(options.iter().cloned());
        argv.push("--".into());
        argv.push(old.into());
        argv.push(new.into());

        let mut child = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env("LC_ALL", "C")
            .env("TZ", "UTC0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to execute {}", argv.join(" ")));
            });
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let binary_re = regex::Regex::new(r"(?i)^(?:binary|[^-+@ ].*\bdiffer\b)").unwrap();

        let mut _difflinefound = 0usize;
        let mut binary = false;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr("error reading diff output");
                }
            }
            let trimmed = line.trim_end_matches('\n');
            if binary_re.is_match(trimmed) {
                binary = true;
                match &opts.handle_binary_func {
                    Some(f) => f(self, old, new, &file),
                    None => self.fail_with_msg(&file, "binary file contents changed"),
                }
                break;
            } else if trimmed.starts_with('-')
                || trimmed.starts_with('+')
                || trimmed.starts_with('@')
                || trimmed.starts_with(' ')
            {
                _difflinefound += 1;
            } else if trimmed.starts_with("\\ ") {
                proc::warningf(
                    &format!(
                        "file {new} has no final newline (either original or modified version)"
                    ),
                    &[],
                );
            } else {
                let mut l = trimmed.to_string();
                if l.ends_with('\r') {
                    l.pop();
                }
                proc::errorf(&format!("unknown line from diff -u on {new}: '{l}'"), &[]);
            }
            self.print_patch(&line);
        }
        drop(reader);
        let st = child.wait().unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr("wait for diff");
        });
        proc::set_wait(from_exit(st));
        // wait_child(nocheck => 1) — no check; then inspect $?
        let exit = match proc::wait_status() {
            WaitStatus::Exited(c) => c,
            _ => -1,
        };
        let ok = matches!(proc::wait_status(), WaitStatus::Exited(0 | 1)) || binary;
        if !ok {
            proc::subprocerr(&format!("diff on {new}"));
        }
        exit == 0 || exit == 1
    }

    /// `add_diff_directory($old, $new, %opts)`.
    pub fn add_diff_directory(&mut self, old: &str, new: &str, opts: &DiffOpts) {
        let basedir = opts
            .basedirname
            .clone()
            .unwrap_or_else(|| pathutil::basename(new));
        let diff_ignore: Rc<dyn Fn(&str) -> bool> = if let Some(f) = &opts.diff_ignore_func {
            f.clone()
        } else if let Some(re) = &opts.diff_ignore_regex {
            let re = re.clone();
            Rc::new(move |fn_| re.is_match(fn_))
        } else {
            Rc::new(|_| false)
        };

        let mut diff_files: Vec<DiffFile>;
        let mut files_in_new: HashMap<String, bool> = HashMap::new();

        diff_files = self.scan_dir_new(
            old,
            new,
            &basedir,
            opts.use_dev_null,
            &diff_ignore,
            &mut files_in_new,
        );
        let old_files = self.scan_dir_old(
            old,
            &basedir,
            &diff_ignore,
            &files_in_new,
            opts.include_removal,
        );
        diff_files.extend(old_files);

        if let Some(order_from) = &opts.order_from {
            if proc::perl_e(order_from) {
                let mut order_patch = Patch::new(order_from);
                let analysis = order_patch.analyze(&basedir, true, false);
                let mut patchorder: HashMap<String, usize> = HashMap::new();
                for (i, fn_) in analysis.patchorder.iter().enumerate() {
                    let stripped = fn_.replacen(&format!("{basedir}/"), "", 1);
                    let stripped = if stripped == *fn_ {
                        // perl: s{^[^/]+/}{} — strip first component
                        match fn_.find('/') {
                            Some(p) => fn_[p + 1..].to_string(),
                            None => fn_.clone(),
                        }
                    } else {
                        stripped
                    };
                    patchorder.insert(stripped, i);
                }
                diff_files.sort_by_key(|d| *patchorder.get(&d.fn_).unwrap_or(&usize::MAX));
            }
        } else {
            diff_files.sort_by(|a, b| a.fn_.cmp(&b.fn_));
        }

        for d in &diff_files {
            let mut fopts = DiffOpts {
                filename: Some(d.fn_.clone()),
                label_old: Some(d.label_old.clone()),
                label_new: Some(d.label_new.clone()),
                ..DiffOpts::default()
            };
            fopts.include_timestamp = opts.include_timestamp;
            let success = self.add_diff_file(&d.old_file, &d.new_file, &fopts);
            if success && d.old_file == "/dev/null" && d.new_file != "/dev/null" {
                if d.size == 0 {
                    proc::warningf(
                        &format!(
                            "newly created empty file '{}' will not be represented in diff",
                            d.fn_
                        ),
                        &[],
                    );
                } else {
                    if d.mode & 0o111 != 0 && d.fn_ != "debian/rules" {
                        proc::warningf(
                            &format!(
                                "executable mode {:04o} of '{}' will not be represented in diff",
                                d.mode, d.fn_
                            ),
                            &[],
                        );
                    }
                    if d.mode & 0o7000 != 0 {
                        proc::warningf(
                            &format!(
                                "special mode {:04o} of '{}' will not be represented in diff",
                                d.mode, d.fn_
                            ),
                            &[],
                        );
                    }
                }
            }
        }
    }

    /// `File::Find::find({wanted, no_chdir => 1}, $root)` order.
    ///
    /// perl reads each directory with `readdir` (unsorted), calls
    /// `wanted` on non-directory entries inline, and defers directory
    /// entries (wanted + recursion) until all siblings are done —
    /// each deferred dir is fully traversed before the next, in
    /// readdir order. At most `st_nlink - 2` entries per directory
    /// are treated as deferrable subdirs; with `nlink < 2` every
    /// entry is lstat-checked instead. `.`/`..` are skipped by
    /// `skip_pattern` (Rust `read_dir` never yields them).
    /// `$fn` — path relative to the find root (`'.'` for the root).
    fn rel_fn(path: &str, root: &str) -> String {
        if path == root {
            ".".to_string()
        } else {
            path.strip_prefix(root)
                .unwrap_or(path)
                .trim_start_matches('/')
                .to_string()
        }
    }

    fn file_find_order(root: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_string()];
        while let Some(dir) = stack.pop() {
            out.push(dir.clone());
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd.filter_map(|e| e.ok()).collect::<Vec<_>>(),
                Err(e) => {
                    // File::Find warns `Can't opendir(...)` and skips.
                    dp::set_errno(&e);
                    eprintln!("Can't opendir({dir}): {}", dp::errno_string());
                    continue;
                }
            };
            let nlink = fs::symlink_metadata(&dir).map(|m| m.nlink()).unwrap_or(0);
            let mut subcount = if nlink >= 2 {
                nlink.saturating_sub(2)
            } else {
                u64::MAX
            };
            let mut subdirs = Vec::new();
            for entry in entries {
                let path = entry.path().display().to_string();
                let is_dir = fs::symlink_metadata(&path)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                if is_dir && subcount > 0 {
                    subcount -= 1;
                    subdirs.push(path);
                } else {
                    out.push(path);
                }
            }
            for sd in subdirs.iter().rev() {
                stack.push(sd.clone());
            }
        }
        out
    }

    fn scan_dir_new(
        &mut self,
        old: &str,
        new: &str,
        basedir: &str,
        use_dev_null: bool,
        diff_ignore: &Rc<dyn Fn(&str) -> bool>,
        files_in_new: &mut HashMap<String, bool>,
    ) -> Vec<DiffFile> {
        let mut out = Vec::new();
        for path in Self::file_find_order(new) {
            {
                let lstat = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        dp::set_errno(&e);
                        proc::syserr(&format!("cannot stat file {path}"));
                    }
                };
                let fn_ = Self::rel_fn(&path, new);
                if diff_ignore(&fn_) {
                    continue;
                }
                files_in_new.insert(fn_.clone(), true);
                let mode = lstat.mode() & 0o7777;
                let size = lstat.size();
                let ft = lstat.file_type();
                if ft.is_symlink() {
                    let oldp = pathutil::catfile(&[old, &fn_]);
                    if !pathutil::is_symlink_path(&oldp) {
                        self.fail_not_same_type(&oldp, &path, &fn_);
                        continue;
                    }
                    let n = match fs::read_link(&path) {
                        Ok(t) => t.display().to_string(),
                        Err(e) => {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot read link {path}"));
                        }
                    };
                    let n2 = match fs::read_link(&oldp) {
                        Ok(t) => t.display().to_string(),
                        Err(e) => {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot read link {oldp}"));
                        }
                    };
                    if n != n2 {
                        self.fail_not_same_type(&oldp, &path, &fn_);
                    }
                } else if ft.is_file() {
                    let old_file = pathutil::catfile(&[old, &fn_]);
                    let mut old_path = old_file.clone();
                    match fs::symlink_metadata(&old_file) {
                        Ok(m) if m.file_type().is_file() => {}
                        Ok(_) => {
                            self.fail_not_same_type(&old_file, &path, &fn_);
                            continue;
                        }
                        Err(e) => {
                            if e.raw_os_error() != Some(2) {
                                dp::set_errno(&e);
                                proc::syserr(&format!("cannot stat file {old_file}"));
                            }
                            old_path = "/dev/null".to_string();
                        }
                    }
                    let mut label_old = format!("{basedir}.orig/{fn_}");
                    if use_dev_null && old_path == "/dev/null" {
                        label_old = old_path.clone();
                    }
                    out.push(DiffFile {
                        fn_: fn_.clone(),
                        mode,
                        size,
                        old_file: old_path,
                        new_file: path.clone(),
                        label_old,
                        label_new: format!("{basedir}/{fn_}"),
                    });
                } else if is_fifo(&lstat) {
                    let oldp = pathutil::catfile(&[old, &fn_]);
                    if !is_fifo_path(&oldp) {
                        self.fail_not_same_type(&oldp, &path, &fn_);
                    }
                } else if is_block(&lstat) || is_char(&lstat) || is_socket(&lstat) {
                    self.fail_with_msg(&path, "device or socket is not allowed");
                } else if ft.is_dir() {
                    let oldp = pathutil::catfile(&[old, &fn_]);
                    match fs::symlink_metadata(&oldp) {
                        Ok(m) if !m.file_type().is_dir() => {
                            self.fail_not_same_type(&oldp, &path, &fn_);
                        }
                        Err(e) if e.raw_os_error() != Some(2) => {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot stat file {oldp}"));
                        }
                        _ => {}
                    }
                } else {
                    self.fail_with_msg(&path, "unknown file type");
                }
            }
        }
        out
    }

    fn scan_dir_old(
        &mut self,
        old: &str,
        basedir: &str,
        diff_ignore: &Rc<dyn Fn(&str) -> bool>,
        files_in_new: &HashMap<String, bool>,
        include_removal: Option<bool>,
    ) -> Vec<DiffFile> {
        let mut out = Vec::new();
        for path in Self::file_find_order(old) {
            {
                let lstat = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        dp::set_errno(&e);
                        proc::syserr(&format!("cannot stat file {path}"));
                    }
                };
                let fn_ = Self::rel_fn(&path, old);
                if diff_ignore(&fn_) || files_in_new.contains_key(&fn_) {
                    continue;
                }
                let ft = lstat.file_type();
                if ft.is_file() {
                    match include_removal {
                        None => proc::warningf(&format!("ignoring deletion of file {fn_}"), &[]),
                        Some(false) => proc::warningf(
                            &format!(
                                "ignoring deletion of file {fn_}, use --include-removal to override"
                            ),
                            &[],
                        ),
                        Some(true) => out.push(DiffFile {
                            fn_: fn_.clone(),
                            mode: 0,
                            size: 0,
                            old_file: path.clone(),
                            new_file: "/dev/null".to_string(),
                            label_old: format!("{basedir}.orig/{fn_}"),
                            label_new: "/dev/null".to_string(),
                        }),
                    }
                } else if ft.is_dir() {
                    proc::warningf(&format!("ignoring deletion of directory {fn_}"), &[]);
                } else if ft.is_symlink() {
                    proc::warningf(&format!("ignoring deletion of symlink {fn_}"), &[]);
                } else {
                    self.fail_not_same_type(&path, "/dev/null", &fn_);
                }
            }
        }
        out
    }

    /// `finish()` → bool (no errors).
    pub fn finish(&mut self) -> bool {
        // close($self) → flush buffer through compression.
        compression::write_with(
            &self.filename,
            self.buf.as_bytes(),
            self.compression.as_deref(),
            self.compression_level.as_deref(),
        );
        self.buf.clear();
        self.errors == 0
    }

    pub fn register_error(&mut self) {
        self.errors += 1;
    }

    fn fail_with_msg(&mut self, file: &str, msg: &str) {
        proc::errormsg(&proc::sprintf(
            "cannot represent change to %s: %s",
            &[file, msg],
        ));
        self.register_error();
    }

    fn fail_not_same_type(&mut self, old: &str, new: &str, file: &str) {
        let old_type = get_type(old);
        let new_type = get_type(new);
        proc::errormsg(&proc::sprintf("cannot represent change to %s:", &[file]));
        proc::errormsg(&proc::sprintf("  new version is %s", &[&new_type]));
        proc::errormsg(&proc::sprintf("  old version is %s", &[&old_type]));
        self.register_error();
    }

    // -- read side ------------------------------------------------------

    fn ensure_content(&mut self) {
        if self.content.is_none() {
            let data = compression::read_with(&self.filename, self.compression.as_deref());
            self.content = Some(String::from_utf8_lossy(&data).into_owned());
        }
    }

    /// `analyze($destdir, %opts)` → Analysis.
    pub fn analyze(&mut self, destdir: &str, verbose: bool, fatal_dupes: bool) -> Analysis {
        self.ensure_content();
        let content = self.content.clone().unwrap();
        let diff = self.filename.clone();

        let lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
        // perl $. counts lines read; lines() drops a trailing empty —
        // a file ending in \n yields no extra empty line, matching
        // perl's <$fh> behaviour.
        let mut pos = 0usize;
        let mut patch_header = String::new();
        let mut diff_count = 0usize;
        let mut filepatched: HashMap<String, usize> = HashMap::new();
        let mut dirtocreate: HashMap<String, bool> = HashMap::new();
        let mut patchorder: Vec<String> = Vec::new();

        // _getline: next line or None at EOF.
        macro_rules! getline {
            () => {{
                if pos < lines.len() {
                    pos += 1;
                    Some(lines[pos - 1].clone())
                } else {
                    None
                }
            }};
        }

        let mut line = getline!();
        // @@ -n(,m)? +n(,m)? @@(?: .*)?
        let hunk_re = regex::Regex::new(r"^@@ -\d+(,(\d+))? \+\d+(,(\d+))? @@(?: .*)?$").unwrap();

        // Outer HUNK loop.
        'hunk: while line.is_some() {
            let path_old: String;
            let path_new: String;
            let mut fn_old: Option<String> = None;
            let mut fn_new: Option<String> = None;

            // Skip comments leading up to the patch.
            loop {
                let l = line.clone().unwrap_or_default();
                if l.starts_with("--- ") || l.starts_with("+++ ") || l.starts_with("@@ -") {
                    break;
                }
                patch_header.push_str(&l);
                patch_header.push('\n');
                line = getline!();
                if line.is_none() {
                    break 'hunk;
                }
            }
            diff_count += 1;

            // ---/+++ file header pair.
            let l = line.clone().unwrap();
            if let Some(rest) = l.strip_prefix("--- ") {
                let fetched = fetch_filename(&diff, rest);
                path_old = fetched.clone();
                let mut v = fetched;
                if v != "/dev/null" {
                    // s{^[^/]*/+}{$destdir/}
                    if v.contains('/') {
                        // perl: ^[^/]*/+ — leading non-slash chars then slashes
                        let bytes = v.as_bytes();
                        let mut i = 0;
                        while i < bytes.len() && bytes[i] != b'/' {
                            i += 1;
                        }
                        if i < bytes.len() {
                            let mut j = i;
                            while j < bytes.len() && bytes[j] == b'/' {
                                j += 1;
                            }
                            v = format!("{destdir}/{}", &v[j..]);
                        }
                    }
                }
                if v != "/dev/null" {
                    fn_old = Some(v.clone());
                }
            } else {
                proc::errorf(
                    &format!("expected ^--- in line {} of diff '{diff}'", pos),
                    &[],
                );
            }
            // NOTE: perl reassigns $line from the substitution result;
            // the /dev/null check used the substituted value.
            if path_old.ends_with(".dpkg-orig") {
                proc::errorf(
                    &format!("diff '{diff}' patches file with name ending in .dpkg-orig"),
                    &[],
                );
            }

            line = match getline!() {
                Some(l) => Some(l),
                None => proc::errorf(
                    &format!("diff '{diff}' finishes in middle of ---/+++ (line {pos})"),
                    &[],
                ),
            };
            let l = line.clone().unwrap();
            if let Some(rest) = l.strip_prefix("+++ ") {
                let fetched = fetch_filename(&diff, rest);
                path_new = fetched.clone();
                let mut v = fetched;
                if v != "/dev/null" && v.contains('/') {
                    let bytes = v.as_bytes();
                    let mut i = 0;
                    while i < bytes.len() && bytes[i] != b'/' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        let mut j = i;
                        while j < bytes.len() && bytes[j] == b'/' {
                            j += 1;
                        }
                        v = format!("{destdir}/{}", &v[j..]);
                    }
                }
                if v != "/dev/null" {
                    fn_new = Some(v.clone());
                }
            } else {
                proc::errorf(
                    &format!("line after --- isn't as expected in diff '{diff}' (line {pos})"),
                    &[],
                );
            }

            if fn_old.is_none() && fn_new.is_none() {
                proc::errorf(
                    &format!(
                        "none of the filenames in ---/+++ are valid in diff '{diff}' (line {pos})"
                    ),
                    &[],
                );
            }

            // Safety checks on both filenames patch could use.
            for (key, p, f) in [("old", &path_old, &fn_old), ("new", &path_new, &fn_new)] {
                let _ = key;
                let Some(f) = f else { continue };
                if p.contains("/../") {
                    proc::errorf(&format!("{diff} contains an insecure path: {p}"), &[]);
                }
                let mut path = f.clone();
                loop {
                    if pathutil::is_symlink_path(&path) {
                        proc::errorf(
                            &format!("diff {diff} modifies file {f} through a symlink: {path}"),
                            &[],
                        );
                    }
                    // s{/+[^/]*$}{}
                    let trimmed = path.trim_end_matches('/');
                    match trimmed.rfind('/') {
                        Some(idx) => {
                            path = trimmed[..idx].to_string();
                        }
                        None => break,
                    }
                    if path.len() <= destdir.len() {
                        break;
                    }
                }
            }

            if path_old == "/dev/null" && path_new == "/dev/null" {
                proc::errorf(
                    &format!(
                        "original and modified files are /dev/null in diff '{diff}' (line {pos})"
                    ),
                    &[],
                );
            } else if path_new == "/dev/null" {
                if fn_old.is_none() {
                    proc::errorf(
                        &format!(
                            "file removal without proper filename in diff '{diff}' (line {})",
                            pos - 1
                        ),
                        &[],
                    );
                }
                if verbose {
                    if let Some(fo) = &fn_old {
                        if !proc::perl_e(fo) {
                            proc::warningf(
                                &format!(
                                    "diff {diff} removes a non-existing file {fo} (line {pos})"
                                ),
                                &[],
                            );
                        }
                    }
                }
            }
            let fn_ = intuit_file_patched(fn_old.as_deref(), fn_new.as_deref());

            // dirtocreate
            if let Some(idx) = fn_.rfind('/') {
                let dirname = &fn_[..idx];
                if !proc::perl_d(dirname) {
                    dirtocreate.insert(dirname.to_string(), true);
                }
            }

            if proc::perl_e(&fn_) {
                if !proc::perl_f(&fn_) {
                    proc::errorf(
                        &format!("diff '{diff}' patches something which is not a plain file"),
                        &[],
                    );
                }
                let nlink = fs::metadata(&fn_).map(|m| m.nlink()).unwrap_or(0);
                if nlink > 1 {
                    proc::warningf(
                        &format!(
                            "diff '{diff}' patches hard link {fn_} which can have unintended consequences"
                        ),
                        &[],
                    );
                }
            }

            let count = filepatched.entry(fn_.clone()).or_insert(0);
            *count += 1;
            if fatal_dupes {
                proc::errorf(
                    &format!(
                        "diff '{diff}' patches files multiple times; split the diff in multiple files or merge the hunks into a single one"
                    ),
                    &[],
                );
            } else if verbose && *count == 2 {
                proc::warningf(
                    &format!("diff {diff} patches file {fn_} more than once"),
                    &[],
                );
            }
            if *count == 1 {
                patchorder.push(fn_.clone());
            }

            // read hunks
            let mut hunk = 0usize;
            while let Some(l) = getline!() {
                if l.starts_with("\\ ") {
                    continue;
                }
                // @@ -n(,m)? +n(,m)? @@(?: .*)?
                let caps = match hunk_re.captures(&l) {
                    Some(c) => c,
                    None => {
                        // line belongs to the next patch header — but
                        // perl's getline already consumed it; the
                        // outer loop uses $line (the consumed value).
                        line = Some(l.clone());
                        break;
                    }
                };
                let mut olines: i64 = caps
                    .get(1)
                    .map(|_| caps.get(2).unwrap().as_str().parse().unwrap())
                    .unwrap_or(1);
                let mut nlines: i64 = caps
                    .get(3)
                    .map(|_| caps.get(4).unwrap().as_str().parse().unwrap())
                    .unwrap_or(1);
                // hunk body
                while olines != 0 || nlines != 0 {
                    let Some(bl) = getline!() else {
                        if olines == nlines && olines < 3 {
                            if verbose {
                                proc::warningf(&format!("unexpected end of diff '{diff}'"), &[]);
                            }
                            break;
                        } else {
                            proc::errorf(&format!("unexpected end of diff '{diff}'"), &[]);
                        }
                    };
                    if bl.starts_with("\\ ") {
                        continue;
                    }
                    if bl.starts_with(' ') || bl.is_empty() {
                        olines -= 1;
                        nlines -= 1;
                    } else if bl.starts_with('-') {
                        olines -= 1;
                    } else if bl.starts_with('+') {
                        nlines -= 1;
                    } else {
                        proc::errorf(
                            &format!("expected [ +-] at start of line {} of diff '{diff}'", pos),
                            &[],
                        );
                    }
                }
                hunk += 1;
            }
            if hunk == 0 {
                // $line holds last-read line or None at EOF
                proc::errorf(
                    &format!("expected ^@@ at line {} of diff '{diff}'", pos),
                    &[],
                );
            }
            // continue outer loop with the leftover line
            line = if pos < lines.len() {
                // the non-@@ line was already consumed into `line`
                // inside the hunk-header while — restore it
                // (handled above via `line = Some(l.clone())`)
                line
            } else {
                None
            };
        }

        if diff_count == 0 && verbose {
            proc::warningf(&format!("diff '{diff}' doesn't contain any patch"), &[]);
        }

        let analysis = Analysis {
            dirtocreate,
            filepatched,
            patchorder,
            patchheader: patch_header,
        };
        self.analyses.insert(destdir.to_string(), analysis.clone());
        analysis
    }

    /// `prepare_apply($analysis, %opts)`.
    pub fn prepare_apply(&self, analysis: &Analysis, create_dirs: bool) {
        if !create_dirs {
            return;
        }
        let mut dirs: Vec<&String> = analysis.dirtocreate.keys().collect();
        dirs.sort();
        for dir in dirs {
            // make_path($dir, {mode => 0777}) — each created component
            // gets 0777 & ~umask.
            let mut cur = String::new();
            for comp in dir.split('/') {
                if comp.is_empty() {
                    cur.push('/');
                    continue;
                }
                if !cur.is_empty() && !cur.ends_with('/') {
                    cur.push('/');
                }
                cur.push_str(comp);
                if !proc::perl_d(&cur) {
                    if let Err(e) = fs::create_dir(&cur) {
                        dp::set_errno(&e);
                        proc::syserr(&format!("cannot create directory {cur}"));
                    }
                    let _ = fs::set_permissions(
                        &cur,
                        fs::Permissions::from_mode(0o777 & !current_umask()),
                    );
                }
            }
        }
    }

    /// `apply($destdir, %opts)` → Analysis.
    pub fn apply(&mut self, destdir: &str, opts: &mut DiffOpts) -> Analysis {
        opts.force_timestamp.get_or_insert(true);
        opts.remove_backup.get_or_insert(true);
        opts.create_dirs.get_or_insert(true);
        let mut options = match opts.options.take() {
            Some(o) => o,
            None => vec![
                "-t".into(),
                "-F".into(),
                "0".into(),
                "-N".into(),
                "-p1".into(),
                "-u".into(),
                "-V".into(),
                "never".into(),
                "-b".into(),
                "-z".into(),
                ".dpkg-orig".into(),
            ],
        };
        options.extend(opts.add_options.iter().cloned());
        opts.options = Some(options.clone());

        let analysis = self.analyze(destdir, opts.verbose.unwrap_or(true), false);
        self.prepare_apply(&analysis, opts.create_dirs.unwrap_or(true));

        // patch reads the (decompressed) patch from stdin.
        self.ensure_content();
        let content = self.content.clone().unwrap();
        let mut argv: Vec<String> = vec!["patch".into()];
        argv.extend(options.iter().cloned());
        let mut child = std::process::Command::new("patch")
            .args(&argv[1..])
            .current_dir(destdir)
            .env("LC_ALL", "C")
            .env("PATCH_GET", "0")
            .env_remove("POSIXLY_CORRECT")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to execute {}", argv.join(" ")));
            });
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(content.as_bytes());
            // stdin dropped → EOF
        }
        let output = child.wait_with_output().unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr("wait for patch");
        });
        proc::set_wait(from_exit(output.status));
        if !proc::wait_status().is_success() {
            // perl prints captured stdout/stderr then subprocerr.
            use std::io::Write as _;
            let mut so = std::io::stdout();
            let _ = so.write_all(&output.stdout);
            let mut se = std::io::stderr();
            let _ = se.write_all(&output.stderr);
            proc::subprocerr(&format!(
                "LC_ALL=C patch {} < {}",
                options.join(" "),
                self.filename
            ));
        }

        // Reset timestamps / remove backups.
        let files: Vec<String> = analysis.filepatched.keys().cloned().collect();
        let mut now = opts.timestamp;
        if opts.force_timestamp.unwrap_or(true) && !files.is_empty() && now.is_none() {
            now = Some(functions::fs_time(&files[0]));
        }
        for fn_ in &files {
            if opts.force_timestamp.unwrap_or(true) {
                if let Some(t) = now {
                    // utime($now,$now,$fn) or $! == ENOENT or syserr
                    if let Err(e) = set_file_times(fn_, t, t) {
                        if e.raw_os_error() != Some(2) {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot change timestamp for {fn_}"));
                        }
                    }
                }
            }
            if opts.remove_backup.unwrap_or(true) {
                let bak = format!("{fn_}.dpkg-orig");
                if let Err(e) = fs::remove_file(&bak) {
                    if e.raw_os_error() != Some(2) {
                        dp::set_errno(&e);
                        proc::syserr(&format!("remove patch backup file {bak}"));
                    }
                }
            }
        }
        analysis
    }

    /// `check_apply($destdir, %opts)` → bool.
    pub fn check_apply(&mut self, destdir: &str, opts: &mut DiffOpts) -> bool {
        opts.create_dirs.get_or_insert(true);
        let mut options = match opts.options.take() {
            Some(o) => o,
            None => vec![
                "--dry-run".into(),
                "-s".into(),
                "-t".into(),
                "-F".into(),
                "0".into(),
                "-N".into(),
                "-p1".into(),
                "-u".into(),
                "-V".into(),
                "never".into(),
                "-b".into(),
                "-z".into(),
                ".dpkg-orig".into(),
            ],
        };
        options.extend(opts.add_options.iter().cloned());
        opts.options = Some(options.clone());

        let analysis = self.analyze(destdir, opts.verbose.unwrap_or(true), false);
        self.prepare_apply(&analysis, opts.create_dirs.unwrap_or(true));

        self.ensure_content();
        let content = self.content.clone().unwrap();
        let mut child = std::process::Command::new("patch")
            .args(&options)
            .current_dir(destdir)
            .env("LC_ALL", "C")
            .env("PATCH_GET", "0")
            .env_remove("POSIXLY_CORRECT")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to execute patch {}", options.join(" ")));
            });
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(content.as_bytes());
        }
        let st = child.wait().unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr("wait for patch --dry-run");
        });
        proc::set_wait(from_exit(st));
        let exit = match proc::wait_status() {
            WaitStatus::Exited(c) => c,
            _ => {
                proc::subprocerr("patch --dry-run");
            }
        };
        exit == 0
    }
}

struct DiffFile {
    fn_: String,
    mode: u32,
    size: u64,
    old_file: String,
    new_file: String,
    label_old: String,
    label_new: String,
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

/// File::Compare::compare($old,$new,$bufsize) — 0 same, 1 differ,
/// -1 error (perl returns -1 on unreadable).
fn compare_files(old: &str, new: &str) -> i32 {
    let mut a = match fs::File::open(old) {
        Ok(f) => f,
        Err(_) => return -1,
    };
    let mut b = match fs::File::open(new) {
        Ok(f) => f,
        Err(_) => return -1,
    };
    let mut ba = [0u8; 8192];
    let mut bb = [0u8; 8192];
    loop {
        let na = match a.read(&mut ba) {
            Ok(n) => n,
            Err(_) => return -1,
        };
        let nb = match b.read(&mut bb) {
            Ok(n) => n,
            Err(_) => return -1,
        };
        if na != nb || ba[..na] != bb[..nb] {
            return 1;
        }
        if na == 0 {
            return 0;
        }
    }
}

/// stat mtime with nanosecond fraction (Time::HiRes::stat [9] is
/// seconds-with-fraction as float; we keep secs + nanos separately).
fn fs_time_nsec(file: &str) -> (i64, u32) {
    use std::os::unix::fs::MetadataExt;
    match fs::metadata(file) {
        Ok(m) => (m.mtime(), m.mtime_nsec() as u32),
        Err(_) => (0, 0),
    }
}

/// gmtime epoch → ("%Y-%m-%d %H:%M:%S", sub-second nanos).
fn gmtime_str(ts: (i64, u32)) -> (String, u32) {
    let secs = ts.0;
    let dt = chrono::DateTime::from_timestamp(secs, 0).unwrap_or_default();
    let s = dt.format("%Y-%m-%d %H:%M:%S").to_string();
    (s, ts.1)
}

/// `_fetch_filename($diff, $header)`.
fn fetch_filename(diff: &str, header: &str) -> String {
    let mut h = header.trim_start().to_string();
    if h.starts_with('"') {
        proc::errorf(
            &format!("diff {diff} patches file with C-style encoded filename"),
            &[],
        );
    } else {
        // s/\t.*// else s/\s.*//
        if let Some(t) = h.find('\t') {
            h.truncate(t);
        } else if let Some(s) = h.find(char::is_whitespace) {
            h.truncate(s);
        }
    }
    h
}

/// `_intuit_file_patched($old, $new)`.
fn intuit_file_patched(old: Option<&str>, new: Option<&str>) -> String {
    let (Some(old), Some(new)) = (old, new) else {
        return new.or(old).unwrap_or_default().to_string();
    };
    let old_e = proc::perl_e(old);
    let new_e = proc::perl_e(new);
    if new_e && !old_e {
        return new.to_string();
    }
    if old_e && !new_e {
        return old.to_string();
    }
    // metrics like patch
    fn metrics(p: &str) -> (usize, usize, usize, usize) {
        let tmp: String = p
            .chars()
            .fold(String::new(), |mut acc, c| {
                acc.push(c);
                acc
            })
            .split(['/', '\\'])
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        let nb_comp = tmp.matches('/').count();
        let base = tmp.rsplit('/').next().unwrap_or("");
        (nb_comp, base.len(), p.len(), tmp.len())
    }
    let (comp_o, blen_o, len_o, _) = metrics(old);
    let (comp_n, blen_n, len_n, _) = metrics(new);
    if comp_o != comp_n {
        return if comp_o < comp_n { old } else { new }.to_string();
    }
    if blen_o != blen_n {
        return if blen_o < blen_n { old } else { new }.to_string();
    }
    if len_o != len_n {
        return if len_o < len_n { old } else { new }.to_string();
    }
    old.to_string()
}

/// `get_type($file)` — localized strings; we emit the C locale text.
fn get_type(file: &str) -> String {
    let lstat = match fs::symlink_metadata(file) {
        Ok(m) => m,
        Err(e) => {
            if e.raw_os_error() == Some(2) {
                return "nonexistent".to_string();
            }
            dp::set_errno(&e);
            proc::syserr(&format!("cannot stat {file}"));
        }
    };
    let ft = lstat.file_type();
    if ft.is_file() {
        "plain file".to_string()
    } else if ft.is_dir() {
        "directory".to_string()
    } else if ft.is_symlink() {
        let target = fs::read_link(file)
            .map(|t| t.display().to_string())
            .unwrap_or_default();
        format!("symlink to {target}")
    } else {
        use std::os::unix::fs::FileTypeExt;
        if ft.is_block_device() {
            "block device".to_string()
        } else if ft.is_char_device() {
            "character device".to_string()
        } else if ft.is_fifo() {
            "named pipe".to_string()
        } else if ft.is_socket() {
            "named socket".to_string()
        } else {
            "unknown".to_string()
        }
    }
}

/// utime($atime, $mtime, $path) — returns io error on failure.
fn set_file_times(path: &str, atime: i64, mtime: i64) -> std::io::Result<()> {
    for (flag, t) in [("-a", atime), ("-m", mtime)] {
        let st = std::process::Command::new("touch")
            .args([flag, "-d", &format!("@{t}")])
            .arg(path)
            .status()?;
        if !st.success() {
            return Err(std::io::Error::other(format!("touch exited {st}")));
        }
    }
    Ok(())
}

fn current_umask() -> u32 {
    let probe = rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o022));
    rustix::process::umask(probe);
    probe.bits() & 0o777
}

fn is_fifo(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    m.file_type().is_fifo()
}
fn is_block(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    m.file_type().is_block_device()
}
fn is_char(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    m.file_type().is_char_device()
}
fn is_socket(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    m.file_type().is_socket()
}
fn is_fifo_path(p: &str) -> bool {
    fs::symlink_metadata(p)
        .map(|m| is_fifo(&m))
        .unwrap_or(false)
}
