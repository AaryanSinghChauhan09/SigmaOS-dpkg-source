//! `Dpkg::Source::Quilt` port — quilt-style `.pc` metadata management:
//! series/applied-patches lists, patch push/pop via
//! `Dpkg::Source::Patch`, and quilt backup-file restoration.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::patch::{DiffOpts, Patch};
use crate::pathutil;
use crate::proc::{self, DiePanic};
use crate::vendor;
use sigmaos_dpkg_shlibs as dp;

pub struct Quilt {
    dir: String,
    applied_patches: Vec<String>,
    series: Vec<String>,
}

impl Quilt {
    /// `Dpkg::Source::Quilt->new($dir)`.
    pub fn new(dir: &str) -> Self {
        let mut q = Quilt {
            dir: dir.to_string(),
            applied_patches: Vec::new(),
            series: Vec::new(),
        };
        q.load_series(false);
        q.load_db();
        q
    }

    /// `setup_db` — create `.pc` with `.version`, `.quilt_patches`,
    /// `.quilt_series` if missing.
    pub fn setup_db(&self) {
        let db_dir = self.get_db_dir();
        if !proc::perl_d(&db_dir) {
            if let Err(e) = fs::create_dir(&db_dir) {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot mkdir {db_dir}"));
            }
        }
        let file = self.get_db_file(".version");
        if !proc::perl_e(&file) {
            file_dump(&file, "2\n");
        }
        let file = self.get_db_file(".quilt_patches");
        if !proc::perl_e(&file) {
            file_dump(&file, "debian/patches\n");
        }
        let file = self.get_db_file(".quilt_series");
        if !proc::perl_e(&file) {
            let series = self.get_series_file();
            let base = pathutil::basename(&series);
            file_dump(&file, &format!("{base}\n"));
        }
    }

    /// `load_db`.
    pub fn load_db(&mut self) {
        let pc = self.get_db_file("applied-patches");
        self.applied_patches = self.read_patch_list(&pc, false);
    }

    /// `save_db`.
    pub fn save_db(&mut self) {
        self.setup_db();
        let pc = self.get_db_file("applied-patches");
        self.write_patch_list(&pc, &self.applied_patches.clone());
    }

    /// `load_series(%opts)`.
    pub fn load_series(&mut self, warn_options: bool) {
        let series = self.get_series_file();
        self.series = self.read_patch_list(&series, warn_options);
    }

    /// `series()`.
    pub fn series(&self) -> &[String] {
        &self.series
    }

    /// `applied()`.
    pub fn applied(&self) -> &[String] {
        &self.applied_patches
    }

    /// `top()`.
    pub fn top(&self) -> Option<&str> {
        self.applied_patches.last().map(|s| s.as_str())
    }

    /// `register($patch_name)`.
    pub fn register(&mut self, patch_name: &str) {
        if self.series.iter().any(|p| p == patch_name) {
            return;
        }
        self.setup_db();
        let series = self.get_series_file();
        self.file_add_line(&series, patch_name);
        let applied = self.get_db_file("applied-patches");
        self.file_add_line(&applied, patch_name);
        self.load_db();
        self.load_series(false);

        // Reverse-apply, drop .pc/$patch, re-apply with correct options.
        let mut popts = PopOpts {
            reverse_apply: true,
            ..Default::default()
        };
        self.pop(&mut popts);
        self.push(&mut PushOpts::default());
    }

    /// `unregister($patch_name)`.
    pub fn unregister(&mut self, patch_name: &str) {
        if !self.series.iter().any(|p| p == patch_name) {
            return;
        }
        let series = self.get_series_file();
        self.file_drop_line(&series, patch_name);
        let applied = self.get_db_file("applied-patches");
        self.file_drop_line(&applied, patch_name);
        let db = self.get_db_file(patch_name);
        functions::erasedir(&db);
        self.load_db();
        self.load_series(false);

        // Clean up empty series.
        if proc::perl_f(&series) && fs::metadata(&series).map(|m| m.len() == 0).unwrap_or(false) {
            if let Err(e) = fs::remove_file(&series) {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot remove {series}"));
            }
        }
    }

    /// `next()` — first series entry not yet applied.
    pub fn next(&self) -> Option<&str> {
        let applied = self.applied_patches.len();
        if self.series.len() > applied {
            Some(self.series[applied].as_str())
        } else {
            None
        }
    }

    /// `push(%opts)` — apply next patch.
    pub fn push(&mut self, opts: &mut PushOpts) {
        opts.verbose.get_or_insert(false);
        if opts.timestamp.is_none() {
            opts.timestamp = Some(functions::fs_time(&self.dir));
        }
        let Some(patch_name) = self.next().map(|s| s.to_string()) else {
            return;
        };
        let path = self.get_patch_file(&patch_name);
        let mut obj = Patch::new(&path);
        let mut popts = DiffOpts {
            timestamp: opts.timestamp,
            force_timestamp: Some(true),
            create_dirs: Some(true),
            remove_backup: Some(false),
            verbose: Some(opts.verbose.unwrap_or(false)),
            options: Some(vec![
                "-t".into(),
                "-F".into(),
                "0".into(),
                "-N".into(),
                "-p1".into(),
                "-u".into(),
                "-V".into(),
                "never".into(),
                "-E".into(),
                "-b".into(),
                "-B".into(),
                format!(".pc/{patch_name}/"),
                "--reject-file=-".into(),
            ]),
            ..Default::default()
        };

        if opts.verbose.unwrap_or(false) {
            proc::info(&proc::sprintf("applying %s", &[&patch_name]));
        }
        // eval { $obj->apply(...) }
        proc::set_die_panic(true);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            obj.apply(&self.dir, &mut popts)
        }));
        proc::set_die_panic(false);
        match result {
            Ok(_) => {}
            Err(payload) => {
                if !payload.is::<DiePanic>() {
                    std::panic::resume_unwind(payload);
                }
                proc::info("the patch has fuzz which is not allowed, or is malformed");
                proc::info(&proc::sprintf(
                    "if patch '%s' is correctly applied by quilt, use '%s' to update it",
                    &[&patch_name, "quilt refresh"],
                ));
                proc::info(
                    "if the file is present in the unpacked source, make sure it is also present in the orig tarball",
                );
                self.restore_quilt_backup_files(&patch_name, opts.verbose.unwrap_or(false));
                let db = self.get_db_file(&patch_name);
                functions::erasedir(&db);
                proc::die_exit();
            }
        }
        self.applied_patches.push(patch_name);
        self.save_db();
    }

    /// `pop(%opts)` — unapply top patch.
    pub fn pop(&mut self, opts: &mut PopOpts) {
        opts.verbose.get_or_insert(false);
        if opts.timestamp.is_none() {
            opts.timestamp = Some(functions::fs_time(&self.dir));
        }
        let verbose = opts.verbose.unwrap_or(false);
        let timestamp = opts.timestamp.unwrap_or(0);
        let Some(patch_name) = self.top().map(|s| s.to_string()) else {
            return;
        };
        if verbose {
            proc::info(&proc::sprintf("unapplying %s", &[&patch_name]));
        }
        let backup_dir = self.get_db_file(&patch_name);
        if proc::perl_d(&backup_dir) && !opts.reverse_apply {
            self.restore_quilt_backup_files(&patch_name, verbose);
        } else {
            let path = self.get_patch_file(&patch_name);
            let mut obj = Patch::new(&path);
            let mut popts = DiffOpts {
                timestamp: Some(timestamp),
                force_timestamp: Some(true),
                remove_backup: Some(false),
                verbose: Some(false),
                options: Some(vec![
                    "-R".into(),
                    "-t".into(),
                    "-N".into(),
                    "-p1".into(),
                    "-u".into(),
                    "-V".into(),
                    "never".into(),
                    "-E".into(),
                    "--no-backup-if-mismatch".into(),
                ]),
                ..Default::default()
            };
            obj.apply(&self.dir, &mut popts);
        }
        functions::erasedir(&backup_dir);
        self.applied_patches.pop();
        self.save_db();
    }

    /// `get_db_version`.
    pub fn get_db_version(&self) -> Option<String> {
        let pc = self.get_db_file(".version");
        if proc::perl_f(&pc) {
            let v = fs::read_to_string(&pc).unwrap_or_default();
            return Some(v.trim_end().to_string());
        }
        None
    }

    /// `find_problems` → Option<String> error message.
    pub fn find_problems(&self) -> Option<String> {
        let patch_dir = self.get_patch_dir();
        if proc::perl_e(&patch_dir) && !proc::perl_d(&patch_dir) {
            return Some(proc::sprintf(
                "%s should be a directory or non-existing",
                &[&patch_dir],
            ));
        }
        let series = self.get_series_file();
        if proc::perl_e(&series) && !proc::perl_f(&series) {
            return Some(proc::sprintf(
                "%s should be a file or non-existing",
                &[&series],
            ));
        }
        None
    }

    /// `get_series_file` — vendor-specific series preferred.
    pub fn get_series_file(&self) -> String {
        let vendor = vendor::get_current_vendor()
            .unwrap_or_else(|| "debian".to_string())
            .to_lowercase();
        let default_series = self.get_patch_file("series");
        let vendor_series = self.get_patch_file(&format!("{vendor}.series"));
        if proc::perl_e(&vendor_series) {
            return vendor_series;
        }
        default_series
    }

    /// `get_db_file($file)`.
    pub fn get_db_file(&self, file: &str) -> String {
        pathutil::catfile(&[&self.get_db_dir(), file])
    }

    /// `get_db_dir`.
    pub fn get_db_dir(&self) -> String {
        pathutil::catfile(&[&self.dir, ".pc"])
    }

    /// `get_patch_file($file)`.
    pub fn get_patch_file(&self, file: &str) -> String {
        pathutil::catfile(&[&self.get_patch_dir(), file])
    }

    /// `get_patch_dir`.
    pub fn get_patch_dir(&self) -> String {
        pathutil::catfile(&[&self.dir, "debian", "patches"])
    }

    // -- internal --------------------------------------------------------

    fn file_load(&self, file: &str) -> Vec<String> {
        match fs::read_to_string(file) {
            Ok(d) => d.lines().map(|s| s.to_string()).collect(),
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read {file}"));
            }
        }
    }

    /// `_file_add_line`.
    fn file_add_line(&self, file: &str, line: &str) {
        let mut lines: Vec<String> = if proc::perl_f(file) {
            self.file_load(file)
        } else {
            Vec::new()
        };
        lines.push(line.trim_end_matches('\n').to_string());
        if let Err(e) = fs::write(file, lines.join("\n") + "\n") {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot write {file}"));
        }
    }

    /// `_file_drop_line($file, $re)` — drops lines matching ^\Q$re\E\s*$.
    fn file_drop_line(&self, file: &str, re: &str) {
        let raw = fs::read_to_string(file).unwrap_or_else(|e| {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot read {file}"));
        });
        let pattern = format!("^{}\\s*$", regex::escape(re));
        let re = regex::Regex::new(&pattern).unwrap();
        let mut out = String::new();
        for l in raw.split_inclusive('\n') {
            let body = l.strip_suffix('\n').unwrap_or(l);
            if !re.is_match(body) {
                out.push_str(l);
            }
        }
        if let Err(e) = fs::write(file, out) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot write {file}"));
        }
    }

    /// `read_patch_list($file, %opts)`.
    pub fn read_patch_list(&self, file: &str, warn_options: bool) -> Vec<String> {
        if file.is_empty() || !proc::perl_f(file) {
            return Vec::new();
        }
        let data = match fs::read_to_string(file) {
            Ok(d) => d,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read {file}"));
            }
        };
        let mut patches = Vec::new();
        for (idx, raw) in data.lines().enumerate() {
            let lineno = idx + 1;
            let mut line = raw.trim().to_string();
            // s/(?:^|\s+)#.*$// — strip comment (and preceding space)
            if let Some(pos) = find_comment(&line) {
                line.truncate(pos);
                line = line.trim_end().to_string();
            }
            if line.is_empty() {
                continue;
            }
            // /^(	?\S+)\s+(.*)$/ — first token + rest
            if let Some(sp) = line.find(char::is_whitespace) {
                let first = line[..sp].to_string();
                let rest = line[sp..].trim().to_string();
                if rest != "-p1" && warn_options {
                    proc::warningf(
                        &format!(
                            "the series file ({file}) contains unsupported options ('{rest}', line {lineno}); dpkg-source might fail when applying patches"
                        ),
                        &[],
                    );
                }
                line = first;
            }
            if line.contains("/../") || line.starts_with("../") {
                proc::errorf(&format!("{file} contains an insecure path: {line}"), &[]);
            }
            patches.push(line);
        }
        patches
    }

    /// `write_patch_list`.
    pub fn write_patch_list(&self, series: &str, patches: &[String]) {
        let mut out = String::new();
        for p in patches {
            out.push_str(p);
            out.push('\n');
        }
        if let Err(e) = fs::write(series, out) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot write {series}"));
        }
    }

    /// `restore_quilt_backup_files($patch, %opts)`.
    pub fn restore_quilt_backup_files(&self, patch: &str, verbose: bool) {
        let patch_dir = self.get_db_file(patch);
        if !proc::perl_d(&patch_dir) {
            return;
        }
        if verbose {
            proc::info(&proc::sprintf(
                "restoring quilt backup files for %s",
                &[patch],
            ));
        }
        // File::Find over patch_dir; wanted on every non-dir entry.
        let mut stack = vec![patch_dir.clone()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd.filter_map(|e| e.ok()).collect::<Vec<_>>(),
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot read directory {dir}"));
                }
            };
            for entry in entries {
                let path = entry.path().display().to_string();
                let lstat = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        dp::set_errno(&e);
                        proc::syserr(&format!("cannot stat file {path}"));
                    }
                };
                if lstat.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = pathutil::abs2rel(&path, &patch_dir);
                let target = pathutil::catfile(&[&self.dir, &rel]);
                if lstat.len() > 0 {
                    if proc::perl_e(&target) {
                        if let Err(e) = fs::remove_file(&target) {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot remove {target}"));
                        }
                    }
                    if let Some(parent) = Path::new(&target).parent() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot create directory {}", parent.display()));
                        }
                    }
                    // link() then copy() fallback
                    match fs::hard_link(&path, &target) {
                        Ok(()) => {}
                        Err(_) => {
                            if let Err(e) = fs::copy(&path, &target) {
                                dp::set_errno(&e);
                                proc::syserr(&format!("failed to copy {path} to {target}"));
                            }
                            // chmod_if_needed((stat _)[2], $target)
                            let mode = fs::metadata(&target).map(|m| m.mode()).unwrap_or(0);
                            crate::functions::chmod_if_needed(mode, &target);
                        }
                    }
                } else {
                    // empty files are "backups" for new files patch created
                    if proc::perl_e(&target) {
                        if let Err(e) = fs::remove_file(&target) {
                            dp::set_errno(&e);
                            proc::syserr(&format!("cannot remove {target}"));
                        }
                    }
                }
            }
        }
    }
}

/// Options for `push` (verbose, timestamp).
#[derive(Default)]
pub struct PushOpts {
    pub verbose: Option<bool>,
    pub timestamp: Option<i64>,
}

/// Options for `pop` (verbose, timestamp, reverse_apply).
#[derive(Default)]
pub struct PopOpts {
    pub verbose: Option<bool>,
    pub timestamp: Option<i64>,
    pub reverse_apply: bool,
}

fn file_dump(file: &str, content: &str) {
    if let Err(e) = fs::write(file, content) {
        dp::set_errno(&e);
        proc::syserr(&format!("cannot write {file}"));
    }
}

/// `s/(?:^|\s+)#.*$//` — find position of comment start.
fn find_comment(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return Some(if i == 0 { 0 } else { i - 1 });
        }
        i += 1;
    }
    None
}

use crate::functions;
