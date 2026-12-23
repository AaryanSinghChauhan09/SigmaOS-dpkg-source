//! `Dpkg::Source::BinaryFiles` port — `debian/source/include-binaries`
//! handling and the unwanted-binary-file scan over `debian/`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::functions;
use crate::pathutil;
use crate::proc;
use sigmaos_dpkg_shlibs as dp;

pub struct BinaryFiles {
    dir: String,
    allowed_binaries: BTreeSet<String>,
    seen_binaries: BTreeSet<String>,
    include_binaries_path: String,
}

impl BinaryFiles {
    /// `Dpkg::Source::BinaryFiles->new($dir)`.
    pub fn new(dir: &str) -> Self {
        let mut bf = BinaryFiles {
            dir: dir.to_string(),
            allowed_binaries: BTreeSet::new(),
            seen_binaries: BTreeSet::new(),
            include_binaries_path: pathutil::catfile(&[
                dir,
                "debian",
                "source",
                "include-binaries",
            ]),
        };
        bf.load_allowed_binaries();
        bf
    }

    pub fn new_binary_found(&mut self, path: &str) {
        self.seen_binaries.insert(path.to_string());
    }

    /// `load_allowed_binaries`.
    fn load_allowed_binaries(&mut self) {
        let incbin = self.include_binaries_path.clone();
        if !proc::perl_f(&incbin) {
            return;
        }
        let data = match fs::read_to_string(&incbin) {
            Ok(d) => d,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read {incbin}"));
            }
        };
        for line in data.lines() {
            let l = line.trim().to_string();
            if l.starts_with('#') || l.is_empty() {
                continue;
            }
            self.allowed_binaries.insert(l);
        }
    }

    /// `binary_is_allowed`.
    pub fn binary_is_allowed(&self, path: &str) -> bool {
        self.allowed_binaries.contains(path)
    }

    /// `update_debian_source_include_binaries`.
    pub fn update_debian_source_include_binaries(&mut self) {
        let unknown = self.get_unknown_binaries();
        if unknown.is_empty() {
            return;
        }
        let incbin = self.include_binaries_path.clone();
        let srcdir = pathutil::catdir(&[&self.dir, "debian", "source"]);
        if let Err(e) = fs::create_dir_all(&srcdir) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot create directory {srcdir}"));
        }
        use std::io::Write;
        let mut fh = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&incbin)
            .unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot write {incbin}"));
            });
        for binary in &unknown {
            let _ = writeln!(fh, "{binary}");
            proc::info(&proc::sprintf(
                "adding %s to %s",
                &[binary, "debian/source/include-binaries"],
            ));
            self.allowed_binaries.insert(binary.clone());
        }
    }

    /// `get_unknown_binaries`.
    pub fn get_unknown_binaries(&self) -> Vec<String> {
        self.get_seen_binaries()
            .into_iter()
            .filter(|p| !self.binary_is_allowed(p))
            .collect()
    }

    /// `get_seen_binaries` — sorted keys.
    pub fn get_seen_binaries(&self) -> Vec<String> {
        self.seen_binaries.iter().cloned().collect()
    }

    /// `detect_binary_files(%opts)`.
    /// `include_binaries` — allow all; `exclude_globs` — diff-ignore
    /// style patterns (already split on unescaped commas upstream).
    pub fn detect_binary_files(&mut self, include_binaries: bool, exclude_globs: &[String]) {
        let mut unwanted = 0usize;
        let root = pathutil::catdir(&[&self.dir, "debian"]);
        if !proc::perl_d(&root) {
            return;
        }
        // File::Find over $dir/debian, no_chdir, preprocess filter.
        self.find_binary(&root, include_binaries, exclude_globs, &mut unwanted);
        if unwanted > 0 {
            let msg = if unwanted == 1 {
                format!(
                    "detected {unwanted} unwanted binary file (add it in debian/source/include-binaries to allow its inclusion)."
                )
            } else {
                format!(
                    "detected {unwanted} unwanted binary files (add them in debian/source/include-binaries to allow their inclusion)."
                )
            };
            proc::error(&msg);
        }
    }

    /// Recursive File::Find-equivalent: wanted on every entry
    /// (readdir order), preprocess glob filter per directory.
    fn find_binary(
        &mut self,
        dir: &str,
        include_binaries: bool,
        exclude_globs: &[String],
        unwanted: &mut usize,
    ) {
        // wanted() is called for the directory itself first.
        self.check_binary_entry(dir, include_binaries, unwanted);
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect::<Vec<_>>(),
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read directory {dir}"));
            }
        };
        for entry in entries {
            let path = entry.path().display().to_string();
            // preprocess filter applies to names within this dir.
            if self.filtered_out(dir, &path, exclude_globs) {
                continue;
            }
            self.check_binary_entry(&path, include_binaries, unwanted);
            if proc::perl_d(&path) && !pathutil::is_symlink_path(&path) {
                self.find_binary(&path, include_binaries, exclude_globs, unwanted);
            }
        }
    }

    /// `-f and is_binary($_)` wanted callback.
    fn check_binary_entry(&mut self, path: &str, include_binaries: bool, unwanted: &mut usize) {
        if !proc::perl_f(path) {
            return;
        }
        if !functions::is_binary(path) {
            return;
        }
        let fn_ = pathutil::abs2rel(path, &self.dir);
        self.new_binary_found(&fn_);
        if !include_binaries && !self.binary_is_allowed(&fn_) {
            proc::errormsg(&proc::sprintf("unwanted binary file: %s", &[&fn_]));
            *unwanted += 1;
        }
    }

    /// preprocess $filter_ignore — returns true when the entry should
    /// be skipped. Emulates the two-cwd glob semantics.
    fn filtered_out(&self, find_dir: &str, entry_path: &str, globs: &[String]) -> bool {
        if globs.is_empty() {
            return false;
        }
        let name = Path::new(entry_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let reldir = pathutil::abs2rel(find_dir, &self.dir);
        let rel = if reldir == "." {
            name.clone()
        } else {
            format!("{reldir}/{name}")
        };
        for g in globs {
            // glob in $File::Find::dir cwd → match against $fn
            if glob_match(g, &name) {
                return true;
            }
            // glob in $self->{dir} cwd → match against "$reldir/$fn"
            if glob_match(g, &rel) {
                return true;
            }
        }
        false
    }
}

/// Shell-glob match supporting `*`, `?`, `[...]`, `{a,b}` alternation
/// and `\,` escapes (perl glob() semantics, FNM_PERIOD for `*`/`?`).
fn glob_match(pattern: &str, name: &str) -> bool {
    // Expand braces first (perl glob does this internally).
    for alt in brace_expand(pattern) {
        if fnmatch(&alt, name) {
            return true;
        }
    }
    false
}

fn brace_expand(pat: &str) -> Vec<String> {
    // find first unescaped { ... } group
    let bytes = pat.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'{' => {
                // find matching }
                let mut depth = 1;
                let mut j = i + 1;
                let mut parts = Vec::new();
                let mut cur = String::new();
                while j < bytes.len() && depth > 0 {
                    match bytes[j] {
                        b'\\' => {
                            cur.push('\\');
                            if j + 1 < bytes.len() {
                                cur.push(bytes[j + 1] as char);
                                j += 2;
                                continue;
                            }
                            j += 1;
                        }
                        b'{' => {
                            depth += 1;
                            cur.push('{');
                            j += 1;
                        }
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                parts.push(cur.clone());
                                cur.clear();
                            } else {
                                cur.push('}');
                            }
                            j += 1;
                        }
                        b',' if depth == 1 => {
                            parts.push(cur.clone());
                            cur.clear();
                            j += 1;
                        }
                        c => {
                            cur.push(c as char);
                            j += 1;
                        }
                    }
                }
                if depth == 0 && !parts.is_empty() {
                    let mut out = Vec::new();
                    for part in parts {
                        for rest in brace_expand(&format!("{}{}{}", &pat[..i], part, &pat[j..])) {
                            out.push(rest);
                        }
                    }
                    return out;
                }
                return vec![pat.to_string()];
            }
            _ => i += 1,
        }
    }
    vec![pat.to_string()]
}

/// fnmatch without FNM_PATHNAME (perl glob `*` doesn't cross `/`? —
/// actually glob() `*` DOES stop at `/`; implement path-component
/// semantics: `*`/`?`/`[]` don't match `/`).
fn fnmatch(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    fnmatch_rec(&p, 0, &n, 0)
}

fn fnmatch_rec(p: &[char], mut pi: usize, n: &[char], mut ni: usize) -> bool {
    while pi < p.len() {
        match p[pi] {
            '*' => {
                // collapse consecutive stars
                while pi + 1 < p.len() && p[pi + 1] == '*' {
                    pi += 1;
                }
                // `*` doesn't match '/' or leading '.'
                if pi + 1 == p.len() {
                    // trailing star: rest of name must not contain '/'
                    return !n[ni..].contains(&'/');
                }
                // try all positions
                for k in ni..=n.len() {
                    if k > ni && n[k - 1] == '/' {
                        break;
                    }
                    // leading-dot rule for first component
                    if k == ni && ni == 0 && !n.is_empty() && n[ni] == '.' && p[pi + 1] != '.' {
                        // `*` at start can't match leading dot
                        return false;
                    }
                    if fnmatch_rec(p, pi + 1, n, k) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ni >= n.len() || n[ni] == '/' {
                    return false;
                }
                if ni == 0 && n[ni] == '.' {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
            '[' => {
                if ni >= n.len() || n[ni] == '/' {
                    return false;
                }
                if ni == 0 && n[ni] == '.' {
                    return false;
                }
                let mut j = pi + 1;
                let mut negate = false;
                if j < p.len() && (p[j] == '!' || p[j] == '^') {
                    negate = true;
                    j += 1;
                }
                let mut matched = false;
                let mut first = true;
                while j < p.len() && (p[j] != ']' || first) {
                    first = false;
                    if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
                        if n[ni] >= p[j] && n[ni] <= p[j + 2] {
                            matched = true;
                        }
                        j += 3;
                    } else {
                        if n[ni] == p[j] {
                            matched = true;
                        }
                        j += 1;
                    }
                }
                if j >= p.len() {
                    // unterminated [ — literal
                    if n[ni] != '[' {
                        return false;
                    }
                    pi += 1;
                    ni += 1;
                    continue;
                }
                if matched == negate {
                    return false;
                }
                pi = j + 1;
                ni += 1;
            }
            '\\' => {
                pi += 1;
                if pi >= p.len() {
                    return false;
                }
                if ni >= n.len() || n[ni] != p[pi] {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
            c => {
                if ni >= n.len() || n[ni] != c {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
        }
    }
    ni == n.len()
}
