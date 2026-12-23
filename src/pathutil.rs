//! `Dpkg::Path` / `File::Spec` subset used by dpkg-source.

use std::fs;
use std::os::unix::fs::MetadataExt;

use crate::proc;

/// `-x $cmd` test used by `find_command` — perl uses access(2)
/// X_OK (true for directories too) and records `$!` on failure.
fn is_executable(path: &str) -> bool {
    match rustix::fs::access(path, rustix::fs::Access::EXEC_OK) {
        Ok(()) => true,
        Err(e) => {
            sigmaos_dpkg_shlibs::set_errno(&std::io::Error::from_raw_os_error(e.raw_os_error()));
            false
        }
    }
}

/// `Dpkg::Path::find_command($cmd)` — absolute/relative path with `/`
/// tested with `-x`, else PATH lookup. Returns the path or None.
pub fn find_command(cmd: &str) -> Option<String> {
    if cmd.is_empty() {
        return None;
    }
    if cmd.contains('/') {
        if is_executable(cmd) {
            return Some(cmd.to_string());
        }
        return None;
    }
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        let cand = format!("{dir}/{cmd}");
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

/// `File::Spec->catdir(@parts)` — join with `/`, collapsing empties.
pub fn catdir(parts: &[&str]) -> String {
    let mut out = String::new();
    for p in parts {
        if p.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(p.trim_end_matches('/'));
    }
    if out.is_empty() {
        ".".to_string()
    } else {
        out
    }
}

/// `File::Spec->catfile(@parts)` — join, keeping interior slashes.
pub fn catfile(parts: &[&str]) -> String {
    let mut out = String::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 && !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(p);
    }
    out
}

/// `File::Spec->abs2rel`-style absolute path: prepend cwd when relative.
pub fn abs(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".into());
        catfile(&[&cwd, path])
    }
}

/// `fileparse($path)` — File::Basename order: (file, dir) where dir
/// keeps its trailing slash and defaults to "./".
pub fn fileparse(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(i) => {
            let file = path[i + 1..].to_string();
            let dir = path[..=i].to_string();
            (file, dir)
        }
        None => (path.to_string(), "./".to_string()),
    }
}

/// `basename($path)` — last component.
pub fn basename(path: &str) -> String {
    fileparse(path).0
}

/// `basename($path, $suffix)` — strip suffix if present.
pub fn basename_suffix(path: &str, suffix: &str) -> String {
    let b = basename(path);
    if !suffix.is_empty() && b.ends_with(suffix) {
        b[..b.len() - suffix.len()].to_string()
    } else {
        b
    }
}

/// `dirname($path)`.
pub fn dirname(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => path[..i].to_string(),
        None => ".".to_string(),
    }
}

/// `File::Spec::abs2rel($path, $base)` — Unix flavour.
pub fn abs2rel(path: &str, base: &str) -> String {
    let p: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let b: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    let mut i = 0;
    while i < p.len() && i < b.len() && p[i] == b[i] {
        i += 1;
    }
    let mut out: Vec<String> = Vec::new();
    for _ in i..b.len() {
        out.push("..".to_string());
    }
    out.extend(p[i..].iter().map(|s| s.to_string()));
    if out.is_empty() {
        ".".to_string()
    } else {
        out.join("/")
    }
}

/// perl `-l $path` — symlink_metadata file type is symlink.
pub fn is_symlink_path(path: &str) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// `Cwd::realpath($path)` — canonicalize; returns the errno-mapped
/// failure so callers can distinguish ENOENT like perl's `$!`.
pub fn realpath_result(path: &str) -> Result<String, i32> {
    match fs::canonicalize(path) {
        Ok(p) => Ok(p.display().to_string()),
        Err(e) => Err(e.raw_os_error().unwrap_or(0)),
    }
}

pub fn realpath(path: &str) -> Option<String> {
    realpath_result(path).ok()
}

/// `Dpkg::Path::check_files_are_the_same($f1, $f2, $resolve_symlink)`.
pub fn check_files_are_the_same(f1: &str, f2: &str, resolve_symlink: bool) -> bool {
    if f1 == f2 {
        return true;
    }
    let m1 = fs::symlink_metadata(f1);
    let m2 = fs::symlink_metadata(f2);
    let (Ok(m1), Ok(m2)) = (m1, m2) else {
        return false;
    };
    let (a, b) = if resolve_symlink {
        (fs::metadata(f1).ok(), fs::metadata(f2).ok())
    } else {
        (Some(m1), Some(m2))
    };
    match (a, b) {
        (Some(a), Some(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// `Dpkg::Path::check_directory_traversal($basedir, $dir)` — walk `$dir`
/// following symlinks; error if any resolves outside `$basedir`.
pub fn check_directory_traversal(basedir: &str, dir: &str) {
    let canon_basedir = realpath(basedir).unwrap_or_else(|| {
        proc::syserr(&format!("pathname '{}' cannot be canonicalized", basedir))
    });
    let canon_devnull = realpath("/dev/null");

    let mut stack = vec![dir.to_string()];
    while let Some(path) = stack.pop() {
        // realpath follows the whole chain — same as perl's find
        // with follow => 1 for the leaf; for dirs we still recurse
        // through the lexical path.
        let canon = match realpath_result(&path) {
            Ok(c) => Some(c),
            Err(2) => {
                // ENOENT — perl `return if $! == ENOENT`.
                continue;
            }
            Err(_) => {
                proc::syserr(&format!("pathname '{}' cannot be canonicalized", path));
            }
        };
        let canon_pathname = match canon {
            Some(c) => c,
            None => continue,
        };
        if canon_devnull.as_deref() == Some(canon_pathname.as_str())
            || canon_pathname == canon_basedir
            || canon_pathname.starts_with(&format!("{canon_basedir}/"))
        {
            // inside
        } else {
            proc::error(&format!(
                "pathname '{}' points outside source root (to '{}')",
                path, canon_pathname
            ));
        }
        // Recurse into directory entries.
        if let Ok(rd) = fs::read_dir(&path) {
            for ent in rd.flatten() {
                let p = ent.path().display().to_string();
                stack.push(p);
            }
        }
    }
}
