//! `Dpkg::Source::Functions` port: erasedir, fixperms,
//! chmod_if_needed, fs_time, is_binary.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;

use crate::proc;
use sigmaos_dpkg_shlibs as dp;

/// `erasedir($dir)` — `rm -rf -- $dir` with stat verification.
pub fn erasedir(dir: &str) {
    match fs::symlink_metadata(dir) {
        Err(e) if e.raw_os_error() == Some(2) => return,
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot stat directory {dir} (before removal)"));
        }
        Ok(_) => {}
    }
    proc::perl_system(&["rm".into(), "-rf".into(), "--".into(), dir.into()]);
    if !proc::wait_status().is_success() {
        proc::subprocerr(&format!("rm -rf {dir}"));
    }
    match fs::metadata(dir) {
        Err(e) if e.raw_os_error() == Some(2) => return,
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("unable to check for removal of directory '{dir}'"));
        }
        Ok(_) => {}
    }
    proc::error(&format!("rm -rf failed to remove '{dir}'"));
}

/// `fixperms($dir)` — `chmod -R -- <modes> $dir` where modes are built
/// from `0777 & ~umask` as u/g/o +/-rwxX groups.
pub fn fixperms(dir: &str) {
    // umask via /proc/self/status is not exposed; use libc-free trick:
    // temporarily set umask(0), read, restore — requires unsafe; instead
    // parse `umask` is unavailable. rustix is already a dep of the
    // workspace graph; use std-only fallback below.
    let mode = 0o777 & !current_umask();
    let mut modes_set = String::new();
    for i in 0..3 {
        if i > 0 {
            modes_set.push(',');
        }
        modes_set.push(['u', 'g', 'o'][i]);
        for j in 0..3 {
            let bit = 0o400 >> (i * 3 + j);
            modes_set.push(if mode & bit != 0 { '+' } else { '-' });
            modes_set.push(['r', 'w', 'X'][j]);
        }
    }
    proc::perl_system(&[
        "chmod".into(),
        "-R".into(),
        "--".into(),
        modes_set.clone(),
        dir.into(),
    ]);
    if !proc::wait_status().is_success() {
        proc::subprocerr(&format!("chmod -R -- {modes_set} {dir}"));
    }
}

fn current_umask() -> u32 {
    umask_probe()
}

/// `umask()` — returns the current file mode creation mask.
pub fn umask() -> u32 {
    umask_probe()
}

fn umask_probe() -> u32 {
    // rustix::process::umask(mask) -> old mask. Set to a known value
    // then immediately restore — same process-global semantics as
    // perl's umask() call.
    let probe = rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o022));
    rustix::process::umask(probe);
    probe.bits() & 0o777
}

/// `chmod_if_needed($newperms, $pathname)` — returns true on success.
pub fn chmod_if_needed(newperms: u32, pathname: &str) -> bool {
    let oldperms = match fs::metadata(pathname) {
        Ok(m) => m.mode() & 0o7777,
        Err(_) => return false,
    };
    if oldperms == newperms {
        return true;
    }
    fs::set_permissions(pathname, fs::Permissions::from_mode(newperms)).is_ok()
}

/// `fs_time($file)` — create+touch if missing, utime to now, return
/// mtime epoch seconds; removes the temp file it created.
pub fn fs_time(file: &str) -> i64 {
    let mut is_temp = false;
    if !proc::perl_e(file) {
        // file_touch
        if let Err(e) = fs::File::create(file) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot touch {file}"));
        }
        is_temp = true;
    } else {
        // utime(undef, undef) — set atime/mtime to now
        let now = filetime_now();
        if let Err(e) = set_file_times(file, now, now) {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot change timestamp for {file}"));
        }
    }
    let mtime = match fs::metadata(file) {
        Ok(m) => m.mtime(),
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot read timestamp from {file}"));
        }
    };
    if is_temp {
        let _ = fs::remove_file(file);
    }
    mtime
}

fn filetime_now() -> (i64, u32) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

fn set_file_times(path: &str, atime: (i64, u32), mtime: (i64, u32)) -> std::io::Result<()> {
    // utimensat via /usr/bin/touch would be a subprocess; use the
    // `filetime` crate if present — check Cargo deps. Fallback:
    // `touch` subprocess preserves nanoseconds poorly but mtime-only
    // is what matters here (atime also set by perl though).
    // `touch -d @<sec>.<nsec>` preserves nanoseconds like perl utime.
    let run = |args: &[&str], val: (i64, u32)| -> std::io::Result<()> {
        let status = std::process::Command::new("touch")
            .args(args)
            .arg("-d")
            .arg(format!("@{}.{:09}", val.0, val.1))
            .arg(path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!("touch exited {status}")))
        }
    };
    if atime == mtime {
        run(&["-a", "-m"], mtime)
    } else {
        run(&["-a"], atime)?;
        run(&["-m"], mtime)
    }
}

/// `is_binary($file)` — NUL byte in the first 4096 bytes.
pub fn is_binary(file: &str) -> bool {
    let mut f = match fs::File::open(file) {
        Ok(f) => f,
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot open file {file} for binary detection"));
        }
    };
    let mut buf = vec![0u8; 4096];
    let n = f.read(&mut buf).unwrap_or(0);
    buf[..n].contains(&0)
}

// ---------------------------------------------------------------------
// Dpkg::File helpers (file_slurp/file_dump/file_touch) and File::Path
// make_path used across the format classes.
// ---------------------------------------------------------------------

/// `file_slurp($file)` — whole file as string; syserr on failure.
pub fn file_slurp(file: &str) -> String {
    match fs::read(file) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot read {file}"));
        }
    }
}

/// `file_dump($file, $data)` — write string; syserr on failure.
pub fn file_dump(file: &str, data: &str) {
    if let Err(e) = fs::write(file, data) {
        dp::set_errno(&e);
        proc::syserr(&format!("cannot write {file}"));
    }
}

/// `file_touch($file)` — create/truncate empty file.
pub fn file_touch(file: &str) {
    match fs::File::create(file) {
        Ok(_) => {}
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("cannot create file {file}"));
        }
    }
    // perl closes and syserrs on close failure — fs::write would be
    // equivalent; File::create drop-close failure is not observable
    // portably, matching the common path.
}

/// `make_path($dir, {mode => 0777})` — create all missing components
/// with the given mode (subject to umask for perl's mkdir).
pub fn make_path(dir: &str, mode: u32) {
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
            match fs::create_dir(&cur) {
                Ok(()) => {
                    let _ = fs::set_permissions(
                        &cur,
                        fs::Permissions::from_mode(mode & !current_umask()),
                    );
                }
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot create directory {cur}"));
                }
            }
        }
    }
}
