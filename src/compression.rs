//! `Dpkg::Compression` port — external compressor subprocesses
//! (gzip/bzip2/lzma/xz) with the same command lines as dpkg 1.22.6.

use std::fs;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use sigmaos_dpkg_shlibs as dp;

use crate::proc::{self, WaitStatus};

// %COMP table (dpkg 1.22.6): ext, comp_prog, decomp_prog, default_level
struct Comp {
    ext: &'static str,
    comp_prog: &'static [&'static str],
    decomp_prog: &'static [&'static str],
    default_level: &'static str,
}

const GZIP: Comp = Comp {
    ext: "gz",
    comp_prog: &["gzip", "-n", "--rsyncable"],
    decomp_prog: &["gunzip"],
    default_level: "9",
};
const BZIP2: Comp = Comp {
    ext: "bz2",
    comp_prog: &["bzip2"],
    decomp_prog: &["bunzip2"],
    default_level: "9",
};
const LZMA: Comp = Comp {
    ext: "lzma",
    comp_prog: &["xz", "--format=lzma"],
    decomp_prog: &["unxz", "--format=lzma"],
    default_level: "6",
};
const XZ: Comp = Comp {
    ext: "xz",
    comp_prog: &["xz"],
    decomp_prog: &["unxz"],
    default_level: "6",
};

const COMPS: &[(&str, &Comp)] = &[
    ("gzip", &GZIP),
    ("bzip2", &BZIP2),
    ("lzma", &LZMA),
    ("xz", &XZ),
];

fn comp(name: &str) -> Option<&'static Comp> {
    COMPS.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
}

/// `compression_is_supported($comp)`.
pub fn compression_is_supported(name: &str) -> bool {
    comp(name).is_some()
}

/// `compression_get_list()` — sorted alphabetically.
pub fn compression_get_list() -> Vec<&'static str> {
    let mut v: Vec<&str> = COMPS.iter().map(|(n, _)| *n).collect();
    v.sort();
    v
}

/// `compression_get_file_extension($comp)` — errors on unsupported.
pub fn compression_get_file_extension(name: &str) -> &'static str {
    match comp(name) {
        Some(c) => c.ext,
        None => proc::error(&format!("{name} is not a supported compression")),
    }
}

/// `compression_get_file_extension_regex()` — "gz|bz2|lzma|xz".
pub fn compression_get_file_extension_regex() -> &'static str {
    "gz|bz2|lzma|xz"
}

/// `compression_guess_from_filename($filename)`.
pub fn compression_guess_from_filename(filename: &str) -> Option<&'static str> {
    for n in compression_get_list() {
        let ext = comp(n).unwrap().ext;
        if filename.ends_with(&format!(".{ext}")) {
            return Some(n);
        }
    }
    None
}

/// `$default_compression` — usize::MAX = unset → "xz".
static DEFAULT_COMP: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(usize::MAX);

/// `compression_get_default()`.
pub fn compression_get_default() -> &'static str {
    let i = DEFAULT_COMP.load(std::sync::atomic::Ordering::Relaxed);
    if i == usize::MAX {
        "xz"
    } else {
        COMPS[i].0
    }
}

/// `compression_set_default($comp)`.
pub fn compression_set_default(name: &str) {
    if !compression_is_supported(name) {
        proc::error(&format!("{name} is not a supported compression"));
    }
    let i = COMPS.iter().position(|(n, _)| *n == name).unwrap();
    DEFAULT_COMP.store(i, std::sync::atomic::Ordering::Relaxed);
}

/// `compression_is_valid_level($level)`.
pub fn compression_is_valid_level(level: &str) -> bool {
    let re = regex::Regex::new(r"^([1-9]|fast|best)$").unwrap();
    re.is_match(level)
}

/// `compression_get_default_level()` — global default unset →
/// default compressor's level.
pub fn compression_get_default_level() -> String {
    if let Some(l) = DEFAULT_LEVEL.lock().unwrap().clone() {
        return l;
    }
    let d = compression_get_default();
    comp(d).unwrap().default_level.to_string()
}

static DEFAULT_LEVEL: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// `compression_set_default_level($level)` — undef resets.
pub fn compression_set_default_level(level: Option<&str>) {
    if let Some(l) = level {
        if !compression_is_valid_level(l) {
            proc::error(&format!("{l} is not a compression level"));
        }
    }
    *DEFAULT_LEVEL.lock().unwrap() = level.map(|s| s.to_string());
}

/// `compression_get_level($comp)` — per-comp // global // comp default.
static COMP_LEVELS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Option<String>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// `compression_set_level($comp, $level)` — None resets the override.
pub fn compression_set_level(name: &str, level: Option<&str>) {
    if !compression_is_supported(name) {
        proc::error(&format!("{name} is not a supported compression"));
    }
    if let Some(l) = level {
        if !compression_is_valid_level(l) {
            proc::error(&format!("{l} is not a compression level"));
        }
    }
    COMP_LEVELS
        .lock()
        .unwrap()
        .insert(name.to_string(), level.map(|s| s.to_string()));
}

pub fn compression_get_level(name: &str) -> String {
    let c = match comp(name) {
        Some(c) => c,
        None => proc::error(&format!("{name} is not a supported compression")),
    };
    if let Some(Some(l)) = COMP_LEVELS.lock().unwrap().get(name) {
        return l.clone();
    }
    if let Some(l) = DEFAULT_LEVEL.lock().unwrap().clone() {
        return l;
    }
    c.default_level.to_string()
}

/// `compression_get_threads()` — default 0 (auto); --threads-max sets it.
static THREADS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

pub fn compression_set_threads(t: i64) {
    THREADS.store(t, std::sync::atomic::Ordering::Relaxed);
}

pub fn compression_get_threads() -> i64 {
    THREADS.load(std::sync::atomic::Ordering::Relaxed)
}

/// `Dpkg::Compression::Process->new()` side effects: fixes the
/// default compressor and its level globally.
pub fn process_new() {
    let d = compression_get_default();
    let l = compression_get_default_level();
    compression_set_level(d, Some(&l));
}

/// `compression_get_cmdline_compress($comp)`.
pub fn compression_get_cmdline_compress(name: &str) -> Vec<String> {
    compression_get_cmdline_compress_level(name, &compression_get_level(name))
}

/// Same but with an explicit level (FileHandle `compression_level`).
pub fn compression_get_cmdline_compress_level(name: &str, level: &str) -> Vec<String> {
    let c = match comp(name) {
        Some(c) => c,
        None => proc::error(&format!("{name} is not a supported compression")),
    };
    let mut prog: Vec<String> = c.comp_prog.iter().map(|s| s.to_string()).collect();
    if level.len() == 1 && level.chars().next().unwrap().is_ascii_digit() {
        prog.push(format!("-{level}"));
    } else {
        prog.push(format!("--{level}"));
    }
    let threads = compression_get_threads();
    if name == "xz" {
        prog.push("--quiet".into());
        prog.push("--no-warn".into());
        prog.push("--no-adjust".into());
        if threads == 1 {
            prog.push("-T+1".into());
        } else {
            prog.push(format!("-T{threads}"));
        }
    }
    prog
}

/// `compression_get_cmdline_decompress($comp)`.
pub fn compression_get_cmdline_decompress(name: &str) -> Vec<String> {
    let c = match comp(name) {
        Some(c) => c,
        None => proc::error(&format!("{name} is not a supported compression")),
    };
    let mut prog: Vec<String> = c.decomp_prog.iter().map(|s| s.to_string()).collect();
    if name == "xz" {
        prog.push(format!("-T{}", compression_get_threads()));
    }
    prog
}

// ---------------------------------------------------------------------
// Dpkg::Compression::Process subset — compress/uncompress file<->pipe.
// ---------------------------------------------------------------------

/// Spawn a compressor: reads uncompressed stdin, writes compressed
/// stdout to `out_path`. Returns the child's stdin for the caller.
pub fn compress_to_file(comp_name: &str, out_path: &str) -> (Child, ChildStdin) {
    // compression_set_level equivalent already applied via
    // compression_get_level inside the cmdline builder.
    spawn_filter(
        compression_get_cmdline_compress(comp_name),
        None,
        Some(out_path),
    )
}

/// Spawn a decompressor reading `in_path`, stdout piped for caller.
pub fn decompress_from_file(comp_name: &str, in_path: &str) -> (Child, ChildStdout) {
    spawn_filter_out(
        compression_get_cmdline_decompress(comp_name),
        Some(in_path),
        None,
    )
}

/// perl `spawn()` forks; the *child* performs `open(STDIN|STDOUT, ...)`
/// and `syserr`s on failure — the parent never sees the open error and
/// only learns the child's exit status via `wait_child`. Emulate that
/// here: print the child's `syserr` line non-fatally, record the exit
/// status the child would have died with, then let `wait_filter`'s
/// `subprocerr` report it.
///
/// The child's `die` status follows the same `$!` model: the failed
/// open sets `$!` to the errno, but `syserr`→`report`→`setup_color`
/// runs the color probe first when it hasn't run yet — under
/// `DPKG_COLORS=auto` with non-tty stdout that probe overwrites `$!`
/// with ENOTTY (25). A forked child inherits the parent's probe state.
fn forked_child_open_failure(path: &str, e: &std::io::Error, verb: &str, cmdline: &str) -> ! {
    dp::set_errno(e);
    let errno = dp::last_errno();
    let was_probed = dp::color_probed();
    // Child-side report: prints "prog: error: cannot open|write PATH: ERR".
    // Running it here also runs our own probe — matching the child's.
    let msg = format!("{verb} {path}: {}", dp::errno_string());
    eprint!("{}", dp::report("error", &msg));
    // The child's `die` status: `$!` after its report. When the probe
    // was not yet cached the child's report ran it, leaving ENOTTY.
    let child_code = if was_probed { errno } else { dp::last_errno() };
    let child_code = if child_code == 0 { 255 } else { child_code };
    proc::set_wait(WaitStatus::Exited(child_code));
    // Parent-side: wait_end_process → subprocerr (dies with parent's
    // own `$!` model).
    proc::subprocerr(cmdline);
}

fn spawn_filter(
    prog: Vec<String>,
    stdin_file: Option<&str>,
    stdout_file: Option<&str>,
) -> (Child, ChildStdin) {
    let cmdline = prog.join(" ");
    let mut cmd = Command::new(&prog[0]);
    cmd.args(&prog[1..]);
    cmd.stdin(Stdio::piped());
    cmd.stdout(match stdout_file {
        Some(f) => match fs::File::create(f) {
            Ok(file) => Stdio::from(file),
            Err(e) => forked_child_open_failure(f, &e, "cannot write", &cmdline),
        },
        None => Stdio::piped(),
    });
    cmd.stderr(Stdio::inherit());
    if let Some(f) = stdin_file {
        cmd.stdin(match fs::File::open(f) {
            Ok(file) => Stdio::from(file),
            Err(e) => forked_child_open_failure(f, &e, "cannot open", &cmdline),
        });
    }
    let mut child = cmd.spawn().unwrap_or_else(|e| {
        dp::set_errno(&e);
        proc::syserr(&format!("unable to execute {cmdline}"));
    });
    let stdin = child.stdin.take().expect("piped stdin");
    (child, stdin)
}

fn spawn_filter_out(
    prog: Vec<String>,
    stdin_file: Option<&str>,
    _unused: Option<&str>,
) -> (Child, ChildStdout) {
    let cmdline = prog.join(" ");
    let mut cmd = Command::new(&prog[0]);
    cmd.args(&prog[1..]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());
    cmd.stdin(match stdin_file {
        Some(f) => match fs::File::open(f) {
            Ok(file) => Stdio::from(file),
            Err(e) => forked_child_open_failure(f, &e, "cannot open", &cmdline),
        },
        None => Stdio::piped(),
    });
    let mut child = cmd.spawn().unwrap_or_else(|e| {
        dp::set_errno(&e);
        proc::syserr(&format!("unable to execute {cmdline}"));
    });
    let stdout = child.stdout.take().expect("piped stdout");
    (child, stdout)
}

/// Wait for a compressor/decompressor child; `nocheck` skips status
/// verification. SIGPIPE death tolerated when `allow_sigpipe`.
pub fn wait_filter(child: &mut Child, cmdline: &str, nocheck: bool, allow_sigpipe: bool) {
    let st = match child.wait() {
        Ok(s) => proc_status(s),
        Err(e) => {
            dp::set_errno(&e);
            proc::syserr(&format!("wait for {cmdline}"));
        }
    };
    proc::pipe_wait_errno(&st);
    proc::set_wait(st);
    if !nocheck && !st.is_success() {
        // allow_sigpipe: WIFSIGNALED && WTERMSIG == SIGPIPE tolerated
        if allow_sigpipe {
            if let WaitStatus::Signaled(sig) = st {
                if sig == 13 {
                    return;
                }
            }
        }
        proc::subprocerr(cmdline);
    }
}

fn proc_status(s: std::process::ExitStatus) -> WaitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(c) = s.code() {
            WaitStatus::Exited(c)
        } else {
            WaitStatus::Signaled(s.signal().unwrap_or(0))
        }
    }
    #[cfg(not(unix))]
    {
        s.code().map_or(WaitStatus::Failed, WaitStatus::Exited)
    }
}

// ---------------------------------------------------------------------
// Convenience read/write helpers used by control/substvars load/save.
// ---------------------------------------------------------------------

/// Read a whole file, decompressing when the filename has a known
/// compression extension (Dpkg::Compression::FileHandle 'r' auto).
pub fn read_auto(path: &str) -> Vec<u8> {
    if path == "-" {
        let mut buf = Vec::new();
        let _ = std::io::stdin().lock().read_to_end(&mut buf);
        return buf;
    }
    match compression_guess_from_filename(path) {
        Some(comp_name) => {
            let (mut child, mut out) = decompress_from_file(comp_name, path);
            let cmdline = compression_get_cmdline_decompress(comp_name).join(" ");
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            drop(out);
            // allow_sigpipe semantics: nocheck if SIGPIPE
            wait_filter(&mut child, &cmdline, false, true);
            buf
        }
        None => match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read {path}"));
            }
        },
    }
}

/// Read a whole file as UTF-8-lossy string (control files are text).
pub fn read_to_string_auto(path: &str) -> String {
    String::from_utf8_lossy(&read_auto(path)).into_owned()
}

/// Write bytes to `path`, compressing when filename has a known
/// compression extension (FileHandle 'w' auto + add_comp_ext n/a).
pub fn write_auto(path: &str, data: &[u8]) {
    if path == "-" {
        let _ = std::io::stdout().lock().write_all(data);
        return;
    }
    match compression_guess_from_filename(path) {
        Some(comp_name) => {
            let prog = compression_get_cmdline_compress(comp_name);
            let mut cmd = Command::new(&prog[0]);
            cmd.args(&prog[1..]);
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::from(fs::File::create(path).unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot write {path}"));
            })));
            cmd.stderr(Stdio::inherit());
            let mut child = cmd.spawn().unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to execute {}", prog.join(" ")));
            });
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(data);
            drop(stdin);
            let cmdline = prog.join(" ");
            wait_filter(&mut child, &cmdline, false, false);
        }
        None => {
            if let Err(e) = fs::write(path, data) {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot write {path}"));
            }
        }
    }
}

/// `FileHandle` with explicit `compression`/`compression_level`:
/// `comp` = None → auto-guess, Some("none") → plain, Some(name) → forced.
pub fn write_with(path: &str, data: &[u8], comp: Option<&str>, level: Option<&str>) {
    let resolved = match comp {
        None => compression_guess_from_filename(path),
        Some("none") => None,
        Some(c) => {
            if !compression_is_supported(c) {
                proc::error(&format!("{c} is not a supported compression"));
            }
            Some(match c {
                "gzip" => "gzip",
                "bzip2" => "bzip2",
                "lzma" => "lzma",
                "xz" => "xz",
                _ => unreachable!(),
            })
        }
    };
    match resolved {
        Some(comp_name) => {
            let prog = match level {
                Some(l) => compression_get_cmdline_compress_level(comp_name, l),
                None => compression_get_cmdline_compress(comp_name),
            };
            let mut cmd = Command::new(&prog[0]);
            cmd.args(&prog[1..]);
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::from(fs::File::create(path).unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot write {path}"));
            })));
            cmd.stderr(Stdio::inherit());
            let mut child = cmd.spawn().unwrap_or_else(|e| {
                dp::set_errno(&e);
                proc::syserr(&format!("unable to execute {}", prog.join(" ")));
            });
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(data);
            drop(stdin);
            let cmdline = prog.join(" ");
            wait_filter(&mut child, &cmdline, false, false);
        }
        None => {
            if let Err(e) = fs::write(path, data) {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot write {path}"));
            }
        }
    }
}

/// Read counterpart of [`write_with`].
pub fn read_with(path: &str, comp: Option<&str>) -> Vec<u8> {
    let resolved = match comp {
        None => compression_guess_from_filename(path),
        Some("none") => None,
        Some(c) => {
            if !compression_is_supported(c) {
                proc::error(&format!("{c} is not a supported compression"));
            }
            Some(match c {
                "gzip" => "gzip",
                "bzip2" => "bzip2",
                "lzma" => "lzma",
                "xz" => "xz",
                _ => unreachable!(),
            })
        }
    };
    match resolved {
        Some(comp_name) => {
            let (mut child, mut out) = decompress_from_file(comp_name, path);
            let cmdline = compression_get_cmdline_decompress(comp_name).join(" ");
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            drop(out);
            wait_filter(&mut child, &cmdline, false, true);
            buf
        }
        None => match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&format!("cannot read {path}"));
            }
        },
    }
}

/// `Dpkg::Compression::FileHandle` streaming reader for tar input —
/// decompressed pipe for compressed files, direct file otherwise.
pub enum Input {
    Pipe {
        child: Option<Child>,
        stdout: Option<ChildStdout>,
        cmdline: String,
    },
    File(Option<fs::File>),
}

impl Input {
    /// Open `path` for reading with auto decompression by extension.
    pub fn open(path: &str) -> Self {
        match compression_guess_from_filename(path) {
            Some(comp_name) => {
                let (child, stdout) = decompress_from_file(comp_name, path);
                Input::Pipe {
                    child: Some(child),
                    stdout: Some(stdout),
                    cmdline: compression_get_cmdline_decompress(comp_name).join(" "),
                }
            }
            None => match fs::File::open(path) {
                Ok(f) => Input::File(Some(f)),
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot read {path}"));
                }
            },
        }
    }
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Input::Pipe { stdout, .. } => stdout.as_mut().unwrap().read(buf),
            Input::File(f) => f.as_mut().unwrap().read(buf),
        }
    }
}

/// Consume the input into a `Stdio` usable as a child's stdin, plus the
/// decompressor child to wait on afterwards (perl's decompressor wait
/// at the end of FileHandle close).
pub fn input_into_stdio(mut input: Input) -> (Option<Child>, String, Stdio) {
    match &mut input {
        Input::Pipe {
            child,
            stdout,
            cmdline,
        } => (
            child.take(),
            cmdline.clone(),
            Stdio::from(stdout.take().expect("input_into_stdio: stdout taken twice")),
        ),
        Input::File(f) => (
            None,
            String::new(),
            Stdio::from(f.take().expect("input_into_stdio: file taken twice")),
        ),
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if let Input::Pipe { child, cmdline, .. } = self {
            // _cleanup: wait_end_process(nocheck => allow_sigpipe) —
            // SIGPIPE death tolerated, other failures → subprocerr.
            let Some(child) = child.as_mut() else { return };
            if let Ok(st) = child.wait() {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    if st.code() == Some(0) {
                        proc::pipe_wait_errno(&WaitStatus::Exited(0));
                    } else if st.signal() != Some(13) {
                        // SIGPIPE death tolerated
                        proc::subprocerr(cmdline);
                    }
                }
                #[cfg(not(unix))]
                {
                    if !st.success() {
                        proc::subprocerr(cmdline);
                    }
                }
            }
        }
    }
}
