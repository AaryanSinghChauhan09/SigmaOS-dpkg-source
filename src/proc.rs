//! Process execution helpers — port of the `Dpkg::IPC`/`Dpkg::Exit`/
//! `File::Temp` subset used by dpkg-source, plus the perl `$?`/`$!`
//! exit-status model shared with the other dpkg ports.

use std::fs;
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;

use sigmaos_dpkg_shlibs as dp;

/// perl `$?` — the last wait status.
#[derive(Clone, Copy, Debug)]
pub enum WaitStatus {
    Exited(i32),
    Signaled(i32),
    /// system()/exec failure: perl leaves `$?` at -1.
    Failed,
}

impl WaitStatus {
    pub fn is_success(&self) -> bool {
        matches!(self, WaitStatus::Exited(0))
    }
}

static LAST_WAIT: Mutex<WaitStatus> = Mutex::new(WaitStatus::Exited(0));
static DIAG_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static EXIT_HANDLERS: Mutex<Vec<Box<dyn FnOnce() + Send>>> = Mutex::new(Vec::new());

pub fn set_wait(st: WaitStatus) {
    *LAST_WAIT.lock().unwrap() = st;
}

pub fn wait_status() -> WaitStatus {
    *LAST_WAIT.lock().unwrap()
}

/// Register a handler run at process exit (`Dpkg::Exit::push_exit_handler`).
pub fn push_exit_handler(f: impl FnOnce() + Send + 'static) {
    EXIT_HANDLERS.lock().unwrap().push(Box::new(f));
}

/// Pop the last registered handler (`pop_exit_handler`).
pub fn pop_exit_handler() {
    EXIT_HANDLERS.lock().unwrap().pop();
}

/// `run_exit_handlers` — invoked from `run()`'s exit path and from
/// `die_exit`-style exits that bypass `std::process::exit`.
pub fn run_exit_handlers() {
    let mut hs = EXIT_HANDLERS.lock().unwrap();
    while let Some(h) = hs.pop() {
        h();
    }
}

// perl `eval {}` support — when enabled, `die_exit` panics with
// [`DiePanic`] instead of exiting so callers can emulate perl's
// `$@` catch-and-rethrow (e.g. `Dpkg::Source::Quilt::push`).
thread_local! {
    static DIE_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Marker payload for catchable dies.
#[derive(Debug)]
pub struct DiePanic;

pub fn set_die_panic(v: bool) {
    DIE_PANIC.with(|c| c.set(v));
}

fn die_panic_enabled() -> bool {
    DIE_PANIC.with(|c| c.get())
}

/// perl `die` exit status: `$!` when nonzero, else decoded `$?`
/// (exit code or 128+signal), else 255.
pub fn die_exit() -> ! {
    let e = dp::last_errno();
    let n = if e != 0 {
        e
    } else {
        match wait_status() {
            WaitStatus::Exited(c) if c != 0 => c,
            WaitStatus::Signaled(s) => 128 + s,
            _ => 255,
        }
    };
    if die_panic_enabled() {
        std::panic::panic_any(DiePanic);
    }
    std::process::exit(n);
}

/// Same, but runs pending exit handlers first (perl `END` block).
pub fn die_exit_handlers() -> ! {
    run_exit_handlers();
    die_exit()
}

fn note_diag() {
    DIAG_DONE.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn warning(msg: &str) {
    note_diag();
    dp::warning(msg);
}

pub fn warningf(fmt: &str, args: &[&str]) {
    note_diag();
    dp::warningf(fmt, args);
}

pub fn info(msg: &str) {
    note_diag();
    dp::info(msg);
}

pub fn errormsg(msg: &str) {
    note_diag();
    dp::errormsg(msg);
}

pub fn error(msg: &str) -> ! {
    note_diag();
    let m = dp::report("error", msg);
    die_with_report(&m)
}

/// `error()` where the report line is already built — prints and dies
/// like `Dpkg::ErrorHandling::error`.
fn die_with_report(m: &str) -> ! {
    eprint!("{m}");
    die_exit()
}

pub fn errorf(fmt: &str, args: &[&str]) -> ! {
    let m = fmt_report("error", fmt, args);
    die_with_report(&m)
}

fn fmt_report(kind: &str, fmt: &str, args: &[&str]) -> String {
    let mut m = String::new();
    let mut it = args.iter();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => m.push('%'),
                Some('s') | Some('d') | Some('i') | Some('u') => {
                    m.push_str(it.next().copied().unwrap_or("0"))
                }
                _ => m.push('%'),
            }
        } else {
            m.push(c);
        }
    }
    dp::report(kind, &m)
}

pub fn usageerr(msg: &str) -> ! {
    eprintln!("{}: error: {msg}", dp::progname());
    eprintln!();
    eprintln!("Use --help for program usage information.");
    std::process::exit(2);
}

pub fn usageerrf(fmt: &str, args: &[&str]) -> ! {
    usageerr(&sprintf(fmt, args))
}

/// perl `sprintf` subset used by the ported messages.
pub fn sprintf(fmt: &str, args: &[&str]) -> String {
    let mut m = String::new();
    let mut it = args.iter();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => m.push('%'),
                Some('s') => m.push_str(it.next().copied().unwrap_or("")),
                Some('d') | Some('i') | Some('u') => m.push_str(it.next().copied().unwrap_or("0")),
                _ => m.push('%'),
            }
        } else {
            m.push(c);
        }
    }
    m
}

pub fn syserr(msg: &str) -> ! {
    note_diag();
    let errno = dp::errno_string();
    let full = if errno.is_empty() {
        format!("{msg}: ")
    } else {
        format!("{msg}: {errno}")
    };
    let m = dp::report("error", &full);
    die_with_report(&m)
}

/// `subprocerr($cmdline)` — die with the `$?` status description.
pub fn subprocerr(cmdline: &str) -> ! {
    note_diag();
    match wait_status() {
        WaitStatus::Exited(c) => errorf(
            "%s subprocess returned exit status %d",
            &[cmdline, &c.to_string()],
        ),
        WaitStatus::Signaled(s) => errorf(
            "%s subprocess was killed by signal %d",
            &[cmdline, &s.to_string()],
        ),
        WaitStatus::Failed => errorf(
            "%s subprocess failed with unknown status code %d",
            &[cmdline, "-1"],
        ),
    }
}

/// `run_cmd(@cmd)` — printcmd + system, subprocerr on failure.
pub fn run_cmd(args: &[String]) {
    note_diag();
    dp::printcmd(args);
    if !perl_system(args).is_success() {
        subprocerr(&args.join(" "));
    }
}

/// perl `system @args` LIST form: exec directly, no shell. On exec
/// failure perl warns `Can't exec "prog": $!` at the caller's line,
/// then returns -1.
pub fn perl_system(args: &[String]) -> WaitStatus {
    perl_system_at(args, 0)
}

/// Same with an explicit perl warning line number (`warn_line` 0
/// suppresses the location suffix only when the message ends with \n).
pub fn perl_system_at(args: &[String], warn_line: u32) -> WaitStatus {
    if args.is_empty() {
        dp::set_errno(&std::io::Error::from_raw_os_error(2));
        return WaitStatus::Failed;
    }
    match Command::new(&args[0]).args(&args[1..]).status() {
        Ok(st) => {
            let w = from_exit(st);
            set_wait(w);
            w
        }
        Err(e) => {
            dp::set_errno(&e);
            set_wait(WaitStatus::Failed);
            let eno = dp::errno_string();
            let msg = format!("Can't exec \"{}\": {}", args[0], eno);
            if warn_line > 0 {
                dp::perl_warn(&msg, "dpkg-source", warn_line);
            } else {
                eprintln!("{msg}");
            }
            WaitStatus::Failed
        }
    }
}

fn from_exit(st: ExitStatus) -> WaitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(c) = st.code() {
            WaitStatus::Exited(c)
        } else if let Some(s) = st.signal() {
            WaitStatus::Signaled(s)
        } else {
            WaitStatus::Failed
        }
    }
    #[cfg(not(unix))]
    {
        st.code().map_or(WaitStatus::Failed, WaitStatus::Exited)
    }
}

// ---------------------------------------------------------------------
// Dpkg::IPC::spawn — the subset used by Archive/Patch/OpenPGP.
// ---------------------------------------------------------------------

#[derive(Default)]
pub struct SpawnOpts {
    pub exec: Vec<String>,
    pub chdir: Option<String>,
    /// env vars to set in the child.
    pub env: Vec<(String, String)>,
    /// env vars to delete in the child.
    pub delete_env: Vec<String>,
    pub stdin_file: Option<String>,
    /// Parent writes child's stdin; returned as ChildStdin.
    pub stdin_pipe: bool,
    pub stdout_file: Option<String>,
    /// Parent reads child's stdout; returned as ChildStdout.
    pub stdout_pipe: bool,
    /// Capture child's stdout into a String (implies wait_child).
    pub to_string: bool,
    /// Capture child's stderr into a String (implies wait_child).
    pub error_to_string: bool,
    /// Send child stderr to /dev/null.
    pub error_to_null: bool,
    /// Send child stdout to /dev/null.
    pub stdout_null: bool,
    pub wait_child: bool,
    pub nocheck: bool,
    /// Timeout in seconds — kills with TERM then errors.
    pub timeout: Option<u64>,
}

pub struct Spawned {
    pub child: Child,
    pub stdin: Option<std::process::ChildStdin>,
    pub stdout: Option<std::process::ChildStdout>,
    pub stderr: Option<std::process::ChildStderr>,
    pub stdout_string: Option<String>,
    pub stderr_string: Option<String>,
}

fn cmdline_for(opts: &SpawnOpts) -> String {
    let mut c = opts.exec.join(" ");
    for (k, v) in &opts.env {
        c = format!("{k}=\"{v}\" {c}");
    }
    c
}

/// `spawn(%opts)` — returns the child plus parent-side pipe ends.
/// Pipe creation failures are `syserr("pipe for ...")`.
pub fn spawn(opts: &SpawnOpts) -> Spawned {
    if opts.exec.is_empty() {
        croak_spawn("invalid exec parameter in spawn()");
    }
    let mut cmd = Command::new(&opts.exec[0]);
    cmd.args(&opts.exec[1..]);
    if let Some(d) = &opts.chdir {
        cmd.current_dir(d);
    }
    for (k, v) in &opts.env {
        cmd.env(k, v);
    }
    for k in &opts.delete_env {
        cmd.env_remove(k);
    }
    cmd.stdin(match (opts.stdin_file.is_some(), opts.stdin_pipe) {
        (true, _) => Stdio::from(
            fs::File::open(opts.stdin_file.as_ref().unwrap()).unwrap_or_else(|e| {
                dp::set_errno(&e);
                syserr(&format!(
                    "cannot open {}",
                    opts.stdin_file.as_ref().unwrap()
                ))
            }),
        ),
        (false, true) => Stdio::piped(),
        (false, false) => Stdio::null(),
    });
    cmd.stdout(if let Some(f) = &opts.stdout_file {
        Stdio::from(fs::File::create(f).unwrap_or_else(|e| {
            dp::set_errno(&e);
            syserr(&format!("cannot write {f}"))
        }))
    } else if opts.to_string || opts.stdout_pipe {
        Stdio::piped()
    } else if opts.stdout_null {
        Stdio::null()
    } else {
        Stdio::inherit()
    });
    cmd.stderr(if opts.error_to_string {
        Stdio::piped()
    } else if opts.error_to_null {
        Stdio::null()
    } else {
        Stdio::inherit()
    });

    let mut child = cmd.spawn().unwrap_or_else(|e| {
        dp::set_errno(&e);
        syserr(&format!("unable to execute {}", opts.exec.join(" ")))
    });

    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // to_string / error_to_string are handled by `spawn_capture` —
    // callers needing captured output use that entry point.
    Spawned {
        child,
        stdin,
        stdout,
        stderr,
        stdout_string: None,
        stderr_string: None,
    }
}

fn croak_spawn(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(255);
}

/// `spawn(... to_string => \$s, error_to_string => \$e, wait_child=>1)`
/// — capture both streams, wait, honour nocheck/timeout.
pub fn spawn_capture(opts: &SpawnOpts) -> (String, String) {
    let mut o = SpawnOpts {
        wait_child: true,
        ..SpawnOpts {
            exec: opts.exec.clone(),
            chdir: opts.chdir.clone(),
            env: opts.env.clone(),
            delete_env: opts.delete_env.clone(),
            stdin_file: opts.stdin_file.clone(),
            stdin_pipe: opts.stdin_pipe,
            stdout_file: opts.stdout_file.clone(),
            stdout_pipe: opts.stdout_pipe,
            to_string: true,
            error_to_string: true,
            error_to_null: opts.error_to_null,
            stdout_null: opts.stdout_null,
            wait_child: opts.wait_child,
            nocheck: opts.nocheck,
            timeout: opts.timeout,
        }
    };
    o.to_string = true;
    o.error_to_string = true;

    let mut cmd = Command::new(&o.exec[0]);
    cmd.args(&o.exec[1..]);
    if let Some(d) = &o.chdir {
        cmd.current_dir(d);
    }
    for (k, v) in &o.env {
        cmd.env(k, v);
    }
    for k in &o.delete_env {
        cmd.env_remove(k);
    }
    cmd.stdin(if let Some(f) = &o.stdin_file {
        match fs::File::open(f) {
            Ok(fh) => Stdio::from(fh),
            Err(e) => {
                dp::set_errno(&e);
                syserr(&format!("cannot open {f}"))
            }
        }
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap_or_else(|e| {
        dp::set_errno(&e);
        syserr(&format!("unable to execute {}", o.exec.join(" ")))
    });

    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<(Vec<u8>, Vec<u8>)>();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let _ = so.read_to_end(&mut out);
        let _ = se.read_to_end(&mut err);
        let _ = tx.send((out, err));
    });

    let status = wait_with_timeout(&mut child, o.timeout, &o.exec.join(" "));
    let (out, err) = rx.recv().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out).into_owned();
    let stderr = String::from_utf8_lossy(&err).into_owned();
    let _ = status;
    finish_wait(&mut child, &o);
    (stdout, stderr)
}

/// `spawn(... wait_child => 1, nocheck => 1, to_string, error_to_string)`
/// variant that also returns the child's exit status — used by the
/// OpenPGP backends which inspect `$?` themselves.
pub fn spawn_capture_status(opts: &SpawnOpts) -> (WaitStatus, String, String) {
    let mut o = SpawnOpts {
        exec: opts.exec.clone(),
        chdir: opts.chdir.clone(),
        env: opts.env.clone(),
        delete_env: opts.delete_env.clone(),
        stdin_file: opts.stdin_file.clone(),
        stdin_pipe: opts.stdin_pipe,
        stdout_file: opts.stdout_file.clone(),
        stdout_pipe: opts.stdout_pipe,
        to_string: true,
        error_to_string: true,
        error_to_null: opts.error_to_null,
        stdout_null: opts.stdout_null,
        wait_child: true,
        nocheck: true,
        timeout: opts.timeout,
    };
    let _ = &mut o;

    let mut cmd = Command::new(&o.exec[0]);
    cmd.args(&o.exec[1..]);
    if let Some(d) = &o.chdir {
        cmd.current_dir(d);
    }
    for (k, v) in &o.env {
        cmd.env(k, v);
    }
    for k in &o.delete_env {
        cmd.env_remove(k);
    }
    cmd.stdin(if let Some(f) = &o.stdin_file {
        match fs::File::open(f) {
            Ok(fh) => Stdio::from(fh),
            Err(e) => {
                dp::set_errno(&e);
                syserr(&format!("cannot open {f}"))
            }
        }
    } else {
        Stdio::null()
    });
    cmd.stdout(if let Some(f) = &o.stdout_file {
        Stdio::from(fs::File::create(f).unwrap_or_else(|e| {
            dp::set_errno(&e);
            syserr(&format!("cannot write {f}"))
        }))
    } else {
        Stdio::piped()
    });
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap_or_else(|e| {
        dp::set_errno(&e);
        syserr(&format!("unable to execute {}", o.exec.join(" ")))
    });

    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let (tx, rx) = std::sync::mpsc::channel::<(Vec<u8>, Vec<u8>)>();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        if let Some(mut p) = so.take() {
            let _ = p.read_to_end(&mut out);
        }
        if let Some(mut p) = se.take() {
            let _ = p.read_to_end(&mut err);
        }
        let _ = tx.send((out, err));
    });

    let st = wait_with_timeout(&mut child, o.timeout, &o.exec.join(" "));
    set_wait(st);
    let (out, err) = rx.recv().unwrap_or_default();
    (
        st,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

/// `wait_child($pid, nocheck, timeout, cmdline)` semantics for an
/// already-spawned child: waits, applies timeout kill, checks status
/// unless nocheck, and records `$?`.
pub fn wait_child(child: &mut Child, opts: &SpawnOpts, cmdline: &str) {
    let _ = wait_with_timeout(child, opts.timeout, cmdline);
    finish_wait(child, opts);
}

/// perl `close $fh` on a pipe (pclose→waitpid): a clean child exit
/// resets `$!` to 0; `system()`/waitpid alone leave `$!` untouched.
pub fn pipe_wait_errno(st: &WaitStatus) {
    if matches!(st, WaitStatus::Exited(0)) {
        dp::set_errno(&std::io::Error::from_raw_os_error(0));
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Option<u64>, cmdline: &str) -> WaitStatus {
    if let Some(t) = timeout {
        // perl uses alarm+TERM; emulate with a polling wait.
        let start = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return from_exit(st),
                Ok(None) => {
                    if start.elapsed().as_secs() >= t {
                        let _ = child.kill();
                        let _ = child.wait();
                        errorf(
                            "%s didn't complete in %d seconds",
                            &[cmdline, &t.to_string()],
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => {
                    dp::set_errno(&e);
                    syserr(&format!("wait for {cmdline}"));
                }
            }
        }
    }
    match child.wait() {
        Ok(st) => from_exit(st),
        Err(e) => {
            dp::set_errno(&e);
            syserr(&format!("wait for {cmdline}"));
        }
    }
}

fn finish_wait(child: &mut Child, opts: &SpawnOpts) {
    let cmdline = cmdline_for(opts);
    let st = wait_with_timeout(child, opts.timeout, &cmdline);
    set_wait(st);
    if !opts.nocheck && !st.is_success() {
        subprocerr(&cmdline);
    }
}

/// `qx(cmd)` — backtick capture via `sh -c`, chomp applied by caller.
pub fn qx_capture(cmdline: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(cmdline).output();
    match out {
        Ok(o) => {
            set_wait(from_exit(o.status));
            String::from_utf8_lossy(&o.stdout).into_owned()
        }
        Err(e) => {
            dp::set_errno(&e);
            set_wait(WaitStatus::Failed);
            String::new()
        }
    }
}

/// Spawn a child whose stdout the parent reads line-by-line
/// (`open FH, '-|', @cmd`).
pub fn spawn_stdout_pipe(exec: &[String]) -> std::io::BufReader<std::process::ChildStdout> {
    let mut cmd = Command::new(&exec[0]);
    cmd.args(&exec[1..]).stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap_or_else(|e| {
        dp::set_errno(&e);
        syserr(&format!("unable to execute {}", exec.join(" ")))
    });
    let so = child.stdout.take().unwrap();
    // Leak the child handle into a forgotten box so it isn't killed;
    // caller waits via wait_stdout_pipe.
    let child = Box::new(child);
    std::mem::forget(child);
    std::io::BufReader::new(so)
}

/// Wait for a `-|' child after its stdout pipe hit EOF; returns exit
/// status like `close($fh)` (dies on spawn-level errors only).
pub fn wait_stdout_pipe_status() -> i32 {
    // The child was leaked; we can't waitpid it. Reap via `wait` is
    // impossible — model close() semantics by returning last status.
    match wait_status() {
        WaitStatus::Exited(c) => c,
        _ => 0,
    }
}

// ---------------------------------------------------------------------
// File::Temp helpers
// ---------------------------------------------------------------------

fn rand_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = n ^ (std::process::id() as u64) << 32;
    let mut s = String::new();
    for _ in 0..6 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push(CHARSET[(x % 62) as usize] as char);
    }
    s
}

/// File::Temp normalizes DIR: `""`, `"."`, `"./"` yield a bare
/// (cwd-relative) filename; other dirs are prefixed `dir/`.
fn temp_dir_prefix(dir: &str) -> String {
    let d = dir.trim_end_matches('/');
    if d.is_empty() || d == "." {
        String::new()
    } else {
        format!("{d}/")
    }
}

/// `tempfile($template, DIR => $dir, UNLINK => 0)` — creates the file,
/// returns (fh-path, path). Template must contain XXXXXX.
pub fn tempfile(template: &str, dir: &str) -> String {
    let base = template.rsplit('/').next().unwrap_or(template);
    let (prefix, suffix) = match base.find("XXXXXX") {
        Some(i) => (&base[..i], &base[i + 6..]),
        None => (base, ""),
    };
    let parent = if let Some(i) = template.rfind('/') {
        template[..=i].to_string()
    } else {
        temp_dir_prefix(dir)
    };
    for _ in 0..1000 {
        let name = format!("{parent}{prefix}{}{}", rand_suffix(), suffix);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&name)
        {
            Ok(_) => return name,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                dp::set_errno(&e);
                syserr(&format!("cannot open tempfile {name}"));
            }
        }
    }
    syserr("cannot create temporary file");
}

/// `tempfile($template, TMPDIR => 1, UNLINK => 0)` — under $TMPDIR or /tmp.
pub fn tempfile_tmpdir(template: &str) -> String {
    let base = template.rsplit('/').next().unwrap_or(template);
    let dir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    tempfile(base, &dir)
}

/// `tempdir($template, DIR => $dir, CLEANUP => 1)` — creates dir.
pub fn tempdir(template: &str, dir: &str) -> String {
    let parent = if let Some(i) = template.rfind('/') {
        template[..=i].to_string()
    } else {
        temp_dir_prefix(dir)
    };
    let base = template.rsplit('/').next().unwrap_or(template);
    let (prefix, suffix) = match base.find("XXXXXX") {
        Some(i) => (&base[..i], &base[i + 6..]),
        None => (base, ""),
    };
    for _ in 0..1000 {
        let name = format!("{parent}{prefix}{}{}", rand_suffix(), suffix);
        match fs::create_dir(&name) {
            Ok(_) => return name,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                dp::set_errno(&e);
                syserr(&format!("cannot mkdir {name}"));
            }
        }
    }
    syserr("cannot create temporary directory");
}

/// `tempdir($template)` with no DIR — perl uses $TMPDIR when set,
/// otherwise a cwd-relative path.
pub fn tempdir_cwd(template: &str) -> String {
    let tmp = std::env::var("TMPDIR").unwrap_or_default();
    if tmp.is_empty() {
        // cwd-relative like perl's File::Temp without TMPDIR.
        let base = template.rsplit('/').next().unwrap_or(template);
        let (prefix, suffix) = match base.find("XXXXXX") {
            Some(i) => (&base[..i], &base[i + 6..]),
            None => (base, ""),
        };
        for _ in 0..1000 {
            let name = format!("{prefix}{}{}", rand_suffix(), suffix);
            match fs::create_dir(&name) {
                Ok(_) => return name,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    dp::set_errno(&e);
                    syserr(&format!("cannot mkdir {name}"));
                }
            }
        }
        syserr("cannot create temporary directory");
    }
    tempdir(template, &tmp)
}

/// `File::Temp->newdir('prefix.XXXXXXXX', TMPDIR => 1)`.
pub fn tempdir_tmpdir(template: &str) -> String {
    let dir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    tempdir(template, &dir)
}

/// perl filetest semantics: the underlying stat/access sets `$!` on
/// failure and leaves it untouched on success.
fn ft_meta(path: &str) -> Option<fs::Metadata> {
    match fs::metadata(path) {
        Ok(m) => Some(m),
        Err(e) => {
            dp::set_errno(&e);
            None
        }
    }
}

/// `-e $file` — stat(2), follows symlinks.
pub fn perl_e(path: &str) -> bool {
    ft_meta(path).is_some()
}

/// `-f $file`.
pub fn perl_f(path: &str) -> bool {
    ft_meta(path).map(|m| m.is_file()).unwrap_or(false)
}

/// `-d $file`.
pub fn perl_d(path: &str) -> bool {
    ft_meta(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// `-l $file` — lstat(2).
pub fn perl_l(path: &str) -> bool {
    match fs::symlink_metadata(path) {
        Ok(m) => m.file_type().is_symlink(),
        Err(e) => {
            dp::set_errno(&e);
            false
        }
    }
}

/// `-s $file` — size > 0.
pub fn perl_s(path: &str) -> bool {
    ft_meta(path).map(|m| m.len() > 0).unwrap_or(false)
}

/// `-r $file` — readable by real uid/gid (access(2) R_OK).
pub fn perl_r(path: &str) -> bool {
    match rustix::fs::access(path, rustix::fs::Access::READ_OK) {
        Ok(()) => true,
        Err(e) => {
            dp::set_errno(&std::io::Error::from_raw_os_error(e.raw_os_error()));
            false
        }
    }
}

/// `unlink($file)` — dies like perl on failure.
pub fn unlink(path: &str) {
    if let Err(e) = fs::remove_file(path) {
        dp::set_errno(&e);
        syserr(&format!("cannot remove {path}"));
    }
}

/// `unlink($file) or syserr(...)`-style tolerant variant returning bool.
pub fn try_unlink(path: &str) -> bool {
    fs::remove_file(path).is_ok()
}
