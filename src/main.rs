// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! `dpkg-source` — faithful port of the dpkg 1.22.6 perl script.
//!
//! Commands: -x/--extract, -b/--build, --print-format,
//! --before-build, --after-build, --commit. Option handling mirrors
//! the reference script's regex chain exactly.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use sigmaos_dpkg_checkbuilddeps as cbd;
use sigmaos_dpkg_genchanges as gc;
use sigmaos_dpkg_shlibs as dp;
use sigmaos_dpkg_source::compression;
use sigmaos_dpkg_source::conf::Conf;
use sigmaos_dpkg_source::control::{
    self, field_get_dep_type, field_list_src_dep, field_transfer_single, ControlInfo, ControlTests,
};
use sigmaos_dpkg_source::format::Format;
use sigmaos_dpkg_source::package::{
    self, get_default_diff_ignore_regex, get_default_tar_ignore_pattern,
    set_default_diff_ignore_regex, set_source_name, CmdlineOpt, Package, PackageOptions,
};
use sigmaos_dpkg_source::pathutil;
use sigmaos_dpkg_source::proc;
use sigmaos_dpkg_source::substvars::Substvars;
use sigmaos_dpkg_source::vendor;

const PROGVERSION: &str = "1.22.6";

fn progname() -> String {
    let arg0 = std::env::args()
        .next()
        .unwrap_or_else(|| "dpkg-source".to_string());
    // perl: $0 =~ m{(?:.*/)?([^/]*)}
    arg0.rsplit('/').next().unwrap_or(&arg0).to_string()
}

/// perl truthiness for a field value (undef/""/"0" are false).
fn ptruthy(v: Option<&str>) -> bool {
    match v {
        Some(s) => !s.is_empty() && s != "0",
        None => false,
    }
}

fn or_default<'a>(v: Option<&'a str>, default: &'a str) -> &'a str {
    if ptruthy(v) {
        v.unwrap()
    } else {
        default
    }
}

/// perl `split /\s+/, $s` — keeps a leading empty field, drops trailing
/// empties (perl split default).
fn perl_split_ws(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = s
        .split(|c: char| c.is_whitespace())
        .map(|x| x.to_string())
        .collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    parts
}

// ---------------------------------------------------------------------
// usage / version / print_option / get_format_help
// ---------------------------------------------------------------------

fn print_option(opt: &CmdlineOpt) -> String {
    let help = opt.help;
    if opt.name.len() > 25 {
        format!("  {:<25}\n{}{}.\n", opt.name, " ".repeat(27), help)
    } else {
        format!("  {:<25}{}.\n", opt.name, help)
    }
}

fn get_format_help(build_format: Option<&str>) -> String {
    let bf = build_format.unwrap_or("1.0");
    // Dpkg::Source::Package->new(format => $build_format)
    let pkg = Package::from_format(bf, PackageOptions::default());
    let cmdline = pkg.describe_cmdline_options();
    if cmdline.is_empty() {
        return String::new();
    }
    let mut help_build = String::new();
    let mut help_extract = String::new();
    for opt in &cmdline {
        if opt.when == "build" {
            help_build.push_str(&print_option(opt));
        }
        if opt.when == "extract" {
            help_extract.push_str(&print_option(opt));
        }
    }
    let mut help = String::new();
    if !help_build.is_empty() {
        help.push('\n');
        help.push_str(&format!("Build format {bf} options:\n"));
        if help_build.is_empty() {
            help.push_str("<none>");
        } else {
            help.push_str(&help_build);
        }
    }
    if !help_extract.is_empty() {
        help.push('\n');
        help.push_str(&format!("Extract format {bf} options:\n"));
        if help_extract.is_empty() {
            help.push_str("<none>");
        } else {
            help.push_str(&help_extract);
        }
    }
    help
}

fn version() -> ! {
    let pname = progname();
    println!("Debian {pname} version {PROGVERSION}.");
    println!(
        "\nThis is free software; see the GNU General Public License version 2 or\n\
         later for copying conditions. There is NO warranty."
    );
    std::process::exit(0);
}

fn usage(build_format: Option<&str>) -> ! {
    // perl evaluates get_format_help() while concatenating the single
    // printf argument — a bad --format dies before anything is printed.
    let format_help = get_format_help(build_format);
    let pname = progname();
    let diff_re = get_default_diff_ignore_regex();
    let tar_ignores: Vec<String> = get_default_tar_ignore_pattern()
        .iter()
        .map(|p| format!("-I{p}"))
        .collect();
    let text = format!(
        "Usage: {pname} [<option>…] <command>\n\
         \n\
         Commands:\n\
         \x20 -x, --extract <filename>.dsc [<output-dir>]\n\
         \x20                          extract source package.\n\
         \x20 -b, --build <dir>        build source package.\n\
         \x20     --print-format <dir> print the format to be used for the source package.\n\
         \x20     --before-build <dir> run the corresponding source package format hook.\n\
         \x20     --after-build <dir>  run the corresponding source package format hook.\n\
         \x20     --commit [<dir> [<patch-name>]]\n\
         \x20                          store upstream changes in a new patch.\n\
         \n\
         Build options:\n\
         \x20 -c<control-file>         get control info from this file.\n\
         \x20 -l<changelog-file>       get per-version info from this file.\n\
         \x20 -F<changelog-format>     force changelog format.\n\
         \x20 --format=<source-format> set the format to be used for the source package.\n\
         \x20 -V<name>=<value>         set a substitution variable.\n\
         \x20 -T<substvars-file>       read variables here.\n\
         \x20 -D<field>=<value>        override or add a .dsc field and value.\n\
         \x20 -U<field>                remove a field.\n\
         \x20 -i, --diff-ignore[=<regex>]\n\
         \x20                          filter out files to ignore diffs of\n\
         \x20                            (defaults to: '{diff_re}').\n\
         \x20 -I, --tar-ignore[=<pattern>]\n\
         \x20                          filter out files when building tarballs\n\
         \x20                            (defaults to: {}).\n\
         \x20 -Z, --compression=<compression>\n\
         \x20                          select compression to use (defaults to '{}',\n\
         \x20                            supported are: {}).\n\
         \x20 -z, --compression-level=<level>\n\
         \x20                          compression level to use (defaults to '{}',\n\
         \x20                            supported are: '1'-'9', 'best', 'fast')\n\
         \n\
         Extract options:\n\
         \x20 --no-copy                don't copy .orig tarballs\n\
         \x20 --no-check               don't check signature and checksums before unpacking\n\
         \x20 --no-overwrite-dir       do not overwrite directory on extraction\n\
         \x20 --require-valid-signature abort if the package doesn't have a valid signature\n\
         \x20 --require-strong-checksums\n\
         \x20                          abort if the package contains no strong checksums\n\
         \x20 --ignore-bad-version     allow bad source package versions.\n",
        tar_ignores.join(" "),
        compression::compression_get_default(),
        compression::compression_get_list().join(" "),
        compression::compression_get_default_level(),
    );
    print!("{text}");
    print!("{format_help}");
    print!(
        "\nGeneral options:\n\
         \x20     --threads-max=<threads>\n\
         \x20                          use at most <threads> with compressor.\n\
         \x20 -q                       quiet mode.\n\
         \x20 -?, --help               show this help message.\n\
         \x20     --version            show the version.\n\
         \nSource format specific build and extract options are available;\n\
         use --format with --help to see them.\n"
    );
    std::process::exit(0);
}

// ---------------------------------------------------------------------
// set_testsuite_fields / set_testsuite_triggers_field
// ---------------------------------------------------------------------

fn set_testsuite_triggers_field(
    tests: &ControlTests,
    fields: &mut control::Control,
    binarypackages: &[String],
    prog: &str,
) {
    // Never overwrite a manually defined field.
    if fields.get("Testsuite-Triggers").is_some() {
        return;
    }
    let mut testdeps: HashSet<String> = HashSet::new();
    for test in &tests.items {
        let t = &test.ctrl;
        if t.get("Tests").is_none() && t.get("Test-Command").is_none() {
            proc::error("test control debian/tests/control is missing Tests or Test-Command field");
        }
        let Some(depends) = t.get("Depends") else {
            continue;
        };
        let o = cbd::DepsOpts {
            union: false,
            r#virtual: false,
            build_dep: false,
            host_arch: None,
            build_arch: None,
            reduce_arch: false,
            reduce_profiles: false,
            build_profiles: &[],
            use_arch: false,
            use_profiles: true,
            tests_dep: true,
        };
        let mut err = std::io::stderr();
        let dep = match cbd::deps_parse(depends, &o, prog, &mut err) {
            Ok(Some(d)) => d,
            Ok(None) => proc::error("cannot parse Depends field"),
            Err(_) => proc::die_exit(),
        };
        cbd::deps_iterate(&dep, &mut |s| {
            if let Some(p) = &s.package {
                testdeps.insert(p.clone());
            }
            true
        });
    }
    // Remove our own binaries and its meta-depends variant.
    for p in binarypackages
        .iter()
        .chain(std::iter::once(&"@".to_string()))
    {
        testdeps.remove(p);
    }
    let mut v: Vec<String> = testdeps.into_iter().collect();
    v.sort();
    fields.set("Testsuite-Triggers", &v.join(", "));
}

fn set_testsuite_fields(
    fields: &mut control::Control,
    binarypackages: &[String],
    dir: &str,
    prog: &str,
) {
    let testsuite_field = fields.get("Testsuite").unwrap_or("").to_string();
    // perl: split /\s*,\s*/, $testsuite_field — interior empty fields
    // are kept (they hash to ''), trailing empties dropped.
    let re = regex::Regex::new(r"\s*,\s*").unwrap();
    let mut parts: Vec<String> = re.split(&testsuite_field).map(|s| s.to_string()).collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut testsuite: HashSet<String> = parts.into_iter().collect();
    let tests_control = format!("{dir}/debian/tests/control");
    if proc::perl_e(&tests_control) {
        if !proc::perl_f(&tests_control) {
            proc::error("test control debian/tests/control is not a regular file");
        }
        testsuite.insert("autopkgtest".to_string());
        let mut tests = ControlTests::new();
        tests.load(&tests_control);
        set_testsuite_triggers_field(&tests, fields, binarypackages, prog);
    } else if testsuite.contains("autopkgtest") {
        proc::warning("Testsuite field contains value autopkgtest, but no tests control file debian/tests/control");
        testsuite.remove("autopkgtest");
    }
    let mut v: Vec<String> = testsuite.into_iter().collect();
    v.sort();
    fields.set("Testsuite", &v.join(", "));
}

// ---------------------------------------------------------------------
// main
// ---------------------------------------------------------------------

fn main() {
    // perl dies silently on SIGPIPE (exit 141); Rust ignores SIGPIPE and
    // panics on EPIPE writes — translate that panic into the same
    // observable behaviour.
    std::panic::set_hook(Box::new(|info| {
        // perl `eval { die }` — DiePanic is caught internally and must
        // not print panic noise.
        if info.payload().is::<sigmaos_dpkg_source::proc::DiePanic>() {
            return;
        }
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        if msg.contains("failed printing to std") {
            std::process::exit(141);
        }
        if let Some(loc) = info.location() {
            eprintln!("thread 'main' panicked at {}", loc);
        }
        eprintln!("{msg}");
    }));
    let pname = progname();
    dp::set_progname(&pname);
    // perl exit handlers (END block) — proc::run_exit_handlers at exit.
    let code = real_main();
    proc::run_exit_handlers();
    std::process::exit(code);
}

fn real_main() -> i32 {
    let prog = progname();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut argv: Vec<String> = args;

    let mut controlfile: Option<String> = None;
    let mut changelogformat: Option<String> = None;
    let mut build_format: Option<String> = None;

    // %options — perl defaults.
    let mut options = PackageOptions {
        copy_orig_tarballs: true,
        no_overwrite_dir: true,
        ..PackageOptions::default()
    };
    let mut remove: HashMap<String, bool> = HashMap::new();
    let mut override_: HashMap<String, String> = HashMap::new();
    let mut substvars = Substvars::new(None);
    let mut tar_ignore_default_pattern_done = false;
    let mut script_diff_ignore_regex = get_default_diff_ignore_regex();

    let mut opmode: Option<String> = None;
    let mut opt_args: Vec<String> = Vec::new();
    let mut cmdline_options: Vec<String> = Vec::new();

    // perl `setopmode`: a second command option is a usage error.
    macro_rules! setopmode {
        ($new:expr) => {{
            if let Some(prev) = &opmode {
                let new = $new.to_string();
                proc::usageerrf(
                    "two commands specified: --%s and --%s",
                    &[prev.as_str(), new.as_str()],
                );
            }
            opmode = Some($new.to_string());
        }};
    }

    // Phase 1: command scan — while first arg starts with '-'.
    while !argv.is_empty() && argv[0].starts_with('-') {
        let arg = argv.remove(0);
        match arg.as_str() {
            "-b" | "--build" => setopmode!("build"),
            "-x" | "--extract" => setopmode!("extract"),
            "--before-build" => setopmode!("before-build"),
            "--after-build" => setopmode!("after-build"),
            "--commit" => setopmode!("commit"),
            "--print-format" => {
                setopmode!("print-format");
                // report_options(info_fh => \*STDERR)
                dp::set_info_stderr(true);
            }
            _ => opt_args.push(arg),
        }
    }

    // Phase 2: directory handling + debian/source/{local-}options.
    let mut dir = String::new();
    if let Some(om) = &opmode {
        if matches!(
            om.as_str(),
            "build" | "print-format" | "before-build" | "after-build" | "commit"
        ) {
            if argv.is_empty() {
                if om != "commit" {
                    proc::usageerrf("--%s needs a directory", &[om]);
                }
                dir = ".".to_string();
            } else {
                dir = pathutil::catdir(&[argv.remove(0).as_str()]);
            }
            // stat($dir) or syserr
            if let Err(e) = std::fs::metadata(&dir) {
                dp::set_errno(&e);
                proc::syserr(&proc::sprintf("cannot stat directory %s", &[&dir]));
            }
            if !proc::perl_d(&dir) {
                proc::error(&proc::sprintf(
                    "directory argument %s is not a directory",
                    &[&dir],
                ));
            }
            if dir == "." {
                // . is never correct, adjust automatically
                dir = pathutil::basename(
                    &std::env::current_dir()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| ".".into()),
                );
                if let Err(e) = std::env::set_current_dir("..") {
                    dp::set_errno(&e);
                    proc::syserr("unable to chdir to '..'");
                }
            }
            // --format/--unapply-patches/--abort-on-upstream-changes are
            // forbidden in options files.
            let forbidden: &[(&str, &str)] = &[
                (
                    "options",
                    r"^--(?:format=|unapply-patches$|abort-on-upstream-changes$)",
                ),
                ("local-options", r"^--format="),
            ];
            for (filename, re_src) in forbidden {
                let re = regex::Regex::new(re_src).unwrap();
                let optfile = pathutil::catfile(&[&dir, "debian", "source", filename]);
                if !proc::perl_f(&optfile) {
                    continue;
                }
                let mut conf = Conf::new();
                conf.load(&optfile);
                conf.filter(|o| re.is_match(o), |_| true);
                if !conf.get_options().is_empty() {
                    proc::info(&proc::sprintf(
                        "using options from %s: %s",
                        &[&optfile, &conf.get_options().join(" ")],
                    ));
                    // unshift @options, @$conf — prepend preserving order
                    let mut new_opts = conf.get_options().to_vec();
                    new_opts.append(&mut opt_args);
                    opt_args = new_opts;
                }
            }
        }
    }

    // Phase 3: option regex chain — mirrors the perl `while (@options)`
    // elsif cascade exactly (order and anchoring matter).
    let re_format = regex::Regex::new(r"^--format=(.*)$").unwrap();
    let re_comp = regex::Regex::new(r"^-(?:Z|-compression=)(.*)$").unwrap();
    let re_comp_lvl = regex::Regex::new(r"^-(?:z|-compression-level=)(.*)$").unwrap();
    let re_threads = regex::Regex::new(r"^--threads-max=(.*)$").unwrap();
    let re_ctrl = regex::Regex::new(r"^-c(.*)$").unwrap();
    let re_chlog = regex::Regex::new(r"^-l(.*)$").unwrap();
    let re_chlogfmt = regex::Regex::new(r"^-F([0-9a-z]+)$").unwrap();
    let re_d = regex::Regex::new(r"(?s)^-D([^=:]+)[=:](.*)$").unwrap();
    let re_u = regex::Regex::new(r"^-U([^\=:]+)$").unwrap();
    let re_diff_ignore = regex::Regex::new(r"^-(?:i|-diff-ignore=)(.*)$").unwrap();
    let re_extend = regex::Regex::new(r"^--extend-diff-ignore=(.+)$").unwrap();
    let re_tar_ignore = regex::Regex::new(r"^-(?:I|-tar-ignore=)(.+)$").unwrap();
    let re_tar_ignore_bare = regex::Regex::new(r"^-(?:I|-tar-ignore)$").unwrap();
    let re_v = regex::Regex::new(r"(?s)^-V(\w[-:0-9A-Za-z]*)[=:](.*)$").unwrap();
    let re_t = regex::Regex::new(r"^-T(.*)$").unwrap();

    let mut i = 0;
    while i < opt_args.len() {
        let arg = opt_args[i].clone();
        i += 1;
        if let Some(c) = re_format.captures(&arg) {
            if build_format.is_none() {
                build_format = Some(c[1].to_string());
            }
        } else if let Some(c) = re_comp.captures(&arg) {
            let compression = c[1].to_string();
            if !compression::compression_is_supported(&compression) {
                proc::usageerrf("%s is not a supported compression", &[&compression]);
            }
            compression::compression_set_default(&compression);
            options.compression = Some(compression);
        } else if let Some(c) = re_comp_lvl.captures(&arg) {
            let comp_level = c[1].to_string();
            if !compression::compression_is_valid_level(&comp_level) {
                proc::usageerrf("%s is not a compression level", &[&comp_level]);
            }
            compression::compression_set_default_level(Some(&comp_level));
            options.comp_level = Some(comp_level);
        } else if let Some(c) = re_threads.captures(&arg) {
            let threads: i64 = c[1].parse().unwrap_or(0);
            compression::compression_set_threads(threads);
        } else if let Some(c) = re_ctrl.captures(&arg) {
            controlfile = Some(c[1].to_string());
        } else if let Some(c) = re_chlog.captures(&arg) {
            options.changelog_file = Some(c[1].to_string());
        } else if let Some(c) = re_chlogfmt.captures(&arg) {
            changelogformat = Some(c[1].to_string());
        } else if let Some(c) = re_d.captures(&arg) {
            override_.insert(c[1].to_string(), c[2].to_string());
        } else if let Some(c) = re_u.captures(&arg) {
            remove.insert(c[1].to_string(), true);
        } else if arg == "--diff-ignore" {
            options.diff_ignore_regex = script_diff_ignore_regex.clone();
        } else if let Some(c) = re_diff_ignore.captures(&arg) {
            let v = &c[1];
            options.diff_ignore_regex = if v.is_empty() {
                script_diff_ignore_regex.clone()
            } else {
                v.to_string()
            };
        } else if let Some(c) = re_extend.captures(&arg) {
            let v = &c[1];
            script_diff_ignore_regex = format!("{script_diff_ignore_regex}|{v}");
            if !options.diff_ignore_regex.is_empty() {
                options.diff_ignore_regex = format!("{}|{v}", options.diff_ignore_regex);
            }
            set_default_diff_ignore_regex(&script_diff_ignore_regex);
        } else if let Some(c) = re_tar_ignore.captures(&arg) {
            options.tar_ignore.push(c[1].to_string());
        } else if re_tar_ignore_bare.is_match(&arg) {
            if !tar_ignore_default_pattern_done {
                options.tar_ignore.extend(get_default_tar_ignore_pattern());
                tar_ignore_default_pattern_done = true;
            }
        } else if arg == "--no-copy" {
            options.copy_orig_tarballs = false;
        } else if arg == "--no-check" {
            options.no_check = true;
        } else if arg == "--no-overwrite-dir" {
            options.no_overwrite_dir = true;
        } else if arg == "--require-valid-signature" {
            options.require_valid_signature = true;
        } else if arg == "--require-strong-checksums" {
            options.require_strong_checksums = true;
        } else if let Some(c) = re_v.captures(&arg) {
            substvars.set(&c[1], &c[2], 0);
        } else if let Some(c) = re_t.captures(&arg) {
            let f = &c[1];
            if proc::perl_e(f) {
                substvars.load(f);
            }
        } else if arg == "-?" || arg == "--help" {
            usage(build_format.as_deref());
        } else if arg == "--version" {
            version();
        } else if arg == "-E" || arg == "-W" {
            proc::warning("-E and -W are deprecated, they are without effect");
        } else if arg == "-q" {
            dp::set_quiet_warnings(true);
            options.quiet = true;
        } else if arg == "--" {
            // perl `last` — remaining @options are discarded.
            break;
        } else {
            cmdline_options.push(arg);
        }
    }

    let Some(opmode) = opmode else {
        proc::usageerr("need an action option");
    };

    // Perl `@ARGV` after option processing: operands.
    // Our model consumed option args from opt_args; operands are argv.

    if matches!(
        opmode.as_str(),
        "build" | "print-format" | "before-build" | "after-build" | "commit"
    ) {
        options.argv = argv.clone();
        if options.changelog_file.is_none() {
            options.changelog_file = Some(format!("{dir}/debian/changelog"));
        }
        let controlfile = controlfile
            .clone()
            .unwrap_or_else(|| format!("{dir}/debian/control"));

        // changelog_parse(file => ..., changelogformat => ...)
        let cl_fields = gc::changelog_parse_fields(
            options.changelog_file.as_deref().unwrap(),
            changelogformat.as_deref(),
            15,
        );
        let mut changelog = control::Control::new(control::CTRL_CHANGELOG);
        for (k, v) in &cl_fields.items {
            changelog.set(k, v);
        }

        let control = ControlInfo::new(Some(&controlfile));

        // $ENV{SOURCE_DATE_EPOCH} ||= $changelog->{timestamp} || time
        let sde = std::env::var("SOURCE_DATE_EPOCH").unwrap_or_default();
        if sde.is_empty() {
            let ts = changelog
                .get("timestamp")
                .filter(|t| !t.is_empty() && *t != "0")
                .map(|t| t.to_string())
                .unwrap_or_else(|| {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs().to_string())
                        .unwrap_or_else(|_| "0".into())
                });
            // SAFETY-free env set.
            std::env::set_var("SOURCE_DATE_EPOCH", ts);
        }

        // Select the format to use.
        if build_format.is_none() {
            let format_file = format!("{dir}/debian/source/format");
            if proc::perl_e(&format_file) {
                let f = Format::from_file(&format_file);
                build_format = Some(f.get());
            } else {
                if opmode == "build" {
                    proc::warning(
                        "no source format specified in debian/source/format, see dpkg-source(1)",
                    );
                }
                build_format = Some("1.0".to_string());
            }
        }
        let build_format = build_format.unwrap();

        // perl's eval counter is one higher on this path: the changelog
        // parse above ran one more eval than the extract path.
        options.perl_eval_num = 19;
        let mut srcpkg = Package::from_format(&build_format, options);
        srcpkg.parse_cmdline_options(&cmdline_options);

        let mut sourcearch: Vec<String> = Vec::new();
        let mut archadded: HashSet<String> = HashSet::new();
        let mut binarypackages: Vec<String> = Vec::new();
        let mut pkglist: Vec<String> = Vec::new();

        // Scan control info of source package.
        let Some(src_fields) = control.get_source() else {
            proc::error(&proc::sprintf(
                "%s doesn't contain any information about the source package",
                &[&controlfile],
            ));
        };
        // Clone to satisfy borrowck (src_fields borrows control).
        let src_fields = src_fields.clone();
        let src_sect = or_default(src_fields.get("Section"), "unknown").to_string();
        let src_prio = or_default(src_fields.get("Priority"), "unknown").to_string();
        let src_dep_fields = field_list_src_dep();
        for f in src_fields.keys() {
            let v = src_fields.get(&f).unwrap_or("").to_string();
            if f == "Source" {
                set_source_name(&v);
                srcpkg.fields.set("Source", &v);
            } else if f == "Uploaders" {
                // Merge in a single-line.
                let merged = v
                    .split(['\r', '\n'])
                    .map(|s| s.trim())
                    .collect::<Vec<_>>()
                    .join(" ");
                srcpkg.fields.set("Uploaders", &merged);
            } else if src_dep_fields.iter().any(|d| d == &f) {
                let dep_type = field_get_dep_type(&f);
                let union = dep_type.as_deref() == Some("union");
                let o = cbd::DepsOpts {
                    union,
                    r#virtual: false,
                    build_dep: true,
                    host_arch: None,
                    build_arch: None,
                    reduce_arch: false,
                    reduce_profiles: false,
                    build_profiles: &[],
                    use_arch: true,
                    use_profiles: true,
                    tests_dep: false,
                };
                let mut err = std::io::stderr();
                let dep = match cbd::deps_parse(&v, &o, &prog, &mut err) {
                    Ok(Some(d)) => d,
                    _ => proc::error(&proc::sprintf("cannot parse %s field", &[&f])),
                };
                let facts = cbd::Facts::default();
                let mut dep = dep;
                if dep.simplify_deps(&facts, &prog, &mut err).is_err() {
                    proc::die_exit();
                }
                if union {
                    dep.sort();
                }
                srcpkg.fields.set(&f, &dep.output());
            } else {
                field_transfer_single(&src_fields, &mut srcpkg.fields, &f);
            }
        }

        // Scan control info of binary packages.
        let packages = control.get_packages().to_vec();
        let prof_or_re = regex::Regex::new(r">\s+<").unwrap();
        let prof_ws_re = regex::Regex::new(r"\s+").unwrap();
        for pkg in &packages {
            let p = pkg.get("Package").unwrap_or("").to_string();
            let sect = or_default(pkg.get("Section"), &src_sect).to_string();
            let prio = or_default(pkg.get("Priority"), &src_prio).to_string();
            let custom_ptype = pkg.get_custom_field("Package-Type");
            let ptype = pkg
                .get("Package-Type")
                .or(custom_ptype.as_deref())
                .unwrap_or("deb")
                .to_string();
            let arch = pkg.get("Architecture");
            let profile = pkg.get("Build-Profiles");

            let mut pkg_summary = format!("{p} {ptype} {sect} {prio}");
            if let Some(a) = arch {
                let arches: Vec<&str> = a.split_whitespace().collect();
                pkg_summary.push_str(&format!(" arch={}", arches.join(",")));
            }
            if let Some(prof) = profile {
                // Instead of splitting twice and then joining twice,
                // we just do simple string replacements:
                // Remove the enclosing <>
                let mut prof = prof.trim().to_string();
                if prof.starts_with('<') && prof.ends_with('>') && prof.len() >= 2 {
                    prof = prof[1..prof.len() - 1].to_string();
                }
                // Join lists with a plus (OR)
                let prof = prof.replace("> <", "+").replace("><", "+");
                // The perl regexes: s/>\s+</+/g then s/\s+/,/g
                let prof = prof_ws_re
                    .replace_all(&prof_or_re.replace_all(&prof, "+"), ",")
                    .to_string();
                pkg_summary.push_str(&format!(" profile={prof}"));
            }
            if pkg.get("Protected") == Some("yes") {
                pkg_summary.push_str(" protected=yes");
            }
            if pkg.get("Essential") == Some("yes") {
                pkg_summary.push_str(" essential=yes");
            }

            pkglist.push(pkg_summary);
            binarypackages.push(p.clone());
            for f in pkg.keys() {
                let Some(v) = pkg.get(&f) else { continue };
                if f == "Architecture" {
                    if dp_arch_eq(v, "any") || dp_arch_eq(v, "all") {
                        if archadded.insert(v.to_string()) {
                            sourcearch.push(v.to_string());
                        }
                    } else {
                        for a in perl_split_ws(v) {
                            if dp_arch_is_illegal(&a) {
                                proc::error(&proc::sprintf(
                                    "'%s' is not a legal architecture string in package '%s'",
                                    &[&a, &p],
                                ));
                            }
                            if a == "any" || a == "all" {
                                proc::error(&proc::sprintf(
                                    "architecture %s only allowed on its own (list for package %s is '%s')",
                                    &[&a, &p, &a],
                                ));
                            }
                            if archadded.insert(a.clone()) {
                                sourcearch.push(a);
                            }
                        }
                    }
                } else if f == "Homepage" || f == "Description" {
                    // Do not overwrite the same field from the source entry
                } else {
                    field_transfer_single(pkg, &mut srcpkg.fields, &f);
                }
            }
        }
        if pkglist.is_empty() {
            proc::error(&proc::sprintf(
                "%s doesn't list any binary package",
                &[&controlfile],
            ));
        }
        if sourcearch.iter().any(|a| a == "any") {
            // If we encounter one 'any' then the other arches become
            // insignificant except for 'all' that must also be kept
            if sourcearch.iter().any(|a| a == "all") {
                sourcearch = vec!["any".to_string(), "all".to_string()];
            } else {
                sourcearch = vec!["any".to_string()];
            }
        } else {
            // Minimize arch list, by removing arches already covered
            // by wildcards
            let arch_wildcards: Vec<String> = sourcearch
                .iter()
                .filter(|a| debarch_is_wildcard(a))
                .cloned()
                .collect();
            let mut mini_sourcearch = arch_wildcards.clone();
            for arch in &sourcearch {
                if !arch_wildcards.iter().any(|w| debarch_is(arch, w)) {
                    mini_sourcearch.push(arch.clone());
                }
            }
            sourcearch = mini_sourcearch;
        }
        srcpkg.fields.set("Architecture", &sourcearch.join(" "));
        let mut sorted_pkglist = pkglist.clone();
        sorted_pkglist.sort();
        srcpkg
            .fields
            .set("Package-List", &format!("\n{}", sorted_pkglist.join("\n")));

        // Check if we have a testsuite, and handle manual and automatic values.
        set_testsuite_fields(&mut srcpkg.fields, &binarypackages, &dir, &prog);

        // Scan fields of dpkg-parsechangelog.
        for f in changelog.keys() {
            let Some(v) = changelog.get(&f).map(|s| s.to_string()) else {
                continue;
            };
            if f == "Source" {
                set_source_name(&v);
                srcpkg.fields.set("Source", &v);
            } else if f == "Version" {
                if let Err(e) = cbd::version_check_full(&v) {
                    proc::error(&e);
                }
                srcpkg.fields.set("Version", &v);
            } else if f == "Binary-Only" {
                if v == "yes" && opmode == "build" {
                    proc::error("building source for a binary-only release");
                }
            } else if f == "Maintainer" {
                // Do not replace the field coming from the source entry
            } else {
                field_transfer_single(&changelog, &mut srcpkg.fields, &f);
            }
        }

        srcpkg.fields.set("Binary", &binarypackages.join(", "));
        // Avoid overly long line by splitting over multiple lines
        if let Some(b) = srcpkg.fields.get("Binary").map(|s| s.to_string()) {
            if b.len() > 980 {
                // s/(.{0,980}), ?/$1,\n/g — global; each match consumes
                // a ',' plus one optional space and emits ",\n".
                let bytes = b.as_bytes();
                let mut out = String::new();
                let mut pos = 0usize;
                loop {
                    let remaining = &bytes[pos..];
                    // last ',' at index <= 980 within remaining
                    let mut found = None;
                    for (idx, &c) in remaining.iter().enumerate().take(981) {
                        if c == b',' {
                            found = Some(idx);
                        }
                    }
                    let Some(ci) = found else { break };
                    out.push_str(&b[pos..pos + ci]);
                    out.push_str(",\n");
                    pos += ci + 1;
                    if remaining.get(ci + 1) == Some(&b' ') {
                        pos += 1;
                    }
                }
                out.push_str(&b[pos..]);
                srcpkg.fields.set("Binary", &out);
            }
        }

        if opmode == "print-format" {
            println!("{}", srcpkg.fields.get("Format").unwrap_or(""));
            return 0;
        } else if opmode == "before-build" {
            srcpkg.before_build(&dir);
            return 0;
        } else if opmode == "after-build" {
            srcpkg.after_build(&dir);
            return 0;
        } else if opmode == "commit" {
            srcpkg.commit(&dir);
            return 0;
        }

        // Verify pre-requisites are met
        let (res, msg) = srcpkg.can_build(&dir);
        if !res {
            proc::error(&proc::sprintf(
                "can't build with source format '%s': %s",
                &[&build_format, &msg],
            ));
        }

        // Only -b left
        proc::info(&proc::sprintf(
            "using source format '%s'",
            &[srcpkg.fields.get("Format").unwrap_or("")],
        ));
        vendor::run_vendor_hook_before_source_build(&srcpkg);
        // Build the files (.tar.gz, .diff.gz, etc)
        srcpkg.build(&dir);

        // Write the .dsc
        let dscname = format!("{}.dsc", srcpkg.get_basename(true));
        proc::info(&proc::sprintf(
            "building %s in %s",
            &[
                package::get_source_name().as_deref().unwrap_or(""),
                &dscname,
            ],
        ));
        srcpkg.write_dsc(Some(&dscname), &remove, &override_, &mut substvars, false);
        return 0;
    }

    if opmode == "extract" {
        // Check command line
        if argv.is_empty() {
            proc::usageerrf("--%s needs at least one argument, the .dsc", &[&opmode]);
        }
        if argv.len() > 2 {
            proc::usageerrf("--%s takes no more than two arguments", &[&opmode]);
        }
        let dsc = argv.remove(0);
        if proc::perl_d(&dsc) {
            proc::usageerrf(
                "--%s needs the .dsc file as first argument, not a directory",
                &[&opmode],
            );
        }

        // Create the object that does everything
        let mut srcpkg = Package::from_dsc(&dsc, options);

        // Parse command line options
        srcpkg.parse_cmdline_options(&cmdline_options);

        // Decide where to unpack
        let mut newdirectory = srcpkg.get_basename(false).replace('_', "-");
        if !argv.is_empty() {
            newdirectory = pathutil::catdir(&[argv.remove(0).as_str()]);
            if proc::perl_e(&newdirectory) {
                proc::error(&proc::sprintf("unpack target exists: %s", &[&newdirectory]));
            }
        }

        // Various checks before unpacking
        let no_check = srcpkg.options.no_check;
        if !no_check {
            if srcpkg.is_signed() {
                srcpkg.check_signature();
            } else if srcpkg.options.require_valid_signature {
                proc::error(&proc::sprintf(
                    "%s doesn't contain a valid OpenPGP signature",
                    &[&dsc],
                ));
            } else {
                proc::warning(&proc::sprintf(
                    "extracting unsigned source package (%s)",
                    &[&dsc],
                ));
            }
            srcpkg.check_checksums();
        }

        // Unpack the source package (delegated to Dpkg::Source::Package::*)
        proc::info(&proc::sprintf(
            "extracting %s in %s",
            &[srcpkg.fields.get("Source").unwrap_or(""), &newdirectory],
        ));
        srcpkg.extract(&newdirectory);
        return 0;
    }

    // unreachable — opmode always handled above
    proc::usageerr("need an action option");
}

// ---------------------------------------------------------------------
// small wrappers for Dpkg::Arch functions used by the script
// ---------------------------------------------------------------------

fn dp_arch_eq(a: &str, b: &str) -> bool {
    sigmaos_dpkg_architecture::debarch_eq(a, b)
}
fn debarch_is_wildcard(a: &str) -> bool {
    sigmaos_dpkg_architecture::debarch_is_wildcard(a)
}
fn debarch_is(real: &str, alias: &str) -> bool {
    sigmaos_dpkg_architecture::debarch_is(real, alias)
}
fn dp_arch_is_illegal(a: &str) -> bool {
    sigmaos_dpkg_architecture::debarch_is_illegal(a, false)
}
