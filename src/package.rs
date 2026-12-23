//! `Dpkg::Source::Package` — base class for Debian source packages.
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package.pm`: object
//! lifecycle (`new`/`initialize`/`upgrade_object_type`/`init_options`),
//! `.dsc` loading and checksum verification, basename/orig-tarball
//! discovery, OpenPGP signature checks (via [`crate::openpgp`]),
//! `extract()` orchestration and `write_dsc()`.
//!
//! The perl class hierarchy (V1/V2/V3::*) is flattened into a
//! [`FormatKind`] discriminator; per-format behaviour lives in
//! `pkg_v1`/`pkg_v2`/`pkg_v3` and is dispatched from the methods here.

use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;

use crate::checksums::Checksums;
use crate::compression;
use crate::control::{Control, CTRL_DSC};
use crate::format::Format;
use crate::openpgp::{openpgp_errorcode_to_string, OpenPGP};
use crate::pathutil::{self, catdir, catfile, fileparse};
use crate::proc;
use crate::quilt::Quilt;
use crate::substvars::Substvars;
use sigmaos_dpkg_checkbuilddeps as cbd;
use sigmaos_dpkg_shlibs as dp;

// ---------------------------------------------------------------------
// Package-level defaults (get_/set_default_*)
// ---------------------------------------------------------------------

/// perl's `@INC` on the reference platform (dpkg 1.22.6, perl 5.38).
const PERL_INC: &[&str] = &[
    "/etc/perl",
    "/usr/local/lib/x86_64-linux-gnu/perl/5.38.2",
    "/usr/local/share/perl/5.38.2",
    "/usr/lib/x86_64-linux-gnu/perl5/5.38",
    "/usr/share/perl5",
    "/usr/lib/x86_64-linux-gnu/perl-base",
    "/usr/lib/x86_64-linux-gnu/perl/5.38",
    "/usr/share/perl/5.38",
    "/usr/local/lib/site_perl",
];

static DIFF_IGNORE_DEFAULT: Mutex<String> = Mutex::new(String::new());
static DIFF_IGNORE_INIT: std::sync::Once = std::sync::Once::new();

const DIFF_IGNORE_DEFAULT_SRC: &str = r"
# Ignore general backup files
(?:^|/).*~$|
# Ignore emacs recovery files
(?:^|/)\.#.*$|
# Ignore vi swap files
(?:^|/)\..*\.sw.$|
# Ignore baz-style junk files or directories
(?:^|/),,.*(?:$|/.*$)|
# File-names that should be ignored (never directories)
(?:^|/)(?:DEADJOE|\.arch-inventory|\.(?:bzr|cvs|hg|git|mtn-)ignore)$|
# File or directory names that should be ignored
(?:^|/)(?:CVS|RCS|\.deps|\{arch\}|\.arch-ids|\.svn|
\.hg(?:tags|sigs)?|_darcs|\.git(?:attributes|modules|review)?|
\.mailmap|\.shelf|_MTN|\.be|\.bzr(?:\.backup|tags)?)(?:$|/.*$)
";

fn diff_ignore_default_regex() -> String {
    DIFF_IGNORE_INIT.call_once(|| {
        // Take out comments and newlines.
        let mut s = String::new();
        for line in DIFF_IGNORE_DEFAULT_SRC.lines() {
            let line = line.trim_end();
            if line.trim_start().starts_with('#') {
                continue;
            }
            s.push_str(line);
        }
        *DIFF_IGNORE_DEFAULT.lock().unwrap() = s;
    });
    DIFF_IGNORE_DEFAULT.lock().unwrap().clone()
}

/// `get_default_diff_ignore_regex()`.
pub fn get_default_diff_ignore_regex() -> String {
    diff_ignore_default_regex()
}

/// `set_default_diff_ignore_regex($regex)`.
pub fn set_default_diff_ignore_regex(regex: &str) {
    diff_ignore_default_regex();
    *DIFF_IGNORE_DEFAULT.lock().unwrap() = regex.to_string();
}

const TAR_IGNORE_DEFAULT: &[&str] = &[
    "*.a",
    "*.la",
    "*.o",
    "*.so",
    ".*.sw?",
    "*/*~",
    ",,*",
    ".[#~]*",
    ".arch-ids",
    ".arch-inventory",
    ".be",
    ".bzr",
    ".bzr.backup",
    ".bzr.tags",
    ".bzrignore",
    ".cvsignore",
    ".deps",
    ".git",
    ".gitattributes",
    ".gitignore",
    ".gitmodules",
    ".gitreview",
    ".hg",
    ".hgignore",
    ".hgsigs",
    ".hgtags",
    ".mailmap",
    ".mtn-ignore",
    ".shelf",
    ".svn",
    "CVS",
    "DEADJOE",
    "RCS",
    "_MTN",
    "_darcs",
    "{arch}",
];

/// `get_default_tar_ignore_pattern()`.
pub fn get_default_tar_ignore_pattern() -> Vec<String> {
    TAR_IGNORE_DEFAULT.iter().map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------------
// Dpkg::Package — source name tracking
// ---------------------------------------------------------------------

static SOURCE_NAME: Mutex<Option<String>> = Mutex::new(None);

/// `pkg_name_is_illegal($name)` → reason or None.
fn pkg_name_is_illegal(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("may not be empty string".to_string());
    }
    for c in name.chars() {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '+' | '.')) {
            return Some(format!("character '{c}' not allowed"));
        }
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Some("must start with an alphanumeric character".to_string());
    }
    None
}

/// `set_source_name($name)` — first wins; conflict is fatal.
pub fn set_source_name(name: &str) {
    if let Some(err) = pkg_name_is_illegal(name) {
        proc::error(&proc::sprintf(
            "source package name '%s' is illegal: %s",
            &[name, &err],
        ));
    }
    let mut slot = SOURCE_NAME.lock().unwrap();
    match slot.as_deref() {
        None => *slot = Some(name.to_string()),
        Some(old) if old != name => proc::error(&proc::sprintf(
            "source package has two conflicting values - %s and %s",
            &[old, name],
        )),
        _ => {}
    }
}

/// `get_source_name()`.
pub fn get_source_name() -> Option<String> {
    SOURCE_NAME.lock().unwrap().clone()
}

// ---------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------

/// The `{options}` hash shared by all format classes.
#[derive(Clone, Default)]
pub struct PackageOptions {
    pub tar_ignore: Vec<String>,
    pub diff_ignore_regex: String,
    pub copy_orig_tarballs: bool,
    pub no_check: bool,
    pub no_overwrite_dir: bool,
    pub require_valid_signature: bool,
    pub require_strong_checksums: bool,
    pub skip_debianization: bool,
    pub skip_patches: bool,
    // V1
    pub sourcestyle: Option<String>,
    pub ignore_bad_version: bool,
    pub abort_on_upstream_changes: bool,
    // V2/V3
    pub include_removal: bool,
    pub include_timestamp: bool,
    pub include_binaries: bool,
    pub preparation: Option<bool>,
    pub unapply_patches: Option<String>,
    pub create_empty_orig: bool,
    pub auto_commit: bool,
    // V3::Quilt
    pub single_debian_patch: bool,
    pub allow_version_of_quilt_db: Vec<String>,
    // misc
    pub origtardir: Option<String>,
    pub changelog_file: Option<String>,
    /// perl `(eval N)` counter value reported by the `require` inside
    /// `upgrade_object_type` when the format module is missing. 0 means
    /// the extract/filename path default (18); the build-family path
    /// (`Package->new(format => ...)` after the changelog parse) is 19.
    pub perl_eval_num: u32,
    pub quiet: bool,
    pub compression: Option<String>,
    pub comp_level: Option<String>,
    pub comp_ext: Option<String>,
    pub argv: Vec<String>,
    // V3::Git
    pub git_ref: Vec<String>,
    pub git_depth: Option<u64>,
    // V3::Custom
    pub target_format: Option<String>,
}

/// `describe_cmdline_options` entry.
#[derive(Clone)]
pub struct CmdlineOpt {
    pub name: &'static str,
    pub help: &'static str,
    pub when: &'static str, // "build" | "extract"
}

// ---------------------------------------------------------------------
// Format kind
// ---------------------------------------------------------------------

/// The resolved source format → perl module mapping.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormatKind {
    /// `Dpkg::Source::Package::V1` — "1.0"
    V1,
    /// `Dpkg::Source::Package::V2` — "2.0"
    V2,
    /// `Dpkg::Source::Package::V3::Native` — "3.0 (native)"
    V3Native,
    /// `Dpkg::Source::Package::V3::Quilt` — "3.0 (quilt)"
    V3Quilt,
    /// `Dpkg::Source::Package::V3::Git` — "3.0 (git)"
    V3Git,
    /// `Dpkg::Source::Package::V3::Bzr` — "3.0 (bzr)"
    V3Bzr,
    /// `Dpkg::Source::Package::V3::Custom` — "3.0 (custom)"
    V3Custom,
}

impl FormatKind {
    /// perl module name used in error messages (`ref $self`).
    pub fn perl_name(&self) -> &'static str {
        match self {
            FormatKind::V1 => "Dpkg::Source::Package::V1",
            FormatKind::V2 => "Dpkg::Source::Package::V2",
            FormatKind::V3Native => "Dpkg::Source::Package::V3::Native",
            FormatKind::V3Quilt => "Dpkg::Source::Package::V3::Quilt",
            FormatKind::V3Git => "Dpkg::Source::Package::V3::Git",
            FormatKind::V3Bzr => "Dpkg::Source::Package::V3::Bzr",
            FormatKind::V3Custom => "Dpkg::Source::Package::V3::Custom",
        }
    }

    /// `Dpkg::Source::Package::V$major[::Variant]` resolution.
    fn resolve(major: &str, variant: Option<&str>) -> Option<FormatKind> {
        match major {
            "1" => Some(FormatKind::V1),
            "2" => Some(FormatKind::V2),
            "3" => match variant {
                Some("native") => Some(FormatKind::V3Native),
                Some("quilt") => Some(FormatKind::V3Quilt),
                Some("git") => Some(FormatKind::V3Git),
                Some("bzr") => Some(FormatKind::V3Bzr),
                Some("custom") => Some(FormatKind::V3Custom),
                _ => None,
            },
            _ => None,
        }
    }
}

/// `diff_options` — `$self->{diff_options}` set by V2::prepare_build
/// and extended by V3::Quilt.
#[derive(Clone, Default)]
pub struct DiffConfig {
    pub diff_ignore_regex: String,
    pub include_removal: bool,
    pub include_timestamp: bool,
    pub use_dev_null: bool,
    pub diff_ignore_func: Option<crate::patch::IgnoreFn>,
}

// ---------------------------------------------------------------------
// Package object
// ---------------------------------------------------------------------

/// `Dpkg::Source::Package` — flattened class hierarchy.
pub struct Package {
    pub fields: Control,
    pub format: Format,
    pub options: PackageOptions,
    pub checksums: Checksums,
    pub openpgp: OpenPGP,
    pub basedir: String,
    pub filename: String,
    pub is_signed: bool,
    /// perl `$self->{no_check}` — object attr never set by any code
    /// path (perl bug preserved: options{no_check} does NOT affect
    /// the directory-traversal check).
    pub no_check: bool,
    /// report_verify → error (require_valid_signature) or warning.
    pub report_verify_error: bool,
    pub kind: FormatKind,
    pub diff_options: Option<DiffConfig>,
    /// `$self->{quilt}{$dir}` cache.
    pub quilt: HashMap<String, Quilt>,
}

impl Package {
    /// `Dpkg::Source::Package->new(filename => $dsc, options => ...)`.
    pub fn from_dsc(filename: &str, options: PackageOptions) -> Package {
        let mut p = Package {
            fields: Control::new(CTRL_DSC),
            format: Format::new(),
            options,
            checksums: Checksums::new(),
            openpgp: OpenPGP::new_verify(),
            basedir: String::new(),
            filename: String::new(),
            is_signed: false,
            no_check: false,
            report_verify_error: false,
            kind: FormatKind::V1,
            diff_options: None,
            quilt: HashMap::new(),
        };
        p.initialize(filename);
        p.init_options();
        p.finish_new();
        p
    }

    /// `->new(format => $fmt, options => ...)`.
    pub fn from_format(format: &str, options: PackageOptions) -> Package {
        let mut p = Package {
            fields: Control::new(CTRL_DSC),
            format: Format::new(),
            options,
            checksums: Checksums::new(),
            openpgp: OpenPGP::new_verify(),
            basedir: String::new(),
            filename: String::new(),
            is_signed: false,
            no_check: false,
            report_verify_error: false,
            kind: FormatKind::V1,
            diff_options: None,
            quilt: HashMap::new(),
        };
        p.fields.set("Format", format);
        p.upgrade_object_type(false);
        p.init_options();
        p.finish_new();
        p
    }

    /// `->new()` bare (used by get_format_help).
    pub fn bare() -> Package {
        Package {
            fields: Control::new(CTRL_DSC),
            format: Format::new(),
            options: PackageOptions::default(),
            checksums: Checksums::new(),
            openpgp: OpenPGP::new_verify(),
            basedir: String::new(),
            filename: String::new(),
            is_signed: false,
            no_check: false,
            report_verify_error: false,
            kind: FormatKind::V1,
            diff_options: None,
            quilt: HashMap::new(),
        }
    }

    fn finish_new(&mut self) {
        self.report_verify_error = self.options.require_valid_signature;
    }

    // -- initialize / upgrade_object_type / init_options ---------------

    /// `initialize($filename)`.
    fn initialize(&mut self, filename: &str) {
        let (fn_, dir) = fileparse(filename);
        if fn_.is_empty() {
            proc::error(&proc::sprintf("%s is not the name of a file", &[filename]));
        }
        self.basedir = if dir.is_empty() {
            "./".to_string()
        } else {
            dir
        };
        self.filename = fn_;

        // perl passes the original filename argument to load().
        self.fields.load(filename);
        self.is_signed = self.fields.get_option("is_pgp_signed").unwrap_or(false);

        for f in ["Source", "Version", "Files"] {
            if self.fields.get(f).is_none() {
                proc::error(&proc::sprintf(
                    "missing critical source control field %s",
                    &[f],
                ));
            }
        }

        self.checksums.add_from_control(&self.fields, true);

        self.upgrade_object_type(false);
    }

    /// `upgrade_object_type($update_format)`.
    fn upgrade_object_type(&mut self, update_format: bool) {
        let format_str = self.fields.get("Format").unwrap_or("1.0").to_string();
        let (major, _minor, variant) = self.format.set(&format_str);

        // perl: module = "Dpkg::Source::Package::V$major" . "::" . ucfirst $variant
        let module_label = match &variant {
            Some(v) => format!("V{major}::{}", ucfirst(v)),
            None => format!("V{major}"),
        };
        let kind = match FormatKind::resolve(&major, variant.as_deref()) {
            Some(k) => k,
            None => {
                // perl `eval qq{ require $module; ... }` dies with $@ —
                // "Can't locate <path> in @INC ... at (eval N) line 2."
                let eval_num = if self.options.perl_eval_num == 0 {
                    18
                } else {
                    self.options.perl_eval_num
                };
                let module_path =
                    format!("Dpkg/Source/Package/{}", module_label.replace("::", "/"));
                let module_name = format!("Dpkg::Source::Package::{module_label}");
                let inc = PERL_INC.join(" ");
                // perl's `require` stats every @INC entry and fails with
                // ENOENT — that becomes `$!` for the subsequent `die`.
                dp::set_errno(&std::io::Error::from_raw_os_error(2));
                proc::error(&proc::sprintf(
                    "source package format '%s' is not supported: \
                     Can't locate %s.pm in @INC \
                     (you may need to install the %s module) \
                     (@INC entries checked: %s) at (eval %d) line 2.\n",
                    &[
                        &format_str,
                        &module_path,
                        &module_name,
                        &inc,
                        &eval_num.to_string(),
                    ],
                ))
            }
        };
        // `require $module` inside the eval succeeded — first (cold)
        // require clears `$!`; warm requires preserve it.
        let module_rs = format!("Dpkg::Source::Package::{module_label}");
        dp::perl_require(&module_rs);
        // CURRENT_MINOR_VERSION is '0' for all implemented modules.
        let module_minor = "0";
        if update_format {
            self.format
                .set_from_parts(&major, Some(module_minor), variant.as_deref());
            self.fields.set("Format", &self.format.get());
        }
        self.prerequisites(kind);
        self.kind = kind;
    }

    /// `$module->prerequisites()`.
    fn prerequisites(&self, kind: FormatKind) {
        match kind {
            FormatKind::V3Git => {
                if pathutil::find_command("git").is_none() {
                    proc::error(
                        "cannot unpack git-format source package because git is not in the PATH",
                    );
                }
            }
            FormatKind::V3Bzr if pathutil::find_command("bzr").is_none() => {
                proc::error(
                    "cannot unpack bzr-format source package because bzr is not in the PATH",
                );
            }
            _ => {}
        }
    }

    /// `init_options` — dispatched to the format class implementation.
    pub fn init_options(&mut self) {
        match self.kind {
            FormatKind::V1 => crate::pkg_v1::init_options(self),
            FormatKind::V2 => crate::pkg_v2::init_options(self),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::init_options(self),
            _ => self.init_options_base(),
        }
    }

    /// `Dpkg::Source::Package::init_options` (SUPER for V2/V3).
    pub fn init_options_base(&mut self) {
        // Use full ignore list by default (not called by V1).
        if self.options.diff_ignore_regex.is_empty() {
            self.options.diff_ignore_regex = diff_ignore_default_regex();
        }
        self.options
            .diff_ignore_regex
            .push_str("|(?:^|/)debian/source/local-.*$");
        self.options
            .diff_ignore_regex
            .push_str(r"|(?:^|/)debian/files(?:\.new)?$");
        if self.options.tar_ignore.is_empty() {
            self.options.tar_ignore = get_default_tar_ignore_pattern();
        }
        self.options.tar_ignore.extend([
            "debian/source/local-options".to_string(),
            "debian/source/local-patch-header".to_string(),
            "debian/files".to_string(),
            "debian/files.new".to_string(),
        ]);
        // copy_orig_tarballs //= 0 — main script pre-sets 1.
        // skip_debianization/skip_patches/require_* default false.
        let comp = self
            .options
            .compression
            .clone()
            .unwrap_or_else(|| "xz".into());
        self.options.compression = Some(comp.clone());
        if self.options.comp_level.is_none() {
            self.options.comp_level = Some(compression::compression_get_level(&comp));
        }
        if self.options.comp_ext.is_none() {
            self.options.comp_ext =
                Some(compression::compression_get_file_extension(&comp).to_string());
        }
    }

    // -- accessors ------------------------------------------------------

    /// `get_filename()`.
    pub fn get_filename(&self) -> String {
        catfile(&[&self.basedir, &self.filename])
    }

    /// `get_files()`.
    pub fn get_files(&self) -> &[String] {
        self.checksums.get_files()
    }

    /// `check_checksums()`.
    pub fn check_checksums(&mut self) {
        let mut warn_on_weak = false;
        let files = self.checksums.get_files().to_vec();
        for file in files {
            if !self.checksums.has_strong_checksums(&file) {
                if self.options.require_strong_checksums {
                    proc::error("source package uses only weak checksums");
                } else {
                    warn_on_weak = true;
                }
            }
            let pathname = catfile(&[&self.basedir, &file]);
            self.checksums.add_from_file(&pathname, Some(&file), false);
        }
        if warn_on_weak {
            proc::warning("source package uses only weak checksums");
        }
    }

    /// `get_basename($with_revision)`.
    pub fn get_basename(&self, with_revision: bool) -> String {
        let source = match self.fields.get("Source") {
            Some(s) => s,
            None => {
                proc::error("Source and Version fields are required to compute the source basename")
            }
        };
        let version = match self.fields.get("Version") {
            Some(v) => v,
            None => {
                proc::error("Source and Version fields are required to compute the source basename")
            }
        };
        let v = cbd::DpkgVersion::new(version);
        let vs = v.as_string_opts(true, !with_revision);
        format!("{source}_{vs}")
    }

    /// `find_original_tarballs(%opts)` — opts: include_main,
    /// include_supplementary, extension.
    pub fn find_original_tarballs(
        &self,
        include_main: bool,
        include_supplementary: bool,
        extension: Option<&str>,
    ) -> Vec<String> {
        let ext = extension
            .map(str::to_string)
            .unwrap_or_else(|| compression::compression_get_file_extension_regex().to_string());
        let basename = self.get_basename(false);
        let mut tar = Vec::new();
        let mut dirs: Vec<String> = vec![".".to_string()];
        if !self.basedir.is_empty() {
            dirs.push(self.basedir.clone());
        }
        if let Some(o) = &self.options.origtardir {
            dirs.push(o.clone());
        }
        // perl interpolates $opts{extension} which is qr/(?:gz|bz2|...)/.
        let ext = format!("(?:{})", ext);
        let main_re = regex::Regex::new(&format!(
            r"^{}\.orig\.tar\.{}$",
            regex::escape(&basename),
            ext
        ))
        .unwrap();
        let supp_re = regex::Regex::new(&format!(
            r"^{}\.orig-[[:alnum:]-]+\.tar\.{}$",
            regex::escape(&basename),
            ext
        ))
        .unwrap();
        for dir in dirs {
            if !proc::perl_d(&dir) {
                continue;
            }
            let rd = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf("cannot opendir %s", &[&dir]));
                }
            };
            for ent in rd {
                let name = match ent {
                    Ok(e) => e.file_name().to_string_lossy().into_owned(),
                    Err(_) => continue,
                };
                let hit = (include_main && main_re.is_match(&name))
                    || (include_supplementary && supp_re.is_match(&name));
                if hit {
                    tar.push(catfile(&[&dir, &name]));
                }
            }
        }
        tar
    }

    /// `get_upstream_signing_key($dir)`.
    pub fn get_upstream_signing_key(&self, dir: &str) -> String {
        format!("{dir}/debian/upstream/signing-key.asc")
    }

    /// `armor_original_tarball_signature($bin, $asc)`.
    pub fn armor_original_tarball_signature(&self, bin: &str, asc: &str) {
        if proc::perl_e(bin) {
            let _ = self.openpgp.armor("SIGNATURE", bin, asc);
        }
    }

    /// `check_original_tarball_signature($dir, @asc)`.
    pub fn check_original_tarball_signature(&self, dir: &str, asc: &[String]) {
        let upstream_key = self.get_upstream_signing_key(dir);
        if !proc::perl_e(&upstream_key) {
            proc::warning("upstream tarball signatures but no upstream signing key");
            return;
        }
        for a in asc {
            let datafile = a.strip_suffix(".asc").unwrap_or(a).to_string();
            proc::info(&proc::sprintf("verifying %s", &[a]));
            let rc = self
                .openpgp
                .verify(&datafile, a, std::slice::from_ref(&upstream_key));
            if rc != 0 {
                let msg = proc::sprintf(
                    "cannot verify upstream tarball signature for %s: %s",
                    &[&datafile, &openpgp_errorcode_to_string(rc)],
                );
                self.report_verify(&msg);
            }
        }
    }

    /// `is_signed()`.
    pub fn is_signed(&self) -> bool {
        self.is_signed
    }

    fn report_verify(&self, msg: &str) {
        if self.report_verify_error {
            proc::error(msg);
        } else {
            proc::warning(msg);
        }
    }

    /// `check_signature()`.
    pub fn check_signature(&self) {
        let dsc = self.get_filename();
        let mut certs = self.openpgp.get_trusted_keyrings();
        for kr in crate::vendor::package_keyrings() {
            if proc::perl_r(&kr) {
                certs.push(kr);
            }
        }
        let rc = self.openpgp.inline_verify(&dsc, None, &certs);
        if rc != 0 {
            let msg = proc::sprintf(
                "cannot verify inline signature for %s: %s",
                &[&dsc, &openpgp_errorcode_to_string(rc)],
            );
            self.report_verify(&msg);
        }
    }

    // -- cmdline options -------------------------------------------------

    /// `describe_cmdline_options`.
    pub fn describe_cmdline_options(&self) -> Vec<CmdlineOpt> {
        match self.kind {
            FormatKind::V1 => crate::pkg_v1::describe_cmdline_options(),
            FormatKind::V2 => crate::pkg_v2::describe_cmdline_options(),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::describe_cmdline_options(self),
            FormatKind::V3Git => crate::pkg_v3::git::describe_cmdline_options(),
            FormatKind::V3Custom => crate::pkg_v3::custom::describe_cmdline_options(),
            _ => Vec::new(),
        }
    }

    /// `parse_cmdline_options(@opts)`.
    pub fn parse_cmdline_options(&mut self, opts: &[String]) {
        for opt in opts {
            if !self.parse_cmdline_option(opt) {
                proc::warning(&proc::sprintf(
                    "%s is not a valid option for %s",
                    &[opt, self.kind.perl_name()],
                ));
            }
        }
    }

    /// `parse_cmdline_option($opt)` → bool.
    pub fn parse_cmdline_option(&mut self, opt: &str) -> bool {
        match self.kind {
            FormatKind::V1 => crate::pkg_v1::parse_cmdline_option(self, opt),
            FormatKind::V2 => crate::pkg_v2::parse_cmdline_option(self, opt),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::parse_cmdline_option(self, opt),
            FormatKind::V3Git => crate::pkg_v3::git::parse_cmdline_option(self, opt),
            FormatKind::V3Custom => crate::pkg_v3::custom::parse_cmdline_option(self, opt),
            _ => false,
        }
    }

    // -- patch machinery (V2 base, V3::Quilt overrides) -----------------

    /// `apply_patches($dir, %opts)` — dynamic dispatch.
    pub fn apply_patches(&mut self, dir: &str, opts: &crate::pkg_v2::PatchOpts) {
        if self.kind == FormatKind::V3Quilt {
            crate::pkg_v3::quilt::apply_patches(self, dir, opts);
        } else {
            crate::pkg_v2::apply_patches(self, dir, opts);
        }
    }

    /// `unapply_patches($dir, %opts)` — dynamic dispatch.
    pub fn unapply_patches(&mut self, dir: &str, opts: &crate::pkg_v2::PatchOpts) {
        if self.kind == FormatKind::V3Quilt {
            crate::pkg_v3::quilt::unapply_patches(self, dir, opts);
        } else {
            crate::pkg_v2::unapply_patches(self, dir, opts);
        }
    }

    /// `check_patches_applied($dir)` — dynamic dispatch.
    pub fn check_patches_applied(&mut self, dir: &str) {
        if self.kind == FormatKind::V3Quilt {
            crate::pkg_v3::quilt::check_patches_applied(self, dir);
        } else {
            crate::pkg_v2::check_patches_applied(self, dir);
        }
    }

    /// `prepare_build($dir)` — dynamic dispatch.
    pub fn prepare_build(&mut self, dir: &str) {
        if self.kind == FormatKind::V3Quilt {
            crate::pkg_v3::quilt::prepare_build(self, dir);
        } else {
            crate::pkg_v2::prepare_build(self, dir);
        }
    }

    /// `register_patch($dir, $patch_file, $patch_name)` — dynamic
    /// dispatch (V2 impl already forwards quilt internally; route
    /// explicitly for clarity).
    pub fn register_patch(&mut self, dir: &str, patch_file: &str, patch_name: &str) -> String {
        if self.kind == FormatKind::V3Quilt {
            crate::pkg_v3::quilt::register_patch(self, dir, patch_file, patch_name)
        } else {
            crate::pkg_v2::register_patch(self, dir, patch_file, patch_name)
        }
    }

    /// `get_autopatch_name()`.
    pub fn get_autopatch_name(&self) -> String {
        crate::pkg_v2::get_autopatch_name(self)
    }

    // -- extract ----------------------------------------------------------

    /// `extract($newdirectory)`.
    pub fn extract(&mut self, newdirectory: &str) {
        let version = self.fields.get("Version").unwrap_or("").to_string();
        if let Err(error) = cbd::version_check_full(&version) {
            if self.options.ignore_bad_version {
                proc::warning(&error);
            } else {
                proc::error(&error);
            }
        }

        // Copy orig tarballs.
        if self.options.copy_orig_tarballs {
            let basename = self.get_basename(false);
            let (dirname, destdir) = fileparse(newdirectory);
            let destdir = if destdir.is_empty() {
                "./".to_string()
            } else {
                destdir
            };
            let ext = format!(
                "(?:{})",
                compression::compression_get_file_extension_regex()
            );
            let re = regex::Regex::new(&format!(
                r"^{}\.orig(-[[:alnum:]-]+)?\.tar\.{}$",
                regex::escape(&basename),
                ext
            ))
            .unwrap();
            let files: Vec<String> = self
                .get_files()
                .iter()
                .filter(|f| re.is_match(f))
                .cloned()
                .collect();
            for orig in files {
                let src = catfile(&[&self.basedir, &orig]);
                let dst = catfile(&[&destdir, &orig]);
                if !pathutil::check_files_are_the_same(&src, &dst, true) {
                    if let Err(e) = fs::copy(&src, &dst) {
                        dp::set_errno(&e);
                        proc::syserr(&proc::sprintf("cannot copy %s to %s", &[&src, &dst]));
                    }
                }
            }
            let _ = dirname;
        }

        self.do_extract(newdirectory);

        if !self.options.skip_debianization && !self.no_check {
            pathutil::check_directory_traversal(newdirectory, &format!("{newdirectory}/debian/"));
        }

        // Store format if non-standard.
        if let Some(fmt) = self.fields.get("Format") {
            if fmt != "1.0" && !self.options.skip_debianization {
                let srcdir = catdir(&[newdirectory, "debian", "source"]);
                let format_file = catfile(&[&srcdir, "format"]);
                if !proc::perl_e(&format_file) {
                    // perl: mkdir($srcdir) unless -e $srcdir — single
                    // level, result unchecked.
                    if !proc::perl_e(&srcdir) {
                        let _ = fs::create_dir(&srcdir);
                    }
                    self.format.save(&format_file);
                }
            }
        }

        // Make sure debian/rules is executable.
        let rules = catfile(&[newdirectory, "debian", "rules"]);
        match fs::symlink_metadata(&rules) {
            Err(e) => {
                if e.raw_os_error() != Some(2) {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf("cannot stat %s", &[&rules]));
                }
                if !self.options.skip_debianization {
                    proc::warning(&proc::sprintf("%s does not exist", &[&rules]));
                }
            }
            Ok(md) => {
                if md.file_type().is_file() {
                    let mode = md.permissions().mode() & 0o7777;
                    let newmode = mode | 0o111;
                    if let Err(e) = fs::set_permissions(&rules, fs::Permissions::from_mode(newmode))
                    {
                        dp::set_errno(&e);
                        proc::syserr(&proc::sprintf("cannot make %s executable", &[&rules]));
                    }
                } else {
                    proc::warning(&proc::sprintf("%s is not a plain file", &[&rules]));
                }
            }
        }
    }

    /// `do_extract` — dispatched.
    pub fn do_extract(&mut self, newdirectory: &str) {
        match self.kind {
            FormatKind::V1 => crate::pkg_v1::do_extract(self, newdirectory),
            FormatKind::V2 => crate::pkg_v2::do_extract(self, newdirectory),
            FormatKind::V3Native => crate::pkg_v3::native::do_extract(self, newdirectory),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::do_extract(self, newdirectory),
            FormatKind::V3Git => crate::pkg_v3::git::do_extract(self, newdirectory),
            FormatKind::V3Bzr => crate::pkg_v3::bzr::do_extract(self, newdirectory),
            FormatKind::V3Custom => {
                proc::error("Format '3.0 (custom)' is only used to create source packages")
            }
        }
    }

    // -- build -------------------------------------------------------------

    /// `before_build($dir)`.
    pub fn before_build(&mut self, dir: &str) {
        match self.kind {
            // V3::Quilt inherits V2::before_build.
            FormatKind::V2 | FormatKind::V3Quilt => crate::pkg_v2::before_build(self, dir),
            _ => {}
        }
    }

    /// `build(@args)` → do_build.
    pub fn build(&mut self, dir: &str) {
        self.do_build(dir);
    }

    /// `after_build($dir)`.
    pub fn after_build(&mut self, dir: &str) {
        match self.kind {
            FormatKind::V2 => crate::pkg_v2::after_build(self, dir),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::after_build(self, dir),
            _ => {}
        }
    }

    /// `do_build($dir)` — dispatched.
    pub fn do_build(&mut self, dir: &str) {
        match self.kind {
            FormatKind::V1 => crate::pkg_v1::do_build(self, dir),
            FormatKind::V2 => crate::pkg_v2::do_build(self, dir),
            FormatKind::V3Native => crate::pkg_v3::native::do_build(self, dir),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::do_build(self, dir),
            FormatKind::V3Git => crate::pkg_v3::git::do_build(self, dir),
            FormatKind::V3Bzr => crate::pkg_v3::bzr::do_build(self, dir),
            FormatKind::V3Custom => crate::pkg_v3::custom::do_build(self, dir),
        }
    }

    /// `can_build($dir)` → (bool, msg).
    pub fn can_build(&mut self, dir: &str) -> (bool, String) {
        match self.kind {
            FormatKind::V1 => crate::pkg_v1::can_build(self, dir),
            FormatKind::V2 => crate::pkg_v2::can_build(self, dir),
            FormatKind::V3Native => crate::pkg_v3::native::can_build(self, dir),
            FormatKind::V3Quilt => crate::pkg_v3::quilt::can_build(self, dir),
            FormatKind::V3Git => crate::pkg_v3::git::can_build(self, dir),
            FormatKind::V3Bzr => crate::pkg_v3::bzr::can_build(self, dir),
            FormatKind::V3Custom => crate::pkg_v3::custom::can_build(self, dir),
        }
    }

    /// `commit(@args)` → do_commit.
    pub fn commit(&mut self, dir: &str) {
        self.do_commit(dir);
    }

    /// `do_commit($dir)` — base impl errors info message.
    pub fn do_commit(&mut self, dir: &str) {
        match self.kind {
            // V3::Quilt inherits V2::do_commit.
            FormatKind::V2 | FormatKind::V3Quilt => crate::pkg_v2::do_commit(self, dir),
            _ => {
                proc::info(&proc::sprintf(
                    "'%s' is not supported by the source format '%s'",
                    &[
                        "dpkg-source --commit",
                        self.fields.get("Format").unwrap_or(""),
                    ],
                ));
                let _ = dir;
            }
        }
    }

    // -- add_file / write_dsc ----------------------------------------------

    /// `add_file($filename)`.
    pub fn add_file(&mut self, filename: &str) {
        let (_fn, _dir) = fileparse(filename);
        let fn_ = pathutil::basename(filename);
        if self.checksums.has_file(&fn_) {
            panic!("tried to add file '{fn_}' twice");
        }
        self.checksums.add_from_file(filename, Some(&fn_), false);
        self.checksums.export_to_control(&mut self.fields, true);
    }

    /// `write_dsc(%opts)` — filename/remove/override/substvars/nocheck.
    pub fn write_dsc(
        &mut self,
        filename: Option<&str>,
        remove: &HashMap<String, bool>,
        override_: &HashMap<String, String>,
        substvars: &mut Substvars,
        nocheck: bool,
    ) {
        for (f, v) in override_ {
            self.fields.set(f, v);
        }
        if !nocheck {
            for f in ["Source", "Version", "Architecture"] {
                if self.fields.get(f).is_none() {
                    proc::error(&proc::sprintf(
                        "missing information for critical output field %s",
                        &[f],
                    ));
                }
            }
            for f in ["Maintainer", "Standards-Version"] {
                if self.fields.get(f).is_none() {
                    proc::warning(&proc::sprintf(
                        "missing information for output field %s",
                        &[f],
                    ));
                }
            }
        }
        for f in remove.keys() {
            self.fields.delete(f);
        }
        let filename = filename
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{}.dsc", self.get_basename(true)));
        self.fields.apply_substvars(substvars);
        let mut buf: Vec<u8> = Vec::new();
        self.fields.output_to(&mut buf);
        if let Err(e) = fs::write(&filename, &buf) {
            dp::set_errno(&e);
            proc::syserr(&proc::sprintf("cannot write %s", &[&filename]));
        }
    }
}

fn ucfirst(s: &str) -> String {
    let mut c = s.to_string();
    if let Some(first) = c.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    c
}
