//! `Dpkg::Vendor` + `Dpkg::Vendor::{Default,Debian,Devuan,Ubuntu}` port.
//!
//! Vendor resolution: `$DEB_VENDOR` env → `$DPKG_ORIGINS_DIR` or
//! `/etc/dpkg/origins` file lookup → `Vendor` field → module-name
//! candidates → `Parent` fallback → `Default`. Only the hooks
//! dpkg-source (and its module chain) invoke are implemented; the
//! buildflags/buildopts hook families are no-ops here as in Default.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::control::Control;
use crate::proc;

/// Vendor origins directory: `$DPKG_ORIGINS_DIR` or `/etc/dpkg/origins`.
fn origins_dir() -> String {
    std::env::var("DPKG_ORIGINS_DIR").unwrap_or_else(|_| "/etc/dpkg/origins".to_string())
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// `Dpkg::Vendor::get_vendor_file($name)` — derive candidate filenames
/// and return the first that exists.
fn get_vendor_file(vendor: &str) -> Option<String> {
    // s/[^A-Za-z0-9]+/-/gr then the four casing variants.
    let mut vs = String::new();
    let mut last_dash = false;
    for c in vendor.chars() {
        if c.is_ascii_alphanumeric() {
            vs.push(c);
            last_dash = false;
        } else if !last_dash {
            vs.push('-');
            last_dash = true;
        }
    }
    let vs = vs.trim_matches('-').to_string();

    let mut names: Vec<String> = vec![
        vs.to_lowercase(),
        vs.clone(),
        capitalize(&vs.to_lowercase()),
        capitalize(&vs),
    ];
    // XXX backwards-compat lookups (still in the 1.22.6 reference):
    // raw name variants, then the space→dash variant.
    for v in [
        vendor.to_lowercase(),
        vendor.to_string(),
        capitalize(&vendor.to_lowercase()),
        capitalize(vendor),
    ] {
        if !names.contains(&v) {
            names.push(v);
        }
    }
    let sp: String = vendor.split_whitespace().collect::<Vec<_>>().join("-");
    if sp != vendor {
        for v in [
            sp.to_lowercase(),
            sp.clone(),
            capitalize(&sp.to_lowercase()),
            capitalize(&sp),
        ] {
            if !names.contains(&v) {
                names.push(v);
            }
        }
    }
    names.dedup();

    let origins = origins_dir();
    for name in names {
        let path = format!("{origins}/{name}");
        if std::path::Path::new(&path).exists() {
            return Some(path);
        }
    }
    None
}

/// Parsed vendor origins file fields (lowercase key → value).
struct VendorInfo {
    fields: HashMap<String, String>,
}

fn get_vendor_info(vendor: Option<&str>) -> Option<VendorInfo> {
    let vendor = vendor.unwrap_or("default");
    let file = get_vendor_file(vendor)?;
    let mut ctrl = Control::new_hashcore();
    // load($file, compression => 0) or error('%s is empty')
    if !ctrl.load(&file) {
        proc::error(&format!("{file} is empty"));
    }
    let mut fields = HashMap::new();
    for (k, v) in ctrl.iter_fields() {
        fields.insert(k.to_lowercase(), v);
    }
    Some(VendorInfo { fields })
}

/// `get_current_vendor()` — DEB_VENDOR env, else origins/default.
pub fn get_current_vendor() -> Option<String> {
    if let Ok(v) = std::env::var("DEB_VENDOR") {
        if !v.is_empty() {
            if let Some(info) = get_vendor_info(Some(&v)) {
                if let Some(vendor) = info.fields.get("vendor") {
                    if !vendor.is_empty() {
                        return Some(vendor.clone());
                    }
                }
            }
        }
    }
    get_vendor_info(None)
        .and_then(|i| i.fields.get("vendor").cloned())
        .filter(|v| !v.is_empty())
}

/// The vendor class hierarchy, reduced to the hooks dpkg-source uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VendorKind {
    Default,
    Debian,
    Devuan,
    Ubuntu,
}

impl VendorKind {
    /// `get_vendor_object($name)` — resolve module-name candidates.
    fn for_vendor(vendor: &str) -> VendorKind {
        let parts: Vec<String> = vendor
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        let mut names: Vec<String> = Vec::new();
        names.push(
            parts
                .iter()
                .map(|p| capitalize(p))
                .collect::<Vec<_>>()
                .join(""),
        );
        names.push(
            parts
                .iter()
                .map(|p| capitalize(&p.to_lowercase()))
                .collect::<Vec<_>>()
                .join(""),
        );
        for v in [
            capitalize(vendor),
            capitalize(&vendor.to_lowercase()),
            vendor.to_string(),
            vendor.to_lowercase(),
        ] {
            if !names.contains(&v) {
                names.push(v);
            }
        }
        for name in names {
            match name.as_str() {
                "Debian" => return VendorKind::Debian,
                "Devuan" => return VendorKind::Devuan,
                "Ubuntu" => return VendorKind::Ubuntu,
                "Default" => return VendorKind::Default,
                _ => {}
            }
        }
        // No module found → Parent fallback or Default.
        if let Some(info) = get_vendor_info(Some(vendor)) {
            if let Some(parent) = info.fields.get("parent") {
                if !parent.is_empty() {
                    return VendorKind::for_vendor(parent);
                }
            }
        }
        VendorKind::Default
    }

    /// `get_vendor_object()` — current vendor or Default.
    fn current() -> VendorKind {
        match get_current_vendor() {
            Some(v) => VendorKind::for_vendor(&v),
            None => VendorKind::Default,
        }
    }
}

fn vendor_kind_cached() -> VendorKind {
    static CACHE: Mutex<Option<VendorKind>> = Mutex::new(None);
    let mut c = CACHE.lock().unwrap();
    if c.is_none() {
        let kind = VendorKind::current();
        // perl `get_vendor_object` resolves the winning module via
        // `require` inside eval — a successful (cold) require leaves
        // `$!` = 0 regardless of earlier file-test failures.
        let module = match kind {
            VendorKind::Debian => "Debian",
            VendorKind::Devuan => "Devuan",
            VendorKind::Ubuntu => "Ubuntu",
            VendorKind::Default => "Default",
        };
        sigmaos_dpkg_shlibs::perl_require(&format!("Dpkg::Vendor::{module}"));
        *c = Some(kind);
    }
    c.unwrap()
}

// ---------------------------------------------------------------------------
// Hook implementations — one fn per hook dpkg-source's module chain uses.
// ---------------------------------------------------------------------------

/// `package-keyrings` hook → list of keyring paths.
pub fn package_keyrings() -> Vec<String> {
    run_vendor_hook("package-keyrings")
}

/// `archive-keyrings` hook.
pub fn archive_keyrings() -> Vec<String> {
    run_vendor_hook("archive-keyrings")
}

/// `archive-keyrings-historic` hook.
pub fn archive_keyrings_historic() -> Vec<String> {
    run_vendor_hook("archive-keyrings-historic")
}

/// `builtin-build-depends` hook.
pub fn builtin_build_depends() -> Vec<String> {
    run_vendor_hook("builtin-build-depends")
}

/// `builtin-build-conflicts` hook.
pub fn builtin_build_conflicts() -> Vec<String> {
    run_vendor_hook("builtin-build-conflicts")
}

/// `run_vendor_hook($hook, ...)` for the list-returning hooks,
/// mirroring the Default/Debian/Devuan/Ubuntu run_hook dispatch.
pub fn run_vendor_hook(hook: &str) -> Vec<String> {
    match vendor_kind_cached() {
        VendorKind::Ubuntu => match hook {
            "package-keyrings" => vec![
                "/usr/share/keyrings/debian-keyring.gpg".into(),
                "/usr/share/keyrings/debian-nonupload.gpg".into(),
                "/usr/share/keyrings/debian-maintainers.gpg".into(),
                "/usr/share/keyrings/ubuntu-archive-keyring.gpg".into(),
            ],
            "archive-keyrings" => vec![
                "/usr/share/keyrings/debian-archive-keyring.gpg".into(),
                "/usr/share/keyrings/ubuntu-archive-keyring.gpg".into(),
            ],
            "archive-keyrings-historic" => vec![
                "/usr/share/keyrings/debian-archive-removed-keys.gpg".into(),
                "/usr/share/keyrings/ubuntu-archive-removed-keys.gpg".into(),
            ],
            "builtin-build-depends" => vec!["build-essential:native".into()],
            "builtin-build-conflicts" => vec![],
            _ => run_vendor_hook_debian(hook),
        },
        VendorKind::Debian => run_vendor_hook_debian(hook),
        VendorKind::Devuan => match hook {
            "package-keyrings" => vec![
                "/usr/share/keyrings/devuan-keyring.gpg".into(),
                "/usr/share/keyrings/devuan-maintainers.gpg".into(),
            ],
            "archive-keyrings" => vec!["/usr/share/keyrings/devuan-archive-keyring.gpg".into()],
            "archive-keyrings-historic" => {
                vec!["/usr/share/keyrings/devuan-archive-removed-keys.gpg".into()]
            }
            _ => vec![],
        },
        VendorKind::Default => vec![],
    }
}

/// `run_vendor_hook('before-source-build', $srcpkg)` — the object-param
/// hook. Only Ubuntu implements it (Maintainer/XSBC-Original-Maintainer
/// sanity check); Default/Devuan/Debian consume the param and return.
pub fn run_vendor_hook_before_source_build(pkg: &crate::package::Package) {
    if vendor_kind_cached() != VendorKind::Ubuntu {
        return;
    }
    let fields = &pkg.fields;
    let version = fields.get("Version").unwrap_or("");
    let maintainer = fields.get("Maintainer").unwrap_or("");
    // perl: defined Version && defined Maintainer && Version =~ /ubuntu/
    if version.is_empty() || maintainer.is_empty() || !version.contains("ubuntu") {
        return;
    }
    let maint_re = regex::Regex::new(r"(?i)(?:ubuntu|canonical)").unwrap();
    if !maint_re.is_match(maintainer) {
        let debemail = std::env::var("DEBEMAIL").unwrap_or_default();
        let is_ubuntu_email = !debemail.is_empty()
            && regex::Regex::new(r"\@(?:ubuntu|canonical)\.com")
                .unwrap()
                .is_match(&debemail);
        if is_ubuntu_email {
            proc::error(
                "Version number suggests Ubuntu changes, but Maintainer: does not have Ubuntu address",
            );
        } else {
            proc::warning(
                "Version number suggests Ubuntu changes, but Maintainer: does not have Ubuntu address",
            );
        }
    }
    // perl: unless ($fields->{'Original-Maintainer'}) — falsy check.
    let oom = fields.get("Original-Maintainer").unwrap_or("");
    if oom.is_empty() || oom == "0" {
        proc::warning(
            "Version number suggests Ubuntu changes, but there is no XSBC-Original-Maintainer field",
        );
    }
}

fn run_vendor_hook_debian(hook: &str) -> Vec<String> {
    match hook {
        "package-keyrings" => vec![
            "/usr/share/keyrings/debian-keyring.gpg".into(),
            "/usr/share/keyrings/debian-nonupload.gpg".into(),
            "/usr/share/keyrings/debian-maintainers.gpg".into(),
        ],
        "archive-keyrings" => vec!["/usr/share/keyrings/debian-archive-keyring.gpg".into()],
        "archive-keyrings-historic" => {
            vec!["/usr/share/keyrings/debian-archive-removed-keys.gpg".into()]
        }
        "builtin-build-depends" => vec!["build-essential:native".into()],
        "builtin-build-conflicts" => vec![],
        _ => vec![],
    }
}

/// `before-source-build` hook — Ubuntu maintainer/orig-mmaintainer
/// checks against the source stanza fields (`$srcpkg->{fields}`).
pub fn before_source_build(fields: &Control) {
    if vendor_kind_cached() != VendorKind::Ubuntu {
        return;
    }
    let get = |name: &str| -> Option<String> {
        fields
            .get(name)
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    };
    let (Some(version), Some(maintainer)) = (get("Version"), get("Maintainer")) else {
        return;
    };
    if !version.to_lowercase().contains("ubuntu") {
        return;
    }
    let m = maintainer.to_lowercase();
    if !m.contains("ubuntu") && !m.contains("canonical") {
        let debemail_bad = std::env::var("DEBEMAIL")
            .map(|e| !e.is_empty() && (e.ends_with("@ubuntu.com") || e.ends_with("@canonical.com")))
            .unwrap_or(false);
        if debemail_bad {
            proc::error(
                "Version number suggests Ubuntu changes, but Maintainer: does not have Ubuntu address",
            );
        }
        proc::warning(
            "Version number suggests Ubuntu changes, but Maintainer: does not have Ubuntu address",
        );
    }
    if get("Original-Maintainer").is_none() {
        proc::warning(
            "Version number suggests Ubuntu changes, but there is no XSBC-Original-Maintainer field",
        );
    }
}

/// `extend-patch-header` hook — appends vendor Bug-* trailer lines.
/// `ch_info` maps changelog-entry field names (e.g. "Closes",
/// "Changes") to values.
pub fn extend_patch_header(text: &mut String, ch_info: &HashMap<String, String>) {
    let closes = ch_info.get("Closes").cloned().unwrap_or_default();
    match vendor_kind_cached() {
        VendorKind::Debian | VendorKind::Ubuntu => {
            if !closes.is_empty() {
                for bug in closes.split_whitespace() {
                    *text += &format!("Bug-Debian: https://bugs.debian.org/{bug}\n");
                }
            }
            // Debian.pm: Dpkg::Vendor::Ubuntu::find_launchpad_closes(
            //   $ch_info->{'Changes'})
            let changes = ch_info.get("Changes").cloned().unwrap_or_default();
            for bug in find_launchpad_closes(&changes) {
                *text += &format!("Bug-Ubuntu: https://bugs.launchpad.net/bugs/{bug}\n");
            }
        }
        VendorKind::Devuan => {
            if !closes.is_empty() {
                for bug in closes.split_whitespace() {
                    *text += &format!("Bug-Devuan: https://bugs.devuan.org/{bug}\n");
                }
            }
        }
        VendorKind::Default => {}
    }
}

/// `Dpkg::Vendor::Ubuntu::find_launchpad_closes($changes)` — public.
pub fn find_launchpad_closes(changes: &str) -> Vec<u64> {
    // /lp:\s+\#\d+(?:,\s*\#\d+)*/gi then /\#?\s?(\d+)/g per match.
    let re = regex::Regex::new(r"(?i)lp:\s+#\d+(?:,\s*#\d+)*").unwrap();
    let num_re = regex::Regex::new(r"#?\s?(\d+)").unwrap();
    let mut set = std::collections::BTreeSet::new();
    for m in re.find_iter(changes) {
        for n in num_re.captures_iter(m.as_str()) {
            if let Ok(v) = n[1].parse::<u64>() {
                set.insert(v);
            }
        }
    }
    set.into_iter().collect()
}

/// `register-custom-fields` hook → field op lists
/// (["register", name, allowed_type], ["insert_after", type, ref, ...]).
pub fn register_custom_fields() -> Vec<Vec<String>> {
    match vendor_kind_cached() {
        VendorKind::Ubuntu => vec![
            vec![
                "register".into(),
                "Launchpad-Bugs-Fixed".into(),
                (crate::control::CTRL_FILE_CHANGES | crate::control::CTRL_CHANGELOG).to_string(),
            ],
            vec![
                "insert_after".into(),
                crate::control::CTRL_FILE_CHANGES.to_string(),
                "Closes".into(),
                "Launchpad-Bugs-Fixed".into(),
            ],
            vec![
                "insert_after".into(),
                crate::control::CTRL_CHANGELOG.to_string(),
                "Closes".into(),
                "Launchpad-Bugs-Fixed".into(),
            ],
        ],
        _ => vec![],
    }
}

/// `run_hook_field_ops()` — ops in the shape control.rs consumes.
pub fn run_hook_field_ops() -> Vec<Vec<String>> {
    register_custom_fields()
}

/// `post-process-changelog-entry` hook — Ubuntu adds
/// Launchpad-Bugs-Fixed from the Changes field.
pub fn post_process_changelog_entry(fields: &mut HashMap<String, String>) {
    if vendor_kind_cached() != VendorKind::Ubuntu {
        return;
    }
    let changes = fields.get("Changes").cloned().unwrap_or_default();
    let bugs = find_launchpad_closes(&changes);
    if !bugs.is_empty() {
        let joined = bugs
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        fields.insert("Launchpad-Bugs-Fixed".into(), joined);
    }
}

/// `update-buildprofiles` hook — Ubuntu ensures the `noudeb` profile.
pub fn update_buildprofiles(profiles: &mut Vec<String>) {
    if vendor_kind_cached() != VendorKind::Ubuntu {
        return;
    }
    if !profiles.iter().any(|p| p == "noudeb" || p == "!noudeb") {
        profiles.insert(0, "noudeb".into());
    } else {
        profiles.retain(|p| p != "!noudeb");
    }
}

/// `backport-version-regex` hook — Debian/Ubuntu (Devuan inherits
/// Debian): `~(bpo|deb)`.
pub fn backport_version_regex() -> Option<String> {
    match vendor_kind_cached() {
        VendorKind::Debian | VendorKind::Ubuntu => Some("~(bpo|deb)".into()),
        _ => None,
    }
}

/// `sanitize-environment` hook — Debian/Ubuntu: umask 0022 +
/// LC_COLLATE=C.UTF-8 for child processes.
pub fn sanitize_environment() {
    match vendor_kind_cached() {
        VendorKind::Debian | VendorKind::Ubuntu => {
            let _ = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
            std::env::set_var("LC_COLLATE", "C.UTF-8");
        }
        _ => {}
    }
}
