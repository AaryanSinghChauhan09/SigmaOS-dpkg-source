#![forbid(unsafe_code)]
//! SigmaOS-dpkg-source: `dpkg-source -b`-compatible Debian source
//! package builder. Reads `debian/source/format` (or infers 3.0
//! native/quilt from the changelog version), produces:
//!   native:  <pkg>_<version>.tar.xz  (whole tree) + <pkg>_<version>.dsc
//!   quilt:   <pkg>_<version>-debian.tar.xz + .dsc referencing
//!            <pkg>_<upstream>.orig.tar.*
//! .dsc matches real dpkg-source output: source-stanza field whitelist,
//! Package-List stanza, Checksums-Sha1/Sha256, Files (md5).

use flate2::write::GzEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    Io(String),
    Changelog(String),
    MissingTarball(String),
    Control(String),
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) | Self::Changelog(m) | Self::MissingTarball(m) | Self::Control(m) => {
                write!(f, "{}", m)
            }
        }
    }
}
impl std::error::Error for SourceError {}
impl From<std::io::Error> for SourceError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

// ---------- deb822 ----------

fn parse_deb822_stanzas(text: &str) -> Vec<Vec<(String, String)>> {
    let mut stanzas = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    let mut last: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                stanzas.push(std::mem::take(&mut cur));
            }
            last = None;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = last {
                cur[i].1.push('\n');
                cur[i].1.push_str(line.trim_start());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            cur.push((k.trim().to_string(), v.trim().to_string()));
            last = Some(cur.len() - 1);
        }
    }
    if !cur.is_empty() {
        stanzas.push(cur);
    }
    stanzas
}

fn get<'a>(stanza: &'a [(String, String)], key: &str) -> Option<&'a str> {
    stanza
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

// ---------- changelog head ----------

#[derive(Debug, Clone)]
pub struct ChangelogHead {
    pub package: String,
    pub version: String,
    pub distribution: String,
    pub urgency: String,
    pub maintainer: String,
    pub date: String,
}

pub fn parse_changelog_head(text: &str) -> Result<ChangelogHead, SourceError> {
    let mut lines = text.lines();
    let header = loop {
        match lines.next() {
            Some(l) if l.trim().is_empty() || l.starts_with('#') => continue,
            Some(l) => break l.trim().to_string(),
            None => return Err(SourceError::Changelog("empty changelog".into())),
        }
    };
    let open = header
        .find('(')
        .ok_or_else(|| SourceError::Changelog(format!("bad header: {}", header)))?;
    let close = header[open..]
        .find(')')
        .ok_or_else(|| SourceError::Changelog(format!("bad header: {}", header)))?
        + open;
    let package = header[..open].trim().to_string();
    let version = header[open + 1..close].trim().to_string();
    let rest = header[close + 1..].trim();
    let (dist, fields) = match rest.split_once(';') {
        Some((d, f)) => (d.trim().to_string(), f),
        None => (rest.to_string(), ""),
    };
    let mut urgency = String::new();
    for kv in fields.split(';') {
        if let Some((k, v)) = kv.split_once('=') {
            if k.trim() == "urgency" {
                urgency = v.trim().to_string();
            }
        }
    }
    let mut maintainer = String::new();
    let mut date = String::new();
    for line in lines {
        let t = line.trim_end();
        if let Some(rest) = t.trim_start().strip_prefix("-- ") {
            let mut parts = rest.splitn(2, "  ");
            maintainer = parts.next().unwrap_or("").trim().to_string();
            date = parts.next().unwrap_or("").trim().to_string();
            break;
        }
        if !t.starts_with(' ')
            && !t.starts_with('\t')
            && !t.trim().is_empty()
            && t.contains('(')
            && !t.trim_start().starts_with("-- ")
        {
            break;
        }
    }
    Ok(ChangelogHead {
        package,
        version,
        distribution: dist,
        urgency,
        maintainer,
        date,
    })
}

/// Split Debian version into (upstream, revision). No '-' → native.
pub fn split_version(v: &str) -> (String, Option<String>) {
    match v.rsplit_once('-') {
        Some((up, rev)) if !rev.is_empty() => (up.to_string(), Some(rev.to_string())),
        _ => (v.to_string(), None),
    }
}

/// Version as it appears in artifact filenames: the epoch (`N:`) is
/// stripped — real dpkg-source never puts `:` in .dsc/tarball names
/// (`1:2.0-1` → `2.0-1`), while the .dsc `Version:` field keeps it.
pub fn filename_version(v: &str) -> &str {
    match v.find(':') {
        Some(i) if v[..i].chars().all(|c| c.is_ascii_digit()) && i > 0 => &v[i + 1..],
        _ => v,
    }
}

// ---------- tar writer ----------

fn write_octal(field: &mut [u8], v: u64) {
    let width = field.len();
    let s = format!("{:0width$o}", v, width = width - 1);
    let bytes = s.as_bytes();
    let end = width - 1;
    let start = end.saturating_sub(bytes.len());
    field[start..end].copy_from_slice(&bytes[..end - start]);
    field[end] = 0;
}

fn tar_header(name: &str, size: usize, mode: u32, mtime: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    let n = name.as_bytes();
    let nlen = n.len().min(100);
    h[0..nlen].copy_from_slice(&n[..nlen]);
    write_octal(&mut h[100..108], mode as u64);
    write_octal(&mut h[108..116], 0);
    write_octal(&mut h[116..124], 0);
    write_octal(&mut h[124..136], size as u64);
    write_octal(&mut h[136..148], mtime);
    h[156] = b'0';
    for b in &mut h[148..156] {
        *b = b' ';
    }
    h[257..262].copy_from_slice(b"ustar");
    h[262] = 0;
    h[263..265].copy_from_slice(b"00");
    let chksum: u64 = h.iter().map(|b| *b as u64).sum();
    let cs = format!("{:06o}\0 ", chksum);
    h[148..156].copy_from_slice(cs.as_bytes());
    h
}

/// Symlink member header: typeflag '2', size 0, target in the linkname
/// field (offset 157, 100 bytes — longer targets are rejected rather
/// than silently truncated like a regular-file name would be).
fn tar_symlink_header(
    name: &str,
    linkname: &str,
    mode: u32,
    mtime: u64,
) -> Result<[u8; 512], SourceError> {
    if linkname.len() > 100 {
        return Err(SourceError::Control(format!(
            "symlink target too long for tar header: {linkname}"
        )));
    }
    let mut h = tar_header(name, 0, mode, mtime);
    h[156] = b'2';
    h[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    // recompute checksum with the linkname field populated
    for b in &mut h[148..156] {
        *b = b' ';
    }
    let chksum: u64 = h.iter().map(|b| *b as u64).sum();
    let cs = format!("{:06o}\0 ", chksum);
    h[148..156].copy_from_slice(cs.as_bytes());
    Ok(h)
}

/// Emit one tar member for `abs`: symlinks stay symlinks (typeflag '2'),
/// everything else is stored as a regular file with its contents.
fn tar_member(arcname: &str, abs: &Path, mode: u32, mtime: u64) -> Result<Vec<u8>, SourceError> {
    if fs::symlink_metadata(abs)?.file_type().is_symlink() {
        let target = fs::read_link(abs)?;
        let t = target.to_string_lossy().into_owned();
        let h = tar_symlink_header(arcname, &t, 0o777, mtime)?;
        return Ok(h.to_vec());
    }
    let data = fs::read(abs)?;
    let mut out = tar_header(arcname, data.len(), mode, mtime).to_vec();
    out.extend_from_slice(&data);
    out.extend(std::iter::repeat_n(0u8, (512 - (data.len() % 512)) % 512));
    Ok(out)
}

/// xz-compressed ustar tarball. `prefix_map` maps archive path → fs path;
/// arcname is the key (e.g. "realpkg/debian/control").
fn build_tarball_xz(entries: &[(String, PathBuf, u32, u64)]) -> Result<Vec<u8>, SourceError> {
    let mut tar = Vec::new();
    for (arcname, abs, mode, mtime) in entries {
        tar.extend_from_slice(&tar_member(arcname, abs, *mode, *mtime)?);
    }
    tar.extend_from_slice(&vec![0u8; 1024]);
    let mut xz = xz2::write::XzEncoder::new(Vec::new(), 6);
    xz.write_all(&tar)?;
    Ok(xz.finish()?)
}

/// gzip-compressed tarball (kept for API compat / --gzip option later).
#[allow(dead_code)]
fn build_tarball_gz(entries: &[(String, PathBuf, u32, u64)]) -> Result<Vec<u8>, SourceError> {
    let mut tar = Vec::new();
    for (arcname, abs, mode, mtime) in entries {
        tar.extend_from_slice(&tar_member(arcname, abs, *mode, *mtime)?);
    }
    tar.extend_from_slice(&vec![0u8; 1024]);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar)?;
    Ok(gz.finish()?)
}

fn collect_tree(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), SourceError> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        let ft = e.file_type()?;
        if ft.is_dir() {
            // Skip VCS metadata — real dpkg-source excludes it.
            let n = e.file_name().to_string_lossy().to_string();
            if matches!(n.as_str(), ".git" | ".hg" | ".svn" | ".pc") {
                continue;
            }
            collect_tree(root, &p, out)?;
        } else if ft.is_file() || ft.is_symlink() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

fn file_mode(p: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if p.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
        {
            return 0o755;
        }
    }
    0o644
}

fn file_mtime(p: &Path) -> u64 {
    p.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------- checksums ----------

fn md5_hex(data: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------- .dsc ----------

#[derive(Debug)]
pub struct DscResult {
    pub dsc_path: PathBuf,
    pub tarball: PathBuf,
    pub orig_tarball: Option<PathBuf>,
    pub dsc_text: String,
    pub format: String,
}

/// Source-stanza fields copied verbatim into the .dsc (matches real
/// dpkg-source whitelist).
const DSC_SOURCE_FIELDS: &[&str] = &[
    "Maintainer",
    "Uploaders",
    "Standards-Version",
    "Build-Depends",
    "Build-Depends-Indep",
    "Build-Depends-Arch",
    "Rules-Requires-Root",
    "Rules-Requires",
    "Homepage",
    "Description",
];

/// Determine source format: debian/source/format file wins; else infer
/// from version (no debian revision → 3.0 native; else 3.0 quilt).
pub fn source_format(debian_dir: &Path, version: &str) -> String {
    let fmt_path = debian_dir.join("source/format");
    if let Ok(t) = fs::read_to_string(&fmt_path) {
        let first = t.lines().next().unwrap_or("").trim().to_string();
        if !first.is_empty() && !first.starts_with('#') {
            return first;
        }
    }
    let (_, rev) = split_version(version);
    if rev.is_none() {
        "3.0 (native)".to_string()
    } else {
        "3.0 (quilt)".to_string()
    }
}

pub fn build_source_package(src_dir: &Path, out_dir: &Path) -> Result<DscResult, SourceError> {
    // Canonicalize so parent-dir lookups (orig tarball search, default
    // output dir) work when the caller passes "." or a relative path.
    let src_dir = src_dir.canonicalize()?;
    let debian_dir = src_dir.join("debian");
    if !debian_dir.is_dir() {
        return Err(SourceError::Control(format!(
            "{}: no debian/ directory",
            src_dir.display()
        )));
    }
    let cl_path = debian_dir.join("changelog");
    let cl = fs::read_to_string(&cl_path)
        .map_err(|e| SourceError::Changelog(format!("{}: {}", cl_path.display(), e)))?;
    let head = parse_changelog_head(&cl)?;
    let fmt = source_format(&debian_dir, &head.version);
    let is_native = fmt.contains("native");
    let is_quilt = fmt.contains("quilt");
    if !is_native && !is_quilt {
        return Err(SourceError::Control(format!(
            "unsupported source format '{}' (only 3.0 native/quilt)",
            fmt
        )));
    }

    let control_path = debian_dir.join("control");
    let control_text = fs::read_to_string(&control_path)
        .map_err(|e| SourceError::Control(format!("{}: {}", control_path.display(), e)))?;
    let stanzas = parse_deb822_stanzas(&control_text);
    if stanzas.is_empty() {
        return Err(SourceError::Control("debian/control is empty".into()));
    }
    let source_stanza = &stanzas[0];
    // Binary stanzas → Package-List + Binary field.
    let src_section = get(source_stanza, "Section").unwrap_or("");
    let src_priority = get(source_stanza, "Priority").unwrap_or("");
    let bin_full: Vec<(String, String, String, String)> = stanzas
        .iter()
        .skip(1)
        .filter_map(|s| {
            Some((
                get(s, "Package")?.to_string(),
                get(s, "Section")
                    .or(Some(src_section))
                    .unwrap_or("")
                    .to_string(),
                get(s, "Priority")
                    .or(Some(src_priority))
                    .unwrap_or("")
                    .to_string(),
                get(s, "Architecture").unwrap_or("all").to_string(),
            ))
        })
        .collect();

    fs::create_dir_all(out_dir)?;

    // Artifact filenames use the epoch-stripped version.
    let fnver = filename_version(&head.version).to_string();

    // ---- tarball ----
    let (tarball_name, tarball_bytes, orig_path) = if is_native {
        // Whole source tree under <basename>/ prefix.
        let base = src_dir
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "source".to_string());
        let mut files = Vec::new();
        collect_tree(&src_dir, &src_dir, &mut files)?;
        let mut entries = Vec::new();
        for (rel, abs) in files {
            let arc = format!("{}/{}", base, rel);
            let mode = file_mode(&abs);
            let mt = file_mtime(&abs);
            entries.push((arc, abs, mode, mt));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let name = format!("{}_{}.tar.xz", head.package, fnver);
        (name, build_tarball_xz(&entries)?, None)
    } else {
        // debian/ dir only, `debian/` prefix (no `./` — matches real
        // dpkg-source member names).
        let mut files = Vec::new();
        collect_tree(&debian_dir, &debian_dir, &mut files)?;
        let mut entries = Vec::new();
        for (rel, abs) in files {
            let arc = format!("debian/{}", rel);
            let mode = file_mode(&abs);
            let mt = file_mtime(&abs);
            entries.push((arc, abs, mode, mt));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        // Real name: <pkg>_<version>.debian.tar.xz (dot before
        // "debian", full epoch-stripped version).
        let name = format!("{}_{}.debian.tar.xz", head.package, fnver);
        (name, build_tarball_xz(&entries)?, None)
    };

    // orig tarball for quilt — real dpkg-source looks in the parent
    // directory of the source tree; accept src_dir as a fallback.
    let orig_path = if is_quilt {
        let (upstream, _) = split_version(&head.version);
        let up_nom = filename_version(&upstream);
        let needle = format!("{}_{}.orig.tar.", head.package, up_nom);
        let mut found = None;
        for dir in [
            src_dir.parent().unwrap_or(&src_dir).to_path_buf(),
            src_dir.to_path_buf(),
        ] {
            if let Ok(rd) = fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_string();
                    if n.starts_with(&needle) {
                        found = Some(e.path());
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        match found {
            Some(p) => Some(p),
            None => {
                return Err(SourceError::MissingTarball(format!(
                    "no orig tarball matching {}* in {} or parent",
                    needle,
                    src_dir.display()
                )))
            }
        }
    } else {
        orig_path
    };

    let tarball_path = out_dir.join(&tarball_name);
    fs::write(&tarball_path, &tarball_bytes)?;

    // ---- .dsc ----
    let mut d = String::new();
    d.push_str(&format!("Format: {}\n", fmt));
    d.push_str(&format!("Source: {}\n", head.package));
    if !bin_full.is_empty() {
        let names: Vec<&str> = bin_full.iter().map(|b| b.0.as_str()).collect();
        d.push_str(&format!("Binary: {}\n", names.join(" ")));
    }
    // Architecture: unique binary arches (or "all").
    let mut arches: Vec<&str> = bin_full.iter().map(|b| b.3.as_str()).collect();
    arches.sort();
    arches.dedup();
    d.push_str(&format!("Architecture: {}\n", arches.join(" ")));
    d.push_str(&format!("Version: {}\n", head.version));
    // Source-stanza whitelist fields in canonical order (matches real
    // dpkg-source: Maintainer, Standards-Version, Build-Depends, ...).
    for want in DSC_SOURCE_FIELDS {
        if let Some((_, v)) = source_stanza
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(want))
        {
            d.push_str(&format!("{}: {}\n", want, v));
        }
    }
    // Vcs-* and Rules-Requires* extras not in the fixed list.
    for (k, v) in source_stanza {
        let extra = (k.starts_with("Vcs-") || k.starts_with("Rules-Requires"))
            && !DSC_SOURCE_FIELDS.iter().any(|f| k.eq_ignore_ascii_case(f));
        if extra {
            d.push_str(&format!("{}: {}\n", k, v));
        }
    }
    // Package-List: ` name deb section priority arch=arches`
    if !bin_full.is_empty() {
        d.push_str("Package-List:\n");
        for (name, section, priority, arch) in &bin_full {
            d.push_str(&format!(
                " {} deb {} {} arch={}\n",
                name, section, priority, arch
            ));
        }
    }
    // Tarballs list: orig first, then debian/native.
    struct TEntry {
        name: String,
        path: PathBuf,
    }
    let mut tents = Vec::new();
    if let Some(op) = &orig_path {
        tents.push(TEntry {
            name: op.file_name().unwrap().to_string_lossy().to_string(),
            path: op.clone(),
        });
    }
    tents.push(TEntry {
        name: tarball_name.clone(),
        path: tarball_path.clone(),
    });
    d.push_str("Checksums-Sha1:\n");
    for t in &tents {
        let data = fs::read(&t.path)?;
        d.push_str(&format!(" {} {} {}\n", sha1_hex(&data), data.len(), t.name));
    }
    d.push_str("Checksums-Sha256:\n");
    for t in &tents {
        let data = fs::read(&t.path)?;
        d.push_str(&format!(
            " {} {} {}\n",
            sha256_hex(&data),
            data.len(),
            t.name
        ));
    }
    d.push_str("Files:\n");
    for t in &tents {
        let data = fs::read(&t.path)?;
        d.push_str(&format!(" {} {} {}\n", md5_hex(&data), data.len(), t.name));
    }

    let dsc_name = format!("{}_{}.dsc", head.package, fnver);
    let dsc_path = out_dir.join(&dsc_name);
    fs::write(&dsc_path, &d)?;

    Ok(DscResult {
        dsc_path,
        tarball: tarball_path,
        orig_tarball: orig_path,
        dsc_text: d,
        format: fmt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrange_version_act_split_assert() {
        assert_eq!(split_version("1.0-1"), ("1.0".into(), Some("1".into())));
        assert_eq!(split_version("1:2.0-1"), ("1:2.0".into(), Some("1".into())));
        assert_eq!(split_version("2.0"), ("2.0".into(), None));
    }

    #[test]
    fn arrange_changelog_act_parse_assert() {
        let t = "hello (1.0) unstable; urgency=low\n\n  * x\n\n -- A <a@b>  Mon, 01 Jan 2024 00:00:00 +0000\n";
        let h = parse_changelog_head(t).unwrap();
        assert_eq!(h.package, "hello");
        assert_eq!(h.maintainer, "A <a@b>");
    }

    #[test]
    fn arrange_native_act_build_assert_real_dsc_extractable() {
        let dir = std::env::temp_dir().join(format!("ds-{}", std::process::id()));
        let src = dir.join("hello-1.0");
        let deb = src.join("debian");
        fs::create_dir_all(deb.join("source")).unwrap();
        fs::write(deb.join("changelog"), "hello (1.0) unstable; urgency=low\n\n  * native\n\n -- A <a@b>  Mon, 01 Jan 2024 00:00:00 +0000\n").unwrap();
        fs::write(
            deb.join("control"),
            "Source: hello\nSection: utils\nPriority: optional\nMaintainer: A <a@b>\nStandards-Version: 4.6.0\nBuild-Depends: debhelper\n\nPackage: hello\nArchitecture: all\nSection: utils\nPriority: optional\nDescription: hi\n x\n",
        )
        .unwrap();
        fs::write(deb.join("rules"), "#!/usr/bin/make -f\n").unwrap();
        fs::write(deb.join("source/format"), "3.0 (native)\n").unwrap();
        fs::write(src.join("main.c"), "int main(){}\n").unwrap();
        let out = dir.join("out");
        let r = build_source_package(&src, &out).unwrap();
        assert_eq!(r.format, "3.0 (native)");
        assert!(r
            .tarball
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".tar.xz"));
        assert!(r.dsc_text.contains("Format: 3.0 (native)"));
        assert!(r.dsc_text.contains("Package-List:"));
        assert!(r.dsc_text.contains(" hello deb utils optional arch=all"));
        assert!(r.dsc_text.contains("Checksums-Sha1:"));
        assert!(r.dsc_text.contains("Checksums-Sha256:"));
        assert!(r.dsc_text.contains("Files:"));
        assert!(r.dsc_text.contains("Standards-Version: 4.6.0"));
        assert!(r.dsc_text.contains("Build-Depends: debhelper"));
        // .dsc field order matches real dpkg-source
        let pos = |needle: &str| r.dsc_text.find(needle).unwrap();
        assert!(
            pos("Format:") < pos("Source:")
                && pos("Source:") < pos("Binary:")
                && pos("Binary:") < pos("Architecture:")
                && pos("Architecture:") < pos("Version:")
                && pos("Version:") < pos("Maintainer:")
                && pos("Maintainer:") < pos("Package-List:")
                && pos("Package-List:") < pos("Checksums-Sha1:")
                && pos("Checksums-Sha1:") < pos("Checksums-Sha256:")
                && pos("Checksums-Sha256:") < pos("Files:")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_quilt_act_build_assert_orig_and_debian_tar() {
        let dir = std::env::temp_dir().join(format!("dsq-{}", std::process::id()));
        let src = dir.join("pkg-1.0");
        let deb = src.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(deb.join("changelog"), "pkg (1.0-1) unstable; urgency=low\n\n  * rev\n\n -- A <a@b>  Mon, 01 Jan 2024 00:00:00 +0000\n").unwrap();
        fs::write(deb.join("control"), "Source: pkg\nSection: utils\n\nPackage: pkg\nArchitecture: amd64\nSection: utils\nPriority: optional\nDescription: p\n x\n").unwrap();
        let orig = src.join("pkg_1.0.orig.tar.xz");
        fs::write(&orig, b"fake-orig").unwrap();
        let out = dir.join("out");
        let r = build_source_package(&src, &out).unwrap();
        assert_eq!(r.format, "3.0 (quilt)");
        assert!(r
            .tarball
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".debian.tar.xz"));
        assert!(r.dsc_text.contains("pkg_1.0.orig.tar.xz"));
        assert!(r.dsc_text.contains(" pkg deb utils optional arch=amd64"));
        // verify tarball contains debian/ entries (no ./ prefix)
        let t = std::process::Command::new("tar")
            .arg("tJf")
            .arg(&r.tarball)
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&t.stdout);
        assert!(listing.contains("debian/control"));
        assert!(!listing.contains("./debian/control"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_epoch_act_build_assert_epoch_stripped_filenames() {
        // Real dpkg-source strips the epoch from artifact filenames
        // (pkge 1:2.0-1 → pkge_2.0.orig.tar.*, pkge_2.0-1.debian.tar.xz,
        // pkge_2.0-1.dsc) while Version: keeps the epoch.
        let dir = std::env::temp_dir().join(format!("dse-{}", std::process::id()));
        let src = dir.join("pkge-1.0");
        let deb = src.join("debian");
        fs::create_dir_all(deb.join("source")).unwrap();
        fs::write(deb.join("changelog"), "pkge (1:2.0-1) unstable; urgency=low\n\n  * epoch\n\n -- A <a@b>  Mon, 01 Jan 2024 00:00:00 +0000\n").unwrap();
        fs::write(deb.join("control"), "Source: pkge\nSection: utils\n\nPackage: pkge\nArchitecture: amd64\nDescription: p\n x\n").unwrap();
        fs::write(deb.join("source/format"), "3.0 (quilt)\n").unwrap();
        // orig tarball in the parent dir, epoch-stripped name
        fs::write(dir.join("pkge_2.0.orig.tar.gz"), b"fake-orig").unwrap();
        let out = dir.join("out");
        let r = build_source_package(&src, &out).unwrap();
        let tar_name = r.tarball.file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(tar_name, "pkge_2.0-1.debian.tar.xz");
        assert_eq!(
            r.dsc_path.file_name().unwrap().to_string_lossy(),
            "pkge_2.0-1.dsc"
        );
        assert!(r.dsc_text.contains("Version: 1:2.0-1"));
        assert!(r.dsc_text.contains("pkge_2.0.orig.tar.gz"));
        assert!(!r.dsc_text.contains("1:2.0.orig"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_symlink_act_build_assert_preserved() {
        // Symlinks must stay symlinks in the tarball (typeflag '2'),
        // not be dereferenced into regular files.
        let dir = std::env::temp_dir().join(format!("dss-{}", std::process::id()));
        let src = dir.join("hello-1.0");
        let deb = src.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(deb.join("changelog"), "hello (1.0) unstable; urgency=low\n\n  * native\n\n -- A <a@b>  Mon, 01 Jan 2024 00:00:00 +0000\n").unwrap();
        fs::write(deb.join("control"), "Source: hello\nSection: utils\nMaintainer: A <a@b>\n\nPackage: hello\nArchitecture: all\nDescription: hi\n x\n").unwrap();
        fs::create_dir_all(deb.join("source")).unwrap();
        fs::write(deb.join("source/format"), "3.0 (native)\n").unwrap();
        fs::write(src.join("real.txt"), "data\n").unwrap();
        std::os::unix::fs::symlink("real.txt", src.join("link.txt")).unwrap();
        let r = build_source_package(&src, &dir.join("out")).unwrap();
        let t = std::process::Command::new("tar")
            .arg("tvf")
            .arg(&r.tarball)
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&t.stdout);
        assert!(
            listing.contains("link.txt -> real.txt"),
            "symlink not preserved: {listing}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_quilt_no_orig_act_build_assert_error() {
        let dir = std::env::temp_dir().join(format!("dsq2-{}", std::process::id()));
        let src = dir.join("pkg-1.0");
        let deb = src.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(deb.join("changelog"), "pkg (1.0-1) unstable; urgency=low\n\n  * rev\n\n -- A <a@b>  Mon, 01 Jan 2024 00:00:00 +0000\n").unwrap();
        fs::write(
            deb.join("control"),
            "Source: pkg\n\nPackage: pkg\nArchitecture: amd64\nDescription: p\n x\n",
        )
        .unwrap();
        assert!(matches!(
            build_source_package(&src, &dir.join("out")),
            Err(SourceError::MissingTarball(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
