//! `Dpkg::Checksums` — store/verify/export file checksums.
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Checksums.pm`: md5/sha1/sha256
//! digests keyed by public name, `Files`-field (md5) interop, size
//! tracking, and conflict detection on re-add.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;

use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;

use crate::control::Control;
use crate::proc;
use sigmaos_dpkg_shlibs as dp;

struct Alg {
    /// Digest:: algorithm name (perl `name` property).
    digest: &'static str,
    /// regex describing the hex string.
    regex: &'static str,
    /// considered cryptographically strong.
    strong: bool,
}

const ALGS: &[(&str, Alg)] = &[
    (
        "md5",
        Alg {
            digest: "MD5",
            regex: "[0-9a-f]{32}",
            strong: false,
        },
    ),
    (
        "sha1",
        Alg {
            digest: "SHA-1",
            regex: "[0-9a-f]{40}",
            strong: false,
        },
    ),
    (
        "sha256",
        Alg {
            digest: "SHA-256",
            regex: "[0-9a-f]{64}",
            strong: true,
        },
    ),
];

/// `checksums_get_list()` — sorted algorithm names.
pub fn checksums_get_list() -> Vec<&'static str> {
    let mut v: Vec<&str> = ALGS.iter().map(|(n, _)| *n).collect();
    v.sort();
    v
}

/// `checksums_is_supported($alg)` — case-insensitive.
pub fn checksums_is_supported(alg: &str) -> bool {
    ALGS.iter().any(|(n, _)| *n == alg.to_lowercase())
}

fn alg_regex(alg: &str) -> &'static str {
    let key = alg.to_lowercase();
    ALGS.iter()
        .find(|(n, _)| *n == key)
        .map(|(_, a)| a.regex)
        .unwrap_or("(?!)")
}

fn hex_digest(digest_name: &str, mut data: impl Read) -> String {
    let mut buf = [0u8; 8192];
    match digest_name {
        "MD5" => {
            let mut h = Md5::new();
            loop {
                match data.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => h.update(&buf[..n]),
                    Err(_) => break,
                }
            }
            format!("{:x}", h.finalize())
        }
        "SHA-1" => {
            let mut h = Sha1::new();
            loop {
                match data.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => h.update(&buf[..n]),
                    Err(_) => break,
                }
            }
            format!("{:x}", h.finalize())
        }
        _ => {
            let mut h = Sha256::new();
            loop {
                match data.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => h.update(&buf[..n]),
                    Err(_) => break,
                }
            }
            format!("{:x}", h.finalize())
        }
    }
}

/// `Dpkg::Checksums` object.
#[derive(Default)]
pub struct Checksums {
    /// files in insertion order.
    files: Vec<String>,
    /// file → alg → hex digest.
    checksums: HashMap<String, HashMap<String, String>>,
    /// file → size.
    size: HashMap<String, u64>,
}

impl Checksums {
    /// `Dpkg::Checksums->new()`.
    pub fn new() -> Self {
        Checksums::default()
    }

    /// `reset()`.
    pub fn reset(&mut self) {
        self.files.clear();
        self.checksums.clear();
        self.size.clear();
    }

    /// `add_from_file($file, key => ..., checksums => [...], update => ...)`.
    pub fn add_from_file(&mut self, file: &str, key: Option<&str>, update: bool) {
        let key = key.unwrap_or(file).to_string();
        if !self.size.contains_key(&key) {
            self.files.push(key.clone());
        }
        let meta = match std::fs::metadata(file) {
            Ok(m) => m,
            Err(e) => {
                dp::set_errno(&e);
                proc::syserr(&proc::sprintf("cannot fstat file %s", &[file]));
            }
        };
        let size = meta.len();
        if !update && self.size.get(&key) != Some(&size) && self.size.contains_key(&key) {
            proc::error(&proc::sprintf(
                "file %s has size %u instead of expected %u",
                &[file, &size.to_string(), &self.size[&key].to_string()],
            ));
        }
        self.size.insert(key.clone(), size);

        for (alg, spec) in ALGS {
            let fh = match File::open(file) {
                Ok(f) => {
                    // perl `open` succeeds but leaves `$!` = ENOTTY;
                    // the following `read`s reset it to 0.
                    dp::set_errno(&std::io::Error::from_raw_os_error(25));
                    f
                }
                Err(e) => {
                    dp::set_errno(&e);
                    proc::syserr(&proc::sprintf("cannot open file %s", &[file]));
                }
            };
            let newsum = hex_digest(spec.digest, fh);
            dp::set_errno(&std::io::Error::from_raw_os_error(0));
            if !update {
                if let Some(old) = self.checksums.get(&key).and_then(|m| m.get(*alg)) {
                    if old != &newsum {
                        proc::error(&proc::sprintf(
                            "file %s has checksum %s instead of expected %s (algorithm %s)",
                            &[file, &newsum, old, alg],
                        ));
                    }
                }
            }
            self.checksums
                .entry(key.clone())
                .or_default()
                .insert((*alg).to_string(), newsum);
        }
    }

    /// `add_from_string($alg, $fieldtext, update => ...)`.
    pub fn add_from_string(&mut self, alg: &str, fieldtext: &str, update: bool) {
        let alg = alg.to_lowercase();
        let regex_src = alg_regex(&alg);
        let line_re = regex::Regex::new(&format!(
            r"^({regex_src})\s+(\d+)\s+([0-9a-zA-Z][-+:.,=0-9a-zA-Z_~]+)$"
        ))
        .unwrap();
        // perl: split /\n */ — separators are newline + following spaces.
        let sep = regex::Regex::new(r"\n *").unwrap();
        for checksum in sep.split(fieldtext) {
            if checksum.is_empty() {
                continue;
            }
            let c = checksum;
            let caps = match line_re.captures(c) {
                Some(c) => c,
                None => proc::error(&proc::sprintf(
                    "invalid line in %s checksums string: %s",
                    &[&alg, c],
                )),
            };
            let sum = caps[1].to_string();
            let size: u64 = caps[2].parse().unwrap_or(0);
            let file = caps[3].to_string();
            if !update {
                if let Some(old) = self.checksums.get(&file).and_then(|m| m.get(&alg)) {
                    if old != &sum {
                        proc::error(&proc::sprintf(
                            "conflicting checksums '%s' and '%s' for file '%s'",
                            &[old, &sum, &file],
                        ));
                    }
                }
                if self.size.contains_key(&file) && self.size[&file] != size {
                    proc::error(&proc::sprintf(
                        "conflicting file sizes '%u' and '%u' for file '%s'",
                        &[&self.size[&file].to_string(), &size.to_string(), &file],
                    ));
                }
            }
            if !self.size.contains_key(&file) {
                self.files.push(file.clone());
            }
            self.checksums
                .entry(file.clone())
                .or_default()
                .insert(alg.clone(), sum);
            self.size.insert(file, size);
        }
    }

    /// `add_from_control($control, use_files_for_md5 => ...)`.
    pub fn add_from_control(&mut self, control: &Control, use_files_for_md5: bool) {
        for alg in checksums_get_list() {
            // perl builds "Checksums-$alg" with the lowercase name;
            // Control field access is case-insensitive.
            let mut key = format!("Checksums-{alg}");
            if use_files_for_md5 && alg == "md5" {
                key = "Files".to_string();
            }
            if let Some(v) = control.get(&key) {
                self.add_from_string(alg, v, false);
            }
        }
    }

    /// `get_files()`.
    pub fn get_files(&self) -> &[String] {
        &self.files
    }

    /// `has_file($file)`.
    pub fn has_file(&self, file: &str) -> bool {
        self.size.contains_key(file)
    }

    /// `remove_file($file)`.
    pub fn remove_file(&mut self, file: &str) {
        if !self.has_file(file) {
            return;
        }
        self.checksums.remove(file);
        self.size.remove(file);
        self.files.retain(|f| f != file);
    }

    /// `get_checksum($file, $alg)` — alg None → whole map clone.
    pub fn get_checksum(&self, file: &str, alg: Option<&str>) -> Option<HashMap<String, String>> {
        let m = self.checksums.get(file)?;
        match alg {
            Some(a) => {
                let mut r = HashMap::new();
                if let Some(v) = m.get(&a.to_lowercase()) {
                    r.insert(a.to_lowercase(), v.clone());
                }
                Some(r)
            }
            None => Some(m.clone()),
        }
    }

    /// `get_checksum` single-value convenience.
    pub fn checksum_of(&self, file: &str, alg: &str) -> Option<&str> {
        self.checksums
            .get(file)
            .and_then(|m| m.get(&alg.to_lowercase()))
            .map(|s| s.as_str())
    }

    /// `get_size($file)`.
    pub fn get_size(&self, file: &str) -> Option<u64> {
        self.size.get(file).copied()
    }

    /// `has_strong_checksums($file)`.
    pub fn has_strong_checksums(&self, file: &str) -> bool {
        for (alg, spec) in ALGS {
            if spec.strong && self.checksum_of(file, alg).is_some() {
                return true;
            }
        }
        false
    }

    /// `export_to_string($alg)` — leading-\n joined "sum size file".
    pub fn export_to_string(&self, alg: &str) -> String {
        let alg = alg.to_lowercase();
        let mut res = String::new();
        for file in &self.files {
            let sum = match self.checksums.get(file).and_then(|m| m.get(&alg)) {
                Some(s) => s,
                None => continue,
            };
            let size = match self.size.get(file) {
                Some(s) => *s,
                None => continue,
            };
            res.push_str(&format!("\n{sum} {size} {file}"));
        }
        res
    }

    /// `export_to_control($control, use_files_for_md5 => ...)`.
    pub fn export_to_control(&mut self, control: &mut Control, use_files_for_md5: bool) {
        for alg in checksums_get_list() {
            let mut key = format!("Checksums-{alg}");
            if use_files_for_md5 && alg == "md5" {
                key = "Files".to_string();
            }
            let v = self.export_to_string(alg);
            control.set(&key, &v);
        }
    }
}
