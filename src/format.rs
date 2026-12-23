//! `Dpkg::Source::Format` — parse/validate/format the
//! `debian/source/format` string ("1.0", "2.0", "3.0 (quilt)", ...).

use std::io::BufRead;

use crate::proc;

/// `Dpkg::Source::Format` object.
#[derive(Default)]
pub struct Format {
    pub major: Option<String>,
    pub minor: Option<String>,
    pub variant: Option<String>,
}

impl Format {
    /// `new(filename => ...)` or `new(format => ...)`.
    pub fn new() -> Self {
        Format::default()
    }

    /// `new(filename => $f)` — load + parse.
    pub fn from_file(filename: &str) -> Self {
        let mut f = Format::new();
        f.load(filename);
        f
    }

    /// `new(format => $fmt)` — validate + set.
    pub fn from_format(format: &str) -> Self {
        let mut f = Format::new();
        f.set(format);
        f
    }

    /// `set_from_parts($major[, $minor[, $variant]])` — no validation.
    pub fn set_from_parts(&mut self, major: &str, minor: Option<&str>, variant: Option<&str>) {
        self.major = Some(major.to_string());
        self.minor = Some(minor.unwrap_or("0").to_string());
        self.variant = variant.map(|s| s.to_string());
    }

    /// `set($format)` → (major, minor, variant); minor/variant may be
    /// None. Errors out on invalid format.
    pub fn set(&mut self, format: &str) -> (String, Option<String>, Option<String>) {
        let re = regex::Regex::new(r"^(\d+)(?:\.(\d+))?(?:\s+\(([a-z0-9]+)\))?$").unwrap();
        let caps = match re.captures(format) {
            Some(c) => c,
            None => proc::error(&proc::sprintf(
                "source package format '%s' is invalid",
                &[format],
            )),
        };
        let major = caps[1].to_string();
        let minor = caps.get(2).map(|m| m.as_str().to_string());
        let variant = caps.get(3).map(|m| m.as_str().to_string());
        self.set_from_parts(&major, minor.as_deref(), variant.as_deref());
        (major, minor, variant)
    }

    /// `get()` scalar — "major.minor (variant)".
    pub fn get(&self) -> String {
        let major = self.major.clone().unwrap_or_default();
        let minor = self.minor.clone().unwrap_or_else(|| "0".to_string());
        let mut format = format!("{major}.{minor}");
        if let Some(v) = &self.variant {
            format.push_str(&format!(" ({v})"));
        }
        format
    }

    /// `get()` list — (major, minor, variant).
    pub fn parts(&self) -> (Option<String>, Option<String>, Option<String>) {
        (self.major.clone(), self.minor.clone(), self.variant.clone())
    }

    /// `parse($fh, $desc)`.
    pub fn parse<R: BufRead>(&mut self, fh: &mut R, desc: &str) -> bool {
        let mut format = String::new();
        let n = fh.read_line(&mut format).unwrap_or(0);
        // perl chomp removes only the trailing $/ ("\n").
        if n > 0 && format.ends_with('\n') {
            format.pop();
        }
        if format.is_empty() {
            proc::error(&proc::sprintf("%s is empty", &[desc]));
        }
        self.set(&format);
        true
    }

    /// `load($filename, compression => 0)` — Format disables
    /// decompression (Interface::Storable load with compression=>0).
    pub fn load(&mut self, filename: &str) {
        if filename == "-" {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            self.parse(&mut lock, "<standard input>");
            return;
        }
        let data = match std::fs::read(filename) {
            Ok(b) => b,
            Err(e) => {
                sigmaos_dpkg_shlibs::set_errno(&e);
                proc::syserr(&format!("cannot read {filename}"));
            }
        };
        let cursor = std::io::Cursor::new(data);
        let mut reader = std::io::BufReader::new(cursor);
        self.parse(&mut reader, filename);
    }

    /// `output()` / `"$f"`.
    pub fn output(&self) -> String {
        format!("{}\n", self.get())
    }

    /// `save($filename)`.
    pub fn save(&self, filename: &str) {
        crate::functions::file_dump(filename, &self.output());
    }
}
