//! `Dpkg::Substvars` port — substitution variable store with
//! USED/AUTO/AGED/OPT/DEEP attributes.

use std::collections::HashMap;
use std::fs;

use sigmaos_dpkg_architecture as arch;
use sigmaos_dpkg_checkbuilddeps as cbd;

use crate::proc;
use crate::vendor;

const MAX_SUBSTS: usize = 50;

pub const ATTR_USED: u32 = 1;
pub const ATTR_AUTO: u32 = 2;
pub const ATTR_AGED: u32 = 4;
pub const ATTR_OPT: u32 = 8;
pub const ATTR_DEEP: u32 = 16;

#[derive(Clone)]
pub struct Substvars {
    vars: HashMap<String, String>,
    attr: HashMap<String, u32>,
    pub msg_prefix: String,
}

impl Substvars {
    /// `Dpkg::Substvars->new($file)` — defaults + optional load.
    pub fn new(file: Option<&str>) -> Self {
        let mut vars: HashMap<String, String> = HashMap::new();
        vars.insert("Newline".into(), "\n".into());
        vars.insert("Space".into(), " ".into());
        vars.insert("Tab".into(), "\t".into());
        // $Dpkg::PROGVERSION — dpkg 1.22.6
        vars.insert("dpkg:Version".into(), "1.22.6".into());
        let mut up = "1.22.6".to_string();
        if let Some(i) = up.rfind('-') {
            up.truncate(i);
        }
        vars.insert("dpkg:Upstream-Version".into(), up);
        let attr = ATTR_USED | ATTR_AUTO;
        let mut a = HashMap::new();
        for k in vars.keys() {
            a.insert(k.clone(), attr);
        }
        let mut s = Substvars {
            vars,
            attr: a,
            msg_prefix: String::new(),
        };
        if let Some(f) = file {
            if proc::perl_e(f) {
                s.load(f);
            }
        }
        s
    }

    /// `set($key, $value, $attr)`.
    pub fn set(&mut self, key: &str, value: &str, attr: u32) {
        let mut attr = attr;
        if !value.is_empty() && value.contains('$') {
            attr |= ATTR_DEEP;
        }
        self.vars.insert(key.to_string(), value.to_string());
        self.attr.insert(key.to_string(), attr);
    }

    /// `set_as_used`.
    pub fn set_as_used(&mut self, key: &str, value: &str) {
        self.set(key, value, ATTR_USED);
    }

    /// `set_as_auto`.
    pub fn set_as_auto(&mut self, key: &str, value: &str) {
        self.set(key, value, ATTR_USED | ATTR_AUTO);
    }

    /// `get($key)`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(|s| s.as_str())
    }

    /// `delete($key)`.
    pub fn delete(&mut self, key: &str) -> Option<String> {
        self.attr.remove(key);
        self.vars.remove(key)
    }

    /// `mark_as_used($key)`.
    pub fn mark_as_used(&mut self, key: &str) {
        *self.attr.entry(key.to_string()).or_insert(0) |= ATTR_USED;
    }

    /// `parse($fh, $varlistfile)` — read substvars lines; returns count.
    pub fn parse_lines(&mut self, lines: &[String], varlistfile: &str) -> usize {
        let mut count = 0;
        let line_re = regex::Regex::new(r"^(\w[-:0-9A-Za-z]*)(\?)?=(.*)$").unwrap();
        for (idx, line) in lines.iter().enumerate() {
            let line = line.trim_end_matches('\n');
            if line.trim_start().starts_with('#') || line.trim().is_empty() {
                continue;
            }
            // s/\s*\n$// already handled; match ^(\w[-:0-9A-Za-z]*)(\?)?\=(.*)$
            let caps = match line_re.captures(line) {
                Some(c) => c,
                None => proc::errorf(
                    "bad line in substvars file %s at line %d",
                    &[varlistfile, &(idx + 1).to_string()],
                ),
            };
            let key = caps[1].to_string();
            let opt = caps.get(2).is_some();
            let value = caps[3].to_string();
            let attr = if opt { ATTR_USED | ATTR_OPT } else { 0 };
            self.set(&key, &value, attr);
            count += 1;
        }
        count
    }

    /// `load($file)` — compression-aware read then parse.
    pub fn load(&mut self, file: &str) {
        let text = crate::compression::read_to_string_auto(file);
        let lines: Vec<String> = text.lines().map(|l| format!("{l}\n")).collect();
        self.parse_lines(&lines, file);
    }

    /// `set_version_substvars($sourceversion, $binaryversion)`.
    pub fn set_version_substvars(&mut self, sourceversion: &str, binaryversion: Option<&str>) {
        let binaryversion = binaryversion.unwrap_or(sourceversion);
        // $sourceversion =~ s/\+b[0-9]+$//
        let sv = regex::Regex::new(r"\+b[0-9]+$")
            .unwrap()
            .replace(sourceversion, "")
            .to_string();
        // Dpkg::Version->new($sv, check => 1) — invalid → error
        if cbd::version_check_full(&sv).is_err() {
            proc::error(&format!("invalid source version {sv}"));
        }
        let v = cbd::DpkgVersion::new(&sv);
        let upstreamversion = v.as_string_opts(false, true);
        let attr = ATTR_USED | ATTR_AUTO;
        self.set("binary:Version", binaryversion, attr);
        self.set("source:Version", &sv, attr);
        self.set("source:Upstream-Version", &upstreamversion, attr);
        // XXX: Source-Version obsolete
        let mut aged = attr | ATTR_AGED;
        aged |= ATTR_DEEP;
        self.set("Source-Version", binaryversion, aged);
    }

    /// `set_arch_substvars()`.
    pub fn set_arch_substvars(&mut self) {
        let attr = ATTR_USED | ATTR_AUTO;
        self.set("Arch", &arch::get_host_arch(), attr);
    }

    /// `set_vendor_substvars($desc)`.
    pub fn set_vendor_substvars(&mut self, _desc: &str) {
        let attr = ATTR_USED | ATTR_AUTO;
        if let Some(v) = vendor::get_current_vendor() {
            self.set("vendor:Name", &v, attr);
            self.set("vendor:Id", &v.to_lowercase(), attr);
        }
    }

    /// `set_desc_substvars($desc)`.
    pub fn set_desc_substvars(&mut self, desc: &str) {
        let mut parts = desc.splitn(2, '\n');
        let synopsis = parts.next().unwrap_or("");
        let extended = parts.next();
        let attr = ATTR_USED | ATTR_AUTO;
        self.set("source:Synopsis", synopsis, attr);
        if let Some(e) = extended {
            self.set("source:Extended-Description", e, attr);
        } else {
            self.set("source:Extended-Description", "", attr);
        }
    }

    /// `set_field_substvars($ctrl, $prefix)`.
    pub fn set_field_substvars(&mut self, ctrl: &crate::control::Control, prefix: &str) {
        for (name, value) in ctrl.iter_fields() {
            let key = format!("{prefix}:{name}");
            self.set_as_auto(&key, &value);
        }
    }

    /// `substvars($v, %opts)` — substitute ${var} references.
    /// Returns the substituted string; warns on undefined vars.
    pub fn substvars(&mut self, v: &str, no_warn: bool) -> String {
        let mut v = v.to_string();
        let re = regex::Regex::new(r"\$\{([-:0-9a-zA-Z]+)\}").unwrap();
        let mut seen: HashMap<String, usize> = HashMap::new();
        while let Some(caps) = re.captures(&v) {
            let whole = caps.get(0).unwrap();
            let vn = caps[1].to_string();
            let start = whole.start();
            let end = whole.end();
            if let Some(val) = self.vars.get(&vn).cloned() {
                v.replace_range(start..end, &val);
                self.mark_as_used(&vn);
                if self.attr.get(&vn).copied().unwrap_or(0) & ATTR_DEEP != 0 {
                    let n = seen.entry(vn.clone()).or_insert(0);
                    *n += 1;
                    if *n >= MAX_SUBSTS {
                        proc::errorf(
                            "too many ${%s} substitutions (recursive?) in '%s'",
                            &[&vn, &v],
                        );
                    }
                }
                if self.attr.get(&vn).copied().unwrap_or(0) & ATTR_AGED != 0 {
                    proc::error(&format!("obsolete substitution variable ${{{vn}}}"));
                }
            } else {
                if !no_warn {
                    proc::warningf(
                        "substitution variable ${%s} used, but is not defined",
                        &[&vn],
                    );
                }
                v.replace_range(start..end, "");
            }
        }
        v
    }

    /// `warn_about_unused()`.
    pub fn warn_about_unused(&self) {
        let mut keys: Vec<&String> = self.vars.keys().collect();
        keys.sort();
        for vn in keys {
            if self.attr.get(vn).copied().unwrap_or(0) & ATTR_USED != 0 {
                continue;
            }
            if self.vars[vn].is_empty() {
                continue;
            }
            proc::warningf("substitution variable ${%s} unused, but is defined", &[vn]);
        }
    }

    /// `set_msg_prefix($prefix)`.
    pub fn set_msg_prefix(&mut self, prefix: &str) {
        self.msg_prefix = prefix.to_string();
    }

    /// `filter(remove => $rmfunc)` / `filter(keep => $keepfunc)`.
    pub fn filter<F, G>(&mut self, remove: F, keep: G)
    where
        F: Fn(&str) -> bool,
        G: Fn(&str) -> bool,
    {
        let keys: Vec<String> = self.vars.keys().cloned().collect();
        for k in keys {
            if remove(&k) || !keep(&k) {
                self.delete(&k);
            }
        }
    }

    /// `output([$fh])` — non-auto vars sorted, `?=` for OPT.
    pub fn output(&self) -> String {
        let mut keys: Vec<&String> = self
            .vars
            .keys()
            .filter(|k| self.attr.get(*k).copied().unwrap_or(0) & ATTR_AUTO == 0)
            .collect();
        keys.sort();
        let mut out = String::new();
        for vn in keys {
            let op = if self.attr.get(vn).copied().unwrap_or(0) & ATTR_OPT != 0 {
                "?="
            } else {
                "="
            };
            out.push_str(&format!("{vn}{op}{}\n", self.vars[vn]));
        }
        out
    }

    /// `save($file)` — write output to file.
    pub fn save(&self, file: &str) {
        if let Err(e) = fs::write(file, self.output()) {
            sigmaos_dpkg_shlibs::set_errno(&e);
            proc::syserr(&format!("cannot write {file}"));
        }
    }
}
