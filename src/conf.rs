//! `Dpkg::Conf` port — option-file parsing used for
//! `debian/source/options` (and the system/user conf loaders).

use std::io::{BufRead, BufReader};

use crate::proc;

/// `Dpkg::Conf` — accumulated option strings.
#[derive(Default)]
pub struct Conf {
    options: Vec<String>,
    allow_short: bool,
}

impl Conf {
    /// `Dpkg::Conf->new(%opts)` — `allow_short` defaults to 0.
    pub fn new() -> Self {
        Conf {
            options: Vec::new(),
            allow_short: false,
        }
    }

    pub fn set_allow_short(&mut self, v: bool) {
        self.allow_short = v;
    }

    /// `@$conf` / `get_options()`.
    pub fn get_options(&self) -> &[String] {
        &self.options
    }

    /// `load($file)` — read options from a file; returns count.
    pub fn load(&mut self, file: &str) -> usize {
        let f = match std::fs::File::open(file) {
            Ok(f) => f,
            Err(_) => return 0,
        };
        let mut reader = BufReader::new(f);
        self.parse(&mut reader, file)
    }

    /// `load_system_config($file)` — `$Dpkg::CONFDIR/$file` = /etc/dpkg.
    pub fn load_system_config(&mut self, file: &str) -> usize {
        let path = format!("/etc/dpkg/{file}");
        if !std::path::Path::new(&path).exists() {
            return 0;
        }
        self.load(&path)
    }

    /// `load_user_config($file)` — `$XDG_CONFIG_HOME/dpkg/` or
    /// `$HOME/.config/dpkg/`.
    pub fn load_user_config(&mut self, file: &str) -> usize {
        let confdir = match std::env::var("XDG_CONFIG_HOME") {
            Ok(v) if !v.is_empty() => v,
            _ => match std::env::var("HOME") {
                Ok(h) if !h.is_empty() => format!("{h}/.config"),
                _ => return 0,
            },
        };
        let path = format!("{confdir}/dpkg/{file}");
        if !std::path::Path::new(&path).exists() {
            return 0;
        }
        self.load(&path)
    }

    /// `load_config($file)` — system then user.
    pub fn load_config(&mut self, file: &str) -> usize {
        let mut n = self.load_system_config(file);
        n += self.load_user_config(file);
        n
    }

    /// `parse($fh, $desc)` — perl Dpkg::Conf::parse line semantics.
    pub fn parse<R: BufRead>(&mut self, fh: &mut R, desc: &str) -> usize {
        let mut count = 0usize;
        let mut lineno = 0u64;
        let mut line = String::new();
        loop {
            line.clear();
            match fh.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    sigmaos_dpkg_shlibs::set_errno(&e);
                    proc::syserr(&format!("error reading {desc}"));
                }
            }
            lineno += 1;
            // chomp
            if line.ends_with('\n') {
                line.pop();
                if line.ends_with('\r') {
                    line.pop();
                }
            }
            // s/^\s+//; s/\s+$//; s/\s+=\s+/=/; s/\s+/=/ unless m/=/
            let mut l = line.trim_start().to_string();
            l = l.trim_end().to_string();
            if let Some(eq) = l.find('=') {
                // collapse spaces around first '='
                let (a, b) = l.split_at(eq);
                let b = &b[1..];
                l = format!("{}={}", a.trim_end(), b.trim_start());
            } else {
                // first run of whitespace → '='
                let mut out = String::new();
                let mut chars = l.chars().peekable();
                let mut in_ws = false;
                for c in chars.by_ref() {
                    if c.is_whitespace() {
                        if !in_ws {
                            out.push('=');
                            in_ws = true;
                        }
                    } else {
                        out.push(c);
                        in_ws = false;
                    }
                }
                l = out;
            }
            // skip empty lines and comments
            if l.starts_with('#') || l.is_empty() {
                continue;
            }
            // /^-[^-]/ and not allow_short → warning
            if l.starts_with('-') && !l.starts_with("--") && l.len() > 1 && !self.allow_short {
                proc::warningf(
                    &format!("short option not allowed in {desc}, line {lineno}"),
                    &[],
                );
                continue;
            }
            // /^([^=]+)(?:=(.*))?$/
            if let Some(eq) = l.find('=') {
                let name = &l[..eq];
                let mut value = l[eq + 1..].to_string();
                if name.is_empty() {
                    proc::warningf(
                        &format!("invalid syntax for option in {desc}, line {lineno}"),
                        &[],
                    );
                    continue;
                }
                // strip one layer of matching quotes
                if value.len() >= 2
                    && ((value.starts_with('"') && value.ends_with('"'))
                        || (value.starts_with('\'') && value.ends_with('\'')))
                {
                    value = value[1..value.len() - 1].to_string();
                }
                let name = if name.starts_with('-') {
                    name.to_string()
                } else {
                    format!("--{name}")
                };
                self.options.push(format!("{name}={value}"));
                count += 1;
            } else {
                if l.is_empty() {
                    continue;
                }
                let name = if l.starts_with('-') {
                    l.clone()
                } else {
                    format!("--{l}")
                };
                self.options.push(name);
                count += 1;
            }
        }
        count
    }

    /// `filter(remove => sub, keep => sub)` — closures over option
    /// strings; `remove` drops matches, `keep` retains matches.
    pub fn filter<F, G>(&mut self, remove: F, keep: G)
    where
        F: Fn(&str) -> bool,
        G: Fn(&str) -> bool,
    {
        self.options.retain(|o| !remove(o) && keep(o));
    }

    /// `output($fh)` / stringify — `--` stripped, `name = "value"`.
    pub fn output(&self) -> String {
        let mut ret = String::new();
        for opt in &self.options {
            let mut o = opt.clone();
            if let Some(stripped) = o.strip_prefix("--") {
                o = stripped.to_string();
            }
            // s/^([^=]+)=(.*)$/$1 = "$2"/
            if let Some(eq) = o.find('=') {
                let name = &o[..eq];
                let value = &o[eq + 1..];
                o = format!("{name} = \"{value}\"");
            }
            o.push('\n');
            ret.push_str(&o);
        }
        ret
    }
}
