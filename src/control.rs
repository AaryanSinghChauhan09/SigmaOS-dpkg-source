//! `Dpkg::Control` port — deb822-style control stanza parsing,
//! field metadata (`FieldsCore`), `Control::Info` and `Control::Tests`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::sync::{Mutex, OnceLock};

use crate::fields;
use crate::proc;
use crate::substvars::Substvars;

// CTRL_* type bits (Dpkg::Control::Types)
pub const CTRL_UNKNOWN: u32 = 0;
pub const CTRL_TMPL_SRC: u32 = 1 << 0;
pub const CTRL_TMPL_PKG: u32 = 1 << 1;
pub const CTRL_REPO_SRC: u32 = 1 << 2;
pub const CTRL_REPO_PKG: u32 = 1 << 3;
pub const CTRL_DSC: u32 = 1 << 4;
pub const CTRL_DEB: u32 = 1 << 5;
pub const CTRL_FILE_CHANGES: u32 = 1 << 6;
pub const CTRL_FILE_VENDOR: u32 = 1 << 7;
pub const CTRL_FILE_STATUS: u32 = 1 << 8;
pub const CTRL_CHANGELOG: u32 = 1 << 9;
pub const CTRL_REPO_RELEASE: u32 = 1 << 10;
pub const CTRL_COPYRIGHT_HEADER: u32 = 1 << 11;
pub const CTRL_COPYRIGHT_FILES: u32 = 1 << 12;
pub const CTRL_COPYRIGHT_LICENSE: u32 = 1 << 13;
pub const CTRL_TESTS: u32 = 1 << 14;
pub const CTRL_FILE_BUILDINFO: u32 = 1 << 15;

pub const FIELD_SEP_UNKNOWN: u8 = 0;
pub const FIELD_SEP_SPACE: u8 = 1;
pub const FIELD_SEP_COMMA: u8 = 2;
pub const FIELD_SEP_LINE: u8 = 4;

// ---------------------------------------------------------------------
// Field registry — %FIELDS extended by field_register() and mutated by
// field_insert_after/before() (vendor 'register-custom-fields' hook).
// ---------------------------------------------------------------------

#[derive(Clone)]
struct RegField {
    name: String,
    allowed: u32,
    dep: Option<String>,
    dep_order: i32,
    sep: u8,
}

struct Registry {
    fields: HashMap<String, RegField>,
    order: HashMap<u32, Vec<String>>,
    initialized: bool,
}

fn registry() -> &'static Mutex<Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(|| {
        let mut fields = HashMap::new();
        for m in fields::FIELDS {
            fields.insert(
                m.key.to_string(),
                RegField {
                    name: m.name.to_string(),
                    allowed: m.allowed,
                    dep: m.dep.map(|s| s.to_string()),
                    dep_order: m.dep_order,
                    sep: m.sep,
                },
            );
        }
        let mut order = HashMap::new();
        for t in [
            CTRL_TMPL_SRC,
            CTRL_TMPL_PKG,
            CTRL_REPO_SRC,
            CTRL_REPO_PKG,
            CTRL_DSC,
            CTRL_DEB,
            CTRL_FILE_CHANGES,
            CTRL_FILE_VENDOR,
            CTRL_FILE_STATUS,
            CTRL_CHANGELOG,
            CTRL_REPO_RELEASE,
            CTRL_COPYRIGHT_HEADER,
            CTRL_COPYRIGHT_FILES,
            CTRL_COPYRIGHT_LICENSE,
            CTRL_TESTS,
            CTRL_FILE_BUILDINFO,
        ] {
            if let Some(list) = fields::field_order(t) {
                order.insert(t, list.iter().map(|s| s.to_string()).collect());
            }
        }
        Mutex::new(Registry {
            fields,
            order,
            initialized: false,
        })
    })
}

/// Apply vendor `register-custom-fields` ops once (Dpkg::Control::Fields
/// does this at module load).
fn ensure_fields_init() {
    let mut reg = registry().lock().unwrap();
    if reg.initialized {
        return;
    }
    reg.initialized = true;
    drop(reg);
    for op in crate::vendor::run_hook_field_ops() {
        match op[0].as_str() {
            "register" => {
                // op = [register, field, allowed_type, opts...]
                field_register(&op[1], op[2].parse::<u32>().unwrap_or(0), &[]);
            }
            "insert_after" => {
                // [insert_after, type, ref, fields...]
                let t: u32 = op[1].parse().unwrap_or(0);
                field_insert_after(t, &op[2], &op[3..]);
            }
            "insert_before" => {
                let t: u32 = op[1].parse().unwrap_or(0);
                field_insert_before(t, &op[2], &op[3..]);
            }
            _ => proc::error(&format!(
                "vendor hook register-custom-fields sent bad data: {}",
                op.join(" ")
            )),
        }
    }
}

/// `field_capitalize($field)` — lc, known name, else ucfirst per `-` part.
pub fn field_capitalize(field: &str) -> String {
    ensure_fields_init();
    let f = field.to_lowercase();
    if let Some(m) = registry().lock().unwrap().fields.get(&f) {
        return m.name.clone();
    }
    f.split('-')
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// `field_is_official($fname)`.
pub fn field_is_official(fname: &str) -> bool {
    ensure_fields_init();
    registry()
        .lock()
        .unwrap()
        .fields
        .contains_key(&fname.to_lowercase())
}

fn field_allowed_bits(fname: &str) -> Option<u32> {
    ensure_fields_init();
    registry()
        .lock()
        .unwrap()
        .fields
        .get(&fname.to_lowercase())
        .map(|f| f.allowed)
}

/// `field_is_allowed_in($fname, @types)` — undef for unofficial fields.
pub fn field_is_allowed_in(fname: &str, types: &[u32]) -> Option<bool> {
    let bits = field_allowed_bits(fname)?;
    if types.is_empty() {
        return Some(false);
    }
    for t in types {
        if *t == CTRL_UNKNOWN {
            continue;
        }
        if bits & t == 0 {
            return Some(false);
        }
    }
    Some(true)
}

/// `field_get_dep_type($field)` — "normal"/"union"/None.
pub fn field_get_dep_type(field: &str) -> Option<String> {
    ensure_fields_init();
    registry()
        .lock()
        .unwrap()
        .fields
        .get(&field.to_lowercase())
        .and_then(|f| f.dep.clone())
}

/// `field_get_sep_type($field)`.
pub fn field_get_sep_type(field: &str) -> u8 {
    ensure_fields_init();
    registry()
        .lock()
        .unwrap()
        .fields
        .get(&field.to_lowercase())
        .map(|f| f.sep)
        .unwrap_or(FIELD_SEP_UNKNOWN)
}

/// `field_ordered_list($type)` — capitalized names in FIELD_ORDER.
pub fn field_ordered_list(t: u32) -> Vec<String> {
    ensure_fields_init();
    let reg = registry().lock().unwrap();
    match reg.order.get(&t) {
        Some(keys) => keys
            .iter()
            .filter_map(|k| reg.fields.get(k).map(|f| f.name.clone()))
            .collect(),
        None => Vec::new(),
    }
}

/// `field_list_src_dep()` — DSC dependency fields sorted by dep_order.
pub fn field_list_src_dep() -> Vec<String> {
    ensure_fields_init();
    let reg = registry().lock().unwrap();
    let mut v: Vec<&RegField> = reg
        .fields
        .values()
        .filter(|f| f.allowed & CTRL_DSC != 0 && f.dep.is_some())
        .collect();
    v.sort_by_key(|f| f.dep_order);
    v.into_iter().map(|f| f.name.clone()).collect()
}

/// `field_register($field, $allowed_types, %opts)`.
pub fn field_register(field: &str, allowed_types: u32, opts: &[(&str, String)]) {
    ensure_fields_init();
    let mut reg = registry().lock().unwrap();
    let f = field.to_lowercase();
    let mut rf = RegField {
        name: field_capitalize_locked(&reg, &f),
        allowed: allowed_types,
        dep: None,
        dep_order: -1,
        sep: FIELD_SEP_UNKNOWN,
    };
    for (k, v) in opts {
        match *k {
            "dependency" => rf.dep = Some(v.clone()),
            "dep_order" => rf.dep_order = v.parse().unwrap_or(-1),
            "separator" => rf.sep = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    reg.fields.insert(f, rf);
}

fn field_capitalize_locked(reg: &Registry, f: &str) -> String {
    if let Some(m) = reg.fields.get(f) {
        return m.name.clone();
    }
    f.split('-')
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// `field_insert_after($type, $ref, @fields)`.
pub fn field_insert_after(t: u32, field: &str, new_fields: &[String]) {
    ensure_fields_init();
    let mut reg = registry().lock().unwrap();
    let Some(order) = reg.order.get_mut(&t) else {
        return;
    };
    let field = field.to_lowercase();
    let new_fields: Vec<String> = new_fields.iter().map(|s| s.to_lowercase()).collect();
    let mut out = Vec::new();
    for k in order.iter() {
        out.push(k.clone());
        if *k == field {
            out.extend(new_fields.iter().cloned());
        }
    }
    *order = out;
}

/// `field_insert_before($type, $ref, @fields)`.
pub fn field_insert_before(t: u32, field: &str, new_fields: &[String]) {
    ensure_fields_init();
    let mut reg = registry().lock().unwrap();
    let Some(order) = reg.order.get_mut(&t) else {
        return;
    };
    let field = field.to_lowercase();
    let new_fields: Vec<String> = new_fields.iter().map(|s| s.to_lowercase()).collect();
    let mut out = Vec::new();
    for k in order.iter() {
        if *k == field {
            out.extend(new_fields.iter().cloned());
        }
        out.push(k.clone());
    }
    *order = out;
}

// ---------------------------------------------------------------------
// Dpkg::Control::HashCore — the stanza object.
// ---------------------------------------------------------------------

#[derive(Clone)]
struct Entry {
    /// lowercase key
    key: String,
    /// capitalized display name (field_capitalize result at STORE time)
    name: String,
    value: String,
}

#[derive(Clone)]
pub struct Control {
    entries: Vec<Entry>,
    in_order: Vec<String>,  // capitalized names, insertion order
    out_order: Vec<String>, // capitalized names
    pub is_pgp_signed: bool,
    allow_pgp: bool,
    allow_duplicate: bool,
    keep_duplicate: bool,
    drop_empty: bool,
    ctrl_type: u32,
    name: Option<String>,
}

impl Control {
    /// `Dpkg::Control->new(%opts)` — `type` sets defaults + output order.
    pub fn new(ctrl_type: u32) -> Self {
        ensure_fields_init();
        let mut c = Control {
            entries: Vec::new(),
            in_order: Vec::new(),
            out_order: Vec::new(),
            is_pgp_signed: false,
            allow_pgp: false,
            allow_duplicate: false,
            keep_duplicate: false,
            drop_empty: false,
            ctrl_type: CTRL_UNKNOWN,
            name: None,
        };
        c.set_type(ctrl_type);
        c
    }

    /// `Dpkg::Control::HashCore->new()` — no type defaults.
    pub fn new_hashcore() -> Self {
        ensure_fields_init();
        Control {
            entries: Vec::new(),
            in_order: Vec::new(),
            out_order: Vec::new(),
            is_pgp_signed: false,
            allow_pgp: false,
            allow_duplicate: false,
            keep_duplicate: false,
            drop_empty: false,
            ctrl_type: CTRL_UNKNOWN,
            name: None,
        }
    }

    /// `set_options(type => $t)`.
    pub fn set_type(&mut self, t: u32) {
        self.allow_pgp = (t & (CTRL_DSC | CTRL_FILE_CHANGES | CTRL_REPO_RELEASE)) != 0;
        self.drop_empty = (t & (CTRL_TMPL_SRC | CTRL_TMPL_PKG)) == 0;
        self.name = type_name(t).map(|s| s.to_string());
        self.ctrl_type = t;
        self.out_order = field_ordered_list(t);
    }

    pub fn set_option(&mut self, key: &str, value: bool) {
        match key {
            "allow_pgp" => self.allow_pgp = value,
            "allow_duplicate" => self.allow_duplicate = value,
            "keep_duplicate" => self.keep_duplicate = value,
            "drop_empty" => self.drop_empty = value,
            "is_pgp_signed" => self.is_pgp_signed = value,
            _ => {}
        }
    }

    pub fn get_option(&self, key: &str) -> Option<bool> {
        match key {
            "allow_pgp" => Some(self.allow_pgp),
            "allow_duplicate" => Some(self.allow_duplicate),
            "keep_duplicate" => Some(self.keep_duplicate),
            "drop_empty" => Some(self.drop_empty),
            "is_pgp_signed" => Some(self.is_pgp_signed),
            _ => None,
        }
    }

    pub fn get_type(&self) -> u32 {
        self.ctrl_type
    }

    pub fn get_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    // -- hash-like access ------------------------------------------------

    fn pos(&self, key: &str) -> Option<usize> {
        let k = key.to_lowercase();
        self.entries.iter().position(|e| e.key == k)
    }

    /// `$ctrl->{$field}` read — FETCH.
    pub fn get(&self, field: &str) -> Option<&str> {
        self.pos(field).map(|i| self.entries[i].value.as_str())
    }

    /// `exists $ctrl->{$field}`.
    pub fn exists(&self, field: &str) -> bool {
        self.pos(field).is_some()
    }

    /// `$ctrl->{$field} = $value` — STORE.
    pub fn set(&mut self, field: &str, value: &str) {
        let key = field.to_lowercase();
        if let Some(i) = self.entries.iter().position(|e| e.key == key) {
            self.entries[i].value = value.to_string();
        } else {
            let name = field_capitalize(&key);
            self.entries.push(Entry {
                key,
                name: name.clone(),
                value: value.to_string(),
            });
            self.in_order.push(name);
        }
    }

    /// `delete $ctrl->{$field}`.
    pub fn delete(&mut self, field: &str) -> bool {
        let key = field.to_lowercase();
        if let Some(i) = self.entries.iter().position(|e| e.key == key) {
            self.entries.remove(i);
            self.in_order.retain(|n| n.to_lowercase() != key);
            true
        } else {
            false
        }
    }

    /// `keys %$ctrl` — capitalized names in in_order sequence.
    pub fn keys(&self) -> Vec<String> {
        self.in_order.clone()
    }

    /// Iterate (capitalized_name, value) in in_order sequence.
    pub fn iter_fields(&self) -> Vec<(String, String)> {
        self.in_order
            .iter()
            .filter_map(|n| {
                self.pos(n)
                    .map(|i| (self.entries[i].name.clone(), self.entries[i].value.clone()))
            })
            .collect()
    }

    /// `find_custom_field($name)` — /X[SBC]*-$name/i.
    pub fn find_custom_field(&self, name: &str) -> Option<String> {
        let re = regex::Regex::new(&format!("(?i)^X[SBC]*-{}$", regex::escape(name))).unwrap();
        self.keys().into_iter().find(|k| re.is_match(k))
    }

    /// `get_custom_field($name)`.
    pub fn get_custom_field(&self, name: &str) -> Option<String> {
        self.find_custom_field(name)
            .and_then(|k| self.get(&k).map(|s| s.to_string()))
    }

    // -- parsing ---------------------------------------------------------

    /// `parse($fh, $desc)` — parse one stanza; returns true if fields
    /// were parsed. `$desc` used in `syntax error in %s at line %d`.
    pub fn parse<R: BufRead>(&mut self, fh: &mut R, desc: &str) -> bool {
        let mut dot = 0u64;
        self.parse_dot(fh, desc, &mut dot)
    }

    /// `parse($fh, $desc)` with perl's `$.` — the cumulative input line
    /// number of the filehandle, shared across stanzas parsed from it.
    pub fn parse_dot<R: BufRead>(&mut self, fh: &mut R, desc: &str, dot: &mut u64) -> bool {
        let mut paraborder = true;
        let mut parabody = false;
        let mut cf: Option<String> = None;
        let mut expect_pgp_sig = false;

        // perl <FH> line semantics: each iteration is one line incl \n.
        let mut raw = String::new();
        loop {
            raw.clear();
            let n = match fh.read_line(&mut raw) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    dp_set_errno(&e);
                    proc::syserr(&format!("error reading {desc}"));
                }
            };
            let _ = n;
            *dot += 1;
            // chomp: remove trailing \n (and \r\n handled by \s strip)
            if raw.ends_with('\n') {
                raw.pop();
                if raw.ends_with('\r') {
                    raw.pop();
                }
            }
            let armor = raw.clone();
            // s/\s+$//
            let trimmed_len = raw.trim_end().len();
            raw.truncate(trimmed_len);
            let line = raw.clone();

            if line.is_empty() && paraborder {
                continue;
            }
            let lead = line.chars().next().unwrap_or(' ');
            if lead == '#' && paraborder {
                continue;
            }
            paraborder = false;

            // split /\s*:\s*/, $_, 2
            let (name, value) = split_field(&line);
            let is_field = name
                .as_ref()
                .map(|n| !n.contains(char::is_whitespace) && !n.is_empty())
                .unwrap_or(false);
            if is_field {
                parabody = true;
                let name = name.unwrap();
                let value = value.unwrap_or_default();
                if lead == '-' {
                    self.parse_error(desc, *dot, "field cannot start with a hyphen");
                }
                if self.exists(&name) {
                    if !self.allow_duplicate {
                        self.parse_error(
                            desc,
                            *dot,
                            &format!("duplicate field {} found", field_capitalize(&name)),
                        );
                    }
                    // keep_duplicate unsupported → last wins
                    self.set(&name, &value);
                } else {
                    self.set(&name, &value);
                }
                cf = Some(name);
            } else if line.starts_with(char::is_whitespace) {
                // m/^\s(\s*\S.*)$/
                let mut chars = line.char_indices();
                let first = chars.next().unwrap();
                let rest = &line[first.0 + first.1.len_utf8()..];
                // $1 = (\s*\S.*) applied to rest — but the regex anchors
                // on the whole line: ^\s consumes ONE ws char, group is
                // the remainder requiring \s*\S.* — i.e. rest must
                // contain a non-space somewhere.
                if !rest.contains(|c: char| !c.is_whitespace()) {
                    self.parse_error(
                        desc,
                        *dot,
                        "line with unknown format (not field-colon-value)",
                    );
                }
                let mut lineval = rest.to_string();
                // emulate capture: group = \s*\S.* on rest — leading
                // whitespace of rest is kept? No: \s* is greedy but the
                // group starts right after first \s; \s* inside group
                // consumes extra leading ws, then \S required. The
                // captured text INCLUDES those extra ws? In perl,
                // (\s*\S.*) captures from position after first \s —
                // \s* matches greedily then backtracks to let \S match;
                // the CAPTURE includes the \s* part. So "  foo" (2
                // spaces) → first \s eats 1, group captures " foo".
                // Our rest already excludes first char → lineval =
                // rest verbatim. ✓
                let _ = &mut lineval;
                let cf = match &cf {
                    Some(c) => c.clone(),
                    None => self.parse_error(desc, *dot, "continued value line not in field"),
                };
                // all-dots check on $line (the captured group)
                if lineval.chars().all(|c| c == '.') && !lineval.is_empty() {
                    lineval.remove(0);
                }
                if let Some(i) = self.pos(&cf) {
                    self.entries[i].value.push('\n');
                    self.entries[i].value.push_str(&lineval);
                }
            } else if line.is_empty()
                || (expect_pgp_sig
                    && armor
                        .trim_end()
                        .starts_with("-----BEGIN PGP SIGNATURE-----"))
            {
                if expect_pgp_sig {
                    // skip empty lines
                    loop {
                        raw.clear();
                        match fh.read_line(&mut raw) {
                            Ok(0) => {
                                self.parse_error(
                                    desc,
                                    *dot,
                                    "expected OpenPGP signature, found end of file after blank line",
                                );
                            }
                            Ok(_) => {
                                *dot += 1;
                                let l = raw.trim_end().to_string();
                                if l.trim().is_empty() {
                                    continue;
                                }
                                if !l.starts_with("-----BEGIN PGP SIGNATURE-----") {
                                    self.parse_error(
                                        desc,
                                        *dot,
                                        &format!(
                                            "expected OpenPGP signature, found something else '{}'",
                                            l
                                        ),
                                    );
                                }
                                break;
                            }
                            Err(e) => {
                                dp_set_errno(&e);
                                proc::syserr(&format!("error reading {desc}"));
                            }
                        }
                    }
                    // skip signature to END line
                    let mut found_end = false;
                    loop {
                        raw.clear();
                        match fh.read_line(&mut raw) {
                            Ok(0) => break,
                            Ok(_) => {
                                *dot += 1;
                                if raw.trim_end().starts_with("-----END PGP SIGNATURE-----") {
                                    found_end = true;
                                    break;
                                }
                            }
                            Err(e) => {
                                dp_set_errno(&e);
                                proc::syserr(&format!("error reading {desc}"));
                            }
                        }
                    }
                    if !found_end {
                        self.parse_error(desc, *dot, "unfinished OpenPGP signature");
                    }
                    self.is_pgp_signed = true;
                }
                // finished one stanza
                return cf.is_some();
            } else if armor
                .trim_end()
                .starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
            {
                expect_pgp_sig = true;
                if self.allow_pgp && !parabody {
                    // skip OpenPGP headers until blank line
                    loop {
                        raw.clear();
                        match fh.read_line(&mut raw) {
                            Ok(0) => break,
                            Ok(_) => {
                                *dot += 1;
                                if raw.trim().is_empty() {
                                    break;
                                }
                            }
                            Err(e) => {
                                dp_set_errno(&e);
                                proc::syserr(&format!("error reading {desc}"));
                            }
                        }
                    }
                } else {
                    self.parse_error(desc, *dot, "OpenPGP signature not allowed here");
                }
            } else {
                self.parse_error(
                    desc,
                    *dot,
                    "line with unknown format (not field-colon-value)",
                );
            }
        }

        if expect_pgp_sig && !self.is_pgp_signed {
            self.parse_error(desc, *dot, "unfinished OpenPGP signature");
        }
        cf.is_some()
    }

    /// `parse_error($file, $msg)` — `syntax error in %s at line %d: %s`.
    pub fn parse_error(&self, file: &str, line: u64, msg: &str) -> ! {
        proc::error(&format!("syntax error in {file} at line {line}: {msg}"));
    }

    // -- output ----------------------------------------------------------

    /// `output()` — string form honoring out_order / in_order.
    pub fn output(&self) -> String {
        let mut out: Vec<u8> = Vec::new();
        self.output_to(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// `output($fh)`.
    pub fn output_to<W: Write>(&self, w: &mut W) {
        ensure_fields_init();
        let keys = self.output_keys();
        for key in keys {
            if let Some(i) = self.pos(&key) {
                let e = &self.entries[i];
                let value = &e.value;
                // Skip whitespace-only fields when drop_empty
                if self.drop_empty && !value.chars().any(|c| !c.is_whitespace()) {
                    continue;
                }
                // escape multiline per control syntax
                let mut parts = value.split('\n');
                let first = parts.next().unwrap_or("");
                let mut kv = format!("{}:", e.name);
                if !first.is_empty() {
                    kv.push(' ');
                    kv.push_str(first);
                }
                kv.push('\n');
                for l in parts {
                    let l = l.trim_end();
                    if l.is_empty() || l.chars().all(|c| c == '.') {
                        kv.push_str(&format!(" .{l}\n"));
                    } else {
                        kv.push_str(&format!(" {l}\n"));
                    }
                }
                if w.write_all(kv.as_bytes()).is_err() {
                    proc::syserr("write error on control data");
                }
            }
        }
    }

    fn output_keys(&self) -> Vec<String> {
        if !self.out_order.is_empty() {
            // map capitalized name → rank
            let mut rank: HashMap<String, usize> = HashMap::new();
            for (i, f) in self.out_order.iter().enumerate() {
                rank.insert(f.clone(), i);
            }
            let mut keys = self.in_order.clone();
            keys.sort_by(|a, b| {
                let ra = rank.get(a).copied();
                let rb = rank.get(b).copied();
                match (ra, rb) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => a.cmp(b),
                }
            });
            keys
        } else {
            self.in_order.clone()
        }
    }

    /// `set_output_order(@fields)`.
    pub fn set_output_order(&mut self, fields: &[String]) {
        self.out_order = fields.to_vec();
    }

    /// `load($file)` — compression-aware; `-` = stdin uncompressed.
    pub fn load(&mut self, file: &str) -> bool {
        if file == "-" {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            return self.parse(&mut lock, "<standard input>");
        }
        let data = crate::compression::read_auto(file);
        let cursor = std::io::Cursor::new(data);
        let mut reader = BufReader::new(cursor);

        self.parse(&mut reader, file)
    }

    /// `save($file)` — compression by extension.
    pub fn save(&self, file: &str) {
        let out = self.output();
        crate::compression::write_auto(file, out.as_bytes());
    }

    /// `apply_substvars($substvars)`.
    pub fn apply_substvars(&mut self, substvars: &mut Substvars) {
        substvars.set_field_substvars(self, "F");
        let fields_snapshot: Vec<(String, String)> = self
            .entries
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        let re_comma = regex::Regex::new(r",[\s,]*,").unwrap();
        for (f, old_v) in fields_snapshot {
            let mut v = substvars.substvars(&old_v, false);
            if v != old_v {
                let sep = field_get_sep_type(&f);
                if sep & (FIELD_SEP_COMMA | FIELD_SEP_LINE) != 0 {
                    // drop empty/whitespace-only lines
                    let lines: Vec<&str> = v.split('\n').collect();
                    let mut kept: Vec<&str> = Vec::new();
                    for (i, l) in lines.iter().enumerate() {
                        if i > 0 && l.trim().is_empty() {
                            continue;
                        }
                        kept.push(l);
                    }
                    // perl: s/\n[ \t]*(\n|$)/$1/g — collapse \n + ws + (\n|$)
                    v = kept.join("\n");
                    // The perl regex removes the ws-only line AND one \n;
                    // reimplement literally below instead.
                    v = collapse_empty_lines(&old_v_subst(&mut v));
                }
                if sep & FIELD_SEP_COMMA != 0 {
                    // s/,[\s,]*,/,/g ; s/^\s*,\s*// ; s/\s*,\s*$//
                    v = re_comma.replace_all(&v, ",").to_string();
                    v = v
                        .trim_start()
                        .trim_start_matches(',')
                        .trim_start()
                        .to_string();
                    v = v.trim_end().trim_end_matches(',').trim_end().to_string();
                }
            }
            // ${} → $
            v = v.replace("${}", "$");
            if let Some(i) = self.pos(&f) {
                self.entries[i].value = v;
            }
        }
    }
}

fn old_v_subst(v: &mut String) -> String {
    std::mem::take(v)
}

/// perl `s/\n[ \t]*(\n|$)/$1/g` — remove a newline followed by
/// whitespace-then-(newline|end), keeping the second newline/end.
fn collapse_empty_lines(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let bytes = v.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            // lookahead: [ \t]*(\n|$)
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if j >= bytes.len() {
                // \n[ \t]*$ → replaced by $1 = '' (empty at end)
                // i.e. drop the \n and trailing ws
                break;
            }
            if bytes[j] == b'\n' {
                // keep the second \n, drop first + ws
                out.push('\n');
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn dp_set_errno(e: &std::io::Error) {
    sigmaos_dpkg_shlibs::set_errno(e);
}

/// `split /\s*:\s*/, $_, 2` — name must contain no whitespace.
fn split_field(line: &str) -> (Option<String>, Option<String>) {
    // find first ':' — perl split on \s*:\s* consumes surrounding ws
    if let Some(i) = line.find(':') {
        let name = line[..i].trim().to_string();
        let value = line[i + 1..].trim_start().to_string();
        (Some(name), Some(value))
    } else {
        // no colon → single field = whole line (may contain ws → invalid)
        (Some(line.to_string()), None)
    }
}

fn type_name(t: u32) -> Option<&'static str> {
    Some(match t {
        CTRL_TMPL_SRC => "source package stanza of template control file",
        CTRL_TMPL_PKG => "binary package stanza of template control file",
        CTRL_CHANGELOG => "parsed version of changelog",
        CTRL_COPYRIGHT_HEADER => "header stanza of copyright file",
        CTRL_COPYRIGHT_FILES => "files stanza of copyright file",
        CTRL_COPYRIGHT_LICENSE => "license stanza of copyright file",
        CTRL_TESTS => "source package tests control file",
        CTRL_REPO_RELEASE => "repository's Release file",
        CTRL_REPO_SRC => "stanza in repository's Sources file",
        CTRL_REPO_PKG => "stanza in repository's Packages file",
        CTRL_DSC => "source package control file",
        CTRL_DEB => "binary package control file",
        CTRL_FILE_BUILDINFO => "build information file",
        CTRL_FILE_CHANGES => "upload changes control file",
        CTRL_FILE_VENDOR => "vendor file",
        CTRL_FILE_STATUS => "stanza in dpkg's status file",
        _ => return None,
    })
}

// ---------------------------------------------------------------------
// field_transfer_single/all
// ---------------------------------------------------------------------

/// `field_transfer_single($from, $to, $field)` → Option<new field name>.
pub fn field_transfer_single(from: &Control, to: &mut Control, field: &str) -> Option<String> {
    let from_type = from.get_type();
    let to_type = to.get_type();
    let field = field_capitalize(field);
    if field_is_allowed_in(&field, &[from_type, to_type]) == Some(true) {
        let v = from.get(&field)?.to_string();
        to.set(&field, &v);
        return Some(field);
    }
    // custom X[SBC]-* fields
    let re = regex::Regex::new(r"(?i)^X([SBC]*)-").unwrap();
    if let Some(caps) = re.captures(&field) {
        let dest = caps[1].to_uppercase();
        let matches = (dest.contains('B') && to_type == CTRL_DEB)
            || (dest.contains('S') && to_type == CTRL_DSC)
            || (dest.contains('C') && to_type == CTRL_FILE_CHANGES);
        if matches {
            let new = re.replace(&field, "").to_string();
            let v = from.get(&field)?.to_string();
            to.set(&new, &v);
            return Some(new);
        } else if to_type != CTRL_DEB && to_type != CTRL_DSC && to_type != CTRL_FILE_CHANGES {
            let v = from.get(&field)?.to_string();
            to.set(&field, &v);
            return Some(field);
        }
    } else if field_is_allowed_in(&field, &[from_type]) != Some(true) {
        proc::warningf(
            "unknown information field '%s' in input data in %s",
            &[&field, from.get_name().unwrap_or("control information")],
        );
    }
    None
}

/// `field_transfer_all($from, $to)` — returns added field names.
pub fn field_transfer_all(from: &Control, to: &mut Control) -> Vec<String> {
    let mut res = Vec::new();
    for k in from.keys() {
        if let Some(f) = field_transfer_single(from, to, &k) {
            res.push(f);
        }
    }
    res
}

/// `field_parse_binary_source($ctrl)` → (source, version).
pub fn field_parse_binary_source(ctrl: &Control) -> Option<(String, String)> {
    let t = ctrl.get_type();
    if t != CTRL_REPO_PKG
        && t != CTRL_DEB
        && t != CTRL_FILE_CHANGES
        && t != CTRL_FILE_BUILDINFO
        && t != CTRL_FILE_STATUS
    {
        return None;
    }
    let (mut source, version);
    if let Some(s) = ctrl.get("Source") {
        source = s.to_string();
        let re = regex::Regex::new(r"^([^ ]+) +\(([^)]*)\)$").unwrap();
        let caps: Option<(String, String)> = re
            .captures(&source)
            .map(|c| (c[1].to_string(), c[2].to_string()));
        if let Some((ns, nv)) = caps {
            source = ns;
            version = nv;
        } else {
            version = ctrl.get("Version")?.to_string();
        }
    } else {
        source = ctrl.get("Package")?.to_string();
        version = ctrl.get("Version")?.to_string();
    }
    Some((source, version))
}

// ---------------------------------------------------------------------
// Dpkg::Control::Info
// ---------------------------------------------------------------------

#[derive(Clone)]
pub struct ControlInfo {
    pub source: Option<Control>,
    pub packages: Vec<Control>,
}

impl ControlInfo {
    /// `Dpkg::Control::Info->new($filename)` — undef filename skips load.
    pub fn new(filename: Option<&str>) -> Self {
        let mut info = ControlInfo {
            source: None,
            packages: Vec::new(),
        };
        if let Some(f) = filename {
            if !f.is_empty() {
                info.load(f);
            }
        }
        info
    }

    /// `load($file)`.
    pub fn load(&mut self, file: &str) {
        self.reset();
        if file == "-" {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            self.parse(&mut lock, "<standard input>");
            return;
        }
        let data = crate::compression::read_auto(file);
        let cursor = std::io::Cursor::new(data);
        let mut reader = BufReader::new(cursor);
        self.parse(&mut reader, file);
    }

    pub fn reset(&mut self) {
        self.source = None;
        self.packages.clear();
    }

    /// `parse($fh, $desc)`.
    pub fn parse<R: BufRead>(&mut self, fh: &mut R, desc: &str) {
        self.reset();
        let mut dot = 0u64;
        let mut cdata = Control::new(CTRL_TMPL_SRC);
        if !cdata.parse_dot(fh, desc, &mut dot) {
            return;
        }
        if !cdata.exists("Source") {
            cdata.parse_error(desc, dot, "first stanza lacks a 'Source' field");
        }
        self.source = Some(cdata);
        loop {
            let mut cdata = Control::new(CTRL_TMPL_PKG);
            if !cdata.parse_dot(fh, desc, &mut dot) {
                break;
            }
            if !cdata.exists("Package") {
                cdata.parse_error(desc, dot, "stanza lacks the 'Package' field");
            }
            if !cdata.exists("Architecture") {
                cdata.parse_error(desc, dot, "stanza lacks the 'Architecture' field");
            }
            self.packages.push(cdata);
        }
    }

    pub fn get_source(&self) -> Option<&Control> {
        self.source.as_ref()
    }

    /// `get_pkg_by_idx($idx)` — 1-based.
    pub fn get_pkg_by_idx(&self, idx: usize) -> Option<&Control> {
        self.packages.get(idx.wrapping_sub(1))
    }

    /// `get_pkg_by_name($name)`.
    pub fn get_pkg_by_name(&self, name: &str) -> Option<&Control> {
        self.packages
            .iter()
            .find(|p| p.get("Package") == Some(name))
    }

    pub fn get_packages(&self) -> &[Control] {
        &self.packages
    }

    /// `output()`.
    pub fn output(&self) -> String {
        let mut s = String::new();
        if let Some(src) = &self.source {
            s.push_str(&src.output());
        }
        for pkg in &self.packages {
            s.push('\n');
            s.push_str(&pkg.output());
        }
        s
    }
}

// ---------------------------------------------------------------------
// Dpkg::Control::Tests — CTRL_TESTS index of Entries.
// ---------------------------------------------------------------------

/// `Dpkg::Control::Tests::Entry` — CTRL_TESTS stanza.
#[derive(Clone)]
pub struct TestsEntry {
    pub ctrl: Control,
}

impl TestsEntry {
    pub fn new() -> Self {
        TestsEntry {
            ctrl: Control::new(CTRL_TESTS),
        }
    }

    /// Entry parse — requires Tests or Test-Command.
    pub fn parse<R: BufRead>(&mut self, fh: &mut R, desc: &str) -> bool {
        let mut dot = 0u64;
        self.parse_dot(fh, desc, &mut dot)
    }

    /// `parse` sharing perl's `$.` across entries on the same filehandle.
    pub fn parse_dot<R: BufRead>(&mut self, fh: &mut R, desc: &str, dot: &mut u64) -> bool {
        if !self.ctrl.parse_dot(fh, desc, dot) {
            return false;
        }
        if !self.ctrl.exists("Tests") && !self.ctrl.exists("Test-Command") {
            self.ctrl.parse_error(
                desc,
                *dot,
                "stanza lacks either 'Tests' or 'Test-Command' fields",
            );
        }
        true
    }
}

impl Default for TestsEntry {
    fn default() -> Self {
        Self::new()
    }
}

/// `Dpkg::Control::Tests` — ordered index keyed by stanza index.
#[derive(Clone, Default)]
pub struct ControlTests {
    pub items: Vec<TestsEntry>,
}

impl ControlTests {
    pub fn new() -> Self {
        ControlTests { items: Vec::new() }
    }

    /// `load($file)` — parse all entries.
    pub fn load(&mut self, file: &str) {
        if file == "-" {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            self.parse(&mut lock, "<standard input>");
            return;
        }
        let data = crate::compression::read_auto(file);
        let cursor = std::io::Cursor::new(data);
        let mut reader = BufReader::new(cursor);
        self.parse(&mut reader, file);
    }

    /// `parse($fh, $desc)` — returns count.
    pub fn parse<R: BufRead>(&mut self, fh: &mut R, desc: &str) -> usize {
        let mut dot = 0u64;
        let mut count = 0;
        loop {
            let mut item = TestsEntry::new();
            if !item.parse_dot(fh, desc, &mut dot) {
                break;
            }
            self.items.push(item);
            count += 1;
        }
        count
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `output()` — items separated by blank line.
    pub fn output(&self) -> String {
        let mut s = String::new();
        for (i, item) in self.items.iter().enumerate() {
            if i > 0 {
                s.push('\n');
            }
            s.push_str(&item.ctrl.output());
        }
        s
    }
}
