//! `Dpkg::OpenPGP` + `Dpkg::OpenPGP::Backend` + backends SOP,
//! Sequoia and GnuPG — faithful port of dpkg 1.22.6.
//!
//! Only the `verify` API surface is needed by dpkg-source
//! (`get_trusted_keyrings`, `armor`, `dearmor`, `inline_verify`,
//! `verify`), but the backend selection logic (`auto` → first backend
//! with a verify command among sop, sq, gpg) is preserved.

use base64::Engine;
use std::fs;

use crate::pathutil::find_command;
use crate::proc::{self, SpawnOpts, WaitStatus};
use sigmaos_dpkg_shlibs as dp;

// ---------------------------------------------------------------------
// Dpkg::OpenPGP::ErrorCodes
// ---------------------------------------------------------------------

pub const OPENPGP_OK: i32 = 0;
pub const OPENPGP_NO_SIG: i32 = 3;
pub const OPENPGP_MISSING_ARG: i32 = 19;
pub const OPENPGP_UNSUPPORTED_OPTION: i32 = 37;
pub const OPENPGP_BAD_DATA: i32 = 41;
pub const OPENPGP_EXPECTED_TEXT: i32 = 53;
pub const OPENPGP_OUTPUT_EXISTS: i32 = 59;
pub const OPENPGP_MISSING_INPUT: i32 = 61;
pub const OPENPGP_KEY_IS_PROTECTED: i32 = 67;
pub const OPENPGP_UNSUPPORTED_SUBCMD: i32 = 69;
pub const OPENPGP_KEY_CANNOT_SIGN: i32 = 79;

pub const OPENPGP_MISSING_CMD: i32 = -1;
pub const OPENPGP_NEEDS_KEYSTORE: i32 = -2;
pub const OPENPGP_CMD_CANNOT_SIGN: i32 = -3;

/// `openpgp_errorcode_to_string($code)`.
pub fn openpgp_errorcode_to_string(code: i32) -> String {
    let msg = match code {
        OPENPGP_OK => "success",
        OPENPGP_NO_SIG => "no acceptable signature found",
        OPENPGP_MISSING_ARG => "missing required argument",
        OPENPGP_UNSUPPORTED_OPTION => "unsupported option",
        OPENPGP_BAD_DATA => "invalid data type",
        OPENPGP_EXPECTED_TEXT => "non-text input where text expected",
        OPENPGP_OUTPUT_EXISTS => "output file already exists",
        OPENPGP_MISSING_INPUT => "input file does not exist",
        OPENPGP_KEY_IS_PROTECTED => "cannot unlock password-protected key",
        OPENPGP_UNSUPPORTED_SUBCMD => "unsupported subcommand",
        OPENPGP_KEY_CANNOT_SIGN => "key is not signature-capable",
        OPENPGP_MISSING_CMD => "missing OpenPGP implementation",
        OPENPGP_NEEDS_KEYSTORE => "specified key needs a keystore",
        OPENPGP_CMD_CANNOT_SIGN => "OpenPGP backend command cannot sign",
        _ => return format!("error code {code}"),
    };
    msg.to_string()
}

// ---------------------------------------------------------------------
// Backend base — command auto-detection
// ---------------------------------------------------------------------

/// `_detect_cmd($cmd, $default)` — 'auto'/undef picks first found.
fn detect_cmd(cmd: &Option<String>, default: &[&str]) -> Option<String> {
    match cmd {
        None => default.iter().find_map(|c| find_command(c)),
        Some(c) if c == "auto" => default.iter().find_map(|c| find_command(c)),
        Some(c) => find_command(c),
    }
}

struct Backend {
    kind: BackendKind,
    cmdv: Option<String>,
    cmd: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum BackendKind {
    Sop,
    Sequoia,
    GnuPG,
    /// Dummy backend — no commands at all.
    Dummy,
}

const SOP_CMD: &[&str] = &["sqop", "pgpainless-cli"];
const SEQUOIA_CMD: &[&str] = &["sq"];
const GNUPG_CMDV: &[&str] = &["gpgv-sq", "gpgv"];
const GNUPG_CMD: &[&str] = &["gpg-sq", "gpg"];

impl Backend {
    fn new(kind: BackendKind, cmdv: &[&str], cmd: &[&str]) -> Self {
        Backend {
            kind,
            cmdv: detect_cmd(&None, cmdv),
            cmd: detect_cmd(&None, cmd),
        }
    }

    fn dummy() -> Self {
        Backend {
            kind: BackendKind::Dummy,
            cmdv: None,
            cmd: None,
        }
    }

    /// `has_verify_cmd`.
    fn has_verify_cmd(&self) -> bool {
        match self.kind {
            BackendKind::GnuPG => self.cmdv.is_some() || self.cmd.is_some(),
            _ => self.cmd.is_some(),
        }
    }

    /// `get_trusted_keyrings` — GnuPG only.
    fn trusted_keyrings(&self) -> Vec<String> {
        if self.kind != BackendKind::GnuPG {
            return Vec::new();
        }
        let keystore = if let Ok(h) = std::env::var("GNUPGHOME") {
            if !h.is_empty() && proc::perl_d(&h) {
                Some(h)
            } else {
                None
            }
        } else {
            None
        }
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|h| proc::perl_d(&format!("{h}/.gnupg")))
                .map(|h| format!("{h}/.gnupg"))
        });
        let Some(keystore) = keystore else {
            return Vec::new();
        };
        ["trustedkeys.kbx", "trustedkeys.gpg"]
            .iter()
            .map(|k| format!("{keystore}/{k}"))
            .filter(|k| perl_r(k))
            .collect()
    }
}

/// perl `-r $file` — access(2) R_OK for the real uid.
fn perl_r(path: &str) -> bool {
    rustix::fs::access(path, rustix::fs::Access::READ_OK).is_ok()
}

// ---------------------------------------------------------------------
// Dpkg::OpenPGP
// ---------------------------------------------------------------------

/// `Dpkg::OpenPGP->new(needs => { api => 'verify' })`.
pub struct OpenPGP {
    backend: Backend,
}

impl OpenPGP {
    /// `new` with api 'verify' (the only API dpkg-source needs).
    pub fn new_verify() -> Self {
        // _auto_backend with needs{api => 'verify'}: first backend
        // (sop, sq, gpg) whose verify command exists.
        let candidates = [
            (BackendKind::Sop, SOP_CMD, SOP_CMD),
            (BackendKind::Sequoia, SEQUOIA_CMD, SEQUOIA_CMD),
            (BackendKind::GnuPG, GNUPG_CMDV, GNUPG_CMD),
        ];
        for (kind, cv, c) in candidates {
            let b = Backend::new(kind, cv, c);
            if b.has_verify_cmd() {
                return OpenPGP { backend: b };
            }
        }
        OpenPGP {
            backend: Backend::dummy(),
        }
    }

    /// `get_trusted_keyrings`.
    pub fn get_trusted_keyrings(&self) -> Vec<String> {
        self.backend.trusted_keyrings()
    }

    /// `armor($type, $in, $out)`.
    pub fn armor(&self, type_: &str, input: &str, output: &str) -> i32 {
        match self.backend.kind {
            BackendKind::Sop => sop_exec(
                Some(input),
                Some(output),
                &["armor".to_string()],
                self.backend.cmd.as_deref(),
            ),
            BackendKind::Sequoia => {
                let Some(cmd) = &self.backend.cmd else {
                    return OPENPGP_MISSING_CMD;
                };
                let rc = sq_exec(
                    cmd,
                    &[
                        "toolbox".into(),
                        "armor".into(),
                        "--output".into(),
                        output.to_string(),
                        input.to_string(),
                    ],
                );
                if rc != 0 {
                    OPENPGP_BAD_DATA
                } else {
                    OPENPGP_OK
                }
            }
            BackendKind::GnuPG => self.gpg_armor(type_, input, output),
            BackendKind::Dummy => OPENPGP_UNSUPPORTED_SUBCMD,
        }
    }

    /// `dearmor($type, $in, $out)`.
    pub fn dearmor(&self, type_: &str, input: &str, output: &str) -> i32 {
        match self.backend.kind {
            BackendKind::Sop => sop_exec(
                Some(input),
                Some(output),
                &["dearmor".to_string()],
                self.backend.cmd.as_deref(),
            ),
            BackendKind::Sequoia => {
                let Some(cmd) = &self.backend.cmd else {
                    return OPENPGP_MISSING_CMD;
                };
                let rc = sq_exec(
                    cmd,
                    &[
                        "toolbox".into(),
                        "dearmor".into(),
                        "--output".into(),
                        output.to_string(),
                        input.to_string(),
                    ],
                );
                if rc != 0 {
                    OPENPGP_BAD_DATA
                } else {
                    OPENPGP_OK
                }
            }
            BackendKind::GnuPG => self.gpg_dearmor(type_, input, output),
            BackendKind::Dummy => OPENPGP_UNSUPPORTED_SUBCMD,
        }
    }

    /// `inline_verify($inlinesigned, $data, @certs)`.
    pub fn inline_verify(&self, inlinesigned: &str, data: Option<&str>, certs: &[String]) -> i32 {
        match self.backend.kind {
            BackendKind::Sop => {
                let mut args = vec!["inline-verify".to_string()];
                args.extend(certs.iter().cloned());
                sop_exec(Some(inlinesigned), data, &args, self.backend.cmd.as_deref())
            }
            BackendKind::Sequoia => {
                let Some(cmd) = &self.backend.cmd else {
                    return OPENPGP_MISSING_CMD;
                };
                let mut args: Vec<String> = vec!["verify".into()];
                for c in certs {
                    args.push("--signer-file".into());
                    args.push(c.clone());
                }
                if let Some(d) = data {
                    args.push("--output".into());
                    args.push(d.to_string());
                }
                args.push(inlinesigned.to_string());
                let rc = sq_exec(cmd, &args);
                if rc != 0 {
                    OPENPGP_NO_SIG
                } else {
                    OPENPGP_OK
                }
            }
            BackendKind::GnuPG => self.gpg_verify(inlinesigned, None, data, certs),
            BackendKind::Dummy => OPENPGP_UNSUPPORTED_SUBCMD,
        }
    }

    /// `verify($data, $sig, @certs)`.
    pub fn verify(&self, data: &str, sig: &str, certs: &[String]) -> i32 {
        match self.backend.kind {
            BackendKind::Sop => {
                let mut args = vec!["verify".to_string(), sig.to_string()];
                args.extend(certs.iter().cloned());
                sop_exec(Some(data), None, &args, self.backend.cmd.as_deref())
            }
            BackendKind::Sequoia => {
                let Some(cmd) = &self.backend.cmd else {
                    return OPENPGP_MISSING_CMD;
                };
                let mut args: Vec<String> = vec!["verify".into()];
                for c in certs {
                    args.push("--signer-file".into());
                    args.push(c.clone());
                }
                args.push("--detached".into());
                args.push(sig.to_string());
                args.push(data.to_string());
                let rc = sq_exec(cmd, &args);
                if rc != 0 {
                    OPENPGP_NO_SIG
                } else {
                    OPENPGP_OK
                }
            }
            BackendKind::GnuPG => self.gpg_verify(data, Some(sig), None, certs),
            BackendKind::Dummy => OPENPGP_UNSUPPORTED_SUBCMD,
        }
    }
}

// ---------------------------------------------------------------------
// SOP backend — `sop`/`sqop`/`pgpainless-cli`
// ---------------------------------------------------------------------

/// `_sop_exec($io, @exec)` — from_file/to_file/error_to_string.
fn sop_exec(input: Option<&str>, out: Option<&str>, args: &[String], cmd: Option<&str>) -> i32 {
    let Some(cmd) = cmd else {
        return OPENPGP_MISSING_CMD;
    };
    let mut exec = vec![cmd.to_string()];
    exec.extend(args.iter().cloned());
    let mut o = SpawnOpts {
        exec,
        stdin_file: input.map(|s| s.to_string()),
        stdout_file: Some(out.unwrap_or("/dev/null").to_string()),
        error_to_string: true,
        timeout: Some(10),
        ..SpawnOpts::default()
    };
    o.wait_child = true;
    o.nocheck = true;
    let (st, _out, err) = proc::spawn_capture_status(&o);
    match st {
        WaitStatus::Exited(code) => {
            if code != 0 {
                eprint!("{err}");
            }
            code
        }
        _ => proc::subprocerr(&format!("{} {}", cmd, args.join(" "))),
    }
}

// ---------------------------------------------------------------------
// Sequoia backend — `sq`
// ---------------------------------------------------------------------

/// `_sq_exec(@exec)` — to_string/error_to_string; prints both on
/// nonzero exit, returns the exit status.
fn sq_exec(cmd: &str, args: &[String]) -> i32 {
    let mut exec = vec![cmd.to_string()];
    exec.extend(args.iter().cloned());
    let o = SpawnOpts {
        exec: exec.clone(),
        error_to_string: true,
        timeout: Some(10),
        ..SpawnOpts::default()
    };
    let (st, out, err) = proc::spawn_capture_status(&o);
    match st {
        WaitStatus::Exited(code) => {
            if code != 0 {
                eprint!("{out}{err}");
            }
            code
        }
        _ => proc::subprocerr(&exec.join(" ")),
    }
}

// ---------------------------------------------------------------------
// GnuPG backend — `gpgv-sq`/`gpgv` verify, `gpg-sq`/`gpg` dearmor,
// plus the _pgp_* ASCII-armor helpers.
// ---------------------------------------------------------------------

impl OpenPGP {
    /// `_gpg_exec(@exec)` — capture, print on nonzero, return status.
    fn gpg_exec(&self, exec: &[String]) -> i32 {
        let o = SpawnOpts {
            exec: exec.to_vec(),
            error_to_string: true,
            timeout: Some(10),
            ..SpawnOpts::default()
        };
        let (st, out, err) = proc::spawn_capture_status(&o);
        match st {
            WaitStatus::Exited(code) => {
                if code != 0 {
                    eprint!("{out}{err}");
                }
                code
            }
            _ => proc::subprocerr(&exec.join(" ")),
        }
    }

    /// `_gpg_options_weak_digests`.
    fn weak_digests() -> Vec<String> {
        ["SHA1", "RIPEMD160"]
            .iter()
            .flat_map(|d| ["--weak-digest".to_string(), d.to_string()])
            .collect()
    }

    /// `_gpg_verify($signeddata, $sig, $data, @certs)`.
    fn gpg_verify(
        &self,
        signeddata: &str,
        sig: Option<&str>,
        data: Option<&str>,
        certs: &[String],
    ) -> i32 {
        if !self.backend.has_verify_cmd() {
            return OPENPGP_MISSING_CMD;
        }
        let gpg_home = proc::tempdir_tmpdir("dpkg-gpg-verify.XXXXXXXX");
        let mut gpg_opts: Vec<String> = Self::weak_digests();
        gpg_opts.push("--homedir".into());
        gpg_opts.push(gpg_home.clone());

        let mut exec: Vec<String> = Vec::new();
        if let Some(cmdv) = &self.backend.cmdv {
            exec.push(cmdv.clone());
            exec.extend(gpg_opts.iter().cloned());
            // gpgv needs trustedkeys.gpg to exist.
            crate::functions::file_touch(&format!("{gpg_home}/trustedkeys.gpg"));
        } else if let Some(cmd) = &self.backend.cmd {
            exec.push(cmd.clone());
            let mut cmd_opts = vec![
                "--no-options".to_string(),
                "--no-default-keyring".to_string(),
                "--batch".to_string(),
                "--quiet".to_string(),
            ];
            cmd_opts.extend(gpg_opts.iter().cloned());
            exec.extend(cmd_opts);
        } else {
            return OPENPGP_MISSING_CMD;
        }

        for cert in certs {
            // File::Temp->new(UNLINK => 1, SUFFIX => '.pgp').
            let certring = proc::tempfile("dpkg-cert.XXXXXX.pgp", "/tmp");
            let mut use_cert = cert.clone();
            let rc;
            if cert.ends_with(".kbx") {
                // Accept keybox keyrings as-is.
                rc = 1;
            } else if self.backend.cmdv.is_none() {
                if let Some(cmd) = &self.backend.cmd {
                    let mut dearmor_exec = vec![cmd.clone()];
                    dearmor_exec.extend([
                        "--no-options".into(),
                        "--no-default-keyring".into(),
                        "--batch".into(),
                        "--quiet".into(),
                    ]);
                    dearmor_exec.extend(gpg_opts.iter().cloned());
                    dearmor_exec.extend([
                        "--yes".into(),
                        "--output".into(),
                        certring.clone(),
                        "--dearmor".into(),
                        cert.clone(),
                    ]);
                    rc = self.gpg_exec(&dearmor_exec);
                } else {
                    rc = OPENPGP_MISSING_CMD;
                }
            } else {
                rc = self.gpg_dearmor("PUBLIC KEY BLOCK", cert, &certring);
            }
            // perl: `$certring = $cert if $rc` — fall back to the
            // original cert whenever dearmor did not succeed.
            if rc == 0 {
                use_cert = certring.clone();
            }
            exec.push("--keyring".into());
            exec.push(use_cert);
            let _ = fs::remove_file(&certring);
        }
        if let Some(d) = data {
            exec.push("--output".into());
            exec.push(d.to_string());
        }
        if self.backend.cmdv.is_none() {
            exec.push("--verify".into());
        }
        if let Some(s) = sig {
            exec.push(s.to_string());
        }
        exec.push(signeddata.to_string());

        let rc = self.gpg_exec(&exec);
        if rc != 0 {
            return OPENPGP_NO_SIG;
        }
        OPENPGP_OK
    }

    // -- _pgp_* ASCII armor helpers ------------------------------------

    /// `_pgp_dearmor_data($type, $data)` → Option<Vec<u8>>.
    fn pgp_dearmor_data(type_: &str, data: &[u8]) -> Option<Vec<u8>> {
        let text = String::from_utf8_lossy(data);
        // -----BEGIN PGP <type>-----\n (headers)* \n <base64> \n (=crc)? END
        let begin = format!("-----BEGIN PGP {type_}-----");
        let end = format!("-----END PGP {type_}-----");
        let bstart = text.find(&begin)?;
        let body_start = bstart + begin.len();
        let bend = text[body_start..].find(&end)? + body_start;
        let body = &text[body_start..bend];
        // skip header lines "Key: value" and blank lines until base64
        let mut b64 = String::new();
        let mut in_data = false;
        for line in body.lines() {
            let line = line.trim_end_matches(['\r', '\t', ' ']);
            if !in_data {
                if line.trim().is_empty() {
                    in_data = true;
                    continue;
                }
                // header line "tag: value" or continuation
                if line.contains(": ") || line.starts_with(' ') || line.starts_with('\t') {
                    continue;
                }
                in_data = true;
            }
            if let Some(stripped) = line.strip_prefix('=') {
                // checksum line — 4 base64 chars; ignore per RFC draft
                if stripped.len() == 4 {
                    break;
                }
            }
            b64.push_str(line.trim());
        }
        base64::engine::general_purpose::STANDARD.decode(b64).ok()
    }

    /// `_pgp_armor_checksum($data)` — CRC24.
    fn pgp_armor_checksum(data: &[u8]) -> String {
        const CRC24_INIT: u32 = 0xB704CE;
        const CRC24_GENERATOR: u32 = 0x864CFB;
        let mut crc = CRC24_INIT;
        for &b in data {
            crc ^= (b as u32) << 16;
            for _ in 0..8 {
                crc <<= 1;
                if crc & 0x1000000 != 0 {
                    crc &= 0xffffff;
                    crc ^= CRC24_GENERATOR;
                }
            }
        }
        let sum: [u8; 3] = [
            ((crc >> 16) & 0xff) as u8,
            ((crc >> 8) & 0xff) as u8,
            (crc & 0xff) as u8,
        ];
        base64::engine::general_purpose::STANDARD.encode(sum)
    }

    /// `_pgp_armor_data($type, $data)`.
    fn pgp_armor_data(type_: &str, data: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        // encode_base64($data, '') then s/(.{1,64})/$1\n/g, chomp
        let mut out = String::new();
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        if out.ends_with('\n') {
            out.pop();
        }
        let crc = Self::pgp_armor_checksum(data);
        format!("-----BEGIN PGP {type_}-----\n\n{out}\n={crc}\n-----END PGP {type_}-----\n")
    }

    /// `armor($type, $in, $out)` — GnuPG backend.
    fn gpg_armor(&self, type_: &str, input: &str, output: &str) -> i32 {
        let raw = crate::functions::file_slurp(input);
        let data =
            Self::pgp_dearmor_data(type_, raw.as_bytes()).unwrap_or_else(|| raw.into_bytes());
        let armor = Self::pgp_armor_data(type_, &data);
        crate::functions::file_dump(output, &armor);
        OPENPGP_OK
    }

    /// `dearmor($type, $in, $out)` — GnuPG backend.
    fn gpg_dearmor(&self, type_: &str, input: &str, output: &str) -> i32 {
        let armor = crate::functions::file_slurp(input);
        match Self::pgp_dearmor_data(type_, armor.as_bytes()) {
            Some(data) => {
                if let Err(e) = fs::write(output, &data) {
                    dp::set_errno(&e);
                    proc::syserr(&format!("cannot write {output}"));
                }
                OPENPGP_OK
            }
            None => OPENPGP_BAD_DATA,
        }
    }
}
