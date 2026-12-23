//! `Dpkg::Source::Package::V3::Custom` — pseudo format "3.0 (custom)".
//!
//! Faithful port of dpkg 1.22.6 `Dpkg/Source/Package/V3/Custom.pm`.

use crate::package::{CmdlineOpt, Package};
use crate::proc;

/// `describe_cmdline_options`.
pub fn describe_cmdline_options() -> Vec<CmdlineOpt> {
    vec![CmdlineOpt {
        name: "--target-format=<value>",
        help: "define the format of the generated source package",
        when: "build",
    }]
}

/// `parse_cmdline_option`.
pub fn parse_cmdline_option(pkg: &mut Package, opt: &str) -> bool {
    if let Some(v) = opt.strip_prefix("--target-format=") {
        pkg.options.target_format = Some(v.to_string());
        return true;
    }
    false
}

/// `do_extract`.
pub fn do_extract(_pkg: &mut Package, _newdirectory: &str) {
    proc::error("Format '3.0 (custom)' is only used to create source packages");
}

/// `can_build`.
pub fn can_build(pkg: &Package, _dir: &str) -> (bool, String) {
    if pkg.options.argv.is_empty() {
        return (false, "no files indicated on command line".to_string());
    }
    (true, String::new())
}

/// `do_build`.
pub fn do_build(pkg: &mut Package, _dir: &str) {
    // Update real target format.
    let Some(format) = pkg.options.target_format.clone() else {
        proc::error("--target-format option is missing");
    };
    pkg.fields.set("Format", &format);
    // Add all files.
    for file in pkg.options.argv.clone() {
        pkg.add_file(&file);
    }
}
