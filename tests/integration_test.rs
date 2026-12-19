// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use sigmaos_dpkg_source::{filename_version, parse_changelog_head, split_version};
use std::process::Command;

#[test]
fn version_helpers_split_upstream_and_revision() {
    // Arrange & Act & Assert
    assert_eq!(
        split_version("1.2.3-4"),
        ("1.2.3".to_string(), Some("4".to_string()))
    );
    assert_eq!(split_version("1.2.3"), ("1.2.3".to_string(), None));
    assert_eq!(filename_version("2:1.2.3-4"), "1.2.3-4");
}

#[test]
fn parse_changelog_head_extracts_package_and_version() {
    // Arrange
    let text = "sigma-app (1.4.2-1) trixie; urgency=medium\n\n  * Initial release.\n";

    // Act
    let head = parse_changelog_head(text).expect("parse head");

    // Assert
    assert_eq!(head.package, "sigma-app");
    assert_eq!(head.version, "1.4.2-1");
}

#[test]
fn cli_help_and_missing_output_dir_flag_fail_fast() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_dpkg-source");

    // Act
    let help = Command::new(bin).arg("--help").output().expect("help");
    let bad_o = Command::new(bin)
        .arg("-o")
        .output()
        .expect("missing -o value");

    // Assert
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("dpkg-source"));
    assert_eq!(bad_o.status.code(), Some(2));
}
