// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use sigmaos_dpkg_checkbuilddeps::version_check_full;
use sigmaos_dpkg_source::control::{field_capitalize, field_ordered_list, Control, CTRL_DSC};
use sigmaos_dpkg_source::pathutil::fileparse;
use std::process::Command;

#[test]
fn fileparse_matches_file_basename_semantics() {
    // Arrange & Act & Assert
    assert_eq!(fileparse("pkg"), ("pkg".to_string(), "./".to_string()));
    assert_eq!(fileparse("a/b"), ("b".to_string(), "a/".to_string()));
    assert_eq!(fileparse("../x"), ("x".to_string(), "../".to_string()));
}

#[test]
fn control_dsc_output_uses_field_order() {
    // Arrange
    let mut c = Control::new(CTRL_DSC);
    c.set("Files", "\nabc 1 f.tar.xz");
    c.set("Format", "3.0 (native)");
    c.set("Source", "pkg");
    c.set("Version", "1.0-1");

    // Act
    let out = c.output();

    // Assert — Format/Source/Version precede Files per FIELD_ORDER.
    let pos = |k: &str| out.find(k).unwrap();
    assert!(pos("Format:") < pos("Source:"));
    assert!(pos("Source:") < pos("Version:"));
    assert!(pos("Version:") < pos("Files:"));
    // Multiline checksum-style value keeps the leading-newline form.
    assert!(out.contains("Files:\n abc 1 f.tar.xz\n"));
}

#[test]
fn field_capitalize_and_ordered_list() {
    assert_eq!(field_capitalize("checksums-sha256"), "Checksums-Sha256");
    assert_eq!(field_capitalize("x-custom-field"), "X-Custom-Field");
    let order = field_ordered_list(CTRL_DSC);
    assert_eq!(order.first().map(String::as_str), Some("Format"));
    assert!(order.contains(&"Files".to_string()));
}

#[test]
fn version_check_full_semantics() {
    // valid upstream versions
    assert!(version_check_full("1.2.3").is_ok());
    assert!(version_check_full("1.0").is_ok());
    // invalid: empty version
    assert!(version_check_full("").is_err());
}

#[test]
fn cli_help_version_and_usage_errors() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_dpkg-source");

    // Act
    let help = Command::new(bin).arg("--help").output().expect("help");
    let version = Command::new(bin)
        .arg("--version")
        .output()
        .expect("version");
    let usage = Command::new(bin)
        .arg("--print-format")
        .output()
        .expect("usage");

    // Assert
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help.status.success());
    assert!(help_out.contains("dpkg-source"));
    assert!(help_out.contains("--build"));

    let ver_out = String::from_utf8_lossy(&version.stdout);
    assert!(version.status.success());
    assert!(ver_out.contains("Debian dpkg-source version"));
    assert!(ver_out.contains("NO warranty"));
    // perl prints a single trailing newline after the warranty line.
    assert!(ver_out.ends_with("NO warranty.\n"));
    assert!(!ver_out.ends_with("\n\n"));

    let err = String::from_utf8_lossy(&usage.stderr);
    assert_eq!(usage.status.code(), Some(2));
    assert!(err.contains("error: --print-format needs a directory"));
    assert!(err.contains("Use --help for program usage information."));
}
