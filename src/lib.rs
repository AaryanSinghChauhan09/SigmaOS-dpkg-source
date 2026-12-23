#![forbid(unsafe_code)]
//! SigmaOS-dpkg-source: faithful port of `dpkg-source` 1.22.6
//! (dpkg-dev) — Debian source package (.dsc + tarballs) build and
//! extract tool.
//!
//! Module layout mirrors the perl `Dpkg::` modules:
//!   proc.rs        process spawning, $? / $! tracking, exit handlers
//!   functions.rs   Dpkg::File-ish helpers (slurp/dump/touch/make_path)
//!   pathutil.rs    Dpkg::Path / File::Basename / File::Spec
//!   control.rs     Dpkg::Control (HashCore/Info/Tests/Fields metadata)
//!   fields.rs      generated Dpkg::Control::FieldsCore table
//!   substvars.rs   Dpkg::Substvars
//!   conf.rs        Dpkg::Conf (debian/source/{options,local-options})
//!   vendor.rs      Dpkg::Vendor hook dispatch
//!   compression.rs Dpkg::Compression (external compressor procs)
//!   archive.rs     Dpkg::Source::Archive (tar + compression pipeline)
//!   patch.rs       Dpkg::Source::Patch (filterdiff/dpatch driver)
//!   binaryfiles.rs Dpkg::Source::BinaryFiles
//!   quilt.rs       Dpkg::Source::Quilt / SrcQuilt (patch series/db)
//!   checksums.rs   Dpkg::Checksums
//!   openpgp.rs     Dpkg::OpenPGP (gpg/pgp/sequoia/sq backends)
//!   format.rs      Dpkg::Source::Format
//!   package.rs     Dpkg::Source::Package base class
//!   pkg_v1.rs      ...::V1  (format "1.0")
//!   pkg_v2.rs      ...::V2  (format "2.0")
//!   pkg_v3.rs      ...::V3::* (native/quilt/git/bzr/custom)

pub mod archive;
pub mod binaryfiles;
pub mod checksums;
pub mod compression;
pub mod conf;
pub mod control;
pub mod fields;
pub mod format;
pub mod functions;
pub mod openpgp;
pub mod package;
pub mod patch;
pub mod pathutil;
pub mod pkg_v1;
pub mod pkg_v2;
pub mod pkg_v3;
pub mod proc;
pub mod quilt;
pub mod substvars;
pub mod vendor;
