# Changelog

## Unreleased

### Added

- faithful Rust port of dpkg-source 1.22.6: full module chain
  (Dpkg::Source::Package + V1/V2/V3 formats, Archive, Patch, Quilt,
  BinaryFiles, Compression, Control, Checksums, OpenPGP, Vendor,
  Conf) with perl-faithful `$!`/`$?`/`$@` exit-status model
  (2026-12-23, `5a15edc`..`c6877ad`)
- ship changelog.Debian.gz in .deb payload (2026-12-20, `379e21b`)
- add .deb packaging for the SigmaOS Debian overlay (2026-12-20, `c4ac30b`)

### Fixed

- strip ELF payload and repair changelog test (2026-12-20, `09f8231`)
- reference common-licenses/GPL-3 in copyright (2026-12-20, `ff136a4`)
- fail fast on missing -o value, add SPDX, replace dummy test with AAA tests (2026-12-19, `37767a4`)
- --help prints usage to stdout and exits 0 (2026-12-15, `3cac823`)

### Changed

- Match real dpkg-source artifact naming and member paths (2026-12-09, `976f544`)
- dpkg-source: preserve symlinks in source tarballs (2026-12-09, `c62d17b`)
- dpkg-source-compatible source package builder (-b direction) (2026-12-09, `608adff`)
