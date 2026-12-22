# SigmaOS-dpkg-source

> `dpkg-source`-compatible Debian source package builder

Builds Debian source packages (`.dsc` + orig/debian tarballs) from an
unpacked source tree — the `dpkg-buildpackage` counterpart that packages
source rather than binaries.

## Details

- **Kind:** binary + library (`sigmaos-dpkg-source`)
- **Language:** Rust
- **Maturity:** Implemented — `cargo test`; `tests/build-deb.sh` PASS
- **License:** GPL-3.0-or-later

## Build & Test

```sh
cargo build --release
cargo test
cargo clippy -- -D warnings
cargo fmt --check
tests/build-deb.sh
```

## Usage

```sh
sigmaos-dpkg-source --build [--output-dir DIR] [source-dir]
sigmaos-dpkg-source --extract <package.dsc|debian.tar.*>
```

`--build` produces the `.dsc` plus `orig`/`debian` tarballs;
`--extract` unpacks a source package back into a tree. See `--help` for
the full option set.

## What's next

`-x` extraction polish, `--diffghz`, and signature support — see
`COMPONENT.toml`.

## See Also

- [SigmaOS-dpkg-gencontrol](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-gencontrol)
- [SigmaOS-dpkg-parsechangelog](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg-parsechangelog)
