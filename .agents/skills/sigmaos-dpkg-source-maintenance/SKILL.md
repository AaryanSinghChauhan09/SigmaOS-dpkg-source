---
name: sigmaos-dpkg-source-maintenance
description: Maintenance rules, current status, competitor gap analysis, and verification gates for SigmaOS-dpkg-source.
---

# SigmaOS-dpkg-source — Component Maintenance Skill

Use this skill whenever modifying `SigmaOS-dpkg-source` code, tests, manifests, or documentation.

## 1. Component Identity

| Field | Value |
|-------|-------|
| **Name** | `SigmaOS-dpkg-source` |
| **Kebab** | `dpkg-source` |
| **Description** | dpkg-source-compatible Debian source package builder (.dsc + tarballs) |
| **Version** | 0.1.0 |
| **Kind** | component |
| **Category** | Package Management |
| **Language** | rust |
| **License** | GPL-3.0-or-later |
| **Tier** | Tier 2 |
| **Provides** | "dpkg-source", "sigmaos-dpkg-source" |
| **Depends on** | None declared |

## 2. Current Status

- **Working State:** Faithful port complete — full `dpkg-source` 1.22.6 module chain ported (`src/package.rs`, `pkg_v1.rs`, `pkg_v2.rs`, `pkg_v3*.rs`, `archive.rs`, `patch.rs`, `quilt.rs`, `binaryfiles.rs`, `compression.rs`, `control.rs`, `checksums.rs`, `openpgp.rs`, `vendor.rs`, `conf.rs`, `substvars.rs`, `pathutil.rs`, `functions.rs`, `proc.rs`)
- **Maturity:** Functional; differential-verified vs reference
- **Test Evidence:** cargo test + tests/build-deb.sh PASS; **differential-verified vs dpkg-source 1.22.6 (2026-12-23, `c6877ad`)** — 26/27 CLI scenarios byte-identical (sole diff = tempfile-name readdir nondeterminism, real-vs-real differs); `-b` artifacts byte-identical for 1.0, 3.0 (native), 3.0 (quilt); `-x` .dsc trees+streams identical
- **Next Milestone:** signature-verification paths (`--require-valid-signature`, keyrings), 3.0 (git)/(bzr)/(custom) depth, wider fixture coverage
- **CI Workflows:** .github/workflows/ci.yml
- **Git State:** `main` @ c6877ad clean, pushed

## 3. Rules & Guidelines

### 3.1 Non-Negotiable Directives (all SigmaOS repos)

- **SigmaOS Identity Only:** No upstream distro names, trademarks, or project references in shipped code, CLI output, comments, or UI strings. Internal skills and gap matrices may name competitors for benchmarking only.
- **No Demo, No Stub:** Every scaffold, `todo!()`, `unimplemented!()`, or dummy output must be real, tested, production-ready code before the work is considered done.
- **No Unsafe Code:** Rust crates enforce `#![forbid(unsafe_code)]` at the crate root. Exceptions only for kernel/driver/FFI crates with explicit, justified, reviewed `unsafe` blocks.
- **GPL-3.0-or-later:** All SigmaOS components carry `GPL-3.0-or-later`. Never introduce an incompatible license or strip license headers.
- **Zero Hardcoded Secrets:** No API keys, tokens, passwords, or private keys in source, configuration files, or logs. Use environment variables or `SigmaOS-secret-manager`.

### 3.2 Component-Specific Rules

### Debian-Specific Rules
- **deb822 Compliance:** Preserve field ordering and continuation-line folding (space/tab) in `.sources` and control files; synthesize MD5sum/SHA1/SHA256/Size checksums cleanly.
- **dpkg Parity:** Maintain differential test parity with dpkg 1.22 / apt 2.x; never use `SKIP` checksums in PKGBUILDs — replace with real `sha256sums`.
- **Reproducible Builds:** Record SOURCE_DATE_EPOCH, snapshot.debian.org timestamps, and dpkg-query/apt-cache policy manifests; eliminate timestamp nondeterminism in ar/tar/squashfs/xorriso outputs.
- **Rootfs Bootstrap:** Support cross-architecture rootfs bootstrapping via qemu-*-static user-mode staging when host != target architecture.
- **debconf Protocol:** Implement frontend/backend wire protocol, selections store, question database; support template expansion and gettext.
- **Clean-Room Packaging:** Build .deb packages in clean chroots (sbuild/pbuilder/mmdebstrap); mandatory lintian, piuparts, autopkgtest gates.
- **Signed Archives:** Use signed-by keyrings; never use deprecated apt-key; manage trixie-sigmaos via reprepro/aptly with GPG-signed InRelease.
- **Installer Parity:** Support declarative unattended preseed, automatic UEFI+BIOS detection, LUKS2 encryption, guided/manual partitioning; destructive ops default to --dry-run.

### 3.3 Build & Test Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

### 3.4 Perl `$!`/`$?`/`$@` exit-status model (learned via differential testing)

Exit-code parity depends on emulating perl's globals — divergences here
produce wrong exit codes with identical stderr:

- `die` exit = `$!` (nonzero) else decoded `$?` else 255 — `$!` WINS
  over `$?` (verified: `$!=2; system("false"); die` → exit 2).
- Filetests (`-e`/`-f`/`-d`/`-l`/`-s`/`-r`/`-x`) set `$!` on failure,
  preserve on success; `-x` uses `access(X_OK)` (dirs count).
- Successful `open`/`sysopen` leaves `$!` = ENOTTY(25); successful
  `read`/`sysread` resets `$!` = 0; `print`/`write`/`close` preserve.
- Pipe `close`/`pclose` after clean child exit resets `$!` = 0;
  `system()`/`waitpid` do NOT touch `$!`.
- Cold `require` (first load of a module) clears `$!` = 0; warm
  requires preserve it — model via `dp::perl_require(module)`.
- `fork()` children inherit the `setup_color` probe state — use
  `dp::color_probed()` when emulating child-side report/die.
- `File::Find` order: within a dir, non-dir entries `wanted()` inline
  in readdir order; dirs deferred (wanted+recursion) in readdir order,
  capped at `st_nlink - 2` — see `patch.rs::file_find_order`.
- Main script: dir arg `.` → `$dir = basename(getcwd()); chdir '..'`
  (build artifacts land in the PARENT directory).

## 4. Competitor Gap Analysis

Compare this component against open-source operating system equivalents. Never surface competitor names in shipped code or UI — use them only in internal skills, gap matrices, and wiki benchmarks.

| Competitor OS | Equivalent Feature | SigmaOS Status | Gap | Action |
|---------------|-------------------|----------------|-----|--------|
| dpkg 1.22 / apt 2.x (Debian trixie) | deb822 sources, .deb archive handling, package database | SigmaOS-dpkg, SigmaOS-apt exist | Differential test parity with dpkg 1.22 / apt 2.x | Maintain per-release dpkg/apt differential test parity |
| debconf (Debian) | Frontend/backend wire protocol, selections store, question database | SigmaOS-debconf exists | template expansion + gettext integration | Complete debconf template expansion and gettext support |
| mmdebstrap (Debian) | Debian-compatible rootfs bootstrap, cross-arch QEMU staging | SigmaOS-mmdebstrap exists | Live package installation in isolated disposable environment | Verify live package installation in disposable environment |
| debian-installer / d-i (Debian) | Preseed unattended install, UEFI+BIOS, LUKS2 encryption | SigmaOS-live-installer exists | Full debian-installer parity for preseed and partitioning | Add LUKS2, UEFI+BIOS, and full preseed support |
| live-build (Debian) | Reproducible live ISO build with SOURCE_DATE_EPOCH | SigmaOS-ISO exists | Deterministic squashfs/xorriso output, snapshot.debian.org pinning | Enforce reproducible builds with pinned timestamps |
| pacman/libalpm (Arch) | Package install/remove, dependency resolution | SigmaOS-packages exists | Deterministic dependency planning | Complete dependency solver |
| nix/nixpkgs | Declarative package manifests | Planned | No locked-input reproducible builds | Enforce locked inputs |

## 5. Verification Gate (before any commit)

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

For `[contract]` (`provides` / `depends_on`) changes, also run:
```sh
make verify   # in sigmaos-work/SigmaOS/
```

## 6. Fleet Sync Requirements

- Keep `COMPONENT.toml` truthful: `description` must not be a placeholder, `provides` and `depends_on` must be accurate.
- Keep `AGENTS.md` current — must reference this skill and build/test commands.
- Keep `tools-sigmaos.sh` functional (`info`, `test`, `build`, `check`, `status` commands).
- Keep `wiki/` free of `$comp` placeholders; sync to GitHub Wiki (`SigmaOS.wiki.git`).
- Keep `STATUS.md` dated and accurate.
- Run `make verify` in `sigmaos-work/SigmaOS/` when `[contract]` fields change.

## 7. How to Apply This Skill

AI agents must load this skill before modifying `SigmaOS-dpkg-source`:

```
Load: ~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md
Load: ~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md
Load: .agents/skills/sigmaos-dpkg-source-maintenance/SKILL.md
Load: skills/sigmaos-dpkg-source-maintenance/SKILL.md   (alternate path)
```

For domain-specific rules (Debian packaging, kernel development, desktop GUI, network protocols, security/auth, storage/filesystem), also load the matching domain skill from `~/.agents/skills/`.
