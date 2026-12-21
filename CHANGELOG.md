# Changelog

## Unreleased

### Added

- ship changelog.Debian.gz in .deb payload (2026-12-20, `01ae371`)
- add .deb packaging for the SigmaOS Debian overlay (2026-12-20, `32f33e6`)
- real apt-key CLI + persistent keyring (2026-12-04, `74bcc8d`)

### Fixed

- strip ELF payload and repair changelog test (2026-12-20, `15bb337`)
- reference common-licenses/GPL-3 in copyright (2026-12-20, `c2ce482`)
- enforce forbid(unsafe_code) in bin, add SPDX, replace dummy test with AAA tests (2026-12-19, `bc6754b`)
- --help prints usage to stdout and exits 0 (2026-12-14, `c038e11`)

### Changed

- apt-key: add trusted.gpg.d keyring-directory model (2026-12-09, `eb5e72f`)
- apt-key: resolve keys by key id, not just full fingerprint (2026-12-09, `1645003`)
- Remove wiki staging files (docs live in GitHub Wiki) (2026-11-21, `326c06b`)
