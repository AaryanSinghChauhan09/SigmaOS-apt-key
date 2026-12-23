# SigmaOS-apt-key

`apt-key`-compatible GPG keyring manager for SigmaOS — list, add, remove, and re-trust keys in an apt keyring (in-process, no external gpg dependency for store ops).

- **Category:** Package Management
- **Engine:** package_manager
- **Language:** Rust

## Usage

```sh
apt-key list                                   # list keys
apt-key add <fingerprint> <trust> [comment]    # add a key
apt-key remove <fingerprint>                   # remove a key
apt-key trust <fingerprint> <trust>            # change trust
apt-key stats                                  # keyring statistics
```

`--keyring PATH` selects the keyring file (default: the system apt trusted keyring). Trust levels follow apt's `trusted=yes|no`/`revoked` model.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Tests follow AAA pattern; where the component mirrors a standard Debian
tool, output is verified byte-identical against the reference
implementation.

## Packaging

`scripts/build-deb.sh` builds the binary with cargo and packs it as
`sigmaos-apt-key_<ver>_<arch>.deb` via `dpkg-deb` for the SigmaOS Debian
overlay (`SigmaOS-pkgs-deb`, suite `trixie-sigmaos`). The binary
installs as `/usr/bin/sigmaos-apt-key` — deliberately **not** the
upstream archive name — so it cannot collide with the corresponding
Debian package. `tests/build-deb.sh` verifies the package. Flags:
`--debug`, `--output=DIR`, `--version=VER` (default `0.1.0-1` from
`Cargo.toml`).

## Debian-track readiness

Ships as `sigmaos-apt-key` in the `trixie-sigmaos` apt overlay — open
release gates (signed publish, HTTPS hosting, installed-system
verification) are tracked in `STATUS.md` "Debian-track readiness".

## What's next

- Declared next milestone: Hardware and runtime integration
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-pkgs-deb](https://github.com/AaryanSinghChauhan09/SigmaOS-pkgs-deb) — overlay publish pipeline
- [SigmaOS-apt](https://github.com/AaryanSinghChauhan09/SigmaOS-apt) — apt front-end
- [SigmaOS-dpkg](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg) — dpkg core
