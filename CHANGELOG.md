# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions live in git tags only. `Cargo.toml` keeps `0.0.0` and is patched by CI at tag time.
Releases up to v0.6.0 were published from `painteau/SSHChic`, now archived; this repository
continues from v0.7.0.

## [Unreleased]

### Fixed

- Run with no argument at all, SSHChic printed a missing `--regex` error and exited with 2. It now
  prints its help and an example and exits with 0. Package managers start a program once without
  arguments to check that it runs; winget flagged the 0.7.2 submission
  (`Validation-Executable-Error`). Any argument still goes through the normal checks.

### Changed

- Release workflow: both macOS binaries are built by one job, the Intel one cross-compiled on
  the Apple Silicon runner, with `lipo -archs` checking each binary's processor. GitHub's macOS
  runners are scarce: for v0.8.0 the second macOS job waited 15 minutes, was dropped, and held
  the whole release back.

## [0.8.0] - 2026-12-07

### Added

- `-p, --passphrase` and `--passphrase-env <VAR>`: the private key is written encrypted, in the
  format `ssh-keygen` writes by default (`aes256-ctr`, key derived by `bcrypt` from the
  passphrase and a random 16-byte salt). The passphrase is asked twice without echo before the
  search starts, so a long search never waits for someone who left. `--kdf-rounds` sets the
  bcrypt rounds (default 16, as `ssh-keygen -a`). Passphrases shorter than 5 characters are
  refused, as `ssh-keygen` refuses them.
- `tests/openssh-compat.sh` checks, for both key types against OpenSSH 10.6, that `ssh-keygen`
  opens such a key with the passphrase, refuses a wrong or empty one, and that the decrypted key
  signs for the public key. A wrong key derivation turns these checks red.
- Without a passphrase, SSHChic now says that the private key is unencrypted and how to add one.

## [0.7.2] - 2026-12-07

### Changed

- The Windows archives hold `sshchic.exe` and the documents at their root, without a
  versioned folder, so the winget package can name a path that does not change between
  versions.

### Fixed

- Release workflow: the static-binary check matches what `file` prints for a static executable
  (`statically linked`) as well as for a static PIE.

## [0.7.1] - 2026-12-07

### Added

- Linux packages: `apt install sshchic` from apt.breizhzion.com (amd64 and arm64) and
  `pacman -S sshchic-bin` from pacman.breizhzion.com (x86_64), published at each release.
- Fixed download addresses on dl.breizhzion.com for the latest Windows and macOS archives, a
  versioned copy of the Windows archives, and `latest.json`.
- Windows executables are signed (Azure Trusted Signing).
- Privacy policy (`PRIVACY.md`): no network connection, nothing collected, two key files written.
- `publish-winget.yml`, to update the winget package once its first submission is accepted.

### Changed

- Linux binaries are static (musl) and run on any distribution, whatever its C library version.

### Fixed

- Release workflow: only the archives are uploaded, not the staging directories, whose names
  also matched the upload pattern and broke the checksum step.

## [0.7.0] - 2026-12-07

### Added

- Post-quantum hybrid keys: `--type mldsa44-ed25519` (or `--pq`) generates
  `ssh-mldsa44-ed25519` keys, usable with OpenSSH 10.6 or later.
- Fast hybrid search: for patterns anchored at the end, and for fingerprints, one ML-DSA key is
  kept across many attempts while only the Ed25519 half changes, at about 94% of the Ed25519
  speed.
- `--output`, `--force`, `--comment` and `--threads` options.
- Unit tests against the RFC 8032 Ed25519 vector and the composite draft key expansion vector.
- CI job that builds `ssh-keygen` from OpenSSH 10.6p2 and checks every key type and search mode
  against it (`tests/openssh-compat.sh`).

### Changed

- The pattern is matched against the base64 part of the public key only, no longer against the
  whole line, whose comment could match by itself.
- Releases are built and published only from a `vX.Y.Z` tag, no longer on every push to `main`.
- License: BZ-1.1 (BREIZHZION Personal Use License) instead of MIT.

### Fixed

- `--fingerprint` hashed the raw 32-byte key instead of the key blob, so neither the pattern nor
  the printed `SHA256:` value matched what `ssh-keygen -l` shows.
- An existing `id_ed25519` in the current directory was silently overwritten.
- Private keys were written with default permissions, which `ssh` rejects on Unix; they are now
  created with mode 600.
- Two threads matching at the same time could both write the key files.
- The private key check bytes were a fixed value; they are now random, as OpenSSH does.
