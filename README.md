# SSHChic

Vanity SSH keys: SSHChic draws keys until the public key, or its fingerprint, matches a regular
expression of your choice. It generates classic **Ed25519** keys and **post-quantum hybrid
ML-DSA-44 + Ed25519** keys (`ssh-mldsa44-ed25519`), both written in the native OpenSSH format.

```
$ sshchic --pq -r 'Bz$'
ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAutfEP8Wx...wff17d7CS8K7B9H0MBz sshchic
```

## Install

**Windows** (once the package is accepted in the winget catalogue):

```
winget install Breizhzion.SSHChic
```

**Debian, Ubuntu** (amd64 and arm64):

```sh
sudo curl -fsSL https://apt.breizhzion.com/KEY.gpg -o /usr/share/keyrings/breizhzion.asc
echo "deb [signed-by=/usr/share/keyrings/breizhzion.asc] https://apt.breizhzion.com stable main" \
  | sudo tee /etc/apt/sources.list.d/breizhzion.list
sudo apt update && sudo apt install sshchic
```

**Arch** (x86_64):

```sh
printf '\n[breizhzion]\nSigLevel = Required DatabaseRequired\nServer = https://pacman.breizhzion.com/$arch\n' \
  | sudo tee -a /etc/pacman.conf
curl -fsSL https://pacman.breizhzion.com/KEY.gpg | sudo pacman-key --add -
sudo pacman-key --lsign-key apt@breizhzion.com
sudo pacman -Syu sshchic-bin
```

**Direct download**: the archive for your platform from the
[releases](https://github.com/bzhzion/sshchic/releases), to check against `SHA256SUMS`. The Linux
binaries are static and run on any distribution. The latest Windows and macOS archives also have
fixed addresses, such as `https://dl.breizhzion.com/sshchic/sshchic-windows-x64.zip` (see
[latest.json](https://dl.breizhzion.com/sshchic/latest.json)).

**From source**, with a recent stable Rust:

```
cargo build --release --locked
```

## Usage

```
sshchic -r <REGEX> [options]
```

| Option | Meaning |
|---|---|
| `-r, --regex <REGEX>` | Pattern to find. Tested against the base64 part of the public key (no algorithm name, no comment). |
| `-t, --type <TYPE>` | `ed25519` (default) or `mldsa44-ed25519`. |
| `--pq` | Shortcut for `--type mldsa44-ed25519`. |
| `-i, --insensitive` | Case-insensitive matching. |
| `-f, --fingerprint` | Match the `SHA256:` fingerprint instead, as `ssh-keygen -l` prints it (without the `SHA256:` prefix). |
| `-s, --streaming` | Keep going and print every match. Nothing is written to disk. |
| `-o, --output <FILE>` | Private key path. The public key goes to `<FILE>.pub`. Defaults to `id_ed25519` or `id_mldsa44_ed25519` in the current directory. |
| `--force` | Overwrite existing output files. Without it, SSHChic refuses to replace a key. |
| `-C, --comment <TEXT>` | Key comment (default `sshchic`). |
| `-j, --threads <N>` | Worker threads (default: all logical CPUs). |
| `-p, --passphrase` | Protect the private key with a passphrase, asked twice without echo **before** the search starts. |
| `--passphrase-env <VAR>` | Same, with the passphrase read from an environment variable, for scripts. |
| `--kdf-rounds <N>` | bcrypt rounds for the passphrase, as `ssh-keygen -a` (default 16). |

Examples:

```
sshchic -r 'Chic$'                      # Ed25519 key ending in "Chic"
sshchic --pq -i -r 'bzh$'               # hybrid key ending in "bzh", any case
sshchic -f -r '^cafe'                   # fingerprint starting with "cafe"
sshchic --pq -o ~/.ssh/id_mldsa44_ed25519 -r 'Bzh$'
```

With `--passphrase`, the private key file is the one `ssh-keygen` writes by default: the key
encrypted with `aes256-ctr`, under a key derived from the passphrase by `bcrypt` (16 rounds,
random salt). `ssh`, `ssh-add` and `ssh-keygen` open it as they open their own. The passphrase
must be at least 5 characters, as `ssh-keygen` requires. It is never written anywhere, and there
is no way to put it on the command line itself, where it would end up in the shell history.

```
sshchic --pq -p -r 'Bzh$'               # asks for the passphrase, then searches
```

Without `--passphrase` the private key is written unencrypted, readable by its owner only on
Unix, and SSHChic says so. You can still add a passphrase later:

```
ssh-keygen -p -f id_mldsa44_ed25519
```

## Which key type?

| | `ed25519` | `mldsa44-ed25519` |
|---|---|---|
| Works with | every OpenSSH since 6.5, and most other SSH software | OpenSSH **10.6 or later**, on the client **and** the server |
| Resists a quantum computer | no | yes, as long as ML-DSA-44 holds |
| Resists a break of ML-DSA | n/a | yes, as long as Ed25519 holds |
| Public key | 68 characters | 1828 characters |

The hybrid is a composite signature (draft-ietf-lamps-pq-composite-sigs): a signature is valid
only if both its ML-DSA-44 half and its Ed25519 half are. ML-DSA-44 is NIST security category 2.

Note that this is about **authentication**. Recent OpenSSH releases already protect the
**session** against "record now, decrypt later" with a post-quantum key exchange
(`mlkem768x25519-sha256`), whatever key type you log in with.

## Speed

Measured on a 6-thread desktop CPU, release build:

| Search | Keys per second |
|---|---|
| Ed25519, pattern on the public key | about 300,000 |
| Hybrid, pattern anchored at the end (`...$`) | about 280,000 |
| Hybrid, any other pattern on the public key | about 20,000 |
| Fingerprint, either type | about 220,000 to 260,000 |

Each extra base64 character multiplies the expected number of attempts by 64 (by about 32 with
`-i` for letters). At 300,000 keys per second, an exact pattern of 4 characters takes about a
minute on average, 5 about an hour, 6 about two and a half days, 7 about half a year.

### Why the hybrid is almost as fast as Ed25519

Deriving an ML-DSA-44 key costs far more than an Ed25519 key. But the hybrid public key is
`ML-DSA public key || Ed25519 public key`, and its blob length is a multiple of 3: the **last 42
base64 characters depend on the Ed25519 half only**. When the pattern is anchored at the end and
nowhere else, SSHChic keeps one ML-DSA key for many attempts and only redraws the Ed25519 half.
Fingerprints change entirely with every attempt, so they get the same treatment.

Each key found still has two independent, freshly drawn halves. Patterns that are not anchored at
the end only regenerate both halves at every attempt: slower, but they find every match.

## How keys are made

Both types are built from 32-byte seeds, like OpenSSH does: RFC 8032 for Ed25519, FIPS 204
`ML-DSA.KeyGen_internal` for ML-DSA-44. Each worker thread draws seeds from its own ChaCha20
generator, seeded by the operating system.

Compatibility is checked, not assumed:

- unit tests reproduce the RFC 8032 Ed25519 vector and the key expansion vector of the composite
  draft, the one OpenSSH 10.6 itself tests against;
- CI builds `ssh-keygen` from the OpenSSH 10.6p2 release (checksum pinned) and has it re-derive
  the public key, recompute the fingerprint, sign and verify, and add a passphrase, for every key
  type and search mode (`tests/openssh-compat.sh`).

## History

SSHChic started as `painteau/SSHChic` (Ed25519 only, releases up to v0.6.0), now archived. This
repository continues it from v0.7.0. Compared with the last release of the old repository:

- the pattern is matched against the public key's base64 only, so the comment no longer matches;
- `--fingerprint` now uses the real OpenSSH fingerprint (SHA-256 of the key blob);
- existing key files are never overwritten without `--force`, and private keys are created with
  mode 600 on Unix.

## Privacy

SSHChic makes no network connection and collects nothing. It writes the two key files and nothing
else: see [PRIVACY.md](PRIVACY.md).

## License

[BZ-1.1](LICENSE.md), BREIZHZION Personal Use License.
