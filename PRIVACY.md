# SSHChic privacy policy

SSHChic is a command-line program that runs entirely on your computer. This page says what it
does with data. It was written from the source code of this repository, not from memory, and
it changes when the code does.

## What SSHChic collects

Nothing. SSHChic has no account, no telemetry, no analytics, no crash reporting and no update
check.

## Network

SSHChic makes no network connection of any kind. Keys are generated from your operating system's
random number generator, on your machine.

## Files it writes

Only the two files of the key it finds, and only when a key matches:

- the private key, at the path given by `--output`, or by default `id_ed25519` or
  `id_mldsa44_ed25519` in the current directory. On Linux and macOS it is created readable by
  you only (mode 600). On Windows it gets the permissions of the folder it is written to;
- the public key, at the same path followed by `.pub`.

It never overwrites an existing file unless you pass `--force`. With `--streaming`, it writes
nothing at all: it prints the public key and fingerprint of every match, and the private keys
are discarded.

The private key is not protected by a passphrase. Add one with `ssh-keygen -p -f <file>`.

SSHChic reads no file, keeps no history, and writes no configuration or log.

## What it prints

The public key, its fingerprint and progress figures, on the terminal. The private key is
never printed.

## Contact

BREIZHZION, contact@breizhzion.com.
