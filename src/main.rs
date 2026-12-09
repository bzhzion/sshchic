//! SSHChic: vanity SSH keys, classic (Ed25519) or post-quantum hybrid (ML-DSA-44 + Ed25519).
//!
//! Workers draw keys until one public key (or fingerprint) matches a regular expression, then the
//! key is written in OpenSSH format, ready for `ssh`, `ssh-add` and `authorized_keys`.

mod keys;
mod search;

use clap::{CommandFactory, Parser};
use colored::Colorize;
use keys::KeyType;
use regex::Regex;
use search::{Search, Shared, Target};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Vanity SSH key generator, classic (Ed25519) or post-quantum hybrid (ML-DSA-44 + Ed25519).
#[derive(Parser, Clone)]
#[command(version, about, long_about = None)]
struct Args {
    /// Regular expression the key must match. It is tested against the base64 part of the public
    /// key (no algorithm name, no comment), or against the fingerprint with --fingerprint.
    #[arg(short, long)]
    regex: String,

    /// Key type. mldsa44-ed25519 is the post-quantum hybrid, usable with OpenSSH 10.6 or later.
    #[arg(short = 't', long = "type", value_enum, default_value = "ed25519")]
    key_type: KeyType,

    /// Shortcut for --type mldsa44-ed25519.
    #[arg(long, conflicts_with = "key_type")]
    pq: bool,

    /// Case-insensitive matching.
    #[arg(short, long)]
    insensitive: bool,

    /// Match against the SHA256 fingerprint (as printed by ssh-keygen -l, without "SHA256:").
    #[arg(short, long)]
    fingerprint: bool,

    /// Keep searching after a match and print every match. Nothing is written to disk.
    #[arg(short, long)]
    streaming: bool,

    /// Output file for the private key; the public key goes to the same path plus ".pub".
    /// Defaults to the OpenSSH name for the type in the current directory.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Overwrite the output files if they already exist.
    #[arg(long)]
    force: bool,

    /// Protect the private key with a passphrase, asked (twice, without echo) before the search
    /// starts. The file is the one ssh-keygen writes: aes256-ctr, key derived by bcrypt.
    #[arg(short = 'p', long, conflicts_with = "streaming")]
    passphrase: bool,

    /// Read the passphrase from this environment variable instead of asking, for scripts. Never
    /// put a passphrase itself on the command line: it ends up in the shell history.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["streaming", "passphrase"])]
    passphrase_env: Option<String>,

    /// bcrypt rounds for --passphrase (ssh-keygen -a). More is slower to unlock, for you and for
    /// anyone guessing.
    #[arg(long, default_value_t = keys::DEFAULT_ROUNDS, value_name = "N")]
    kdf_rounds: u32,

    /// Comment stored in the key.
    #[arg(short = 'C', long, default_value = "sshchic")]
    comment: String,

    /// Number of worker threads (defaults to the number of logical CPUs).
    #[arg(short = 'j', long)]
    threads: Option<usize>,
}

fn main() {
    // Run with no argument at all (a double click, a package manager checking that the program
    // starts), SSHChic explains itself and exits successfully instead of failing on the missing
    // --regex. Any argument, even a wrong one, still goes through the normal checks.
    if std::env::args_os().len() <= 1 {
        let mut command = Args::command();
        if command.print_help().is_err() {
            std::process::exit(1);
        }
        println!("\n\nExample: sshchic --regex 'cafe$'");
        return;
    }
    let args = Args::parse();
    let key_type = if args.pq {
        KeyType::MlDsa44Ed25519
    } else {
        args.key_type
    };
    let target = if args.fingerprint {
        Target::Fingerprint
    } else {
        Target::PublicKey
    };

    let pattern = if args.insensitive {
        format!("(?i){}", args.regex)
    } else {
        args.regex.clone()
    };
    let regex = match Regex::new(&pattern) {
        Ok(regex) => regex,
        Err(e) => fail(&format!("invalid regular expression: {e}")),
    };

    let output = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(key_type.default_file_name()));
    let public_output = public_path(&output);
    if !args.streaming && !args.force {
        for path in [&output, &public_output] {
            if path.exists() {
                fail(&format!(
                    "{} already exists; choose another --output or pass --force",
                    path.display()
                ));
            }
        }
    }

    // Asked before the search, so a long search never stops to wait for someone who left.
    let passphrase = Arc::new(read_passphrase(&args));
    if let Some(p) = passphrase.as_ref() {
        // Checked now with a throwaway salt, so a bad passphrase or round count fails here and
        // not after the search.
        if let Err(e) = keys::Protection::new(p.clone(), [0; keys::SALT_LEN], args.kdf_rounds) {
            fail(&e);
        }
    }

    let mldsa_batch = search::mldsa_batch_for(&args.regex, target);
    let search = Search {
        key_type,
        regex,
        target,
        mldsa_batch,
    };

    let threads = args
        .threads
        .unwrap_or_else(|| thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1);

    eprintln!("Key type : {}", key_type.algorithm());
    eprintln!(
        "Pattern  : {} (against the {})",
        pattern,
        match target {
            Target::PublicKey => "public key",
            Target::Fingerprint => "fingerprint",
        }
    );
    if key_type == KeyType::MlDsa44Ed25519 && target == Target::PublicKey {
        if mldsa_batch > 1 {
            eprintln!(
                "Mode     : fast (the pattern is anchored at the end; the last {} characters depend on the Ed25519 half only)",
                key_type.ed25519_only_tail_chars()
            );
        } else {
            eprintln!(
                "Mode     : full (the pattern is not anchored at the end only, both halves are regenerated at every attempt; anchor it with $ for a much faster search)"
            );
        }
    }
    eprintln!("Threads  : {threads}");
    eprintln!("Press Ctrl+C to stop.");

    let shared = Shared::new();
    {
        let shared = shared.clone();
        ctrlc::set_handler(move || shared.running.store(false, Ordering::SeqCst))
            .expect("cannot install the Ctrl+C handler");
    }

    // Exactly one worker may claim the first match, even if two match at the same time.
    let claimed = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let search = search.clone();
        let shared = shared.clone();
        let claimed = claimed.clone();
        let args = args.clone();
        let output = output.clone();
        let public_output = public_output.clone();
        let passphrase = passphrase.clone();
        handles.push(thread::spawn(move || {
            search.run(&shared, |key| {
                if args.streaming {
                    print_match(&key, &args.comment, &shared);
                    return true;
                }
                if claimed.swap(true, Ordering::SeqCst) {
                    return false;
                }
                shared.running.store(false, Ordering::SeqCst);
                eprintln!();
                print_match(&key, &args.comment, &shared);
                let protection = passphrase.as_ref().as_ref().map(|p| (p, args.kdf_rounds));
                if let Err(e) = save(
                    &key,
                    &args.comment,
                    &output,
                    &public_output,
                    args.force,
                    protection,
                ) {
                    fail(&format!("cannot write the key: {e}"));
                }
                eprintln!(
                    "{} {} and {}",
                    "Saved:".green(),
                    output.display(),
                    public_output.display()
                );
                if passphrase.is_none() {
                    eprintln!(
                        "The private key has no passphrase. Add one with: ssh-keygen -p -f {}",
                        output.display()
                    );
                }
                false
            });
        }));
    }

    monitor(&shared);
    for handle in handles {
        let _ = handle.join();
    }
    if !args.streaming && !claimed.load(Ordering::SeqCst) {
        eprintln!("\nStopped before any match.");
        std::process::exit(130);
    }
}

/// Prints the attempt count and rate until the search stops.
fn monitor(shared: &Shared) {
    let start = Instant::now();
    let mut last = (Instant::now(), 0u64);
    let mut rate = 0f64;
    while shared.running.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(250));
        let attempts = shared.attempts.load(Ordering::Relaxed);
        let elapsed = last.0.elapsed().as_secs_f64();
        let instant_rate = (attempts - last.1) as f64 / elapsed;
        // Exponential moving average over about five seconds.
        let alpha = 1.0 - (-elapsed / 5.0).exp();
        rate = if last.1 == 0 {
            instant_rate
        } else {
            alpha * instant_rate + (1.0 - alpha) * rate
        };
        last = (Instant::now(), attempts);
        eprint!(
            "\x1B[2K\rKeys tried: {attempts} | {:.1} k/s | {:.0} s",
            rate / 1000.0,
            start.elapsed().as_secs_f64()
        );
        let _ = io::stderr().flush();
    }
}

fn print_match(key: &keys::Key, comment: &str, shared: &Shared) {
    let attempts = shared.attempts.load(Ordering::Relaxed);
    println!("{} after {attempts} keys", "Match found".green().bold());
    println!("{}", key.authorized_key(comment).trim_end());
    println!("SHA256:{}", key.fingerprint());
}

/// The passphrase asked for, if any: from the named variable, or typed twice without echo.
fn read_passphrase(args: &Args) -> Option<Zeroizing<String>> {
    if let Some(var) = &args.passphrase_env {
        return match std::env::var(var) {
            Ok(v) if !v.is_empty() => Some(Zeroizing::new(v)),
            _ => fail(&format!(
                "--passphrase-env {var}: the variable is unset or empty"
            )),
        };
    }
    if !args.passphrase {
        return None;
    }
    let first = Zeroizing::new(
        rpassword::prompt_password("Passphrase: ")
            .unwrap_or_else(|e| fail(&format!("cannot read the passphrase: {e}"))),
    );
    let second = Zeroizing::new(
        rpassword::prompt_password("Same passphrase again: ")
            .unwrap_or_else(|e| fail(&format!("cannot read the passphrase: {e}"))),
    );
    if *first != *second {
        fail("the two passphrases differ");
    }
    Some(first)
}

fn save(
    key: &keys::Key,
    comment: &str,
    private_path: &Path,
    public_path: &Path,
    force: bool,
    protection: Option<(&Zeroizing<String>, u32)>,
) -> io::Result<()> {
    let check = u32::from_ne_bytes({
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).map_err(io::Error::other)?;
        b
    });
    let protection = match protection {
        None => None,
        Some((passphrase, rounds)) => {
            let mut salt = [0u8; keys::SALT_LEN];
            getrandom::fill(&mut salt).map_err(io::Error::other)?;
            Some(
                keys::Protection::new(passphrase.clone(), salt, rounds)
                    .map_err(io::Error::other)?,
            )
        }
    };
    let private = key.openssh_private_key(comment, check, protection.as_ref());
    write_private(private_path, private.as_bytes(), force)?;
    fs::write(public_path, key.authorized_key(comment))?;
    Ok(())
}

/// Writes the private key readable by its owner only, as ssh requires on Unix.
fn write_private(path: &Path, content: &[u8], force: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        // An existing file overwritten with --force keeps its old mode otherwise.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content)?;
    file.sync_all()
}

fn public_path(private: &Path) -> PathBuf {
    let mut name = private.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

fn fail(message: &str) -> ! {
    eprintln!("{} {message}", "error:".red().bold());
    std::process::exit(1);
}
