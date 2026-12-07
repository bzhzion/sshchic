//! Parallel search for a key whose public key (or fingerprint) matches a pattern.
//!
//! Each worker owns a ChaCha20 generator seeded from the operating system, and draws one fresh
//! seed per attempt.
//!
//! For the hybrid type, deriving an ML-DSA-44 key costs far more than an Ed25519 key. Its public
//! key comes first in the blob, so the base64 prefix and the SHA-256 state over that prefix can be
//! computed once and reused while only the Ed25519 half changes. How long one ML-DSA key is kept
//! is the `mldsa_batch` setting: a large batch when the pattern can only be met by the Ed25519
//! tail (or by the fingerprint, which changes entirely with every attempt), one when the pattern
//! may need the ML-DSA half to change.

use crate::keys::{self, KeyType, SEED_LEN};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::Zeroizing;

/// What the pattern is tested against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The base64 part of the public key line, without algorithm name or comment.
    PublicKey,
    /// The `SHA256:` fingerprint, without that prefix, as `ssh-keygen -l` prints it.
    Fingerprint,
}

/// State shared by all workers.
pub struct Shared {
    /// Attempts made so far, across all workers.
    pub attempts: AtomicU64,
    /// Cleared on Ctrl+C or once the search is over.
    pub running: AtomicBool,
}

impl Shared {
    pub fn new() -> Arc<Self> {
        Arc::new(Shared {
            attempts: AtomicU64::new(0),
            running: AtomicBool::new(true),
        })
    }
}

/// Search settings, identical for every worker.
#[derive(Clone)]
pub struct Search {
    pub key_type: KeyType,
    pub regex: Regex,
    pub target: Target,
    /// Hybrid only: how many Ed25519 attempts reuse the same ML-DSA key.
    pub mldsa_batch: u64,
}

/// Seeds a ChaCha20 generator from the operating system.
pub fn os_seeded_rng() -> ChaCha20Rng {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).expect("the operating system refused to provide randomness");
    ChaCha20Rng::from_seed(*seed)
}

fn draw_seed(rng: &mut ChaCha20Rng) -> Zeroizing<[u8; SEED_LEN]> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    rng.fill_bytes(&mut *seed);
    seed
}

impl Search {
    /// Runs until a match is found or `shared.running` is cleared. Every match is passed to
    /// `on_match`; returning `false` from it stops this worker.
    pub fn run(&self, shared: &Shared, mut on_match: impl FnMut(keys::Key) -> bool) {
        let mut rng = os_seeded_rng();
        match self.key_type {
            KeyType::Ed25519 => self.run_ed25519(shared, &mut rng, &mut on_match),
            KeyType::MlDsa44Ed25519 => self.run_hybrid(shared, &mut rng, &mut on_match),
        }
    }

    fn run_ed25519(
        &self,
        shared: &Shared,
        rng: &mut ChaCha20Rng,
        on_match: &mut impl FnMut(keys::Key) -> bool,
    ) {
        let mut text = String::with_capacity(96);
        while shared.running.load(Ordering::Relaxed) {
            shared.attempts.fetch_add(1, Ordering::Relaxed);
            let seed = draw_seed(rng);
            let public = keys::ed25519_public(&seed);
            let blob = keys::public_blob(KeyType::Ed25519, &public);
            text.clear();
            match self.target {
                Target::PublicKey => STANDARD.encode_string(&blob, &mut text),
                Target::Fingerprint => text.push_str(&keys::fingerprint_of_blob(&blob)),
            }
            if self.regex.is_match(&text) && !on_match(keys::Key::ed25519(&seed)) {
                return;
            }
        }
    }

    fn run_hybrid(
        &self,
        shared: &Shared,
        rng: &mut ChaCha20Rng,
        on_match: &mut impl FnMut(keys::Key) -> bool,
    ) {
        let key_type = KeyType::MlDsa44Ed25519;
        let blob_len = key_type.blob_len();
        // The prefix ends on a base64 group boundary, before the first byte of the Ed25519 key,
        // so its encoding never changes while the ML-DSA key stays the same.
        let prefix_len = (blob_len - keys::ED25519_PK_LEN) / 3 * 3;
        let mut text = String::with_capacity(blob_len / 3 * 4 + 4);

        while shared.running.load(Ordering::Relaxed) {
            let mldsa_seed = draw_seed(rng);
            let mldsa_public = keys::mldsa44_public(&mldsa_seed);
            let mut blob =
                keys::public_blob(key_type, &[mldsa_public.as_slice(), &[0u8; 32]].concat());
            let prefix_text = STANDARD.encode(&blob[..prefix_len]);
            let mut prefix_hash = Sha256::new();
            prefix_hash.update(&blob[..prefix_len]);

            for _ in 0..self.mldsa_batch {
                if !shared.running.load(Ordering::Relaxed) {
                    return;
                }
                shared.attempts.fetch_add(1, Ordering::Relaxed);
                let ed_seed = draw_seed(rng);
                blob[blob_len - keys::ED25519_PK_LEN..]
                    .copy_from_slice(&keys::ed25519_public(&ed_seed));
                text.clear();
                match self.target {
                    Target::PublicKey => {
                        text.push_str(&prefix_text);
                        STANDARD.encode_string(&blob[prefix_len..], &mut text);
                    }
                    Target::Fingerprint => {
                        let digest = prefix_hash
                            .clone()
                            .chain_update(&blob[prefix_len..])
                            .finalize();
                        base64::engine::general_purpose::STANDARD_NO_PAD
                            .encode_string(digest, &mut text);
                    }
                }
                if self.regex.is_match(&text) {
                    let key = keys::Key::mldsa44_ed25519(&mldsa_seed, &mldsa_public, &ed_seed);
                    if !on_match(key) {
                        return;
                    }
                }
            }
        }
    }
}

/// Decides how many Ed25519 attempts may share one ML-DSA key.
///
/// Sharing is safe for the result (every key keeps fresh, independent halves) but only useful if
/// the pattern can be met by changing the Ed25519 half alone. That holds for fingerprints, and for
/// public key patterns anchored at the end and not at the start. Anything else regenerates both
/// halves at every attempt, which is slower but finds every match.
pub fn mldsa_batch_for(pattern: &str, target: Target) -> u64 {
    const LARGE: u64 = 1 << 16;
    match target {
        Target::Fingerprint => LARGE,
        Target::PublicKey => {
            if is_end_anchored_only(pattern) {
                LARGE
            } else {
                1
            }
        }
    }
}

/// True for a pattern ending with an unescaped `$` and with no `^` or `\A` anywhere.
fn is_end_anchored_only(pattern: &str) -> bool {
    if pattern.contains('^') || pattern.contains("\\A") || pattern.contains('|') {
        return false;
    }
    let Some(body) = pattern.strip_suffix('$') else {
        return pattern.ends_with("\\z");
    };
    // Count the backslashes right before the `$`: an odd number escapes it.
    let backslashes = body.chars().rev().take_while(|&c| c == '\\').count();
    backslashes % 2 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_anchor_detection() {
        assert!(is_end_anchored_only("Chic$"));
        assert!(is_end_anchored_only("(?i)bzh$"));
        assert!(is_end_anchored_only("abc\\z"));
        assert!(!is_end_anchored_only("abc\\$"));
        assert!(is_end_anchored_only("abc\\\\$"));
        assert!(!is_end_anchored_only("^abc$"));
        assert!(!is_end_anchored_only("abc"));
        assert!(!is_end_anchored_only("abc$|^def"));
    }

    fn search(key_type: KeyType, pattern: &str, target: Target) -> keys::Key {
        let search = Search {
            key_type,
            regex: Regex::new(pattern).unwrap(),
            target,
            mldsa_batch: mldsa_batch_for(pattern, target),
        };
        let shared = Shared::new();
        let mut found = None;
        search.run(&shared, |key| {
            found = Some(key);
            false
        });
        found.unwrap()
    }

    #[test]
    fn finds_ed25519_suffix_and_fingerprint() {
        let key = search(KeyType::Ed25519, "A$", Target::PublicKey);
        assert!(key.public_base64().ends_with('A'));
        let key = search(KeyType::Ed25519, "^z", Target::Fingerprint);
        assert!(key.fingerprint().starts_with('z'));
    }

    #[test]
    fn finds_hybrid_suffix_and_fingerprint() {
        let key = search(KeyType::MlDsa44Ed25519, "Q$", Target::PublicKey);
        assert!(key.public_base64().ends_with('Q'));
        let key = search(KeyType::MlDsa44Ed25519, "^z", Target::Fingerprint);
        assert!(key.fingerprint().starts_with('z'));
        // The returned key is self-consistent: its public key derives from its seeds.
        let mldsa_seed: [u8; 32] = key.seeds[..32].try_into().unwrap();
        let ed_seed: [u8; 32] = key.seeds[32..].try_into().unwrap();
        let again =
            keys::Key::mldsa44_ed25519(&mldsa_seed, &keys::mldsa44_public(&mldsa_seed), &ed_seed);
        assert_eq!(again.public, key.public);
    }
}
