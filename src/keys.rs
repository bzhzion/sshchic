//! OpenSSH key formats for the two key types SSHChic generates.
//!
//! Both types are built from 32-byte seeds, exactly like OpenSSH does:
//!
//! - `ssh-ed25519`: one Ed25519 seed (RFC 8032).
//! - `ssh-mldsa44-ed25519`: an ML-DSA-44 seed (FIPS 204, `ML-DSA.KeyGen_internal`) followed by an
//!   Ed25519 seed. This is the composite of draft-ietf-lamps-pq-composite-sigs, as shipped in
//!   OpenSSH 10.6. Its public key is `mldsa_pk (1312 bytes) || ed25519_pk (32 bytes)` and its
//!   private key is `mldsa_seed || ed25519_seed`.
//!
//! The wire format below follows OpenSSH's `PROTOCOL.key` and `ssh-mldsa-eddsa.c` (10.6p2).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use ml_dsa::{KeyExport, Keypair, MlDsa44, Seed, SigningKey as MlDsaSigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Size of every seed handled here.
pub const SEED_LEN: usize = 32;
/// Size of an Ed25519 public key.
pub const ED25519_PK_LEN: usize = 32;
/// Size of an ML-DSA-44 public key.
pub const MLDSA44_PK_LEN: usize = 1312;

/// The key types SSHChic can generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyType {
    /// Classic Ed25519 key (`ssh-ed25519`), accepted everywhere.
    #[value(name = "ed25519")]
    Ed25519,
    /// Post-quantum hybrid ML-DSA-44 + Ed25519 (`ssh-mldsa44-ed25519`), OpenSSH 10.6 or later.
    #[value(name = "mldsa44-ed25519")]
    MlDsa44Ed25519,
}

impl KeyType {
    /// Algorithm name as written in keys and `authorized_keys`.
    pub fn algorithm(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ssh-ed25519",
            KeyType::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
        }
    }

    /// File name OpenSSH uses for this type in `~/.ssh` (`id_ed25519`, `id_mldsa44_ed25519`).
    pub fn default_file_name(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "id_ed25519",
            KeyType::MlDsa44Ed25519 => "id_mldsa44_ed25519",
        }
    }

    /// Length of the raw public key carried inside the blob.
    pub fn raw_public_len(self) -> usize {
        match self {
            KeyType::Ed25519 => ED25519_PK_LEN,
            KeyType::MlDsa44Ed25519 => MLDSA44_PK_LEN + ED25519_PK_LEN,
        }
    }

    /// Length of the full public key blob: `string algorithm || string raw_public_key`.
    pub fn blob_len(self) -> usize {
        4 + self.algorithm().len() + 4 + self.raw_public_len()
    }

    /// Number of trailing base64 characters of the public key that depend on the Ed25519 half
    /// alone. A pattern confined to these characters can be searched without regenerating the
    /// ML-DSA half, at Ed25519 speed.
    pub fn ed25519_only_tail_chars(self) -> usize {
        let blob = self.blob_len();
        let ed_start_bit = (blob - ED25519_PK_LEN) * 8;
        // The blob length is a multiple of 3 for both types: no padding, 6 bits per character.
        debug_assert_eq!(blob % 3, 0);
        let total_chars = blob * 8 / 6;
        // Character k covers bits [6k, 6k + 6); it depends on the Ed25519 key alone once 6k
        // reaches the first Ed25519 bit, which can happen in the middle of a 3-byte group.
        total_chars - ed_start_bit.div_ceil(6)
    }
}

/// Derives an Ed25519 public key from its seed.
pub fn ed25519_public(seed: &[u8; SEED_LEN]) -> [u8; ED25519_PK_LEN] {
    Ed25519SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Derives an ML-DSA-44 public key from its seed (FIPS 204, Algorithm 6).
pub fn mldsa44_public(seed: &[u8; SEED_LEN]) -> Vec<u8> {
    let xi = Seed::from(*seed);
    let sk = MlDsaSigningKey::<MlDsa44>::from_seed(&xi);
    sk.verifying_key().to_bytes().to_vec()
}

/// A generated key: its seeds (the private key, as OpenSSH stores it) and its raw public key.
pub struct Key {
    pub key_type: KeyType,
    /// Ed25519: one seed. Hybrid: ML-DSA seed then Ed25519 seed.
    pub seeds: Zeroizing<Vec<u8>>,
    /// Ed25519: 32 bytes. Hybrid: ML-DSA public key then Ed25519 public key.
    pub public: Vec<u8>,
}

impl Key {
    /// Builds a classic Ed25519 key from its seed.
    pub fn ed25519(seed: &[u8; SEED_LEN]) -> Self {
        Key {
            key_type: KeyType::Ed25519,
            seeds: Zeroizing::new(seed.to_vec()),
            public: ed25519_public(seed).to_vec(),
        }
    }

    /// Builds a hybrid key from an ML-DSA seed, its already derived public key and an Ed25519
    /// seed. Taking the ML-DSA public key as input lets the search derive it once per batch.
    pub fn mldsa44_ed25519(
        mldsa_seed: &[u8; SEED_LEN],
        mldsa_public: &[u8],
        ed_seed: &[u8; SEED_LEN],
    ) -> Self {
        assert_eq!(mldsa_public.len(), MLDSA44_PK_LEN);
        let mut seeds = Zeroizing::new(Vec::with_capacity(2 * SEED_LEN));
        seeds.extend_from_slice(mldsa_seed);
        seeds.extend_from_slice(ed_seed);
        let mut public = Vec::with_capacity(MLDSA44_PK_LEN + ED25519_PK_LEN);
        public.extend_from_slice(mldsa_public);
        public.extend_from_slice(&ed25519_public(ed_seed));
        Key {
            key_type: KeyType::MlDsa44Ed25519,
            seeds,
            public,
        }
    }

    /// Public key blob, as hashed for the fingerprint and base64-encoded in `.pub` files.
    pub fn blob(&self) -> Vec<u8> {
        public_blob(self.key_type, &self.public)
    }

    /// Base64 part of the public key line.
    pub fn public_base64(&self) -> String {
        STANDARD.encode(self.blob())
    }

    /// `authorized_keys` line: `algorithm base64 comment`.
    pub fn authorized_key(&self, comment: &str) -> String {
        let mut line = format!("{} {}", self.key_type.algorithm(), self.public_base64());
        if !comment.is_empty() {
            line.push(' ');
            line.push_str(comment);
        }
        line.push('\n');
        line
    }

    /// Fingerprint as printed by `ssh-keygen -l`, without the `SHA256:` prefix.
    pub fn fingerprint(&self) -> String {
        fingerprint_of_blob(&self.blob())
    }

    /// Private key in OpenSSH format (`openssh-key-v1`), unencrypted or protected by a passphrase.
    ///
    /// `check` is the 32-bit value OpenSSH repeats twice to detect a wrong passphrase; it should
    /// be random. With `protection`, the file is what `ssh-keygen` writes by default: the private
    /// section encrypted with `aes256-ctr` under a key derived by `bcrypt` (OpenBSD's
    /// `bcrypt_pbkdf`) from the passphrase, the salt and the round count.
    pub fn openssh_private_key(
        &self,
        comment: &str,
        check: u32,
        protection: Option<&Protection>,
    ) -> Zeroizing<String> {
        let mut private = Zeroizing::new(Vec::new());
        private.extend_from_slice(&check.to_be_bytes());
        private.extend_from_slice(&check.to_be_bytes());
        put_string(&mut private, self.key_type.algorithm().as_bytes());
        match self.key_type {
            KeyType::Ed25519 => {
                // string public key, string (seed || public key)
                put_string(&mut private, &self.public);
                let mut secret = Zeroizing::new(Vec::with_capacity(64));
                secret.extend_from_slice(&self.seeds);
                secret.extend_from_slice(&self.public);
                put_string(&mut private, &secret);
            }
            KeyType::MlDsa44Ed25519 => {
                // string public key, string (mldsa seed || ed25519 seed)
                put_string(&mut private, &self.public);
                put_string(&mut private, &self.seeds);
            }
        }
        put_string(&mut private, comment.as_bytes());
        // Deterministic padding 1, 2, 3... up to the cipher block size: 8 for "none", 16 for AES.
        let block = if protection.is_some() { 16 } else { 8 };
        let mut pad = 1u8;
        while private.len() % block != 0 {
            private.push(pad);
            pad += 1;
        }

        let mut file = Zeroizing::new(Vec::new());
        file.extend_from_slice(b"openssh-key-v1\0");
        match protection {
            None => {
                put_string(&mut file, b"none"); // cipher
                put_string(&mut file, b"none"); // kdf
                put_string(&mut file, b""); // kdf options
            }
            Some(p) => {
                put_string(&mut file, b"aes256-ctr");
                put_string(&mut file, b"bcrypt");
                let mut options = Vec::with_capacity(4 + p.salt.len() + 4);
                put_string(&mut options, &p.salt);
                options.extend_from_slice(&p.rounds.to_be_bytes());
                put_string(&mut file, &options);
                p.encrypt(&mut private);
            }
        }
        file.extend_from_slice(&1u32.to_be_bytes()); // number of keys
        put_string(&mut file, &self.blob());
        put_string(&mut file, &private);

        let encoded = Zeroizing::new(STANDARD.encode(&*file));
        let mut out = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        for line in encoded.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            out.push('\n');
        }
        out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        out
    }
}

/// Size of the bcrypt salt, as ssh-keygen draws it.
pub const SALT_LEN: usize = 16;
/// bcrypt rounds, ssh-keygen's default (`-a 16`).
pub const DEFAULT_ROUNDS: u32 = 16;
/// Shortest passphrase ssh-keygen accepts when it sets one.
pub const MIN_PASSPHRASE_LEN: usize = 5;

/// What protects a private key file: the passphrase, and the salt and round count that go in
/// the clear in the file so the same key can be derived again.
pub struct Protection {
    passphrase: Zeroizing<String>,
    salt: [u8; SALT_LEN],
    rounds: u32,
}

impl Protection {
    /// Refuses a passphrase shorter than ssh-keygen would accept.
    pub fn new(
        passphrase: Zeroizing<String>,
        salt: [u8; SALT_LEN],
        rounds: u32,
    ) -> Result<Self, String> {
        if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(format!(
                "passphrase too short, at least {MIN_PASSPHRASE_LEN} characters (as ssh-keygen requires)"
            ));
        }
        if rounds == 0 {
            return Err("bcrypt needs at least one round".into());
        }
        Ok(Self {
            passphrase,
            salt,
            rounds,
        })
    }

    /// Encrypts the private section in place: aes256-ctr, key and IV from bcrypt_pbkdf.
    fn encrypt(&self, data: &mut [u8]) {
        use aes::cipher::{KeyIvInit, StreamCipher};
        let mut derived = Zeroizing::new([0u8; 48]);
        bcrypt_pbkdf::bcrypt_pbkdf(
            self.passphrase.as_bytes(),
            &self.salt,
            self.rounds,
            &mut *derived,
        )
        .expect("bcrypt_pbkdf accepts any non-empty passphrase, salt and round count");
        let mut cipher =
            ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&derived[..32], &derived[32..])
                .expect("32-byte key and 16-byte IV");
        cipher.apply_keystream(data);
    }
}

/// `string algorithm || string raw_public_key`.
pub fn public_blob(key_type: KeyType, raw_public: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(key_type.blob_len());
    put_string(&mut blob, key_type.algorithm().as_bytes());
    put_string(&mut blob, raw_public);
    blob
}

/// `SHA256:` fingerprint of a public key blob, unpadded base64 as OpenSSH prints it.
pub fn fingerprint_of_blob(blob: &[u8]) -> String {
    STANDARD_NO_PAD.encode(Sha256::digest(blob))
}

fn put_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 8032, section 7.1, TEST 1.
    #[test]
    fn ed25519_matches_rfc8032() {
        let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(ed25519_public(&seed), public);
    }

    /// Key expansion vector of draft-ietf-lamps-pq-composite-sigs, the one OpenSSH 10.6 checks in
    /// `regress/unittests/crypto/test_mldsa_eddsa.c`: the 64-byte private key (ML-DSA seed then
    /// Ed25519 seed) must expand to exactly this 1344-byte public key.
    #[test]
    fn hybrid_matches_composite_draft_vector() {
        let vector = include_str!("../tests/data/mldsa44-ed25519-vector.txt");
        let mut lines = vector
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty());
        let sk = STANDARD.decode(lines.next().unwrap()).unwrap();
        let pk = STANDARD.decode(lines.next().unwrap()).unwrap();
        assert_eq!(sk.len(), 64);
        assert_eq!(pk.len(), MLDSA44_PK_LEN + ED25519_PK_LEN);

        let mldsa_seed: [u8; 32] = sk[..32].try_into().unwrap();
        let ed_seed: [u8; 32] = sk[32..].try_into().unwrap();
        let key = Key::mldsa44_ed25519(&mldsa_seed, &mldsa44_public(&mldsa_seed), &ed_seed);
        assert_eq!(key.public, pk);
        assert_eq!(&key.seeds[..], &sk[..]);
    }

    #[test]
    fn blob_lengths_and_tail() {
        assert_eq!(KeyType::Ed25519.blob_len(), 51);
        assert_eq!(KeyType::MlDsa44Ed25519.blob_len(), 1371);
        // Both types leave the same 42 trailing characters to the Ed25519 key.
        assert_eq!(KeyType::Ed25519.ed25519_only_tail_chars(), 42);
        assert_eq!(KeyType::MlDsa44Ed25519.ed25519_only_tail_chars(), 42);
    }

    /// The property the fast hybrid search relies on: changing only the ML-DSA half never
    /// changes the last `ed25519_only_tail_chars()` characters.
    #[test]
    fn hybrid_tail_depends_on_ed25519_only() {
        let ed_seed = [7u8; 32];
        let a_seed = [1u8; 32];
        let b_seed = [2u8; 32];
        let a = Key::mldsa44_ed25519(&a_seed, &mldsa44_public(&a_seed), &ed_seed);
        let b = Key::mldsa44_ed25519(&b_seed, &mldsa44_public(&b_seed), &ed_seed);
        let (a, b) = (a.public_base64(), b.public_base64());
        let n = KeyType::MlDsa44Ed25519.ed25519_only_tail_chars();
        assert_ne!(a, b);
        assert_eq!(a[a.len() - n..], b[b.len() - n..]);
        // One character more and the ML-DSA half shows through.
        assert_ne!(a[a.len() - n - 2..], b[b.len() - n - 2..]);
    }

    #[test]
    fn known_ed25519_public_line() {
        // `ssh-keygen -y` of the RFC 8032 TEST 1 key.
        let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let key = Key::ed25519(&seed);
        assert_eq!(
            key.authorized_key(""),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea\n"
        );
    }

    #[test]
    fn private_key_is_block_aligned() {
        for comment in ["", "a", "ab", "sshchic", "a longer comment for padding"] {
            let key = Key::ed25519(&[3u8; 32]);
            let pem = key.openssh_private_key(comment, 0x1234_5678, None);
            let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let raw = STANDARD.decode(body).unwrap();
            // magic(15) + 3 strings "none","none","" + u32 + string blob, then string private
            let blob_len = KeyType::Ed25519.blob_len();
            let offset = 15 + (4 + 4) + (4 + 4) + 4 + 4 + (4 + blob_len);
            let private_len = u32::from_be_bytes(raw[offset..offset + 4].try_into().unwrap());
            assert_eq!(private_len % 8, 0, "comment {comment:?}");
            assert_eq!(raw.len(), offset + 4 + private_len as usize);
        }
    }

    /// Reads `string` fields off the front of a buffer.
    fn take_string<'a>(raw: &mut &'a [u8]) -> &'a [u8] {
        let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
        let out = &raw[4..4 + len];
        *raw = &raw[4 + len..];
        out
    }

    fn decode_pem(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        STANDARD.decode(body).unwrap()
    }

    fn protection(passphrase: &str) -> Protection {
        Protection::new(Zeroizing::new(passphrase.into()), [7u8; SALT_LEN], 4).unwrap()
    }

    // The header is what ssh-keygen reads to know how to open the file, and the private section
    // must come back intact once decrypted with the right passphrase. Whether ssh-keygen itself
    // agrees is proven in tests/openssh-compat.sh, against a real OpenSSH.
    #[test]
    fn encrypted_private_key_layout() {
        for (key, comment) in [
            (Key::ed25519(&[3u8; 32]), "c"),
            (
                Key::mldsa44_ed25519(&[4u8; 32], &mldsa44_public(&[4u8; 32]), &[5u8; 32]),
                "a longer comment",
            ),
        ] {
            let pem =
                key.openssh_private_key(comment, 0xdead_beef, Some(&protection("phrase de test")));
            let raw = decode_pem(&pem);
            let mut r = &raw[15..];
            assert_eq!(&raw[..15], b"openssh-key-v1\0");
            assert_eq!(take_string(&mut r), b"aes256-ctr");
            assert_eq!(take_string(&mut r), b"bcrypt");
            let mut options = take_string(&mut r);
            assert_eq!(take_string(&mut options), &[7u8; SALT_LEN]);
            assert_eq!(options, &4u32.to_be_bytes());
            assert_eq!(&r[..4], &1u32.to_be_bytes());
            r = &r[4..];
            assert_eq!(take_string(&mut r), key.blob().as_slice());
            let mut private = take_string(&mut r).to_vec();
            assert!(r.is_empty());
            assert_eq!(private.len() % 16, 0, "AES block alignment");

            // Encrypted: the check words are not readable as they are.
            assert_ne!(
                &private[..8],
                &[0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef]
            );
            // CTR is its own inverse: the same passphrase gives the clear section back.
            protection("phrase de test").encrypt(&mut private);
            assert_eq!(
                &private[..8],
                &[0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef]
            );
            assert!(
                private
                    .windows(comment.len())
                    .any(|w| w == comment.as_bytes())
            );
        }
    }

    // A wrong passphrase must not give the check words back: that is how ssh-keygen tells it
    // apart from the right one.
    #[test]
    fn wrong_passphrase_does_not_decrypt() {
        let key = Key::ed25519(&[3u8; 32]);
        let pem = key.openssh_private_key("c", 0xdead_beef, Some(&protection("phrase de test")));
        let raw = decode_pem(&pem);
        let mut r = &raw[15..];
        for _ in 0..3 {
            take_string(&mut r);
        }
        r = &r[4..];
        take_string(&mut r);
        let mut private = take_string(&mut r).to_vec();
        protection("phrase de tesT").encrypt(&mut private);
        assert_ne!(&private[..4], &private[4..8]);
    }

    #[test]
    fn short_passphrase_and_zero_rounds_refused() {
        assert!(Protection::new(Zeroizing::new("abcd".into()), [0; SALT_LEN], 16).is_err());
        assert!(Protection::new(Zeroizing::new("abcde".into()), [0; SALT_LEN], 16).is_ok());
        assert!(Protection::new(Zeroizing::new("abcdefgh".into()), [0; SALT_LEN], 0).is_err());
    }
}
