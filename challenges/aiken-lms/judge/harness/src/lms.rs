//! LMS/HSS test material for the cases: deterministic keys and signatures
//! over `hbs-lms` (HSS L=1, `LMS_SHA256_M32_H10`, `LMOTS_SHA256_N32_W4`),
//! and the RFC 8554 Appendix F vectors.
//!
//! Everything here is a function of its seed: a ChaCha20 stream drawn in a
//! fixed order, with no clock, no OS randomness and no hash-map iteration.
//! `spike_cases` reproduces the challenge spike's generator (`gen.rs`)
//! draw for draw, so its keys and signatures are the ones the spike's
//! measurements were made on.

use hbs_lms::{keygen, HssParameter, LmotsAlgorithm, LmsAlgorithm, Seed, Sha256_256};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde_json::Value;

/// An HSS L=1 public key: 4 + 56 bytes.
pub const PK_LEN: usize = 60;
/// An HSS L=1 H10/W4 signature: 4 + 12 + 32 × 68 + 32 × 10 bytes.
pub const SIG_LEN: usize = 2512;

/// HSS L=1 H10/W4 signature offsets: Nspk 0, q 4, LM-OTS type 8, C 12..44, y_i 44+32i, LMS type 2188, path_j 2192+32j.
pub mod sig_off {
    pub const NSPK: usize = 0;
    pub const Q: usize = 4;
    pub const OTS: usize = 8;
    pub const C: usize = 12;
    pub const Y: usize = 44;
    pub const LMS: usize = 2188;
    pub const PATH: usize = 2192;
}

/// Public key offsets: L 0, LMS type 4, LM-OTS type 8, I 12..28, T[1] 28..60.
pub mod pk_off {
    pub const L: usize = 0;
    pub const LMS: usize = 4;
    pub const OTS: usize = 8;
    pub const I: usize = 12;
    pub const T1: usize = 28;
}

/// The size of the auxiliary data buffer hbs-lms keeps the tree's upper
/// nodes in (as in `gen.rs`).
const AUX_LEN: usize = 100_000;

/// An HSS L=1 H10/W4 key pair. The private key is hbs-lms's reference
/// private key; its first 8 bytes are a big-endian count of used leaves,
/// which `sign_at` overwrites to sign at a chosen leaf.
pub struct Key {
    pub pk: Vec<u8>,
    sk: Vec<u8>,
    aux: Vec<u8>,
}

impl Key {
    /// Fills a 32-byte hbs-lms Seed from `rng`, then keygen with aux (exactly as the spike's gen.rs).
    pub fn generate(rng: &mut ChaCha20Rng) -> Key {
        let mut seed = Seed::<Sha256_256>::default();
        rng.fill_bytes(seed.as_mut_slice());
        let params = [HssParameter::<Sha256_256>::new(
            LmotsAlgorithm::LmotsW4,
            LmsAlgorithm::LmsH10,
        )];
        let mut aux = vec![0u8; AUX_LEN];
        let (sk, vk) = {
            let aux_slice: &mut &mut [u8] = &mut &mut aux[..];
            keygen::<Sha256_256>(&params, &seed, Some(aux_slice)).expect("hbs-lms keygen")
        };
        let pk = vk.as_slice().to_vec();
        assert_eq!(pk.len(), PK_LEN, "hbs-lms public key length");
        Key {
            pk,
            sk: sk.as_slice().to_vec(),
            aux,
        }
    }

    /// Signs at leaf q by overwriting the private key's u64 BE counter; asserts the signature's q and verifies it with hbs-lms.
    pub fn sign_at(&mut self, q: u32, msg: &[u8]) -> Vec<u8> {
        self.sk[..8].copy_from_slice(&u64::from(q).to_be_bytes());
        let aux_slice: &mut &mut [u8] = &mut &mut self.aux[..];
        let sig = hbs_lms::sign::<Sha256_256>(msg, &self.sk, &mut |_| Ok(()), Some(aux_slice))
            .expect("hbs-lms sign");
        let sig = sig.as_ref().to_vec();
        assert_eq!(sig.len(), SIG_LEN, "hbs-lms signature length");
        assert_eq!(
            be_u32(&sig, sig_off::Q),
            q,
            "hbs-lms did not sign at the requested leaf"
        );
        hbs_lms::verify::<Sha256_256>(msg, &sig, &self.pk).expect("hbs-lms verifies its signature");
        sig
    }
}

/// Fisher-Yates over 0..1024 with rng.next_u64() % (i+1), i from 1023 down to 1 (gen.rs).
pub fn shuffled_leaves(rng: &mut ChaCha20Rng) -> Vec<u32> {
    let mut qs: Vec<u32> = (0..1024).collect();
    for i in (1..qs.len()).rev() {
        let j = (rng.next_u64() % (i as u64 + 1)) as usize;
        qs.swap(i, j);
    }
    qs
}

/// Case i's message: 32 B if i is even, else next_u64() % 1025 B; filled with rng.fill_bytes (gen.rs).
pub fn message(rng: &mut ChaCha20Rng, i: usize) -> Vec<u8> {
    let len = if i.is_multiple_of(2) {
        32
    } else {
        (rng.next_u64() % 1025) as usize
    };
    let mut msg = vec![0u8; len];
    rng.fill_bytes(&mut msg);
    msg
}

/// A message signed at leaf `q`.
#[derive(Debug, Clone, PartialEq)]
pub struct Signed {
    pub q: u32,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
}

/// Exactly gen.rs: ChaCha20Rng::seed_from_u64(seed); Key::generate; shuffled_leaves; then for i in 0..n, message(i) and sign_at(leaves[i]).
///
/// Returns the public key and the `n` signed messages, at distinct leaves.
/// `n` is at most 1,024 (the tree's leaves).
pub fn spike_cases(seed: u64, n: usize) -> (Vec<u8>, Vec<Signed>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut key = Key::generate(&mut rng);
    let leaves = shuffled_leaves(&mut rng);
    assert!(n <= leaves.len(), "at most {} cases", leaves.len());
    let cases = (0..n)
        .map(|i| {
            let msg = message(&mut rng, i);
            let q = leaves[i];
            let sig = key.sign_at(q, &msg);
            Signed { q, msg, sig }
        })
        .collect();
    (key.pk, cases)
}

/// One RFC 8554 Appendix F test case. `index` is the signature's global
/// leaf index in the HSS tree, read from the signature.
#[derive(Debug, Clone, PartialEq)]
pub struct Rfc {
    pub name: &'static str,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
    pub index: i64,
}

/// TC1 (index 170) and TC2 (index 100), from include_str!("../../../vectors/rfc8554-appendix-f.json").
pub fn rfc_vectors() -> Vec<Rfc> {
    let v: Value = serde_json::from_str(include_str!("../../../vectors/rfc8554-appendix-f.json"))
        .expect("the vectors file is JSON");
    let field = |name: &str, key: &str| -> Vec<u8> {
        let s = v[format!("{name}_{key}")]
            .as_str()
            .unwrap_or_else(|| panic!("{name}_{key} is missing"));
        from_hex(s)
    };
    ["tc1", "tc2"]
        .into_iter()
        .map(|name| {
            let sig = field(name, "sig");
            Rfc {
                name,
                pk: field(name, "pk"),
                msg: field(name, "msg"),
                index: hss_index(&sig),
                sig,
            }
        })
        .collect()
}

fn be_u32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The global leaf index of a well-formed HSS signature (RFC 8554 §6):
/// each level's q, shifted by the heights of the trees below it.
/// Panics on a signature it cannot walk (only the vectors file is read).
fn hss_index(sig: &[u8]) -> i64 {
    // LMS typecode -> tree height; LM-OTS typecode -> number of chains p (n = 32).
    let height = |t: u32| match t {
        5 => 5,
        6 => 10,
        7 => 15,
        8 => 20,
        9 => 25,
        _ => panic!("unknown LMS typecode {t}"),
    };
    let chains = |t: u32| match t {
        1 => 265,
        2 => 133,
        3 => 67,
        4 => 34,
        _ => panic!("unknown LM-OTS typecode {t}"),
    };
    let levels = be_u32(sig, 0) as usize + 1;
    let (mut off, mut index) = (4, 0i64);
    for level in 0..levels {
        let q = be_u32(sig, off);
        let lms_at = off + 8 + 32 * (chains(be_u32(sig, off + 4)) + 1);
        let h = height(be_u32(sig, lms_at));
        index = (index << h) + i64::from(q);
        off = lms_at + 4 + 32 * h;
        if level + 1 < levels {
            off += 56; // the next level's LMS public key
        }
    }
    assert_eq!(off, sig.len(), "trailing bytes after the HSS signature");
    index
}
