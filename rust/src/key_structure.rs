//! Key structure rule (version 2, as the chain applies it).
//!
//! Every byte string of the right length decodes as an ML-DSA public key or an
//! ML-KEM encapsulation key, including vectors no honest key generation
//! produces. The chain refuses such keys; [`is_weak_public_key`] applies the
//! same rule. Only ML-DSA-65, ML-DSA-87 and ML-KEM-1024 are judged, as the
//! chain does.
//!
//! Version 1, for every polynomial of the public vector:
//! - ML-DSA t1 (10-bit coefficients): at least 64 of 256 in [64, 959];
//! - ML-KEM t_hat (12-bit coefficients): at least 64 of 256 in [208, 3120].
//!
//! Version 2 adds:
//! - ML-DSA t1: at least 64 of 256 in [64, 447] or [576, 959];
//! - ML-DSA-87: the key structure probe ([`PROBE_MESSAGE`]) does not verify;
//! - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64 of
//!   256 coefficients whose centred value (in (-q/2, q/2]) is larger than 208
//!   in absolute value.
//!
//! An honest key fails any of these with probability below 1e-62.

use sha3::digest::{ExtendableOutput, Update, XofReader};

/// The fixed message the key structure probe is tried on (pure ML-DSA,
/// empty context).
pub const PROBE_MESSAGE: &[u8] = b"qorechain pqc key structure probe v2";

const MIN: usize = 64;
const N: usize = 256;
const RHO: usize = 32;
const T1_POLY: usize = N * 10 / 8; // 320
const THAT_POLY: usize = N * 12 / 8; // 384
const Q: u32 = 3329;

/// Whether `public_key`, a key of `algorithm` (`"ml-dsa-65"`, `"ml-dsa-87"`
/// or `"ml-kem-1024"`), fails the chain's key structure rule (version 2, which
/// includes version 1): its public vector is not the shape an honest key
/// generation produces. Any other algorithm and a key that is not exactly the
/// algorithm's size return false: they are not judged here.
pub fn is_weak_public_key(algorithm: &str, public_key: &[u8]) -> bool {
    match (algorithm, public_key.len()) {
        ("ml-dsa-65", 1952) => weak_t1(&public_key[RHO..], 6),
        ("ml-dsa-87", 2592) => {
            weak_t1(&public_key[RHO..], 8) || key_structure_probe_verifies_mldsa87(public_key)
        }
        ("ml-kem-1024", 1568) => weak_t_hat(&public_key[..4 * THAT_POLY], 4),
        _ => false,
    }
}

fn weak_t1(t1: &[u8], k: usize) -> bool {
    (0..k).any(|p| {
        let b = &t1[p * T1_POLY..(p + 1) * T1_POLY];
        let (mut mid, mut band) = (0usize, 0usize);
        for g in b.chunks_exact(5) {
            let c = [
                g[0] as u16 | ((g[1] & 0x03) as u16) << 8,
                (g[1] >> 2) as u16 | ((g[2] & 0x0f) as u16) << 6,
                (g[2] >> 4) as u16 | ((g[3] & 0x3f) as u16) << 4,
                (g[3] >> 6) as u16 | (g[4] as u16) << 2,
            ];
            for v in c {
                if (64..=959).contains(&v) {
                    mid += 1;
                    if v <= 447 || v >= 576 {
                        band += 1;
                    }
                }
            }
        }
        mid < MIN || band < MIN
    })
}

fn zetas() -> [u32; 128] {
    let mut z = [0u32; 128];
    for (i, zi) in z.iter_mut().enumerate() {
        let r = (i as u8).reverse_bits() >> 1; // BitRev7
        let mut v = 1u32;
        for _ in 0..r {
            v = v * 17 % Q;
        }
        *zi = v;
    }
    z
}

/// FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod q.
fn inv_ntt(f: &mut [u32; N], zetas: &[u32; 128]) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = zetas[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = (t + f[j + len]) % Q;
                f[j + len] = zeta * ((f[j + len] + Q - t) % Q) % Q;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for v in f.iter_mut() {
        *v = *v * 3303 % Q;
    }
}

fn weak_t_hat(t: &[u8], k: usize) -> bool {
    let z = zetas();
    (0..k).any(|p| {
        let b = &t[p * THAT_POLY..(p + 1) * THAT_POLY];
        let mut f = [0u32; N];
        let mut mid = 0usize;
        for (j, g) in b.chunks_exact(3).enumerate() {
            let c0 = g[0] as u32 | ((g[1] & 0x0f) as u32) << 8;
            let c1 = (g[1] >> 4) as u32 | (g[2] as u32) << 4;
            mid += (208..=3120).contains(&c0) as usize + (208..=3120).contains(&c1) as usize;
            f[2 * j] = c0 % Q;
            f[2 * j + 1] = c1 % Q;
        }
        if mid < MIN {
            return true;
        }
        inv_ntt(&mut f, &z);
        let n = f
            .iter()
            .filter(|&&v| {
                let c = if v > Q / 2 {
                    v as i32 - Q as i32
                } else {
                    v as i32
                };
                c.abs() > 208
            })
            .count();
        n < MIN
    })
}

fn shake(n: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut h = sha3::Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

/// The key structure probe for an ML-DSA-87 key and `message` (pure ML-DSA,
/// empty context): c~ = H(mu || w1Encode(0)), z = 0, h = 0.
pub(crate) fn key_structure_probe_mldsa87(public_key: &[u8], message: &[u8]) -> Vec<u8> {
    let tr = shake(64, &[public_key]);
    let mu = shake(64, &[&tr, &[0, 0], message]);
    let c_tilde = shake(64, &[&mu, &[0u8; 8 * 128]]);
    let mut sig = c_tilde;
    // z = 0 is stored as gamma1 = 2^19 in 20 bits: 00 00 08 00 80 per two
    // coefficients. h = 0: 83 zero bytes.
    for _ in 0..7 * 640 / 5 {
        sig.extend_from_slice(&[0x00, 0x00, 0x08, 0x00, 0x80]);
    }
    sig.extend_from_slice(&[0u8; 83]);
    sig
}

/// Whether the key structure probe verifies under `public_key` (the
/// crate's FIPS 204 verifier, empty context).
pub(crate) fn key_structure_probe_verifies_mldsa87(public_key: &[u8]) -> bool {
    use fips204::traits::{SerDes, Verifier};
    let pk: [u8; 2592] = match public_key.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sig: [u8; 4627] = match key_structure_probe_mldsa87(public_key, PROBE_MESSAGE).try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    match fips204::ml_dsa_87::PublicKey::try_from_bytes(pk) {
        Ok(k) => k.verify(PROBE_MESSAGE, &sig, &[]),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn shared_vectors() {
        let p = format!(
            "{}/../vectors/key-structure-v2.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let data: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        assert_eq!(
            data["probeMessage"].as_str().unwrap().as_bytes(),
            PROBE_MESSAGE
        );
        let vs = data["vectors"].as_array().unwrap();
        assert!(!vs.is_empty());
        for v in vs {
            let name = v["Name"].as_str().unwrap();
            let pk = hex::decode(v["PublicKey"].as_str().unwrap()).unwrap();
            let alg = v["Algorithm"].as_str().unwrap().to_lowercase();
            let weak = v["WeakV2"].as_bool().unwrap();
            assert_eq!(is_weak_public_key(&alg, &pk), weak, "{name}");
            if alg == "ml-dsa-87" {
                let probe_sig = key_structure_probe_mldsa87(&pk, PROBE_MESSAGE);
                assert_eq!(
                    hex::encode(Sha256::digest(&probe_sig)),
                    v["ProbeSignatureSha256"].as_str().unwrap(),
                    "{name}: probe bytes"
                );
                assert_eq!(
                    key_structure_probe_verifies_mldsa87(&pk),
                    v["ProbeSignatureVerifies"].as_bool().unwrap(),
                    "{name}: probe"
                );
            }
        }
    }
}
