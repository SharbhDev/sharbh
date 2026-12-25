#![forbid(unsafe_code)]

//! Composite `id-MLDSA65-Ed25519-SHA512` strict AND-combiner (`G17.5`, `ADR-0010` §6).

use crate::{
    COMPSIG_MLDSA65_ED25519_LABEL, MLDSA65_KEYGEN_SEED_BYTES, MLDSA65_MAX_CTX_BYTES,
    MLDSA65_SIG_BYTES, MLDSA65_SIGN_RAND_BYTES, MLDSA65_SK_BYTES, MLDSA65_VK_BYTES,
    OID_MLDSA65_ED25519_SHA512, mldsa65_keypair, mldsa65_sign, mldsa65_verify, zeroize_slice,
};
use ring::digest::{Context, SHA512};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

/// Classical Ed25519 seed length in bytes.
pub const ED25519_SEED_BYTES: usize = 32;

/// Classical Ed25519 public key length in bytes.
pub const ED25519_PK_BYTES: usize = 32;

/// Classical Ed25519 signature length in bytes.
pub const ED25519_SIG_BYTES: usize = 64;

/// Composite per-signature randomizer `r` length in bytes.
pub const COMPSIG_RAND_BYTES: usize = 32;

/// Composite key generation seed length (`ML-DSA-65` 32 B + `Ed25519` 32 B).
pub const COMPSIG_KEYGEN_SEED_BYTES: usize = MLDSA65_KEYGEN_SEED_BYTES + ED25519_SEED_BYTES;

/// Composite signing randomness length (`r` 32 B + `ML-DSA-65` 32 B).
pub const COMPSIG_SIGN_RAND_BYTES: usize = COMPSIG_RAND_BYTES + MLDSA65_SIGN_RAND_BYTES;

/// Composite verification (public) key length (`1,952 + 32 = 1,984 B`).
pub const COMPSIG_VK_BYTES: usize = MLDSA65_VK_BYTES + ED25519_PK_BYTES;

/// Composite signing (private) key length (`4,032 + 32 = 4,064 B`).
pub const COMPSIG_SK_BYTES: usize = MLDSA65_SK_BYTES + ED25519_SEED_BYTES;

/// Composite signature length (`r` 32 B + `ML-DSA-65` 3,309 B + `Ed25519` 64 B = `3,405 B`).
pub const COMPSIG_SIG_BYTES: usize = COMPSIG_RAND_BYTES + MLDSA65_SIG_BYTES + ED25519_SIG_BYTES;

const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

fn build_m_prime(msg: &[u8], ctx: &[u8], r: &[u8; COMPSIG_RAND_BYTES]) -> Option<Vec<u8>> {
    if ctx.len() > MLDSA65_MAX_CTX_BYTES {
        return None;
    }
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let label = COMPSIG_MLDSA65_ED25519_LABEL.as_bytes();
    let mut sha = Context::new(&SHA512);
    sha.update(r);
    sha.update(msg);
    let ph = sha.finish();

    let mut m_prime = Vec::with_capacity(
        COMPOSITE_PREFIX.len() + label.len() + 1 + ctx.len() + r.len() + ph.as_ref().len(),
    );
    m_prime.extend_from_slice(COMPOSITE_PREFIX);
    m_prime.extend_from_slice(label);
    m_prime.push(ctx_len);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(r);
    m_prime.extend_from_slice(ph.as_ref());
    Some(m_prime)
}

fn is_all_zero(slice: &[u8]) -> bool {
    let mut acc = 0u8;
    for b in slice {
        acc |= *b;
    }
    core::hint::black_box(acc) == 0
}

/// Canonical `y`-coordinates of all small-order Curve25519 torsion points (`E(F_p)[8]`).
const ED25519_SMALL_ORDER_YS: [[u8; ED25519_PK_BYTES]; 5] = [
    [0x00; ED25519_PK_BYTES],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

fn is_weak_or_non_canonical_ed25519_pk(pk: &[u8]) -> bool {
    let Ok(raw) = <&[u8; ED25519_PK_BYTES]>::try_from(pk) else {
        return true;
    };
    let mut y = *raw;
    y[31] &= 0x7f;
    // Reject non-canonical y >= p = 2^255 - 19.
    if y[31] == 0x7f && y[1..31].iter().all(|&b| b == 0xff) && y[0] >= 0xed {
        return true;
    }
    let mut matched = false;
    for weak in &ED25519_SMALL_ORDER_YS {
        let mut diff = 0u8;
        for (a, b) in y.iter().zip(weak.iter()) {
            diff |= a ^ b;
        }
        matched |= core::hint::black_box(diff) == 0;
    }
    matched
}

/// Generates a deterministic composite `id-MLDSA65-Ed25519-SHA512` keypair from a 64-byte seed.
pub fn compsig_keypair(
    mut seed64: [u8; COMPSIG_KEYGEN_SEED_BYTES],
) -> Option<([u8; COMPSIG_VK_BYTES], [u8; COMPSIG_SK_BYTES])> {
    let mut mldsa_seed = [0u8; MLDSA65_KEYGEN_SEED_BYTES];
    let mut ed_seed = [0u8; ED25519_SEED_BYTES];
    mldsa_seed.copy_from_slice(&seed64[..MLDSA65_KEYGEN_SEED_BYTES]);
    ed_seed.copy_from_slice(&seed64[MLDSA65_KEYGEN_SEED_BYTES..]);
    zeroize_slice(&mut seed64);

    if is_all_zero(&mldsa_seed) || is_all_zero(&ed_seed) {
        zeroize_slice(&mut mldsa_seed);
        zeroize_slice(&mut ed_seed);
        return None;
    }

    let (mldsa_vk, mut mldsa_sk) = mldsa65_keypair(mldsa_seed);
    zeroize_slice(&mut mldsa_seed);
    let Ok(ed_kp) = Ed25519KeyPair::from_seed_unchecked(&ed_seed) else {
        zeroize_slice(&mut ed_seed);
        zeroize_slice(&mut mldsa_sk);
        return None;
    };

    let mut vk = [0u8; COMPSIG_VK_BYTES];
    vk[..MLDSA65_VK_BYTES].copy_from_slice(&mldsa_vk);
    vk[MLDSA65_VK_BYTES..].copy_from_slice(ed_kp.public_key().as_ref());

    let mut sk = [0u8; COMPSIG_SK_BYTES];
    sk[..MLDSA65_SK_BYTES].copy_from_slice(&mldsa_sk);
    sk[MLDSA65_SK_BYTES..].copy_from_slice(&ed_seed);

    zeroize_slice(&mut ed_seed);
    zeroize_slice(&mut mldsa_sk);
    Some((vk, sk))
}

/// Produces a composite `id-MLDSA65-Ed25519-SHA512` signature binding `r`, `ctx`, and `msg`.
pub fn compsig_sign(
    sk: &[u8; COMPSIG_SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    mut rand64: [u8; COMPSIG_SIGN_RAND_BYTES],
) -> Option<[u8; COMPSIG_SIG_BYTES]> {
    let mut r = [0u8; COMPSIG_RAND_BYTES];
    let mut mldsa_rand = [0u8; MLDSA65_SIGN_RAND_BYTES];
    r.copy_from_slice(&rand64[..COMPSIG_RAND_BYTES]);
    mldsa_rand.copy_from_slice(&rand64[COMPSIG_RAND_BYTES..]);
    zeroize_slice(&mut rand64);

    let mut m_prime = match build_m_prime(msg, ctx, &r) {
        Some(buf) => buf,
        None => {
            zeroize_slice(&mut r);
            zeroize_slice(&mut mldsa_rand);
            return None;
        }
    };

    let Ok(mldsa_sk) = <&[u8; MLDSA65_SK_BYTES]>::try_from(&sk[..MLDSA65_SK_BYTES]) else {
        zeroize_slice(&mut r);
        zeroize_slice(&mut mldsa_rand);
        zeroize_slice(&mut m_prime);
        return None;
    };
    let ed_seed = &sk[MLDSA65_SK_BYTES..];
    if is_all_zero(mldsa_sk) || is_all_zero(ed_seed) {
        zeroize_slice(&mut r);
        zeroize_slice(&mut mldsa_rand);
        zeroize_slice(&mut m_prime);
        return None;
    }
    let mldsa_sig_opt = mldsa65_sign(
        mldsa_sk,
        &m_prime,
        COMPSIG_MLDSA65_ED25519_LABEL.as_bytes(),
        mldsa_rand,
    );
    zeroize_slice(&mut mldsa_rand);
    let Some(mldsa_sig) = mldsa_sig_opt else {
        zeroize_slice(&mut r);
        zeroize_slice(&mut m_prime);
        return None;
    };
    let Ok(ed_kp) = Ed25519KeyPair::from_seed_unchecked(ed_seed) else {
        zeroize_slice(&mut r);
        zeroize_slice(&mut m_prime);
        return None;
    };
    let ed_sig = ed_kp.sign(&m_prime);
    zeroize_slice(&mut m_prime);

    let mut out = [0u8; COMPSIG_SIG_BYTES];
    out[..COMPSIG_RAND_BYTES].copy_from_slice(&r);
    zeroize_slice(&mut r);
    out[COMPSIG_RAND_BYTES..COMPSIG_RAND_BYTES + MLDSA65_SIG_BYTES].copy_from_slice(&mldsa_sig);
    out[COMPSIG_RAND_BYTES + MLDSA65_SIG_BYTES..].copy_from_slice(ed_sig.as_ref());
    Some(out)
}

/// Verifies BOTH `ML-DSA-65` and `Ed25519` components with a strict non-short-circuit AND-combiner.
pub fn compsig_verify(
    vk: &[u8; COMPSIG_VK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; COMPSIG_SIG_BYTES],
) -> bool {
    if ctx.len() > MLDSA65_MAX_CTX_BYTES {
        return false;
    }
    let Ok(mldsa_vk) = <&[u8; MLDSA65_VK_BYTES]>::try_from(&vk[..MLDSA65_VK_BYTES]) else {
        return false;
    };
    let ed_vk = &vk[MLDSA65_VK_BYTES..];
    let Ok(r) = <&[u8; COMPSIG_RAND_BYTES]>::try_from(&sig[..COMPSIG_RAND_BYTES]) else {
        return false;
    };
    let mldsa_end = COMPSIG_RAND_BYTES + MLDSA65_SIG_BYTES;
    let Ok(mldsa_sig) = <&[u8; MLDSA65_SIG_BYTES]>::try_from(&sig[COMPSIG_RAND_BYTES..mldsa_end])
    else {
        return false;
    };
    let ed_sig = &sig[mldsa_end..];

    if is_all_zero(mldsa_vk)
        || is_weak_or_non_canonical_ed25519_pk(ed_vk)
        || is_all_zero(mldsa_sig)
        || is_all_zero(ed_sig)
    {
        return false;
    }

    let Some(mut m_prime) = build_m_prime(msg, ctx, r) else {
        return false;
    };
    let mldsa_ok = mldsa65_verify(
        mldsa_vk,
        &m_prime,
        COMPSIG_MLDSA65_ED25519_LABEL.as_bytes(),
        mldsa_sig,
    );
    let ed_ok = UnparsedPublicKey::new(&ED25519, ed_vk)
        .verify(&m_prime, ed_sig)
        .is_ok();
    zeroize_slice(&mut m_prime);
    mldsa_ok & ed_ok
}

/// Verifies a composite signature only when `oid` exactly equals `OID_MLDSA65_ED25519_SHA512`.
pub fn compsig_verify_with_oid(
    oid: &str,
    vk: &[u8; COMPSIG_VK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; COMPSIG_SIG_BYTES],
) -> bool {
    if oid != OID_MLDSA65_ED25519_SHA512 {
        return false;
    }
    compsig_verify(vk, msg, ctx, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compsig_keypair_rejects_all_zero_component_seeds() {
        let mut zero_mldsa = [0x61u8; COMPSIG_KEYGEN_SEED_BYTES];
        zero_mldsa[..MLDSA65_KEYGEN_SEED_BYTES].fill(0);
        assert!(compsig_keypair(zero_mldsa).is_none());

        let mut zero_ed = [0x61u8; COMPSIG_KEYGEN_SEED_BYTES];
        zero_ed[MLDSA65_KEYGEN_SEED_BYTES..].fill(0);
        assert!(compsig_keypair(zero_ed).is_none());

        assert!(compsig_keypair([0u8; COMPSIG_KEYGEN_SEED_BYTES]).is_none());
    }

    #[test]
    fn compsig_verify_rejects_small_order_and_non_canonical_ed25519_keys() {
        let seed64 = [0x42u8; COMPSIG_KEYGEN_SEED_BYTES];
        let rand64 = [0x24u8; COMPSIG_SIGN_RAND_BYTES];
        let Some((vk, sk)) = compsig_keypair(seed64) else {
            return;
        };
        let Some(sig) = compsig_sign(&sk, b"msg", b"ctx", rand64) else {
            return;
        };
        assert!(compsig_verify(&vk, b"msg", b"ctx", &sig));

        for weak_y in &ED25519_SMALL_ORDER_YS {
            let mut bad_vk = vk;
            bad_vk[MLDSA65_VK_BYTES..].copy_from_slice(weak_y);
            assert!(!compsig_verify(&bad_vk, b"msg", b"ctx", &sig));
            bad_vk[COMPSIG_VK_BYTES - 1] |= 0x80;
            assert!(!compsig_verify(&bad_vk, b"msg", b"ctx", &sig));
        }

        // Non-canonical y = p = 2^255 - 19.
        let mut non_canonical = [0xffu8; ED25519_PK_BYTES];
        non_canonical[0] = 0xed;
        non_canonical[31] = 0x7f;
        let mut bad_vk = vk;
        bad_vk[MLDSA65_VK_BYTES..].copy_from_slice(&non_canonical);
        assert!(!compsig_verify(&bad_vk, b"msg", b"ctx", &sig));
    }
}
