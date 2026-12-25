#![deny(unsafe_code)]

//! Excluded non-LTO C-ABI static archive for Track A and Track B PQC primitives (`ADR-0010`).

pub mod composite;
pub mod host_slab;
pub mod mcu_vault;
#[cfg(feature = "rustls-provider")]
pub mod rustls_provider;
pub mod slhdsa;

pub use composite::{
    COMPSIG_KEYGEN_SEED_BYTES, COMPSIG_RAND_BYTES, COMPSIG_SIG_BYTES, COMPSIG_SIGN_RAND_BYTES,
    COMPSIG_SK_BYTES, COMPSIG_VK_BYTES, ED25519_PK_BYTES, ED25519_SEED_BYTES, ED25519_SIG_BYTES,
    compsig_keypair, compsig_sign, compsig_verify, compsig_verify_with_oid,
};
pub use host_slab::{
    HOST_SLAB_MAX_SLOTS, HOST_SLAB_SLOT_BYTES, HostOsSlab, HostSlabError, SecretHandle,
};
pub use mcu_vault::{
    MCU_ARCH_CORTEX_M33_THUMB2, MCU_ARCH_HAZARD3_RV32IMAC, MCU_VAULT_MAGIC, MCU_VAULT_MAX_SLOTS,
    MCU_VAULT_SLOT_BYTES, MCU_VAULT_SRAM_BUDGET_BYTES, McuArch, McuSlotMeta, McuStaticVault,
    McuVaultError,
};
pub use slhdsa::{
    OID_SLHDSA_SHAKE_192S, SLHDSA_MAX_CTX_BYTES, SLHDSA_SHAKE_192S_PK_BYTES,
    SLHDSA_SHAKE_192S_SIG_BYTES, slhdsa_shake_192s_verify, slhdsa_shake_192s_verify_internal,
    slhdsa_shake_192s_verify_with_oid,
};

use core::hint::black_box;
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

/// Frozen C-ABI version exported by `srx-pqc-sys`.
pub const SRX_PQC_ABI_VERSION: u32 = 1;

/// `draft-ietf-lamps-pq-composite-sigs` OID for `id-MLDSA65-Ed25519-SHA512` (`ADR-0010`).
pub const OID_MLDSA65_ED25519_SHA512: &str = "1.3.6.1.5.5.7.6.48";

/// Domain-separation label for `COMPSIG-MLDSA65-Ed25519-SHA512` (`ADR-0010`).
pub const COMPSIG_MLDSA65_ED25519_LABEL: &str = "COMPSIG-MLDSA65-Ed25519-SHA512";

/// Trailing 6-byte `X-Wing` combiner label `\.//^\` (`draft-connolly-cfrg-xwing-kem` `-04`..`-11`).
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// `RFC 10024` `X25519MLKEM768` client key share length in bytes.
pub const X25519MLKEM768_CLIENT_SHARE_BYTES: u32 = 1216;

/// `RFC 10024` `X25519MLKEM768` server key share length in bytes.
pub const X25519MLKEM768_SERVER_SHARE_BYTES: u32 = 1120;

/// FIPS 203 `ML-KEM-768` encapsulation (public) key length in bytes.
pub const MLKEM768_EK_BYTES: usize = 1184;

/// FIPS 203 `ML-KEM-768` decapsulation (private) key length in bytes.
pub const MLKEM768_DK_BYTES: usize = 2400;

/// FIPS 203 `ML-KEM-768` ciphertext length in bytes.
pub const MLKEM768_CT_BYTES: usize = 1088;

/// FIPS 203 `ML-KEM-768` shared secret length in bytes.
pub const MLKEM768_SS_BYTES: usize = 32;

/// FIPS 203 `ML-KEM-768` key generation seed length in bytes.
pub const MLKEM768_KEYGEN_SEED_BYTES: usize = 64;

/// FIPS 203 `ML-KEM-768` encapsulation randomness length in bytes.
pub const MLKEM768_ENCAP_SEED_BYTES: usize = 32;

/// FIPS 204 `ML-DSA-65` verification (public) key length in bytes.
pub const MLDSA65_VK_BYTES: usize = 1952;

/// FIPS 204 `ML-DSA-65` signing (private) key length in bytes.
pub const MLDSA65_SK_BYTES: usize = 4032;

/// FIPS 204 `ML-DSA-65` signature length in bytes.
pub const MLDSA65_SIG_BYTES: usize = 3309;

/// FIPS 204 `ML-DSA-65` key generation seed length in bytes.
pub const MLDSA65_KEYGEN_SEED_BYTES: usize = 32;

/// FIPS 204 `ML-DSA-65` signing randomness length in bytes.
pub const MLDSA65_SIGN_RAND_BYTES: usize = 32;

/// FIPS 204 `ML-DSA-65` maximum context string length in bytes.
pub const MLDSA65_MAX_CTX_BYTES: usize = 255;

/// `X-Wing` combiner component length in bytes (`ss_M`, `ss_X`, `ct_X`, `pk_X`).
pub const XWING_COMPONENT_BYTES: usize = 32;

/// `X-Wing` combined shared secret length in bytes.
pub const XWING_SS_BYTES: usize = 32;

/// C-ABI metadata descriptor matching `srx_pqc_suite_meta_t` in `abi/srx_pqc_sys.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrxPqcSuiteMeta {
    pub abi_version: u32,
    pub client_share_bytes: u32,
    pub server_share_bytes: u32,
    pub xwing_label_len: u32,
    pub xwing_label: [u8; 6],
    pub reserved: [u8; 2],
}

/// Returns the frozen C-ABI version (`SRX_PQC_ABI_VERSION`).
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn srx_pqc_abi_version() -> u32 {
    SRX_PQC_ABI_VERSION
}

fn ptr_range_valid(ptr: *const u8, len: usize) -> bool {
    len <= isize::MAX as usize && (ptr as usize).checked_add(len).is_some()
}

fn ranges_overlap(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    let a_start = a as usize;
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let b_start = b as usize;
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Wipes `len` bytes starting at `ptr` using volatile writes and a full compiler fence.
///
/// # Safety
/// Callers must pass either a null pointer (no-op) or a valid writable buffer of `len` bytes.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_zeroize(ptr: *mut u8, len: usize) {
    if ptr.is_null() || !ptr_range_valid(ptr, len) {
        return;
    }
    let mut i = 0usize;
    while i < len {
        // SAFETY: Caller guarantees `ptr` is valid for `len` writable bytes when non-null.
        unsafe {
            ptr::write_volatile(ptr.add(i), 0u8);
        }
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Compares `len` bytes at `a` and `b` in constant time, returning `1` when equal or `0` otherwise.
///
/// # Safety
/// Callers must pass either null pointers (returns `0`) or valid readable buffers of `len` bytes.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_ct_eq(a: *const u8, b: *const u8, len: usize) -> u8 {
    if a.is_null() || b.is_null() || !ptr_range_valid(a, len) || !ptr_range_valid(b, len) {
        return 0;
    }
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < len {
        // SAFETY: Caller guarantees both non-null pointers are valid for `len` readable bytes.
        let ba = unsafe { ptr::read_volatile(a.add(i)) };
        // SAFETY: Caller guarantees both non-null pointers are valid for `len` readable bytes.
        let bb = unsafe { ptr::read_volatile(b.add(i)) };
        diff |= ba ^ bb;
        i += 1;
    }
    u8::from(black_box(diff) == 0)
}

/// Writes pinned `ADR-0010` suite metadata into `out`, returning `1` on success or `0` on null.
///
/// # Safety
/// Callers must pass either null (returns `0`) or a valid writable `SrxPqcSuiteMeta` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_suite_metadata(out: *mut SrxPqcSuiteMeta) -> u8 {
    if out.is_null() || !out.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees non-null `out` is aligned and writable for `SrxPqcSuiteMeta`.
    unsafe {
        ptr::write(out, suite_metadata());
    }
    1
}

/// Safe Rust wrapper over `srx_pqc_zeroize`.
#[allow(unsafe_code)]
pub fn zeroize_slice(buf: &mut [u8]) {
    // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
    unsafe {
        srx_pqc_zeroize(buf.as_mut_ptr(), buf.len());
    }
}

/// Safe Rust wrapper over `srx_pqc_ct_eq`.
#[allow(unsafe_code)]
pub fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // SAFETY: `a` and `b` share equal length and are valid for readable bytes.
    unsafe { srx_pqc_ct_eq(a.as_ptr(), b.as_ptr(), a.len()) == 1 }
}

/// Returns pinned `ADR-0010` suite metadata.
pub const fn suite_metadata() -> SrxPqcSuiteMeta {
    SrxPqcSuiteMeta {
        abi_version: SRX_PQC_ABI_VERSION,
        client_share_bytes: X25519MLKEM768_CLIENT_SHARE_BYTES,
        server_share_bytes: X25519MLKEM768_SERVER_SHARE_BYTES,
        xwing_label_len: XWING_LABEL.len() as u32,
        xwing_label: XWING_LABEL,
        reserved: [0; 2],
    }
}

/// Generates a deterministic FIPS 203 `ML-KEM-768` keypair via `libcrux-ml-kem`.
///
/// # Safety
/// Callers must pass non-null valid pointers for `seed64` (64 B), `ek_out` (1,184 B), and `dk_out` (2,400 B).
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mlkem768_keypair(
    seed64: *const u8,
    ek_out: *mut u8,
    dk_out: *mut u8,
) -> u8 {
    if seed64.is_null()
        || ek_out.is_null()
        || dk_out.is_null()
        || ranges_overlap(ek_out, MLKEM768_EK_BYTES, dk_out, MLKEM768_DK_BYTES)
    {
        return 0;
    }
    const _: () = assert!(!core::mem::needs_drop::<
        libcrux_ml_kem::mlkem768::MlKem768KeyPair,
    >());
    let mut seed = [0u8; MLKEM768_KEYGEN_SEED_BYTES];
    // SAFETY: Caller guarantees non-null `seed64` is readable for `MLKEM768_KEYGEN_SEED_BYTES`.
    unsafe {
        ptr::copy_nonoverlapping(seed64, seed.as_mut_ptr(), MLKEM768_KEYGEN_SEED_BYTES);
    }
    let mut key_pair = libcrux_ml_kem::mlkem768::generate_key_pair(seed);
    zeroize_slice(&mut seed);
    // SAFETY: Caller guarantees non-null non-overlapping `ek_out` (1,184 B) and `dk_out` (2,400 B).
    unsafe {
        ptr::copy_nonoverlapping(
            key_pair.public_key().as_slice().as_ptr(),
            ek_out,
            MLKEM768_EK_BYTES,
        );
        ptr::copy_nonoverlapping(
            key_pair.private_key().as_slice().as_ptr(),
            dk_out,
            MLKEM768_DK_BYTES,
        );
        srx_pqc_zeroize(
            (&mut key_pair as *mut libcrux_ml_kem::mlkem768::MlKem768KeyPair).cast::<u8>(),
            core::mem::size_of_val(&key_pair),
        );
    }
    1
}

/// Encapsulates a shared secret to an `ML-KEM-768` public key after FIPS 203 modulus validation.
///
/// Returns `1` on success or `0` on null pointer or invalid public key encoding.
///
/// # Safety
/// Callers must pass non-null valid pointers for `ek` (1,184 B), `seed32` (32 B), `ct_out` (1,088 B), and `ss_out` (32 B).
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mlkem768_encapsulate(
    ek: *const u8,
    seed32: *const u8,
    ct_out: *mut u8,
    ss_out: *mut u8,
) -> u8 {
    if ek.is_null()
        || seed32.is_null()
        || ct_out.is_null()
        || ss_out.is_null()
        || ranges_overlap(ct_out, MLKEM768_CT_BYTES, ss_out, MLKEM768_SS_BYTES)
    {
        return 0;
    }
    let mut ek_arr = [0u8; MLKEM768_EK_BYTES];
    let mut rand = [0u8; MLKEM768_ENCAP_SEED_BYTES];
    // SAFETY: Caller guarantees `ek` (1,184 B) and `seed32` (32 B) are readable.
    unsafe {
        ptr::copy_nonoverlapping(ek, ek_arr.as_mut_ptr(), MLKEM768_EK_BYTES);
        ptr::copy_nonoverlapping(seed32, rand.as_mut_ptr(), MLKEM768_ENCAP_SEED_BYTES);
    }
    let pk = libcrux_ml_kem::mlkem768::MlKem768PublicKey::from(ek_arr);
    if !libcrux_ml_kem::mlkem768::validate_public_key(&pk) {
        zeroize_slice(&mut rand);
        return 0;
    }
    let (ct, mut ss) = libcrux_ml_kem::mlkem768::encapsulate(&pk, rand);
    zeroize_slice(&mut rand);
    // SAFETY: Caller guarantees `ct_out` (1,088 B) and `ss_out` (32 B) are writable.
    unsafe {
        ptr::copy_nonoverlapping(ct.as_slice().as_ptr(), ct_out, MLKEM768_CT_BYTES);
        ptr::copy_nonoverlapping(ss.as_ptr(), ss_out, MLKEM768_SS_BYTES);
    }
    zeroize_slice(&mut ss);
    1
}

/// Decapsulates an `ML-KEM-768` ciphertext with FIPS 203 implicit rejection.
///
/// # Safety
/// Callers must pass non-null valid pointers for `dk` (2,400 B), `ct` (1,088 B), and `ss_out` (32 B).
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mlkem768_decapsulate(
    dk: *const u8,
    ct: *const u8,
    ss_out: *mut u8,
) -> u8 {
    if dk.is_null() || ct.is_null() || ss_out.is_null() {
        return 0;
    }
    let mut dk_arr = [0u8; MLKEM768_DK_BYTES];
    let mut ct_arr = [0u8; MLKEM768_CT_BYTES];
    // SAFETY: Caller guarantees `dk` (2,400 B) and `ct` (1,088 B) are readable.
    unsafe {
        ptr::copy_nonoverlapping(dk, dk_arr.as_mut_ptr(), MLKEM768_DK_BYTES);
        ptr::copy_nonoverlapping(ct, ct_arr.as_mut_ptr(), MLKEM768_CT_BYTES);
    }
    const _: () = assert!(!core::mem::needs_drop::<
        libcrux_ml_kem::mlkem768::MlKem768PrivateKey,
    >());
    let mut sk = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::from(dk_arr);
    let ct_val = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::from(ct_arr);
    zeroize_slice(&mut dk_arr);
    let mut ss = libcrux_ml_kem::mlkem768::decapsulate(&sk, &ct_val);
    // SAFETY: Caller guarantees `ss_out` (32 B) is writable; `sk` is trivially droppable.
    unsafe {
        srx_pqc_zeroize(
            (&mut sk as *mut libcrux_ml_kem::mlkem768::MlKem768PrivateKey).cast::<u8>(),
            core::mem::size_of_val(&sk),
        );
        ptr::copy_nonoverlapping(ss.as_ptr(), ss_out, MLKEM768_SS_BYTES);
    }
    zeroize_slice(&mut ss);
    1
}

/// Safe Rust wrapper for deterministic FIPS 203 `ML-KEM-768` keypair generation.
#[allow(unsafe_code)]
pub fn mlkem768_keypair(
    mut seed64: [u8; MLKEM768_KEYGEN_SEED_BYTES],
) -> ([u8; MLKEM768_EK_BYTES], [u8; MLKEM768_DK_BYTES]) {
    let mut ek = [0u8; MLKEM768_EK_BYTES];
    let mut dk = [0u8; MLKEM768_DK_BYTES];
    // SAFETY: Fixed-size arrays match the C-ABI buffer lengths exactly.
    unsafe {
        srx_pqc_mlkem768_keypair(seed64.as_ptr(), ek.as_mut_ptr(), dk.as_mut_ptr());
    }
    zeroize_slice(&mut seed64);
    (ek, dk)
}

/// Safe Rust wrapper for FIPS 203 `ML-KEM-768` encapsulation (returns `None` on invalid public key).
#[allow(unsafe_code)]
pub fn mlkem768_encapsulate(
    ek: &[u8; MLKEM768_EK_BYTES],
    mut seed32: [u8; MLKEM768_ENCAP_SEED_BYTES],
) -> Option<([u8; MLKEM768_CT_BYTES], [u8; MLKEM768_SS_BYTES])> {
    let mut ct = [0u8; MLKEM768_CT_BYTES];
    let mut ss = [0u8; MLKEM768_SS_BYTES];
    // SAFETY: Fixed-size arrays match the C-ABI buffer lengths exactly.
    let rc = unsafe {
        srx_pqc_mlkem768_encapsulate(
            ek.as_ptr(),
            seed32.as_ptr(),
            ct.as_mut_ptr(),
            ss.as_mut_ptr(),
        )
    };
    zeroize_slice(&mut seed32);
    if rc == 1 { Some((ct, ss)) } else { None }
}

/// Safe Rust wrapper for FIPS 203 `ML-KEM-768` decapsulation with implicit rejection.
#[allow(unsafe_code)]
pub fn mlkem768_decapsulate(
    dk: &[u8; MLKEM768_DK_BYTES],
    ct: &[u8; MLKEM768_CT_BYTES],
) -> [u8; MLKEM768_SS_BYTES] {
    let mut ss = [0u8; MLKEM768_SS_BYTES];
    // SAFETY: Fixed-size arrays match the C-ABI buffer lengths exactly.
    unsafe {
        srx_pqc_mlkem768_decapsulate(dk.as_ptr(), ct.as_ptr(), ss.as_mut_ptr());
    }
    ss
}

/// Generates a deterministic FIPS 204 `ML-DSA-65` keypair via `libcrux-ml-dsa`.
///
/// # Safety
/// Callers must pass non-null valid pointers for `seed32` (32 B), `vk_out` (1,952 B), and `sk_out` (4,032 B).
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mldsa65_keypair(
    seed32: *const u8,
    vk_out: *mut u8,
    sk_out: *mut u8,
) -> u8 {
    if seed32.is_null()
        || vk_out.is_null()
        || sk_out.is_null()
        || ranges_overlap(vk_out, MLDSA65_VK_BYTES, sk_out, MLDSA65_SK_BYTES)
    {
        return 0;
    }
    let mut seed = [0u8; MLDSA65_KEYGEN_SEED_BYTES];
    // SAFETY: Caller guarantees non-null `seed32` is readable for 32 bytes.
    unsafe {
        ptr::copy_nonoverlapping(seed32, seed.as_mut_ptr(), MLDSA65_KEYGEN_SEED_BYTES);
    }
    let mut kp = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(seed);
    zeroize_slice(&mut seed);
    // SAFETY: Caller guarantees `vk_out` (1,952 B) and `sk_out` (4,032 B) are writable.
    unsafe {
        ptr::copy_nonoverlapping(
            kp.verification_key.as_slice().as_ptr(),
            vk_out,
            MLDSA65_VK_BYTES,
        );
        ptr::copy_nonoverlapping(kp.signing_key.as_slice().as_ptr(), sk_out, MLDSA65_SK_BYTES);
    }
    zeroize_slice(kp.signing_key.as_mut_slice());
    1
}

/// Signs `msg` with domain context `ctx` (`<= 255 B`) using FIPS 204 `ML-DSA-65`.
///
/// # Safety
/// Callers must pass non-null `sk` (4,032 B), `rand32` (32 B), and `sig_out` (3,309 B).
/// `msg` and `ctx` may be null only when their lengths are zero.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mldsa65_sign(
    sk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    rand32: *const u8,
    sig_out: *mut u8,
) -> u8 {
    if sk.is_null()
        || rand32.is_null()
        || sig_out.is_null()
        || (msg.is_null() && msg_len > 0)
        || (ctx.is_null() && ctx_len > 0)
        || (msg_len > 0 && !ptr_range_valid(msg, msg_len))
        || (ctx_len > 0 && !ptr_range_valid(ctx, ctx_len))
        || ctx_len > MLDSA65_MAX_CTX_BYTES
    {
        return 0;
    }
    let mut sk_arr = [0u8; MLDSA65_SK_BYTES];
    let mut rand = [0u8; MLDSA65_SIGN_RAND_BYTES];
    // SAFETY: Pointer lengths match FIPS 204 constants and non-null checks above passed.
    unsafe {
        ptr::copy_nonoverlapping(sk, sk_arr.as_mut_ptr(), MLDSA65_SK_BYTES);
        ptr::copy_nonoverlapping(rand32, rand.as_mut_ptr(), MLDSA65_SIGN_RAND_BYTES);
    }
    // SAFETY: Slice pointers are non-null when length > 0; empty slice uses `&[]`.
    let msg_slice = if msg_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(msg, msg_len) }
    };
    // SAFETY: Slice pointers are non-null when length > 0; empty slice uses `&[]`.
    let ctx_slice = if ctx_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(ctx, ctx_len) }
    };
    let mut signing_key = libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey::new(sk_arr);
    zeroize_slice(&mut sk_arr);
    let res = libcrux_ml_dsa::ml_dsa_65::sign(&signing_key, msg_slice, ctx_slice, rand);
    zeroize_slice(&mut rand);
    zeroize_slice(signing_key.as_mut_slice());
    match res {
        Ok(sig) => {
            // SAFETY: Caller guarantees `sig_out` is writable for 3,309 bytes.
            unsafe {
                ptr::copy_nonoverlapping(sig.as_slice().as_ptr(), sig_out, MLDSA65_SIG_BYTES);
            }
            1
        }
        Err(_) => 0,
    }
}

/// Verifies a FIPS 204 `ML-DSA-65` signature over `msg` and domain context `ctx` (`<= 255 B`).
///
/// # Safety
/// Callers must pass non-null `vk` (1,952 B) and `sig` (3,309 B).
/// `msg` and `ctx` may be null only when their lengths are zero.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mldsa65_verify(
    vk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
) -> u8 {
    if vk.is_null()
        || sig.is_null()
        || (msg.is_null() && msg_len > 0)
        || (ctx.is_null() && ctx_len > 0)
        || (msg_len > 0 && !ptr_range_valid(msg, msg_len))
        || (ctx_len > 0 && !ptr_range_valid(ctx, ctx_len))
        || ctx_len > MLDSA65_MAX_CTX_BYTES
    {
        return 0;
    }
    let mut vk_arr = [0u8; MLDSA65_VK_BYTES];
    let mut sig_arr = [0u8; MLDSA65_SIG_BYTES];
    // SAFETY: Pointer lengths match FIPS 204 constants and non-null checks above passed.
    unsafe {
        ptr::copy_nonoverlapping(vk, vk_arr.as_mut_ptr(), MLDSA65_VK_BYTES);
        ptr::copy_nonoverlapping(sig, sig_arr.as_mut_ptr(), MLDSA65_SIG_BYTES);
    }
    // SAFETY: Slice pointers are non-null when length > 0; empty slice uses `&[]`.
    let msg_slice = if msg_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(msg, msg_len) }
    };
    // SAFETY: Slice pointers are non-null when length > 0; empty slice uses `&[]`.
    let ctx_slice = if ctx_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(ctx, ctx_len) }
    };
    let vk_val = libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey::new(vk_arr);
    let sig_val = libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature::new(sig_arr);
    u8::from(libcrux_ml_dsa::ml_dsa_65::verify(&vk_val, msg_slice, ctx_slice, &sig_val).is_ok())
}

/// Computes `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)` per `draft-connolly-cfrg-xwing-kem`.
///
/// # Safety
/// Callers must pass non-null valid 32-byte pointers for `ss_m`, `ss_x`, `ct_x`, `pk_x`, and `out`.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_xwing_combine(
    ss_m: *const u8,
    ss_x: *const u8,
    ct_x: *const u8,
    pk_x: *const u8,
    out: *mut u8,
) -> u8 {
    if ss_m.is_null() || ss_x.is_null() || ct_x.is_null() || pk_x.is_null() || out.is_null() {
        return 0;
    }
    let mut input = [0u8; 4 * XWING_COMPONENT_BYTES + XWING_LABEL.len()];
    // SAFETY: Caller guarantees each non-null pointer is valid for 32 readable bytes.
    unsafe {
        ptr::copy_nonoverlapping(ss_m, input.as_mut_ptr(), XWING_COMPONENT_BYTES);
        ptr::copy_nonoverlapping(ss_x, input.as_mut_ptr().add(32), XWING_COMPONENT_BYTES);
        ptr::copy_nonoverlapping(ct_x, input.as_mut_ptr().add(64), XWING_COMPONENT_BYTES);
        ptr::copy_nonoverlapping(pk_x, input.as_mut_ptr().add(96), XWING_COMPONENT_BYTES);
    }
    input[128..134].copy_from_slice(&XWING_LABEL);
    let mut digest = libcrux_sha3::sha256(&input);
    zeroize_slice(&mut input);
    // SAFETY: Caller guarantees `out` is valid for 32 writable bytes.
    unsafe {
        ptr::copy_nonoverlapping(digest.as_ptr(), out, XWING_SS_BYTES);
    }
    zeroize_slice(&mut digest);
    1
}

/// Safe Rust wrapper for deterministic FIPS 204 `ML-DSA-65` keypair generation.
#[allow(unsafe_code)]
pub fn mldsa65_keypair(
    mut seed32: [u8; MLDSA65_KEYGEN_SEED_BYTES],
) -> ([u8; MLDSA65_VK_BYTES], [u8; MLDSA65_SK_BYTES]) {
    let mut vk = [0u8; MLDSA65_VK_BYTES];
    let mut sk = [0u8; MLDSA65_SK_BYTES];
    // SAFETY: Fixed-size arrays match the C-ABI buffer lengths exactly.
    unsafe {
        srx_pqc_mldsa65_keypair(seed32.as_ptr(), vk.as_mut_ptr(), sk.as_mut_ptr());
    }
    zeroize_slice(&mut seed32);
    (vk, sk)
}

/// Safe Rust wrapper for FIPS 204 `ML-DSA-65` signing (`None` if `ctx.len() > 255` or sampling fails).
#[allow(unsafe_code)]
pub fn mldsa65_sign(
    sk: &[u8; MLDSA65_SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    mut rand32: [u8; MLDSA65_SIGN_RAND_BYTES],
) -> Option<[u8; MLDSA65_SIG_BYTES]> {
    let mut sig = [0u8; MLDSA65_SIG_BYTES];
    // SAFETY: Fixed-size arrays and slice references match the C-ABI contract exactly.
    let rc = unsafe {
        srx_pqc_mldsa65_sign(
            sk.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            ctx.as_ptr(),
            ctx.len(),
            rand32.as_ptr(),
            sig.as_mut_ptr(),
        )
    };
    zeroize_slice(&mut rand32);
    if rc == 1 { Some(sig) } else { None }
}

/// Safe Rust wrapper for FIPS 204 `ML-DSA-65` signature verification.
#[allow(unsafe_code)]
pub fn mldsa65_verify(
    vk: &[u8; MLDSA65_VK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA65_SIG_BYTES],
) -> bool {
    // SAFETY: Fixed-size arrays and slice references match the C-ABI contract exactly.
    unsafe {
        srx_pqc_mldsa65_verify(
            vk.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            ctx.as_ptr(),
            ctx.len(),
            sig.as_ptr(),
        ) == 1
    }
}

/// Opaque C-ABI wrapper around [`HostOsSlab`].
pub struct SrxPqcSlab(HostOsSlab);

/// Creates a new `mlock`-pinned `HostOsSlab`, returning null on invalid count or `mlock` failure.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn srx_pqc_slab_create(slot_count: usize) -> *mut SrxPqcSlab {
    match HostOsSlab::new(slot_count) {
        Ok(slab) => Box::into_raw(Box::new(SrxPqcSlab(slab))),
        Err(_) => ptr::null_mut(),
    }
}

/// Allocates one secret into `slab` owned by `task_id`, returning an opaque handle or `0` on error.
///
/// # Safety
/// Callers must pass a valid mutable `slab` pointer and a valid readable buffer of `len` bytes.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_slab_alloc(
    slab: *mut SrxPqcSlab,
    task_id: u32,
    secret: *const u8,
    len: usize,
) -> u64 {
    if slab.is_null()
        || !slab.is_aligned()
        || secret.is_null()
        || len == 0
        || len > HOST_SLAB_SLOT_BYTES
        || !ptr_range_valid(secret, len)
        || ranges_overlap(
            slab.cast::<u8>(),
            core::mem::size_of::<SrxPqcSlab>(),
            secret,
            len,
        )
    {
        return 0;
    }
    // SAFETY: Caller guarantees valid `slab` and readable `secret[..len]`.
    let slab_ref = unsafe { &mut (*slab).0 };
    // SAFETY: Caller guarantees `secret` is valid for `len` readable bytes.
    let slice = unsafe { core::slice::from_raw_parts(secret, len) };
    match slab_ref.alloc_secret(task_id, slice) {
        Ok(handle) => handle.to_raw(),
        Err(_) => 0,
    }
}

/// Compares a live slab slot against `probe[..len]` in constant time (`1` match, `0` otherwise).
///
/// # Safety
/// Callers must pass a valid `slab` pointer and a valid readable buffer of `len` bytes.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_slab_ct_eq(
    slab: *const SrxPqcSlab,
    handle: u64,
    probe: *const u8,
    len: usize,
) -> u8 {
    if slab.is_null()
        || !slab.is_aligned()
        || probe.is_null()
        || len == 0
        || len > HOST_SLAB_SLOT_BYTES
        || !ptr_range_valid(probe, len)
    {
        return 0;
    }
    // SAFETY: Caller guarantees valid `slab` and readable `probe[..len]`.
    let slab_ref = unsafe { &(*slab).0 };
    // SAFETY: Caller guarantees `probe` is valid for `len` readable bytes.
    let slice = unsafe { core::slice::from_raw_parts(probe, len) };
    u8::from(slab_ref.ct_eq_raw(handle, slice))
}

/// Revokes and zeroizes one slab slot, returning `1` when wiped cleanly or `0` on failure.
///
/// # Safety
/// Callers must pass either null (returns `0`) or a valid mutable `slab` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_slab_revoke_and_zeroize(slab: *mut SrxPqcSlab, handle: u64) -> u8 {
    if slab.is_null() || !slab.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees valid mutable `slab`.
    let slab_ref = unsafe { &mut (*slab).0 };
    u8::from(slab_ref.revoke_and_zeroize_raw(handle).is_ok())
}

/// Wipes and frees every slot owned by `task_id`, returning the reaped slot count.
///
/// # Safety
/// Callers must pass either null (returns `0`) or a valid mutable `slab` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_slab_reap_task(slab: *mut SrxPqcSlab, task_id: u32) -> u32 {
    if slab.is_null() || !slab.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees valid mutable `slab`.
    let slab_ref = unsafe { &mut (*slab).0 };
    match slab_ref.reap_task(task_id) {
        Ok(count) => u32::try_from(count).unwrap_or(u32::MAX),
        Err(_) => 0,
    }
}

/// Zeroizes, unlocks, unmaps, and destroys a [`SrxPqcSlab`] allocated by `srx_pqc_slab_create`.
///
/// # Safety
/// Callers must pass either null (no-op) or a pointer returned once by `srx_pqc_slab_create`.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_slab_destroy(slab: *mut SrxPqcSlab) {
    if slab.is_null() || !slab.is_aligned() {
        return;
    }
    // SAFETY: Pointer came from `Box::into_raw` in `srx_pqc_slab_create`.
    unsafe {
        let _ = Box::from_raw(slab);
    }
}

/// Generates a composite `id-MLDSA65-Ed25519-SHA512` keypair (`1` success, `0` error).
///
/// # Safety
/// Callers must pass valid buffers matching `COMPSIG_KEYGEN_SEED_BYTES`, `COMPSIG_VK_BYTES`,
/// and `COMPSIG_SK_BYTES`.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_compsig_keypair(
    seed64: *const u8,
    vk_out: *mut u8,
    sk_out: *mut u8,
) -> u8 {
    if seed64.is_null()
        || vk_out.is_null()
        || sk_out.is_null()
        || ranges_overlap(vk_out, COMPSIG_VK_BYTES, sk_out, COMPSIG_SK_BYTES)
    {
        return 0;
    }
    let mut seed = [0u8; COMPSIG_KEYGEN_SEED_BYTES];
    // SAFETY: Caller guarantees `seed64` holds `COMPSIG_KEYGEN_SEED_BYTES` readable bytes.
    unsafe {
        ptr::copy_nonoverlapping(seed64, seed.as_mut_ptr(), COMPSIG_KEYGEN_SEED_BYTES);
    }
    let res = compsig_keypair(seed);
    zeroize_slice(&mut seed);
    let Some((vk, mut sk)) = res else {
        return 0;
    };
    // SAFETY: Caller guarantees output buffers match the ABI lengths exactly.
    unsafe {
        ptr::copy_nonoverlapping(vk.as_ptr(), vk_out, COMPSIG_VK_BYTES);
        ptr::copy_nonoverlapping(sk.as_ptr(), sk_out, COMPSIG_SK_BYTES);
    }
    zeroize_slice(&mut sk);
    1
}

/// Signs `msg[..msg_len]` with composite `id-MLDSA65-Ed25519-SHA512` (`1` success, `0` error).
///
/// # Safety
/// Callers must pass valid non-null `sk`, `rand64`, and `sig_out` buffers, and readable
/// `msg`/`ctx` slices when their lengths are non-zero.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_compsig_sign(
    sk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    rand64: *const u8,
    sig_out: *mut u8,
) -> u8 {
    if sk.is_null()
        || rand64.is_null()
        || sig_out.is_null()
        || (msg_len > 0 && msg.is_null())
        || (ctx_len > 0 && ctx.is_null())
        || (msg_len > 0 && !ptr_range_valid(msg, msg_len))
        || (ctx_len > 0 && !ptr_range_valid(ctx, ctx_len))
        || ctx_len > MLDSA65_MAX_CTX_BYTES
    {
        return 0;
    }
    let mut sk_buf = [0u8; COMPSIG_SK_BYTES];
    let mut rand_buf = [0u8; COMPSIG_SIGN_RAND_BYTES];
    // SAFETY: Caller guarantees `sk` and `rand64` match the ABI lengths.
    unsafe {
        ptr::copy_nonoverlapping(sk, sk_buf.as_mut_ptr(), COMPSIG_SK_BYTES);
        ptr::copy_nonoverlapping(rand64, rand_buf.as_mut_ptr(), COMPSIG_SIGN_RAND_BYTES);
    }
    let msg_slice = if msg_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `msg` is valid for `msg_len` readable bytes.
        unsafe { core::slice::from_raw_parts(msg, msg_len) }
    };
    let ctx_slice = if ctx_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `ctx` is valid for `ctx_len` readable bytes.
        unsafe { core::slice::from_raw_parts(ctx, ctx_len) }
    };
    let res = compsig_sign(&sk_buf, msg_slice, ctx_slice, rand_buf);
    zeroize_slice(&mut sk_buf);
    zeroize_slice(&mut rand_buf);
    let Some(sig) = res else {
        return 0;
    };
    // SAFETY: Caller guarantees `sig_out` holds `COMPSIG_SIG_BYTES` writable bytes.
    unsafe {
        ptr::copy_nonoverlapping(sig.as_ptr(), sig_out, COMPSIG_SIG_BYTES);
    }
    1
}

/// Verifies a composite `id-MLDSA65-Ed25519-SHA512` signature (`1` valid, `0` rejected).
///
/// # Safety
/// Callers must pass valid non-null `vk` and `sig` buffers, and readable `msg`/`ctx` slices
/// when their lengths are non-zero.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_compsig_verify(
    vk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
) -> u8 {
    if vk.is_null()
        || sig.is_null()
        || (msg_len > 0 && msg.is_null())
        || (ctx_len > 0 && ctx.is_null())
        || (msg_len > 0 && !ptr_range_valid(msg, msg_len))
        || (ctx_len > 0 && !ptr_range_valid(ctx, ctx_len))
        || ctx_len > MLDSA65_MAX_CTX_BYTES
    {
        return 0;
    }
    let mut vk_buf = [0u8; COMPSIG_VK_BYTES];
    let mut sig_buf = [0u8; COMPSIG_SIG_BYTES];
    // SAFETY: Caller guarantees `vk` and `sig` match the ABI lengths.
    unsafe {
        ptr::copy_nonoverlapping(vk, vk_buf.as_mut_ptr(), COMPSIG_VK_BYTES);
        ptr::copy_nonoverlapping(sig, sig_buf.as_mut_ptr(), COMPSIG_SIG_BYTES);
    }
    let msg_slice = if msg_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `msg` is valid for `msg_len` readable bytes.
        unsafe { core::slice::from_raw_parts(msg, msg_len) }
    };
    let ctx_slice = if ctx_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `ctx` is valid for `ctx_len` readable bytes.
        unsafe { core::slice::from_raw_parts(ctx, ctx_len) }
    };
    u8::from(compsig_verify(&vk_buf, msg_slice, ctx_slice, &sig_buf))
}

/// Initializes a caller-owned static `McuStaticVault` (`1` on success, `0` on failure).
///
/// # Safety
/// Callers must pass either null (returns `0`) or an aligned, writable `McuStaticVault` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mcu_vault_init(
    vault: *mut McuStaticVault,
    arch: u8,
    hw_locked: u8,
) -> u8 {
    // SAFETY: Forwarded from C-ABI contract requiring aligned writable pointer or null.
    let res = unsafe { McuStaticVault::init_in_place(vault, arch, hw_locked != 0) };
    u8::from(res.is_ok())
}

/// Allocates a secret slot inside `McuStaticVault`, returning an opaque handle (`0` on failure).
///
/// # Safety
/// Callers must pass a valid initialized `vault` pointer and readable `secret` of `len` bytes.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mcu_vault_alloc(
    vault: *mut McuStaticVault,
    task_id: u32,
    secret: *const u8,
    len: usize,
) -> u64 {
    if vault.is_null()
        || !vault.is_aligned()
        || secret.is_null()
        || len == 0
        || len > MCU_VAULT_SLOT_BYTES
        || !ptr_range_valid(secret, len)
        || ranges_overlap(
            vault.cast::<u8>(),
            core::mem::size_of::<McuStaticVault>(),
            secret,
            len,
        )
    {
        return 0;
    }
    // SAFETY: Caller guarantees `vault` is initialized, aligned, and uniquely borrowed.
    let vault_ref = unsafe { &mut *vault };
    // SAFETY: Caller guarantees `secret` is readable for `len` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(secret, len) };
    vault_ref
        .alloc_secret(task_id, bytes)
        .map_or(0, |h| h.to_raw())
}

/// Compares `probe` against a secret handle in `McuStaticVault` in constant time (`1` match, `0` else).
///
/// # Safety
/// Callers must pass a valid initialized `vault` pointer and readable `probe` of `len` bytes.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mcu_vault_ct_eq(
    vault: *const McuStaticVault,
    handle: u64,
    probe: *const u8,
    len: usize,
) -> u8 {
    if vault.is_null()
        || !vault.is_aligned()
        || probe.is_null()
        || len == 0
        || len > MCU_VAULT_SLOT_BYTES
        || !ptr_range_valid(probe, len)
    {
        return 0;
    }
    // SAFETY: Caller guarantees `vault` is valid and initialized for the call duration.
    let vault_ref = unsafe { &*vault };
    // SAFETY: Caller guarantees `probe` is readable for `len` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(probe, len) };
    let secret_handle = SecretHandle::from_raw(handle);
    u8::from(matches!(
        vault_ref.ct_eq_secret(&secret_handle, bytes),
        Ok(true)
    ))
}

/// Revokes and volatile-zeroizes one slot handle in `McuStaticVault` (`1` ok, `0` else).
///
/// # Safety
/// Callers must pass either null (returns `0`) or a valid initialized `vault` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mcu_vault_revoke_and_zeroize(
    vault: *mut McuStaticVault,
    handle: u64,
) -> u8 {
    if vault.is_null() || !vault.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees `vault` is initialized, aligned, and uniquely borrowed.
    let vault_ref = unsafe { &mut *vault };
    u8::from(
        vault_ref
            .revoke_and_zeroize(SecretHandle::from_raw(handle))
            .is_ok(),
    )
}

/// Reaps and volatile-zeroizes all slots owned by `task_id`, returning the reaped count.
///
/// # Safety
/// Callers must pass either null (returns `0`) or a valid initialized `vault` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mcu_vault_reap_task(
    vault: *mut McuStaticVault,
    task_id: u32,
) -> u32 {
    if vault.is_null() || !vault.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees `vault` is initialized, aligned, and uniquely borrowed.
    let vault_ref = unsafe { &mut *vault };
    vault_ref.reap_task(task_id).unwrap_or(0)
}

/// Volatile-zeroizes all secret slots and metadata inside `McuStaticVault`.
///
/// # Safety
/// Callers must pass either null (no-op) or a valid aligned writable `vault` pointer.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_mcu_vault_zeroize_all(vault: *mut McuStaticVault) {
    if vault.is_null() || !vault.is_aligned() {
        return;
    }
    // SAFETY: Caller guarantees `vault` is aligned, writable, and uniquely borrowed.
    let vault_ref = unsafe { &mut *vault };
    vault_ref.zeroize_all();
}

/// Verifies a FIPS 205 `SLH-DSA-SHAKE-192s` signature over `msg` and context `ctx` (`<= 255 B`).
///
/// This primitive is strictly verify-only per `ADR-0010`.
///
/// # Safety
/// Callers must pass non-null `vk` (48 B) and `sig` (16,224 B).
/// `msg` and `ctx` may be null only when their lengths are zero.
#[inline(never)]
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_pqc_slhdsa_shake_192s_verify(
    vk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
) -> u8 {
    if vk.is_null()
        || sig.is_null()
        || (msg_len > 0 && msg.is_null())
        || (ctx_len > 0 && ctx.is_null())
        || (msg_len > 0 && !ptr_range_valid(msg, msg_len))
        || (ctx_len > 0 && !ptr_range_valid(ctx, ctx_len))
        || ctx_len > SLHDSA_MAX_CTX_BYTES
    {
        return 0;
    }
    // SAFETY: Caller guarantees non-null `vk` is readable for `SLHDSA_SHAKE_192S_PK_BYTES`.
    let vk_slice = unsafe { core::slice::from_raw_parts(vk, SLHDSA_SHAKE_192S_PK_BYTES) };
    // SAFETY: Caller guarantees non-null `sig` is readable for `SLHDSA_SHAKE_192S_SIG_BYTES`.
    let sig_slice = unsafe { core::slice::from_raw_parts(sig, SLHDSA_SHAKE_192S_SIG_BYTES) };
    let Ok(vk_ref): Result<&[u8; SLHDSA_SHAKE_192S_PK_BYTES], _> = vk_slice.try_into() else {
        return 0;
    };
    let Ok(sig_ref): Result<&[u8; SLHDSA_SHAKE_192S_SIG_BYTES], _> = sig_slice.try_into() else {
        return 0;
    };
    let msg_slice = if msg_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `msg` is valid for `msg_len` readable bytes.
        unsafe { core::slice::from_raw_parts(msg, msg_len) }
    };
    let ctx_slice = if ctx_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `ctx` is valid for `ctx_len` readable bytes.
        unsafe { core::slice::from_raw_parts(ctx, ctx_len) }
    };
    u8::from(slhdsa_shake_192s_verify(
        vk_ref, msg_slice, ctx_slice, sig_ref,
    ))
}

/// Safe Rust wrapper for the `X-Wing` `SHA3-256` hybrid combiner (`ADR-0010`).
#[allow(unsafe_code)]
pub fn xwing_combine(
    ss_m: &[u8; XWING_COMPONENT_BYTES],
    ss_x: &[u8; XWING_COMPONENT_BYTES],
    ct_x: &[u8; XWING_COMPONENT_BYTES],
    pk_x: &[u8; XWING_COMPONENT_BYTES],
) -> [u8; XWING_SS_BYTES] {
    let mut out = [0u8; XWING_SS_BYTES];
    // SAFETY: Fixed-size 32-byte references match the C-ABI contract exactly.
    unsafe {
        srx_pqc_xwing_combine(
            ss_m.as_ptr(),
            ss_x.as_ptr(),
            ct_x.as_ptr(),
            pk_x.as_ptr(),
            out.as_mut_ptr(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ptr_range_valid, ranges_overlap};

    #[test]
    fn ptr_range_valid_rejects_oversized_and_wrapping_ranges() {
        let buf = [0u8; 32];
        assert!(ptr_range_valid(buf.as_ptr(), buf.len()));
        assert!(ptr_range_valid(buf.as_ptr(), 0));
        assert!(!ptr_range_valid(buf.as_ptr(), (isize::MAX as usize) + 1));

        let high = (usize::MAX - 4) as *const u8;
        assert!(ptr_range_valid(high, 4));
        assert!(!ptr_range_valid(high, 5));
        assert!(!ptr_range_valid(usize::MAX as *const u8, 1));
    }

    #[test]
    fn ranges_overlap_handles_disjoint_overlapping_and_wrapping() {
        let buf = [0u8; 64];
        let base = buf.as_ptr();
        let mid = buf[16..].as_ptr();
        let tail = buf[32..].as_ptr();

        assert!(ranges_overlap(base, 32, mid, 16));
        assert!(ranges_overlap(mid, 16, base, 32));
        assert!(!ranges_overlap(base, 16, mid, 16));
        assert!(!ranges_overlap(base, 32, tail, 32));

        let high = (usize::MAX - 4) as *const u8;
        assert!(ranges_overlap(high, 16, base, 16));
        assert!(ranges_overlap(base, 16, high, 16));
    }
}
