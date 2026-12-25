#![forbid(unsafe_code)]

//! Custom `rustls 0.23` `CryptoProvider` combining `ring` with `libcrux-ml-kem` `X25519MLKEM768` (`ADR-0010` §1).

use crate::{
    MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, MLKEM768_ENCAP_SEED_BYTES,
    MLKEM768_KEYGEN_SEED_BYTES, MLKEM768_SS_BYTES, mlkem768_decapsulate, mlkem768_encapsulate,
    mlkem768_keypair, zeroize_slice,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{ClientConfig, Error, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore};
use std::sync::Arc;

const X25519_PUB_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = MLKEM768_EK_BYTES + X25519_PUB_LEN;
const SERVER_SHARE_LEN: usize = MLKEM768_CT_BYTES + X25519_PUB_LEN;
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Hybrid `RFC 10024` `X25519MLKEM768` key exchange group backed by `libcrux-ml-kem` and `ring`.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

struct ZeroizingDk([u8; MLKEM768_DK_BYTES]);

impl Drop for ZeroizingDk {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

fn is_all_zero(slice: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in slice {
        acc |= b;
    }
    core::hint::black_box(acc) == 0
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    // `ring` stays the pinned default random/classical provider under `deny.toml`.
    #[allow(deprecated)]
    let rng = rustls::crypto::ring::default_provider().secure_random;
    rng.fill(buf).map_err(Error::from)?;
    if is_all_zero(buf) {
        return Err(Error::General("CSPRNG returned all-zero entropy".into()));
    }
    Ok(())
}

#[derive(Debug)]
struct X25519MlKem768Group;

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let mut seed64 = [0u8; MLKEM768_KEYGEN_SEED_BYTES];
        fill_random(&mut seed64)?;
        let (ek, dk) = mlkem768_keypair(seed64);
        zeroize_slice(&mut seed64);
        let mlkem_dk = ZeroizingDk(dk);
        if is_all_zero(&ek) {
            return Err(INVALID_KEY_SHARE);
        }

        let mut combined_pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(&ek);
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            mlkem_dk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ek_bytes, classical_pk) = client_share.split_at(MLKEM768_EK_BYTES);
        let ek_arr: &[u8; MLKEM768_EK_BYTES] =
            pq_ek_bytes.try_into().map_err(|_| INVALID_KEY_SHARE)?;

        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(classical_pk)?;
        let mut seed32 = [0u8; MLKEM768_ENCAP_SEED_BYTES];
        fill_random(&mut seed32)?;
        let Some((ct, mut pq_ss)) = mlkem768_encapsulate(ek_arr, seed32) else {
            zeroize_slice(&mut seed32);
            return Err(INVALID_KEY_SHARE);
        };
        zeroize_slice(&mut seed32);

        let mut pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        pub_key.extend_from_slice(&ct);
        pub_key.extend_from_slice(&cl.pub_key);

        let cl_bytes = cl.secret.secret_bytes();
        if is_all_zero(&pq_ss) || is_all_zero(cl_bytes) {
            zeroize_slice(&mut pq_ss);
            return Err(INVALID_KEY_SHARE);
        }
        let mut secret_bytes = Vec::with_capacity(MLKEM768_SS_BYTES + cl_bytes.len());
        secret_bytes.extend_from_slice(&pq_ss);
        secret_bytes.extend_from_slice(cl_bytes);
        zeroize_slice(&mut pq_ss);

        let secret = SharedSecret::from(secret_bytes.as_slice());
        zeroize_slice(&mut secret_bytes);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    mlkem_dk: ZeroizingDk,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ct_bytes, classical_pk) = peer_pub_key.split_at(MLKEM768_CT_BYTES);
        let ct_arr: &[u8; MLKEM768_CT_BYTES] =
            pq_ct_bytes.try_into().map_err(|_| INVALID_KEY_SHARE)?;

        let ActiveX25519MlKem768 {
            classical,
            mut mlkem_dk,
            ..
        } = *self;

        let cl_ss = classical.complete(classical_pk)?;
        let mut pq_ss = mlkem768_decapsulate(&mlkem_dk.0, ct_arr);
        zeroize_slice(&mut mlkem_dk.0);

        let cl_bytes = cl_ss.secret_bytes();
        if is_all_zero(&pq_ss) || is_all_zero(cl_bytes) {
            zeroize_slice(&mut pq_ss);
            return Err(INVALID_KEY_SHARE);
        }
        let mut secret_bytes = Vec::with_capacity(MLKEM768_SS_BYTES + cl_bytes.len());
        secret_bytes.extend_from_slice(&pq_ss);
        secret_bytes.extend_from_slice(cl_bytes);
        zeroize_slice(&mut pq_ss);

        let secret = SharedSecret::from(secret_bytes.as_slice());
        zeroize_slice(&mut secret_bytes);
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Returns a `rustls::crypto::CryptoProvider` combining `ring` with `X25519MLKEM768` preferred first.
pub fn pqc_ring_provider() -> CryptoProvider {
    // Keeps `aws-lc-rs` and `aws-lc-sys` banned in `deny.toml` (`ADR-0010` §1).
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups.insert(0, X25519MLKEM768);
    provider
}

/// Builds a TLS 1.3-only `ClientConfig` backed by [`pqc_ring_provider`].
pub fn build_pqc_tls13_client_config(roots: RootCertStore) -> Result<ClientConfig, Error> {
    ClientConfig::builder_with_provider(Arc::new(pqc_ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe_ok()
}

trait PipeOk: Sized {
    fn pipe_ok(self) -> Result<Self, Error> {
        Ok(self)
    }
}

impl PipeOk for ClientConfig {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_zero_detector_and_x25519_mlkem768_kx_roundtrip() -> Result<(), Error> {
        assert!(is_all_zero(&[0u8; 32]));
        assert!(!is_all_zero(&[0, 0, 1, 0]));

        let client = X25519MLKEM768.start()?;
        let server = X25519MLKEM768.start_and_complete(client.pub_key())?;
        let client_ss = client.complete(&server.pub_key)?;
        assert_eq!(client_ss.secret_bytes(), server.secret.secret_bytes());
        assert!(!is_all_zero(client_ss.secret_bytes()));

        let mut bad_share = vec![0u8; CLIENT_SHARE_LEN];
        bad_share[0] = 0xFF;
        bad_share[1] = 0xFF;
        assert!(X25519MLKEM768.start_and_complete(&bad_share).is_err());
        Ok(())
    }
}
