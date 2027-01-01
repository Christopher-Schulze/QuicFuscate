//! Key exchange that stays secret as long as one of its two parts does: X25519 and the lattice scheme ML-KEM-768.
//!
//! Recorded traffic stays closed even if somebody breaks elliptic curves later. Browsers offer the same group first
//! (`X25519MLKEM768`, draft-ietf-tls-ecdhe-mlkem), so it also belongs to their fingerprint.

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::MlKem768;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

/// The group, ready for the list of a rustls provider.
pub(super) static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

fn classical() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

/// The lattice part and the X25519 part of a share. Both, and both secrets, stand in this order.
fn split(share: &[u8], lattice_len: usize) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != lattice_len + X25519_LEN {
        return Err(INVALID_SHARE);
    }
    Ok(share.split_at(lattice_len))
}

fn join(lattice: &[u8], curve: &[u8]) -> Vec<u8> {
    [lattice, curve].concat()
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let curve = classical().start()?;
        let (lattice, public) = MlKem768::generate_keypair();
        let share = join(&public.to_bytes(), curve.pub_key());
        Ok(Box::new(Started { curve, lattice, share }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (lattice, curve) = split(client_share, ENCAPSULATION_KEY_LEN)?;
        let curve = classical().start_and_complete(curve)?;
        let key = lattice.try_into().map_err(|_| INVALID_SHARE)?;
        // Refuses a key whose numbers are not reduced (FIPS 203, section 7.2).
        let key = EncapsulationKey::new(key).map_err(|_| INVALID_SHARE)?;
        let (ciphertext, secret) = key.encapsulate();
        let secret = Zeroizing::new(secret);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: join(&ciphertext, &curve.pub_key),
            secret: SharedSecret::from(join(secret.as_slice(), curve.secret.secret_bytes())),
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

/// A share that was sent and waits for its answer.
struct Started {
    curve: Box<dyn ActiveKeyExchange>,
    lattice: DecapsulationKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, curve) = split(server_share, CIPHERTEXT_LEN)?;
        let curve = self.curve.complete(curve)?;
        let ciphertext: &Ciphertext = ciphertext.try_into().map_err(|_| INVALID_SHARE)?;
        // A wrong ciphertext gives another secret, and the handshake fails.
        let secret = Zeroizing::new(self.lattice.decapsulate(ciphertext));
        Ok(SharedSecret::from(join(secret.as_slice(), curve.secret_bytes())))
    }

    /// Servers without the lattice part take the X25519 half, which is offered on its own too.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.curve.group(), self.curve.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        server_share: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.curve.complete(server_share)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree_and_every_exchange_is_new() {
        let client = X25519_MLKEM768.start().expect("start");
        assert_eq!(client.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
        let first = client.pub_key().to_vec();
        let server = X25519_MLKEM768.start_and_complete(client.pub_key()).expect("server");
        assert_eq!(server.pub_key.len(), CIPHERTEXT_LEN + X25519_LEN);
        let secret = client.complete(&server.pub_key).expect("client");
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(secret.secret_bytes().len(), 64);
        assert_ne!(X25519_MLKEM768.start().expect("start").pub_key(), first);
    }

    #[test]
    fn the_curve_half_works_alone_with_an_older_peer() {
        let client = X25519_MLKEM768.start().expect("start");
        let (group, share) = client.hybrid_component().expect("component");
        assert_eq!(group, NamedGroup::X25519);
        let server = classical().start_and_complete(share).expect("server");
        let secret = client.complete_hybrid_component(&server.pub_key).expect("client");
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn broken_shares_are_refused_or_give_another_secret() {
        let client = || X25519_MLKEM768.start().expect("start");
        let share = client().pub_key().to_vec();
        for length in [0, 32, ENCAPSULATION_KEY_LEN, share.len() - 1] {
            assert!(X25519_MLKEM768.start_and_complete(&share[..length]).is_err());
            assert!(client().complete(&share[..length]).is_err());
        }
        // Numbers of 12 bits that are not below 3329.
        let mut unreduced = share.clone();
        unreduced[..3].fill(0xff);
        assert!(X25519_MLKEM768.start_and_complete(&unreduced).is_err());

        let client = client();
        let server = X25519_MLKEM768.start_and_complete(client.pub_key()).expect("server");
        let mut changed = server.pub_key.clone();
        changed[700] ^= 1;
        let secret = client.complete(&changed).expect("implicit rejection");
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(secret.secret_bytes()[32..], server.secret.secret_bytes()[32..]);
    }

    /// The same group of another implementation, in both roles.
    #[cfg(feature = "rustls-aws-lc")]
    #[test]
    fn agrees_with_aws_lc() {
        let other = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        for (client, server) in [(X25519_MLKEM768, other), (other, X25519_MLKEM768)] {
            let client = client.start().expect("start");
            let server = server.start_and_complete(client.pub_key()).expect("server");
            let secret = client.complete(&server.pub_key).expect("client");
            assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        }
    }
}
