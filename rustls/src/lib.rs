// SPDX-License-Identifier: AGPL-3.0-only
//! Basis's ML-KEM and ML-DSA as a rustls crypto provider.
//!
//! - Key exchange: `X25519MLKEM768` (the hybrid TLS deployments use, its
//!   ML-KEM half Basis's and its X25519 half ring's) and `MLKEM768`, ahead
//!   of the classical groups.
//! - Signatures: ML-DSA-44, -65 and -87, in certificates (verified with
//!   rustls-webpki) and in TLS 1.3's CertificateVerify, both ways: a server
//!   or client can use an ML-DSA key (PKCS#8, as OpenSSL writes it) and
//!   verify a peer's.
//!
//! Everything else, the AEADs, hashes, X25519 and classical certificates,
//! is ring's provider, which this one extends.
//!
//! ```no_run
//! let config = rustls::ClientConfig::builder_with_provider(basis_rustls::provider().into())
//!     .with_protocol_versions(&[&rustls::version::TLS13])
//!     .unwrap();
//! ```

use std::fmt;
use std::sync::{Arc, OnceLock};

use basis::{DsaParameterSet, MlDsa, MlKem, ParameterSet};
use rustls::crypto::{
    ring, ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, KeyProvider, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion, SignatureAlgorithm, SignatureScheme};
use zeroize::Zeroizing;

/// ring's provider with Basis's key exchange first and ML-DSA added.
pub fn provider() -> CryptoProvider {
    let base = ring::default_provider();
    let mut kx_groups: Vec<&'static dyn SupportedKxGroup> = vec![X25519_MLKEM768, MLKEM768];
    kx_groups.extend(base.kx_groups.iter().copied());
    CryptoProvider {
        kx_groups,
        signature_verification_algorithms: *signature_algorithms(),
        key_provider: &KEYS,
        ..base
    }
}

// ----------------------------------------------------------- key exchange

/// ML-KEM-768 alone (`MLKEM768`, 0x0201).
pub static MLKEM768: &dyn SupportedKxGroup = &MlKemGroup;

/// X25519 and ML-KEM-768 (`X25519MLKEM768`, 0x11ec): the key share and the
/// secret are ML-KEM's followed by X25519's.
pub static X25519_MLKEM768: &dyn SupportedKxGroup = &HybridGroup;

const SET: ParameterSet = ParameterSet::MlKem768;
const X25519_LEN: usize = 32;

fn kem() -> Result<&'static MlKem, Error> {
    static KEM: OnceLock<Option<MlKem>> = OnceLock::new();
    KEM.get_or_init(|| MlKem::new(SET).ok())
        .as_ref()
        .ok_or_else(|| Error::General("ML-KEM kernels unavailable".into()))
}

fn invalid() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// The client's half: the decapsulation key kept, the encapsulation key sent.
struct KemShare {
    dk: Zeroizing<Vec<u8>>,
    ek: Vec<u8>,
}

impl KemShare {
    fn new() -> Result<KemShare, Error> {
        let (ek, dk) = kem()?.keygen().map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(KemShare { dk, ek })
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        if ct.len() != SET.ciphertext_len() {
            return Err(invalid());
        }
        kem()?.decaps(&self.dk, ct).map_err(|_| invalid())
    }
}

/// The server's half: encapsulation to the client's key, which FIPS 203's
/// input check rejects if malformed.
fn encapsulate(ek: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    if ek.len() != SET.encapsulation_key_len() {
        return Err(invalid());
    }
    kem()?.encaps(ek).map_err(|_| invalid())
}

#[derive(Debug)]
struct MlKemGroup;

impl SupportedKxGroup for MlKemGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(MlKemExchange(KemShare::new()?)))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (secret, ct) = encapsulate(peer_pub_key)?;
        Ok(CompletedKeyExchange { group: self.name(), pub_key: ct, secret: SharedSecret::from(&secret[..]) })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct MlKemExchange(KemShare);

impl ActiveKeyExchange for MlKemExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&self.0.decapsulate(peer_pub_key)?[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.0.ek
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

#[derive(Debug)]
struct HybridGroup;

impl SupportedKxGroup for HybridGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let kem = KemShare::new()?;
        let x = ring::kx_group::X25519.start()?;
        let mut share = kem.ek.clone();
        share.extend_from_slice(x.pub_key());
        Ok(Box::new(HybridExchange { kem, x, share }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let ek_len = SET.encapsulation_key_len();
        if peer_pub_key.len() != ek_len + X25519_LEN {
            return Err(invalid());
        }
        let (ek, peer_x) = peer_pub_key.split_at(ek_len);
        let (kem_secret, ct) = encapsulate(ek)?;
        let x = ring::kx_group::X25519.start()?;
        let mut share = ct;
        share.extend_from_slice(x.pub_key());
        let x_secret = x.complete(peer_x)?;
        let mut secret = Zeroizing::new(kem_secret.to_vec());
        secret.extend_from_slice(x_secret.secret_bytes());
        Ok(CompletedKeyExchange { group: self.name(), pub_key: share, secret: SharedSecret::from(&secret[..]) })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct HybridExchange {
    kem: KemShare,
    x: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for HybridExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ct_len = SET.ciphertext_len();
        if peer_pub_key.len() != ct_len + X25519_LEN {
            return Err(invalid());
        }
        let (ct, peer_x) = peer_pub_key.split_at(ct_len);
        let kem_secret = self.kem.decapsulate(ct)?;
        let x_secret = self.x.complete(peer_x)?;
        let mut secret = Zeroizing::new(kem_secret.to_vec());
        secret.extend_from_slice(x_secret.secret_bytes());
        Ok(SharedSecret::from(&secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

// ------------------------------------------------------------- signatures

fn dsa(set: DsaParameterSet) -> Option<&'static MlDsa> {
    static DSA: OnceLock<[Option<MlDsa>; 3]> = OnceLock::new();
    let all = DSA.get_or_init(|| {
        [MlDsa::new(DsaParameterSet::MlDsa44).ok(), MlDsa::new(DsaParameterSet::MlDsa65).ok(), MlDsa::new(DsaParameterSet::MlDsa87).ok()]
    });
    all[set as usize].as_ref()
}

fn scheme(set: DsaParameterSet) -> SignatureScheme {
    match set {
        DsaParameterSet::MlDsa44 => SignatureScheme::ML_DSA_44,
        DsaParameterSet::MlDsa65 => SignatureScheme::ML_DSA_65,
        DsaParameterSet::MlDsa87 => SignatureScheme::ML_DSA_87,
    }
}

/// ML-DSA verification, pure, with the empty context TLS uses: for a
/// certificate's signature and for CertificateVerify.
struct MlDsaVerify(DsaParameterSet);

impl fmt::Debug for MlDsaVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (Basis)", self.0.name())
    }
}

impl SignatureVerificationAlgorithm for MlDsaVerify {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        if public_key.len() != self.0.public_key_len() || signature.len() != self.0.signature_len() {
            return Err(InvalidSignature);
        }
        match dsa(self.0) {
            Some(d) if d.verify(public_key, message, signature, b"") => Ok(()),
            _ => Err(InvalidSignature),
        }
    }

    // ML-DSA's identifier is the same for the key and the signature.
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self.0 {
            DsaParameterSet::MlDsa44 => alg_id::ML_DSA_44,
            DsaParameterSet::MlDsa65 => alg_id::ML_DSA_65,
            DsaParameterSet::MlDsa87 => alg_id::ML_DSA_87,
        }
    }
}

static VERIFY_44: MlDsaVerify = MlDsaVerify(DsaParameterSet::MlDsa44);
static VERIFY_65: MlDsaVerify = MlDsaVerify(DsaParameterSet::MlDsa65);
static VERIFY_87: MlDsaVerify = MlDsaVerify(DsaParameterSet::MlDsa87);
static BY_44: [&dyn SignatureVerificationAlgorithm; 1] = [&VERIFY_44];
static BY_65: [&dyn SignatureVerificationAlgorithm; 1] = [&VERIFY_65];
static BY_87: [&dyn SignatureVerificationAlgorithm; 1] = [&VERIFY_87];

/// ring's algorithms and ML-DSA's, made once.
fn signature_algorithms() -> &'static WebPkiSupportedAlgorithms {
    static ALGS: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    ALGS.get_or_init(|| {
        let base = ring::default_provider().signature_verification_algorithms;
        let ours: [&'static dyn SignatureVerificationAlgorithm; 3] = [&VERIFY_44, &VERIFY_65, &VERIFY_87];
        let mut all = base.all.to_vec();
        all.extend(ours);
        let mut mapping = base.mapping.to_vec();
        mapping.push((SignatureScheme::ML_DSA_44, &BY_44[..]));
        mapping.push((SignatureScheme::ML_DSA_65, &BY_65[..]));
        mapping.push((SignatureScheme::ML_DSA_87, &BY_87[..]));
        WebPkiSupportedAlgorithms { all: Vec::leak(all), mapping: Vec::leak(mapping) }
    })
}

/// ML-DSA private keys, then whatever ring's provider loads.
#[derive(Debug)]
struct Keys;

static KEYS: Keys = Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        if let PrivateKeyDer::Pkcs8(p) = &key_der {
            if let Some(key) = pkcs8::ml_dsa(p.secret_pkcs8_der())? {
                return Ok(Arc::new(key));
            }
        }
        ring::default_provider().key_provider.load_private_key(key_der)
    }
}

/// An ML-DSA private key: its expanded form, as Sign takes it.
pub struct MlDsaKey {
    set: DsaParameterSet,
    sk: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaKey({})", self.set.name())
    }
}

impl SigningKey for MlDsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let wanted = scheme(self.set);
        offered.contains(&wanted).then(|| {
            Box::new(MlDsaSigner { set: self.set, sk: self.sk.clone() }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // TLS 1.2's enumeration has no ML-DSA; TLS 1.3 goes by the scheme.
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsaSigner {
    set: DsaParameterSet,
    sk: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaSigner({})", self.set.name())
    }
}

impl Signer for MlDsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let d = dsa(self.set).ok_or_else(|| Error::General("ML-DSA kernels unavailable".into()))?;
        d.sign(&self.sk, message, b"").map_err(|_| Error::General("ML-DSA signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        scheme(self.set)
    }
}

/// The PKCS#8 encoding of ML-DSA private keys (RFC 9881): the algorithm by
/// its identifier, the key as its seed, its expanded form, or both.
mod pkcs8 {
    use super::*;

    /// One DER element: (tag, contents, rest).
    fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, b) = b.split_first()?;
        let (&first, b) = b.split_first()?;
        let (len, b) = if first < 0x80 {
            (first as usize, b)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 3 || b.len() < n {
                return None;
            }
            (b[..n].iter().fold(0usize, |a, &x| a << 8 | x as usize), &b[n..])
        };
        (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
    }

    /// The key, if the PKCS#8 is ML-DSA's; Ok(None) if it is another's.
    pub fn ml_dsa(der: &[u8]) -> Result<Option<MlDsaKey>, Error> {
        let bad = || Error::General("malformed ML-DSA private key".into());
        let Some((0x30, info, _)) = element(der) else { return Ok(None) };
        let Some((0x02, _version, rest)) = element(info) else { return Ok(None) };
        let Some((0x30, alg, rest)) = element(rest) else { return Ok(None) };
        let set = if alg == alg_id::ML_DSA_44.as_ref() {
            DsaParameterSet::MlDsa44
        } else if alg == alg_id::ML_DSA_65.as_ref() {
            DsaParameterSet::MlDsa65
        } else if alg == alg_id::ML_DSA_87.as_ref() {
            DsaParameterSet::MlDsa87
        } else {
            return Ok(None);
        };
        let (0x04, key, _) = element(rest).ok_or_else(bad)? else { return Err(bad()) };
        let d = dsa(set).ok_or_else(|| Error::General("ML-DSA kernels unavailable".into()))?;
        let from_seed = |seed: &[u8]| -> Result<Zeroizing<Vec<u8>>, Error> {
            let seed: &[u8; 32] = seed.try_into().map_err(|_| bad())?;
            Ok(d.keygen_internal(seed).1)
        };
        let sk = match element(key).ok_or_else(bad)? {
            // seed [0] IMPLICIT OCTET STRING
            (0x80, seed, _) => from_seed(seed)?,
            // expandedKey OCTET STRING
            (0x04, expanded, _) if expanded.len() == set.secret_key_len() => Zeroizing::new(expanded.to_vec()),
            // both SEQUENCE { seed, expandedKey }: the seed, which the
            // expanded key must match
            (0x30, both, _) => {
                let (0x04, seed, rest) = element(both).ok_or_else(bad)? else { return Err(bad()) };
                let (0x04, expanded, _) = element(rest).ok_or_else(bad)? else { return Err(bad()) };
                let sk = from_seed(seed)?;
                if sk[..] != *expanded {
                    return Err(bad());
                }
                sk
            }
            _ => return Err(bad()),
        };
        Ok(Some(MlDsaKey { set, sk }))
    }
}
