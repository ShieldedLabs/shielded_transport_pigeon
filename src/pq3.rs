//! `pqIK3`: the post-quantum STP handshake (docs/PQ_HANDSHAKE.md §1–§3).
//!
//! `STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3`: Noise IK's X25519
//! tokens plus ML-KEM-768 and HQC-128 encapsulations to both the initiator's
//! ephemeral and both sides' static keys, on a Noise symmetric state that
//! uses BLAKE3 as HASH (HASHLEN 32, BLOCKLEN 64, HMAC per RFC 2104, HKDF as
//! Noise §4.3).
//!
//! ```text
//! pre-message:  <- MixHash(id_R)
//! -> e(x25519, mlkem_ek, hqc_pk), es, skem_L, skem_H, s(blob_I), ss, payload(offer)
//! <- e(x25519), ee, se, ekem_L, ekem_H, skem_L, skem_H, payload(choice)
//! ```
//!
//! This module is only the cryptography: fixed-size message bodies in, fixed-
//! size message bodies out. Selectors, `hs_id`, padding to 13020 / 11284 B and
//! fragmentation belong to the framing layer.
//!
//! Transport keys come out as the state Split() leaves, as a
//! [`noise::StatelessTransportState`]: the caller applies the one REKEY per
//! direction, exactly as for Noise IK (`ConnectionCipherTriplet::new_from_old_init_only`).
//!
//! Randomness is drawn from a caller-supplied [`RngCore`], in a documented
//! order, so handshakes are reproducible from a fixed byte stream:
//! - initiator: e.x25519 secret (32), e.mlkem seed `d‖z` (64), e.hqc seed (32),
//!   skem_L message `m` (32), skem_H `m` (16) then salt (16);
//! - responder: re secret (32), ekem_L `m` (32), ekem_H `m` (16) and salt (16),
//!   skem_L `m` (32), skem_H `m` (16) and salt (16).
//!
//! Secrets (static and ephemeral keys, DH and KEM outputs, the chaining key,
//! cipher keys and HKDF/HMAC intermediates) live in `Zeroizing` storage and are
//! erased on drop; the long-lived ones are on the heap so moves do not copy
//! them. As in `noise`, the hash and KEM crates' internal temporaries and
//! curve25519-dalek's by-value scalars are outside that guarantee.

use crate::crypto::noise;
use crate::random::RngCore;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use curve25519_dalek::montgomery::MontgomeryPoint;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// The selector that starts the PQ block (§3.3); on the wire little-endian.
pub const MAGIC1: u64 = 0x50c1_9a1d_bb89;
/// `MAGIC1` as its six wire bytes: the Noise prologue and the identity domain.
pub const MAGIC1_BYTES: [u8; 6] = [0x89, 0xbb, 0x1d, 0x9a, 0xc1, 0x50];
/// Noise protocol name. Longer than HASHLEN, so `h` starts as its BLAKE3 hash.
pub const PROTOCOL_NAME: &str = "STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3";
/// BLAKE3 `derive_key` context for identity hashes (§2).
pub const IDENTITY_CONTEXT: &str = "STP PQ3 identity v1";

pub const X25519_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const MLKEM_SEED_LEN: usize = 64;
pub const HQC_PK_LEN: usize = 2241;
pub const HQC_CT_LEN: usize = 4433;
pub const HQC_SEED_LEN: usize = 32;
/// Every KEM and DH shared secret.
pub const SHARED_LEN: usize = 32;
/// `x25519_pk ‖ mlkem_ek ‖ hqc_pk`.
pub const BLOB_LEN: usize = X25519_LEN + MLKEM_EK_LEN + HQC_PK_LEN;
pub const ID_LEN: usize = 32;
/// Identity secret seed: x25519 secret (32) ‖ ML-KEM `d‖z` (64) ‖ HQC seed (32).
pub const IDENTITY_SEED_LEN: usize = X25519_LEN + MLKEM_SEED_LEN + HQC_SEED_LEN;
/// Handshake payloads (§3.3): the offer in message 1, the choice in message 2.
/// Offer: count byte + 64 LE u64 application-ID slots.
pub const OFFER_LEN: usize = 513;
pub const CHOICE_LEN: usize = 8;
pub const HASHLEN: usize = 32;
const BLOCKLEN: usize = 64;
const KEYLEN: usize = 32;
const TAGLEN: usize = 16;

/// ClientHello body offsets (§3.3).
pub mod msg1 {
    use super::*;
    pub const E_X25519: usize = 0;
    pub const E_MLKEM: usize = E_X25519 + X25519_LEN;
    pub const E_HQC: usize = E_MLKEM + MLKEM_EK_LEN;
    pub const SKEM_L: usize = E_HQC + HQC_PK_LEN;
    pub const SKEM_H: usize = SKEM_L + MLKEM_CT_LEN;
    pub const BLOB: usize = SKEM_H + HQC_CT_LEN;
    pub const OFFER: usize = BLOB + BLOB_LEN + TAGLEN;
    pub const LEN: usize = OFFER + OFFER_LEN + TAGLEN;
}

/// ServerHello body offsets (§3.3).
pub mod msg2 {
    use super::*;
    pub const E_X25519: usize = 0;
    pub const EKEM_L: usize = E_X25519 + X25519_LEN;
    pub const EKEM_H: usize = EKEM_L + MLKEM_CT_LEN;
    pub const SKEM_L: usize = EKEM_H + HQC_CT_LEN;
    pub const SKEM_H: usize = SKEM_L + MLKEM_CT_LEN;
    pub const CHOICE: usize = SKEM_H + HQC_CT_LEN;
    pub const LEN: usize = CHOICE + CHOICE_LEN + TAGLEN;
}

pub const MSG1_LEN: usize = msg1::LEN;
pub const MSG2_LEN: usize = msg2::LEN;
const _: () = assert!(BLOB_LEN == 3457 && MSG1_LEN == 12980 && MSG2_LEN == 11098);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A message or blob has the wrong size.
    Input,
    /// A public key fails validation (ML-KEM `ek` modulus check, FIPS 203 §7.2).
    MalformedKey,
    /// Authentication failed: a tampered message or the wrong keys.
    Decrypt,
    /// A blob does not hash to the expected identity.
    IdentityMismatch,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Input => "pq3: wrong message or key size",
            Error::MalformedKey => "pq3: malformed public key",
            Error::Decrypt => "pq3: decrypt error",
            Error::IdentityMismatch => "pq3: key blob does not match identity",
        })
    }
}

impl core::error::Error for Error {}

/// Secret bytes on the heap, erased on drop.
struct Secret<const N: usize>(Box<Zeroizing<[u8; N]>>);

impl<const N: usize> Secret<N> {
    fn zeroed() -> Self {
        Self(Box::new(Zeroizing::new([0; N])))
    }
    fn from_slice(bytes: &[u8]) -> Self {
        let mut s = Self::zeroed();
        s.0.copy_from_slice(bytes);
        s
    }
    fn random(rng: &mut dyn RngCore) -> Self {
        let mut s = Self::zeroed();
        rng.fill_bytes(&mut s.0[..]);
        s
    }
}

impl<const N: usize> Clone for Secret<N> {
    fn clone(&self) -> Self {
        Self::from_slice(&self.0[..])
    }
}

impl<const N: usize> core::ops::Deref for Secret<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> core::ops::DerefMut for Secret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

/// `id = BLAKE3.derive_key("STP PQ3 identity v1", magic1[6] ‖ blob)` (§2).
pub fn identity_id(blob: &[u8; BLOB_LEN]) -> [u8; ID_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(IDENTITY_CONTEXT);
    hasher.update(&MAGIC1_BYTES);
    hasher.update(blob);
    *hasher.finalize().as_bytes()
}

// ---------------------------------------------------------------------------
// KEMs. Each crate sits behind `Kem`, so it can be swapped without touching
// the handshake. Randomness is always drawn here from the caller's RNG and
// handed to the crate's deterministic entry points.
// ---------------------------------------------------------------------------

trait Kem {
    const EK_LEN: usize;
    const CT_LEN: usize;
    const SEED_LEN: usize;
    /// Bytes of randomness one encapsulation draws.
    const ENCAPS_RANDOM_LEN: usize;
    type DecapsKey;
    type EncapsKey;

    /// Deterministic key generation from `SEED_LEN` bytes.
    fn keygen(seed: &[u8]) -> Box<Self::DecapsKey>;
    fn encaps_key(dk: &Self::DecapsKey) -> &Self::EncapsKey;
    /// Writes the encoded public key (`EK_LEN` bytes) to `out`.
    fn write_ek(ek: &Self::EncapsKey, out: &mut [u8]);
    /// Parses and validates an encoded public key.
    fn parse_ek(bytes: &[u8]) -> Result<Self::EncapsKey, Error>;
    /// Writes the ciphertext (`CT_LEN` bytes) to `ct` and the secret to `ss`.
    fn encaps(
        ek: &Self::EncapsKey,
        rng: &mut dyn RngCore,
        ct: &mut [u8],
        ss: &mut [u8; SHARED_LEN],
    );
    /// Implicit rejection: a wrong ciphertext gives a wrong secret, not an error.
    fn decaps(dk: &Self::DecapsKey, ct: &[u8], ss: &mut [u8; SHARED_LEN]) -> Result<(), Error>;
}

/// ML-KEM-768, RustCrypto `ml-kem`.
struct MlKem768;

impl Kem for MlKem768 {
    const EK_LEN: usize = MLKEM_EK_LEN;
    const CT_LEN: usize = MLKEM_CT_LEN;
    const SEED_LEN: usize = MLKEM_SEED_LEN;
    const ENCAPS_RANDOM_LEN: usize = 32;
    type DecapsKey = ml_kem::DecapsulationKey<ml_kem::MlKem768>;
    type EncapsKey = ml_kem::EncapsulationKey<ml_kem::MlKem768>;

    fn keygen(seed: &[u8]) -> Box<Self::DecapsKey> {
        let mut s = ml_kem::Seed::default();
        s.copy_from_slice(seed);
        let dk = Box::new(Self::DecapsKey::from_seed(s));
        s.as_mut_slice().zeroize();
        dk
    }

    fn encaps_key(dk: &Self::DecapsKey) -> &Self::EncapsKey {
        dk.encapsulation_key()
    }

    fn write_ek(ek: &Self::EncapsKey, out: &mut [u8]) {
        use ml_kem::KeyExport;
        out.copy_from_slice(&ek.to_bytes());
    }

    fn parse_ek(bytes: &[u8]) -> Result<Self::EncapsKey, Error> {
        let key = ml_kem::Key::<Self::EncapsKey>::try_from(bytes).map_err(|_| Error::Input)?;
        Self::EncapsKey::new(&key).map_err(|_| Error::MalformedKey)
    }

    fn encaps(
        ek: &Self::EncapsKey,
        rng: &mut dyn RngCore,
        ct: &mut [u8],
        ss: &mut [u8; SHARED_LEN],
    ) {
        let mut m = ml_kem::B32::default();
        rng.fill_bytes(&mut m);
        let (c, mut k) = ek.encapsulate_deterministic(&m);
        m.as_mut_slice().zeroize();
        ct.copy_from_slice(&c);
        ss.copy_from_slice(&k);
        k.as_mut_slice().zeroize();
    }

    fn decaps(dk: &Self::DecapsKey, ct: &[u8], ss: &mut [u8; SHARED_LEN]) -> Result<(), Error> {
        use ml_kem::Decapsulate;
        let c = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(ct).map_err(|_| Error::Input)?;
        let mut k = dk.decapsulate(&c);
        ss.copy_from_slice(&k);
        k.as_mut_slice().zeroize();
        Ok(())
    }
}

/// HQC-128, `hqc-kem`.
struct Hqc128;

impl Kem for Hqc128 {
    const EK_LEN: usize = HQC_PK_LEN;
    const CT_LEN: usize = HQC_CT_LEN;
    const SEED_LEN: usize = HQC_SEED_LEN;
    const ENCAPS_RANDOM_LEN: usize = 32;
    type DecapsKey = hqc_kem::hqc128::DecapsulationKey;
    type EncapsKey = hqc_kem::hqc128::EncapsulationKey;

    fn keygen(seed: &[u8]) -> Box<Self::DecapsKey> {
        let mut s = Zeroizing::new([0u8; HQC_SEED_LEN]);
        s.copy_from_slice(seed);
        let (_, dk) = hqc_kem::hqc128::generate_key_deterministic(&s);
        Box::new(dk)
    }

    fn encaps_key(dk: &Self::DecapsKey) -> &Self::EncapsKey {
        dk.encapsulation_key()
    }

    fn write_ek(ek: &Self::EncapsKey, out: &mut [u8]) {
        out.copy_from_slice(ek.as_ref());
    }

    /// HQC public keys have no structure to validate beyond their size.
    fn parse_ek(bytes: &[u8]) -> Result<Self::EncapsKey, Error> {
        Self::EncapsKey::try_from(bytes).map_err(|_| Error::Input)
    }

    fn encaps(
        ek: &Self::EncapsKey,
        rng: &mut dyn RngCore,
        ct: &mut [u8],
        ss: &mut [u8; SHARED_LEN],
    ) {
        let mut m = Zeroizing::new([0u8; hqc_kem::hqc128::MESSAGE_SIZE]);
        let mut salt = Zeroizing::new([0u8; hqc_kem::hqc128::SALT_SIZE]);
        rng.fill_bytes(&mut m[..]);
        rng.fill_bytes(&mut salt[..]);
        let (c, k) = ek
            .encapsulate_deterministic(&m[..], &salt)
            .expect("HQC-128 message size is fixed");
        ct.copy_from_slice(c.as_ref());
        ss.copy_from_slice(k.as_ref());
        // `k` erases itself on drop.
    }

    fn decaps(dk: &Self::DecapsKey, ct: &[u8], ss: &mut [u8; SHARED_LEN]) -> Result<(), Error> {
        let c = hqc_kem::hqc128::Ciphertext::try_from(ct).map_err(|_| Error::Input)?;
        let k = dk.decapsulate(&c);
        ss.copy_from_slice(k.as_ref());
        Ok(())
    }
}

const _: () = assert!(
    MlKem768::EK_LEN == MLKEM_EK_LEN
        && Hqc128::EK_LEN == HQC_PK_LEN
        && hqc_kem::hqc128::PUBLIC_KEY_SIZE == HQC_PK_LEN
        && hqc_kem::hqc128::CIPHERTEXT_SIZE == HQC_CT_LEN
        && hqc_kem::hqc128::SHARED_SECRET_SIZE == SHARED_LEN
        && hqc_kem::hqc128::MESSAGE_SIZE + hqc_kem::hqc128::SALT_SIZE == Hqc128::ENCAPS_RANDOM_LEN
);

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

struct X25519 {
    private: Secret<X25519_LEN>,
    public: [u8; X25519_LEN],
}

impl X25519 {
    fn from_secret(private: Secret<X25519_LEN>) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(*private).to_bytes();
        Self { private, public }
    }

    /// DH(self, public). Like `noise`, a low-order `public` (all-zero output)
    /// is not rejected: the KEM secrets still enter `ck`.
    fn dh(&self, public: &[u8; X25519_LEN]) -> Zeroizing<[u8; SHARED_LEN]> {
        Zeroizing::new(
            MontgomeryPoint(*public)
                .mul_clamped(*self.private)
                .to_bytes(),
        )
    }
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// Parsed public keys of a peer, validated, with their blob and `id` (§2, §4.1).
pub struct PeerPublicKeys {
    x25519: [u8; X25519_LEN],
    mlkem: Box<<MlKem768 as Kem>::EncapsKey>,
    hqc: Box<<Hqc128 as Kem>::EncapsKey>,
    blob: Box<[u8; BLOB_LEN]>,
    id: [u8; ID_LEN],
}

impl PeerPublicKeys {
    /// Parses and validates a 3457-byte blob.
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        let blob: &[u8; BLOB_LEN] = blob.try_into().map_err(|_| Error::Input)?;
        let mut x25519 = [0; X25519_LEN];
        x25519.copy_from_slice(&blob[..X25519_LEN]);
        let mlkem = Box::new(MlKem768::parse_ek(&blob[X25519_LEN..][..MLKEM_EK_LEN])?);
        let hqc = Box::new(Hqc128::parse_ek(&blob[X25519_LEN + MLKEM_EK_LEN..])?);
        Ok(Self {
            x25519,
            mlkem,
            hqc,
            blob: Box::new(*blob),
            id: identity_id(blob),
        })
    }

    /// As [`from_blob`](Self::from_blob), and the blob must hash to `id`
    /// (KeyFetch, §4).
    pub fn from_blob_with_id(blob: &[u8], id: &[u8; ID_LEN]) -> Result<Self, Error> {
        let blob_array: &[u8; BLOB_LEN] = blob.try_into().map_err(|_| Error::Input)?;
        if identity_id(blob_array) != *id {
            return Err(Error::IdentityMismatch);
        }
        Self::from_blob(blob)
    }

    pub fn blob(&self) -> &[u8; BLOB_LEN] {
        &self.blob
    }

    pub fn id(&self) -> &[u8; ID_LEN] {
        &self.id
    }
}

impl core::fmt::Debug for PeerPublicKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerPublicKeys")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A static identity: the three secret keys and their public blob.
pub struct IdentityKeyPair {
    seed: Secret<IDENTITY_SEED_LEN>,
    x25519: X25519,
    mlkem: Box<<MlKem768 as Kem>::DecapsKey>,
    hqc: Box<<Hqc128 as Kem>::DecapsKey>,
    public: PeerPublicKeys,
}

impl IdentityKeyPair {
    /// Derives the identity from x25519 secret (32) ‖ ML-KEM `d‖z` (64) ‖ HQC
    /// seed (32).
    pub fn from_seed(seed: &[u8; IDENTITY_SEED_LEN]) -> Self {
        let seed = Secret::<IDENTITY_SEED_LEN>::from_slice(seed);
        let x25519 = X25519::from_secret(Secret::from_slice(&seed[..X25519_LEN]));
        let mlkem = MlKem768::keygen(&seed[X25519_LEN..][..MLKEM_SEED_LEN]);
        let hqc = Hqc128::keygen(&seed[X25519_LEN + MLKEM_SEED_LEN..]);
        let mut blob = Box::new([0; BLOB_LEN]);
        blob[..X25519_LEN].copy_from_slice(&x25519.public);
        MlKem768::write_ek(
            MlKem768::encaps_key(&mlkem),
            &mut blob[X25519_LEN..][..MLKEM_EK_LEN],
        );
        Hqc128::write_ek(
            Hqc128::encaps_key(&hqc),
            &mut blob[X25519_LEN + MLKEM_EK_LEN..],
        );
        let public = PeerPublicKeys {
            x25519: x25519.public,
            mlkem: Box::new(MlKem768::encaps_key(&mlkem).clone()),
            hqc: Box::new(Hqc128::encaps_key(&hqc).clone()),
            id: identity_id(&blob),
            blob,
        };
        Self {
            seed,
            x25519,
            mlkem,
            hqc,
            public,
        }
    }

    /// A fresh identity from `rng` (use `crate::random::rng()` for OS entropy).
    pub fn generate(rng: &mut (impl RngCore + ?Sized)) -> Self {
        let mut seed = Zeroizing::new([0; IDENTITY_SEED_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// The secret seed, for storage. This is key material.
    pub fn to_seed(&self) -> Zeroizing<[u8; IDENTITY_SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }

    /// `x25519_pk ‖ mlkem_ek ‖ hqc_pk` (3457 B).
    pub fn public_key_blob(&self) -> &[u8; BLOB_LEN] {
        &self.public.blob
    }

    pub fn id(&self) -> &[u8; ID_LEN] {
        &self.public.id
    }

    pub fn public_keys(&self) -> &PeerPublicKeys {
        &self.public
    }
}

impl core::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("id", &self.public.id)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Noise symmetric state over BLAKE3
// ---------------------------------------------------------------------------

/// HMAC-BLAKE3(key, data) (RFC 2104 with B = BLOCKLEN = 64, L = HASHLEN = 32).
fn hmac(key: &[u8; HASHLEN], data: &[&[u8]], out: &mut [u8; HASHLEN]) {
    let mut ipad = Zeroizing::new([0x36u8; BLOCKLEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCKLEN]);
    for i in 0..HASHLEN {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Zeroizing::new([0u8; HASHLEN]);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&ipad[..]);
    for part in data {
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    reader.fill(&mut inner[..]);
    reader.zeroize();
    // Zeroize wipes the hasher's key words too, so it cannot be reused.
    hasher.zeroize();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&opad[..]);
    hasher.update(&inner[..]);
    let mut reader = hasher.finalize_xof();
    reader.fill(out);
    reader.zeroize();
    hasher.zeroize();
}

/// HKDF(chaining_key, input_key_material, 2) (Noise §4.3).
fn hkdf(
    chaining_key: &[u8; HASHLEN],
    input_key_material: &[u8],
    out1: &mut [u8; HASHLEN],
    out2: &mut [u8; HASHLEN],
) {
    let mut temp_key = Zeroizing::new([0u8; HASHLEN]);
    hmac(chaining_key, &[input_key_material], &mut temp_key);
    hmac(&temp_key, &[&[1]], out1);
    hmac(&temp_key, &[&out1[..], &[2]], out2);
}

fn nonce(n: u64) -> chacha20poly1305::Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&n.to_le_bytes());
    bytes.into()
}

/// SymmetricState (Noise §5.2). Every encryption in pqIK3 follows a MixKey, so
/// `k` is always set when used.
#[derive(Clone)]
struct SymmetricState {
    h: [u8; HASHLEN],
    ck: Secret<HASHLEN>,
    k: Secret<KEYLEN>,
    n: u64,
}

impl SymmetricState {
    /// InitializeSymmetric(PROTOCOL_NAME), MixHash(prologue), then the
    /// pre-message MixHash(id_R).
    fn new(responder_id: &[u8; ID_LEN]) -> Self {
        const _: () = assert!(PROTOCOL_NAME.len() > HASHLEN);
        let h = *blake3::hash(PROTOCOL_NAME.as_bytes()).as_bytes();
        let mut state = Self {
            h,
            ck: Secret::from_slice(&h),
            k: Secret::zeroed(),
            n: 0,
        };
        state.mix_hash(&MAGIC1_BYTES);
        state.mix_hash(responder_id);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.h);
        hasher.update(data);
        self.h = *hasher.finalize().as_bytes();
    }

    fn mix_key(&mut self, input_key_material: &[u8; SHARED_LEN]) {
        let mut ck = Zeroizing::new([0u8; HASHLEN]);
        let mut temp_k = Zeroizing::new([0u8; HASHLEN]);
        hkdf(&self.ck, input_key_material, &mut ck, &mut temp_k);
        self.ck.copy_from_slice(&ck[..]);
        self.k.copy_from_slice(&temp_k[..KEYLEN]);
        self.n = 0;
    }

    /// The KEM token: MixHash(c); MixKey(k).
    fn mix_kem(&mut self, ciphertext: &[u8], secret: &[u8; SHARED_LEN]) {
        self.mix_hash(ciphertext);
        self.mix_key(secret);
    }

    /// EncryptAndHash(plaintext) into `out` (plaintext.len() + 16 bytes).
    fn encrypt_and_hash(&mut self, plaintext: &[u8], out: &mut [u8]) {
        let len = plaintext.len();
        debug_assert_eq!(out.len(), len + TAGLEN);
        out[..len].copy_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new((&*self.k).into())
            .encrypt_in_place_detached(&nonce(self.n), &self.h, &mut out[..len])
            .expect("handshake payloads are far below the AEAD limit");
        out[len..].copy_from_slice(&tag);
        self.n += 1;
        self.mix_hash(out);
    }

    /// DecryptAndHash(ciphertext) into `out` (ciphertext.len() - 16 bytes).
    /// On failure `out` is zeroed.
    fn decrypt_and_hash(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let len = ciphertext.len() - TAGLEN;
        debug_assert_eq!(out.len(), len);
        out.copy_from_slice(&ciphertext[..len]);
        if ChaCha20Poly1305::new((&*self.k).into())
            .decrypt_in_place_detached(&nonce(self.n), &self.h, out, ciphertext[len..].into())
            .is_err()
        {
            out.zeroize();
            return Err(Error::Decrypt);
        }
        self.n += 1;
        self.mix_hash(ciphertext);
        Ok(())
    }

    /// Split() (Noise §5.2), as the transport state for one side. The caller
    /// applies the one REKEY per direction, as for Noise IK.
    fn split(&self, initiator: bool) -> noise::StatelessTransportState {
        let mut k1 = Zeroizing::new([0u8; HASHLEN]);
        let mut k2 = Zeroizing::new([0u8; HASHLEN]);
        hkdf(&self.ck, &[], &mut k1, &mut k2);
        let mut i2r = Zeroizing::new([0u8; KEYLEN]);
        let mut r2i = Zeroizing::new([0u8; KEYLEN]);
        i2r.copy_from_slice(&k1[..KEYLEN]);
        r2i.copy_from_slice(&k2[..KEYLEN]);
        noise::StatelessTransportState::from_split_keys(&i2r, &r2i, initiator)
    }
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

/// A finished handshake: the transport state Split() leaves (before the one
/// REKEY per direction the caller applies) and the handshake hash `h`.
pub struct Established {
    pub transport: noise::StatelessTransportState,
    pub handshake_hash: [u8; HASHLEN],
}

impl core::fmt::Debug for Established {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Established").finish_non_exhaustive()
    }
}

/// The initiator after writing message 1, waiting for message 2.
pub struct Initiator {
    symmetric: SymmetricState,
    local: Arc<IdentityKeyPair>,
    remote: Arc<PeerPublicKeys>,
    e: X25519,
    e_mlkem: Box<<MlKem768 as Kem>::DecapsKey>,
    e_hqc: Box<<Hqc128 as Kem>::DecapsKey>,
}

impl core::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Initiator")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

impl Initiator {
    /// Writes message 1 (ClientHello body, 12980 B) to `out` with fresh
    /// ephemeral keys from `rng`, and returns the state that reads message 2.
    pub fn write_message_1(
        local: Arc<IdentityKeyPair>,
        remote: Arc<PeerPublicKeys>,
        offer: &[u8; OFFER_LEN],
        rng: &mut (impl RngCore + ?Sized),
        out: &mut [u8; MSG1_LEN],
    ) -> Self {
        let rng: &mut dyn RngCore = &mut RngRef(rng);
        let mut ss = SymmetricState::new(&remote.id);
        let mut secret = Zeroizing::new([0u8; SHARED_LEN]);

        // e
        let e = X25519::from_secret(Secret::random(rng));
        let e_mlkem = {
            let seed = Secret::<MLKEM_SEED_LEN>::random(rng);
            MlKem768::keygen(&seed[..])
        };
        let e_hqc = {
            let seed = Secret::<HQC_SEED_LEN>::random(rng);
            Hqc128::keygen(&seed[..])
        };
        out[msg1::E_X25519..msg1::E_MLKEM].copy_from_slice(&e.public);
        MlKem768::write_ek(
            MlKem768::encaps_key(&e_mlkem),
            &mut out[msg1::E_MLKEM..msg1::E_HQC],
        );
        Hqc128::write_ek(
            Hqc128::encaps_key(&e_hqc),
            &mut out[msg1::E_HQC..msg1::SKEM_L],
        );
        ss.mix_hash(&out[msg1::E_X25519..msg1::E_MLKEM]);
        ss.mix_hash(&out[msg1::E_MLKEM..msg1::E_HQC]);
        ss.mix_hash(&out[msg1::E_HQC..msg1::SKEM_L]);

        // es
        ss.mix_key(&e.dh(&remote.x25519));

        // skem_L, skem_H
        MlKem768::encaps(
            &remote.mlkem,
            rng,
            &mut out[msg1::SKEM_L..msg1::SKEM_H],
            &mut secret,
        );
        ss.mix_kem(&out[msg1::SKEM_L..msg1::SKEM_H], &secret);
        Hqc128::encaps(
            &remote.hqc,
            rng,
            &mut out[msg1::SKEM_H..msg1::BLOB],
            &mut secret,
        );
        ss.mix_kem(&out[msg1::SKEM_H..msg1::BLOB], &secret);

        // s
        ss.encrypt_and_hash(local.public_key_blob(), &mut out[msg1::BLOB..msg1::OFFER]);

        // ss
        ss.mix_key(&local.x25519.dh(&remote.x25519));

        // payload
        ss.encrypt_and_hash(offer, &mut out[msg1::OFFER..msg1::LEN]);

        Self {
            symmetric: ss,
            local,
            remote,
            e,
            e_mlkem,
            e_hqc,
        }
    }

    /// Reads message 2 (ServerHello body, exactly 11098 B). On success the
    /// handshake is finished and the ephemeral secrets are erased; it returns
    /// the transport keys and the responder's choice.
    ///
    /// On failure no partial state survives: the work is done on a copy, and
    /// the state from before the call is handed back unchanged, so another
    /// candidate message 2 can be tried (or the state dropped).
    #[allow(clippy::result_large_err)] // 136 B on the failure path only
    pub fn read_message_2(
        self,
        message: &[u8],
    ) -> Result<(Established, [u8; CHOICE_LEN]), (Self, Error)> {
        match self.read_tokens(message) {
            Ok(result) => Ok(result),
            Err(err) => Err((self, err)),
        }
    }

    fn read_tokens(&self, message: &[u8]) -> Result<(Established, [u8; CHOICE_LEN]), Error> {
        let message: &[u8; MSG2_LEN] = message.try_into().map_err(|_| Error::Input)?;
        let mut ss = self.symmetric.clone();
        let mut secret = Zeroizing::new([0u8; SHARED_LEN]);

        // e
        let mut re = [0; X25519_LEN];
        re.copy_from_slice(&message[msg2::E_X25519..msg2::EKEM_L]);
        ss.mix_hash(&re);
        // ee, se
        ss.mix_key(&self.e.dh(&re));
        ss.mix_key(&self.local.x25519.dh(&re));
        // ekem_L, ekem_H
        let ct = &message[msg2::EKEM_L..msg2::EKEM_H];
        MlKem768::decaps(&self.e_mlkem, ct, &mut secret)?;
        ss.mix_kem(ct, &secret);
        let ct = &message[msg2::EKEM_H..msg2::SKEM_L];
        Hqc128::decaps(&self.e_hqc, ct, &mut secret)?;
        ss.mix_kem(ct, &secret);
        // skem_L, skem_H
        let ct = &message[msg2::SKEM_L..msg2::SKEM_H];
        MlKem768::decaps(&self.local.mlkem, ct, &mut secret)?;
        ss.mix_kem(ct, &secret);
        let ct = &message[msg2::SKEM_H..msg2::CHOICE];
        Hqc128::decaps(&self.local.hqc, ct, &mut secret)?;
        ss.mix_kem(ct, &secret);
        // payload
        let mut choice = [0; CHOICE_LEN];
        ss.decrypt_and_hash(&message[msg2::CHOICE..msg2::LEN], &mut choice)?;

        Ok((
            Established {
                transport: ss.split(true),
                handshake_hash: ss.h,
            },
            choice,
        ))
    }

    pub fn remote(&self) -> &Arc<PeerPublicKeys> {
        &self.remote
    }
}

/// The responder after reading message 1, ready to write message 2.
///
/// Per §3.1 the initiator is authenticated against a quantum attacker only by
/// the first AEAD-valid transport packet; until then `peer()` and `offer()`
/// are claims, not facts.
pub struct Responder {
    symmetric: SymmetricState,
    peer: Arc<PeerPublicKeys>,
    offer: [u8; OFFER_LEN],
    e_x25519: [u8; X25519_LEN],
    e_mlkem: Box<<MlKem768 as Kem>::EncapsKey>,
    e_hqc: Box<<Hqc128 as Kem>::EncapsKey>,
}

impl core::fmt::Debug for Responder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Responder")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Responder {
    /// Reads message 1 (ClientHello body, exactly 12980 B) with the local
    /// identity. Errors leave nothing behind.
    pub fn read_message_1(local: &IdentityKeyPair, message: &[u8]) -> Result<Self, Error> {
        let message: &[u8; MSG1_LEN] = message.try_into().map_err(|_| Error::Input)?;
        let mut ss = SymmetricState::new(local.id());
        let mut secret = Zeroizing::new([0u8; SHARED_LEN]);

        // e
        let mut e_x25519 = [0; X25519_LEN];
        e_x25519.copy_from_slice(&message[msg1::E_X25519..msg1::E_MLKEM]);
        let e_mlkem = Box::new(MlKem768::parse_ek(&message[msg1::E_MLKEM..msg1::E_HQC])?);
        let e_hqc = Box::new(Hqc128::parse_ek(&message[msg1::E_HQC..msg1::SKEM_L])?);
        ss.mix_hash(&message[msg1::E_X25519..msg1::E_MLKEM]);
        ss.mix_hash(&message[msg1::E_MLKEM..msg1::E_HQC]);
        ss.mix_hash(&message[msg1::E_HQC..msg1::SKEM_L]);
        // es
        ss.mix_key(&local.x25519.dh(&e_x25519));
        // skem_L, skem_H
        let ct = &message[msg1::SKEM_L..msg1::SKEM_H];
        MlKem768::decaps(&local.mlkem, ct, &mut secret)?;
        ss.mix_kem(ct, &secret);
        let ct = &message[msg1::SKEM_H..msg1::BLOB];
        Hqc128::decaps(&local.hqc, ct, &mut secret)?;
        ss.mix_kem(ct, &secret);
        // s
        let mut blob = Box::new([0u8; BLOB_LEN]);
        ss.decrypt_and_hash(&message[msg1::BLOB..msg1::OFFER], &mut blob[..])?;
        let peer = Arc::new(PeerPublicKeys::from_blob(&blob[..])?);
        // ss
        ss.mix_key(&local.x25519.dh(&peer.x25519));
        // payload
        let mut offer = [0; OFFER_LEN];
        ss.decrypt_and_hash(&message[msg1::OFFER..msg1::LEN], &mut offer)?;

        Ok(Self {
            symmetric: ss,
            peer,
            offer,
            e_x25519,
            e_mlkem,
            e_hqc,
        })
    }

    /// The initiator's parsed keys, blob and `id` (unconfirmed until §3.1).
    pub fn peer(&self) -> &Arc<PeerPublicKeys> {
        &self.peer
    }

    /// The decrypted offer (unconfirmed until §3.1).
    pub fn offer(&self) -> &[u8; OFFER_LEN] {
        &self.offer
    }

    /// Writes message 2 (ServerHello body, 11098 B) to `out` with a fresh
    /// ephemeral key from `rng`, and finishes the handshake.
    pub fn write_message_2(
        self,
        choice: &[u8; CHOICE_LEN],
        rng: &mut (impl RngCore + ?Sized),
        out: &mut [u8; MSG2_LEN],
    ) -> Established {
        let rng: &mut dyn RngCore = &mut RngRef(rng);
        let mut ss = self.symmetric;
        let mut secret = Zeroizing::new([0u8; SHARED_LEN]);

        // e
        let re = X25519::from_secret(Secret::random(rng));
        out[msg2::E_X25519..msg2::EKEM_L].copy_from_slice(&re.public);
        ss.mix_hash(&re.public);
        // ee, se
        ss.mix_key(&re.dh(&self.e_x25519));
        ss.mix_key(&re.dh(&self.peer.x25519));
        drop(re);
        // ekem_L, ekem_H
        MlKem768::encaps(
            &self.e_mlkem,
            rng,
            &mut out[msg2::EKEM_L..msg2::EKEM_H],
            &mut secret,
        );
        ss.mix_kem(&out[msg2::EKEM_L..msg2::EKEM_H], &secret);
        Hqc128::encaps(
            &self.e_hqc,
            rng,
            &mut out[msg2::EKEM_H..msg2::SKEM_L],
            &mut secret,
        );
        ss.mix_kem(&out[msg2::EKEM_H..msg2::SKEM_L], &secret);
        // skem_L, skem_H
        MlKem768::encaps(
            &self.peer.mlkem,
            rng,
            &mut out[msg2::SKEM_L..msg2::SKEM_H],
            &mut secret,
        );
        ss.mix_kem(&out[msg2::SKEM_L..msg2::SKEM_H], &secret);
        Hqc128::encaps(
            &self.peer.hqc,
            rng,
            &mut out[msg2::SKEM_H..msg2::CHOICE],
            &mut secret,
        );
        ss.mix_kem(&out[msg2::SKEM_H..msg2::CHOICE], &secret);
        // payload
        ss.encrypt_and_hash(choice, &mut out[msg2::CHOICE..msg2::LEN]);

        Established {
            transport: ss.split(false),
            handshake_hash: ss.h,
        }
    }
}

/// Adapts `&mut (impl RngCore + ?Sized)` to `&mut dyn RngCore`.
struct RngRef<'a, R: RngCore + ?Sized>(&'a mut R);

impl<R: RngCore + ?Sized> RngCore for RngRef<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.0.fill_bytes(out)
    }
}

#[cfg(test)]
#[path = "pq3_tests.rs"]
mod tests;
