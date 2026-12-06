//! `Noise_IK_25519_ChaChaPoly_BLAKE2b`, the one Noise protocol STP speaks.
//!
//! Only the Noise protocol glue lives here. X25519, ChaCha20-Poly1305 and
//! BLAKE2b come from the `curve25519-dalek`, `chacha20poly1305` and `blake2`
//! crates. Section numbers (§) refer to the Noise Protocol Framework,
//! revision 34.
//!
//! ```text
//! IK (§7.5):
//!     <- s
//!     ...
//!     -> e, es, s, ss
//!     <- e, ee, se
//! ```
//!
//! This replaces the generic Snow framework (`shielded_labs_snow` 0.10.0). It
//! is byte-for-byte and error-for-error compatible with the path Snow took
//! for this protocol, including the state a failed call leaves behind.
//! Comments starting "Snow:" mark behaviour that is kept for that reason.
//!
//! Private keys, DH outputs, the chaining key, cipher keys and every HKDF/HMAC
//! intermediate live in `Zeroizing` storage and are erased on drop, including
//! on error and unwind. Private keys, the chaining key and cipher keys are
//! also kept on the heap and written there in place, so moving a handshake or
//! transport state does not leave copies of them behind. As with Snow,
//! BLAKE2's internal hash state and curve25519-dalek's by-value scalar
//! temporaries are outside that guarantee.

use blake2::{Blake2b512, Digest};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::{Zeroize, Zeroizing};

/// X25519 key and shared-secret size (§12.1).
const DHLEN: usize = 32;
/// BLAKE2b output and block sizes (§12.8).
const HASHLEN: usize = 64;
const BLOCKLEN: usize = 128;
/// ChaCha20-Poly1305 key and tag sizes (§12.3).
const KEYLEN: usize = 32;
const TAGLEN: usize = 16;
/// Largest Noise message (§3).
const MAXMSGLEN: usize = 65535;
/// Snow: its remote-key buffer is sized for its largest DH (X448).
const MAXDHLEN: usize = 56;

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The protocol name is not `Noise_IK_25519_ChaChaPoly_BLAKE2b`.
    Pattern(PatternProblem),
    /// The call is not valid in the current state.
    State(StateProblem),
    /// A message or buffer has an impossible size.
    Input,
    /// Authentication failed, or the ciphertext or output buffer is too short.
    Decrypt,
    /// The operating system could not supply randomness.
    Rng,
}

#[derive(Debug, PartialEq)]
pub enum PatternProblem {
    TooFewParameters,
    TooManyParameters,
    UnsupportedHandshakeType,
    UnsupportedBaseType,
    UnsupportedHashType,
    UnsupportedDhType,
    UnsupportedCipherType,
}

#[derive(Debug, PartialEq)]
pub enum StateProblem {
    NotTurnToWrite,
    NotTurnToRead,
    HandshakeNotFinished,
    HandshakeAlreadyFinished,
    /// The nonce 2^64-1 is reserved for rekeying (§5.1).
    Exhausted,
}

impl From<PatternProblem> for Error {
    fn from(reason: PatternProblem) -> Self {
        Error::Pattern(reason)
    }
}

impl From<StateProblem> for Error {
    fn from(reason: StateProblem) -> Self {
        Error::State(reason)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Pattern(reason) => write!(f, "pattern error: {reason:?}"),
            Error::State(reason) => write!(f, "state error: {reason:?}"),
            Error::Input => write!(f, "input error"),
            Error::Decrypt => write!(f, "decrypt error"),
            Error::Rng => write!(f, "RNG error"),
        }
    }
}

impl core::error::Error for Error {}

/// Accepts exactly `Noise_IK_25519_ChaChaPoly_BLAKE2b`.
///
/// Snow: the name is five `_`-separated parts checked left to right, so a
/// malformed name gets the error Snow gave it. A name Snow could run but this
/// module cannot is reported as unsupported at its first differing part.
fn check_protocol(name: &str) -> Result<(), Error> {
    let mut parts = name.split('_');
    for (expected, problem) in [
        ("Noise", PatternProblem::UnsupportedBaseType),
        ("IK", PatternProblem::UnsupportedHandshakeType),
        ("25519", PatternProblem::UnsupportedDhType),
        ("ChaChaPoly", PatternProblem::UnsupportedCipherType),
        ("BLAKE2b", PatternProblem::UnsupportedHashType),
    ] {
        if parts.next().ok_or(PatternProblem::TooFewParameters)? != expected {
            return Err(problem.into());
        }
    }
    if parts.next().is_some() {
        return Err(PatternProblem::TooManyParameters.into());
    }
    Ok(())
}

/// Secret bytes that outlive one call. They are erased on drop, and they
/// live on the heap so that moving their owner does not copy them.
struct Secret<const N: usize>(Box<Zeroizing<[u8; N]>>);

impl<const N: usize> Secret<N> {
    /// All zeros, to be filled in place.
    fn zeroed() -> Self {
        Self(Box::new(Zeroizing::new([0; N])))
    }
}

impl<const N: usize> Clone for Secret<N> {
    fn clone(&self) -> Self {
        let mut copy = Self::zeroed();
        copy.copy_from_slice(&self[..]);
        copy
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

/// An X25519 key pair (§4.1).
struct KeyPair {
    private: Secret<DHLEN>,
    public: [u8; DHLEN],
}

impl KeyPair {
    fn unset() -> Self {
        Self {
            private: Secret::zeroed(),
            public: [0; DHLEN],
        }
    }

    /// Snow: a short key is zero-padded and a long one panics.
    fn set(&mut self, private: &[u8]) {
        let mut bytes = Zeroizing::new([0; DHLEN]);
        bytes[..private.len()].copy_from_slice(private);
        self.private.copy_from_slice(&bytes[..]);
        self.derive_public();
    }

    /// GENERATE_KEYPAIR() (§4.1). A failed RNG leaves the pair unchanged.
    fn generate(&mut self) -> Result<(), Error> {
        let mut bytes = Zeroizing::new([0; DHLEN]);
        crate::platform::fill_random(&mut *bytes).map_err(|_| Error::Rng)?;
        self.private.copy_from_slice(&bytes[..]);
        self.derive_public();
        Ok(())
    }

    fn derive_public(&mut self) {
        self.public = MontgomeryPoint::mul_base_clamped(*self.private).to_bytes();
    }

    /// DH(key_pair, public_key) (§4.1), written to `out`.
    ///
    /// Snow: an all-zero result (low-order `public`) is not rejected.
    fn dh(&self, public: &[u8; DHLEN], out: &mut [u8; DHLEN]) {
        let result = Zeroizing::new(
            MontgomeryPoint(*public)
                .mul_clamped(*self.private)
                .to_bytes(),
        );
        out.copy_from_slice(&result[..]);
    }
}

/// A ChaCha20-Poly1305 key (§12.3).
#[derive(Clone)]
struct CipherKey(Secret<KEYLEN>);

impl CipherKey {
    fn unset() -> Self {
        Self(Secret::zeroed())
    }

    /// The 96-bit nonce is 32 zero bits then the little-endian counter (§12.3).
    fn nonce(n: u64) -> chacha20poly1305::Nonce {
        let mut bytes = [0; 12];
        bytes[4..].copy_from_slice(&n.to_le_bytes());
        bytes.into()
    }

    /// ENCRYPT(k, n, ad, plaintext) (§4.2): writes ciphertext then tag to
    /// `out` and returns their length. Panics if `out` is too short.
    fn encrypt(&self, n: u64, ad: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        out[..plaintext.len()].copy_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new((&*self.0).into())
            .encrypt_in_place_detached(&Self::nonce(n), ad, &mut out[..plaintext.len()])
            .unwrap();
        out[plaintext.len()..][..TAGLEN].copy_from_slice(&tag);
        plaintext.len() + TAGLEN
    }

    /// DECRYPT(k, n, ad, ciphertext) (§4.2): writes the plaintext to `out`
    /// and returns its length. The caller has checked both lengths.
    ///
    /// On an authentication failure `out` holds a copy of the ciphertext.
    fn decrypt(
        &self,
        n: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let len = ciphertext.len() - TAGLEN;
        out[..len].copy_from_slice(&ciphertext[..len]);
        ChaCha20Poly1305::new((&*self.0).into())
            .decrypt_in_place_detached(
                &Self::nonce(n),
                ad,
                &mut out[..len],
                ciphertext[len..].into(),
            )
            .map_err(|_| Error::Decrypt)?;
        Ok(len)
    }

    /// REKEY(k) (§4.2): the first 32 bytes of ENCRYPT(k, 2^64-1, "", zeros).
    fn rekey(&mut self) {
        let mut ciphertext = Zeroizing::new([0; KEYLEN + TAGLEN]);
        self.encrypt(u64::MAX, &[], &[0; KEYLEN], &mut ciphertext[..]);
        self.0.copy_from_slice(&ciphertext[..KEYLEN]);
    }
}

/// Finishes a hash into `out` and leaves `hasher` ready for the next one.
fn finish_hash(hasher: &mut Blake2b512, out: &mut [u8; HASHLEN]) {
    let mut digest = hasher.finalize_reset();
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
}

/// HMAC-HASH(key, data) (§4.3).
fn hmac(hasher: &mut Blake2b512, key: &[u8; HASHLEN], data: &[u8], out: &mut [u8; HASHLEN]) {
    let mut ipad = Zeroizing::new([0x36; BLOCKLEN]);
    let mut opad = Zeroizing::new([0x5c; BLOCKLEN]);
    for i in 0..HASHLEN {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Zeroizing::new([0; HASHLEN]);
    hasher.update(&ipad[..]);
    hasher.update(data);
    finish_hash(hasher, &mut inner);
    hasher.update(&opad[..]);
    hasher.update(&inner[..]);
    finish_hash(hasher, out);
}

/// HKDF(chaining_key, input_key_material, 2) (§4.3).
fn hkdf(
    hasher: &mut Blake2b512,
    chaining_key: &[u8; HASHLEN],
    input_key_material: &[u8],
    out1: &mut [u8; HASHLEN],
    out2: &mut [u8; HASHLEN],
) {
    let mut temp_key = Zeroizing::new([0; HASHLEN]);
    hmac(hasher, chaining_key, input_key_material, &mut temp_key);
    hmac(hasher, &temp_key, &[1], out1);
    let mut in2 = Zeroizing::new([0; HASHLEN + 1]);
    in2[..HASHLEN].copy_from_slice(&out1[..]);
    in2[HASHLEN] = 2;
    hmac(hasher, &temp_key, &in2[..], out2);
}

/// The part of the symmetric state a failed message rolls back.
struct Checkpoint {
    h: [u8; HASHLEN],
    ck: Secret<HASHLEN>,
}

/// SymmetricState with its CipherState `k`, `n` (§5.1, §5.2).
///
/// IK calls MixKey before the first encryption or decryption of each message,
/// so `k` is always set when it is used and `n` never nears 2^64-1.
struct SymmetricState {
    /// Snow: on the heap, so what BLAKE2 leaves in its buffer stays there.
    hasher: Box<Blake2b512>,
    h: [u8; HASHLEN],
    ck: Secret<HASHLEN>,
    k: CipherKey,
    n: u64,
}

impl SymmetricState {
    /// InitializeSymmetric(protocol_name) (§5.2). The name is shorter than
    /// HASHLEN, so `h` is the name padded with zeros rather than its hash.
    fn new() -> Self {
        const NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2b";
        let mut h = [0; HASHLEN];
        h[..NAME.len()].copy_from_slice(NAME);
        let mut ck = Secret::zeroed();
        ck.copy_from_slice(&h);
        Self {
            hasher: Box::new(Blake2b512::new()),
            h,
            ck,
            k: CipherKey::unset(),
            n: 0,
        }
    }

    /// MixHash(data) (§5.2).
    fn mix_hash(&mut self, data: &[u8]) {
        self.hasher.update(&self.h[..]);
        self.hasher.update(data);
        finish_hash(&mut self.hasher, &mut self.h);
    }

    /// MixKey(input_key_material) (§5.2).
    fn mix_key(&mut self, input_key_material: &[u8; DHLEN]) {
        let mut ck = Zeroizing::new([0; HASHLEN]);
        let mut temp_k = Zeroizing::new([0; HASHLEN]);
        hkdf(
            &mut self.hasher,
            &self.ck,
            input_key_material,
            &mut ck,
            &mut temp_k,
        );
        self.ck.copy_from_slice(&ck[..]);
        self.k.0.copy_from_slice(&temp_k[..KEYLEN]);
        self.n = 0;
    }

    /// MixKey(DH(key_pair, public_key)) (§5.3).
    fn mix_dh(&mut self, key_pair: &KeyPair, public: &[u8; DHLEN]) {
        let mut output = Zeroizing::new([0; DHLEN]);
        key_pair.dh(public, &mut output);
        self.mix_key(&output);
    }

    /// EncryptAndHash(plaintext) (§5.2). Panics if `out` is too short.
    fn encrypt_and_mix_hash(&mut self, plaintext: &[u8], out: &mut [u8]) -> usize {
        let len = self.k.encrypt(self.n, &self.h, plaintext, out);
        self.n += 1;
        self.mix_hash(&out[..len]);
        len
    }

    /// DecryptAndHash(ciphertext) (§5.2).
    ///
    /// Snow: a ciphertext shorter than its tag, or an `out` too short for
    /// the plaintext, is a decrypt error rather than an input error.
    fn decrypt_and_mix_hash(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if ciphertext.len() < TAGLEN || out.len() < ciphertext.len() - TAGLEN {
            return Err(Error::Decrypt);
        }
        let len = self.k.decrypt(self.n, &self.h, ciphertext, out)?;
        self.n += 1;
        self.mix_hash(ciphertext);
        Ok(len)
    }

    /// Split() (§5.2): the initiator-to-responder key, then the reverse.
    fn split(&mut self) -> (CipherKey, CipherKey) {
        let mut temp_k1 = Zeroizing::new([0; HASHLEN]);
        let mut temp_k2 = Zeroizing::new([0; HASHLEN]);
        hkdf(&mut self.hasher, &self.ck, &[], &mut temp_k1, &mut temp_k2);
        let mut keys = (CipherKey::unset(), CipherKey::unset());
        keys.0.0.copy_from_slice(&temp_k1[..KEYLEN]);
        keys.1.0.copy_from_slice(&temp_k2[..KEYLEN]);
        keys
    }

    /// Snow: `k` and `n` are not part of the checkpoint. IK's next message
    /// sets both with MixKey before using them, so that is not observable.
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            h: self.h,
            ck: self.ck.clone(),
        }
    }

    fn restore(&mut self, checkpoint: Checkpoint) {
        self.h = checkpoint.h;
        self.ck = checkpoint.ck;
    }
}

/// HandshakeState (§5.3) for either side of the IK handshake.
pub struct HandshakeState {
    symmetric: SymmetricState,
    s: KeyPair,
    e: KeyPair,
    rs: [u8; DHLEN],
    /// The initiator is given `rs`; the responder decrypts it from message 1.
    rs_known: bool,
    re: [u8; DHLEN],
    initiator: bool,
    my_turn: bool,
    /// Handshake messages completed: 0, 1 or 2.
    position: u8,
}

impl HandshakeState {
    /// Initialize(IK, initiator, prologue, s, rs) (§5.3).
    ///
    /// Snow: a `private` shorter than 32 bytes is zero-padded and a longer
    /// one panics. Only the first 32 bytes of `remote` are used; a shorter
    /// one is zero-padded and one longer than 56 bytes panics.
    pub(crate) fn initiator(
        protocol: &str,
        prologue: &[u8],
        private: &[u8],
        remote: &[u8],
    ) -> Result<Self, Error> {
        Self::new(protocol, prologue, private, Some(remote))
    }

    /// Initialize(IK, responder, prologue, s) (§5.3). `private` as above.
    pub(crate) fn responder(
        protocol: &str,
        prologue: &[u8],
        private: &[u8],
    ) -> Result<Self, Error> {
        Self::new(protocol, prologue, private, None)
    }

    fn new(
        protocol: &str,
        prologue: &[u8],
        private: &[u8],
        remote: Option<&[u8]>,
    ) -> Result<Self, Error> {
        check_protocol(protocol)?;
        let mut s = KeyPair::unset();
        s.set(private);
        let mut rs = [0; DHLEN];
        if let Some(remote) = remote {
            let mut bytes = [0; MAXDHLEN];
            bytes[..remote.len()].copy_from_slice(remote);
            rs.copy_from_slice(&bytes[..DHLEN]);
        }
        let initiator = remote.is_some();
        let mut symmetric = SymmetricState::new();
        symmetric.mix_hash(prologue);
        // Pre-message "<- s": both sides hash the responder's static key.
        symmetric.mix_hash(if initiator { &rs } else { &s.public });
        Ok(Self {
            symmetric,
            s,
            e: KeyPair::unset(),
            rs,
            rs_known: initiator,
            re: [0; DHLEN],
            initiator,
            my_turn: initiator,
            position: 0,
        })
    }

    /// WriteMessage(payload, message) (§5.3). Returns the message length.
    ///
    /// An error restores `h` and `ck`, so the same message can be written
    /// again. Snow: an ephemeral key generated before the error is kept
    /// until the retry replaces it.
    pub fn write_message(&mut self, payload: &[u8], message: &mut [u8]) -> Result<usize, Error> {
        let checkpoint = self.symmetric.checkpoint();
        match self.write_tokens(payload, message) {
            Ok(len) => {
                self.position += 1;
                self.my_turn = false;
                Ok(len)
            }
            Err(err) => {
                self.symmetric.restore(checkpoint);
                Err(err)
            }
        }
    }

    fn write_tokens(&mut self, payload: &[u8], message: &mut [u8]) -> Result<usize, Error> {
        if !self.my_turn {
            return Err(StateProblem::NotTurnToWrite.into());
        } else if self.position >= 2 {
            return Err(StateProblem::HandshakeAlreadyFinished.into());
        }
        let mut at = 0;

        // e
        if at + DHLEN > message.len() {
            return Err(Error::Input);
        }
        self.e.generate()?;
        message[at..at + DHLEN].copy_from_slice(&self.e.public);
        at += DHLEN;
        self.symmetric.mix_hash(&self.e.public);

        if self.initiator {
            // -> e, es, s, ss
            self.symmetric.mix_dh(&self.e, &self.rs);
            // Snow: only room for the key is checked, so a buffer with room
            // for the key but not its tag panics in `encrypt`.
            if at + DHLEN > message.len() {
                return Err(Error::Input);
            }
            at += self
                .symmetric
                .encrypt_and_mix_hash(&self.s.public, &mut message[at..]);
            self.symmetric.mix_dh(&self.s, &self.rs);
        } else {
            // <- e, ee, se
            self.symmetric.mix_dh(&self.e, &self.re);
            self.symmetric.mix_dh(&self.e, &self.rs);
        }

        if at + payload.len() + TAGLEN > message.len() {
            return Err(Error::Input);
        }
        at += self
            .symmetric
            .encrypt_and_mix_hash(payload, &mut message[at..]);
        if at > MAXMSGLEN {
            return Err(Error::Input);
        }
        Ok(at)
    }

    /// ReadMessage(message, payload) (§5.3). Returns the payload length.
    ///
    /// An error restores `h` and `ck`, so another message can be read in its
    /// place. Snow: `re`, and `rs` if it was decrypted before the error, are
    /// not restored, and `payload` may have been overwritten.
    pub fn read_message(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize, Error> {
        let checkpoint = self.symmetric.checkpoint();
        match self.read_tokens(message, payload) {
            Ok(len) => {
                self.position += 1;
                self.my_turn = true;
                Ok(len)
            }
            Err(err) => {
                self.symmetric.restore(checkpoint);
                Err(err)
            }
        }
    }

    fn read_tokens(&mut self, message: &[u8], payload: &mut [u8]) -> Result<usize, Error> {
        if message.len() > MAXMSGLEN {
            return Err(Error::Input);
        } else if self.my_turn {
            return Err(StateProblem::NotTurnToRead.into());
        } else if self.position >= 2 {
            return Err(StateProblem::HandshakeAlreadyFinished.into());
        }
        let mut rest = message;

        // e
        if rest.len() < DHLEN {
            return Err(Error::Input);
        }
        self.re.copy_from_slice(&rest[..DHLEN]);
        rest = &rest[DHLEN..];
        self.symmetric.mix_hash(&self.re);

        if self.initiator {
            // <- e, ee, se
            self.symmetric.mix_dh(&self.e, &self.re);
            self.symmetric.mix_dh(&self.s, &self.re);
        } else {
            // -> e, es, s, ss
            self.symmetric.mix_dh(&self.s, &self.re);
            if rest.len() < DHLEN + TAGLEN {
                return Err(Error::Input);
            }
            self.symmetric
                .decrypt_and_mix_hash(&rest[..DHLEN + TAGLEN], &mut self.rs)?;
            rest = &rest[DHLEN + TAGLEN..];
            self.rs_known = true;
            self.symmetric.mix_dh(&self.s, &self.rs);
        }

        self.symmetric.decrypt_and_mix_hash(rest, payload)
    }

    /// The remote static key, once known.
    pub fn get_remote_static(&self) -> Option<&[u8]> {
        self.rs_known.then_some(&self.rs[..])
    }

    /// The handshake hash `h`. It is final once the handshake is finished.
    pub fn get_handshake_hash(&self) -> &[u8] {
        &self.symmetric.h
    }

    pub fn is_handshake_finished(&self) -> bool {
        self.position == 2
    }

    /// Split() into transport keys (§5.2, §5.3).
    ///
    /// Snow splits when the last message is processed. Nothing can change
    /// `ck` after that, so splitting here gives the same keys.
    pub fn into_stateless_transport_mode(mut self) -> Result<StatelessTransportState, Error> {
        if !self.is_handshake_finished() {
            return Err(StateProblem::HandshakeNotFinished.into());
        }
        Ok(StatelessTransportState {
            keys: self.symmetric.split(),
            initiator: self.initiator,
        })
    }
}

impl core::fmt::Debug for HandshakeState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeState").finish()
    }
}

/// Transport encryption with caller-chosen nonces (§11.4), for datagrams
/// that can be lost or reordered.
#[derive(Clone)]
pub struct StatelessTransportState {
    /// The initiator-to-responder key, then the reverse.
    keys: (CipherKey, CipherKey),
    initiator: bool,
}

impl StatelessTransportState {
    /// Encrypts `payload` into `message` and returns the length written.
    pub fn write_message_with_additional_data(
        &self,
        nonce: u64,
        authtext: &[u8],
        payload: &[u8],
        message: &mut [u8],
    ) -> Result<usize, Error> {
        if payload.len() + TAGLEN > MAXMSGLEN || payload.len() + TAGLEN > message.len() {
            return Err(Error::Input);
        }
        if nonce == u64::MAX {
            return Err(StateProblem::Exhausted.into());
        }
        let key = if self.initiator {
            &self.keys.0
        } else {
            &self.keys.1
        };
        Ok(key.encrypt(nonce, authtext, payload, message))
    }

    /// Decrypts `ciphertext` into `message` and returns the length written.
    /// On an authentication failure `message` holds a copy of the ciphertext.
    pub fn read_message_with_additional_data(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        message: &mut [u8],
    ) -> Result<usize, Error> {
        if ciphertext.len() > MAXMSGLEN {
            return Err(Error::Input);
        }
        if ciphertext.len() < TAGLEN || message.len() < ciphertext.len() - TAGLEN {
            return Err(Error::Decrypt);
        }
        if nonce == u64::MAX {
            return Err(StateProblem::Exhausted.into());
        }
        let key = if self.initiator {
            &self.keys.1
        } else {
            &self.keys.0
        };
        key.decrypt(nonce, authtext, ciphertext, message)
    }

    /// Rekey() (§11.3) of the key this side encrypts with.
    pub fn rekey_outgoing(&mut self) {
        if self.initiator {
            self.keys.0.rekey();
        } else {
            self.keys.1.rekey();
        }
    }

    /// Rekey() (§11.3) of the key this side decrypts with.
    pub fn rekey_incoming(&mut self) {
        if self.initiator {
            self.keys.1.rekey();
        } else {
            self.keys.0.rekey();
        }
    }

    /// Replaces the initiator-to-responder and/or reverse key.
    pub fn rekey_manually(
        &mut self,
        initiator: Option<&[u8; KEYLEN]>,
        responder: Option<&[u8; KEYLEN]>,
    ) {
        if let Some(key) = initiator {
            self.keys.0.0.copy_from_slice(key);
        }
        if let Some(key) = responder {
            self.keys.1.0.copy_from_slice(key);
        }
    }
}

impl core::fmt::Debug for StatelessTransportState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StatelessTransportState").finish()
    }
}
