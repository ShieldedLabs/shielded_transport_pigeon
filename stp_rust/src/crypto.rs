pub(crate) mod chacha20 {
    pub(crate) fn block(key: &[u8; 32], counter: u64, stream: u64) -> [u8; 64] {
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
        for (word, bytes) in state[4..12].iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        state[12] = counter as u32;
        state[13] = (counter >> 32) as u32;
        state[14] = stream as u32;
        state[15] = (stream >> 32) as u32;
        let mut res = state;
        for _ in 0..10 {
            quarter_round(0, 4, 8, 12, &mut res);
            quarter_round(1, 5, 9, 13, &mut res);
            quarter_round(2, 6, 10, 14, &mut res);
            quarter_round(3, 7, 11, 15, &mut res);
            quarter_round(0, 5, 10, 15, &mut res);
            quarter_round(1, 6, 11, 12, &mut res);
            quarter_round(2, 7, 8, 13, &mut res);
            quarter_round(3, 4, 9, 14, &mut res);
        }
        let mut out = [0u8; 64];
        for (i, (s1, s0)) in res.iter().zip(state.iter()).enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&s1.wrapping_add(*s0).to_le_bytes());
        }
        for word in state.iter_mut().chain(res.iter_mut()) {
            unsafe { core::ptr::write_volatile(word, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        out
    }
    #[inline(always)]
    fn quarter_round(a: usize, b: usize, c: usize, d: usize, state: &mut [u32; 16]) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] ^= state[a];
        state[d] = state[d].rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] ^= state[c];
        state[b] = state[b].rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] ^= state[a];
        state[d] = state[d].rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] ^= state[c];
        state[b] = state[b].rotate_left(7);
    }
}
/// ChaCha20-Poly1305 (RFC 8439) with the Noise nonce layout, the one AEAD STP
/// uses: every data packet of both magics, the Noise IK and pqIK3 handshakes
/// and REKEY. Byte-identical to `chacha20poly1305` 0.10.1, which the tests
/// check (the `aead_tests` module, src/crypto_aead_tests.rs).
///
/// On aarch64 and x86_64 it is composed here from the `chacha20` 0.10 core
/// (NEON on aarch64, eight blocks per call, so the keystream is always asked
/// for in whole eight-block batches; AVX2 or SSE2 picked at run time on
/// x86_64) and our Poly1305 (`crypto_poly1305.rs`: scalar 64-bit everywhere,
/// plus NEON on aarch64). Elsewhere it is `chacha20poly1305` 0.10.1.
///
/// x86_64 used `chacha20poly1305` 0.10.1 until v11: its `poly1305` 0.8 AVX2
/// backend calls its intrinsics out of line and precomputes r^2..r^4 per key
/// (once per packet), so it ran at 1.25 ns/B for a 1452 B packet and 20 ns/B
/// for 64 B, against 0.33 ns/B for our scalar engine. Sealing was a third of
/// a bulk sender's CPU and held a 50 ms, 200 MB transfer to about 87k packets
/// per second (the `aead_bench` test prints the comparison).
///
/// `open` checks the tag in constant time before decrypting anything; on
/// failure `in_out` still holds the ciphertext.
pub(crate) mod aead {
    pub(crate) const KEYLEN: usize = 32;
    pub(crate) const TAGLEN: usize = 16;

    /// The 96-bit nonce is 32 zero bits then the little-endian counter
    /// (Noise §12.3).
    fn nonce(n: u64) -> [u8; 12] {
        let mut bytes = [0; 12];
        bytes[4..].copy_from_slice(&n.to_le_bytes());
        bytes
    }

    /// Encrypts `in_out` in place and returns the detached tag.
    pub(crate) fn seal(k: &[u8; KEYLEN], n: u64, ad: &[u8], in_out: &mut [u8]) -> [u8; TAGLEN] {
        seal_with_nonce(k, nonce(n), ad, in_out)
    }

    /// Verifies `tag` over `ad` and the ciphertext in `in_out` and, only if
    /// it matches, decrypts in place.
    pub(crate) fn open(
        k: &[u8; KEYLEN],
        n: u64,
        ad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAGLEN],
    ) -> Result<(), ()> {
        open_with_nonce(k, nonce(n), ad, in_out, tag)
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    pub(crate) use self::composed::{open_with_nonce, seal_with_nonce};

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    mod composed {
        use super::{KEYLEN, TAGLEN};
        use crate::crypto::poly1305::Poly1305;
        use chacha20::cipher::array::Array;
        use chacha20::cipher::{Block, KeyIvInit, StreamCipherCore};
        use chacha20::{ChaChaCore, R20, variants::Ietf};
        use subtle::ConstantTimeEq;

        type Core = ChaChaCore<R20, Ietf>;
        /// One batch: what the NEON backend computes per call.
        const BATCH: usize = 8;
        type Batch = [Block<Core>; BATCH];

        /// Block 0 of the keystream for the one-time Poly1305 key, blocks
        /// 1.. for the message (RFC 8439 §2.6, §2.8).
        struct Keystream {
            core: Core,
            batch: Batch,
        }

        impl Keystream {
            fn new(k: &[u8; KEYLEN], nonce: [u8; 12]) -> Self {
                let mut core = Core::new(k.into(), &nonce.into());
                let mut batch = Batch::default();
                core.write_keystream_blocks(&mut batch);
                Keystream { core, batch }
            }

            fn poly(&self) -> Poly1305 {
                Poly1305::new(self.batch[0][..32].try_into().unwrap())
            }

            /// XORs the keystream from block 1 on into `buf`.
            fn apply(mut self, buf: &mut [u8]) {
                let first = buf.len().min((BATCH - 1) * 64);
                let (head, rest) = buf.split_at_mut(first);
                xor(head, &Array::slice_as_flattened(&self.batch)[64..]);
                let whole = rest.len() / (BATCH * 64) * (BATCH * 64);
                let (mid, tail) = rest.split_at_mut(whole);
                self.core.apply_keystream_blocks(Array::slice_as_chunks_mut(mid).0);
                if !tail.is_empty() {
                    self.core.write_keystream_blocks(&mut self.batch);
                    xor(tail, Array::slice_as_flattened(&self.batch));
                }
            }
        }

        impl Drop for Keystream {
            fn drop(&mut self) {
                // Best-effort wipe of the Poly1305 key and keystream.
                for b in &mut self.batch {
                    b.fill(0);
                }
                core::hint::black_box(&mut self.batch);
            }
        }

        fn xor(buf: &mut [u8], ks: &[u8]) {
            for (b, k) in buf.iter_mut().zip(ks) {
                *b ^= k;
            }
        }

        fn tag(mut poly: Poly1305, ad: &[u8], ct: &[u8]) -> [u8; TAGLEN] {
            poly.update_padded(ad);
            poly.update_padded(ct);
            poly.lengths(ad.len(), ct.len());
            poly.finalize()
        }

        pub(crate) fn seal_with_nonce(
            k: &[u8; KEYLEN],
            nonce: [u8; 12],
            ad: &[u8],
            in_out: &mut [u8],
        ) -> [u8; TAGLEN] {
            let ks = Keystream::new(k, nonce);
            let poly = ks.poly();
            ks.apply(in_out);
            tag(poly, ad, in_out)
        }

        pub(crate) fn open_with_nonce(
            k: &[u8; KEYLEN],
            nonce: [u8; 12],
            ad: &[u8],
            in_out: &mut [u8],
            expected: &[u8; TAGLEN],
        ) -> Result<(), ()> {
            let ks = Keystream::new(k, nonce);
            let got = tag(ks.poly(), ad, in_out);
            if !bool::from(got.ct_eq(expected)) {
                return Err(());
            }
            ks.apply(in_out);
            Ok(())
        }
    }

    /// `seal` with a raw 96-bit RFC 8439 nonce.
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    pub(crate) fn seal_with_nonce(
        k: &[u8; KEYLEN],
        nonce: [u8; 12],
        ad: &[u8],
        in_out: &mut [u8],
    ) -> [u8; TAGLEN] {
        use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
        ChaCha20Poly1305::new(k.into())
            .encrypt_in_place_detached(&nonce.into(), ad, in_out)
            .expect("messages are far below the ChaCha20-Poly1305 length limit")
            .into()
    }

    /// `open` with a raw 96-bit RFC 8439 nonce.
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    pub(crate) fn open_with_nonce(
        k: &[u8; KEYLEN],
        nonce: [u8; 12],
        ad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAGLEN],
    ) -> Result<(), ()> {
        use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
        ChaCha20Poly1305::new(k.into())
            .decrypt_in_place_detached(&nonce.into(), ad, in_out, tag.into())
            .map_err(|_| ())
    }
}
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[path = "crypto_poly1305.rs"]
pub(crate) mod poly1305;
#[cfg(test)]
#[path = "crypto_aead_tests.rs"]
mod aead_tests;
// The review tests use the aarch64-only Poly1305 module.
#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
#[path = "crypto_review_tests.rs"]
mod review_tests;
pub mod noise {
    //! `Noise_IK_25519_ChaChaPoly_BLAKE2b`, the one Noise protocol STP speaks.
    //!
    //! Only the Noise protocol glue lives here. X25519, ChaCha20-Poly1305 and
    //! BLAKE2b come from `curve25519-dalek`, `crate::crypto::aead`
    //! and `blake2`. Section numbers (§) refer to the Noise Protocol Framework,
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

    /// A static X25519 key pair with its public half derived once, when the key is set, and
    /// reused by every handshake that uses it (§4.1). Snow semantics as [`HandshakeState`]'s
    /// `private`: a short key is zero-padded and a long one panics.
    #[derive(Clone)]
    pub struct StaticKey(KeyPair);

    impl StaticKey {
        pub fn new(private: &[u8]) -> Self {
            let mut pair = KeyPair::unset();
            pair.set(private);
            Self(pair)
        }

        /// X25519(private, 9).
        pub fn public(&self) -> &[u8; DHLEN] {
            &self.0.public
        }
    }

    impl core::fmt::Debug for StaticKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_tuple("StaticKey").field(&self.0.public).finish()
        }
    }

    /// An X25519 key pair (§4.1).
    #[derive(Clone)]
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
            // X25519(private, 9): one fixed-base scalar multiplication. Static keys pay it once, in
            // StaticKey::new, not once per handshake.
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

        /// ENCRYPT(k, n, ad, plaintext) (§4.2): writes ciphertext then tag to
        /// `out` and returns their length. Panics if `out` is too short.
        fn encrypt(&self, n: u64, ad: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
            out[..plaintext.len()].copy_from_slice(plaintext);
            let tag = super::aead::seal(&self.0, n, ad, &mut out[..plaintext.len()]);
            out[plaintext.len()..][..TAGLEN].copy_from_slice(&tag);
            plaintext.len() + TAGLEN
        }

        /// DECRYPT(k, n, ad, ciphertext) (§4.2): writes the plaintext to `out`
        /// and returns its length. The caller has checked both lengths.
        ///
        /// On an authentication failure `out` holds a copy of the ciphertext
        /// (as with Snow): the AEAD checks the tag before decrypting.
        fn decrypt(
            &self,
            n: u64,
            ad: &[u8],
            ciphertext: &[u8],
            out: &mut [u8],
        ) -> Result<usize, Error> {
            let len = ciphertext.len() - TAGLEN;
            let (body, tag) = ciphertext.split_at(len);
            out[..len].copy_from_slice(body);
            super::aead::open(&self.0, n, ad, &mut out[..len], tag.try_into().unwrap())
                .map_err(|()| Error::Decrypt)?;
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

        /// [`Self::initiator`] with a static key whose public half was derived once.
        pub(crate) fn initiator_with(
            protocol: &str,
            prologue: &[u8],
            s: &StaticKey,
            remote: &[u8],
        ) -> Result<Self, Error> {
            Self::with_static(protocol, prologue, s.0.clone(), Some(remote))
        }

        /// [`Self::responder`] with a static key whose public half was derived once.
        pub(crate) fn responder_with(
            protocol: &str,
            prologue: &[u8],
            s: &StaticKey,
        ) -> Result<Self, Error> {
            Self::with_static(protocol, prologue, s.0.clone(), None)
        }

        fn new(
            protocol: &str,
            prologue: &[u8],
            private: &[u8],
            remote: Option<&[u8]>,
        ) -> Result<Self, Error> {
            check_protocol(protocol)?;
            Self::with_static(protocol, prologue, StaticKey::new(private).0, remote)
        }

        fn with_static(
            protocol: &str,
            prologue: &[u8],
            s: KeyPair,
            remote: Option<&[u8]>,
        ) -> Result<Self, Error> {
            check_protocol(protocol)?;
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

        /// The state Split() leaves for one side, from the two keys another
        /// handshake (`pq3`) derived: initiator-to-responder, then the reverse.
        pub(crate) fn from_split_keys(
            initiator_to_responder: &[u8; KEYLEN],
            responder_to_initiator: &[u8; KEYLEN],
            initiator: bool,
        ) -> Self {
            let mut keys = (CipherKey::unset(), CipherKey::unset());
            keys.0.0.copy_from_slice(initiator_to_responder);
            keys.1.0.copy_from_slice(responder_to_initiator);
            Self { keys, initiator }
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
}
pub(crate) mod rng {
    #[derive(Clone)]
    pub struct ChaCha20Rng {
        key: [u8; 32],
        counter: u64,
        buffer: [u8; 64],
        word_index: usize,
    }
    impl ChaCha20Rng {
        pub fn from_seed(mut seed: [u8; 32]) -> Self {
            let rng = Self {
                key: seed,
                counter: 0,
                buffer: [0; 64],
                word_index: 16,
            };
            zeroize::Zeroize::zeroize(&mut seed);
            rng
        }
        pub fn seed_from_u64(mut state: u64) -> Self {
            let mut seed = [0; 32];
            for chunk in seed.chunks_exact_mut(4) {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(11634580027462260723);
                let xorshifted = (((state >> 18) ^ state) >> 27) as u32;
                let value = xorshifted.rotate_right((state >> 59) as u32);
                chunk.copy_from_slice(&value.to_le_bytes());
            }
            Self::from_seed(seed)
        }
        #[inline]
        fn refill(&mut self) {
            self.buffer = super::chacha20::block(&self.key, self.counter, 0);
            self.counter = self.counter.wrapping_add(1);
            self.word_index = 0;
        }
        #[inline]
        pub fn next_u32(&mut self) -> u32 {
            if self.word_index == 16 {
                self.refill();
            }
            let offset = self.word_index * 4;
            self.word_index += 1;
            u32::from_le_bytes(self.buffer[offset..offset + 4].try_into().unwrap())
        }
        #[inline]
        pub fn next_u64(&mut self) -> u64 {
            let lo = self.next_u32() as u64;
            let hi = self.next_u32() as u64;
            lo | (hi << 32)
        }
        pub fn fill_bytes(&mut self, mut dest: &mut [u8]) {
            while !dest.is_empty() {
                if self.word_index == 16 {
                    self.refill();
                }
                let offset = self.word_index * 4;
                let take = dest.len().min(64 - offset);
                dest[..take].copy_from_slice(&self.buffer[offset..offset + take]);
                self.word_index += take.div_ceil(4);
                dest = &mut dest[take..];
            }
        }
        pub fn fill(&mut self, dest: &mut [u8]) {
            self.fill_bytes(dest);
        }
    }
    impl Drop for ChaCha20Rng {
        fn drop(&mut self) {
            super::wipe(&mut self.key);
            super::wipe(&mut self.buffer);
        }
    }
}
#[inline(never)]
fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
pub mod random {
    pub use crate::crypto::rng::ChaCha20Rng;
    pub fn rng() -> ChaCha20Rng {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        crate::platform::fill_random(&mut *seed).expect("operating-system entropy unavailable");
        ChaCha20Rng::from_seed(*seed)
    }
    pub trait RngCore {
        fn next_u32(&mut self) -> u32;
        fn next_u64(&mut self) -> u64;
        fn fill_bytes(&mut self, out: &mut [u8]);
    }
    impl RngCore for ChaCha20Rng {
        fn next_u32(&mut self) -> u32 {
            ChaCha20Rng::next_u32(self)
        }
        fn next_u64(&mut self) -> u64 {
            ChaCha20Rng::next_u64(self)
        }
        fn fill_bytes(&mut self, out: &mut [u8]) {
            ChaCha20Rng::fill_bytes(self, out)
        }
    }
    pub trait SeedableRng {
        fn from_seed(seed: [u8; 32]) -> Self;
        fn seed_from_u64(seed: u64) -> Self;
    }
    impl SeedableRng for ChaCha20Rng {
        fn from_seed(seed: [u8; 32]) -> Self {
            ChaCha20Rng::from_seed(seed)
        }
        fn seed_from_u64(seed: u64) -> Self {
            ChaCha20Rng::seed_from_u64(seed)
        }
    }
    pub trait RandomValue {
        fn sample<R: RngCore + ?Sized>(rng: &mut R) -> Self;
    }
    impl RandomValue for f64 {
        fn sample<R: RngCore + ?Sized>(rng: &mut R) -> Self {
            (rng.next_u64() >> 11) as f64 * (1.0 / ((1u64 << 53) as f64))
        }
    }
    fn below<R: RngCore + ?Sized>(rng: &mut R, bound: u64) -> u64 {
        if bound == 0 {
            return rng.next_u64();
        }
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let product = (rng.next_u64() as u128) * (bound as u128);
            if product as u64 >= threshold {
                return (product >> 64) as u64;
            }
        }
    }
    pub trait Rng: RngCore {
        fn random<T: RandomValue>(&mut self) -> T {
            T::sample(self)
        }
        fn random_range(&mut self, range: std::ops::RangeInclusive<usize>) -> usize {
            let (lo, hi) = range.into_inner();
            assert!(lo <= hi, "empty random range");
            let bound = (hi as u64).wrapping_sub(lo as u64).wrapping_add(1);
            lo + below(self, bound) as usize
        }
        fn fill(&mut self, out: &mut [u8]) {
            self.fill_bytes(out);
        }
    }
    impl<R: RngCore + ?Sized> Rng for R {}
    pub mod seq {
        use super::{RngCore, below};
        pub trait SliceRandom {
            fn shuffle<R: RngCore + ?Sized>(&mut self, rng: &mut R);
        }
        impl<T> SliceRandom for [T] {
            fn shuffle<R: RngCore + ?Sized>(&mut self, rng: &mut R) {
                for i in (1..self.len()).rev() {
                    let j = below(rng, i as u64 + 1) as usize;
                    self.swap(i, j);
                }
            }
        }
    }
}
pub mod helpers {
    pub trait SliceWrite {
        fn write_to(&self, buf: &mut [u8]) -> usize;
    }
    impl SliceWrite for u8 {
        fn write_to(&self, buf: &mut [u8]) -> usize {
            buf[0] = *self as u8;
            1
        }
    }
    impl SliceWrite for i8 {
        fn write_to(&self, buf: &mut [u8]) -> usize {
            buf[0] = *self as u8;
            1
        }
    }
    impl SliceWrite for [u8] {
        fn write_to(&self, buf: &mut [u8]) -> usize {
            buf[0..self.len()].copy_from_slice(self);
            self.len()
        }
    }
    pub trait SliceRead: Sized {
        fn read_from(buf: &mut &[u8]) -> Option<Self>;
    }
    impl SliceRead for u8 {
        fn read_from(buf: &mut &[u8]) -> Option<Self> {
            if buf.len() < 1 {
                return None;
            }
            let v = buf[0];
            *buf = &buf[1..];
            Some(v)
        }
    }
    impl SliceRead for i8 {
        fn read_from(buf: &mut &[u8]) -> Option<Self> {
            if buf.len() < 1 {
                return None;
            }
            let v = buf[0] as i8;
            *buf = &buf[1..];
            Some(v)
        }
    }
    macro_rules! le_int_slice_io { ($($t:ty),*) => { $(
        impl SliceWrite for $t { fn write_to(&self, buf: &mut [u8]) -> usize {
            const N: usize = std::mem::size_of::<$t>(); buf[0..N].copy_from_slice(&self.to_le_bytes()); N } }
        impl SliceRead for $t { fn read_from(buf: &mut &[u8]) -> Option<Self> {
            const N: usize = std::mem::size_of::<$t>(); if buf.len() < N { return None; }
            let (b, rest) = buf.split_at(N); *buf = rest; Some(<$t>::from_le_bytes(b.try_into().unwrap())) } } )* }; }
    le_int_slice_io!(u128, i128, u64, i64, u32, i32, u16, i16);
    impl<const N: usize> SliceRead for [u8; N] {
        fn read_from(buf: &mut &[u8]) -> Option<Self> {
            if buf.len() < N {
                return None;
            }
            let (b, rest) = buf.split_at(N);
            *buf = rest;
            Some(b.try_into().unwrap())
        }
    }
    #[inline]
    pub fn store_u64(buf: &mut [u8], value: u64) {
        debug_assert!(buf.len() == 8);
        buf[..8].copy_from_slice(&value.to_le_bytes());
    }
    #[inline]
    pub fn load_u64(buf: &[u8]) -> u64 {
        debug_assert!(buf.len() == 8);
        u64::from_le_bytes(buf[..8].try_into().unwrap())
    }
    #[inline]
    pub fn store_u48(buf: &mut [u8], value: u64) {
        debug_assert!(buf.len() == 6);
        buf.copy_from_slice(&value.to_le_bytes()[..6]);
    }
    #[inline]
    pub fn load_u48(buf: &[u8]) -> u64 {
        debug_assert!(buf.len() == 6);
        let mut tmp = [0u8; 8];
        tmp[..6].copy_from_slice(buf);
        u64::from_le_bytes(tmp)
    }
    #[inline]
    pub fn store_u32(buf: &mut [u8], value: u32) {
        debug_assert!(buf.len() == 4);
        buf.copy_from_slice(&value.to_le_bytes()[..4]);
    }
    #[inline]
    pub fn load_u32(buf: &[u8]) -> u32 {
        debug_assert!(buf.len() == 4);
        let mut tmp = [0u8; 4];
        tmp[..4].copy_from_slice(buf);
        u32::from_le_bytes(tmp)
    }
    #[inline]
    pub fn store_u24(buf: &mut [u8], value: u32) {
        debug_assert!(buf.len() == 3);
        buf.copy_from_slice(&value.to_le_bytes()[..3]);
    }
    #[inline]
    pub fn load_u24(buf: &[u8]) -> u32 {
        debug_assert!(buf.len() == 3);
        let mut tmp = [0u8; 4];
        tmp[..3].copy_from_slice(buf);
        u32::from_le_bytes(tmp)
    }
    #[inline]
    pub fn store_u16(buf: &mut [u8], value: u16) {
        debug_assert!(buf.len() == 2);
        buf.copy_from_slice(&value.to_le_bytes()[..2]);
    }
    #[inline]
    pub fn load_u16(buf: &[u8]) -> u16 {
        debug_assert!(buf.len() == 2);
        let mut tmp = [0u8; 2];
        tmp[..2].copy_from_slice(buf);
        u16::from_le_bytes(tmp)
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct BytesPerSecond(pub u64);
    impl BytesPerSecond {
        const KIB: u64 = 1024;
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * 1024 * 1024;
        const TIB: u64 = 1024 * 1024 * 1024 * 1024;
        pub fn best_unit(bps: u64) -> (u64, &'static str) {
            if bps >= Self::TIB {
                (Self::TIB, "TiB/s")
            } else if bps >= Self::GIB {
                (Self::GIB, "GiB/s")
            } else if bps >= Self::MIB {
                (Self::MIB, "MiB/s")
            } else if bps >= Self::KIB {
                (Self::KIB, "KiB/s")
            } else {
                (1, "B/s")
            }
        }
        pub fn format_value(value: u64, unit: u64) -> (u64, u64) {
            let scaled = (value.saturating_mul(100) + unit / 2) / unit;
            (scaled / 100, scaled % 100)
        }
    }
    impl std::fmt::Display for BytesPerSecond {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let bps = self.0;
            let (unit, suffix) = Self::best_unit(bps);
            if unit == 1 {
                return write!(f, "{} {}", bps, suffix);
            }
            let (whole, frac) = Self::format_value(bps, unit);
            if frac == 0 {
                write!(f, "{} {}", whole, suffix)
            } else if whole >= 10 {
                let one_decimal = (bps.saturating_mul(10) + unit / 2) / unit;
                write!(f, "{}.{:01} {}", one_decimal / 10, one_decimal % 10, suffix)
            } else {
                write!(f, "{}.{:02} {}", whole, frac, suffix)
            }
        }
    }
    impl std::fmt::Debug for BytesPerSecond {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_tuple("BytesPerSecond")
                .field(&format_args!("{}", self))
                .field(&self.0)
                .finish()
        }
    }
    pub use crate::crypto::noise;
    pub(crate) fn crypto_random() -> Result<zeroize::Zeroizing<[u8; 32]>, noise::Error> {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        crate::platform::fill_random(&mut *bytes).map_err(|_| noise::Error::Rng)?;
        Ok(bytes)
    }
    #[doc(hidden)]
    pub fn noise_initiator(
        protocol: &str,
        prologue: &[u8],
        private: &[u8],
        remote: &[u8],
    ) -> Result<noise::HandshakeState, noise::Error> {
        noise::HandshakeState::initiator(protocol, prologue, private, remote)
    }
    pub(crate) fn noise_initiator_with(
        protocol: &str,
        prologue: &[u8],
        s: &noise::StaticKey,
        remote: &[u8],
    ) -> Result<noise::HandshakeState, noise::Error> {
        noise::HandshakeState::initiator_with(protocol, prologue, s, remote)
    }
    pub(crate) fn noise_responder_with(
        protocol: &str,
        prologue: &[u8],
        s: &noise::StaticKey,
    ) -> Result<noise::HandshakeState, noise::Error> {
        noise::HandshakeState::responder_with(protocol, prologue, s)
    }
}
