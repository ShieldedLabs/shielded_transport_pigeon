#![allow(unsafe_code)]
#![allow(
    unused_variables,
    unused_mut,
    unused_imports,
    unused_macros,
    unused_assignments
)]
use crate::{blake3, helpers::noise};
pub use crate::startup::DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND;
use crate::startup::network_charge;
use std::collections::{HashMap, VecDeque};
// magic1 dispatches an entire handshake/address-material interpretation, not just a hash/cipher suite. The current
// implementations below remain hardcoded two-flight Noise IK with raw 32-byte X25519 address keys.
// A future selector may use address material such as a key hash and a different number/size of flights; it must specify
// resolution, transcript authentication, bounded chunking/reassembly, and immutable flight retransmission. Completion
// must supply authenticated peer identity, transcript binding and directional packet protection satisfying the
// full-nonce/rekey contract below. This is a design boundary, not an implemented handshake trait, PQ scheme or
// discovery. Bit zero of each six-byte selector must be one for ClientHello dispatch.
pub const CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b: u64 = 0xa91a_aca6_f0f9;
// 0x1f34_a6ae_39ab was the developer-plaintext selector, removed in 9.0.0. It is reserved: never
// reused, and a hello carrying it is dropped silently like any unknown selector.
/// pqIK3 post-quantum handshake (docs/PQ_HANDSHAKE.md). Its handshake datagrams use
/// selectors magic1 + 2i (ClientHello fragments) and magic1 + 60 (KeyFetchRequest),
/// all odd, so the IK selector tests never see them. Connected packets are
/// the same AEAD format as IK. `crypto_string_from_connect_magic1` deliberately
/// returns None for it: no Noise pattern string describes it.
pub const CONNECT_MAGIC1_PQ3: u64 = crate::pq3::MAGIC1;
pub fn crypto_string_from_connect_magic1(magic: u64) -> Option<&'static str> {
    match magic {
        CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b => {
            Some("Noise_IK_25519_ChaChaPoly_BLAKE2b")
        }
        _ => None,
    }
}
pub const PROTOCOL_VERSION: u16 = 6;
/// Most application IDs a configured list may hold (the pqIK3 offer's slot count).
pub const MAX_APPLICATION_PROTOCOLS: usize = PQ_MAX_APPLICATION_PROTOCOLS;
/// Noise IK offer slots. An IK initiator with a longer list fails its connect.
pub const IK_MAX_APPLICATION_PROTOCOLS: usize = 32;
/// pqIK3 offer slots (docs/PQ_HANDSHAKE.md §3.3).
pub const PQ_MAX_APPLICATION_PROTOCOLS: usize = 64;
/// Noise IK magic2 offer: count byte + 32 LE u64 slots = 257 bytes.
pub const MAGIC2_BLOCK_SIZE: usize = 1 + IK_MAX_APPLICATION_PROTOCOLS * 8;
/// pqIK3 magic2 offer: count byte + 64 LE u64 slots = 513 bytes.
pub const PQ_MAGIC2_BLOCK_SIZE: usize = 1 + PQ_MAX_APPLICATION_PROTOCOLS * 8;
const _: () = assert!(MAGIC2_BLOCK_SIZE == 257);
const _: () = assert!(PQ_MAGIC2_BLOCK_SIZE == 513 && PQ_MAGIC2_BLOCK_SIZE == crate::pq3::OFFER_LEN);
const SERVER_HELLO_PAYLOAD_LEN: usize = 8;
pub const MAGIC2_APP_CROSSLINK: u64 = 0x8944_4182_b302_528e;
/// Cursus application discriminator. Generic STP still defaults to Crosslink.
pub const MAGIC2_APP_CURSUS: u64 = 0xeb4c_b1b1_136a_9855;
const DEFAULT_APPLICATION_PROTOCOLS: &[u64] = &[MAGIC2_APP_CROSSLINK];
/// An application list must have 1..=64 distinct, nonzero IDs. Zero remains the
/// invalid/unnegotiated discriminator; unused wire slots are also zero. A Noise IK
/// initiator additionally needs at most 32 (`IK_MAX_APPLICATION_PROTOCOLS`).
pub fn validate_application_protocols(protocols: &[u64]) -> bool {
    (1..=MAX_APPLICATION_PROTOCOLS).contains(&protocols.len())
        && protocols
            .iter()
            .enumerate()
            .all(|(i, id)| *id != 0 && !protocols[..i].contains(id))
}
/// Fixed-size offer of `(B - 1) / 8` slots in client preference order, or None when
/// the list is invalid or does not fit.
fn build_magic2_offer<const B: usize>(protocols: &[u64]) -> Option<[u8; B]> {
    if !validate_application_protocols(protocols) || protocols.len() > (B - 1) / 8 {
        return None;
    }
    let mut block = [0u8; B];
    block[0] = protocols.len() as u8;
    for (slot, id) in block[1..].chunks_exact_mut(8).zip(protocols) {
        store_u64(slot, *id);
    }
    Some(block)
}
/// Build the Noise IK 257-byte offer in client preference order. Panics on an invalid
/// list or more than 32 IDs (never truncates).
pub fn build_magic2_client_block_with_protocols(protocols: &[u64]) -> [u8; MAGIC2_BLOCK_SIZE] {
    build_magic2_offer(protocols)
        .expect("Noise IK application_protocols must contain 1..=32 distinct nonzero IDs")
}
pub fn build_magic2_client_block() -> [u8; MAGIC2_BLOCK_SIZE] {
    build_magic2_client_block_with_protocols(DEFAULT_APPLICATION_PROTOCOLS)
}
/// Build the pqIK3 513-byte offer in client preference order. Panics on an invalid list.
pub fn build_pq_magic2_client_block_with_protocols(
    protocols: &[u64],
) -> [u8; PQ_MAGIC2_BLOCK_SIZE] {
    build_magic2_offer(protocols)
        .expect("application_protocols must contain 1..=64 distinct nonzero IDs")
}
/// Shared offer check for `slots` slots: count 1..=slots, offered IDs nonzero and
/// distinct, unused slots zero. Returns the first offered ID supported locally.
fn negotiate_magic2_offer(
    client_block: &[u8],
    slots: usize,
    protocols: &[u64],
) -> Option<u64> {
    if client_block.len() != 1 + slots * 8 || !validate_application_protocols(protocols) {
        return None;
    }
    let count = client_block[0] as usize;
    if count == 0 || count > slots {
        return None;
    }
    let mut offered = [0u64; PQ_MAX_APPLICATION_PROTOCOLS];
    for (i, slot) in client_block[1..].chunks_exact(8).enumerate() {
        let id = load_u64(slot);
        if i < count {
            offered[i] = id;
        } else if id != 0 {
            return None;
        }
    }
    if !validate_application_protocols(&offered[..count]) {
        return None;
    }
    offered[..count]
        .iter()
        .copied()
        .find(|id| protocols.contains(id))
}
/// Noise IK: choose the first client-offered ID supported locally, never server order.
/// Invalid configuration or malformed offers (including duplicates) are rejected.
pub fn negotiate_magic2_with_protocols(client_block: &[u8], protocols: &[u64]) -> Option<u64> {
    negotiate_magic2_offer(client_block, IK_MAX_APPLICATION_PROTOCOLS, protocols)
}
/// pqIK3: the same rules over the 513-byte, 64-slot offer.
pub fn negotiate_pq_magic2_with_protocols(client_block: &[u8], protocols: &[u64]) -> Option<u64> {
    negotiate_magic2_offer(client_block, PQ_MAX_APPLICATION_PROTOCOLS, protocols)
}
pub fn negotiate_magic2(client_block: &[u8]) -> Option<u64> {
    negotiate_magic2_with_protocols(client_block, DEFAULT_APPLICATION_PROTOCOLS)
}
/// Check a server choice against the exact configured offer.
pub fn validate_magic2_with_protocols(magic2: u64, protocols: &[u64]) -> bool {
    validate_application_protocols(protocols) && protocols.contains(&magic2)
}
pub fn validate_magic2(magic2: u64) -> bool {
    validate_magic2_with_protocols(magic2, DEFAULT_APPLICATION_PROTOCOLS)
}
pub const fn total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(
    magic: u64,
) -> Option<usize> {
    match magic {
        CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b => Some(CONNECTED_HEADER_SIZE + 16),
        CONNECT_MAGIC1_PQ3 => Some(CONNECTED_HEADER_SIZE + 16),
        _ => None,
    }
}
/// Prefix (2), low 31 counter bits plus directional key-phase parity (4).
pub const CONNECTED_HEADER_SIZE: usize = 6;
const REKEY_AGE_NS: u64 = 600_000_000_000;
const PREVIOUS_KEY_NS: u64 = 10_000_000_000;
pub const STP_FRAGMENT_HEADER_SIZE: usize = 15;
const STP_WHOLE_HEADER_SIZE: usize = 3;
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WireFrame<'a> {
    Whole(&'a [u8]),
    Plain {
        fin: bool,
        id: u64,
        offset: u32,
        data: &'a [u8],
    },
    Fec {
        kind: u64,
        id: u64,
        block_id: u32,
        message_len: usize,
        block_bytes: usize,
        segment: Option<FecSegment>,
        data: &'a [u8],
    },
    Unknown,
}
// Frozen duplication policy: first-kind prefix flags. Canonical packet identity is the original data nonce; a copy MUST
// use the immediately following data nonce. Both retain full independent authenticated nonces/ACKs/CE/loss accounting.
const TARGET_DUP_ORIGINAL: u8 = 0x10;
const TARGET_DUP_COPY: u8 = 0x20;
fn target_dup_kind(kind: u8) -> Option<(u8, bool)> {
    let base = kind & 0x0f;
    ((1..=6).contains(&base) && matches!(kind & 0xf0, TARGET_DUP_ORIGINAL | TARGET_DUP_COPY))
        .then_some((base, kind & 0xf0 == TARGET_DUP_COPY))
}
fn target_dup_counts(payload: &[u8]) -> (u64, bool) {
    let mut p = payload;
    let mut messages = 0;
    let mut fec = false;
    while let Some((frame, n)) = read_frame(p) {
        match frame {
            WireFrame::Whole(_) => messages += 1,
            WireFrame::Fec { .. } => fec = true,
            _ => {}
        }
        p = &p[n..];
    }
    (messages, fec)
}
fn target_is_copy(_payload: &[u8]) -> bool {
    {
        return _payload
            .first()
            .and_then(|&k| target_dup_kind(k))
            .is_some_and(|(_, copy)| copy);
    }
}
/// Lazy 64 KiB replay history, 262144 canonical data positions, same bound as physical replay. Below its watermark
/// identities are permanently stale (not forgotten/reopened), so even arbitrarily skewed copies cannot redeliver.
fn target_dup_receive(
    history: &mut Option<Box<crate::sequence::ReceiveSequences>>,
    nonce: u64,
    payload: &[u8],
) -> bool {
    let Some((_, copy)) = payload.first().and_then(|&k| target_dup_kind(k)) else {
        return true;
    };
    let Some(canonical) = nonce.checked_sub(u64::from(copy)) else {
        return false;
    };
    history
        .get_or_insert_with(|| Box::new(Default::default()))
        .commit(canonical)
}
/// Atomically admit all packed wholes before committing their canonical nonce. A memory-erased original cannot poison
/// the copy's later admission. Only whole delivery is suppressed: FEC/plain frames retain their existing identity dedup
/// and may still use the second packet to recover a resource-erased first arrival.
fn target_dup_prepare(
    history: &mut Option<Box<crate::sequence::ReceiveSequences>>,
    nonce: u64,
    payload: &[u8],
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
) -> (bool, VecDeque<crate::receive_memory::Reservation>, bool) {
    let mut reservations = VecDeque::new();
    let Some((_, copy)) = payload.first().and_then(|&k| target_dup_kind(k)) else {
        return (false, reservations, false);
    };
    let Some(canonical) = nonce.checked_sub(u64::from(copy)) else {
        return (true, reservations, false);
    };
    if history.as_ref().is_some_and(|h| !h.fresh(canonical)) {
        return (true, reservations, false);
    }
    let mut p = payload;
    while let Some((frame, n)) = read_frame(p) {
        if let WireFrame::Whole(data) = frame {
            let Some(r) = budget.reserve(data.len() + 256) else {
                return (true, VecDeque::new(), true);
            };
            reservations.push_back(r);
        }
        p = &p[n..];
    }
    (
        !target_dup_receive(history, nonce, payload),
        reservations,
        false,
    )
}
pub(crate) fn read_frame(payload: &[u8]) -> Option<(WireFrame<'_>, usize)> {
    let kind = *payload.first()?;
    let kind = target_dup_kind(kind).map_or(kind, |(base, _)| base);
    if kind == 255 {
        return None;
    }
    let len = u16::from_le_bytes(payload.get(1..3)?.try_into().ok()?) as usize;
    let end = 3usize.checked_add(len)?;
    let body = payload.get(3..end)?;
    let frame = match kind {
        1 => WireFrame::Whole(body),
        2 | 3 => WireFrame::Plain {
            fin: kind == 3,
            id: load_u64(body.get(..8)?),
            offset: load_u32(body.get(8..12)?),
            data: body.get(12..)?,
        },
        4 | 5 | 6 => {
            let segment = if kind == 6 {
                Some(FecSegment {
                    root: load_u64(body.get(18..26)?),
                    total: load_u32(body.get(26..30)?),
                    offset: load_u32(body.get(30..34)?),
                })
            } else {
                None
            };
            WireFrame::Fec {
                kind: match kind {
                    4 => STP_EXT_KIND_FEC,
                    5 => STP_EXT_KIND_GROUPED_FEC,
                    _ => STP_EXT_KIND_SEGMENT_FEC,
                },
                id: load_u64(body.get(..8)?),
                block_id: load_u32(body.get(8..12)?),
                message_len: load_u32(body.get(12..16)?) as usize,
                block_bytes: load_u16(body.get(16..18)?) as usize,
                segment,
                data: body.get(if kind == 6 { 34 } else { 18 }..)?,
            }
        }
        _ => WireFrame::Unknown,
    };
    Some((frame, end))
}
/// PQ (`CONNECT_MAGIC1_PQ3`) FEC symbol frame header sizes, including kind and L (PROTOCOL.md, "PQ FEC").
pub const STP_PQ_FEC_HEADER_SIZE: usize = 20;
pub const STP_PQ_SEGMENT_FEC_HEADER_SIZE: usize = 29;
/// `read_frame` for a PQ connection: kinds 1-3 as on IK; kinds 4 and 6 use the PQ symbol layout; kind 5 and
/// anything else is unknown. A kind 6 frame's unit offset and length are derived from its unit index.
pub(crate) fn read_frame_pq(payload: &[u8]) -> Option<(WireFrame<'_>, usize)> {
    let kind = *payload.first()?;
    let base = target_dup_kind(kind).map_or(kind, |(base, _)| base);
    if !matches!(base, 4 | 6) {
        return read_frame(payload).map(|(f, n)| match f {
            WireFrame::Fec { .. } => (WireFrame::Unknown, n),
            f => (f, n),
        });
    }
    let len = u16::from_le_bytes(payload.get(1..3)?.try_into().ok()?) as usize;
    let end = 3usize.checked_add(len)?;
    let body = payload.get(3..end)?;
    let id = load_u64(body.get(..8)?);
    let block_id = load_u32(body.get(8..12)?);
    let frame = if base == 4 {
        let code = *body.get(16)?;
        match crate::fec_pq::symbol_from_code(code) {
            Some(block_bytes) => WireFrame::Fec {
                kind: STP_EXT_KIND_FEC,
                id,
                block_id,
                message_len: load_u32(body.get(12..16)?) as usize,
                block_bytes,
                segment: None,
                data: body.get(17..)?,
            },
            None => WireFrame::Unknown,
        }
    } else {
        let code = *body.get(12)?;
        let root = load_u64(body.get(13..21)?);
        let total = load_u32(body.get(21..25)?);
        let index = *body.get(25)? as usize;
        let data = body.get(26..)?;
        match (
            crate::fec_pq::symbol_from_code(code),
            crate::fec_pq::unit_extent(total as usize, index),
        ) {
            (Some(block_bytes), Some((offset, unit_len))) => WireFrame::Fec {
                kind: STP_EXT_KIND_SEGMENT_FEC,
                id,
                block_id,
                message_len: unit_len,
                block_bytes,
                segment: Some(FecSegment { root, total, offset: offset as u32 }),
                data,
            },
            _ => WireFrame::Unknown,
        }
    };
    Some((frame, end))
}
pub const fn max_single_datagram_message_size(magic: u64) -> Option<usize> {
    match total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(magic) {
        Some(overhead) => Some(
            ASSUMED_UDP_PAYLOAD_SIZE_WITH_GUARANTEED_DELIVERY - overhead - STP_WHOLE_HEADER_SIZE,
        ),
        None => None,
    }
}
pub const MIN_SECRET_KEY_SIZE: usize = 32;
pub const MIN_PUBLIC_KEY_SIZE: usize = 32;
pub const MAX_SECRET_KEY_SIZE: usize = 8000;
pub const MAX_PUBLIC_KEY_SIZE: usize = 8000;
/// Generates a new identity using STP's default handshake, pqIK3.
/// Use `new_keypair_from_connect_magic1` to explicitly select Noise IK.
pub fn new_keypair() -> Option<IdentityKeyPair> {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3)
}

pub fn new_keypair_from_connect_magic1(magic1: u64) -> Option<IdentityKeyPair> {
    if magic1 == CONNECT_MAGIC1_PQ3 {
        let seed = crate::helpers::crypto_random().ok()?;
        return new_keypair_from_connect_magic1_with_seed(magic1, *seed);
    }
    if let Some(crypto_string) = crypto_string_from_connect_magic1(magic1) {
        let private = crate::helpers::crypto_random().ok()?;
        let public =
            curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*private).to_bytes();
        Some(IdentityKeyPair {
            magic1,
            private: private.to_vec(),
            public: public.to_vec(),
            pq: None,
        })
    } else {
        None
    }
}
pub fn new_keypair_from_connect_magic1_with_seed(
    magic1: u64,
    seed: [u8; 32],
) -> Option<IdentityKeyPair> {
    let seed = zeroize::Zeroizing::new(seed);
    if magic1 == CONNECT_MAGIC1_PQ3 {
        let mut rng = crate::crypto::rng::ChaCha20Rng::from_seed(*seed);
        let mut identity_seed = zeroize::Zeroizing::new([0u8; crate::pq3::IDENTITY_SEED_LEN]);
        rng.fill_bytes(&mut *identity_seed);
        return Some(new_pq_keypair_from_identity_seed(&identity_seed));
    }
    if let Some(crypto_string) = crypto_string_from_connect_magic1(magic1) {
        let mut rng = crate::crypto::rng::ChaCha20Rng::from_seed(*seed);
        let mut private = zeroize::Zeroizing::new([0; 32]);
        rng.fill_bytes(&mut *private);
        let public =
            curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*private).to_bytes();
        Some(IdentityKeyPair {
            magic1,
            private: private.to_vec(),
            public: public.to_vec(),
            pq: None,
        })
    } else {
        None
    }
}
/// A pqIK3 identity from its 128-byte seed (X25519 private key, ML-KEM-768 d||z,
/// HQC-128 keygen seed; docs/PQ_HANDSHAKE.md §4.1). `private` holds that seed,
/// `public` the 32-byte BLAKE3 identity id, so STP addresses (`[ip]:port:magic1:id`),
/// connection prefixes and the simultaneous-initiation tie-break work unchanged.
/// The parsed key triplet and the 3457-byte public blob live in `pq`.
pub fn new_pq_keypair_from_identity_seed(
    seed: &[u8; crate::pq3::IDENTITY_SEED_LEN],
) -> IdentityKeyPair {
    let identity = crate::pq3::IdentityKeyPair::from_seed(seed);
    IdentityKeyPair {
        magic1: CONNECT_MAGIC1_PQ3,
        private: seed.to_vec(),
        public: identity.id().to_vec(),
        pq: Some(PqIdentity(std::sync::Arc::new(identity))),
    }
}
/// The parsed pqIK3 private key triplet of an `IdentityKeyPair` (shared, never copied).
/// Equality and hashing are by the 32-byte identity id.
#[derive(Clone)]
pub struct PqIdentity(pub(crate) std::sync::Arc<crate::pq3::IdentityKeyPair>);
impl PqIdentity {
    pub fn id(&self) -> &[u8; 32] {
        self.0.id()
    }
    pub fn public_key_blob(&self) -> &[u8; crate::pq_wire::BLOB_LEN] {
        self.0.public_key_blob()
    }
}
impl PartialEq for PqIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.0.id() == other.0.id()
    }
}
impl Eq for PqIdentity {}
impl std::hash::Hash for PqIdentity {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.id().hash(state)
    }
}
impl std::fmt::Debug for PqIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PqIdentity(")?;
        fmt_byte_str(f, self.0.id())?;
        write!(f, ")")
    }
}
pub fn b64(s: &[u8]) -> String {
    crate::encoding::encode(s)
}
pub fn fmt_magic1_pubkey_b64(magic1: u64, key: &Vec<u8>) -> String {
    let mut tmp = Vec::with_capacity(8 + key.len());
    tmp.extend_from_slice(&magic1.to_le_bytes()[..6]);
    tmp.extend_from_slice(&key);
    b64(&tmp)
}
#[derive(Clone, Hash, Eq, Ord, PartialEq, PartialOrd)]
pub struct STPAddress {
    pub ip: Ipv6Addr,
    pub port: u16,
    pub magic1: u64,
    pub key: Vec<u8>,
}
impl STPAddress {
    pub fn is_ipv4(&self) -> bool {
        self.ip.to_ipv4_mapped().is_some()
    }
    pub fn is_ipv6(&self) -> bool {
        self.ip.to_ipv4_mapped().is_none()
    }
    pub fn from(ip: Ipv6Addr, port: u16, kp: &IdentityKeyPair) -> Self {
        Self {
            ip,
            port,
            magic1: kp.magic1,
            key: kp.public.clone(),
        }
    }
    pub fn connection_key(&self) -> ConnectionKey {
        ConnectionKey::from(self)
    }
    pub fn parse(addr: &str) -> Option<STPAddress> {
        let addr = addr.strip_prefix('[')?;
        let (ip_str, rest) = addr.split_once("]:")?;
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let mut parts = rest.splitn(3, ':');
        let port: u16 = parts.next()?.parse().ok()?;
        let b64_magic1 = parts.next()?;
        if b64_magic1.contains('=') {
            return None;
        }
        let b64_key = parts.next()?;
        if b64_key.contains('=') {
            return None;
        }
        let magic1_bytes = crate::encoding::decode(b64_magic1)?;
        if magic1_bytes.len() != 6 {
            return None;
        }
        let key = crate::encoding::decode(b64_key)?;
        if key.len() < MIN_PUBLIC_KEY_SIZE || key.len() > MAX_PUBLIC_KEY_SIZE {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[..6].copy_from_slice(&magic1_bytes);
        let magic1 = u64::from_le_bytes(buf);
        if magic1 & 1 == 0 {
            return None;
        }
        Some(STPAddress {
            ip,
            port,
            magic1,
            key,
        })
    }
    pub fn to_connection_key(&self) -> ConnectionKey {
        self.into()
    }
}
impl Default for STPAddress {
    fn default() -> Self {
        Self {
            ip: Ipv6Addr::UNSPECIFIED,
            port: 0,
            magic1: 0,
            key: Vec::default(),
        }
    }
}
impl std::fmt::Debug for STPAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(
            f,
            "[{:?}]:{}:{}:{}",
            self.ip,
            self.port,
            b64(&self.magic1.to_le_bytes()[..6]),
            b64(&self.key)
        )
    }
}
pub fn fmt_byte_str(f: &mut std::fmt::Formatter<'_>, bytes: &[u8]) -> std::fmt::Result {
    let n = usize::min(bytes.len(), f.precision().unwrap_or(bytes.len()));
    for i in 0..n {
        write!(f, "{:02x}", bytes[i])?;
    }
    Ok(())
}
pub fn fmt_byte_str_rev(f: &mut std::fmt::Formatter<'_>, bytes: &[u8]) -> std::fmt::Result {
    let n = usize::min(bytes.len(), f.precision().unwrap_or(bytes.len()));
    for i in 0..n {
        write!(f, "{:02x}", bytes[n - (i + 1)])?;
    }
    Ok(())
}
pub fn fmt_prefixed_byte_str(
    f: &mut std::fmt::Formatter<'_>,
    pre: &str,
    bytes: &[u8],
) -> std::fmt::Result {
    write!(f, "{}", pre)?;
    fmt_byte_str(f, bytes)
}
pub fn fmt_prefixed_byte_str_rev(
    f: &mut std::fmt::Formatter<'_>,
    pre: &str,
    bytes: &[u8],
) -> std::fmt::Result {
    write!(f, "{}", pre)?;
    fmt_byte_str_rev(f, bytes)
}
impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "IdentityKeyPair {{ magic1: {}, private: REDACTED, public: \"",
            self.magic1
        )?;
        fmt_byte_str(f, &self.public)?;
        write!(f, "\" }}")
    }
}
// Clones are needed by pumps/replacement associations. Every owned copy erases
// its private allocation on drop; the application's original stays usable.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdentityKeyPair {
    pub magic1: u64,
    /// IK: the X25519 private key. pqIK3: the 128-byte identity seed.
    pub private: Vec<u8>,
    /// IK: the X25519 public key. pqIK3: the 32-byte BLAKE3 identity id.
    pub public: Vec<u8>,
    /// pqIK3 only: the parsed key triplet and public blob.
    pub pq: Option<PqIdentity>,
}
impl IdentityKeyPair {
    /// The 3457-byte pqIK3 public key blob that KeyFetch serves, if this is a PQ identity.
    pub fn pq_public_key_blob(&self) -> Option<&[u8; crate::pq_wire::BLOB_LEN]> {
        self.pq.as_ref().map(|pq| pq.public_key_blob())
    }
}
impl zeroize::Zeroize for IdentityKeyPair {
    fn zeroize(&mut self) {
        // Vec::zeroize also wipes spare capacity before clearing the length.
        zeroize::Zeroize::zeroize(&mut self.private);
    }
}
impl Drop for IdentityKeyPair {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}
impl std::fmt::Display for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(
            f,
            "magic1: {} sk: REDACTED pk: {}",
            b64(&self.magic1.to_le_bytes()[..6]),
            b64(&self.public)
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionKey {
    pub ip: Ipv6Addr,
    pub port: u16,
    pub key_15_bits: u16,
}
impl ConnectionKey {
    pub fn is_ipv4(&self) -> bool {
        self.ip.to_ipv4_mapped().is_some()
    }
    pub fn is_ipv6(&self) -> bool {
        self.ip.to_ipv4_mapped().is_none()
    }
}
impl From<&STPAddress> for ConnectionKey {
    fn from(a: &STPAddress) -> Self {
        Self {
            ip: a.ip,
            port: a.port,
            key_15_bits: load_u16(&a.key[0..2]) << 1,
        }
    }
}
impl Default for ConnectionKey {
    fn default() -> Self {
        Self {
            ip: Ipv6Addr::UNSPECIFIED,
            port: 0,
            key_15_bits: 0,
        }
    }
}
impl SliceWrite for ConnectionKey {
    fn write_to(&self, buf: &mut [u8]) -> usize {
        let mut o = 0;
        o += self.ip.octets().write_to(&mut buf[o..]);
        o += self.port.write_to(&mut buf[o..]);
        o += self.key_15_bits.write_to(&mut buf[o..]);
        o
    }
}
impl SliceRead for ConnectionKey {
    fn read_from(buf: &mut &[u8]) -> Option<Self> {
        Some(Self {
            ip: Ipv6Addr::from(<[u8; 16]>::read_from(buf)?),
            port: SliceRead::read_from(buf)?,
            key_15_bits: SliceRead::read_from(buf)?,
        })
    }
}
#[derive(Debug)]
struct PackageAllocator {
    next: std::sync::atomic::AtomicU64,
    live: std::sync::Mutex<usize>,
    /// Startup retention id window (PROTOCOL.md, "Startup retention").
    window: std::sync::Mutex<IdWindow>,
}
/// The receiver keeps 1024 message identities and, once that many were admitted, retires its
/// lowest completed one for every new identity; an identity below the retired one that it never
/// saw is refused from then on. A startup-retained unit of which no symbol is acknowledged yet
/// may be such an identity, so the sender does not put more than `STARTUP_RETAIN_ID_WINDOW`
/// newer identities on the wire while one is outstanding.
#[derive(Debug, Default)]
struct IdWindow {
    /// Identities put on the wire so far (FEC units, segmented roots, chopped plain messages).
    started: u64,
    /// `started` at the start of each startup-retained unit with no symbol acknowledged yet.
    unseen: std::collections::BTreeSet<u64>,
    /// Startup-retained units alive (each holds its message identity lease).
    holding: usize,
    /// The stall time limit passed: the window no longer holds new identities back.
    lifted: bool,
}
impl IdWindow {
    fn open(&self) -> bool {
        self.lifted
            || self
                .unseen
                .first()
                .is_none_or(|&oldest| self.started - oldest < STARTUP_RETAIN_ID_WINDOW)
    }
}
/// One startup-retained FEC unit in the id window, from its start to its release.
#[derive(Debug)]
struct IdWindowEntry {
    allocator: std::sync::Arc<PackageAllocator>,
    unseen: Option<u64>,
}
impl IdWindowEntry {
    /// The receiver acknowledged a symbol of the unit: it holds the identity.
    fn seen(&mut self) {
        if let Some(ordinal) = self.unseen.take() {
            self.allocator.window.lock().unwrap().unseen.remove(&ordinal);
        }
    }
}
impl Drop for IdWindowEntry {
    fn drop(&mut self) {
        let mut w = self.allocator.window.lock().unwrap();
        if let Some(ordinal) = self.unseen.take() {
            w.unseen.remove(&ordinal);
        }
        w.holding -= 1;
    }
}
impl PackageAllocator {
    fn new() -> Self {
        Self {
            next: std::sync::atomic::AtomicU64::new(0),
            live: std::sync::Mutex::new(0),
            window: std::sync::Mutex::new(IdWindow::default()),
        }
    }
    fn load(&self, order: std::sync::atomic::Ordering) -> u64 {
        self.next.load(order)
    }
    /// One more identity goes on the wire; `retain` enters it into the id window.
    fn wire_start(self: &std::sync::Arc<Self>, retain: bool) -> Option<IdWindowEntry> {
        let mut w = self.window.lock().unwrap();
        let ordinal = w.started;
        w.started += 1;
        retain.then(|| {
            w.unseen.insert(ordinal);
            w.holding += 1;
            IdWindowEntry {
                allocator: self.clone(),
                unseen: Some(ordinal),
            }
        })
    }
    /// A new identity may go on the wire without passing a retained one the receiver never saw.
    fn window_open(&self) -> bool {
        self.window.lock().unwrap().open()
    }
    fn lift_window(&self) {
        self.window.lock().unwrap().lifted = true;
    }
    /// No identity is free and startup-retained units hold some of them.
    fn retention_full(&self) -> bool {
        *self.live.lock().unwrap() >= 1024 && self.window.lock().unwrap().holding != 0
    }
    fn allocate(self: &std::sync::Arc<Self>) -> Option<std::sync::Arc<PackageLease>> {
        let mut live = self.live.lock().unwrap();
        if *live >= 1024 {
            return None;
        }
        let id = self
            .next
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |n| n.checked_add(1),
            )
            .ok()?;
        *live += 1;
        Some(std::sync::Arc::new(PackageLease {
            allocator: self.clone(),
            id,
        }))
    }
}
#[derive(Debug)]
struct PackageLease {
    allocator: std::sync::Arc<PackageAllocator>,
    id: u64,
}
impl Drop for PackageLease {
    fn drop(&mut self) {
        *self.allocator.live.lock().unwrap() -= 1;
    }
}
#[derive(Debug, Default)]
struct ReceiveIndex {
    slots: std::collections::BTreeMap<u64, usize>,
    floor: u64,
    roles: Vec<Option<ReceiveRole>>,
    /// Per-slot admission snapshot (0 until the message stores its first
    /// content): a runtime receive-maximum change never retroactively refuses
    /// or extends a message already admitted. Reset with the slot's role.
    admitted: Vec<usize>,
    /// Live admission maximum set by `Control::SetReceiveMaximum`; 0 means the
    /// pump's configured initial maximum. Every new association (fresh,
    /// restart, replacement) starts from a fresh index, hence from 0.
    maximum: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiveRole {
    Plain,
    Root {
        total: u32,
    },
    Fec {
        message_len: usize,
        block_bytes: usize,
        segment: Option<FecSegment>,
    },
}
impl ReceiveIndex {
    fn get(&self, id: u64) -> Option<usize> {
        self.slots.get(&id).copied()
    }
    fn frame_is_stale(&self, frame: &WireFrame<'_>) -> bool {
        let stale = |id| id < self.floor && self.get(id).is_none();
        match frame {
            WireFrame::Plain { id, .. } => stale(*id),
            WireFrame::Fec { id, segment, .. } => {
                stale(*id) || segment.is_some_and(|s| stale(s.root))
            }
            _ => false,
        }
    }
    fn claim(&mut self, id: u64, role: ReceiveRole) -> bool {
        let Some(index) = self.get(id) else {
            return false;
        };
        match self.roles[index] {
            Some(old) => old == role,
            None => {
                self.roles[index] = Some(role);
                true
            }
        }
    }
    fn admit_at(
        &mut self,
        id: u64,
        plain: &mut [ReassemblySlot],
        fec: &mut [FecRecvSlot],
        now_ns: u64,
        grace_ns: u64,
    ) -> Option<usize> {
        if id == u64::MAX {
            return None;
        }
        if let Some(index) = self.get(id) {
            return Some(index);
        }
        if id < self.floor {
            return None;
        }
        let index = if self.slots.len() < plain.len() {
            self.slots.len()
        } else {
            let candidates = || self.slots.range(..id);
            let unused = |i: usize| {
                plain[i].reservation.is_none()
                    && plain[i].buf.is_empty()
                    && plain[i].received.is_empty()
                    && plain[i].segment_parts.is_none()
                    && !fec[i].in_use()
            };
            let last_active = |i: usize| plain[i].last_segment_ns.max(fec[i].last_active_ns());
            let (&retired, &index) = candidates()
                .find(|&(_, &i)| {
                    plain[i].completed || matches!(fec[i].state, FecRecvState::Done) || unused(i)
                })
                .or_else(|| {
                    candidates()
                        .filter(|&(_, &i)| now_ns.saturating_sub(last_active(i)) > grace_ns)
                        .min_by_key(|&(_, &i)| last_active(i))
                })?;
            self.slots.remove(&retired);
            self.floor = self.floor.max(retired.checked_add(1)?);
            if id < self.floor {
                return None;
            }
            plain[index] = ReassemblySlot::new();
            fec[index] = FecRecvSlot::default();
            index
        };
        if self.roles.len() <= index {
            self.roles.push(None);
        }
        self.roles[index] = None;
        if self.admitted.len() <= index {
            self.admitted.push(0);
        }
        self.admitted[index] = 0;
        self.slots.insert(id, index);
        Some(index)
    }
    /// The association's current admission maximum.
    fn current_maximum(&self, initial: usize) -> usize {
        if self.maximum != 0 {
            self.maximum
        } else {
            initial
        }
    }
    /// Admission maximum for a frame of message `id` (for a segmented unit,
    /// its root): the snapshot once that message stored content, else current.
    fn admission_maximum(&self, id: u64, initial: usize) -> usize {
        match self.get(id).map(|i| self.admitted[i]) {
            Some(snapshot) if snapshot != 0 => snapshot,
            _ => self.current_maximum(initial),
        }
    }
    /// Snapshot the admission maximum when message `id` stores content. A
    /// segmented unit inherits its root's snapshot; a root without one takes it.
    fn accept(&mut self, id: u64, root: Option<u64>, initial: usize) {
        let Some(index) = self.get(id) else {
            return;
        };
        if self.admitted[index] != 0 {
            return;
        }
        let root_index = root.and_then(|r| self.get(r));
        let value = root_index
            .map(|r| self.admitted[r])
            .filter(|&v| v != 0)
            .unwrap_or_else(|| self.current_maximum(initial));
        self.admitted[index] = value;
        if let Some(r) = root_index {
            if self.admitted[r] == 0 {
                self.admitted[r] = value;
            }
        }
    }
}
#[derive(Debug)]
struct RetentionQuota {
    byte_limit: usize,
    slot_limit: usize,
    used: std::sync::Mutex<(usize, usize)>,
}
impl RetentionQuota {
    fn new(count: usize) -> Self {
        Self {
            byte_limit: FEC_RETAIN_SOURCE_BYTES / count,
            slot_limit: FEC_RETAIN_SLOTS / count,
            used: std::sync::Mutex::new((0, 0)),
        }
    }
    fn acquire(
        self: &std::sync::Arc<Self>,
        bytes: usize,
    ) -> Option<std::sync::Arc<RetentionLease>> {
        let mut used = self.used.lock().unwrap();
        if bytes > self.byte_limit.saturating_sub(used.0) || used.1 >= self.slot_limit {
            return None;
        }
        used.0 += bytes;
        used.1 += 1;
        Some(std::sync::Arc::new(RetentionLease {
            quota: self.clone(),
            bytes,
        }))
    }
    /// An empty quota could hold `bytes`: waiting for room is not futile.
    fn fits(&self, bytes: usize) -> bool {
        bytes <= self.byte_limit && self.slot_limit != 0
    }
    fn has_room(&self, bytes: usize) -> bool {
        let used = self.used.lock().unwrap();
        bytes <= self.byte_limit.saturating_sub(used.0) && used.1 < self.slot_limit
    }
    fn used(&self) -> usize {
        self.used.lock().unwrap().0
    }
}
#[derive(Debug)]
struct RetentionLease {
    quota: std::sync::Arc<RetentionQuota>,
    bytes: usize,
}
impl Drop for RetentionLease {
    fn drop(&mut self) {
        let mut used = self.quota.used.lock().unwrap();
        used.0 -= self.bytes;
        used.1 -= 1;
    }
}
#[derive(Debug)]
struct MessageSendContext {
    current_dscp: Dscp,
    partial_send_slot: Option<(Vec<u8>, u32)>,
    send_package_id: u64,
    package_lease: Option<std::sync::Arc<PackageLease>>,
    fec_send_slot: Option<FecSendSlot>,
    p4_open: bool,
    p4_closing: bool,
    p4_sealed: bool,
    p4_tail_refreshed: bool,
    segmented_send: Option<SegmentedSend>,
    fec_retained: HashMap<u64, RetainedFecSlot>,
    retained_bytes: usize,
    rescue_ready: VecDeque<u64>,
    rescue_ready_count: usize,
    retained_next_prune_ns: u64,
    retained_last_prune_ns: u64,
    fec_rescue_package: Option<u64>,
    fec_suspended: Option<FecSendSlot>,
    slipstream_head: bool,
    slipstream_eligible: Option<bool>,
    slipstream_started: bool,
    logical_root: u64,
    logical_tag: u64,
    logical_len: usize,
    category_eligible: Option<bool>,
    budget_root: Option<std::sync::Arc<std::sync::Mutex<BudgetRoot>>>,
}
impl MessageSendContext {
    fn empty() -> Self {
        Self {
            current_dscp: Dscp::BestEffort,
            partial_send_slot: None,
            send_package_id: 0,
            package_lease: None,
            fec_send_slot: None,
            p4_open: false,
            p4_closing: false,
            p4_sealed: false,
            p4_tail_refreshed: false,
            segmented_send: None,
            fec_retained: HashMap::new(),
            retained_bytes: 0,
            rescue_ready: VecDeque::new(),
            rescue_ready_count: 0,
            retained_next_prune_ns: 0,
            retained_last_prune_ns: 0,
            fec_rescue_package: None,
            fec_suspended: None,
            slipstream_head: true,
            slipstream_eligible: None,
            slipstream_started: false,
            logical_root: 0,
            logical_tag: 0,
            logical_len: 0,
            category_eligible: None,
            budget_root: None,
        }
    }
    fn source_bytes(&self) -> usize {
        source_owner_bytes(
            self.partial_send_slot.as_ref(),
            self.segmented_send.as_ref(),
            self.fec_send_slot.as_ref(),
            self.fec_suspended.as_ref(),
            &self.fec_retained,
        )
    }
    fn owns_package(&self, package: u64) -> bool {
        self.send_package_id == package
            || self.fec_rescue_package == Some(package)
            || self.fec_retained.contains_key(&package)
    }
    fn swap(&mut self, q: &mut UnreliableSendBuffer) {
        macro_rules! swap { ($($f:ident),*) => { $(std::mem::swap(&mut self.$f, &mut q.$f);)* }; }
        swap!(
            current_dscp,
            partial_send_slot,
            send_package_id,
            package_lease,
            fec_send_slot,
            p4_open,
            p4_closing,
            p4_sealed,
            p4_tail_refreshed,
            segmented_send,
            fec_retained,
            retained_bytes,
            rescue_ready,
            rescue_ready_count,
            retained_next_prune_ns,
            retained_last_prune_ns,
            fec_rescue_package,
            fec_suspended,
            slipstream_head,
            slipstream_eligible,
            slipstream_started,
            logical_root,
            logical_tag,
            logical_len,
            category_eligible,
            budget_root
        );
    }
}
fn medium_duration_class(packets: u32, payload_len: usize, rate: u64, rtt: u64) -> &'static str {
    let duration = packets as u128 * payload_len as u128 * 1_000_000_000;
    let horizon = rtt as u128 * rate as u128;
    if packets == 0 || horizon == 0 {
        "other"
    } else if duration * 2 < horizon {
        "short"
    } else if duration > horizon.saturating_mul(2) {
        "long"
    } else {
        "eligible"
    }
}
fn p4_new_train(total: usize, offset: usize, payload: usize, cap: Option<usize>) -> (u32, u32) {
    if total <= payload.saturating_sub(STP_WHOLE_HEADER_SIZE) || offset >= total {
        return (0, 0);
    }
    let header = if cap.is_some() {
        STP_SEGMENT_FEC_HEADER_SIZE
    } else {
        STP_FEC_FRAGMENT_HEADER_SIZE
    };
    let Some(block) = payload.checked_sub(header).filter(|b| *b > 0) else {
        return (0, 0);
    };
    let rem = total - offset;
    let (count, short, long) = balanced_parts(rem, cap.unwrap_or(rem));
    let unit = |len| {
        crate::fec::MessageLayout::new(
            len,
            if cap.is_some() {
                segment_width(len, block)
            } else {
                block
            },
        )
        .map_or((0, 0), |l| {
            let k = l.k as u32;
            (k, l.round_plan(k.saturating_add(2.min(k))))
        })
    };
    let (k, n) = unit(short);
    let (long_k, long_n) = if long.1 == 0 { (0, 0) } else { unit(long.0) };
    let short_count = (count - long.1) as u32;
    (
        short_count * k + long.1 as u32 * long_k,
        short_count * n + long.1 as u32 * long_n,
    )
}
fn source_bonus(k: u64, percent: u32) -> u32 {
    (k * percent as u64).div_ceil(100) as u32
}
fn owner_remaining_packets(
    active: Option<&FecSendSlot>,
    suspended: Option<&FecSendSlot>,
    retained: &HashMap<u64, RetainedFecSlot>,
    giant: Option<&SegmentedSend>,
    payload: usize,
    initial: bool,
    percent: u32,
    bonus_eligible: bool,
) -> u32 {
    let mut packets = active
        .into_iter()
        .chain(suspended)
        .chain(retained.values().map(|r| &r.slot))
        .map(|f| {
            let n = if initial && f.repair_accounting.category_bonus > 0 {
                f.repair_accounting.unbonused_n
            } else {
                f.n
            };
            n.saturating_sub(f.next_id)
        })
        .sum::<u32>();
    if let Some(g) = giant {
        let plan = g.plan_ks.lock().unwrap();
        let (k, n) = p4_new_train(g.message.len(), g.offset, payload, Some(plan.cap));
        packets = packets.saturating_add(n);
        if !initial && bonus_eligible {
            let prefix_k: u64 = plan.started_k();
            packets = packets.saturating_add(
                source_bonus(prefix_k + k as u64, percent)
                    .saturating_sub(source_bonus(prefix_k, percent)),
            );
        }
    }
    packets
}
fn source_owner_bytes(
    plain: Option<&(Vec<u8>, u32)>,
    giant: Option<&SegmentedSend>,
    active: Option<&FecSendSlot>,
    suspended: Option<&FecSendSlot>,
    retained: &HashMap<u64, RetainedFecSlot>,
) -> usize {
    let mut seen = Vec::new();
    let mut bytes = plain.map_or(0, |(m, _)| m.capacity());
    let mut charge = |m: &std::sync::Arc<Vec<u8>>| {
        let ptr = std::sync::Arc::as_ptr(m);
        if !seen.contains(&ptr) {
            seen.push(ptr);
            bytes += m.capacity();
        }
    };
    if let Some(g) = giant {
        charge(&g.message);
    }
    for f in active
        .into_iter()
        .chain(suspended)
        .chain(retained.values().map(|r| &r.slot))
    {
        charge(&f.message);
    }
    bytes + giant.map_or(0, |g| g.message.len().saturating_sub(g.offset))
}
#[derive(Debug, Default)]
struct QueuedLedger {
    cell: Option<std::sync::Arc<crate::lockfree::Account>>,
    owned: u64,
    unretired: u64,
    staged: u64,
    owned_messages: usize,
    unretired_messages: usize,
    staged_messages: usize,
    staged_seq: u64,
    framed: Option<u64>,
    committed: Option<u64>,
}
impl QueuedLedger {
    fn admit(&mut self, charge: crate::lockfree::Charge) {
        let (cell, bytes) = charge.transfer();
        if self.owned == 0 && self.owned_messages == 0 {
            debug_assert_eq!(
                (
                    self.unretired,
                    self.staged,
                    self.unretired_messages,
                    self.staged_messages
                ),
                (0, 0, 0, 0)
            );
            self.cell = Some(cell);
        } else {
            assert!(
                self.cell
                    .as_ref()
                    .is_some_and(|c| std::sync::Arc::ptr_eq(c, &cell))
            );
        }
        self.owned += bytes;
        self.unretired += bytes;
        self.owned_messages += 1;
        self.unretired_messages += 1;
    }
    fn retire(&mut self, len: usize, message_finished: bool) {
        let bytes = (len as u64).min(self.unretired);
        // Reference-mode core work has no charge. Segment retirement releases a message permit
        // only for the final unit; rescue retransmissions never call retire.
        let messages = usize::from(message_finished && self.unretired_messages != 0);
        if bytes == 0 && messages == 0 {
            return;
        }
        self.unretired -= bytes;
        self.unretired_messages -= messages;
        match self.framed {
            Some(seq) if self.committed.is_none_or(|c| c < seq) => {
                self.staged += bytes;
                self.staged_messages += messages;
                self.staged_seq = self.staged_seq.max(seq);
            }
            _ => self.release(bytes, messages),
        }
    }
    fn commit(&mut self, seq: u64) {
        self.committed = Some(seq);
        if (self.staged != 0 || self.staged_messages != 0) && seq >= self.staged_seq {
            let bytes = std::mem::take(&mut self.staged);
            let messages = std::mem::take(&mut self.staged_messages);
            self.release(bytes, messages);
        }
    }
    fn release(&mut self, bytes: u64, messages: usize) {
        self.owned -= bytes;
        self.owned_messages -= messages;
        if let Some(cell) = &self.cell {
            cell.release(bytes, messages);
        }
        if self.owned == 0 && self.owned_messages == 0 {
            self.cell = None;
        }
    }
}
impl Drop for QueuedLedger {
    fn drop(&mut self) {
        self.release(self.owned, self.owned_messages);
    }
}
#[derive(Debug)]
pub struct UnreliableSendBuffer {
    /// PQ connection (`CONNECT_MAGIC1_PQ3`): multi-datagram messages use Wirehair V3 PQ units (`crate::fec_pq`).
    pq: bool,
    queued_ledger: QueuedLedger,
    /// What is left of the current send tick's FEC encode slice (`fec_encode_service`).
    fec_encode_budget: Option<crate::wirehair::EncodeBudget>,
    /// Next-segment encoders built ahead and used / dropped at `start_segment`.
    fec_prefetch_hits: u64,
    fec_prefetch_misses: u64,
    pub target_queue_size_us: u32,
    pub min_queue_size_bytes: u32,
    pub max_queue_size_bytes: u32,
    pub queue_bytes_filled: usize,
    pub message_queue: VecDeque<(Dscp, Vec<u8>)>,
    current_dscp: Dscp,
    packet_dscp: Option<Dscp>,
    target_dup_no_chop: bool,
    pub partial_send_slot: Option<(Vec<u8>, u32)>,
    pub send_package_id: u64,
    package_allocator: Option<std::sync::Arc<PackageAllocator>>,
    package_lease: Option<std::sync::Arc<PackageLease>>,
    pub current_bytes_per_second: u64,
    fec_capacity_overhead_ppm: u32,
    pub fec_send_slot: Option<FecSendSlot>,
    segmented_send: Option<SegmentedSend>,
    fec_adaptive: Option<crate::fec_adapt::FecAdaptiveState>,
    pub next_packet_seq: u64,
    fec_packet_tags: Option<PacketTags>,
    fec_retained: HashMap<u64, RetainedFecSlot>,
    retention_quota: std::sync::Arc<RetentionQuota>,
    retained_bytes: usize,
    p4_open: bool,
    p4_closing: bool,
    p4_sealed: bool,
    p4_tail_refreshed: bool,
    rescue_ready: VecDeque<u64>,
    rescue_ready_count: usize,
    retained_next_prune_ns: u64,
    retained_last_prune_ns: u64,
    fec_extra_packet_tags: HashMap<u64, Vec<u128>>,
    fec_rescue_package: Option<u64>,
    fec_suspended: Option<FecSendSlot>,
    fec_now_ns: u64,
    fec_rtt_ns: u64,
    tu_unresolved: bool,
    startup_geometry_guard: bool,
    /// The queue head waits for the startup trials (`pq_startup_geometry_hold`); while the guard is active it is
    /// not unsent data, like a message held back by startup retention.
    pq_geometry_held: bool,
    exposure: ExposureSnapshot,
    interleave_width: usize,
    interleave_parked: VecDeque<MessageSendContext>,
    interleave_last_packet: Option<u64>,
    /// The queue TU as a plaintext payload length (PROTOCOL.md "Queue TU"): the datagram size of
    /// every application-data datagram this queue frames. 0 until the queue first frames.
    queue_payload_len: usize,
    slipstream: bool,
    slipstream_head: bool,
    slipstream_eligible: Option<bool>,
    slipstream_turn_head: bool,
    slipstream_packet: Option<u64>,
    slipstream_classified: u64,
    slipstream_eligible_heads: u64,
    slipstream_head_packets: u64,
    slipstream_follow_packets: u64,
    slipstream_started: bool,
    logical_root: u64,
    logical_tag: u64,
    logical_len: usize,
    slipstream_info: SlipstreamInfo,
    slipstream_queue: usize,
    slipstream_payload_len: usize,
    category_bonus_percent: u32,
    category_eligible: Option<bool>,
    category_bonus_messages: u64,
    category_bonus_repairs: u64,
    event_repair_q: u32,
    event_root_latched: bool,
    event_repair: EventRepairInfo,
    event_sink: std::sync::Arc<EventSink>,
    commit_marks: std::collections::BTreeMap<u64, Vec<CommitMark>>,
    /// P4 tags of datagrams declared lost while their owner was known, keyed by the datagram that
    /// may still be acknowledged late: (tagged datagram, tags).
    p4_lost_tags: std::collections::BTreeMap<u64, (u64, Vec<u128>)>,
    /// P4 forget cap as of the latest send tick. A sealed unit's expiry is fixed from it at the
    /// seal and at each accepted send, not followed afterwards.
    p4_forget_hold_ns: u64,
    /// Latest time the P4 forget cap was applied.
    p4_now_ns: u64,
    /// Receipt state for the P4 forget cap, set at every send tick: (time positive receipts
    /// resumed after a silence, latest positive receipt). None before the first tick.
    p4_gate: Option<(u64, u64)>,
    /// The connection is in outage as of the latest send tick. A repair that is due does not
    /// hold the cap then.
    p4_outage: bool,
    /// Sealed P4 units forgotten, indexed by `P4Forget`.
    p4_forgets: [u64; 5],
    /// Startup retention applies to messages started now (set at every send tick).
    startup_retain: bool,
    /// Quota lease of the unit about to start (`start_message` / `start_segment`), taken by
    /// `start_fec_group`.
    startup_pending: Option<std::sync::Arc<RetentionLease>>,
    /// Retained single-datagram messages by message identity.
    plain_retained: HashMap<u64, RetainedPlain>,
    /// Retained single-datagram messages due a resend, oldest declared loss first.
    plain_resend: VecDeque<u64>,
    /// Startup retention refused the start of the next message or unit; cleared by a start.
    startup_block: Option<StartupBlock>,
    /// Startup retention diagnostics of this queue (`stalled` is sticky).
    startup_info: StartupRetainInfo,
    /// Next sweep of what startup retention keeps past its root, and the pump wake for it.
    startup_sweep_ns: u64,
    startup_wake_ns: u64,
    budget_root: Option<std::sync::Arc<std::sync::Mutex<BudgetRoot>>>,
    budget_sink: std::sync::Arc<std::sync::Mutex<BudgetBaseInfo>>,
    target_root_sequence: u64,
    target_state: crate::target_validation::RiskState,
}
/// A PQ unit whose repairs are planned slice by slice (PROTOCOL.md, "PQ repair curve"): the curve
/// summed over the closed slices, each at the p sampled at its start.
#[derive(Clone, Copy, Debug)]
struct PqSlice {
    root_packets: u64,
    /// First source id of the open slice, its end (exclusive), and the p sampled at its start.
    start: u32,
    end: u32,
    a: crate::target_validation::RiskAdmission,
    /// Curve repairs of the closed slices, and the sum of p x sources over them.
    e: f64,
    p_sources: f64,
}
pub struct FecSendSlot {
    /// PQ unit (Wirehair V3 PQ profile); see `fec_layout`.
    pq: bool,
    segment: Option<FecSegment>,
    root_lease: Option<std::sync::Arc<PackageLease>>,
    plan_ks: Option<PlanKs>,
    retention_lease: Option<std::sync::Arc<RetentionLease>>,
    package_lease: Option<std::sync::Arc<PackageLease>>,
    pub dscp: Dscp,
    pub message: std::sync::Arc<Vec<u8>>,
    pub block_bytes: usize,
    pub k: u32,
    pub n: u32,
    pub next_id: u32,
    encoder: FecEncoderState,
    block_buf: Vec<u8>,
    pub first_seq: u64,
    pub lost: u32,
    pub group_lost: Vec<u32>,
    pub n_planned: u32,
    pub loss_estimate: f64,
    /// PQ unit planned slice by slice; `None` for every other unit.
    pq_slice: Option<PqSlice>,
    finalized_symbols: u32,
    send_started_ns: u64,
    /// P4: latest committed UDP send carrying this unit, the forget-cap anchor.
    p4_last_commit_ns: u64,
    /// P4: when the sealed unit is forgotten for lack of a send. Set when the root seals and by
    /// each later accepted send of the unit, from the cap of that moment; never recomputed between.
    p4_expires_ns: u64,
    /// P4: symbols with a positive receipt, each ordinal counted once, in total and per coding
    /// group (the per-group counts are kept only for a grouped unit).
    p4_delivered: u32,
    p4_group_delivered: Vec<u32>,
    /// P4: source symbols (ordinals below k, Wirehair ids 0..k-1) with a positive receipt, in
    /// total and per coding group. The code is systematic: a receiver holding every source symbol
    /// of a unit (of a group) holds the message itself, so it is delivered with no repair.
    p4_sources: u32,
    p4_group_sources: Vec<u32>,
    p4_acked: Vec<u64>,
    rescue_rounds: u8,
    retained_until_ns: Option<u64>,
    /// Started under startup retention (PROTOCOL.md, "Startup retention").
    startup: Option<StartupRetain>,
    original_symbols: Option<u32>,
    repair_accounting: RepairAccounting,
}
#[derive(Debug, Default)]
struct RepairAccounting {
    planned_topup: u32,
    sent_topup: u32,
    sent_tail: u32,
    unbonused_n: u32,
    category_bonus: u32,
    event_bonus: Vec<u32>,
    first_source_commit: Option<(u64, u64)>,
    event_ids: Vec<(u32, u32)>,
    event_planned: u32,
    event_ids_overflow: u32,
    event_sink: Option<std::sync::Arc<EventSink>>,
    base_b: Vec<u32>,
    base_r: u32,
    base_cap_bound: bool,
    budget: Option<std::sync::Arc<std::sync::Mutex<BudgetSegment>>>,
    data_anchor: Option<(u64, u64)>,
    budget_demand: u64,
    budget_shortfall: u64,
    budget_known_shortfall: u64,
    budget_limited: bool,
    budget_invalid_anchor: bool,
}
#[derive(Debug, Default)]
struct EventSink {
    planned: std::sync::atomic::AtomicU64,
    ids_overflow: std::sync::atomic::AtomicU64,
    overflow: std::sync::atomic::AtomicU64,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventRepairInfo {
    pub accepted_early: u64,
    pub accepted_timeout: u64,
    pub accepted_ce: u64,
    pub accepted_dropped: u64,
    pub skip_closed: u64,
    pub skip_latched: u64,
    pub skip_unexposed: u64,
    pub roots_granted: u64,
    pub slots_granted: u64,
    pub slots_unqualified: u64,
    pub grant_symbols: u64,
    pub planned: u64,
    pub emitted: u64,
    pub repairs_emitted: u64,
    pub missing_anchor: u64,
    pub marks_abandoned: u64,
    pub ids_overflow: u64,
    pub ready_added: u64,
    pub counter_overflow: u64,
}
impl EventRepairInfo {
    pub fn merge(&mut self, o: EventRepairInfo) {
        let mut of = self.counter_overflow.max(o.counter_overflow);
        macro_rules! add { ($($f:ident),*) => { $(self.$f = self.$f.checked_add(o.$f).unwrap_or_else(|| { of = 1; u64::MAX });)* }; }
        add!(
            accepted_early,
            accepted_timeout,
            accepted_ce,
            accepted_dropped,
            skip_closed,
            skip_latched,
            skip_unexposed,
            roots_granted,
            slots_granted,
            slots_unqualified,
            grant_symbols,
            planned,
            emitted,
            marks_abandoned,
            ids_overflow,
            ready_added,
            repairs_emitted,
            missing_anchor
        );
        self.counter_overflow = of;
    }
}
/// Risk planning per logical root (PROTOCOL.md, "Design loss and risk"): `last_*` describe the newest root,
/// `*_sum` add up over `roots` (ppm values are the fraction times 10^6). `ratchet_*` and `risk_anchor_upps`
/// are the PQ risk anchor ratchet (zero ratchet on IK).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RiskTraceInfo {
    pub roots: u64,
    /// Roots admitted while the delay bound quieted presumed risk (rate 0).
    pub quiet_roots: u64,
    /// PQ roots sent well below the risk anchor by an application-limited sender: only the repair
    /// floor, no tail reserve (PROTOCOL.md, "Application-limited roots").
    pub slow_roots: u64,
    /// Roots admitted while whole-frame duplication was active.
    pub dup_roots: u64,
    pub risk_sum_ppm: u64,
    /// rate / risk anchor.
    pub ratio_sum_ppm: u64,
    pub p_eff_sum_ppm: u64,
    /// Proactive repairs planned at first unit admission.
    pub proactive_sum: u64,
    /// End-of-message tail reserve repairs added.
    pub tail_sum: u64,
    pub last_risk_ppm: u64,
    pub last_ratio_ppm: u64,
    pub last_p_eff_ppm: u64,
    pub last_proactive: u64,
    pub last_tail: u64,
    pub last_dup: bool,
    pub risk_anchor_upps: u64,
    pub ratchet_upps: u64,
    pub ratchet_rises: u64,
    pub ratchet_resets: u64,
    pub ratchet_samples: u64,
    pub ratchet_limited_samples: u64,
    /// PQ: send-pass time with design loss above the 1% floor and at it, ns.
    pub probe_ns: u64,
    pub floor_ns: u64,
    /// PQ: send-pass time by design loss band: =1%, <=2%, <=5%, <=10%, <=12.5%, <15%, =15%.
    pub ratio_band_ns: [u64; 7],
    /// PQ: time integral of the design loss, ppm x us; and the latest p_rate, p_queue.
    pub p_ppm_us: u64,
    pub last_p_rate_ppm: u64,
    pub last_p_queue_ppm: u64,
    /// PQ: send-pass time by qd / qd_ref: <0.25, <0.5, <0.75, <1, >=1, qd_ref unknown.
    pub qd_band_ns: [u64; 6],
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetBaseInfo {
    pub roots: u64,
    pub source_symbols: u64,
    pub repair_limit: u64,
    pub demand_repairs: u64,
    pub planned_repairs: u64,
    pub sources_emitted: u64,
    pub repairs_emitted: u64,
    pub cap_limited_roots: u64,
    pub cap_limited_slots: u64,
    pub cap_shortfall: u64,
    pub known_loss_shortfall: u64,
    pub invalid_anchor_fallbacks: u64,
    pub counter_overflow: u64,
}
impl BudgetBaseInfo {
    pub fn merge(&mut self, other: Self) {
        let mut overflow = self.counter_overflow.max(other.counter_overflow);
        macro_rules! add { ($($f:ident),*) => { $(self.$f = self.$f.checked_add(other.$f).unwrap_or_else(|| { overflow = 1; u64::MAX });)* }; }
        add!(
            roots,
            source_symbols,
            repair_limit,
            demand_repairs,
            planned_repairs,
            sources_emitted,
            repairs_emitted,
            cap_limited_roots,
            cap_limited_slots,
            cap_shortfall,
            known_loss_shortfall,
            invalid_anchor_fallbacks
        );
        self.counter_overflow = overflow;
    }
}
#[derive(Debug)]
struct BudgetRoot {
    sink: std::sync::Arc<std::sync::Mutex<BudgetBaseInfo>>,
    limited: bool,
    cap_percent: u32,
    target_draw: u64,
    target_tail_applied: bool,
    target_risk: crate::target_validation::RiskAdmission,
    target_ordinal: u64,
    target_app_tag: [u8; 8],
    target_state: crate::target_validation::RiskState,
    target_source_symbols: u64,
}
#[derive(Debug)]
struct BudgetSegment {
    target_plans: Vec<crate::target_validation::Plan>,
    target_prior_losses: u32,
    target_tail_added: u32,
    root: std::sync::Arc<std::sync::Mutex<BudgetRoot>>,
    limit: u32,
    reserved: u32,
    emitted: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedCcEvent {
    pub kind: u8,
    pub evidence_seq: u64,
    pub evidence_sent_ns: u64,
    pub feedback_ns: u64,
}
pub const CC_EVENT_EARLY: u8 = 0;
pub const CC_EVENT_TIMEOUT: u8 = 1;
pub const CC_EVENT_CE: u8 = 2;
const CC_EVENT_QUEUE_CAP: usize = 64;
const EVENT_IDS_CAP: usize = 64;
#[derive(Debug, Default, Clone)]
struct CommitMark {
    event: u32,
    repair: u32,
    first_source: bool,
    package: u64,
    source: u32,
    budget: Option<std::sync::Arc<std::sync::Mutex<BudgetSegment>>>,
}
const FEC_RETAIN_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const FEC_RETAIN_SLOTS: usize = 4096;
/// P4 "seal, then delay the forget": a sealed owner stays known for late loss top-up until enough
/// of it is positively acknowledged, a newer message enters its send FIFO, or its expiry passes.
/// The expiry is this cap after the unit's latest accepted send, fixed at the seal and at each
/// later accepted send.
const P4_FORGET_FLOOR_NS: u64 = 250_000_000;
const P4_FORGET_ACK_NS: u64 = 10_000_000;
/// Sender hold: the P4 forget cap of a sealed unit does not fire
/// while the connection has had no positive receipt for this long, and not before one hold
/// after receipts resume.
const P4_GATE_SILENCE_NS: u64 = 250_000_000;
fn p4_forget_hold_ns(loss_timeout_ns: u64, srtt_ns: u64) -> u64 {
    loss_timeout_ns
        .saturating_add(srtt_ns.saturating_mul(2))
        .saturating_add(P4_FORGET_ACK_NS)
        .max(P4_FORGET_FLOOR_NS)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum P4Forget {
    Delivered,
    Finalized,
    Newer,
    Cap,
    Quota,
}
#[derive(Debug)]
struct RetainedFecSlot {
    slot: FecSendSlot,
    package: u64,
    expires_ns: u64,
}
/// Startup retention (PROTOCOL.md, "Startup retention"): a message started before the
/// connection's first accepted congestion event is kept past forget rule (b), and a stalled
/// sender stops retaining new messages after this much cumulative stall time, so retention can
/// cap a sender for at most this long.
const STARTUP_RETAIN_STALL_LIMIT_NS: u64 = 1_000_000_000;
/// Newer message identities the sender puts on the wire while a startup-retained unit has no
/// acknowledged symbol: the receiver's 1024 identities less a margin for entries it holds
/// incomplete.
const STARTUP_RETAIN_ID_WINDOW: u64 = 768;
/// Deficit top-up rounds of one startup-retained unit beyond its repair plan.
const STARTUP_TOPUP_ROUNDS: u8 = 8;
/// Resends of one startup-retained single-datagram message.
const STARTUP_PLAIN_RESENDS: u8 = 8;
/// P4 tag ordinal of a retained single-datagram message sent whole in one frame; fragment i of
/// its chopped first send is tagged i + 1.
const PLAIN_TAG_WHOLE: u32 = 0;
/// How often a queue sweeps what startup retention keeps past its root for the forget cap.
const STARTUP_SWEEP_NS: u64 = P4_FORGET_FLOOR_NS / 8;
/// What a FEC unit started under startup retention holds until it is released.
#[derive(Debug)]
struct StartupRetain {
    /// Retention quota charge, from the unit's start.
    _lease: std::sync::Arc<RetentionLease>,
    /// Id window entry (none on a queue without a shared allocator).
    window: Option<IdWindowEntry>,
    /// Its root is no longer the queue's newest: rule (b) passed over it.
    detached: bool,
    topups: u8,
}
/// A single-datagram message started under startup retention: its plaintext, kept until a
/// datagram carrying all of it is acknowledged.
#[derive(Debug)]
struct RetainedPlain {
    /// Moved in when the first send finished; empty until then.
    msg: Vec<u8>,
    dscp: Dscp,
    _lease: std::sync::Arc<RetentionLease>,
    /// The first send is complete (`msg` is here).
    sent: bool,
    /// Datagrams of a chopped first send, and a bit for each one acknowledged.
    fragments: u8,
    fragments_acked: u32,
    /// Datagrams carrying it that are neither acknowledged nor declared lost.
    outstanding: u32,
    /// A resend waits in `plain_resend`.
    queued: bool,
    resends: u8,
    last_commit_ns: u64,
    expires_ns: u64,
}
impl RetainedPlain {
    /// Cap (c) may forget it: nothing is unresolved, and no resend is due unless in outage.
    fn cap_may_forget(&self, outage: bool) -> bool {
        self.sent && self.outstanding == 0 && (outage || !self.queued)
    }
}
/// Startup retention diagnostics (PROTOCOL.md, "Startup retention"), per connection in
/// `ConnectionStats`. `stalled` and `timed_out` are sticky.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartupRetainInfo {
    /// Retention held back new sending at least once because its memory quota, the message
    /// identities or the id window had no room. The application was sending faster in startup
    /// than retention can cover; new sending waited for confirmations.
    pub stalled: bool,
    /// New retention ended at the stall time limit instead of at a congestion event.
    pub timed_out: bool,
    /// Cumulative time new sending waited for retention room.
    pub stall_ns: u64,
    /// FEC units and single-datagram messages started under retention.
    pub fec_units: u64,
    pub plain_messages: u64,
    /// Deficit top-up rounds beyond the repair plan, and single-datagram resends.
    pub topup_rounds: u64,
    pub plain_resends: u64,
    /// Retained messages released without a delivery confirmation (cap, limits or outage).
    pub released_unconfirmed: u64,
    /// Messages started in startup without retention because they can never fit the quota.
    pub unretained: u64,
    /// Most bytes retention held at once.
    pub peak_bytes: u64,
}
impl StartupRetainInfo {
    fn merge(&mut self, other: Self) {
        self.stalled |= other.stalled;
        self.timed_out |= other.timed_out;
        self.stall_ns += other.stall_ns;
        self.fec_units += other.fec_units;
        self.plain_messages += other.plain_messages;
        self.topup_rounds += other.topup_rounds;
        self.plain_resends += other.plain_resends;
        self.released_unconfirmed += other.released_unconfirmed;
        self.unretained += other.unretained;
        self.peak_bytes += other.peak_bytes;
    }
}
/// Why startup retention refused the start of a new message or unit.
#[derive(Debug, Clone, Copy, Default)]
struct StartupBlock {
    /// Retention quota bytes it needs (zero: not waiting for the quota).
    bytes: usize,
    /// It needs a message identity and none is free.
    id: bool,
    /// It needs the id window open.
    window: bool,
}
impl FecSendSlot {
    /// Symbol frame header bytes for this unit (kind 4 or 6; IK or PQ layout).
    fn header_size(&self) -> usize {
        match (self.pq, self.segment.is_some()) {
            (false, false) => STP_FEC_FRAGMENT_HEADER_SIZE,
            (false, true) => STP_SEGMENT_FEC_HEADER_SIZE,
            (true, false) => STP_PQ_FEC_HEADER_SIZE,
            (true, true) => STP_PQ_SEGMENT_FEC_HEADER_SIZE,
        }
    }
    /// P4 forget condition (a): every source symbol, or k + 2 distinct symbols, positively
    /// acknowledged (`p4_delivered_enough`). A grouped unit (more than one coding group; none
    /// below 2 MiB) needs that of every group g, because each group decodes on its own.
    /// P4 cap (c) may forget this unit only when it is delivered enough or every symbol sent
    /// for it is resolved (acknowledged or declared lost). A short unit whose last symbols are
    /// still unresolved has no loss to repair yet: the loss timer (which includes twice the
    /// time since the last ACK) can declare a lost tail well after the hold, and forgetting it
    /// first strands the message. Resolution is bounded by the loss timeout, so the cap still
    /// bounds retention; a declared loss then renews the expiry through its repair.
    /// Nor while a repair for it is due (`next_id < n`, queued or owed by the repair plan) on a
    /// connection not in outage: a loss declared after the hold has passed leaves that repair
    /// one send pass to go out before the next service would forget the unit, and pacing or the
    /// pool window can defer it longer. Its accepted send renews the expiry. The repair plan
    /// bounds `n`, so once the plan is exhausted and every symbol is resolved the unit is
    /// forgotten (Finalized, or here).
    fn p4_cap_may_forget(&self, outage: bool) -> bool {
        self.p4_delivered_enough()
            || self.finalized_symbols >= self.next_id && (outage || self.next_id >= self.n)
    }
    /// Startup retention keeps this unit past its root (rule (b) passed over it).
    fn detached(&self) -> bool {
        self.startup.as_ref().is_some_and(|s| s.detached)
    }
    /// Delivered: every source symbol has a receipt (the receiver holds the message as sent, no
    /// decode), or, when some source symbol is lost or unconfirmed, k + 2 symbols do (the receiver
    /// decodes from repairs). Per coding group for a grouped unit.
    fn p4_delivered_enough(&self) -> bool {
        if self.p4_sources >= self.k {
            return true;
        }
        if self.group_lost.len() <= 1 {
            return self.p4_delivered >= self.k.saturating_add(2);
        }
        let Some(layout) = fec_layout(self.pq, self.message.len(), self.block_bytes)
        else {
            return false;
        };
        (0..layout.groups).all(|g| self.p4_group_deficit(&layout, g) == 0)
    }
    /// Receipts group `g` of a grouped unit still lacks: none once all its source symbols have
    /// one, else what is short of k_g + 2.
    fn p4_group_deficit(&self, layout: &crate::fec::MessageLayout, g: usize) -> u32 {
        let k_g = layout.group(g).1 as u32;
        if self.p4_group_sources.get(g).copied().unwrap_or(0) >= k_g {
            return 0;
        }
        (k_g + 2).saturating_sub(self.p4_group_delivered.get(g).copied().unwrap_or(0))
    }
    /// Counts the positive receipt of one symbol (send ordinal) towards its coding group.
    fn p4_count_delivered(&mut self, ordinal: u32) {
        self.p4_delivered += 1;
        // Ordinals below k carry the k source ids (`MessageLayout::wire_id`), each once.
        let source = ordinal < self.k;
        if source {
            self.p4_sources += 1;
        }
        let groups = self.group_lost.len();
        if groups <= 1 {
            return;
        }
        let Some(layout) = fec_layout(self.pq, self.message.len(), self.block_bytes)
        else {
            return;
        };
        if self.p4_group_delivered.len() < groups {
            self.p4_group_delivered.resize(groups, 0);
            self.p4_group_sources.resize(groups, 0);
        }
        let group = layout.local_id(layout.wire_id(ordinal)).0;
        if let Some(n) = self.p4_group_delivered.get_mut(group) {
            *n += 1;
        }
        if source {
            if let Some(n) = self.p4_group_sources.get_mut(group) {
                *n += 1;
            }
        }
    }
    /// Startup retention, deficit top-up: every symbol sent for this startup-retained unit is
    /// resolved, the repair plan has nothing left, some source symbol lacks a receipt and the
    /// receipts are still short of k + 2 (both in some group, for a grouped unit). Plans what is missing, outside the repair plan's bound,
    /// for at most `STARTUP_TOPUP_ROUNDS` rounds. Returns whether symbols were planned.
    fn startup_topup(&mut self) -> bool {
        let Some(topups) = self.startup.as_ref().map(|s| s.topups) else {
            return false;
        };
        if self.next_id < self.n
            || self.finalized_symbols < self.next_id
            || topups >= STARTUP_TOPUP_ROUNDS
            || matches!(self.encoder, FecEncoderState::Failed)
        {
            return false;
        }
        let Some(layout) = fec_layout(self.pq, self.message.len(), self.block_bytes) else {
            return false;
        };
        let deficit = if self.p4_sources >= self.k {
            0
        } else if layout.groups <= 1 {
            self.k.saturating_add(2).saturating_sub(self.p4_delivered)
        } else {
            (0..layout.groups)
                .map(|g| self.p4_group_deficit(&layout, g))
                .max()
                .unwrap_or(0)
        };
        if deficit == 0 {
            return false;
        }
        let Some(n) = deficit
            .checked_mul(layout.groups as u32)
            .and_then(|more| self.next_id.checked_add(more))
        else {
            return false;
        };
        if let Some(s) = &mut self.startup {
            s.topups += 1;
        }
        self.n = layout.round_plan(n);
        true
    }
    fn event_attribute(&mut self, from: u32, to: u32) {
        let acc = &mut self.repair_accounting;
        use std::sync::atomic::Ordering::Relaxed;
        let from = acc.event_ids.last().map_or(from, |&(_, b)| from.max(b));
        if from >= to {
            return;
        }
        acc.event_planned = acc.event_planned.saturating_add(to - from);
        if let Some(sink) = &acc.event_sink {
            let add = (to - from) as u64;
            if sink
                .planned
                .fetch_update(Relaxed, Relaxed, |v| v.checked_add(add))
                .is_err()
            {
                sink.overflow.store(1, Relaxed);
            }
        }
        let len = acc.event_ids.len();
        match acc.event_ids.last_mut() {
            Some(last) if last.1 == from => last.1 = to,
            _ if len >= EVENT_IDS_CAP => {
                acc.event_ids_overflow = acc.event_ids_overflow.saturating_add(1);
                if let Some(sink) = &acc.event_sink {
                    sink.ids_overflow.fetch_add(1, Relaxed);
                }
            }
            _ => acc.event_ids.push((from, to)),
        }
    }
    fn event_ordinal(&self, ordinal: u32) -> bool {
        self.repair_accounting
            .event_ids
            .iter()
            .any(|&(a, b)| (a..b).contains(&ordinal))
    }
    fn refresh_base_plan(&mut self, a: &crate::fec_adapt::FecAdaptiveState) {
        let layout = fec_layout(self.pq, self.message.len(), self.block_bytes).unwrap();
        let groups = layout.groups as u32;
        let eps = crate::fec_adapt::base_group_eps(self.base_codecs(&layout));
        let repairs = self.next_id.saturating_sub(self.k);
        let pending = self.next_id.saturating_sub(self.finalized_symbols) as u64;
        let mut r = self.repair_accounting.base_r;
        let mut cap_bound = false;
        for g in 0..layout.groups {
            let kg = layout.group(g).1 as u32;
            let d = self.group_lost[g];
            let rg = if self.next_id < self.k {
                let want = d.saturating_add(self.repair_accounting.base_b[g]);
                cap_bound |= want > kg;
                want.min(kg)
            } else {
                let rs = repairs / groups + u32::from((g as u32) < repairs % groups);
                let (rg, capped) = a.base_tail_repairs(
                    kg as u64,
                    r.min(kg) as u64,
                    d as u64,
                    rs as u64,
                    pending,
                    eps,
                );
                cap_bound |= capped;
                rg as u32
            };
            r = r.max(rg);
        }
        self.repair_accounting.base_r = r;
        self.repair_accounting.base_cap_bound |= cap_bound;
        let old_n = self.n;
        let base = layout.round_plan(self.k.saturating_add(r.saturating_mul(groups)));
        self.repair_accounting.unbonused_n =
            self.repair_accounting.unbonused_n.max(self.n).max(base);
        self.n = self.n.max(base);
        let known = self.group_lost.iter().copied().max().unwrap_or(0);
        let known_n = self.k.saturating_add((known + 2).saturating_mul(groups));
        self.repair_accounting.planned_topup += self
            .n
            .saturating_sub(old_n)
            .min(known_n.saturating_sub(old_n));
    }
    fn budget_plan(&mut self, demand: u32) {
        self.budget_plan_inner(demand, None);
    }
    fn budget_plan_inner(&mut self, demand: u32, capture: Option<(usize, u8)>) {
        let acc = &mut self.repair_accounting;
        let mut segment = acc.budget.as_ref().unwrap().lock().unwrap();
        let old = self.n.saturating_sub(self.k);
        let mut added = demand
            .saturating_sub(old)
            .min(segment.limit.saturating_sub(segment.reserved));
        if segment.root.lock().unwrap().cap_percent == 0 {
            let representable = u32::MAX - self.k - old;
            if added > representable {
                segment
                    .root
                    .lock()
                    .unwrap()
                    .sink
                    .lock()
                    .unwrap()
                    .merge(BudgetBaseInfo {
                        counter_overflow: 1,
                        ..Default::default()
                    });
                added = 0;
            }
        }
        segment.reserved += added;
        let allowed = old + added;
        self.n = self.k + allowed;
        let mut root = segment.root.lock().unwrap();
        let mut delta = BudgetBaseInfo {
            planned_repairs: added as u64,
            ..Default::default()
        };
        let shortfall = demand.saturating_sub(allowed) as u64;
        let groups = self.group_lost.len() as u32;
        let known_shortfall = self
            .group_lost
            .iter()
            .enumerate()
            .map(|(g, &d)| {
                let allocated = allowed / groups + u32::from((g as u32) < allowed % groups);
                d.saturating_sub(allocated) as u64
            })
            .sum::<u64>();
        delta.demand_repairs = (demand as u64).saturating_sub(acc.budget_demand);
        delta.cap_shortfall = shortfall.saturating_sub(acc.budget_shortfall);
        delta.known_loss_shortfall = known_shortfall.saturating_sub(acc.budget_known_shortfall);
        acc.budget_demand = acc.budget_demand.max(demand as u64);
        acc.budget_shortfall = acc.budget_shortfall.max(shortfall);
        acc.budget_known_shortfall = acc.budget_known_shortfall.max(known_shortfall);
        if shortfall != 0 {
            if !acc.budget_limited {
                delta.cap_limited_slots = 1;
                acc.budget_limited = true;
            }
            if !root.limited {
                delta.cap_limited_roots = 1;
                root.limited = true;
            }
            acc.base_cap_bound = true;
        }
        root.sink.lock().unwrap().merge(delta);
    }
    /// Closes the open PQ planning slice once `next_id` reaches its end (or the unit's last source):
    /// adds its curve at the p of its start, then opens the next slice at the p of now.
    fn pq_slice_advance(&mut self) {
        let Some(sl) = self.pq_slice.as_mut() else {
            return;
        };
        if self.next_id != sl.end && self.next_id != self.k {
            return;
        }
        let Some(budget) = &self.repair_accounting.budget else {
            return;
        };
        let state = budget.lock().unwrap().root.lock().unwrap().target_state.clone();
        let (len, k) = (self.message.len() as f64, f64::from(self.k));
        let byte = |id: u32| (f64::from(id) * len / k).round() as u64;
        let (from, to) = (byte(sl.start), byte(self.next_id));
        let sources = self.next_id - sl.start;
        let offset = u64::from(self.segment.map_or(0, |s| s.offset));
        sl.e += crate::target_validation::pq_curve(sources, sl.a.p_eff, offset + from, to - from);
        sl.p_sources += sl.a.p_eff * f64::from(sources);
        if self.next_id < self.k {
            let symbol = self.message.len().div_ceil(self.k as usize) as u64;
            sl.start = self.next_id;
            sl.end = self
                .next_id
                .saturating_add(crate::target_validation::pq_slice_symbols(&state, symbol))
                .min(self.k);
            sl.a = crate::target_validation::risk_admission(&state, sl.root_packets);
        }
    }
    /// At a slice-planned PQ unit's last source: resolves its repairs from the summed curve (the
    /// epsilon rule's mean at the source-weighted p above `PQ_BLEND_K.0`) into `base_b`, for the
    /// following `refresh_plan` to reserve. Returns the planned repairs.
    fn pq_slice_settle(&mut self, selector: u32) -> Option<u32> {
        let sl = self.pq_slice.take()?;
        let budget = self.repair_accounting.budget.clone()?;
        let (draw, state, sink) = {
            let b = budget.lock().unwrap();
            let root = b.root.lock().unwrap();
            (root.target_draw, root.target_state.clone(), root.sink.clone())
        };
        let mut a = sl.a;
        a.p_eff = sl.p_sources / f64::from(self.k.max(1));
        let unit_len = self.message.len() as u32;
        let plan = crate::target_validation::plan_at_unit_slices(
            self.k,
            selector,
            crate::target_validation::configuration().0,
            draw,
            a,
            sl.e,
            self.segment.map_or(0, |s| s.offset),
            unit_len,
            self.segment.map_or(unit_len, |s| s.total),
        )
        .unwrap_or_else(|_| {
            sink.lock().unwrap().merge(BudgetBaseInfo {
                counter_overflow: 1,
                ..Default::default()
            });
            crate::target_validation::Plan::default()
        });
        budget.lock().unwrap().target_plans = vec![plan];
        self.repair_accounting.base_b = vec![plan.proactive];
        self.repair_accounting.base_r = self.repair_accounting.base_r.max(plan.proactive);
        crate::target_validation::trace_proactive(&state, u64::from(plan.proactive));
        Some(plan.proactive)
    }
    fn target_tail_complete(&mut self, selector: u32) {
        if selector == 0 {
            return;
        }
        if self
            .segment
            .is_some_and(|s| s.offset as usize + self.message.len() != s.total as usize)
        {
            return;
        }
        let Some(budget) = self.repair_accounting.budget.clone() else {
            return;
        };
        let (k, draw, root_base, target_state) = {
            let b = budget.lock().unwrap();
            let mut root = b.root.lock().unwrap();
            if root.target_tail_applied {
                return;
            }
            root.target_tail_applied = true;
            let k = root.target_source_symbols;
            (
                u32::try_from(k).expect("tail root K overflow"),
                root.target_draw,
                root.target_risk.p_base,
                root.target_state.clone(),
            )
        };
        let remaining = self.n.saturating_sub(self.next_id);
        let tail = crate::target_validation::tail_plan(
            &target_state,
            k,
            remaining,
            selector,
            draw,
            root_base,
            self.pq,
            u32::try_from(self.message.len().div_ceil(self.k.max(1) as usize)).unwrap_or(u32::MAX),
        )
        .expect("STP_TV_RISK_TAIL reserve search failed");
        let old = self.n;
        let demand = self
            .n
            .saturating_sub(self.k)
            .checked_add(tail.added)
            .expect("tail repair demand overflow");
        if tail.added != 0 {
            self.budget_plan(demand);
        }
        crate::target_validation::trace_tail(&target_state, u64::from(self.n - old));
        let mut b = budget.lock().unwrap();
        b.target_tail_added = self.n - old;
    }
    fn refresh_budget_plan(&mut self, a: &crate::fec_adapt::FecAdaptiveState) {
        {
            let segment = self
                .repair_accounting
                .budget
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            if a.target_selector() != 0 {
                let tail = segment.target_tail_added;
                let r = segment
                    .target_prior_losses
                    .checked_add(tail)
                    .and_then(|start| {
                        self.group_lost
                            .iter()
                            .zip(&self.repair_accounting.base_b)
                            .try_fold(start, |sum, (&d, &b)| sum.checked_add(d)?.checked_add(b))
                    });
                drop(segment);
                match r {
                    Some(r) if r <= u32::MAX - self.k => self.budget_plan(r),
                    _ => self
                        .repair_accounting
                        .budget
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap()
                        .root
                        .lock()
                        .unwrap()
                        .sink
                        .lock()
                        .unwrap()
                        .merge(BudgetBaseInfo {
                            counter_overflow: 1,
                            ..Default::default()
                        }),
                }
                return;
            }
        }
        let layout = fec_layout(self.pq, self.message.len(), self.block_bytes).unwrap();
        let groups = layout.groups as u32;
        let codecs = self.base_codecs(&layout);
        let repairs = self.next_id.saturating_sub(self.k);
        let planned = self.n.saturating_sub(self.k);
        let own = self.next_id.saturating_sub(self.finalized_symbols) as u64;
        let (span, invalid) = a.budget_unresolved_span(self.repair_accounting.data_anchor, own);
        let invalid = invalid || self.repair_accounting.budget_invalid_anchor;
        if invalid && !self.repair_accounting.budget_invalid_anchor {
            self.repair_accounting.budget_invalid_anchor = true;
            let segment = self
                .repair_accounting
                .budget
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            segment
                .root
                .lock()
                .unwrap()
                .sink
                .lock()
                .unwrap()
                .merge(BudgetBaseInfo {
                    invalid_anchor_fallbacks: 1,
                    ..Default::default()
                });
        }
        let mut r = 0;
        let mut known = 0;
        for g in 0..layout.groups {
            let kg = layout.group(g).1 as u32;
            let d = self.group_lost[g];
            let bg = self.repair_accounting.base_b[g];
            known = known.max(d.saturating_add(bg));
            let rg = if self.next_id < self.k {
                if a.cost_smooth_active() {
                    d.saturating_add(bg)
                } else {
                    d.saturating_add(bg).min(kg)
                }
            } else {
                let rs = repairs / groups + u32::from((g as u32) < repairs % groups);
                let start = planned / groups + u32::from((g as u32) < planned % groups);
                let result = a.budget_tail_for_codecs(
                    kg as u64,
                    start as u64,
                    d as u64,
                    rs as u64,
                    own,
                    codecs,
                    span,
                    segment_source_horizon(
                        self.segment
                            .map_or(self.message.len(), |s| s.total as usize),
                        self.block_bytes,
                        self.plan_ks.as_ref(),
                    ),
                    None,
                );
                if a.cost_smooth_active() && result.1 {
                    self.repair_accounting
                        .budget
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap()
                        .root
                        .lock()
                        .unwrap()
                        .sink
                        .lock()
                        .unwrap()
                        .merge(BudgetBaseInfo {
                            counter_overflow: 1,
                            ..Default::default()
                        });
                }
                let result = result.0 as u32;
                result
            };
            r = r.max(if invalid && !a.cost_smooth_active() {
                kg
            } else {
                rg
            });
        }
        let old_n = self.n;
        let demand = if a.cost_smooth_active() {
            match r.checked_mul(groups).filter(|v| *v <= u32::MAX - self.k) {
                Some(v) => v,
                None => {
                    self.repair_accounting
                        .budget
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap()
                        .root
                        .lock()
                        .unwrap()
                        .sink
                        .lock()
                        .unwrap()
                        .merge(BudgetBaseInfo {
                            counter_overflow: 1,
                            ..Default::default()
                        });
                    planned
                }
            }
        } else {
            r.saturating_mul(groups)
        };
        self.budget_plan_inner(
            demand,
            None,
        );
        self.repair_accounting.base_r = self.n.saturating_sub(self.k).div_ceil(groups);
        self.repair_accounting.unbonused_n = self.n;
        self.repair_accounting.planned_topup += self.n.saturating_sub(old_n).min(
            self.k
                .saturating_add(known.saturating_mul(groups))
                .saturating_sub(old_n),
        );
    }
    fn base_codecs(&self, layout: &crate::fec::MessageLayout) -> usize {
        self.segment.map_or(layout.groups, |s| {
            segment_unit_count(s.total as usize, self.plan_ks.as_ref()) * layout.groups
        })
    }
    fn refresh_plan(&mut self, a: &crate::fec_adapt::FecAdaptiveState) {
        self.refresh_plan_inner(a);
    }
    fn refresh_plan_inner(&mut self, a: &crate::fec_adapt::FecAdaptiveState) {
        if self.repair_accounting.budget.is_some() {
            self.refresh_budget_plan(a);
            return;
        }
        if !self.repair_accounting.base_b.is_empty() {
            self.refresh_base_plan(a);
            return;
        }
        let pending = if self.next_id >= self.k {
            self.next_id.saturating_sub(self.finalized_symbols)
        } else {
            0
        };
        let margin = crate::fec_adapt::mean_repairs(pending as u64, a.p).max(2) as u32;
        let layout =
            fec_layout(self.pq, self.message.len(), self.block_bytes).unwrap();
        let event = |g: usize| {
            self.repair_accounting
                .event_bonus
                .get(g)
                .copied()
                .unwrap_or(0)
        };
        let repairs = (0..layout.groups)
            .map(|g| {
                self.group_lost[g]
                    .saturating_add(margin)
                    .saturating_add(event(g))
                    .min(layout.group(g).1 as u32)
            })
            .max()
            .unwrap();
        let old_n = self.n;
        let base = layout.round_plan(self.k.saturating_add(repairs * layout.groups as u32));
        let base0 = if self.repair_accounting.event_bonus.is_empty() {
            base
        } else {
            let r0 = (0..layout.groups)
                .map(|g| {
                    self.group_lost[g]
                        .saturating_add(margin)
                        .min(layout.group(g).1 as u32)
                })
                .max()
                .unwrap();
            layout.round_plan(self.k.saturating_add(r0 * layout.groups as u32))
        };
        let unbonused_before = self.repair_accounting.unbonused_n;
        let bonus = self.repair_accounting.category_bonus;
        self.repair_accounting.unbonused_n = self
            .repair_accounting
            .unbonused_n
            .max(self.n.saturating_sub(bonus))
            .max(base);
        let target = self.repair_accounting.unbonused_n.saturating_add(bonus);
        self.n = self.n.max(if bonus == 0 {
            target
        } else {
            target.min(self.k.saturating_mul(2))
        });
        if !self.repair_accounting.event_bonus.is_empty() {
            let without = old_n.max(unbonused_before).max(base0);
            if self.n > without {
                self.event_attribute(without, self.n);
            }
        }
        let known = self.group_lost.iter().copied().max().unwrap_or(0);
        let known_n = self
            .k
            .saturating_add((known + 2).saturating_mul(layout.groups as u32));
        self.repair_accounting.planned_topup += self
            .n
            .saturating_sub(old_n)
            .min(known_n.saturating_sub(old_n));
    }
}
enum FecEncoderState {
    /// 6.x behaviour, test only: built in one go when first needed.
    #[cfg(test)]
    Deferred,
    /// Being built in bounded slices on the pump (`UnreliableSendBuffer::fec_encode_service`).
    /// Until it is `Ready` the unit sends source symbols only and waits before its first repair.
    Building(Box<crate::fec::MessageEncodeJob>),
    Ready(crate::fec::MessageEncoder),
    Failed,
}
impl FecEncoderState {
    /// Starts building the encoder `encode_message(message, block_bytes)` would return.
    fn start(message: std::sync::Arc<Vec<u8>>, block_bytes: usize, pq: bool) -> Self {
        fec_layout(pq, message.len(), block_bytes)
            .and_then(|layout| crate::fec::MessageEncodeJob::new(message, layout))
            .map_or(FecEncoderState::Failed, |job| FecEncoderState::Building(Box::new(job)))
    }
    fn is_building(&self) -> bool {
        matches!(self, FecEncoderState::Building(_))
    }
    /// Advances a `Building` encoder within `budget`; true if it is no longer building.
    fn drive(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> bool {
        let FecEncoderState::Building(job) = self else {
            return true;
        };
        match job.run(budget) {
            crate::wirehair::JobPoll::Pending => return false,
            crate::wirehair::JobPoll::Ready => {}
            crate::wirehair::JobPoll::Failed(_) => {
                *self = FecEncoderState::Failed;
                return true;
            }
        }
        let FecEncoderState::Building(job) = std::mem::replace(self, FecEncoderState::Failed) else {
            unreachable!()
        };
        if let Some(encoder) = job.finish() {
            *self = FecEncoderState::Ready(encoder);
        }
        true
    }
}
/// Pump time per send tick (per connection) given to building FEC encoders: active unit
/// first, then parked/suspended/retained units, then the next segment's encoder. A large
/// encode (2 MiB: ~2 ms here) is spread over several ticks while source symbols go out.
const FEC_ENCODE_SLICE_NS: u64 = 400_000;
/// Bytes of a PQ unit one segment-flush step copies into its root (about 100 us).
const PQ_FLUSH_STEP_BYTES: usize = 2 << 20;
/// Deferred FEC decode work (PQ replay/solve/recovery) one pump pass runs: the pump's
/// longest decode step is this plus one bounded solver step (about 200 us at K = 60000).
const FEC_DECODE_SLICE_NS: u64 = 250_000;
/// The encoder of the next segment of a segmented message, built while the current segment
/// is sending. It is a prediction of what `start_segment` will cut: used only if the range
/// and width match exactly, otherwise dropped.
struct SegmentPrefetch {
    start: usize,
    end: usize,
    block_bytes: usize,
    state: PrefetchState,
}
enum PrefetchState {
    /// Copying the segment out of the message, `PREFETCH_COPY_CHUNK` bytes per step.
    Copying(Vec<u8>),
    Encoding {
        message: std::sync::Arc<Vec<u8>>,
        encoder: FecEncoderState,
    },
}
/// Bytes of the next segment copied per encode step while prefetching it.
const PREFETCH_COPY_CHUNK: usize = 64 << 10;
impl std::fmt::Debug for SegmentPrefetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match &self.state {
            PrefetchState::Copying(v) => format!("copied {}", v.len()),
            PrefetchState::Encoding { encoder, .. } => format!("building {}", encoder.is_building()),
        };
        write!(
            f,
            "SegmentPrefetch {{ start: {}, end: {}, block_bytes: {}, {state} }}",
            self.start, self.end, self.block_bytes
        )
    }
}
impl std::fmt::Debug for FecSendSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FecSendSlot {{ len: {}, block_bytes: {}, k: {}, n: {}, next_id: {} }}",
            self.message.len(),
            self.block_bytes,
            self.k,
            self.n,
            self.next_id
        )
    }
}
#[derive(Debug, Default)]
struct UnitPlan {
    cap: usize,
    units: Vec<(u32, u32, u64)>,
    fenwick: Vec<u64>,
    total_k: u64,
}
type PlanKs = std::sync::Arc<std::sync::Mutex<UnitPlan>>;
impl UnitPlan {
    fn new(cap: usize) -> PlanKs {
        std::sync::Arc::new(std::sync::Mutex::new(Self {
            cap,
            ..Default::default()
        }))
    }
    fn record(&mut self, offset: u32, len: u32, k: u64) {
        if offset as usize == self.end() {
            let i = self.units.len() + 1;
            let low = i & i.wrapping_neg();
            let node = k
                .wrapping_add(self.fenwick_prefix(i - 1))
                .wrapping_sub(self.fenwick_prefix(i - low));
            self.units.push((offset, len, k));
            self.fenwick.push(node);
            self.total_k = self
                .total_k
                .checked_add(k)
                .expect("adaptive root K overflow");
            return;
        }
        let i = self.units.partition_point(|u| u.0 < offset);
        let u = self
            .units
            .get_mut(i)
            .filter(|u| u.0 == offset)
            .expect("adaptive units start contiguously");
        assert_eq!(u.1, len, "adaptive unit range is immutable");
        let (old, delta) = (u.2, k.wrapping_sub(u.2));
        u.2 = k;
        self.total_k = self
            .total_k
            .checked_sub(old)
            .and_then(|t| t.checked_add(k))
            .expect("adaptive root K overflow");
        let mut j = i + 1;
        while j <= self.fenwick.len() {
            self.fenwick[j - 1] = self.fenwick[j - 1].wrapping_add(delta);
            j += j & j.wrapping_neg();
        }
    }
    fn fenwick_prefix(&self, mut n: usize) -> u64 {
        let mut sum = 0u64;
        while n > 0 {
            sum = sum.wrapping_add(self.fenwick[n - 1]);
            n &= n - 1;
        }
        sum
    }
    fn end(&self) -> usize {
        self.units.last().map_or(0, |u| u.0 as usize + u.1 as usize)
    }
    fn started_k(&self) -> u64 {
        self.total_k
    }
}
fn balanced_parts(rem: usize, cap: usize) -> (usize, usize, (usize, usize)) {
    if rem == 0 {
        return (0, 0, (0, 0));
    }
    let count = rem
        .div_ceil(cap.max(1))
        .min(rem / ADAPTIVE_MIN_UNIT_LEN)
        .max(1);
    (count, rem / count, (rem / count + 1, rem % count))
}
const ADAPTIVE_EXPOSURE_MIN_CAP: usize = 2 * ADAPTIVE_MIN_UNIT_LEN;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ExposureSnapshot {
    rate_upps: u64,
    rtt_ns: Option<u64>,
    queues: u64,
    unresolved: u64,
}
fn adaptive_exposure_k0(width: usize) -> usize {
    ADAPTIVE_EXPOSURE_MIN_CAP.div_ceil(width.max(1)).max(2)
}
fn adaptive_exposure_cap(
    snap: ExposureSnapshot,
    width: usize,
    upper: impl Fn(u32) -> Option<u64>,
) -> usize {
    let w = width.max(1);
    let k0 = adaptive_exposure_k0(w);
    let kmax = (ADAPTIVE_PREFIX_CAP / w).max(k0);
    let q = u128::from(snap.queues.max(1));
    let b0 = match snap.rtt_ns {
        Some(t) => (u128::from(snap.rate_upps) * u128::from(t)).div_ceil(1_000_000_000_000_000 * q),
        None => u128::from(snap.unresolved).div_ceil(q),
    };
    let Some(u0) = u32::try_from(k0).ok().and_then(&upper) else {
        return k0 * w;
    };
    let budget = b0.max(u128::from(u0));
    let fits = |k: usize| {
        u32::try_from(k)
            .ok()
            .and_then(&upper)
            .is_some_and(|u| u128::from(u) <= budget)
    };
    let (mut lo, mut hi) = (k0, kmax);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if fits(mid) { lo = mid } else { hi = mid - 1 }
    }
    lo * w
}
fn adaptive_unit_len(rem: usize, cap: usize) -> usize {
    rem.div_ceil(balanced_parts(rem, cap).0.max(1))
}
fn segment_width(len: usize, block_bytes: usize) -> usize {
    block_bytes.min(len.saturating_sub(1).max(FEC_MIN_BLOCK_BYTES))
}
fn segment_unit_k(len: usize, block_bytes: usize) -> usize {
    len.div_ceil(segment_width(len, block_bytes).max(1))
}
fn segment_unit_count(total: usize, plan_ks: Option<&PlanKs>) -> usize {
    let Some(plan) = plan_ks else {
        return total.div_ceil(FEC_SEGMENT_BYTES);
    };
    let plan = plan.lock().unwrap();
    plan.units.len() + balanced_parts(total.saturating_sub(plan.end()), plan.cap).0
}
fn segment_source_horizon(total: usize, block_bytes: usize, plan_ks: Option<&PlanKs>) -> u64 {
    let Some(plan_ks) = plan_ks else {
        return total.div_ceil(block_bytes) as u64;
    };
    let plan = plan_ks.lock().unwrap();
    let (count, short, (long, longs)) = balanced_parts(total.saturating_sub(plan.end()), plan.cap);
    let unit_k = |len| {
        if len == 0 {
            0
        } else {
            segment_unit_k(len, block_bytes)
        }
    };
    plan.started_k() + ((count - longs) * unit_k(short) + longs * unit_k(long)) as u64
}
pub const STP_FEC_FRAGMENT_HEADER_SIZE: usize = 21;
pub const STP_EXT_KIND_FEC: u64 = 1;
const STP_EXT_KIND_SEGMENT_FEC: u64 = 3;
const STP_SEGMENT_FEC_HEADER_SIZE: usize = 37;
const FEC_SEGMENT_BYTES: usize = 2 << 20;
/// Disjoint received ranges one plain reassembly slot tracks (see ReassemblySlot::admit).
const MAX_PLAIN_RANGES: usize = 8192;
/// The smallest plaintext a connected non-ACK datagram can carry: the minimum TU less
/// the connected header and the AEAD tag.
const MIN_CONNECTED_PAYLOAD: usize =
    crate::mtu_recovery::MIN_TU as usize - CONNECTED_HEADER_SIZE - 16;
/// The FEC symbol width of a segment unit at the minimum TU (the largest symbol header,
/// kind 6, at the smallest payload). Every FEC bound below derives from it.
pub const FEC_MIN_BLOCK_BYTES: usize = MIN_CONNECTED_PAYLOAD - STP_SEGMENT_FEC_HEADER_SIZE;
/// Packet class is told by size: a connected plaintext is an ACK at exactly
/// `ACK_PAYLOAD_LEN` bytes and otherwise must come from a datagram of at least the minimum TU.
fn connected_payload_admitted(len: usize) -> bool {
    len >= MIN_CONNECTED_PAYLOAD || len == crate::ack::ACK_PAYLOAD_LEN
}
pub const FEC_MAX_SOURCE_BLOCKS: usize = FEC_SEGMENT_BYTES.div_ceil(FEC_MIN_BLOCK_BYTES);
/// PQ symbol size S for a unit of `unit_len` bytes when a datagram has `payload_len` bytes for frames and the
/// symbol frame header is `header` bytes (`fec_pq::symbol_for_payload`): the largest multiple of 64 (576..=16384)
/// whose frame fits one datagram; when a 576-byte one does not fit (TU < 618 for kind 4, < 627 for kind 6), the
/// largest multiple of 64 that fills the fewest datagrams able to carry 576 bytes, each symbol going out as a piece
/// train (`pq_piece_train`). `None` sends the message without FEC (plain fragments): when the unit fits one symbol
/// (K = 1 gains nothing over fragments), or when no such train exists.
fn pq_symbol_bytes(unit_len: usize, payload_len: usize, header: usize) -> Option<usize> {
    let (s, _) = crate::fec_pq::symbol_for_payload(payload_len, header)?;
    if unit_len <= s {
        return None;
    }
    crate::fec::MessageLayout::new_pq(unit_len, s).map(|_| s)
}
/// Whether an `s`-byte PQ symbol with a `header`-byte frame header must and can be sent as a piece train
/// (PROTOCOL.md "PQ symbol pieces") on datagrams of `payload_len` bytes: its frame does not fit, S is a pieced size
/// (at most `fec_pq::MAX_PIECED_SYMBOL`) and it splits into at most `fec_pq::MAX_PIECES` pieces.
fn pq_piece_train(s: usize, payload_len: usize, header: usize) -> bool {
    payload_len < header + s
        && s <= crate::fec_pq::MAX_PIECED_SYMBOL
        && crate::fec_pq::piece_plan(s, payload_len.saturating_sub(header), payload_len.saturating_sub(1))
            .is_some_and(|(n, _)| n >= 2)
}
/// Datagrams one PQ symbol needs on a datagram of `payload_len` bytes: the piece count of the kind-6 symbol size
/// `pq_symbol_bytes` picks there (1 whenever a 576-byte symbol fits a kind-6 frame, TU >= 627).
fn pq_pieces_per_symbol(payload_len: usize) -> usize {
    crate::fec_pq::symbol_for_payload(payload_len, STP_PQ_SEGMENT_FEC_HEADER_SIZE).map_or(1, |(_, n)| n)
}
/// The sender's unit layout: Wirehair V3 PQ profile on a PQ connection, Wirehair V1 otherwise.
fn fec_layout(pq: bool, len: usize, block_bytes: usize) -> Option<crate::fec::MessageLayout> {
    if pq {
        crate::fec::MessageLayout::new_pq(len, block_bytes)
    } else {
        crate::fec::MessageLayout::new(len, block_bytes)
    }
}
fn wire_fec_layout(len: usize, block_bytes: usize) -> Option<crate::fec::MessageLayout> {
    if len > FEC_SEGMENT_BYTES || block_bytes < FEC_MIN_BLOCK_BYTES {
        return None;
    }
    let layout = crate::fec::MessageLayout::new(len, block_bytes)?;
    (layout.k <= FEC_MAX_SOURCE_BLOCKS).then_some(layout)
}
/// The PQ counterpart of `wire_fec_layout`: S a multiple of 64 in 576..=16384, unit at most 32 MiB, K <= 60,000.
/// A one-symbol unit (K = 1) is only valid as the last unit of a segmented message.
pub(crate) fn wire_fec_layout_pq(
    len: usize,
    block_bytes: usize,
    segment: Option<FecSegment>,
) -> Option<crate::fec::MessageLayout> {
    let layout = crate::fec::MessageLayout::new_pq(len, block_bytes)?;
    if layout.k == 1 && segment.is_none_or(|s| s.offset as usize + len != s.total as usize) {
        return None;
    }
    Some(layout)
}
const ADAPTIVE_PREFIX_CAP: usize = FEC_MIN_BLOCK_BYTES * FEC_INLINE_MAX_BLOCKS;
pub(crate) const ADAPTIVE_MIN_UNIT_LEN: usize = FEC_MIN_BLOCK_BYTES + 1;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecSegment {
    pub(crate) root: u64,
    total: u32,
    offset: u32,
}
#[derive(Debug)]
struct SegmentedSend {
    plan_ks: PlanKs,
    message: std::sync::Arc<Vec<u8>>,
    offset: usize,
    root: u64,
    root_lease: Option<std::sync::Arc<PackageLease>>,
    /// Payload length the last segment was cut for; the next segment is predicted with it.
    payload_len: usize,
    prefetch: Option<SegmentPrefetch>,
}
impl FecSegment {
    /// PQ segment rule: several units, each at a multiple of the 32 MiB unit cap, every non-last unit exactly
    /// 32 MiB, the last one the remainder.
    fn valid_pq(self, len: usize) -> bool {
        let total = self.total as usize;
        let offset = self.offset as usize;
        total <= MAX_JUMBOGRAM_LEN
            && total > crate::fec_pq::UNIT_CAP
            && offset % crate::fec_pq::UNIT_CAP == 0
            && offset < total
            && len == (total - offset).min(crate::fec_pq::UNIT_CAP)
    }
    fn valid(self, len: usize) -> bool {
        let total = self.total as usize;
        let offset = self.offset as usize;
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        total <= MAX_JUMBOGRAM_LEN
            && len >= 1
            && len < total
            && len <= FEC_SEGMENT_BYTES
            && end <= total
            && len >= ADAPTIVE_MIN_UNIT_LEN
    }
}
pub const STP_EXT_KIND_GROUPED_FEC: u64 = 2;
pub const FEC_INLINE_MAX_BLOCKS: usize = 256;
const MAX_RECV_PACKETS_PER_TICK: usize = 64;
// One million pps, matching the existing startup ceiling. Bound long-lived cubic probing too; this is an arithmetic
// safety limit, not a congestion signal.
const MAX_CC_RATE_UPPS: u64 = 1_000_000_000_000;
fn rate_mul_div(rate: u64, multiplier: u64, divisor: u64) -> u64 {
    (rate as u128 * multiplier as u128 / divisor as u128).min(u64::MAX as u128) as u64
}
fn send_interval_ns(rate_upps: u64) -> u64 {
    (1_000_000_000_000_000 / rate_upps.max(1)).max(1)
}
/// Longest timed wait of a pump with active transfer work that is not purely
/// pacing-limited (flight-limited, ACK feedback pending); the wait also ends on a
/// readable socket or a notify. Shorter timed waits on cloud VMs (observed on
/// DigitalOcean below ~200 us) trigger hypervisor stalls of tens of milliseconds.
/// Pacing-limited peers are woken by `pace_wake_ns` instead.
pub(crate) const ACTIVE_RETRY_NS: u64 = 500_000;
/// Shortest timed wait for a pacing-limited peer's next batch (above the VM stall
/// threshold); ACK, data and application wakes are not bounded by it.
const PACE_MIN_WAIT_NS: u64 = crate::startup::PACE_QUANTUM_MIN_NS;
/// Receive moderation (interrupt coalescing). A pump that wakes on every readable
/// datagram pays the wake, the pass and its fixed costs per datagram; a paced stream
/// spaced by a bottleneck arrives one datagram at a time. While datagrams have
/// arrived steadily for a while, the wait ignores the socket for a short hold and the
/// next pass drains the batch queued in the kernel. Sparse traffic and bursts shorter
/// than two epochs (single messages) are not held, so their latency is unchanged.
/// Arrival rate is counted per epoch of at least this length.
const RX_MOD_EPOCH_NS: u64 = 1_000_000;
/// Epochs in a row, each with a mean gap of at most RX_MOD_STEADY_GAP_NS, before holding.
const RX_MOD_BUSY_EPOCHS: u8 = 2;
/// Target datagrams per held wake.
const RX_MOD_BATCH: u64 = 32;
/// Hold bounds. The longest is the largest pacing quantum, and a hold is further
/// capped by the active connections' own quantum; it does not exceed the 1 ms floor
/// of the time-based ACK delay (PROTOCOL.md, ACK timing), and ACK timers still end a
/// hold. The shortest stays above the VM timed-wait stall threshold: a hold that
/// would have to be shorter is skipped, not shortened.
const RX_MOD_MIN_NS: u64 = PACE_MIN_WAIT_NS;
const RX_MOD_MAX_NS: u64 = crate::startup::PACE_QUANTUM_NS;
/// A hold adds at most this fraction (1/n) of the smallest min RTT of the
/// connections served recently, so a short path (loopback, LAN) whose request
/// stream looks steady is never held: its min RTT / n is below RX_MOD_MIN_NS.
const RX_MOD_RTT_DIV: u64 = 8;
/// A stream counts as steady at no more than this mean datagram gap (2 per ms).
const RX_MOD_STEADY_GAP_NS: u64 = 500_000;
#[derive(Default)]
struct RxModeration {
    epoch_start_ns: u64,
    count: u64,
    /// Mean datagram gap of the last complete epoch.
    gap_ns: u64,
    busy: u8,
    last_rx_ns: u64,
    /// Smallest known min RTT of the connections walked in this and the previous epoch
    /// (a peer parked between its datagrams still counts for an epoch).
    rtt_ns: Option<u64>,
    prev_rtt_ns: Option<u64>,
}
impl RxModeration {
    /// A connection with this min RTT (u64::MAX: none measured yet) is being served.
    fn path(&mut self, min_rtt_ns: u64) {
        if min_rtt_ns != u64::MAX {
            self.rtt_ns = Some(self.rtt_ns.map_or(min_rtt_ns, |r| r.min(min_rtt_ns)));
        }
    }
    fn roll(&mut self, now: u64) {
        let span = now.saturating_sub(self.epoch_start_ns);
        if span < RX_MOD_EPOCH_NS {
            return;
        }
        self.prev_rtt_ns = self.rtt_ns.take();
        // An epoch not followed at once by the next one (no pass for a while) breaks the run.
        let steady = span < 2 * RX_MOD_EPOCH_NS && self.count > 0;
        self.gap_ns = if steady { span / self.count } else { u64::MAX };
        self.busy = if steady && self.gap_ns <= RX_MOD_STEADY_GAP_NS {
            self.busy.saturating_add(1)
        } else {
            0
        };
        self.count = 0;
        self.epoch_start_ns = now;
    }
    /// A pass read `packets` datagrams.
    fn drained(&mut self, now: u64, packets: usize) {
        if packets == 0 {
            return;
        }
        self.roll(now);
        self.count += packets as u64;
        self.last_rx_ns = now;
    }
    /// How long the next wait may ignore the readable socket; 0 = not at all.
    /// `cap`: the shortest pacing quantum of the active connections (a peer pacing in
    /// batches of that length gains nothing from a longer hold).
    fn hold_ns(&mut self, now: u64, cap: u64) -> u64 {
        self.roll(now);
        if self.busy < RX_MOD_BUSY_EPOCHS || now.saturating_sub(self.last_rx_ns) >= RX_MOD_STEADY_GAP_NS {
            return 0;
        }
        let rtt = match (self.rtt_ns, self.prev_rtt_ns) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b).unwrap_or(u64::MAX),
        };
        let cap = cap.min(RX_MOD_MAX_NS).min(rtt / RX_MOD_RTT_DIV);
        if cap < RX_MOD_MIN_NS {
            return 0;
        }
        self.gap_ns.saturating_mul(RX_MOD_BATCH).clamp(RX_MOD_MIN_NS, cap)
    }
}
/// Idle peers are served on this slow lane instead of every pass.
const PUMP_SLOW_LANE_NS: u64 = 1_000_000_000;
/// A peer that sent or heard a packet this recently is not idle (it may still
/// wait on its own timers).
const PUMP_IDLE_HOLD_NS: u64 = 200_000_000;
/// A parked peer with no earlier deadline is still served this often, the
/// pump's sleep cap: a pass that served every peer reached each at least this
/// often too.
const PUMP_PARK_MAX_NS: u64 = 100_000_000;
/// FxHash-style hasher for connection keys (SipHash dominated the per-pass walks).
#[derive(Default, Clone, Copy)]
struct KeyHasher(u64);
impl std::hash::Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_u16(&mut self, n: u16) {
        self.write_u64(n as u64);
    }
}
type KeyMap<V> = HashMap<ConnectionKey, V, std::hash::BuildHasherDefault<KeyHasher>>;
/// Connected peers the pump leaves out of its per-pass service until a due
/// time (Brevis pump/frame.lbc: only active peers on the fast path).
/// - A timer peer (nothing to send, no active retry) is parked until its own
///   earliest deadline, at most PUMP_PARK_MAX_NS.
/// - An idle peer (also nothing in flight, no ACK pending, no outage,
///   replacement or old cipher, quiet for PUMP_IDLE_HOLD_NS, and no deadline
///   before the slow lane) is parked until the shared ~1 s slow-lane tick,
///   where all of them are served and reclassified together.
/// A peer leaves at once when it gets work: a packet, an application send, a
/// command. The value holds the due time and the peer's queued send bytes at
/// parking (readiness accounting).
/// `active` holds every other connection key, so a pass walks only those. It
/// is rebuilt from the connection map when the counts disagree (a connection
/// came or went outside the pump's own service) or after a handshake packet.
#[derive(Default)]
struct PumpIdle {
    /// Due time, queued send bytes, and the pool-window view (frozen while
    /// parked) with whether it is left to `quiet` instead of given each pass.
    peers: KeyMap<(u64, usize, Option<pool_window::View>, bool)>,
    /// Totals of the quiet views.
    quiet: pool_window::Quiet,
    due: std::collections::BTreeSet<(u64, ConnectionKey)>,
    used: usize,
    slow_lane_ns: u64,
    active: KeyMap<()>,
    rescan: bool,
    /// Connections may have come or gone since the last `take_changed`.
    changed: bool,
    /// Connection count at the last `take_changed`, and when it last said yes.
    seen_len: usize,
    changed_ns: u64,
}
impl PumpIdle {
    fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
    fn len(&self) -> usize {
        self.peers.len()
    }
    fn contains(&self, key: &ConnectionKey) -> bool {
        !self.peers.is_empty() && self.peers.contains_key(key)
    }
    fn next_due(&self) -> Option<u64> {
        self.due.first().map(|(due, _)| *due)
    }
    /// A quiet peer (a view, idle, nothing in flight) leaves the pool window's views.
    fn park(
        &mut self,
        key: ConnectionKey,
        due: u64,
        view: Option<pool_window::View>,
        quiet: bool,
        used: usize,
    ) {
        self.unpark(&key);
        self.active.remove(&key);
        if quiet {
            let v = view.unwrap();
            self.quiet.lost += v.lost;
            self.quiet.acked_pkts += v.acked_pkts;
        }
        self.peers.insert(key, (due, used, view, quiet));
        self.due.insert((due, key));
        self.used += used;
    }
    fn unpark(&mut self, key: &ConnectionKey) -> bool {
        if self.peers.is_empty() {
            return false;
        }
        let Some((due, used, view, quiet)) = self.peers.remove(key) else {
            return false;
        };
        if quiet {
            let v = view.unwrap();
            self.quiet.lost -= v.lost;
            self.quiet.acked_pkts -= v.acked_pkts;
        }
        self.due.remove(&(due, *key));
        self.used -= used;
        true
    }
    /// The key gets served from the next pass on (a key with no connection
    /// is dropped at the next rebuild).
    fn wake(&mut self, key: &ConnectionKey) {
        if self.unpark(key) || !self.active.contains_key(key) {
            self.active.insert(*key, ());
        }
    }
    /// A connection the pump itself removed.
    fn removed(&mut self, key: &ConnectionKey) {
        self.unpark(key);
        self.active.remove(key);
        self.changed = true;
    }
    /// Whether a connection may have gone since the last call: lets per-pass
    /// bookkeeping over all peers run only then.
    /// Also true at least every `PUMP_PARK_MAX_NS`, as a backstop.
    fn take_changed(&mut self, len: usize, now: u64) -> bool {
        let changed = self.changed
            || self.rescan
            || len != self.seen_len
            || now.saturating_sub(self.changed_ns) >= PUMP_PARK_MAX_NS;
        if changed {
            self.changed_ns = now;
        }
        self.changed = false;
        self.seen_len = len;
        changed
    }
    /// Brings `active` back in line with the connection map when it may differ.
    fn sync<V>(&mut self, connections: &HashMap<ConnectionKey, V>) {
        if !self.rescan && self.active.len() + self.peers.len() == connections.len() {
            return;
        }
        self.rescan = false;
        self.changed = true;
        let gone: Vec<ConnectionKey> =
            self.peers.keys().filter(|k| !connections.contains_key(*k)).copied().collect();
        for key in gone {
            self.unpark(&key);
        }
        self.active.clear();
        for key in connections.keys() {
            if !self.peers.contains_key(key) {
                self.active.insert(*key, ());
            }
        }
    }
    /// Unpark every peer due by `now`.
    fn wake_due(&mut self, now: u64) {
        while let Some(&(due, key)) = self.due.first() {
            if due > now {
                break;
            }
            self.unpark(&key);
            self.active.insert(key, ());
        }
    }
    /// A handshake packet names an address, not a connection key.
    fn wake_address(&mut self, ip: &Ipv6Addr, port: u16) {
        self.rescan = true;
        if self.peers.is_empty() {
            return;
        }
        let keys: Vec<ConnectionKey> = self
            .peers
            .keys()
            .filter(|key| key.port == port && key.ip == *ip)
            .copied()
            .collect();
        for key in keys {
            self.unpark(&key);
        }
    }
    fn wake_all(&mut self) {
        self.peers.clear();
        self.due.clear();
        self.used = 0;
        self.quiet = Default::default();
        self.rescan = true;
    }
}
fn next_service_deadline(now: u64, due: u64) -> u64 {
    if due <= now {
        now.saturating_add(ACTIVE_RETRY_NS)
    } else {
        due
    }
}
fn send_age_ns(now: u64, sent: u64) -> u64 {
    now.saturating_sub(sent)
}
fn needs_active_retry(state: &ConnectionStateConnected, has_unsent_data: bool) -> bool {
    active_sending(state, has_unsent_data) || (state.ack_timer != u64::MAX && state.active_ack_feedback)
}
fn active_sending(state: &ConnectionStateConnected, has_unsent_data: bool) -> bool {
    // In outage the send step only emits a due outage probe, so unsent or in-flight data cannot progress.
    // Its real wakeups are parked_send_deadline (outage.next_probe_ns) and expiry. Polling every 150 us here
    // spun the owner until expiry (~120 s) after a peer vanished mid-transfer.
    state.outage.since_ns.is_none()
        && (has_unsent_data || state.packets_waiting_ack_tail < state.active_send_frontier)
}
fn parked_send_deadline(state: &ConnectionStateConnected, now: u64, cc: &CongestionPolicy) -> u64 {
    if state.outage.since_ns.is_some() {
        // Loss detection and outage entry are suspended in outage (their timers go stale in the past);
        // the next outage probe is the only send-side deadline. Expiry is scheduled by the caller.
        return state.outage.next_probe_ns;
    }
    let mut deadline = u64::MAX;
    if state.packets_waiting_ack_tail < state.send_sequence_number {
        let sent = state.send_time(state.packets_waiting_ack_tail);
        if state.RTT_mean != 0 {
            let timeout = state.loss_timer.timeout_ns(
                state.RTT_mean as u64 * 100_000,
                now.saturating_sub(state.last_ack_received_time),
                cc,
            );
            deadline = if sent == 0 {
                now
            } else {
                sent.saturating_add(timeout)
            };
        }
        if let Some(start) = state.outage.pending_since_ns {
            deadline = deadline.min(
                start
                    .max(state.last_ack_received_time)
                    .saturating_add(OUTAGE_ACK_SILENCE_NS),
            );
        }
    }
    deadline
}
pub enum UnreliableFragment<'a> {
    Plain {
        is_fin: bool,
        package_id: u64,
        data: &'a [u8],
        offset: u32,
    },
    Fec {
        /// PQ symbol frame layout (`read_frame_pq`).
        pq: bool,
        segment: Option<FecSegment>,
        package_id: u64,
        message_len: u32,
        block_bytes: u16,
        block_id: u32,
        data: &'a [u8],
    },
}
impl UnreliableSendBuffer {
    pub(crate) fn new(
        target_queue_size_us: u32,
        min_queue_size_bytes: u32,
        max_queue_size_bytes: u32,
    ) -> Self {
        Self {
            queued_ledger: QueuedLedger::default(),
            target_queue_size_us,
            min_queue_size_bytes,
            max_queue_size_bytes,
            queue_bytes_filled: 0,
            message_queue: VecDeque::new(),
            current_dscp: Dscp::BestEffort,
            packet_dscp: None,
            target_dup_no_chop: false,
            partial_send_slot: None,
            send_package_id: 0,
            package_allocator: None,
            package_lease: None,
            current_bytes_per_second: 0,
            fec_capacity_overhead_ppm: 0,
            fec_send_slot: None,
            segmented_send: None,
            fec_encode_budget: None,
            fec_prefetch_hits: 0,
            fec_prefetch_misses: 0,
            pq: false,
            fec_adaptive: None,
            next_packet_seq: 0,
            fec_packet_tags: None,
            fec_retained: HashMap::new(),
            retention_quota: std::sync::Arc::new(RetentionQuota::new(1)),
            retained_bytes: 0,
            p4_open: false,
            p4_closing: false,
            p4_sealed: false,
            p4_tail_refreshed: false,
            rescue_ready: VecDeque::new(),
            rescue_ready_count: 0,
            retained_next_prune_ns: 0,
            retained_last_prune_ns: 0,
            fec_extra_packet_tags: HashMap::new(),
            fec_rescue_package: None,
            fec_suspended: None,
            fec_now_ns: 0,
            fec_rtt_ns: 0,
            tu_unresolved: false,
            startup_geometry_guard: false,
            pq_geometry_held: false,
            exposure: ExposureSnapshot::default(),
            interleave_width: 1,
            interleave_parked: VecDeque::new(),
            interleave_last_packet: None,
            queue_payload_len: 0,
            slipstream: false,
            slipstream_head: true,
            slipstream_eligible: None,
            slipstream_turn_head: true,
            slipstream_packet: None,
            slipstream_classified: 0,
            slipstream_eligible_heads: 0,
            slipstream_head_packets: 0,
            slipstream_follow_packets: 0,
            slipstream_started: false,
            logical_root: 0,
            logical_tag: 0,
            logical_len: 0,
            slipstream_info: SlipstreamInfo::default(),
            slipstream_queue: 0,
            slipstream_payload_len: 0,
            category_bonus_percent: 0,
            category_eligible: None,
            category_bonus_messages: 0,
            category_bonus_repairs: 0,
            event_repair_q: 0,
            event_root_latched: false,
            event_repair: EventRepairInfo::default(),
            event_sink: std::sync::Arc::new(EventSink::default()),
            commit_marks: std::collections::BTreeMap::new(),
            p4_lost_tags: std::collections::BTreeMap::new(),
            p4_forget_hold_ns: P4_FORGET_FLOOR_NS,
            p4_now_ns: 0,
            p4_gate: None,
            p4_outage: false,
            p4_forgets: [0; 5],
            startup_retain: false,
            startup_pending: None,
            plain_retained: HashMap::new(),
            plain_resend: VecDeque::new(),
            startup_block: None,
            startup_info: StartupRetainInfo::default(),
            startup_sweep_ns: 0,
            startup_wake_ns: u64::MAX,
            budget_root: None,
            budget_sink: std::sync::Arc::new(std::sync::Mutex::new(BudgetBaseInfo::default())),
            target_root_sequence: 0,
            target_state: Default::default(),
        }
    }
    fn interleave_source_bytes(&self) -> usize {
        self.interleave_parked
            .iter()
            .map(MessageSendContext::source_bytes)
            .sum::<usize>()
            + source_owner_bytes(
                self.partial_send_slot.as_ref(),
                self.segmented_send.as_ref(),
                self.fec_send_slot.as_ref(),
                self.fec_suspended.as_ref(),
                &self.fec_retained,
            )
    }
    fn interleave_parkable(&self) -> bool {
        self.segmented_send.is_none()
            && self.fec_retained.is_empty()
            && self.fec_suspended.is_none()
            && self.fec_rescue_package.is_none()
            && self.fec_send_slot.as_ref().is_none_or(|f| {
                f.segment.is_none()
                    && f.message.len() <= FEC_SEGMENT_BYTES
                    && fec_layout(f.pq, f.message.len(), f.block_bytes)
                        .is_some_and(|l| l.groups == 1)
            })
    }
    fn slipstream_has_owner(&self) -> bool {
        self.partial_send_slot.is_some()
            || self.fec_send_slot.is_some()
            || self.segmented_send.is_some()
            || self.p4_open
    }
    fn slipstream_classify(&mut self, payload_len: usize) {
        if !self.slipstream_head || self.slipstream_eligible.is_some() {
            return;
        }
        let packets = owner_remaining_packets(
            self.fec_send_slot.as_ref(),
            self.fec_suspended.as_ref(),
            &self.fec_retained,
            self.segmented_send.as_ref(),
            payload_len,
            !self.slipstream_started,
            self.category_bonus_percent,
            self.category_eligible == Some(true),
        );
        let reason = medium_duration_class(
            packets,
            payload_len,
            self.current_bytes_per_second,
            self.fec_rtt_ns,
        );
        let eligible = reason == "eligible";
        self.slipstream_eligible = Some(eligible);
        self.slipstream_classified += 1;
        self.slipstream_eligible_heads += u64::from(eligible);
        let i = &mut self.slipstream_info;
        let pps = self.current_bytes_per_second as f64 / payload_len as f64;
        if i.heads_evaluated == 0 {
            i.rtt_ns_min = self.fec_rtt_ns;
            i.fair_share_pps_min = pps;
        } else {
            i.rtt_ns_min = i.rtt_ns_min.min(self.fec_rtt_ns);
            i.fair_share_pps_min = i.fair_share_pps_min.min(pps);
        }
        i.rtt_ns_max = i.rtt_ns_max.max(self.fec_rtt_ns);
        i.fair_share_pps_max = i.fair_share_pps_max.max(pps);
        i.heads_evaluated += 1;
        match reason {
            "eligible" => i.heads_eligible += 1,
            "short" => i.ineligible_short += 1,
            "long" => i.ineligible_long += 1,
            _ => i.ineligible_other += 1,
        }
    }
    fn slipstream_select(&mut self, payload_len: usize, space: usize) {
        self.slipstream_payload_len = payload_len;
        if space != payload_len || self.slipstream_packet == Some(self.next_packet_seq) {
            return;
        }
        if self.slipstream_has_owner() {
            self.slipstream_classify(payload_len);
            let mut c = MessageSendContext::empty();
            c.swap(self);
            self.interleave_parked.push_back(c);
        }
        if !self.interleave_parked.iter().any(|c| c.slipstream_head) {
            if let Some(c) = self.interleave_parked.front_mut() {
                c.slipstream_head = true;
                c.slipstream_eligible = None;
                self.slipstream_turn_head = true;
                self.slipstream_info.head_promotions += 1;
            } else {
                self.slipstream_head = true;
                self.slipstream_eligible = None;
                self.slipstream_turn_head = true;
                return;
            }
        }
        let head_index = self
            .interleave_parked
            .iter()
            .position(|c| c.slipstream_head)
            .unwrap();
        if self.interleave_parked[head_index]
            .slipstream_eligible
            .is_none()
        {
            let mut c = self.interleave_parked.remove(head_index).unwrap();
            c.swap(self);
            self.slipstream_classify(payload_len);
            c.swap(self);
            self.interleave_parked.insert(head_index, c);
        }
        let eligible = self.interleave_parked[head_index].slipstream_eligible == Some(true);
        if eligible && !self.slipstream_turn_head && self.interleave_parked.len() == 1 {
            if let Some((_, m)) = self.message_queue.front() {
                let reserve =
                    m.capacity()
                        .saturating_add(if self.segmented_class(m.len(), payload_len) {
                            m.len()
                        } else {
                            0
                        });
                if self.interleave_source_bytes().saturating_add(reserve)
                    <= self.current_byte_capacity() as usize
                {
                    let (dscp, m) = self.message_queue.pop_front().unwrap();
                    self.current_dscp = dscp;
                    self.slipstream_head = false;
                    self.slipstream_eligible = None;
                    self.start_message(m, payload_len);
                    if self.slipstream_has_owner() {
                        let mut c = MessageSendContext::empty();
                        c.swap(self);
                        self.interleave_parked.push_back(c);
                    }
                }
            }
        }
        debug_assert!(self.interleave_parked.len() <= 2);
        let unstarted = |c: &MessageSendContext| {
            !c.slipstream_started
                || c.fec_send_slot.as_ref().is_some_and(|f| f.next_id == 0)
                || c.partial_send_slot
                    .as_ref()
                    .is_some_and(|(_, offset)| *offset == 0)
        };
        let older_unstarted = self
            .interleave_parked
            .iter()
            .any(|c| c.slipstream_head && unstarted(c));
        let prefer_head = !eligible || self.slipstream_turn_head;
        let preferred = self
            .interleave_parked
            .iter()
            .position(|c| c.slipstream_head == prefer_head)
            .unwrap_or(head_index);
        let mut choice = None;
        for index in [preferred, 1usize.saturating_sub(preferred)] {
            let Some(c) = self.interleave_parked.get_mut(index) else {
                continue;
            };
            if !c.slipstream_head && unstarted(c) && older_unstarted {
                continue;
            }
            let ready_repair = c.rescue_ready.iter().any(|p| {
                c.fec_retained
                    .get_mut(p)
                    .is_some_and(|r| Self::encoder_ready(&mut r.slot))
            });
            let needs_restart = |f: &FecSendSlot| {
                let header = f.header_size();
                let layout =
                    fec_layout(f.pq, f.message.len(), f.block_bytes).unwrap();
                header
                    + crate::fec::block_len(
                        f.message.len(),
                        f.block_bytes,
                        layout.wire_id(f.next_id),
                    )
                    > payload_len
            };
            let needs_layout_id = c
                .fec_send_slot
                .as_ref()
                .map_or(c.segmented_send.is_some(), needs_restart);
            let id_ready = !needs_layout_id
                || self.package_allocator.as_ref().is_none_or(|ids| {
                    *ids.live.lock().unwrap() < 1024
                        && ids.load(std::sync::atomic::Ordering::Relaxed) < u64::MAX
                });
            let ready = ready_repair
                || id_ready
                    && c.fec_send_slot.as_mut().is_none_or(|f| {
                        (!needs_restart(f) || Self::encoder_initialized(f))
                            && Self::encoder_ready(f)
                    });
            if ready {
                choice = Some(index);
                break;
            }
        }
        let mut c = self
            .interleave_parked
            .remove(choice.unwrap_or(preferred))
            .unwrap();
        c.swap(self);
    }
    fn slipstream_emitted(&mut self, payload_len: usize) {
        if !self.slipstream {
            return;
        }
        if !self.slipstream_started {
            self.slipstream_started = true;
            if !self.slipstream_head {
                let kind = if self.logical_len > FEC_SEGMENT_BYTES
                    || self.segmented_send.is_some()
                    || self
                        .fec_send_slot
                        .as_ref()
                        .is_some_and(|f| f.segment.is_some())
                {
                    "segmented_giant"
                } else if self.fec_send_slot.is_some() {
                    "ordinary_fec"
                } else {
                    "tiny_whole_or_packed"
                };
                match kind {
                    "segmented_giant" => self.slipstream_info.follower_starts_segmented_giant += 1,
                    "ordinary_fec" => self.slipstream_info.follower_starts_ordinary_fec += 1,
                    _ => self.slipstream_info.follower_starts_tiny_whole_or_packed += 1,
                }
            }
        }
        let concurrent = 1 + self
            .interleave_parked
            .iter()
            .filter(|c| c.slipstream_started)
            .count() as u64;
        self.slipstream_info.max_concurrent_started_messages = self
            .slipstream_info
            .max_concurrent_started_messages
            .max(concurrent);
        if concurrent > 2 {
            self.slipstream_info.recursive_windows += 1;
        }
        if self.slipstream_packet == Some(self.next_packet_seq) {
            return;
        }
        self.slipstream_packet = Some(self.next_packet_seq);
        if self.slipstream_head {
            self.slipstream_head_packets += 1;
            if self.slipstream_eligible == Some(true)
                && (!self.interleave_parked.is_empty() || !self.message_queue.is_empty())
            {
                self.slipstream_info.head_packets_alternated += 1;
            }
        } else {
            self.slipstream_follow_packets += 1;
            self.slipstream_info.follower_packets += 1;
        }
        self.slipstream_turn_head = !self.slipstream_head;
    }
    fn interleave_select(&mut self, payload_len: usize, space: usize) {
        if self.slipstream {
            self.slipstream_select(payload_len, space);
            return;
        }
        if self.interleave_width == 1
            || space != payload_len
            || self.interleave_last_packet == Some(self.next_packet_seq)
            || self.fec_adaptive.is_none()
            || !self.interleave_parkable()
        {
            return;
        }
        self.interleave_last_packet = Some(self.next_packet_seq);
        let eligible_head = self.message_queue.front().is_some_and(|(_, m)| {
            m.len() <= payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE)
                || !self.segmented_class(m.len(), payload_len)
                    && self
                        .fec_block_bytes(m.len(), payload_len)
                        .and_then(|b| fec_layout(self.pq, m.len(), b))
                        .is_some_and(|l| l.groups == 1)
        });
        let selected = self.partial_send_slot.is_some() || self.fec_send_slot.is_some();
        if self.interleave_parked.is_empty() && (!selected || !eligible_head) {
            return;
        }
        if selected {
            let mut current = MessageSendContext::empty();
            current.swap(self);
            self.interleave_parked.push_back(current);
        }
        if eligible_head && self.interleave_parked.len() < self.interleave_width {
            let bytes = self.message_queue.front().unwrap().1.capacity();
            if self.interleave_source_bytes().saturating_add(bytes)
                <= self.current_byte_capacity() as usize
            {
                let (dscp, message) = self.message_queue.pop_front().unwrap();
                self.current_dscp = dscp;
                if self.start_message(message, payload_len) {
                    let mut added = MessageSendContext::empty();
                    added.swap(self);
                    self.interleave_parked.push_back(added);
                }
            }
        }
        let unstarted = |c: &MessageSendContext| {
            c.fec_send_slot.as_ref().is_some_and(|f| f.next_id == 0)
                || c.partial_send_slot
                    .as_ref()
                    .is_some_and(|(_, offset)| *offset == 0)
        };
        let first_start = self
            .interleave_parked
            .iter()
            .filter(|c| unstarted(c))
            .map(|c| c.send_package_id)
            .min();
        let count = self.interleave_parked.len();
        let mut selected = false;
        for _ in 0..count {
            let mut context = self.interleave_parked.pop_front().unwrap();
            let in_order = !unstarted(&context) || Some(context.send_package_id) == first_start;
            let ready = in_order
                && context.fec_send_slot.as_mut().is_none_or(|f| {
                    (f.block_bytes + f.header_size() <= payload_len
                        || Self::encoder_initialized(f))
                        && Self::encoder_ready(f)
                });
            if ready {
                context.swap(self);
                selected = true;
                break;
            }
            self.interleave_parked.push_back(context);
        }
        if !selected && count > 0 {
            let index = first_start
                .and_then(|id| {
                    self.interleave_parked
                        .iter()
                        .position(|c| c.send_package_id == id)
                })
                .unwrap_or(0);
            let mut context = self.interleave_parked.remove(index).unwrap();
            context.swap(self);
        }
    }
    fn encoder_ready(f: &mut FecSendSlot) -> bool {
        if f.next_id < f.k || f.next_id >= f.n {
            return true;
        }
        Self::encoder_initialized(f)
    }
    /// Whether the unit's encoder is settled (ready or failed). A unit whose encoder is still
    /// building on the pump emits no repair until it is; it never sends a wrong symbol.
    fn encoder_initialized(f: &mut FecSendSlot) -> bool {
        #[cfg(test)]
        if matches!(f.encoder, FecEncoderState::Deferred) {
            f.encoder = match fec_layout(f.pq, f.message.len(), f.block_bytes)
                .and_then(|l| crate::fec::encode_message_layout(f.message.clone(), l))
            {
                Some(encoder) => FecEncoderState::Ready(encoder),
                None => FecEncoderState::Failed,
            };
        }
        !f.encoder.is_building()
    }
    /// An admitted FEC unit of this queue still has equations to send (the unit holds the queue TU).
    fn holds_unit(&self) -> bool {
        let open = |f: &Option<FecSendSlot>| f.as_ref().is_some_and(|f| f.next_id < f.n);
        let sealing = self.p4_closing && self.fec_rescue_package.is_none();
        (open(&self.fec_send_slot) && !sealing)
            || self.fec_suspended.is_some()
            || self.rescue_ready_count != 0
            || self.interleave_parked.iter().any(|c| open(&c.fec_send_slot))
    }
    /// The queue TU (PROTOCOL.md "Queue TU") as a plaintext payload length, given `current`, the
    /// payload length of the connection's effective TU. A decrease clamps at once; a raise is taken
    /// only while no admitted unit is open, so the next unit is admitted at the new TU. Never lowers
    /// on its own.
    fn queue_payload(&mut self, current: usize) -> usize {
        if self.queue_payload_len == 0
            || self.queue_payload_len > current
            || (self.queue_payload_len < current && !self.holds_unit())
        {
            self.queue_payload_len = current;
        }
        self.queue_payload_len
    }
    fn can_emit(&mut self) -> bool {
        self.reclaim_finished_partial();
        if self
            .interleave_parked
            .iter_mut()
            .any(|c| c.fec_send_slot.as_mut().is_none_or(Self::encoder_ready))
        {
            return true;
        }
        if self.interleave_width > 1 && !self.message_queue.is_empty() && self.interleave_parkable()
        {
            return true;
        }
        if self.partial_send_slot.is_some() || !self.plain_resend.is_empty() {
            return true;
        }
        if self.fec_rescue_package.is_none() {
            if let Some(package) = self.ready_rescue_package() {
                if let Some(r) = self.fec_retained.get_mut(&package) {
                    return Self::encoder_ready(&mut r.slot);
                }
            }
        }
        if let Some(f) = &mut self.fec_send_slot {
            return Self::encoder_ready(f);
        }
        self.has_unsent_data()
    }
    pub fn fec_prepare_packet(&mut self, seq: u64) {
        self.next_packet_seq = seq;
        if let Some(tags) = &mut self.fec_packet_tags {
            tags.take((seq % PACKETS_WAITING_ACK_CAPACITY) as usize);
        }
        self.fec_extra_packet_tags
            .remove(&(seq % PACKETS_WAITING_ACK_CAPACITY));
    }
    fn tag_symbol(&mut self, package: u64, ordinal: u32) {
        let index = self.next_packet_seq % PACKETS_WAITING_ACK_CAPACITY;
        let tags = self.fec_packet_tags.get_or_insert_with(PacketTags::default);
        let tag = tags.get(index as usize);
        let count = ((tag >> 32) & 0xffff_ffff) as u32;
        let tag = if count > 0
            && tag >> 64 == package as u128
            && (tag as u32).saturating_add(count) == ordinal
        {
            tag + (1u128 << 32)
        } else {
            if count > 0 {
                self.fec_extra_packet_tags
                    .entry(index)
                    .or_default()
                    .push(tag);
            }
            ((package as u128) << 64) | (1u128 << 32) | ordinal as u128
        };
        tags.set(index as usize, tag);
    }
    fn fec_on_packet_finalized(&mut self, seq: u64, lost: bool) {
        if seq > self.next_packet_seq || self.next_packet_seq - seq >= PACKETS_WAITING_ACK_CAPACITY
        {
            return;
        }
        let Some(tags) = &mut self.fec_packet_tags else {
            return;
        };
        let index = seq % PACKETS_WAITING_ACK_CAPACITY;
        let tag = tags.take(index as usize);
        let extra = self.fec_extra_packet_tags.remove(&index);
        self.fec_finalize_tags(seq, lost, extra.as_deref().unwrap_or(&[]));
        if tag != 0 {
            self.fec_finalize_tags(seq, lost, &[tag]);
        }
    }
    fn fec_finalize_tags(&mut self, seq: u64, lost: bool, tags: &[u128]) {
        for &tag in tags {
            let count = ((tag >> 32) & 0xffff_ffff) as u32;
            if count == 0 {
                continue;
            }
            let package = (tag >> 64) as u64;
            if self.plain_finalized(seq, lost, tag) {
                continue;
            }
            if let Some(index) = self
                .interleave_parked
                .iter()
                .position(|c| c.owns_package(package))
            {
                let mut context = self.interleave_parked.remove(index).unwrap();
                context.swap(self);
                self.fec_finalize_tags(seq, lost, &[tag]);
                context.swap(self);
                self.interleave_parked.insert(index, context);
                continue;
            }
            let active = self.fec_send_slot.is_some()
                && package == self.fec_rescue_package.unwrap_or(self.send_package_id);
            let suspended = self.fec_suspended.is_some() && package == self.send_package_id;
            let retained = self.fec_retained.contains_key(&package);
            let was_ready = self
                .fec_retained
                .get(&package)
                .is_some_and(|r| r.slot.next_id > 0 && r.slot.next_id < r.slot.n);
            let f = if active {
                self.fec_send_slot.as_mut()
            } else if suspended {
                self.fec_suspended.as_mut()
            } else {
                self.fec_retained.get_mut(&package).map(|r| &mut r.slot)
            };
            let Some(f) = f else { continue };
            let first = tag as u32;
            if seq < f.first_seq || first.saturating_add(count) > f.next_id {
                continue;
            }
            if lost {
                self.p4_lost_tags
                    .entry(seq)
                    .or_insert_with(|| (seq, Vec::new()))
                    .1
                    .push(tag);
            }
            f.finalized_symbols = f.finalized_symbols.saturating_add(count);
            if lost {
                f.lost = f.lost.saturating_add(count);
                {
                    let layout =
                        fec_layout(f.pq, f.message.len(), f.block_bytes).unwrap();
                    for ordinal in first..first + count {
                        let group = layout.local_id(layout.wire_id(ordinal)).0;
                        f.group_lost[group] = f.group_lost[group].saturating_add(1);
                    }
                }
                if let Some(a) = &self.fec_adaptive {
                    f.refresh_plan(a);
                }
            }
            // Startup retention: a unit short of its receipts with nothing left to wait for and
            // no repair planned gets its deficit planned.
            if f.startup_topup() {
                self.startup_info.topup_rounds += 1;
            }
            if retained {
                let ready = f.next_id < f.n;
                let done = !ready && f.finalized_symbols >= f.next_id;
                if ready && !was_ready {
                    self.rescue_ready.push_back(package);
                    self.rescue_ready_count += 1;
                }
                if !ready && was_ready {
                    self.rescue_ready_count -= 1;
                }
                if done {
                    if self.p4_sealed || f.detached() {
                        self.p4_forgets[P4Forget::Finalized as usize] += 1;
                    }
                    self.startup_info.released_unconfirmed +=
                        u64::from(f.startup.is_some() && !f.p4_delivered_enough());
                    self.remove_retained(package);
                    self.p4_settle();
                }
            }
            // Repair turns (PROTOCOL.md, after "Loss top-up"): a loss of the unit being rescued
            // keeps its replacement planned but gives up its turn behind the other ready units of
            // this queue, so a unit the receiver refuses for room cannot starve them.
            if active && lost && self.fec_rescue_package.is_some() && self.rescue_ready_count != 0
            {
                let slot = self.fec_send_slot.take().unwrap();
                self.fec_rescue_package = None;
                // Its entry from when it was picked may still be at the front.
                self.rescue_ready.retain(|&p| p != package);
                self.retain_fec(slot, package);
                self.resume_suspended();
            }
        }
    }
    fn p4_slot_mut(&mut self, seq: u64, tag: u128) -> Option<&mut FecSendSlot> {
        let package = (tag >> 64) as u64;
        let count = ((tag >> 32) & 0xffff_ffff) as u32;
        let f = if self.fec_send_slot.is_some()
            && package == self.fec_rescue_package.unwrap_or(self.send_package_id)
        {
            self.fec_send_slot.as_mut()
        } else if self.fec_suspended.is_some() && package == self.send_package_id {
            self.fec_suspended.as_mut()
        } else {
            self.fec_retained.get_mut(&package).map(|r| &mut r.slot)
        }?;
        (count != 0 && seq >= f.first_seq && (tag as u32).saturating_add(count) <= f.next_id)
            .then_some(f)
    }
    fn p4_parked(&mut self, tag: u128, apply: impl FnOnce(&mut Self)) -> bool {
        let package = (tag >> 64) as u64;
        let Some(index) = self
            .interleave_parked
            .iter()
            .position(|c| c.owns_package(package))
        else {
            return false;
        };
        let mut context = self.interleave_parked.remove(index).unwrap();
        context.swap(self);
        apply(self);
        context.swap(self);
        self.interleave_parked.insert(index, context);
        true
    }
    /// The socket accepted a datagram carrying `tag` at `sent`. Only this moves the forget cap of
    /// a sealed unit (or one startup retention keeps), to `sent` plus the cap of this moment.
    fn p4_tag_committed(&mut self, seq: u64, tag: u128, sent: u64) {
        let hold = self.p4_forget_hold_ns;
        if let Some(p) = self.plain_retained.get_mut(&((tag >> 64) as u64)) {
            p.last_commit_ns = p.last_commit_ns.max(sent);
            p.expires_ns = p.last_commit_ns.saturating_add(hold);
            return;
        }
        if self.p4_parked(tag, |q| q.p4_tag_committed(seq, tag, sent)) {
            return;
        }
        let sealed = self.p4_sealed;
        if let Some(f) = self.p4_slot_mut(seq, tag) {
            f.p4_last_commit_ns = f.p4_last_commit_ns.max(sent);
            if sealed || f.detached() {
                f.p4_expires_ns = f.p4_last_commit_ns.saturating_add(hold);
            }
        }
    }
    /// A positive receipt arrived for a datagram carrying `tag`. Each symbol counts once, whether
    /// the receipt is for the original, its duplicate copy, or a datagram already declared lost.
    fn p4_tag_acked(&mut self, seq: u64, tag: u128) {
        if self.plain_acked(tag) {
            return;
        }
        if self.p4_parked(tag, |q| q.p4_tag_acked(seq, tag)) {
            return;
        }
        let sealed = self.p4_sealed;
        let Some(f) = self.p4_slot_mut(seq, tag) else {
            return;
        };
        let first = tag as u32;
        let count = ((tag >> 32) & 0xffff_ffff) as u32;
        for ordinal in first..first + count {
            let (word, bit) = (ordinal as usize / 64, 1u64 << (ordinal % 64));
            if f.p4_acked.len() <= word {
                f.p4_acked.resize(word + 1, 0);
            }
            if f.p4_acked[word] & bit == 0 {
                f.p4_acked[word] |= bit;
                f.p4_count_delivered(ordinal);
            }
        }
        // The receiver holds this unit's identity now: it leaves the id window.
        if let Some(w) = f.startup.as_mut().and_then(|s| s.window.as_mut()) {
            w.seen();
        }
        if f.p4_delivered_enough() && (sealed || f.detached()) {
            self.p4_forget_unit((tag >> 64) as u64, P4Forget::Delivered);
        }
    }
    fn p4_lost_acked(&mut self, seq: u64) {
        if let Some((tagged, tags)) = self.p4_lost_tags.remove(&seq) {
            for tag in tags {
                self.p4_tag_acked(tagged, tag);
            }
        }
    }
    /// Startup retention: a datagram carrying a retained single-datagram message was
    /// acknowledged. The whole frame, or every fragment of a chopped first send, delivers it.
    fn plain_acked(&mut self, tag: u128) -> bool {
        let package = (tag >> 64) as u64;
        let Some(p) = self.plain_retained.get_mut(&package) else {
            return false;
        };
        let ordinal = tag as u32;
        if ordinal != PLAIN_TAG_WHOLE {
            p.fragments_acked |= 1u32.checked_shl(ordinal - 1).unwrap_or(0);
        }
        let all = 1u32.checked_shl(p.fragments.into()).map_or(u32::MAX, |b| b - 1);
        if ordinal == PLAIN_TAG_WHOLE || (p.sent && p.fragments != 0 && p.fragments_acked == all)
        {
            self.plain_release(package, true);
        }
        true
    }
    /// Startup retention: a datagram carrying a retained single-datagram message was resolved.
    /// A loss queues one resend of the whole message, ahead of new messages.
    fn plain_finalized(&mut self, seq: u64, lost: bool, tag: u128) -> bool {
        let package = (tag >> 64) as u64;
        let Some(p) = self.plain_retained.get_mut(&package) else {
            return false;
        };
        p.outstanding = p.outstanding.saturating_sub(1);
        if !lost {
            return true;
        }
        self.p4_lost_tags
            .entry(seq)
            .or_insert_with(|| (seq, Vec::new()))
            .1
            .push(tag);
        if p.queued {
            return true;
        }
        if p.resends >= STARTUP_PLAIN_RESENDS {
            self.plain_release(package, false);
        } else {
            p.queued = true;
            // A chopped first send still in progress queues its resend when it finishes.
            if p.sent {
                self.plain_resend.push_back(package);
            }
        }
        true
    }
    fn plain_release(&mut self, package: u64, delivered: bool) {
        if let Some(p) = self.plain_retained.remove(&package) {
            if p.queued {
                self.plain_resend.retain(|&queued| queued != package);
            }
            self.startup_info.released_unconfirmed += u64::from(!delivered);
            self.p4_settle();
        }
    }
    /// Forgets one sealed unit. A repair it was sending is cancelled with it; datagrams already
    /// serialized keep their bytes but find no owner on commit, receipt or loss.
    fn p4_forget_unit(&mut self, package: u64, cause: P4Forget) {
        let slot = if self.fec_rescue_package == Some(package) && self.fec_send_slot.is_some() {
            let slot = self.fec_send_slot.take();
            self.fec_rescue_package = None;
            self.resume_suspended();
            slot
        } else {
            self.remove_retained(package).map(|r| r.slot)
        };
        let Some(slot) = slot else {
            return;
        };
        self.startup_info.released_unconfirmed += u64::from(
            slot.startup.is_some()
                && !matches!(cause, P4Forget::Delivered)
                && !slot.p4_delivered_enough(),
        );
        self.p4_forgets[cause as usize] += 1;
        self.p4_settle();
    }
    fn p4_sealed_packages(&self) -> Vec<u64> {
        let active = self
            .fec_rescue_package
            .filter(|_| self.fec_send_slot.is_some());
        self.fec_retained.keys().copied().chain(active).collect()
    }
    /// Startup retention keeps `package` past rule (b): its root is no longer the newest on the
    /// queue. From here it is forgotten when delivered, when resolved with no repair due, or at
    /// the cap from its latest accepted send. False: not a startup-retained unit.
    fn p4_detach(&mut self, package: u64) -> bool {
        let hold = self.p4_forget_hold_ns;
        let f = if self.fec_rescue_package == Some(package) {
            self.fec_send_slot.as_mut()
        } else {
            self.fec_retained.get_mut(&package).map(|r| &mut r.slot)
        };
        let Some(f) = f else {
            return false;
        };
        let Some(s) = &mut f.startup else {
            return false;
        };
        if !s.detached {
            s.detached = true;
            f.p4_expires_ns = f.p4_last_commit_ns.saturating_add(hold);
        }
        true
    }
    /// Forgets every unit of the sealed root. Rule (b), a newer message on the queue, passes
    /// over the units startup retention keeps.
    fn p4_forget_sealed(&mut self, cause: P4Forget) {
        if !self.p4_sealed {
            return;
        }
        for package in self.p4_sealed_packages() {
            if matches!(cause, P4Forget::Newer) && self.p4_detach(package) {
                continue;
            }
            self.p4_forget_unit(package, cause);
        }
        self.p4_settle();
    }
    /// Forgets sealed units whose cap passed. Each unit's expiry was fixed at the seal or at its
    /// latest accepted send; a later RTT change does not move it, and it keeps running through an
    /// outage. A short unit is forgotten only once all its symbols are resolved
    /// (`p4_cap_may_forget`).
    ///
    /// Startup retention: units kept past their root (detached) and retained single-datagram
    /// messages follow the same cap. They are swept at most every `STARTUP_SWEEP_NS`, a sealed
    /// root's units on every call.
    fn p4_forget_expired(&mut self, now: u64) {
        self.p4_now_ns = self.p4_now_ns.max(now);
        let rescue = self.fec_rescue_package.is_some() && self.fec_send_slot.is_some();
        let kept = rescue || !self.fec_retained.is_empty() || !self.plain_retained.is_empty();
        let sweep = kept && now >= self.startup_sweep_ns;
        if !kept {
            self.startup_wake_ns = u64::MAX;
        }
        if !self.p4_sealed && !sweep {
            return;
        }
        if let Some((_, last)) = self.p4_gate {
            if now.saturating_sub(last) >= P4_GATE_SILENCE_NS {
                // No positive receipt for a while: the path may be stalled with our
                // symbols in it. Losses are not yet knowable; keep the unit.
                return;
            }
        }
        let floor = self
            .p4_gate
            .map_or(0, |(resume, _)| resume.saturating_add(self.p4_forget_hold_ns));
        // Once serviced, the cap is also measured with the CURRENT hold: a stall inflates
        // rtt_mean and with it the loss timeout, so the hold stored at the last send would
        // forget a unit before its losses can be declared.
        let cur = self.p4_gate.map(|_| self.p4_forget_hold_ns);
        let outage = self.p4_outage;
        let sealed = self.p4_sealed;
        let due = |last_commit_ns: u64, expires_ns: u64| {
            let current = cur.map_or(0, |h| last_commit_ns.saturating_add(h));
            now >= expires_ns.max(floor).max(current)
        };
        let expired = |f: &FecSendSlot| {
            (sealed || f.detached())
                && due(f.p4_last_commit_ns, f.p4_expires_ns)
                && f.p4_cap_may_forget(outage)
        };
        if self.fec_rescue_package.is_some() && self.fec_send_slot.as_ref().is_some_and(expired) {
            self.p4_forget_unit(self.fec_rescue_package.unwrap(), P4Forget::Cap);
        }
        let packages: Vec<u64> = self
            .fec_retained
            .iter()
            .filter(|(_, r)| expired(&r.slot))
            .map(|(&p, _)| p)
            .collect();
        for package in packages {
            self.p4_forget_unit(package, P4Forget::Cap);
        }
        if sweep {
            let plain: Vec<u64> = self
                .plain_retained
                .iter()
                .filter(|(_, p)| due(p.last_commit_ns, p.expires_ns) && p.cap_may_forget(outage))
                .map(|(&p, _)| p)
                .collect();
            for package in plain {
                self.plain_release(package, false);
            }
            // What startup retention still keeps past its root wakes the pump at its earliest
            // cap, and no sooner than the next sweep.
            self.startup_sweep_ns = now.saturating_add(STARTUP_SWEEP_NS);
            let hold = self.p4_forget_hold_ns;
            let earliest = self
                .fec_retained
                .values()
                .map(|r| &r.slot)
                .chain(
                    self.fec_send_slot
                        .as_ref()
                        .filter(|_| self.fec_rescue_package.is_some()),
                )
                .filter(|f| f.detached())
                .map(|f| (f.p4_expires_ns, f.p4_last_commit_ns))
                .chain(
                    self.plain_retained
                        .values()
                        .map(|p| (p.expires_ns, p.last_commit_ns)),
                )
                .map(|(expires_ns, last_commit_ns)| {
                    expires_ns.max(last_commit_ns.saturating_add(hold))
                })
                .min();
            self.startup_wake_ns = earliest.map_or(u64::MAX, |d| d.max(self.startup_sweep_ns));
        }
        self.p4_settle();
    }
    fn p4_forget_deadline(&self) -> u64 {
        // Past the silence mark the cap waits for a receipt (see below).
        let startup = match self.p4_gate {
            Some((_, last)) if self.startup_wake_ns >= last.saturating_add(P4_GATE_SILENCE_NS) => {
                u64::MAX
            }
            _ => self.startup_wake_ns,
        };
        if !self.p4_sealed {
            return startup;
        }
        self.fec_retained
            .values()
            .map(|r| &r.slot)
            .chain(
                self.fec_send_slot
                    .as_ref()
                    .filter(|_| self.fec_rescue_package.is_some()),
            )
            .filter(|f| f.p4_cap_may_forget(self.p4_outage))
            .map(|f| match self.p4_gate {
                Some(_) => f
                    .p4_expires_ns
                    .max(f.p4_last_commit_ns.saturating_add(self.p4_forget_hold_ns)),
                None => f.p4_expires_ns,
            })
            .min()
            .map_or(u64::MAX, |d| match self.p4_gate {
                // Past the silence mark the cap waits for a receipt, which
                // wakes the pump anyway; do not schedule a wake that cannot forget.
                Some((resume, last)) => {
                    let d = d.max(resume.saturating_add(self.p4_forget_hold_ns));
                    if d >= last.saturating_add(P4_GATE_SILENCE_NS) { u64::MAX } else { d }
                }
                None => d,
            })
            .min(startup)
    }
    /// A sealed root with no unit left is fully forgotten. Units startup retention keeps past
    /// their root (detached) are not the sealed root's.
    fn p4_settle(&mut self) {
        let rescue = self.fec_rescue_package.is_some() && self.fec_send_slot.is_some();
        if self.p4_sealed
            && self.fec_retained.values().all(|r| r.slot.detached())
            && !(rescue && !self.fec_send_slot.as_ref().is_some_and(|f| f.detached()))
        {
            self.p4_sealed = false;
        }
        if !self.p4_sealed
            && !self.p4_open
            && !rescue
            && self.fec_retained.is_empty()
            && self.plain_retained.is_empty()
        {
            self.rescue_ready.clear();
            self.p4_lost_tags.clear();
            self.plain_resend.clear();
        }
    }
    /// The root sealed with units still unresolved: keep them, within the retention quota, for
    /// late loss top-up. Each unit's expiry is fixed here from its latest accepted send and the
    /// cap of this moment; a unit already past it is forgotten at once.
    fn p4_seal_retained(&mut self) {
        self.p4_sealed = true;
        let hold = self.p4_forget_hold_ns;
        if let Some(f) = self
            .fec_send_slot
            .as_mut()
            .filter(|_| self.fec_rescue_package.is_some())
        {
            f.p4_expires_ns = f.p4_last_commit_ns.saturating_add(hold);
        }
        for package in self.p4_sealed_packages() {
            let Some(r) = self.fec_retained.get_mut(&package) else {
                continue;
            };
            r.slot.p4_expires_ns = r.slot.p4_last_commit_ns.saturating_add(hold);
            if r.slot.p4_delivered_enough() {
                self.p4_forget_unit(package, P4Forget::Delivered);
                continue;
            }
            // A startup-retained unit holds its quota charge from its start.
            if r.slot.startup.is_some() {
                continue;
            }
            if r.slot.retention_lease.is_none() {
                r.slot.retention_lease = self.retention_quota.acquire(r.slot.message.len());
            }
            if r.slot.retention_lease.is_none() {
                self.p4_forget_unit(package, P4Forget::Quota);
            }
        }
        self.p4_forget_expired(self.p4_now_ns);
    }
    fn remove_retained(&mut self, package: u64) -> Option<RetainedFecSlot> {
        let r = self.fec_retained.remove(&package)?;
        self.retained_bytes -= r.slot.message.len();
        if r.slot.next_id > 0 && r.slot.next_id < r.slot.n {
            self.rescue_ready_count -= 1;
        }
        Some(r)
    }
    fn ready_rescue_package(&mut self) -> Option<u64> {
        while let Some(&package) = self.rescue_ready.front() {
            if self
                .fec_retained
                .get(&package)
                .is_some_and(|r| r.expires_ns <= self.fec_now_ns)
            {
                self.remove_retained(package);
            }
            if self
                .fec_retained
                .get(&package)
                .is_some_and(|r| r.slot.next_id > 0 && r.slot.next_id < r.slot.n)
            {
                return Some(package);
            }
            self.rescue_ready.pop_front();
        }
        None
    }
    fn fec_prune_retained(&mut self) {
        if self.fec_now_ns < self.retained_next_prune_ns {
            return;
        }
        let expired: Vec<u64> = self
            .fec_retained
            .iter()
            .filter(|(_, r)| r.expires_ns <= self.fec_now_ns)
            .map(|(&p, _)| p)
            .collect();
        for package in expired {
            self.remove_retained(package);
        }
        self.retained_last_prune_ns = self.fec_now_ns;
        self.retained_next_prune_ns = self
            .fec_now_ns
            .saturating_add(10_000_000)
            .min(
                self.fec_retained
                    .values()
                    .map(|r| r.expires_ns)
                    .min()
                    .unwrap_or(u64::MAX),
            )
            .max(self.fec_now_ns.saturating_add(1_000_000));
    }
    fn retain_fec(&mut self, mut slot: FecSendSlot, package: u64) {
        if matches!(slot.encoder, FecEncoderState::Failed) {
            return;
        }
        if !(self.p4_open || self.p4_sealed) {
            // Its root is gone: only startup retention keeps it.
            let Some(s) = &mut slot.startup else {
                return;
            };
            if !s.detached {
                s.detached = true;
                slot.p4_expires_ns = slot.p4_last_commit_ns.saturating_add(self.p4_forget_hold_ns);
            }
        }
        slot.original_symbols.get_or_insert(slot.next_id);
        self.remove_retained(package);
        let kept = self.p4_sealed || slot.detached();
        if slot.startup_topup() {
            self.startup_info.topup_rounds += 1;
        }
        if slot.next_id >= slot.n && slot.finalized_symbols >= slot.next_id {
            if kept {
                self.p4_forgets[P4Forget::Finalized as usize] += 1;
            }
            self.startup_info.released_unconfirmed +=
                u64::from(slot.startup.is_some() && !slot.p4_delivered_enough());
            return;
        }
        if kept && slot.p4_delivered_enough() {
            self.p4_forgets[P4Forget::Delivered as usize] += 1;
            return;
        }
        self.retained_bytes += slot.message.len();
        if slot.next_id < slot.n {
            self.rescue_ready.push_back(package);
            self.rescue_ready_count += 1;
        }
        self.fec_retained.insert(
            package,
            RetainedFecSlot {
                slot,
                package,
                expires_ns: u64::MAX,
            },
        );
    }
    #[inline]
    pub fn current_byte_capacity(&self) -> u32 {
        let mut dynamic_target =
            self.target_queue_size_us as u64 * self.current_bytes_per_second / 1000_000;
        if self.fec_capacity_overhead_ppm != 0 {
            dynamic_target =
                dynamic_target * 1_000_000 / (1_000_000 + self.fec_capacity_overhead_ppm as u64);
        }
        dynamic_target
            .max(self.min_queue_size_bytes as u64)
            .min(self.max_queue_size_bytes as u64) as u32
    }
    pub fn submit_messages(&mut self, new_messages: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        self.submit_classified_messages(
            new_messages
                .into_iter()
                .map(|m| (Dscp::BestEffort, m))
                .collect(),
        )
        .into_iter()
        .map(|(_, m)| m)
        .collect()
    }
    pub fn submit_classified_messages(
        &mut self,
        new_messages: Vec<(Dscp, Vec<u8>)>,
    ) -> Vec<(Dscp, Vec<u8>)> {
        self.reclaim_finished_partial();
        let capacity = self.current_byte_capacity() as usize;
        let mut iter = new_messages.into_iter();
        let mut rejected = Vec::new();
        while let Some((dscp, m)) = iter.next() {
            if self.queue_bytes_filled == 0 || self.queue_bytes_filled + m.len() <= capacity {
                self.queue_bytes_filled += m.len();
                self.message_queue.push_back((dscp, m));
                self.p4_forget_sealed(P4Forget::Newer);
            } else {
                rejected.push((dscp, m));
                rejected.extend(iter);
                break;
            }
        }
        rejected
    }
    pub fn free_bytes(&mut self) -> u64 {
        self.reclaim_finished_partial();
        if self.queue_bytes_filled == 0 {
            return u64::MAX;
        }
        (self.current_byte_capacity() as u64).saturating_sub(self.queue_bytes_filled as u64)
    }
    pub fn has_unsent_data(&self) -> bool {
        if !self.interleave_parked.is_empty() {
            return true;
        }
        // Startup retention with no room holds new messages back: they are not unsent data
        // until confirmations free room, so the connection counts as application-limited.
        if (!self.message_queue.is_empty() || self.segmented_send.is_some())
            && !self.startup_blocked()
            && !(self.pq_geometry_held && self.startup_geometry_guard)
        {
            return true;
        }
        if let Some((msg, start_byte)) = &self.partial_send_slot {
            if (*start_byte as usize) < msg.len() {
                return true;
            }
        }
        if let Some(f) = &self.fec_send_slot {
            if f.next_id < f.n {
                return true;
            }
        }
        self.fec_suspended.as_ref().is_some_and(|f| f.next_id < f.n)
            || self.rescue_ready_count != 0
            || !self.plain_resend.is_empty()
    }
    /// Repairs or resends of startup-retained messages are due on this queue: they go before
    /// new messages of every queue.
    fn startup_work(&self) -> bool {
        !self.plain_resend.is_empty()
            || self.fec_rescue_package.is_some()
                && self.fec_send_slot.as_ref().is_some_and(|f| f.startup.is_some())
            || self.rescue_ready_count != 0
                && self.rescue_ready.iter().any(|p| {
                    self.fec_retained
                        .get(p)
                        .is_some_and(|r| r.slot.startup.is_some() && r.slot.next_id < r.slot.n)
                })
    }
    /// The retained single-datagram message due a resend: whether it fits `space` of a datagram
    /// of class `class` now. None: no resend is due.
    fn plain_resend_due(&self, payload_len: usize, space: usize, class: Option<Dscp>) -> Option<bool> {
        let p = self.plain_retained.get(self.plain_resend.front()?)?;
        let need = p.msg.len() + STP_WHOLE_HEADER_SIZE;
        Some(need > payload_len || need <= space && class.is_none_or(|c| c == p.dscp))
    }
    /// Picks the retained single-datagram message to resend whole into `space` and tags the
    /// datagram with it. `Some(None)`: one is due but does not fit this datagram; it goes first
    /// in the next one, ahead of new messages.
    fn plain_resend_pick(&mut self, payload_len: usize, space: usize) -> Option<Option<u64>> {
        loop {
            let &package = self.plain_resend.front()?;
            if !self.plain_resend_due(payload_len, space, self.packet_dscp)? {
                return Some(None);
            }
            self.plain_resend.pop_front();
            let p = self.plain_retained.get_mut(&package)?;
            p.queued = false;
            if p.msg.len() + STP_WHOLE_HEADER_SIZE > payload_len {
                // The transmission unit shrank below it: it cannot go whole any more.
                self.plain_release(package, false);
                continue;
            }
            p.resends += 1;
            p.outstanding += 1;
            self.packet_dscp = Some(p.dscp);
            self.startup_info.plain_resends += 1;
            self.tag_symbol(package, PLAIN_TAG_WHOLE);
            return Some(Some(package));
        }
    }
    /// The id window is closed: no new message identity goes on the wire now.
    fn id_window_closed(&self) -> bool {
        self.package_allocator
            .as_ref()
            .is_some_and(|ids| !ids.window_open())
    }
    fn fec_expire_active_rescue(&mut self) {
        if self.fec_rescue_package.is_some()
            && self.fec_send_slot.as_ref().is_some_and(|f| {
                f.retained_until_ns
                    .is_some_and(|deadline| self.fec_now_ns >= deadline)
            })
        {
            self.fec_send_slot = None;
            self.fec_rescue_package = None;
            self.resume_suspended();
        }
    }
    fn p4_refresh_tail(&mut self) {
        if !self.p4_open
            || self.p4_tail_refreshed
            || self.segmented_send.is_some()
            || self.fec_rescue_package.is_some()
        {
            return;
        }
        if !self.fec_send_slot.as_ref().is_some_and(|f| {
            f.next_id >= f.k
                || f.repair_accounting.budget.is_some() && f.next_id + 1 == f.k && f.n == f.k
        }) {
            return;
        }
        self.p4_tail_refreshed = true;
        let Some(a) = &self.fec_adaptive else {
            return;
        };
        for (&package, r) in &mut self.fec_retained {
            // Units startup retention keeps past their root are not this root's.
            if r.slot.detached() {
                continue;
            }
            let ready = r.slot.next_id < r.slot.n;
            r.slot.refresh_plan(a);
            if !ready && r.slot.next_id < r.slot.n {
                self.rescue_ready.push_back(package);
                self.rescue_ready_count += 1;
            }
        }
    }
    fn p4_finish_if_idle(&mut self) {
        if self.p4_open
            && self.fec_send_slot.is_none()
            && self.fec_suspended.is_none()
            && self.segmented_send.is_none()
            && (self.rescue_ready_count == 0 || self.p4_closing)
        {
            if self.slipstream {
            }
            self.p4_open = false;
            self.p4_closing = false;
            self.p4_tail_refreshed = false;
            self.event_root_latched = false;
            self.budget_root = None;
            // Seal as before; only the forget is delayed, and only while this is the newest
            // message of its send FIFO.
            if self.message_queue.is_empty() && self.interleave_parked.is_empty() {
                self.p4_seal_retained();
            } else {
                // Rule (b): a newer message is on the queue. Startup retention keeps its units
                // past it (detached), each under the cap from its latest accepted send.
                let hold = self.p4_forget_hold_ns;
                self.fec_retained.retain(|_, r| {
                    let Some(s) = &mut r.slot.startup else {
                        return false;
                    };
                    if !s.detached {
                        s.detached = true;
                        r.slot.p4_expires_ns = r.slot.p4_last_commit_ns.saturating_add(hold);
                    }
                    true
                });
                self.retained_bytes = self.fec_retained.values().map(|r| r.slot.message.len()).sum();
                self.rescue_ready.retain(|p| self.fec_retained.contains_key(p));
                self.rescue_ready_count = self
                    .fec_retained
                    .values()
                    .filter(|r| r.slot.next_id > 0 && r.slot.next_id < r.slot.n)
                    .count() as _;
                if self.fec_retained.is_empty() && self.plain_retained.is_empty() {
                    self.p4_lost_tags.clear();
                }
            }
        }
    }
    fn p4_event_repair(&mut self, e: &AcceptedCcEvent) {
        match e.kind {
            CC_EVENT_EARLY => self.event_repair.accepted_early += 1,
            CC_EVENT_TIMEOUT => self.event_repair.accepted_timeout += 1,
            _ => self.event_repair.accepted_ce += 1,
        }
        if self.event_repair_q == 0 {
            return;
        }
        if !self.p4_open || self.p4_closing {
            self.event_repair.skip_closed += 1;
            return;
        }
        if self.event_root_latched {
            self.event_repair.skip_latched += 1;
            return;
        }
        let qualifies = |f: &FecSendSlot| {
            !matches!(f.encoder, FecEncoderState::Failed)
                && f.repair_accounting
                    .first_source_commit
                    .is_some_and(|(seq, t)| {
                        seq <= e.evidence_seq && send_history_time_ns(t) <= e.evidence_sent_ns
                    })
        };
        let exposed = || {
            self.fec_send_slot
                .iter()
                .chain(self.fec_suspended.iter())
                .chain(self.fec_retained.values().map(|r| &r.slot))
        };
        let good = exposed().filter(|f| qualifies(f)).count() as u64;
        let total = exposed().count() as u64;
        if good == 0 {
            self.event_repair.skip_unexposed += 1;
            return;
        }
        let Some(a) = self.fec_adaptive.take() else {
            self.event_repair.skip_closed += 1;
            return;
        };
        self.event_root_latched = true;
        let info = &mut self.event_repair;
        info.roots_granted += 1;
        info.slots_granted += good;
        info.slots_unqualified += total - good;
        let q = self.event_repair_q as u64;
        let sink = self.event_sink.clone();
        let mut grant = |f: &mut FecSendSlot, info: &mut EventRepairInfo| {
            if !qualifies(f) {
                return;
            }
            f.repair_accounting.event_sink = Some(sink.clone());
            let layout = fec_layout(f.pq, f.message.len(), f.block_bytes).unwrap();
            f.repair_accounting.event_bonus = (0..layout.groups)
                .map(|g| (q * layout.group(g).1 as u64).div_ceil(100) as u32)
                .collect();
            info.grant_symbols += f
                .repair_accounting
                .event_bonus
                .iter()
                .map(|&b| b as u64)
                .sum::<u64>();
            f.refresh_plan(&a);
        };
        if let Some(f) = self.fec_send_slot.as_mut() {
            grant(f, info);
        }
        if let Some(f) = self.fec_suspended.as_mut() {
            grant(f, info);
        }
        for (&package, r) in self.fec_retained.iter_mut() {
            let was_ready = r.slot.next_id > 0 && r.slot.next_id < r.slot.n;
            grant(&mut r.slot, info);
            if r.slot.next_id < r.slot.n && !was_ready {
                self.rescue_ready.push_back(package);
                self.rescue_ready_count += 1;
                info.ready_added += 1;
            }
        }
        self.fec_adaptive = Some(a);
    }
    fn event_info(&self) -> EventRepairInfo {
        use std::sync::atomic::Ordering::Relaxed;
        EventRepairInfo {
            planned: self.event_sink.planned.load(Relaxed),
            ids_overflow: self.event_sink.ids_overflow.load(Relaxed),
            counter_overflow: self
                .event_repair
                .counter_overflow
                .max(self.event_sink.overflow.load(Relaxed)),
            ..self.event_repair
        }
    }
    fn fec_commit_marks(&mut self, seq: u64, sent: u64) {
        if self.commit_marks.is_empty() {
            return;
        }
        while let Some(entry) = self.commit_marks.first_entry() {
            if *entry.key() >= seq {
                break;
            }
            self.event_repair.marks_abandoned +=
                entry.remove().iter().map(|m| m.event as u64).sum::<u64>();
        }
        let Some(marks) = self.commit_marks.remove(&seq) else {
            return;
        };
        for m in marks {
            self.event_repair.emitted += m.event as u64;
            self.event_repair.repairs_emitted += m.repair as u64;
            if let Some(budget) = &m.budget {
                let mut segment = budget.lock().unwrap();
                segment.emitted += m.repair as u64;
                let overflow = u64::from(
                    segment.emitted > segment.reserved as u64 || segment.reserved > segment.limit,
                );
                segment
                    .root
                    .lock()
                    .unwrap()
                    .sink
                    .lock()
                    .unwrap()
                    .merge(BudgetBaseInfo {
                        sources_emitted: m.source as u64,
                        repairs_emitted: m.repair as u64,
                        counter_overflow: overflow,
                        ..Default::default()
                    });
            }
            if !m.first_source {
                continue;
            }
            let f = if self.fec_send_slot.is_some()
                && m.package == self.fec_rescue_package.unwrap_or(self.send_package_id)
            {
                self.fec_send_slot.as_mut()
            } else if self.fec_suspended.is_some() && m.package == self.send_package_id {
                self.fec_suspended.as_mut()
            } else {
                self.fec_retained.get_mut(&m.package).map(|r| &mut r.slot)
            };
            if let Some(f) = f {
                f.repair_accounting
                    .first_source_commit
                    .get_or_insert((seq, sent));
            }
        }
    }
    fn reclaim_finished_partial(&mut self) {
        self.fec_expire_active_rescue();
        self.p4_forget_expired(self.fec_now_ns);
        if let Some((msg, start_byte)) = &self.partial_send_slot {
            if *start_byte as usize >= msg.len() {
                let msg_len = msg.len();
                self.queue_bytes_filled -= msg_len;
                self.queued_ledger.retire(msg_len, true);
                if self.slipstream {
                }
                let (msg, _) = self.partial_send_slot.take().unwrap();
                // Startup retention keeps the plaintext of a single-datagram message.
                let package = self.send_package_id;
                if let Some(p) = self.plain_retained.get_mut(&package) {
                    p.msg = msg;
                    p.sent = true;
                    if p.expires_ns == u64::MAX {
                        p.expires_ns = self.p4_now_ns.saturating_add(self.p4_forget_hold_ns);
                    }
                    let all = 1u32.checked_shl(p.fragments.into()).map_or(u32::MAX, |b| b - 1);
                    if p.fragments != 0 && p.fragments_acked == all {
                        self.plain_release(package, true);
                    } else if p.queued {
                        self.plain_resend.push_back(package);
                    }
                }
                self.package_lease = None;
                self.send_package_id = self
                    .send_package_id
                    .checked_add(1)
                    .expect("message identity exhausted");
            }
        }
        if let Some(f) = &self.fec_send_slot {
            // A closing P4 root seals now; a loss learned since its last planned symbol is topped
            // up from the sealed unit.
            let sealing = self.p4_closing && self.fec_rescue_package.is_none();
            if f.next_id >= f.n || sealing {
                let message_len = f.message.len();
                let rescue = self.fec_rescue_package.take();
                let package = rescue.unwrap_or(self.send_package_id);
                let mut finished = self.fec_send_slot.take().unwrap();
                if rescue.is_none() {
                    self.queue_bytes_filled -= message_len;
                    self.queued_ledger.retire(
                        message_len,
                        finished.segment.is_none_or(|segment| {
                            segment.offset as usize + message_len == segment.total as usize
                        }),
                    );
                    self.package_lease = None;
                    self.send_package_id = self
                        .send_package_id
                        .checked_add(1)
                        .expect("message identity exhausted");
                }
                if message_len > FEC_RETAIN_SOURCE_BYTES {
                    drop(finished);
                } else {
                    self.retain_fec(finished, package);
                }
                if rescue.is_some() {
                    self.resume_suspended();
                }
            }
        }
        self.p4_finish_if_idle();
        self.p4_settle();
    }
    fn fec_block_bytes(&self, message_len: usize, payload_len: usize) -> Option<usize> {
        if self.fec_adaptive.is_none()
            || message_len <= payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE)
        {
            return None;
        }
        if self.pq {
            return pq_symbol_bytes(message_len, payload_len, STP_PQ_FEC_HEADER_SIZE);
        }
        let block_bytes = payload_len
            .checked_sub(STP_FEC_FRAGMENT_HEADER_SIZE)?
            .min(0x3fff);
        crate::fec::MessageLayout::new(message_len, block_bytes)?;
        Some(block_bytes)
    }
    fn exposure_sized(&self) -> bool {
        self.tu_unresolved
            && self
                .fec_adaptive
                .as_ref()
                .is_some_and(|a| a.budget_base_active())
    }
    fn geometry_unit_cap(&self, payload_len: usize, cap: usize) -> usize {
        if self.startup_geometry_guard {
            let w = payload_len
                .saturating_sub(STP_SEGMENT_FEC_HEADER_SIZE)
                .max(FEC_MIN_BLOCK_BYTES);
            cap.min(8 * w)
        } else {
            cap
        }
    }
    fn adaptive_unit_cap_floor(&self, payload_len: usize) -> usize {
        let cap = if !self.tu_unresolved {
            FEC_SEGMENT_BYTES
        } else if !self.exposure_sized() {
            ADAPTIVE_PREFIX_CAP
        } else {
            let w = payload_len
                .saturating_sub(STP_SEGMENT_FEC_HEADER_SIZE)
                .max(FEC_MIN_BLOCK_BYTES);
            adaptive_exposure_k0(w) * w
        };
        self.geometry_unit_cap(payload_len, cap)
    }
    fn adaptive_unit_cap(&self, payload_len: usize, root_total: usize) -> usize {
        if self.pq {
            return crate::fec_pq::UNIT_CAP;
        }
        if !self.exposure_sized() {
            return self.adaptive_unit_cap_floor(payload_len);
        }
        let w = payload_len
            .saturating_sub(STP_SEGMENT_FEC_HEADER_SIZE)
            .max(FEC_MIN_BLOCK_BYTES);
        let a = self.fec_adaptive.as_ref().unwrap();
        let risk = self
            .budget_root
            .as_ref()
            .map(|r| r.lock().unwrap().target_risk);
        let selector = a.target_selector();
        let profile = crate::target_validation::configuration().0;
        let cap = adaptive_exposure_cap(self.exposure, w, |k| {
            if selector == 0 {
                Some(u64::from(k) + u64::from(k.min(2)))
            } else {
                let risk = risk?;
                crate::target_validation::adaptive_unit_packet_upper(
                    k,
                    profile,
                    risk,
                    u32::try_from(root_total).ok()?,
                )
                .ok()
                .map(u64::from)
            }
        });
        self.geometry_unit_cap(payload_len, cap)
    }
    fn may_segment(&self, len: usize, payload_len: usize) -> bool {
        if self.pq {
            return self.fec_adaptive.is_some()
                && len > crate::fec_pq::UNIT_CAP
                && pq_symbol_bytes(crate::fec_pq::UNIT_CAP, payload_len, STP_PQ_SEGMENT_FEC_HEADER_SIZE).is_some();
        }
        self.fec_adaptive.is_some()
            && len >= 2 * ADAPTIVE_MIN_UNIT_LEN
            && len > self.adaptive_unit_cap_floor(payload_len)
    }
    fn segmented_class(&self, len: usize, payload_len: usize) -> bool {
        if self.pq {
            return len > crate::fec_pq::UNIT_CAP;
        }
        len > FEC_SEGMENT_BYTES || self.may_segment(len, payload_len)
    }
    /// `root_packets`: the root's data packets (sources of the whole root), for the risk admission.
    fn ensure_budget_root(&mut self, root_message: &[u8], root_packets: u64) {
        let Some(a) = self.fec_adaptive.as_ref() else {
            return;
        };
        if !a.budget_base_active() || self.budget_root.is_some() {
            return;
        }
        let cap_percent = a.repair_cap_percent();
        self.target_root_sequence = self
            .target_root_sequence
            .checked_add(1)
            .expect("target root ordinal exhausted");
        let mut tag = [0; 8];
        let len = root_message.len().min(8);
        tag[..len].copy_from_slice(&root_message[..len]);
        self.budget_sink.lock().unwrap().merge(BudgetBaseInfo {
            roots: 1,
            ..Default::default()
        });
        self.budget_root = Some(std::sync::Arc::new(std::sync::Mutex::new(BudgetRoot {
            sink: self.budget_sink.clone(),
            limited: false,
            cap_percent,
            target_tail_applied: false,
            target_risk: {
                let a = crate::target_validation::risk_admission(&self.target_state, root_packets);
                crate::target_validation::trace_root(&self.target_state, &a);
                a
            },
            target_draw: crate::target_validation::draw(self.target_root_sequence),
            target_ordinal: self.target_root_sequence,
            target_app_tag: tag,
            target_state: self.target_state.clone(),
            target_source_symbols: 0,
        })));
    }
    fn start_fec(&mut self, message: std::sync::Arc<Vec<u8>>, block_bytes: usize) {
        self.start_fec_group(message, block_bytes, None, None, None, None, None);
    }
    #[allow(clippy::too_many_arguments)]
    fn start_fec_group(
        &mut self,
        message: std::sync::Arc<Vec<u8>>,
        block_bytes: usize,
        segment: Option<FecSegment>,
        root_lease: Option<std::sync::Arc<PackageLease>>,
        plan_ks: Option<PlanKs>,
        restart_budget: Option<std::sync::Arc<std::sync::Mutex<BudgetSegment>>>,
        prebuilt: Option<FecEncoderState>,
    ) {
        let layout = fec_layout(self.pq, message.len(), block_bytes).unwrap();
        let k = layout.k as u32;
        // A new root never coexists with sealed owners of an older message.
        self.p4_forget_sealed(P4Forget::Newer);
        let startup = self.startup_hold(message.len());
        let a = self
            .fec_adaptive
            .as_ref()
            .expect("adaptive FEC initialized before coding");
        self.p4_open = true;
        self.p4_tail_refreshed = false;
        let total = segment.map_or(message.len(), |s| s.total as usize);
        if let (Some(segment), Some(ks)) = (segment, &plan_ks) {
            ks.lock()
                .unwrap()
                .record(segment.offset, message.len() as u32, k as u64);
        }
        let root_packets = (k as u64 * total as u64).div_ceil(message.len().max(1) as u64);
        if restart_budget.is_none() {
            self.ensure_budget_root(&message, root_packets);
        }
        let a = self
            .fec_adaptive
            .as_ref()
            .expect("adaptive FEC initialized before coding");
        // PQ: a unit longer than one planning slice gets its repairs planned slice by slice, each
        // slice at the p of its start, and settled at its last source (`pq_slice_settle`); until then
        // it plans none. Repairs follow all of a unit's sources, so none is sent before the settle.
        let pq_slice = if self.pq
            && a.target_selector() != 0
            && restart_budget.is_none()
            && layout.groups == 1
        {
            let symbol = message.len().div_ceil(k.max(1) as usize) as u64;
            let slice = crate::target_validation::pq_slice_symbols(&self.target_state, symbol);
            (slice < k).then(|| PqSlice {
                root_packets,
                start: 0,
                end: slice,
                a: crate::target_validation::risk_admission(&self.target_state, root_packets),
                e: 0.,
                p_sources: 0.,
            })
        } else {
            None
        };
        let target_plans = if pq_slice.is_some() {
            vec![crate::target_validation::Plan::default()]
        } else if a.target_selector() != 0 {
            let root = match &restart_budget {
                Some(b) => b.lock().unwrap().root.clone(),
                None => self.budget_root.clone().unwrap(),
            };
            let (draw, mut risk) = {
                let root = root.lock().unwrap();
                (root.target_draw, root.target_risk)
            };
            let (unit_offset, unit_len) = (segment.map_or(0, |s| s.offset), message.len() as u32);
            // IK: each later segment of a long root plans at the p of its own start, so a startup
            // overshoot at the root's admission does not set p for the whole message.
            if !self.pq && restart_budget.is_none() && unit_offset > 0 {
                risk = crate::target_validation::risk_admission(&self.target_state, root_packets);
            }
            let plans = (0..layout.groups)
                .map(|g| {
                    crate::target_validation::plan_at_unit_admission(
                        layout.group(g).1 as u32,
                        a.target_selector(),
                        crate::target_validation::configuration().0,
                        draw,
                        risk,
                        unit_offset,
                        unit_len,
                        total as u32,
                        self.pq,
                    )
                    .unwrap_or_else(|_| {
                        self.budget_sink.lock().unwrap().merge(BudgetBaseInfo {
                            counter_overflow: 1,
                            ..Default::default()
                        });
                        crate::target_validation::Plan::default()
                    })
                })
                .collect::<Vec<_>>();
            if let Some(b) = &restart_budget {
                b.lock().unwrap().target_plans = plans.clone();
            } else {
                crate::target_validation::trace_proactive(
                    &self.target_state,
                    plans.iter().map(|p| u64::from(p.proactive)).sum(),
                );
            }
            plans
        } else {
            Vec::new()
        };
        let repairs = (0..layout.groups)
            .map(|g| a.repair_blocks(layout.group(g).1 as u64))
            .max()
            .unwrap_or(0);
        let (base_b, base_cap_bound) = if a.budget_base_active() {
            (
                (0..layout.groups)
                    .map(|g| {
                        if a.target_selector() != 0 {
                            {
                                target_plans.get(g).map_or_else(
                                    || {
                                        self.budget_sink.lock().unwrap().merge(BudgetBaseInfo {
                                            counter_overflow: 1,
                                            ..Default::default()
                                        });
                                        0
                                    },
                                    |p| p.proactive,
                                )
                            }
                        } else if a.cost_smooth_active() {
                            1
                        } else {
                            2.min(layout.group(g).1 as u32)
                        }
                    })
                    .collect::<Vec<u32>>(),
                false,
            )
        } else if a.base_parity_active() {
            let codecs = segment.map_or(layout.groups, |s| {
                segment_unit_count(s.total as usize, plan_ks.as_ref()) * layout.groups
            });
            let eps = crate::fec_adapt::base_group_eps(codecs);
            let mut capped = false;
            let b = (0..layout.groups)
                .map(|g| {
                    let (b, c) = a.base_initial_repairs(layout.group(g).1 as u64, eps);
                    capped |= c;
                    b as u32
                })
                .collect::<Vec<u32>>();
            (b, capped)
        } else {
            (Vec::new(), false)
        };
        let repairs = if base_b.is_empty() {
            repairs
        } else {
            base_b.iter().copied().max().unwrap_or(0) as u64
        };
        let base_r = repairs as u32;
        let (n, loss_estimate) = (
            k + if a.target_selector() != 0 {
                base_b.iter().copied().sum::<u32>()
            } else {
                repairs as u32 * layout.groups as u32
            },
            a.p,
        );
        let n_base = if a.target_selector() != 0 {
            n
        } else {
            layout.round_plan(n)
        };
        let mut category_bonus = 0;
        let n = if category_bonus == 0 {
            n_base
        } else {
            n_base
                .saturating_add(category_bonus)
                .min(k.saturating_mul(2))
        };
        self.category_bonus_repairs += n.saturating_sub(n_base) as u64;
        // Start the encoder now, before the first source symbol, for every k. The repair plan
        // needs it for nearly every message, and building it at the first repair (as 6.x did
        // for k > FEC_INLINE_MAX_BLOCKS) put the whole encode time as a silent gap between the
        // last source symbol and the first repair, long enough on slow CPUs for the receiver's
        // inactivity grace to drop the message. It is built in bounded slices on the pump
        // (`fec_encode_service`), interleaved with the source symbols, so no pump call blocks
        // for a whole encode; small ones finish in the first slice below. The encoder is
        // deterministic, so symbols and scheduling are unchanged; only the time it is built
        // moves. A segment's encoder may already have been built ahead (`prebuilt`).
        #[cfg(test)]
        let six_x = tests::six_x_encoder(k, &message, block_bytes);
        #[cfg(not(test))]
        let six_x = None;
        let encoder = six_x
            .or(prebuilt)
            .unwrap_or_else(|| FecEncoderState::start(message.clone(), block_bytes, self.pq));
        let anchor = a.budget_base_active().then(|| a.data_anchor());
        let budget = if a.budget_base_active() {
            Some(restart_budget.unwrap_or_else(|| {
                let root = self
                    .budget_root
                    .get_or_insert_with(|| {
                        self.budget_sink.lock().unwrap().merge(BudgetBaseInfo {
                            roots: 1,
                            ..Default::default()
                        });
                        std::sync::Arc::new(std::sync::Mutex::new(BudgetRoot {
                            sink: self.budget_sink.clone(),
                            limited: false,
                            cap_percent: a.repair_cap_percent(),
                            target_tail_applied: false,
                            target_risk: {
                                let a = crate::target_validation::risk_admission(&self.target_state, root_packets);
                                crate::target_validation::trace_root(&self.target_state, &a);
                                a
                            },
                            target_draw: 0,
                            target_ordinal: 0,
                            target_app_tag: [0; 8],
                            target_state: self.target_state.clone(),
                            target_source_symbols: 0,
                        }))
                    })
                    .clone();
                let cap_percent = root.lock().unwrap().cap_percent;
                let limit = if cap_percent == 0 {
                    u32::MAX - k
                } else {
                    (0..layout.groups)
                        .map(|g| {
                            crate::fec_adapt::budget_repair_limit_for_cap(
                                layout.group(g).1 as u64,
                                cap_percent,
                            ) as u32
                        })
                        .sum()
                };
                self.budget_sink.lock().unwrap().merge(BudgetBaseInfo {
                    source_symbols: k as u64,
                    repair_limit: limit as u64,
                    ..Default::default()
                });
                {
                    let mut r = root.lock().unwrap();
                    r.target_source_symbols = r
                        .target_source_symbols
                        .checked_add(k as u64)
                        .expect("tail root K overflow");
                }
                std::sync::Arc::new(std::sync::Mutex::new(BudgetSegment {
                    target_plans: target_plans.clone(),
                    target_prior_losses: 0,
                    target_tail_added: 0,
                    root,
                    limit,
                    reserved: 0,
                    emitted: 0,
                }))
            }))
        } else {
            None
        };
        self.fec_packet_tags.get_or_insert_with(PacketTags::default);
        self.fec_send_slot = Some(FecSendSlot {
            segment,
            root_lease,
            plan_ks,
            retention_lease: None,
            package_lease: self.package_lease.clone(),
            dscp: self.current_dscp,
            finalized_symbols: 0,
            send_started_ns: self.fec_now_ns,
            p4_last_commit_ns: 0,
            p4_expires_ns: u64::MAX,
            p4_delivered: 0,
            p4_group_delivered: Vec::new(),
            p4_sources: 0,
            p4_group_sources: Vec::new(),
            p4_acked: Vec::new(),
            rescue_rounds: 0,
            retained_until_ns: None,
            startup,
            original_symbols: None,
            repair_accounting: RepairAccounting {
                unbonused_n: n_base,
                category_bonus,
                base_b,
                base_r,
                base_cap_bound,
                budget,
                data_anchor: anchor,
                ..Default::default()
            },
            group_lost: vec![0; layout.groups],
            message,
            block_bytes,
            k,
            n,
            next_id: 0,
            encoder,
            block_buf: vec![0u8; block_bytes],
            pq: self.pq,
            first_seq: self.next_packet_seq,
            lost: 0,
            n_planned: n,
            loss_estimate,
            pq_slice,
        });
        // Small encoders (k <= FEC_INLINE_MAX_BLOCKS, at most ~360 KB: ~0.25 ms here) are
        // built whole right here, as 6.x did and as the receiver decodes them inline: their
        // source phase is short, and waiting for the next tick's slice would hold their first
        // repair back. Larger ones get the first slice from what is left of this tick's
        // budget. A sender that is not pumped through `fec_encode_service` (direct use of
        // this buffer) has no budget and builds every encoder here, as 7.0.0-B did, so its
        // units never wait on a job nobody drives.
        let mut unlimited = crate::wirehair::EncodeBudget::unlimited();
        let budget = match self.fec_encode_budget.as_mut() {
            Some(budget) if k as usize > FEC_INLINE_MAX_BLOCKS => budget,
            _ => &mut unlimited,
        };
        self.fec_send_slot.as_mut().unwrap().encoder.drive(budget);
        if let Some(f) = &mut self.fec_send_slot {
            if f.repair_accounting.budget.is_some() {
                f.n = k;
                f.budget_plan(n.saturating_sub(k));
                let count = f.n - k;
                if a.target_selector() == 0 {
                    for (g, b) in f.repair_accounting.base_b.iter_mut().enumerate() {
                        *b = count / layout.groups as u32
                            + u32::from((g as u32) < count % layout.groups as u32);
                    }
                }
                f.repair_accounting.base_r = count.div_ceil(layout.groups as u32);
                f.n_planned = f.n;
                f.repair_accounting.unbonused_n = f.n;
            }
        }
    }
    /// Startup retention applies to messages starting now. Interleaved and slipstream sending
    /// move a root's retained units between contexts and are left as they were.
    fn startup_retaining(&self) -> bool {
        self.startup_retain && !self.slipstream && self.interleave_width == 1
    }
    /// Startup retention admission of a unit of `len` bytes about to start. `wire`: it puts a
    /// new message identity on the wire (a FEC unit), so the id window must be open. `acquire`
    /// takes its quota lease now (`startup_pending`); otherwise room for it is only checked.
    /// False: there is no room, the start waits (`startup_block`) and new sending on this queue
    /// stalls until confirmations free room. A unit no empty quota could hold is not retained
    /// and does not wait.
    fn startup_admit(&mut self, len: usize, wire: bool, acquire: bool) -> bool {
        self.startup_pending = None;
        let mut block = StartupBlock::default();
        if wire
            && self
                .package_allocator
                .as_ref()
                .is_some_and(|ids| !ids.window_open())
        {
            block.window = true;
        } else if self.startup_retaining() && self.retention_quota.fits(len) {
            if !acquire {
                if !self.retention_quota.has_room(len) {
                    block.bytes = len;
                }
            } else if let Some(lease) = self.retention_quota.acquire(len) {
                self.startup_pending = Some(lease);
            } else {
                block.bytes = len;
            }
        }
        if block.window || block.bytes != 0 {
            self.startup_stall(block);
            return false;
        }
        true
    }
    fn startup_stall(&mut self, block: StartupBlock) {
        self.startup_block = Some(block);
        self.startup_info.stalled = true;
    }
    /// The start `startup_block` records still has no room.
    fn startup_blocked(&self) -> bool {
        self.startup_block.is_some_and(|b| {
            let ids = self.package_allocator.as_ref();
            (b.bytes != 0 && !self.retention_quota.has_room(b.bytes))
                || (b.window && ids.is_some_and(|ids| !ids.window_open()))
                || (b.id && ids.is_some_and(|ids| ids.retention_full()))
        })
    }
    /// Startup retention of the FEC unit starting now: the quota lease taken at admission (or
    /// now, when the unit started without one) and its id window entry.
    fn startup_hold(&mut self, len: usize) -> Option<StartupRetain> {
        let retaining = self.startup_retaining();
        let lease = self.startup_pending.take().or_else(|| {
            retaining
                .then(|| self.retention_quota.acquire(len))
                .flatten()
        });
        let window = self
            .package_allocator
            .as_ref()
            .and_then(|ids| ids.wire_start(lease.is_some()));
        self.startup_block = None;
        let Some(lease) = lease else {
            self.startup_info.unretained += u64::from(retaining);
            return None;
        };
        self.startup_info.fec_units += 1;
        Some(StartupRetain {
            _lease: lease,
            window,
            detached: false,
            topups: 0,
        })
    }
    /// pqIK3 startup geometry hold (PROTOCOL.md "PQ FEC", "Startup geometry hold"): while the startup geometry
    /// guard is active, a message whose first unit would have K > 8 at the current S does not start. A PQ unit
    /// keeps its S for its whole life (up to 32 MiB), so one cut at the 448-byte startup TU would send the whole
    /// message as two-piece S = 768 trains. The guard ends on the startup trials' own outcomes and deadlines
    /// (`Recovery::upward_finished`, `refresh_startup`, `startup_cancel`), which bounds the wait; the message then
    /// starts at the TU in force. Smaller messages, and IK, are never held.
    fn pq_startup_geometry_hold(&self, len: usize, payload_len: usize) -> bool {
        if !self.pq || !self.startup_geometry_guard || self.fec_adaptive.is_none() {
            return false;
        }
        let unit = len.min(crate::fec_pq::UNIT_CAP);
        let header = if len > crate::fec_pq::UNIT_CAP {
            STP_PQ_SEGMENT_FEC_HEADER_SIZE
        } else {
            STP_PQ_FEC_HEADER_SIZE
        };
        pq_symbol_bytes(unit, payload_len, header).is_some_and(|s| unit.div_ceil(s) > 8)
    }
    fn start_message(&mut self, msg: Vec<u8>, payload_len: usize) -> bool {
        if self.pq_startup_geometry_hold(msg.len(), payload_len) {
            self.pq_geometry_held = true;
            self.message_queue.push_front((self.current_dscp, msg));
            return false;
        }
        self.pq_geometry_held = false;
        self.package_lease = None;
        // Startup retention: a message sent as one whole frame or as one FEC unit is admitted
        // before it takes a message identity; a segmented one is admitted unit by unit.
        let whole = msg.len() <= payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE);
        let coded = !whole && self.fec_adaptive.is_some();
        if (whole || coded)
            && !self.startup_admit(
                msg.len(),
                coded,
                whole || !self.may_segment(msg.len(), payload_len),
            )
        {
            self.message_queue.push_front((self.current_dscp, msg));
            return false;
        }
        if let Some(ids) = self.package_allocator.clone() {
            let Some(lease) = ids.allocate() else {
                self.startup_pending = None;
                if ids.retention_full() {
                    self.startup_stall(StartupBlock {
                        id: true,
                        ..Default::default()
                    });
                }
                self.message_queue.push_front((self.current_dscp, msg));
                return false;
            };
            self.send_package_id = lease.id;
            self.package_lease = Some(lease);
        }
        if self.slipstream {
            let mut tag = [0; 8];
            let len = msg.len().min(8);
            tag[..len].copy_from_slice(&msg[..len]);
            self.logical_root = self.send_package_id;
            self.logical_tag = u64::from_le_bytes(tag);
            self.logical_len = msg.len();
            self.slipstream_started = false;
        }
        self.category_eligible = None;
        self.budget_root = None;
        let cap = if self.may_segment(msg.len(), payload_len) {
            self.ensure_budget_root(&msg, msg.len().div_ceil(payload_len.max(1)) as u64);
            self.adaptive_unit_cap(payload_len, msg.len())
        } else {
            usize::MAX
        };
        if msg.len() > cap {
            self.startup_pending = None;
            if let Some(ids) = &self.package_allocator {
                ids.wire_start(false);
            }
            self.segmented_send = Some(SegmentedSend {
                plan_ks: UnitPlan::new(cap),
                message: std::sync::Arc::new(msg),
                offset: 0,
                root: self.send_package_id,
                root_lease: self.package_lease.take(),
                payload_len,
                prefetch: None,
            });
            return self.start_segment(payload_len);
        }
        match self.fec_block_bytes(msg.len(), payload_len) {
            Some(block_bytes) => self.start_fec(std::sync::Arc::new(msg), block_bytes),
            None => {
                // Startup retention of a single-datagram message: its plaintext is kept (moved
                // in by `reclaim_finished_partial`) until a datagram carrying it is acknowledged.
                let retaining = whole && self.startup_retaining();
                match self.startup_pending.take().filter(|_| whole) {
                    Some(lease) => {
                        self.startup_info.plain_messages += 1;
                        self.plain_retained.insert(
                            self.send_package_id,
                            RetainedPlain {
                                msg: Vec::new(),
                                dscp: self.current_dscp,
                                _lease: lease,
                                sent: false,
                                fragments: 0,
                                fragments_acked: 0,
                                outstanding: 0,
                                queued: false,
                                resends: 0,
                                last_commit_ns: 0,
                                expires_ns: u64::MAX,
                            },
                        );
                    }
                    None => self.startup_info.unretained += u64::from(retaining),
                }
                self.startup_block = None;
                self.partial_send_slot = Some((msg, 0));
            }
        }
        true
    }
    /// Runs this send tick's FEC encode slice: the active unit's encoder, then the next
    /// segment's (built ahead so a segment boundary does not wait for an encode), then any
    /// parked, suspended or retained unit still building. Each step is bounded, so a deadline
    /// budget ends within about one step of its deadline. What is left of `budget` stays for
    /// units started later in the same tick (`start_fec_group`).
    pub(crate) fn fec_encode_service(&mut self, mut budget: crate::wirehair::EncodeBudget) {
        let active_settled = self
            .fec_send_slot
            .as_mut()
            .is_none_or(|f| f.encoder.drive(&mut budget));
        if active_settled && !budget.is_spent() {
            self.prefetch_next_segment(&mut budget);
        }
        let mut drive = |f: Option<&mut FecSendSlot>| {
            if let Some(f) = f
                && !budget.is_spent()
            {
                f.encoder.drive(&mut budget);
            }
        };
        drive(self.fec_suspended.as_mut());
        for c in self.interleave_parked.iter_mut() {
            drive(c.fec_send_slot.as_mut());
            drive(c.fec_suspended.as_mut());
            for r in c.fec_retained.values_mut() {
                drive(Some(&mut r.slot));
            }
        }
        for r in self.fec_retained.values_mut() {
            drive(Some(&mut r.slot));
        }
        self.fec_encode_budget = Some(budget);
    }
    /// Starts or advances the encoder of the active segmented message's next segment, cut
    /// the way `start_segment` would cut it now. Only after the active unit's encoder is done.
    /// `(cap, end, block_bytes)` of the unit starting at `start` of a `total`-byte segmented message. IK: the
    /// adaptive cap and `segment_width`. PQ: every non-last unit is exactly `fec_pq::UNIT_CAP` bytes and S is the
    /// largest multiple of 64 the datagram carries.
    fn segment_geometry(&self, payload_len: usize, start: usize, total: usize) -> Option<(usize, usize, usize)> {
        if self.pq {
            let cap = crate::fec_pq::UNIT_CAP;
            let end = start + (total - start).min(cap);
            let s = pq_symbol_bytes(cap, payload_len, STP_PQ_SEGMENT_FEC_HEADER_SIZE)?;
            return Some((cap, end, s));
        }
        let width = payload_len.checked_sub(STP_SEGMENT_FEC_HEADER_SIZE)?;
        let cap = self.adaptive_unit_cap(payload_len, total);
        let end = start + adaptive_unit_len(total - start, cap);
        Some((cap, end, segment_width(end - start, width)))
    }
    fn prefetch_next_segment(&mut self, budget: &mut crate::wirehair::EncodeBudget) {
        let Some(source) = self.segmented_send.as_ref() else {
            return;
        };
        if source.prefetch.is_none() {
            let payload_len = source.payload_len;
            let (start, total) = (source.offset, source.message.len());
            let Some((_, end, block_bytes)) = self.segment_geometry(payload_len, start, total) else {
                return;
            };
            self.segmented_send.as_mut().unwrap().prefetch = Some(SegmentPrefetch {
                start,
                end,
                block_bytes,
                state: PrefetchState::Copying(Vec::with_capacity(end - start)),
            });
        }
        let source = self.segmented_send.as_mut().unwrap();
        let p = source.prefetch.as_mut().unwrap();
        if let PrefetchState::Copying(v) = &mut p.state {
            while v.len() < p.end - p.start {
                if !budget.take() {
                    return;
                }
                let from = p.start + v.len();
                let to = p.end.min(from + PREFETCH_COPY_CHUNK);
                v.extend_from_slice(&source.message[from..to]);
            }
            let message = std::sync::Arc::new(std::mem::take(v));
            p.state = PrefetchState::Encoding {
                encoder: FecEncoderState::start(message.clone(), p.block_bytes, self.pq),
                message,
            };
        }
        if let PrefetchState::Encoding { encoder, .. } = &mut p.state {
            encoder.drive(budget);
        }
    }
    fn start_segment(&mut self, payload_len: usize) -> bool {
        let source = self.segmented_send.as_ref().unwrap();
        let start = source.offset;
        let Some((cap, end, block_bytes)) = self.segment_geometry(payload_len, start, source.message.len()) else {
            return false;
        };
        // PQ: a unit's bytes (32 MiB) are copied into its own buffer only in PREFETCH_COPY_CHUNK steps from the
        // pump's encode service (prefetch_next_segment), never in one go here. A unit with no finished prefetch (the
        // first unit of a message, or a prefetch still copying) does not start yet: its prefetch is created or
        // re-cut for this geometry and the unit starts on a later call once the copy is done. A sender that is not
        // pumped through fec_encode_service (no budget) copies here as before.
        if self.pq && self.fec_encode_budget.is_some() {
            let source = self.segmented_send.as_mut().unwrap();
            let copied = match &mut source.prefetch {
                Some(p) if (p.start, p.end) == (start, end) => match p.state {
                    PrefetchState::Copying(_) => {
                        p.block_bytes = block_bytes;
                        false
                    }
                    PrefetchState::Encoding { .. } => true,
                },
                other => {
                    *other = Some(SegmentPrefetch {
                        start,
                        end,
                        block_bytes,
                        state: PrefetchState::Copying(Vec::with_capacity(end - start)),
                    });
                    false
                }
            };
            if !copied {
                return false;
            }
        }
        if !self.startup_admit(end - start, true, true) {
            return false;
        }
        let source = self.segmented_send.as_ref().unwrap();
        let lease = match self.package_allocator.clone() {
            Some(ids) => {
                let Some(lease) = ids.allocate() else {
                    self.startup_pending = None;
                    if ids.retention_full() {
                        self.startup_stall(StartupBlock {
                            id: true,
                            ..Default::default()
                        });
                    }
                    return false;
                };
                Some(lease)
            }
            None => None,
        };
        self.send_package_id = lease.as_ref().map_or(
            self.send_package_id
                .checked_add(1)
                .expect("message identity exhausted"),
            |l| l.id,
        );
        self.package_lease = lease;
        let segment = FecSegment {
            root: source.root,
            total: source.message.len() as u32,
            offset: start as u32,
        };
        let root_lease = source.root_lease.clone();
        let plan_ks = source.plan_ks.clone();
        plan_ks.lock().unwrap().cap = cap;
        let source = self.segmented_send.as_mut().unwrap();
        let prefetch = source.prefetch.take();
        let (message, prebuilt) = match prefetch {
            Some(p) if (p.start, p.end, p.block_bytes) == (start, end, block_bytes) => {
                self.fec_prefetch_hits += 1;
                match p.state {
                    PrefetchState::Copying(mut v) => {
                        v.extend_from_slice(&source.message[start + v.len()..end]);
                        (std::sync::Arc::new(v), None)
                    }
                    PrefetchState::Encoding { message, encoder } => (message, Some(encoder)),
                }
            }
            // PQ, S changed since the prefetch was cut (TU change): the copied unit is reused, its encoder rebuilt.
            Some(SegmentPrefetch { start: s0, end: e0, state: PrefetchState::Encoding { message, .. }, .. })
                if self.pq && (s0, e0) == (start, end) =>
            {
                self.fec_prefetch_misses += 1;
                (message, None)
            }
            p => {
                self.fec_prefetch_misses += u64::from(p.is_some());
                (std::sync::Arc::new(source.message[start..end].to_vec()), None)
            }
        };
        let source = self.segmented_send.as_mut().unwrap();
        source.offset = end;
        source.payload_len = payload_len;
        if end == segment.total as usize {
            self.segmented_send = None;
        }
        self.start_fec_group(
            message,
            block_bytes,
            Some(segment),
            root_lease,
            Some(plan_ks),
            None,
            prebuilt,
        );
        true
    }
    fn resume_suspended(&mut self) {
        self.fec_send_slot = self.fec_suspended.take();
        if let Some(f) = &mut self.fec_send_slot {
            f.retention_lease = None;
        }
    }
    fn fill_tier(&mut self, payload_len: usize, space: usize, class: Option<Dscp>) -> Option<u8> {
        self.reclaim_finished_partial();
        if class.is_none() {
            return Some(0);
        }
        if self.partial_send_slot.is_none()
            && self.fec_send_slot.is_none()
            && self.interleave_parked.iter().any(|c| {
                c.fec_send_slot.as_ref().is_some_and(|f| f.next_id == 0)
                    || c.partial_send_slot
                        .as_ref()
                        .is_some_and(|(_, offset)| *offset == 0)
            })
        {
            return None;
        }
        if self.partial_send_slot.is_none() {
            if let Some(fits) = self.plain_resend_due(payload_len, space, class) {
                return fits.then_some(1);
            }
        }
        if self.partial_send_slot.is_none()
            && (self.fec_send_slot.is_some()
                || self.segmented_send.is_some()
                || self.ready_rescue_package().is_some())
        {
            return None;
        }
        let (dscp, len, offset) = if let Some((m, offset)) = &self.partial_send_slot {
            (self.current_dscp, m.len(), *offset as usize)
        } else {
            let (c, m) = self.message_queue.front()?;
            (*c, m.len(), 0)
        };
        if class.is_some_and(|c| c != dscp)
            || len > payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE)
        {
            return None;
        }
        if offset == 0 && len + STP_WHOLE_HEADER_SIZE <= space {
            return Some(1);
        }
        if offset == 0 && (self.target_dup_no_chop || self.id_window_closed()) {
            return None;
        }
        let prefix = space.checked_sub(STP_FRAGMENT_HEADER_SIZE)?;
        if prefix == 0 {
            return None;
        }
        if offset > 0 {
            return (len - offset <= prefix).then_some(3);
        }
        (len - prefix.min(len) <= payload_len.saturating_sub(STP_FRAGMENT_HEADER_SIZE)).then_some(3)
    }
    pub fn next_fragment(
        &mut self,
        payload_len: usize,
        space: usize,
    ) -> Option<UnreliableFragment<'_>> {
        if self.pq {
            if let Some(a) = self.fec_adaptive.as_mut() {
                // Repairs are sized from symbol loss: 1 - (1 - p)^n for n datagrams per symbol.
                a.set_pieces(pq_pieces_per_symbol(payload_len));
            }
        }
        self.reclaim_finished_partial();
        self.interleave_select(payload_len, space);
        self.fec_prune_retained();
        // Startup retention: a retained single-datagram message declared lost is resent whole,
        // ahead of repairs and of new messages. It is an ordinary datagram frame: duplication
        // and pacing treat it as any small message.
        if self.partial_send_slot.is_none() {
            match self.plain_resend_pick(payload_len, space) {
                Some(Some(package)) => {
                    return Some(UnreliableFragment::Plain {
                        is_fin: true,
                        package_id: package,
                        data: &self.plain_retained[&package].msg,
                        offset: 0,
                    });
                }
                Some(None) => return None,
                None => {}
            }
        }
        let rescue = if self.partial_send_slot.is_none() && self.fec_rescue_package.is_none() {
            self.ready_rescue_package()
        } else {
            None
        };
        let dscp = if let Some(package) = rescue {
            self.fec_retained[&package].slot.dscp
        } else if let Some(f) = &self.fec_send_slot {
            f.dscp
        } else if self.partial_send_slot.is_some() || self.segmented_send.is_some() {
            self.current_dscp
        } else {
            self.message_queue.front()?.0
        };
        if self.packet_dscp.is_some_and(|c| c != dscp) {
            return None;
        }
        if self.partial_send_slot.is_none() && self.fec_rescue_package.is_none() {
            if let Some(package) = rescue {
                let r = self.remove_retained(package).unwrap();
                self.fec_suspended = self.fec_send_slot.take();
                self.fec_rescue_package = Some(r.package);
                let mut slot = r.slot;
                slot.rescue_rounds = slot.rescue_rounds.saturating_add(1);
                self.fec_send_slot = Some(slot);
            }
        }
        if self.partial_send_slot.is_none() && self.fec_send_slot.is_none() {
            if self.segmented_send.is_some() {
                if !self.start_segment(payload_len) {
                    return None;
                }
            } else {
                if !self.interleave_parked.is_empty() {
                    let (_, head) = self.message_queue.front()?;
                    let extra = head.capacity().saturating_add(
                        if self.slipstream && self.segmented_class(head.len(), payload_len) {
                            head.len()
                        } else {
                            0
                        },
                    );
                    if self.slipstream && self.slipstream_head
                        || (head.len() > payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE)
                            && (!self.slipstream || space < payload_len))
                        || self.interleave_source_bytes().saturating_add(extra)
                            > self.current_byte_capacity() as usize
                        || self.interleave_parked.iter().any(|c| {
                            c.fec_send_slot.as_ref().is_some_and(|f| f.next_id == 0)
                                || c.partial_send_slot
                                    .as_ref()
                                    .is_some_and(|(_, offset)| *offset == 0)
                        })
                    {
                        return None;
                    }
                }
                let (dscp, front_msg) = self.message_queue.pop_front()?;
                self.current_dscp = dscp;
                if self.slipstream && self.slipstream_head {
                    self.slipstream_eligible = None;
                }
                if !self.start_message(front_msg, payload_len) {
                    return None;
                }
                if self.slipstream {
                    self.slipstream_classify(payload_len);
                }
            }
        }
        if self.fec_send_slot.is_some() {
            self.p4_refresh_tail();
            if self.fec_rescue_package.is_none() {
                if let (Some(a), Some(f)) = (&self.fec_adaptive, &mut self.fec_send_slot) {
                    if f.next_id >= f.k && (f.next_id == f.k || f.next_id + 1 >= f.n) {
                        f.refresh_plan(a);
                    }
                }
            }
            let need = {
                let f = self.fec_send_slot.as_ref().unwrap();
                f.header_size() + crate::fec::block_len(
                    f.message.len(),
                    f.block_bytes,
                    fec_layout(f.pq, f.message.len(), f.block_bytes)
                        .unwrap()
                        .wire_id(f.next_id),
                )
            };
            // A PQ symbol of a pieced size (S <= 1152) too wide for the datagram goes out as a piece train from an
            // empty datagram (SendQueues::fill_packet_with_dup splits it); it is not "too big".
            let train = {
                let f = self.fec_send_slot.as_ref().unwrap();
                f.pq
                    && space == payload_len
                    && pq_piece_train(f.block_bytes, payload_len, f.header_size())
            };
            if need > space && !train {
                if space < payload_len {
                    return None;
                }
                if self.fec_rescue_package.is_none()
                    && self.fec_send_slot.as_ref().unwrap().segment.is_some()
                {
                    if self.slipstream
                        && !Self::encoder_initialized(self.fec_send_slot.as_mut().unwrap())
                    {
                        return None;
                    }
                    let lease = match self.package_allocator.clone() {
                        Some(ids) => {
                            let Some(lease) = ids.allocate() else {
                                return None;
                            };
                            Some(lease)
                        }
                        None => None,
                    };
                    let f = self.fec_send_slot.take().unwrap();
                    self.send_package_id = lease.as_ref().map_or(
                        self.send_package_id
                            .checked_add(1)
                            .expect("message identity exhausted"),
                        |l| l.id,
                    );
                    self.package_lease = lease;
                    if let Some(b) = &f.repair_accounting.budget {
                        let mut b = b.lock().unwrap();
                        b.target_prior_losses = b
                            .target_prior_losses
                            .saturating_add(f.group_lost.iter().copied().sum::<u32>());
                    }
                    let block_bytes = if f.pq {
                        // A PQ unit keeps its extent; only S changes. If the TU no longer carries a symbol the
                        // rest of the message is abandoned.
                        match pq_symbol_bytes(
                            crate::fec_pq::UNIT_CAP,
                            payload_len,
                            STP_PQ_SEGMENT_FEC_HEADER_SIZE,
                        ) {
                            Some(s) => s,
                            None => {
                                self.segmented_send = None;
                                return self.next_fragment(payload_len, space);
                            }
                        }
                    } else {
                        segment_width(f.message.len(), payload_len - STP_SEGMENT_FEC_HEADER_SIZE)
                    };
                    self.start_fec_group(
                        f.message,
                        block_bytes,
                        f.segment,
                        f.root_lease,
                        f.plan_ks,
                        f.repair_accounting.budget,
                        None,
                    );
                    return self.next_fragment(payload_len, space);
                }
                if (self.slipstream
                    || self.interleave_width > 1
                    || self.category_bonus_percent != 0
                    || self
                        .fec_send_slot
                        .as_ref()
                        .unwrap()
                        .repair_accounting
                        .budget
                        .is_some())
                    && self.fec_rescue_package.is_none()
                {
                    if !Self::encoder_initialized(self.fec_send_slot.as_mut().unwrap()) {
                        return None;
                    }
                    let lease = match self.package_allocator.clone() {
                        Some(ids) => {
                            let Some(lease) = ids.allocate() else {
                                return None;
                            };
                            Some(lease)
                        }
                        None => None,
                    };
                    let f = self.fec_send_slot.take().unwrap();
                    drop(f.encoder);
                    self.send_package_id = lease.as_ref().map_or(
                        self.send_package_id
                            .checked_add(1)
                            .expect("message identity exhausted"),
                        |l| l.id,
                    );
                    self.package_lease = lease;
                    if let Some(b) = &f.repair_accounting.budget {
                        let mut b = b.lock().unwrap();
                        b.target_prior_losses = b
                            .target_prior_losses
                            .saturating_add(f.group_lost.iter().copied().sum::<u32>());
                    }
                    let block_bytes = if f.pq {
                        match pq_symbol_bytes(f.message.len(), payload_len, STP_PQ_FEC_HEADER_SIZE) {
                            Some(s) => s,
                            None => return self.next_fragment(payload_len, space),
                        }
                    } else {
                        payload_len - STP_FEC_FRAGMENT_HEADER_SIZE
                    };
                    self.start_fec_group(
                        f.message,
                        block_bytes,
                        None,
                        None,
                        None,
                        f.repair_accounting.budget,
                        None,
                    );
                    return self.next_fragment(payload_len, space);
                }
                let f = self.fec_send_slot.take().unwrap();
                drop(f.encoder);
                if self.fec_rescue_package.take().is_some() {
                    self.resume_suspended();
                    return self.next_fragment(payload_len, space);
                }
                self.send_package_id = self
                    .send_package_id
                    .checked_add(1)
                    .expect("message identity exhausted");
                let msg = std::sync::Arc::try_unwrap(f.message).unwrap_or_else(|a| (*a).clone());
                if !self.start_message(msg, payload_len) {
                    return None;
                }
                return self.next_fragment(payload_len, space);
            }
            let package_id = self.fec_rescue_package.unwrap_or(self.send_package_id);
            let mut repair_len = None;
            {
                let f = self.fec_send_slot.as_mut().unwrap();
                if f.next_id >= f.k {
                    if !Self::encoder_initialized(f) {
                        return None;
                    }
                    repair_len = match &mut f.encoder {
                        FecEncoderState::Ready(e) => e.block_into(f.next_id, &mut f.block_buf),
                        _ => None,
                    };
                    if repair_len.is_none() {
                        f.next_id = f.n;
                    }
                }
            }
            let f = self.fec_send_slot.as_ref().unwrap();
            if f.next_id >= f.n {
                return self.next_fragment(payload_len, space);
            }
            self.tag_symbol(package_id, self.fec_send_slot.as_ref().unwrap().next_id);
            {
                let f = self.fec_send_slot.as_ref().unwrap();
                let first_source =
                    f.next_id < f.k && f.repair_accounting.first_source_commit.is_none();
                let event = u32::from(f.event_ordinal(f.next_id));
                let repair = u32::from(f.next_id >= f.k);
                let source = u32::from(f.next_id < f.k);
                let budget = f.repair_accounting.budget.clone();
                if first_source || event != 0 || repair != 0 || budget.is_some() {
                    let marks = self.commit_marks.entry(self.next_packet_seq).or_default();
                    match marks.iter_mut().find(|m| m.package == package_id) {
                        Some(m) => {
                            m.event += event;
                            m.repair += repair;
                            m.source += source;
                            m.first_source |= first_source;
                        }
                        None => marks.push(CommitMark {
                            event,
                            repair,
                            first_source,
                            package: package_id,
                            source,
                            budget,
                        }),
                    }
                }
            }
            let f = self.fec_send_slot.as_mut().unwrap();
            let id = fec_layout(f.pq, f.message.len(), f.block_bytes)
                .unwrap()
                .wire_id(f.next_id);
            if let Some(len) = repair_len {
                if f.next_id >= f.n_planned

                {
                    if f.repair_accounting.sent_topup < f.repair_accounting.planned_topup {
                        f.repair_accounting.sent_topup += 1;
                    } else {
                        f.repair_accounting.sent_tail += 1;
                    }
                }
                f.next_id += 1;
                if self.p4_open
                    && f.next_id >= f.n
                    && self.segmented_send.is_none()
                    && self.fec_suspended.is_none()
                    && self.rescue_ready_count == 0
                {
                    self.p4_closing = true;
                }
                self.packet_dscp = Some(dscp);
                return Some(UnreliableFragment::Fec {
                    pq: f.pq,
                    segment: f.segment,
                    package_id,
                    message_len: f.message.len() as u32,
                    block_bytes: f.block_bytes as u16,
                    block_id: id,
                    data: &f.block_buf[..len],
                });
            }
            f.next_id += 1;
            f.pq_slice_advance();
            if f.next_id == f.k {
                if let Some(a) = &self.fec_adaptive {
                    if a.target_selector() != 0 {
                        let settled = f.pq_slice_settle(a.target_selector());
                        f.refresh_plan(a);
                        if let Some(r) = settled {
                            let planned = f.k.saturating_add(r).min(f.n);
                            f.n_planned = f.n_planned.max(planned);
                            f.repair_accounting.unbonused_n =
                                f.repair_accounting.unbonused_n.max(planned);
                        }
                        f.target_tail_complete(a.target_selector());
                    }
                }
            }
            if f.repair_accounting.budget.is_some()
                && self.p4_open
                && f.next_id >= f.n
                && self.segmented_send.is_none()
                && self.fec_suspended.is_none()
                && self.rescue_ready_count == 0
            {
                self.p4_closing = true;
            }
            let start = id as usize * f.block_bytes;
            let end = (start + f.block_bytes).min(f.message.len());
            self.packet_dscp = Some(dscp);
            return Some(UnreliableFragment::Fec {
                pq: f.pq,
                segment: f.segment,
                package_id,
                message_len: f.message.len() as u32,
                block_bytes: f.block_bytes as u16,
                block_id: id,
                data: &f.message[start..end],
            });
        }
        let (msg, start_byte) = self.partial_send_slot.as_ref().unwrap();
        let (len, start) = (msg.len(), *start_byte as usize);
        let whole = start == 0 && len + STP_WHOLE_HEADER_SIZE <= space;
        // Chopping puts the message's identity on the wire: not past a closed id window.
        if !whole
            && start == 0
            && len <= payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE)
            && (self.target_dup_no_chop || self.id_window_closed())
        {
            return None;
        }
        let frag_size = space.checked_sub(if whole {
            STP_WHOLE_HEADER_SIZE
        } else {
            STP_FRAGMENT_HEADER_SIZE
        })?;
        if frag_size == 0 && len != 0 {
            return None;
        }
        let ret_size = (len - start).min(frag_size);
        if !whole && start == 0 {
            if let Some(ids) = &self.package_allocator {
                ids.wire_start(false);
            }
        }
        // Startup retention: the datagram is tagged with the retained message it carries.
        let package = self.send_package_id;
        let ordinal = self.plain_retained.get_mut(&package).map(|p| {
            p.outstanding += 1;
            if whole {
                PLAIN_TAG_WHOLE
            } else {
                p.fragments = p.fragments.saturating_add(1);
                p.fragments.into()
            }
        });
        if let Some(ordinal) = ordinal {
            self.tag_symbol(package, ordinal);
        }
        let (msg, start_byte) = self.partial_send_slot.as_mut().unwrap();
        *start_byte += ret_size as u32;
        self.packet_dscp = Some(dscp);
        Some(UnreliableFragment::Plain {
            is_fin: *start_byte as usize == msg.len(),
            package_id: self.send_package_id,
            data: &msg[start..start + ret_size],
            offset: start as u32,
        })
    }
}
#[derive(Debug)]
pub struct SendQueues {
    target_state: crate::target_validation::RiskState,
    packet_owner: Option<Box<[u8]>>,
    queues: Vec<UnreliableSendBuffer>,
    next_queue: usize,
    scheduled_bytes: Vec<u64>,
    queue_active: Vec<bool>,
    service_clock: u64,
    fec_owner_tags: HashMap<u64, Vec<(u8, u128)>>,
    last_queue: usize,
    last_dscp: Dscp,
    fec_adaptive: Option<crate::fec_adapt::FecAdaptiveState>,
    fec_packet_tags: Option<PacketTags>,
    fec_extra_packet_tags: HashMap<u64, Vec<u128>>,
    next_packet_seq: u64,
    total_bytes_per_second: u64,
    target_duplicate: Option<(u64, Dscp, Vec<u8>)>,
    target_dup_pairs: HashMap<u64, [Option<bool>; 2]>,
    target_dup_fallbacks: u64,
    /// PQ piece train being sent: its continuations still to go (PROTOCOL.md "PQ symbol pieces").
    piece_train: Option<PieceTrain>,
    /// Sent piece trains by first-piece sequence number, until every piece is resolved and acknowledged.
    piece_trains: std::collections::BTreeMap<u64, PieceTrainLedger>,
    /// Continuation sequence number -> its train's first-piece sequence number.
    piece_conts: std::collections::BTreeMap<u64, u64>,
    /// Piece trains abandoned because a continuation could not go out within `PIECE_MAX_GAP` nonces.
    pub piece_trains_abandoned: u64,
    pub piece_trains_sent: u64,
    /// Startup retention (PROTOCOL.md, "Startup retention") is enabled for this connection.
    startup_retain_enabled: bool,
    /// Startup ended (first accepted congestion event) or the stall time limit passed: no new
    /// message is retained from here on. Never re-armed.
    startup_retain_over: bool,
    startup_timed_out: bool,
    /// Cumulative time new sending waited for retention room, and when the running stall was
    /// last accounted (0: not stalled).
    startup_stall_ns: u64,
    startup_stall_mark_ns: u64,
    /// Most bytes startup retention held at once.
    startup_peak_bytes: u64,
}
/// Startup retention is on for new connections; `STP_STARTUP_RETAIN=0` in the environment turns it
/// off (for benchmarks against the old rule).
fn startup_retain_default() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("STP_STARTUP_RETAIN").map_or(true, |v| v != "0"))
}
/// Sender side of a PQ piece train in flight.
#[derive(Debug)]
struct PieceTrain {
    first: u64,
    prev: u64,
    /// Plaintext length of every datagram of the train: the queue TU it was split at.
    len: usize,
    owner: usize,
    dscp: Dscp,
    rest: VecDeque<Vec<u8>>,
}
/// Loss/ACK resolution of one piece train: its symbol tags live on the first piece and are finalized once
/// every piece is resolved (lost if any piece is lost, or was never sent), and acknowledged once every piece is.
#[derive(Debug)]
struct PieceTrainLedger {
    n: u8,
    first_resolved: bool,
    resolved: u8,
    lost: bool,
    acked: u8,
}
impl SendQueues {
    /// Marks every queue as belonging to a PQ connection (`magic1 == CONNECT_MAGIC1_PQ3`).
    pub fn with_magic1(mut self, magic1: u64) -> Self {
        for q in &mut self.queues {
            q.pq = magic1 == CONNECT_MAGIC1_PQ3;
        }
        self
    }
    pub fn new(count: usize, bounds: (u32, u32, u32)) -> Self {
        assert!((1..=64).contains(&count));
        let ids = std::sync::Arc::new(PackageAllocator::new());
        let target_state = crate::target_validation::RiskState::default();
        let queues = (0..count)
            .map(|index| {
                let mut q = UnreliableSendBuffer::new(bounds.0, bounds.1, bounds.2);
                q.slipstream_queue = index;
                q.target_state = target_state.clone();
                q.package_allocator = Some(ids.clone());
                q.retention_quota = std::sync::Arc::new(RetentionQuota::new(count));
                q
            })
            .collect();
        Self {
            target_state,
            scheduled_bytes: vec![0; count],
            queue_active: vec![false; count],
            service_clock: 0,
            fec_owner_tags: HashMap::new(),
            packet_owner: None,
            queues,
            next_queue: 0,
            last_queue: 0,
            last_dscp: Dscp::BestEffort,
            fec_adaptive: None,
            fec_packet_tags: None,
            fec_extra_packet_tags: HashMap::new(),
            next_packet_seq: 0,
            total_bytes_per_second: 0,
            target_duplicate: None,
            target_dup_pairs: HashMap::new(),
            target_dup_fallbacks: 0,
            piece_train: None,
            piece_trains: Default::default(),
            piece_conts: Default::default(),
            piece_trains_abandoned: 0,
            piece_trains_sent: 0,
            startup_retain_enabled: startup_retain_default(),
            startup_retain_over: false,
            startup_timed_out: false,
            startup_stall_ns: 0,
            startup_stall_mark_ns: 0,
            startup_peak_bytes: 0,
        }
    }
    /// Enables or disables startup retention for messages started from now on.
    pub fn set_startup_retain(&mut self, enabled: bool) {
        self.startup_retain_enabled = enabled;
    }
    /// Startup retention, once per send tick. `startup`: the connection has not accepted its
    /// first congestion event. New messages are retained while that holds and the stall time
    /// limit has not passed; what is already retained stays under its own release rules.
    fn startup_service(&mut self, now: u64, startup: bool) {
        if !startup {
            self.startup_retain_over = true;
        }
        let stalled = self.queues.iter().any(|q| q.startup_blocked());
        if stalled && self.startup_stall_mark_ns != 0 {
            self.startup_stall_ns += now.saturating_sub(self.startup_stall_mark_ns);
        }
        self.startup_stall_mark_ns = if stalled { now.max(1) } else { 0 };
        if self.startup_stall_ns >= STARTUP_RETAIN_STALL_LIMIT_NS && !self.startup_timed_out {
            // The sender was held back for the whole limit: retention stops for new messages
            // and the id window stops holding new identities back.
            self.startup_timed_out = true;
            self.startup_retain_over = true;
            if let Some(ids) = self.queues.first().and_then(|q| q.package_allocator.as_ref()) {
                ids.lift_window();
            }
        }
        let retain = self.startup_retain_enabled && !self.startup_retain_over;
        let mut held = 0u64;
        for q in &mut self.queues {
            q.startup_retain = retain;
            held += q.retention_quota.used() as u64;
        }
        self.startup_peak_bytes = self.startup_peak_bytes.max(held);
    }
    /// When the stall time limit ends a running stall.
    fn startup_stall_deadline(&self) -> u64 {
        if self.startup_stall_mark_ns == 0 || self.startup_timed_out {
            return u64::MAX;
        }
        self.startup_stall_mark_ns.saturating_add(
            STARTUP_RETAIN_STALL_LIMIT_NS.saturating_sub(self.startup_stall_ns),
        )
    }
    /// Startup retention diagnostics of the whole connection.
    pub fn startup_retain_info(&self) -> StartupRetainInfo {
        let mut info = StartupRetainInfo::default();
        for q in &self.queues {
            info.merge(q.startup_info);
        }
        info.timed_out = self.startup_timed_out;
        info.stall_ns = self.startup_stall_ns;
        info.peak_bytes = self.startup_peak_bytes;
        info
    }
    pub fn submit_messages(&mut self, queue: usize, messages: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        self.submit_classified_messages(
            queue,
            messages
                .into_iter()
                .map(|m| (Dscp::BestEffort, m))
                .collect(),
        )
        .into_iter()
        .map(|(_, m)| m)
        .collect()
    }
    pub fn submit_classified_messages(
        &mut self,
        queue: usize,
        messages: Vec<(Dscp, Vec<u8>)>,
    ) -> Vec<(Dscp, Vec<u8>)> {
        match self.queues.get_mut(queue) {
            Some(q) => q.submit_classified_messages(messages),
            None => messages,
        }
    }
    pub fn free_bytes(&mut self) -> Vec<u64> {
        self.queues.iter_mut().map(|q| q.free_bytes()).collect()
    }
    fn queued_commit(&mut self, seq: u64) {
        if self.target_copy_pending() {
            return;
        }
        for q in &mut self.queues {
            q.queued_ledger.commit(seq);
        }
    }
    fn target_copy_pending(&self) -> bool {
        {
            return self.target_duplicate.is_some();
        }
    }
    pub fn has_unsent_data(&self) -> bool {
        self.target_copy_pending()
            || self.piece_train.is_some()
            || self.queues.iter().any(|q| q.has_unsent_data())
    }
    fn set_tu_unresolved(&mut self, unresolved: bool) {
        for q in &mut self.queues {
            q.tu_unresolved = unresolved;
        }
    }
    fn set_startup_geometry_guard(&mut self, active: bool) {
        for q in &mut self.queues {
            q.startup_geometry_guard = active;
            q.pq_geometry_held &= active;
        }
    }
    fn exposure_snapshot(&self, rate_upps: u64, rtt_mean: u16) -> ExposureSnapshot {
        ExposureSnapshot {
            rate_upps,
            rtt_ns: (rtt_mean != 0 && rtt_mean != u16::MAX).then(|| rtt_mean as u64 * 100_000),
            queues: (self.queues.iter().filter(|q| q.has_unsent_data()).count() as u64).max(1),
            unresolved: self
                .fec_adaptive
                .as_ref()
                .map_or(0, |a| a.unresolved_data_packets()),
        }
    }
    fn set_exposure(&mut self, exposure: ExposureSnapshot) {
        for q in &mut self.queues {
            q.exposure = exposure;
        }
    }
    fn set_time(&mut self, now: u64, rtt: u64) {
        for q in &mut self.queues {
            q.fec_now_ns = now;
            q.fec_rtt_ns = rtt;
            q.fec_prune_retained();
            q.fec_expire_active_rescue();
        }
    }
    fn set_rate(&mut self, bytes_per_second: u64) {
        self.total_bytes_per_second = bytes_per_second;
        let active = self
            .queues
            .iter()
            .filter(|q| q.has_unsent_data())
            .count()
            .max(1) as u64;
        for q in &mut self.queues {
            q.current_bytes_per_second = bytes_per_second / active;
        }
    }
    fn refresh_queue_rates(&mut self) {
        if self.total_bytes_per_second == 0
            || !self
                .queues
                .iter()
                .any(|q| q.slipstream || q.category_bonus_percent != 0)
        {
            return;
        }
        let active = self
            .queues
            .iter_mut()
            .map(|q| u64::from(q.can_emit()))
            .sum::<u64>()
            .max(1);
        for q in &mut self.queues {
            q.current_bytes_per_second = self.total_bytes_per_second / active;
        }
    }
    fn set_overhead(&mut self) {
        let ppm = self.fec_adaptive.as_ref().unwrap().representative_ppm();
        for q in &mut self.queues {
            q.fec_capacity_overhead_ppm = ppm;
        }
    }
    fn fec_event_repair(&mut self, e: &AcceptedCcEvent) {
        for q in &mut self.queues {
            q.fec_adaptive = self.fec_adaptive.take();
            q.p4_event_repair(e);
            self.fec_adaptive = q.fec_adaptive.take();
        }
    }
    fn fec_on_data_committed(&mut self, seq: u64, sent: u64) {
        for q in &mut self.queues {
            q.fec_commit_marks(seq, sent);
        }
        self.queued_commit(seq);
    }
    /// The socket accepted a datagram carrying queue data at `sent`: an original or its duplicate
    /// copy, whatever path sent it. A cap that already passed is applied first, so a repair built
    /// before the cap and accepted after it cannot revive its unit; then the send moves the cap of
    /// the P4 units it carries. A refused attempt is committed as a loss and never comes here.
    fn p4_on_data_sent(&mut self, seq: u64, sent: u64) {
        for q in &mut self.queues {
            q.p4_forget_expired(sent);
        }
        let base = self.target_dup_base(seq);
        self.p4_packet_tags(base, |q, tag| q.p4_tag_committed(base, tag, sent));
    }
    fn target_dup_base(&self, seq: u64) -> u64 {
        if self.target_dup_pairs.is_empty() || self.target_dup_pairs.contains_key(&seq) {
            return seq;
        }
        seq.checked_sub(1)
            .filter(|b| self.target_dup_pairs.contains_key(b))
            .unwrap_or(seq)
    }
    /// Visits the tags of a datagram that is not finalized yet, without consuming them.
    fn p4_packet_tags(&mut self, seq: u64, mut apply: impl FnMut(&mut UnreliableSendBuffer, u128)) {
        if seq > self.next_packet_seq || self.next_packet_seq - seq >= PACKETS_WAITING_ACK_CAPACITY
        {
            return;
        }
        let (Some(tags), Some(owners)) = (&self.fec_packet_tags, &self.packet_owner) else {
            return;
        };
        let index = seq % PACKETS_WAITING_ACK_CAPACITY;
        let owner = owners[index as usize];
        let last = (owner, tags.get(index as usize));
        let by_owner = self.fec_owner_tags.get(&index).into_iter().flatten().copied();
        let extra = self.fec_extra_packet_tags.get(&index).into_iter().flatten();
        for (owner, tag) in by_owner
            .chain(extra.map(|&tag| (owner, tag)))
            .chain(std::iter::once(last))
        {
            if tag != 0 {
                if let Some(q) = self.queues.get_mut(owner as usize) {
                    apply(q, tag);
                }
            }
        }
    }
    /// A positive receipt arrived for `seq`: at most once per datagram, possibly after it was
    /// declared lost.
    fn fec_on_packet_acked(&mut self, seq: u64) {
        // A piece train's symbol is acknowledged once all its pieces are, under the first piece's number.
        let Some(seq) = self.piece_acked(seq) else {
            return;
        };
        for q in &mut self.queues {
            q.p4_lost_acked(seq);
        }
        let base = self.target_dup_base(seq);
        self.p4_packet_tags(base, |q, tag| q.p4_tag_acked(base, tag));
    }
    /// Refreshes the hold for future seals/accepted sends without moving stored expiries.
    fn p4_refresh_hold(&mut self, hold_ns: u64) {
        for q in &mut self.queues {
            q.p4_forget_hold_ns = hold_ns;
        }
    }
    /// Applies the P4 forget cap. Runs on every send tick, outage or not.
    fn p4_service(&mut self, now: u64, hold_ns: u64, gate: Option<(u64, u64)>, outage: bool) {
        self.p4_refresh_hold(hold_ns);
        for q in &mut self.queues {
            q.p4_gate = gate;
            q.p4_outage = outage;
            q.p4_forget_expired(now);
        }
    }
    fn p4_forget_deadline(&self) -> u64 {
        self.queues
            .iter()
            .map(|q| q.p4_forget_deadline())
            .min()
            .unwrap_or(u64::MAX)
            .min(self.startup_stall_deadline())
    }
    fn fec_prepare_packet(&mut self, seq: u64) {
        for q in &mut self.queues {
            if let Some(marks) = q.commit_marks.remove(&seq) {
                q.event_repair.marks_abandoned += marks.iter().map(|m| m.event as u64).sum::<u64>();
            }
            while q
                .p4_lost_tags
                .first_key_value()
                .is_some_and(|(&old, _)| seq - old.min(seq) >= PACKETS_WAITING_ACK_CAPACITY)
            {
                q.p4_lost_tags.pop_first();
            }
        }
        self.next_packet_seq = seq;
        if let Some(owners) = &mut self.packet_owner {
            owners[(seq % PACKETS_WAITING_ACK_CAPACITY) as usize] = u8::MAX;
        }
        if let Some(tags) = &mut self.fec_packet_tags {
            tags.take((seq % PACKETS_WAITING_ACK_CAPACITY) as usize);
        }
        self.fec_extra_packet_tags
            .remove(&(seq % PACKETS_WAITING_ACK_CAPACITY));
        self.fec_owner_tags
            .remove(&(seq % PACKETS_WAITING_ACK_CAPACITY));
        let old = |k: u64| seq - k.min(seq) >= PACKETS_WAITING_ACK_CAPACITY;
        while self.piece_trains.first_key_value().is_some_and(|(&k, _)| old(k)) {
            self.piece_trains.pop_first();
        }
        while self.piece_conts.first_key_value().is_some_and(|(&k, _)| old(k)) {
            self.piece_conts.pop_first();
        }
    }
    /// `None` when `seq` is a piece whose train is not yet acknowledged in full; else the number to apply the
    /// acknowledgement to (the first piece's, for a train).
    fn piece_acked(&mut self, seq: u64) -> Option<u64> {
        let first = self.piece_conts.get(&seq).copied().unwrap_or(seq);
        let Some(t) = self.piece_trains.get_mut(&first) else {
            return Some(seq);
        };
        t.acked += 1;
        if t.acked < t.n {
            return None;
        }
        if t.resolved >= t.n {
            self.piece_trains.remove(&first);
        }
        Some(first)
    }
    /// Records the resolution of `count` pieces of the train first sent at `first`; when every piece is
    /// resolved, finalizes the train's symbol tags (lost if any piece was).
    fn piece_resolved(&mut self, first: u64, count: u8, lost: bool) {
        let Some(t) = self.piece_trains.get_mut(&first) else {
            return;
        };
        t.resolved = t.resolved.saturating_add(count);
        t.lost |= lost;
        if t.resolved < t.n {
            return;
        }
        let lost = t.lost;
        if t.acked >= t.n {
            self.piece_trains.remove(&first);
        }
        self.fec_finalize_original(first, lost);
    }
    /// Ends the train being sent without its remaining continuations: they count as lost pieces.
    fn abandon_piece_train(&mut self) {
        if let Some(t) = self.piece_train.take() {
            self.piece_trains_abandoned += 1;
            self.piece_resolved(t.first, t.rest.len() as u8, true);
        }
    }
    /// Sends the next continuation of the piece train in flight, `gap` nonces after its predecessor. A train
    /// whose continuation cannot go out within `PIECE_MAX_GAP` nonces (or no longer fits the TU) is abandoned:
    /// a stale continuation is never sent, and the symbol counts as lost.
    fn fill_piece(&mut self, payload: &mut [u8]) -> usize {
        let Some(t) = &mut self.piece_train else {
            return 0;
        };
        let seq = self.next_packet_seq;
        let bytes = t.rest.front().expect("a train in flight has a continuation");
        let kind = seq
            .checked_sub(t.prev)
            .and_then(crate::fec_pq::continuation_kind);
        // Every piece is the train's queue TU; a connection TU below it ends the train.
        let len = t.len;
        let Some(kind) = kind.filter(|_| 1 + bytes.len() <= len && len <= payload.len()) else {
            self.abandon_piece_train();
            return 0;
        };
        let payload = &mut payload[..len];
        payload[0] = kind;
        payload[1..1 + bytes.len()].copy_from_slice(bytes);
        payload[1 + bytes.len()..].fill(0xff);
        t.rest.pop_front();
        t.prev = seq;
        let (first, owner, dscp) = (t.first, t.owner, t.dscp);
        if t.rest.is_empty() {
            self.piece_train = None;
        }
        self.piece_conts.insert(seq, first);
        self.last_dscp = dscp;
        self.last_queue = owner;
        if let Some(bytes) = self.scheduled_bytes.get_mut(owner) {
            *bytes += payload.len() as u64;
        }
        payload.len()
    }
    fn fec_on_packet_finalized(&mut self, seq: u64, lost: bool) {
        if let Some(&first) = self.piece_conts.get(&seq) {
            self.piece_resolved(first, 1, lost);
            return;
        }
        if let Some(t) = self.piece_trains.get_mut(&seq).filter(|t| !t.first_resolved) {
            t.first_resolved = true;
            self.piece_resolved(seq, 1, lost);
            return;
        }
        {
            let base = if self.target_dup_pairs.contains_key(&seq) {
                Some(seq)
            } else {
                seq.checked_sub(1)
                    .filter(|b| self.target_dup_pairs.contains_key(b))
            };
            if let Some(base) = base {
                let pair = self.target_dup_pairs.get_mut(&base).unwrap();
                pair[(seq - base) as usize] = Some(lost);
                if let [Some(a), Some(b)] = *pair {
                    self.target_dup_pairs.remove(&base);
                    self.fec_finalize_original(base, a && b);
                    if a && b {
                        // Either copy may still be acknowledged late.
                        for q in &mut self.queues {
                            if let Some(lost) = q.p4_lost_tags.get(&base).cloned() {
                                q.p4_lost_tags.insert(base + 1, lost);
                            }
                        }
                    }
                }
                return;
            }
        }
        self.fec_finalize_original(seq, lost);
    }
    fn fec_finalize_original(&mut self, seq: u64, lost: bool) {
        if seq > self.next_packet_seq || self.next_packet_seq - seq >= PACKETS_WAITING_ACK_CAPACITY
        {
            return;
        }
        let Some(tags) = &mut self.fec_packet_tags else {
            return;
        };
        let index = seq % PACKETS_WAITING_ACK_CAPACITY;
        let tag = tags.take(index as usize);
        let extra = self.fec_extra_packet_tags.remove(&index);
        let Some(owners) = &mut self.packet_owner else {
            return;
        };
        let owner = std::mem::replace(&mut owners[index as usize], u8::MAX);
        let by_owner = self.fec_owner_tags.remove(&index);
        for (owner, tag) in by_owner
            .into_iter()
            .flatten()
            .chain(extra.into_iter().flatten().map(|tag| (owner, tag)))
            .chain(std::iter::once((owner, tag)))
            .filter(|(_, tag)| *tag != 0)
        {
            let Some(q) = self.queues.get_mut(owner as usize) else {
                continue;
            };
            q.fec_adaptive = self.fec_adaptive.take();
            q.fec_finalize_tags(seq, lost, &[tag]);
            self.fec_adaptive = q.fec_adaptive.take();
        }
    }
    fn select_packet_owner(&mut self, owner: usize) {
        let index = (self.next_packet_seq % PACKETS_WAITING_ACK_CAPACITY) as usize;
        let owners = self.packet_owner.get_or_insert_with(|| {
            vec![u8::MAX; PACKETS_WAITING_ACK_CAPACITY as usize].into_boxed_slice()
        });
        let old = owners[index];
        if old == owner as u8 {
            return;
        }
        owners[index] = owner as u8;
        if let Some(tags) = &mut self.fec_packet_tags {
            let tag = tags.take(index);
            if tag != 0 {
                self.fec_owner_tags
                    .entry(index as u64)
                    .or_default()
                    .push((old, tag));
            }
        }
        if let Some(tags) = self.fec_extra_packet_tags.remove(&(index as u64)) {
            self.fec_owner_tags
                .entry(index as u64)
                .or_default()
                .extend(tags.into_iter().map(|tag| (old, tag)));
        }
    }
    fn take_target_copy(&mut self, payload: &mut [u8]) -> usize {
        let Some((base, dscp, bytes)) = self.target_duplicate.take() else {
            return 0;
        };
        assert_eq!(
            self.next_packet_seq,
            base + 1,
            "duplicate must be next data-space datagram"
        );
        assert!(
            bytes.len() <= payload.len(),
            "TU cannot shrink across a pending copy"
        );
        payload[..bytes.len()].copy_from_slice(&bytes);
        // A copy is application data: it fills the datagram that carries it. In a data
        // datagram that is the original's size (its queue TU); an outage probe carrying
        // it stays at the connection's current TU.
        payload[bytes.len()..].fill(0xff);
        payload[0] = (payload[0] & 0x0f) | TARGET_DUP_COPY;
        self.last_dscp = dscp;
        payload.len()
    }
    /// Fills one application-data payload. `payload` is the whole plaintext
    /// capacity of the current effective TU. The result is either 0 (nothing
    /// to send, no datagram) or the plaintext length of the datagram: the queue
    /// TU of the queue it carries frames from (PROTOCOL.md "Queue TU"), at most
    /// `payload.len()`, 0xff-padded, so its size never depends on message
    /// lengths. Do not trim the result.
    fn fill_packet(&mut self, payload: &mut [u8]) -> usize {
        let duplicate = crate::target_validation::duplicate_now(&self.target_state);
        self.fill_packet_with_dup(payload, duplicate)
    }
    fn fill_packet_with_dup(&mut self, payload: &mut [u8], _duplicate: bool) -> usize {
        {
            if let Some((_, _, bytes)) = &self.target_duplicate {
                let len = bytes.len().min(payload.len());
                return self.take_target_copy(&mut payload[..len]);
            }
            let used = self.fill_piece(payload);
            if used > 0 {
                return used;
            }
            for q in &mut self.queues {
                q.target_dup_no_chop = _duplicate;
            }
        }
        let count = self.queues.len();
        self.refresh_queue_rates();
        for i in 0..count {
            let active = self.queues[i].can_emit();
            if !self.queue_active[i] {
                self.scheduled_bytes[i] = self.scheduled_bytes[i].max(self.service_clock);
            }
            self.queue_active[i] = active;
        }
        if let Some(clock) = (0..count)
            .filter(|&i| self.queue_active[i])
            .map(|i| self.scheduled_bytes[i])
            .min()
        {
            self.service_clock = self.service_clock.max(clock);
        }
        if self.service_clock > 1u64 << 60 {
            for bytes in &mut self.scheduled_bytes {
                *bytes = bytes.saturating_sub(self.service_clock);
            }
            self.service_clock = 0;
        }
        let mut blocked = 0u64;
        let mut cursor = 0;
        let mut class = None;
        let mut piece = false;
        // The datagram takes the queue TU of its first frame's queue; later frames come only from
        // queues with that same queue TU (PROTOCOL.md "Queue TU").
        let current = payload.len();
        let mut dlen = current;
        while cursor + STP_WHOLE_HEADER_SIZE <= dlen {
            self.refresh_queue_rates();
            let mut candidate = None;
            let mut best = (true, true, u8::MAX, u64::MAX);
            for step in 0..count {
                let i = (self.next_queue + step) % count;
                if !self.queue_active[i] || blocked & (1u64 << i) != 0 {
                    continue;
                }
                let len = self.queues[i].queue_payload(current);
                if cursor > 0 && len != dlen {
                    continue;
                }
                if let Some(tier) = self.queues[i].fill_tier(len, len - cursor, class) {
                    let debt = class.is_some()
                        && self.scheduled_bytes[i] > self.service_clock + payload.len() as u64;
                    // Repairs and resends of startup-retained messages go before new messages.
                    let key = (!self.queues[i].startup_work(), debt, tier, self.scheduled_bytes[i]);
                    if key < best {
                        best = key;
                        candidate = Some(i);
                    }
                }
            }
            let Some(i) = candidate else {
                break;
            };
            if cursor == 0 {
                dlen = self.queues[i].queue_payload(current);
            }
            let payload = &mut payload[..dlen];
            self.select_packet_owner(i);
            while cursor + STP_WHOLE_HEADER_SIZE <= payload.len() {
                let q = &mut self.queues[i];
                q.next_packet_seq = self.next_packet_seq;
                q.packet_dscp = class;
                q.fec_adaptive = self.fec_adaptive.take();
                q.fec_packet_tags = self.fec_packet_tags.take();
                q.fec_extra_packet_tags = std::mem::take(&mut self.fec_extra_packet_tags);
                let mut train_frame = None;
                let used = q
                    .next_fragment(payload.len(), payload.len() - cursor)
                    .map(|frag| {
                        let len = pq_frame_len(&frag);
                        if len > payload.len() - cursor {
                            // A PQ symbol frame wider than the datagram: a piece train (next_fragment
                            // only offers one into an empty datagram).
                            let mut frame = vec![0u8; len];
                            write_fragment(&mut frame, frag);
                            train_frame = Some(frame);
                            0
                        } else {
                            write_fragment(&mut payload[cursor..], frag)
                        }
                    })
                    .unwrap_or(0);
                let used = match train_frame {
                    Some(frame) => {
                        debug_assert_eq!(cursor, 0);
                        let (first, rest) = crate::fec_pq::split_symbol_frame(&frame, payload.len())
                            .expect("a PQ piece train splits");
                        payload[..first.len()].copy_from_slice(&first);
                        let seq = self.next_packet_seq;
                        self.piece_trains.insert(
                            seq,
                            PieceTrainLedger {
                                n: 1 + rest.len() as u8,
                                first_resolved: false,
                                resolved: 0,
                                lost: false,
                                acked: 0,
                            },
                        );
                        self.piece_train = Some(PieceTrain {
                            first: seq,
                            prev: seq,
                            len: payload.len(),
                            owner: i,
                            dscp: q.packet_dscp.unwrap_or(Dscp::BestEffort),
                            rest: rest.into(),
                        });
                        piece = true;
                        self.piece_trains_sent += 1;
                        // The first piece is the datagram's only frame.
                        payload.len()
                    }
                    None => used,
                };
                self.fec_adaptive = q.fec_adaptive.take();
                self.fec_packet_tags = q.fec_packet_tags.take();
                self.fec_extra_packet_tags = std::mem::take(&mut q.fec_extra_packet_tags);
                if used == 0 {
                    blocked |= 1u64 << i;
                    if cursor == 0 || !q.can_emit() {
                        self.queue_active[i] = false;
                    }
                    break;
                }
                q.slipstream_emitted(payload.len());
                q.queued_ledger.framed = Some(self.next_packet_seq);
                class = q.packet_dscp;
                self.last_dscp = class.unwrap();
                self.last_queue = i;
                self.next_queue = (i + 1) % count;
                self.scheduled_bytes[i] += used as u64;
                cursor += used;
                self.queue_active[i] = q.can_emit();
                break;
            }
            if let Some(clock) = (0..count)
                .filter(|&i| self.queue_active[i])
                .map(|i| self.scheduled_bytes[i])
                .min()
            {
                self.service_clock = self.service_clock.max(clock);
            }
        }
        if cursor == 0 {
            for q in &mut self.queues {
                q.interleave_last_packet = None;
            }
            return 0;
        }
        let payload = &mut payload[..dlen];
        pad_application_payload(payload, cursor);
        // Piece datagrams are never duplicated: redundancy comes from further repair symbols.
        if _duplicate && !piece {
            self.plan_target_copy(payload);
        }
        dlen
    }
    fn plan_target_copy(&mut self, payload: &mut [u8]) {
        let (messages, fec) = target_dup_counts(payload);
        if messages == 0 {
            return;
        }
        if self.next_packet_seq >= crate::sequence::ACK_SPACE - 2 {
            self.target_dup_fallbacks += 1;
            return;
        }
        assert!(
            (1..=6).contains(&payload[0]) && payload[0] & 0x30 == 0,
            "duplicate flags overlap a frame kind"
        );
        payload[0] |= TARGET_DUP_ORIGINAL;
        self.target_duplicate = Some((self.next_packet_seq, self.last_dscp, payload.to_vec()));
        // A tagged datagram (FEC symbols, startup-retained single-datagram messages) is resolved
        // as a pair with its copy.
        let index = self.next_packet_seq % PACKETS_WAITING_ACK_CAPACITY;
        let tagged = self
            .fec_packet_tags
            .as_ref()
            .is_some_and(|tags| tags.get(index as usize) != 0)
            || self.fec_extra_packet_tags.contains_key(&index)
            || self.fec_owner_tags.contains_key(&index);
        if fec || tagged {
            self.target_dup_pairs
                .insert(self.next_packet_seq, [None, None]);
        }
    }
}
static QUEUE_TU_BELOW_CURRENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Diagnostic: application-data datagrams this process sent below the connection's current TU
/// because their queue still held a smaller queue TU (PROTOCOL.md "Queue TU").
pub fn queue_tu_below_current_datagrams() -> u64 {
    QUEUE_TU_BELOW_CURRENT.load(std::sync::atomic::Ordering::Relaxed)
}
pub const MAX_RECV_QUEUE_BYTES: usize = 64 * 1024 * 1024;
#[derive(Debug, Default)]
pub struct ReceiveQueue {
    pub messages: VecDeque<(ConnectionKey, Vec<u8>)>,
    reservations: VecDeque<Option<crate::receive_memory::Reservation>>,
    pub bytes: usize,
    pub peak_bytes: usize,
    pub peak_messages: usize,
    pub dropped_messages: u64,
    pub dropped_bytes: u64,
    pub dropped_messages_total: u64,
}
impl ReceiveQueue {
    pub fn entry_bytes(buf: &Vec<u8>) -> usize {
        buf.capacity() + std::mem::size_of::<(ConnectionKey, Vec<u8>)>()
    }
    pub fn push(&mut self, key: ConnectionKey, mut buf: Vec<u8>, cap_bytes: usize) {
        self.push_reserved(key, buf, cap_bytes, None);
    }
    fn push_reserved(
        &mut self,
        key: ConnectionKey,
        mut buf: Vec<u8>,
        cap_bytes: usize,
        mut reservation: Option<crate::receive_memory::Reservation>,
    ) {
        if reservation.is_none() {
            buf.shrink_to_fit();
        }
        self.bytes += Self::entry_bytes(&buf);
        if let Some(r) = &mut reservation {
            r.shrink(Self::entry_bytes(&buf) + 128);
        }
        self.reservations.push_back(reservation);
        self.messages.push_back((key, buf));
        while self.bytes > cap_bytes && self.messages.len() > 1 {
            let Some((_, m)) = self.messages.pop_front() else {
                break;
            };
            self.reservations.pop_front();
            let n = Self::entry_bytes(&m);
            self.bytes -= n;
            self.dropped_messages += 1;
            self.dropped_messages_total += 1;
            self.dropped_bytes += n as u64;
        }
        self.peak_bytes = self.peak_bytes.max(self.bytes);
        self.peak_messages = self.peak_messages.max(self.messages.len());
    }
    fn discard_peer(&mut self, peer: ConnectionKey) {
        for index in (0..self.messages.len()).rev() {
            if self.messages[index].0 == peer {
                let (_, message) = self.messages.remove(index).unwrap();
                self.reservations.remove(index);
                self.bytes -= Self::entry_bytes(&message);
            }
        }
    }
    pub fn take(&mut self) -> VecDeque<(ConnectionKey, Vec<u8>)> {
        self.bytes = 0;
        self.reservations.clear();
        std::mem::take(&mut self.messages)
    }
}
/// Bytes a PQ symbol frame takes (header and symbol); 0 for every other fragment.
fn pq_frame_len(frag: &UnreliableFragment<'_>) -> usize {
    match frag {
        UnreliableFragment::Fec {
            pq: true,
            segment,
            data,
            ..
        } => {
            data.len()
                + if segment.is_some() {
                    STP_PQ_SEGMENT_FEC_HEADER_SIZE
                } else {
                    STP_PQ_FEC_HEADER_SIZE
                }
        }
        _ => 0,
    }
}
fn write_fragment(payload: &mut [u8], frag: UnreliableFragment<'_>) -> usize {
    let (kind, size, data) = match frag {
        UnreliableFragment::Plain {
            is_fin,
            package_id,
            data,
            offset,
        } => {
            let whole = is_fin && offset == 0;
            let size = if whole {
                STP_WHOLE_HEADER_SIZE
            } else {
                STP_FRAGMENT_HEADER_SIZE
            };
            if !whole {
                store_u64(&mut payload[3..11], package_id);
                store_u32(&mut payload[11..15], offset);
            }
            (
                if whole {
                    1
                } else if is_fin {
                    3
                } else {
                    2
                },
                size,
                data,
            )
        }
        UnreliableFragment::Fec {
            pq: true,
            segment,
            package_id,
            message_len,
            block_bytes,
            block_id,
            data,
        } => {
            store_u64(&mut payload[3..11], package_id);
            store_u32(&mut payload[11..15], block_id);
            let code = crate::fec_pq::symbol_code(block_bytes as usize).expect("PQ symbol size");
            let (kind, size) = if let Some(segment) = segment {
                payload[15] = code;
                store_u64(&mut payload[16..24], segment.root);
                store_u32(&mut payload[24..28], segment.total);
                payload[28] = u8::try_from(segment.offset as usize / crate::fec_pq::UNIT_CAP).expect("PQ unit index");
                debug_assert_eq!(segment.offset as usize % crate::fec_pq::UNIT_CAP, 0);
                (6, STP_PQ_SEGMENT_FEC_HEADER_SIZE)
            } else {
                store_u32(&mut payload[15..19], message_len);
                payload[19] = code;
                (4, STP_PQ_FEC_HEADER_SIZE)
            };
            (kind, size, data)
        }
        UnreliableFragment::Fec {
            pq: false,
            segment,
            package_id,
            message_len,
            block_bytes,
            block_id,
            data,
        } => {
            store_u64(&mut payload[3..11], package_id);
            store_u32(&mut payload[11..15], block_id);
            store_u32(&mut payload[15..19], message_len);
            store_u16(&mut payload[19..21], block_bytes);
            let (kind, size) = if let Some(segment) = segment {
                store_u64(&mut payload[21..29], segment.root);
                store_u32(&mut payload[29..33], segment.total);
                store_u32(&mut payload[33..37], segment.offset);
                (6, STP_SEGMENT_FEC_HEADER_SIZE)
            } else {
                (
                    if message_len as usize > crate::fec::MAX_BLOCKS * block_bytes as usize {
                        5
                    } else {
                        4
                    },
                    STP_FEC_FRAGMENT_HEADER_SIZE,
                )
            };
            (kind, size, data)
        }
    };
    payload[0] = kind;
    store_u16(
        &mut payload[1..3],
        u16::try_from(size - 3 + data.len()).expect("ordinary UDP frame length"),
    );
    payload[size..size + data.len()].copy_from_slice(data);
    size + data.len()
}
// Confidentiality of application traffic shape: a payload holding any frame
// with application bytes (kinds 1-6, originals, whole-datagram copies, FEC
// repair) is padded with 0xff to the entire plaintext capacity of the current
// effective TU. `payload` must be that whole capacity. Trimming to the frame
// length, or to the minimum TU, reveals message lengths on the wire.
fn pad_application_payload(payload: &mut [u8], used: usize) {
    payload[used..].fill(0xff);
}
fn fill_packet_payload_with_unreliable_fragments(
    payload: &mut [u8],
    buf: &mut UnreliableSendBuffer,
) -> usize {
    buf.packet_dscp = None;
    let mut cursor = 0;
    while cursor + STP_WHOLE_HEADER_SIZE <= payload.len() {
        if cursor > 0
            && buf
                .fill_tier(payload.len(), payload.len() - cursor, buf.packet_dscp)
                .is_none()
        {
            break;
        }
        let Some(frag) = buf.next_fragment(payload.len(), payload.len() - cursor) else {
            break;
        };
        cursor += write_fragment(&mut payload[cursor..], frag);
    }
    if cursor == 0 {
        return 0;
    }
    pad_application_payload(payload, cursor);
    payload.len()
}
const RECEIVE_CONNECTION_BYTES: usize = (512 << 10) + crate::mtu_recovery::HISTORY_BYTES;
#[derive(Debug)]
pub struct ConnectionTrackingData {
    receive_reservation: crate::receive_memory::Reservation,
    receive_budget: std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    // Full fresh association, charged independently; never modifies the live transport.
    replacement: Option<Box<ConnectionTrackingData>>,
    peer_hello_digest: Option<[u8; 32]>,
    last_hello_work_ns: u64,
    pub creation_time_ns: u64,
    /// The local address the peer knows this association by (where its packets arrive); UNSPECIFIED until the
    /// first one. Never changed while the association lives.
    pub my_ip: Ipv6Addr,
    /// The interface `my_ip` packets arrived on (0 if unknown); scopes link-local addresses.
    pub my_interface: u32,
    pub my_transport_identity_keypair: IdentityKeyPair,
    pub two_byte_send_prefix: u16,
    pub other_ip: Ipv6Addr,
    pub other_port: u16,
    pub other_transport_identity: Vec<u8>,
    pub connection_state: ConnectionState,
    pub handshake_hash: [u8; 64],
    pub unreliable_send_buffer: SendQueues,
    receive_index: ReceiveIndex,
    pub unreliable_reassembly: Vec<ReassemblySlot>,
    /// PQ: partial symbols sent in pieces (bounded; `fec_pq::PIECE_STATE_BYTES` of the PQ receive cap).
    pq_pieces: Box<crate::fec_pq::PieceAssembler>,
    pub unreliable_fec: Vec<FecRecvSlot>,
}
impl ConnectionTrackingData {
    /// The local source this association sends from: its pin, or UNSPECIFIED for the kernel's choice.
    #[inline]
    fn source(&self) -> PacketDestination {
        PacketDestination {
            address: self.my_ip,
            interface: self.my_interface,
        }
    }
    pub fn address(&self) -> STPAddress {
        STPAddress {
            ip: self.other_ip,
            port: self.other_port,
            magic1: self.my_transport_identity_keypair.magic1,
            key: self.other_transport_identity.clone(),
        }
    }
    pub fn is_connected(&self) -> bool {
        self.connection_state.is_connected()
    }
}
const REPLACEMENT_LIFETIME_NS: u64 = 15_000_000_000;
const MAX_REPLACEMENTS: usize = 32;
#[derive(Default)]
struct ReplacementRate {
    start: u64,
    used: u32,
}
impl ReplacementRate {
    fn admit(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.start) >= 1_000_000_000 {
            self.start = now;
            self.used = 0;
        }
        if self.used == 64 {
            return false;
        }
        self.used += 1;
        true
    }
}
pub use crate::pq_wire::KeyFetchLimits as PqKeyFetchLimits;
/// pqIK3 configuration of a pump (docs/PQ_HANDSHAKE.md §3.5, §4).
#[derive(Debug, Clone)]
pub struct PqOptions {
    /// LRU slots of the peer key cache (§4.1).
    pub key_cache_slots: usize,
    /// Byte limit of the responder's ClientHello reassembly table (§3.4); oldest evicted.
    pub reassembly_bytes: usize,
    /// KeyFetch response rate limits (§4.2).
    pub key_fetch: PqKeyFetchLimits,
    /// Responder handshakes (read_message_1 + write_message_2, about 1 ms of CPU each)
    /// admitted per second pump-wide (§3.5 global work gate). Excess complete
    /// ClientHellos are dropped unanswered; the initiator's whole-flight resend retries.
    pub handshakes_per_second: u32,
    /// Hourly self-migration (§3.6): this long after a PQ association was established,
    /// its initiator runs a fresh pqIK3 handshake to the same peer from the same socket
    /// (confirmed parallel replacement). On success the old association is retired and a
    /// brand-new one takes over: both sides' applications see
    /// `Disconnected { reason: Replaced }` then `Connected` for the same peer key.
    /// Default 3600 s; tests use a few seconds.
    pub self_migration_interval: std::time::Duration,
    /// How long one self-migration attempt may take before it is dropped silently (the
    /// old association continues untouched and the next attempt starts one interval
    /// after this one started). Default: the PQ connect timeout, 30 s.
    pub self_migration_timeout: std::time::Duration,
}
impl Default for PqOptions {
    fn default() -> Self {
        Self {
            key_cache_slots: crate::pq_wire::DEFAULT_KEY_CACHE_SLOTS,
            reassembly_bytes: crate::pq_wire::DEFAULT_REASSEMBLY_LIMIT_BYTES,
            key_fetch: PqKeyFetchLimits::default(),
            handshakes_per_second: 256,
            self_migration_interval: std::time::Duration::from_secs(3600),
            self_migration_timeout: std::time::Duration::from_nanos(PQ_CONNECT_TIMEOUT_NS),
        }
    }
}
/// Responder state of a pqIK3 SendingServerHello entry or replacement candidate. The
/// ServerHello flight itself is paced by `pq_wire::Responder` (the stp retry timer is
/// disabled with `last_sent_time_ns = u64::MAX`); the body is kept so a complete
/// re-sent ClientHello that arrives after the pq_wire record expired is answered again
/// instead of being redone.
pub struct PqServerHelloState {
    flight: crate::pq_wire::FlightKey,
    body: Box<[u8; crate::pq_wire::SERVER_HELLO_BODY_LEN]>,
    peer: std::sync::Arc<crate::pq3::PeerPublicKeys>,
}
impl std::fmt::Debug for PqServerHelloState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PqServerHelloState {{ flight: {:?} }}", self.flight)
    }
}
/// Initiator state of a pqIK3 connection attempt before keys are installed.
pub struct PqInitiating {
    phase: PqPhase,
    /// When the send pass must service this entry next (pump deadline aggregation).
    wake_ns: u64,
}
enum PqPhase {
    /// Created by `connect_to_endpoint_with_protocols`; the next send pass consults the
    /// key cache and starts KeyFetch or the ClientHello flight.
    Start,
    FetchingKey {
        client: crate::pq_wire::KeyFetchClient,
        /// The first KeyFetchRequest datagram until it has been sent; resends come from `client`.
        request: Option<Box<crate::pq_wire::Datagram>>,
    },
    Hello {
        /// None only transiently while read_message_2 runs.
        initiator: Option<crate::pq3::Initiator>,
        flight: crate::pq_wire::InitiatorFlight,
        hs_id: crate::pq_wire::HsId,
        /// Kept to restart the flight if a reassembled ServerHello fails to decrypt.
        body: Box<[u8; crate::pq_wire::CLIENT_HELLO_BODY_LEN]>,
    },
}
impl std::fmt::Debug for PqInitiating {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let phase = match self.phase {
            PqPhase::Start => "Start",
            PqPhase::FetchingKey { .. } => "FetchingKey",
            PqPhase::Hello { .. } => "Hello",
        };
        write!(f, "PqInitiating {{ phase: {phase}, wake_ns: {} }}", self.wake_ns)
    }
}
/// Initiator side of hourly self-migration (§3.6), held by a PQ initiator's Connected
/// state: when the next attempt is due and the attempt in flight, if any. An attempt is
/// an ordinary pqIK3 ClientHello (a responder cannot tell it from a restart's) sent from
/// the association's own socket; its completion retires this association and installs
/// a brand-new one (confirmed parallel replacement, PROTOCOL.md).
pub struct PqMigration {
    /// Static keys of the peer, kept from the original handshake (no KeyFetch).
    peer: std::sync::Arc<crate::pq3::PeerPublicKeys>,
    /// Start of the next attempt (established + interval, or last start + interval).
    due_ns: u64,
    attempt: Option<PqMigrationAttempt>,
}
struct PqMigrationAttempt {
    /// None only transiently while read_message_2 runs.
    initiator: Option<crate::pq3::Initiator>,
    flight: crate::pq_wire::InitiatorFlight,
    hs_id: crate::pq_wire::HsId,
    body: Box<[u8; crate::pq_wire::CLIENT_HELLO_BODY_LEN]>,
    deadline_ns: u64,
    wake_ns: u64,
}
impl std::fmt::Debug for PqMigration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PqMigration {{ due_ns: {}, attempting: {} }}",
            self.due_ns,
            self.attempt.is_some()
        )
    }
}
impl PqMigration {
    fn new(peer: std::sync::Arc<crate::pq3::PeerPublicKeys>, due_ns: u64) -> Self {
        Self { peer, due_ns, attempt: None }
    }
    /// When the send pass must service this association's migration next.
    fn wake_ns(&self) -> u64 {
        match &self.attempt {
            Some(a) => a.wake_ns.min(a.deadline_ns),
            None => self.due_ns,
        }
    }
}
/// Outcome of a send-pass service of a migration attempt.
enum PqMigrationService {
    Idle,
    Started,
    Failed,
}
/// Start, pace or abandon the self-migration attempt of a PQ initiator association.
/// Never closes the connection: a failed attempt is dropped silently and the next one
/// starts one interval after it started. The ClientHello is an ordinary one offering
/// only the live association's application (`magic2`), so the responder's unchanged
/// restart-replacement path keeps the application.
#[allow(clippy::too_many_arguments)]
fn service_pq_migration(
    migration: &mut PqMigration,
    me: &PqIdentity,
    peer_prefix: u16,
    magic2: u64,
    now: u64,
    interval_ns: u64,
    timeout_ns: u64,
    mut send: impl FnMut(&[u8]),
) -> PqMigrationService {
    let mut outcome = PqMigrationService::Idle;
    if migration.attempt.is_none() {
        if now < migration.due_ns {
            return PqMigrationService::Idle;
        }
        migration.due_ns = now.saturating_add(interval_ns);
        let offer = build_pq_magic2_client_block_with_protocols(&[magic2]);
        let mut body = Box::new([0u8; crate::pq_wire::CLIENT_HELLO_BODY_LEN]);
        let mut rng = crate::random::rng();
        let initiator = crate::pq3::Initiator::write_message_1(
            me.0.clone(),
            migration.peer.clone(),
            &offer,
            &mut rng,
            &mut body,
        );
        let mut hs_id = [0u8; crate::pq_wire::HS_ID_LEN];
        rng.fill_bytes(&mut hs_id);
        let deadline_ns = now.saturating_add(timeout_ns);
        let flight =
            crate::pq_wire::InitiatorFlight::new(hs_id, peer_prefix, &body, now, deadline_ns);
        migration.attempt = Some(PqMigrationAttempt {
            initiator: Some(initiator),
            flight,
            hs_id,
            body,
            deadline_ns,
            wake_ns: 0,
        });
        outcome = PqMigrationService::Started;
    }
    let attempt = migration.attempt.as_mut().unwrap();
    if now >= attempt.deadline_ns {
        migration.attempt = None;
        return PqMigrationService::Failed;
    }
    if attempt.wake_ns > now {
        return outcome;
    }
    match attempt.flight.poll(now, |d| send(&d[..])) {
        crate::pq_wire::InitiatorStatus::Sending { wake } => attempt.wake_ns = wake,
        crate::pq_wire::InitiatorStatus::Complete => attempt.wake_ns = attempt.deadline_ns,
        crate::pq_wire::InitiatorStatus::TimedOut => {
            migration.attempt = None;
            return PqMigrationService::Failed;
        }
    }
    outcome
}
/// Pump-wide pqIK3 state: responder reassembly/flights, KeyFetch server, key cache and
/// the global handshake work gate.
struct PqPump {
    responder: crate::pq_wire::Responder,
    key_fetch_server: crate::pq_wire::KeyFetchServer,
    key_cache: crate::pq_wire::KeyCache,
    handshakes_per_second: u32,
    work_start: u64,
    work_used: u32,
    /// Earliest time `responder`/`key_fetch_server` must be polled; u64::MAX when idle.
    wake_ns: u64,    /// Local address each PQ request arrived at, keyed by remote (ip, port); cleared
    /// whenever both pq_wire senders are idle, and capped at PQ_REPLY_SOURCES_MAX.
    reply_sources: HashMap<(Ipv6Addr, u16), PacketDestination>,
}
const PQ_REPLY_SOURCES_MAX: usize = 65536;
impl PqPump {
    fn new(options: &PqOptions, now: u64) -> Self {
        Self {
            responder: crate::pq_wire::Responder::new(crate::pq_wire::ResponderConfig {
                max_bytes: options.reassembly_bytes,
                ..Default::default()
            }),
            key_fetch_server: crate::pq_wire::KeyFetchServer::new(options.key_fetch.clone(), now),
            key_cache: crate::pq_wire::KeyCache::new(options.key_cache_slots),
            handshakes_per_second: options.handshakes_per_second,
            work_start: now,
            work_used: 0,
            wake_ns: u64::MAX,
            reply_sources: HashMap::new(),
        }
    }
    /// Global responder work gate (§3.5): one admission per handshake attempt.
    fn admit_work(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.work_start) >= 1_000_000_000 {
            self.work_start = now;
            self.work_used = 0;
        }
        if self.work_used >= self.handshakes_per_second {
            return false;
        }
        self.work_used += 1;
        true
    }
    /// Remember where a request from (ip, port) arrived and schedule an immediate poll.
    fn note_reply(&mut self, ip: Ipv6Addr, port: u16, destination: PacketDestination) {
        if self.reply_sources.len() >= PQ_REPLY_SOURCES_MAX {
            self.reply_sources.clear();
        }
        self.reply_sources.insert((ip, port), destination);
        self.wake_ns = 0;
    }
    /// Parsed keys of a cached peer (cache hit touches the LRU entry).
    fn cached_peer(&mut self, id: &[u8; 32]) -> Option<std::sync::Arc<crate::pq3::PeerPublicKeys>> {
        let blob = self.key_cache.get(id)?;
        crate::pq3::PeerPublicKeys::from_blob_with_id(blob, id)
            .ok()
            .map(std::sync::Arc::new)
    }
}
impl ConnectionTrackingData {
    fn replacement_expired(&self, now: u64) -> bool {
        now.saturating_sub(self.creation_time_ns) > REPLACEMENT_LIFETIME_NS
    }
    fn admit_replacement_work(
        &mut self,
        digest: [u8; 32],
        count: usize,
        now: u64,
        rate: &mut ReplacementRate,
    ) -> bool {
        if self
            .replacement
            .as_ref()
            .is_some_and(|r| r.replacement_expired(now))
        {
            self.replacement = None;
        }
        if self.peer_hello_digest == Some(digest)
            || self.replacement.is_some()
            || count >= MAX_REPLACEMENTS
            || now.saturating_sub(self.last_hello_work_ns) < 250_000_000
        {
            return false;
        }
        self.last_hello_work_ns = now;
        rate.admit(now)
    }
    fn service_replacement(
        &mut self,
        now: u64,
        responses: &mut ReplacementRate,
        send: impl FnOnce(Ipv6Addr, u16, &[u8]) -> SendAttempt,
    ) {
        let Some(candidate) = &mut self.replacement else {
            return;
        };
        let ConnectionState::SendingServerHello {
            last_sent_time_ns,
            hello_packet_payload,
            ..
        } = &mut candidate.connection_state
        else {
            unreachable!();
        };
        let keep = retry_handshake(
            candidate.creation_time_ns,
            last_sent_time_ns,
            now,
            REPLACEMENT_LIFETIME_NS,
            || {
                if responses.admit(now) {
                    send(
                        candidate.other_ip,
                        candidate.other_port,
                        hello_packet_payload,
                    )
                } else {
                    // A budget-refused response is a dropped flight, not a hot retry.
                    SendAttempt {
                        attempted_at_ns: now,
                        error: None,
                    }
                }
            },
        );
        if !keep {
            self.replacement = None;
        }
    }
    fn prepare_replacement(
        &mut self,
        mut handshake: noise::HandshakeState,
        digest: [u8; 32],
        magic2: u64,
        now: u64,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
        connection_receive_limit: ReceiveLimit,
        max_message_size: usize,
        send_queue_count: usize,
        send_buffer_params: (u32, u32, u32),
    ) {
        let ConnectionState::Connected(live) = &self.connection_state else {
            return;
        };
        if live.cipher.is_none()
            || live.magic2 != magic2
            || self.replacement.is_some()
            || self.peer_hello_digest == Some(digest)
        {
            return;
        }
        let Some(receive_reservation) = budget.reserve(RECEIVE_CONNECTION_BYTES) else {
            return;
        };
        let mut hello_packet_payload = vec![0; 1024];
        store_u48(
            &mut hello_packet_payload[..6],
            0xffff_ffff_0000 | self.two_byte_send_prefix as u64,
        );
        let n = handshake
            .write_message(&magic2.to_le_bytes(), &mut hello_packet_payload[6..])
            .unwrap();
        hello_packet_payload.truncate(6 + n);
        hello_packet_payload.shrink_to_fit();
        let handshake_hash = get_handshake_hash(&handshake);
        let cipher = ConnectionCipherTriplet::new_from_old_init_only(
            handshake.into_stateless_transport_mode().unwrap(),
        );
        let connection_state = ConnectionState::SendingServerHello {
            cipher,
            magic1: live.magic1,
            magic2,
            last_sent_time_ns: 0,
            hello_packet_payload,
            pq: None,
        };
        self.replacement = Some(self.successor(
            connection_state,
            handshake_hash,
            Some(digest),
            receive_reservation,
            now,
            budget,
            connection_receive_limit,
            max_message_size,
            send_queue_count,
            send_buffer_params,
        ));
    }
    /// pqIK3 counterpart of `prepare_replacement` (same preconditions and candidate
    /// lifecycle): answer a complete ClientHello from the live peer's identity with a
    /// paced ServerHello flight. The live association keeps running until the candidate's
    /// first AEAD-valid packet. Returns false if no candidate was created.
    fn prepare_pq_replacement(
        &mut self,
        responder: crate::pq3::Responder,
        digest: [u8; 32],
        magic2: u64,
        flight: &crate::pq_wire::FlightKey,
        wire: &mut crate::pq_wire::Responder,
        now: u64,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
        connection_receive_limit: ReceiveLimit,
        max_message_size: usize,
        send_queue_count: usize,
        send_buffer_params: (u32, u32, u32),
    ) -> bool {
        let ConnectionState::Connected(live) = &self.connection_state else {
            return false;
        };
        if live.cipher.is_none()
            || live.magic2 != magic2
            || self.replacement.is_some()
            || self.peer_hello_digest == Some(digest)
        {
            return false;
        }
        let magic1 = live.magic1;
        let Some(receive_reservation) = budget.reserve(RECEIVE_CONNECTION_BYTES) else {
            return false;
        };
        let Some((cipher, handshake_hash, pq)) =
            pq_answer(responder, magic2, flight, self.two_byte_send_prefix, wire, now)
        else {
            return false;
        };
        let connection_state = ConnectionState::SendingServerHello {
            cipher,
            magic1,
            magic2,
            last_sent_time_ns: u64::MAX,
            hello_packet_payload: Vec::new(),
            pq: Some(pq),
        };
        self.replacement = Some(self.successor(
            connection_state,
            handshake_hash,
            Some(digest),
            receive_reservation,
            now,
            budget,
            connection_receive_limit,
            max_message_size,
            send_queue_count,
            send_buffer_params,
        ));
        true
    }
    /// A brand-new association to the same peer, endpoints and identity as `self`:
    /// fresh queues, receive index, reassembly, FEC and budget. Used for a responder's
    /// replacement candidate and for the initiator side of a self-migration (§3.6).
    fn successor(
        &self,
        connection_state: ConnectionState,
        handshake_hash: [u8; 64],
        peer_hello_digest: Option<[u8; 32]>,
        receive_reservation: crate::receive_memory::Reservation,
        now: u64,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
        connection_receive_limit: ReceiveLimit,
        max_message_size: usize,
        send_queue_count: usize,
        send_buffer_params: (u32, u32, u32),
    ) -> Box<Self> {
        Box::new(Self {
            replacement: None,
            peer_hello_digest,
            last_hello_work_ns: 0,
            receive_reservation,
            receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(
                budget,
                connection_receive_limit.for_magic(self.my_transport_identity_keypair.magic1),
            )
            .with_worker_limit(receive_worker_limit_for(self.my_transport_identity_keypair.magic1, max_message_size, send_queue_count)),
            creation_time_ns: now,
            my_ip: self.my_ip,
            my_interface: self.my_interface,
            my_transport_identity_keypair: self.my_transport_identity_keypair.clone(),
            two_byte_send_prefix: self.two_byte_send_prefix,
            other_ip: self.other_ip,
            other_port: self.other_port,
            other_transport_identity: self.other_transport_identity.clone(),
            connection_state,
            handshake_hash,
            unreliable_send_buffer: SendQueues::new(send_queue_count, send_buffer_params)
                .with_magic1(self.my_transport_identity_keypair.magic1),
            receive_index: ReceiveIndex::default(),
            unreliable_reassembly: ReassemblySlot::new_ring(1024),
            pq_pieces: Default::default(),
            unreliable_fec: FecRecvSlot::new_ring(1024),
        })
    }
}
/// pqIK3 responder: write_message_2 with the chosen application protocol and start the
/// paced ServerHello flight (docs/PQ_HANDSHAKE.md §3.3). Returns the transport cipher
/// (single REKEY applied, as IK), the BLAKE3 handshake hash zero-padded to 64 bytes,
/// and the state needed to confirm or re-answer; None if the flight could not start.
fn pq_answer(
    responder: crate::pq3::Responder,
    magic2: u64,
    flight: &crate::pq_wire::FlightKey,
    my_prefix: u16,
    wire: &mut crate::pq_wire::Responder,
    now: u64,
) -> Option<(ConnectionCipherTriplet, [u8; 64], Box<PqServerHelloState>)> {
    let peer = responder.peer().clone();
    let mut body = Box::new([0u8; crate::pq_wire::SERVER_HELLO_BODY_LEN]);
    let established =
        responder.write_message_2(&magic2.to_le_bytes(), &mut crate::random::rng(), &mut body);
    if !wire.start_reply(now, flight, my_prefix, &body) {
        return None;
    }
    let mut handshake_hash = [0u8; 64];
    handshake_hash[..32].copy_from_slice(&established.handshake_hash);
    Some((
        ConnectionCipherTriplet::new_from_old_init_only(established.transport),
        handshake_hash,
        Box::new(PqServerHelloState {
            flight: *flight,
            body,
            peer,
        }),
    ))
}
/// Initiator: feed a datagram to the self-migration attempt. Returns the new transport
/// keys, the zero-padded handshake hash and the responder's magic2 once the complete
/// ServerHello decrypts (the attempt is then over); a ServerHello that fails restarts
/// the same flight.
fn pq_migration_reply(
    migration: &mut PqMigration,
    datagram: &[u8],
    peer_prefix: u16,
    now: u64,
) -> Option<(ConnectionCipherTriplet, [u8; 64], u64)> {
    use crate::pq_wire::{FragmentOutcome, PqReply};
    let (_, PqReply::ServerHello(_)) = crate::pq_wire::classify_reply(datagram)? else {
        return None;
    };
    let attempt = migration.attempt.as_mut()?;
    if attempt.flight.on_datagram(datagram) != FragmentOutcome::Complete {
        return None;
    }
    let result = attempt
        .initiator
        .take()
        .expect("initiator present until completion")
        .read_message_2(attempt.flight.server_hello().unwrap());
    match result {
        Ok((established, choice)) => {
            migration.attempt = None;
            let mut hash = [0u8; 64];
            hash[..32].copy_from_slice(&established.handshake_hash);
            Some((
                ConnectionCipherTriplet::new_from_old_init_only(established.transport),
                hash,
                load_u64(&choice),
            ))
        }
        Err((back, _)) => {
            attempt.initiator = Some(back);
            attempt.flight = crate::pq_wire::InitiatorFlight::new(
                attempt.hs_id,
                peer_prefix,
                &attempt.body,
                now,
                attempt.deadline_ns,
            );
            attempt.wake_ns = 0;
            None
        }
    }
}
// Keep the original ciphertext intact and reconstruct independently for each association.
fn open_live_packet(
    state: &mut ConnectionStateConnected,
    packet: &[u8],
    out: &mut [u8],
    now: u64,
) -> Result<(u64, usize), noise::Error> {
    let wire = load_u32(&packet[2..6]);
    let ack = packet.len() == CONNECTED_HEADER_SIZE + crate::ack::ACK_PAYLOAD_LEN + 16;
    let nonce = state.receive_sequences.compact_candidate(wire, ack);
    let n = state.cipher.as_mut().ok_or(noise::Error::Decrypt)?.open(
        nonce,
        wire >> 31,
        &packet[..CONNECTED_HEADER_SIZE],
        &packet[CONNECTED_HEADER_SIZE..],
        out,
        now,
    )?;
    Ok((nonce, n))
}
#[derive(Debug, Clone)]
pub struct ConnectionCipherTriplet {
    pub old: Option<noise::StatelessTransportState>,
    pub current: noise::StatelessTransportState,
    pub new: noise::StatelessTransportState,
    outgoing_epoch: u32,
    incoming_epoch: u32,
    incoming_largest: [Option<u64>; 2],
    incoming_current_min: [Option<u64>; 2],
    incoming_older_max: [Option<u64>; 2],
    incoming_previous_floor: [Option<u64>; 2],
    outgoing_started_ns: Option<u64>,
    outgoing_confirmed: bool,
    outgoing_first_data_nonce: Option<u64>,
    previous_until_ns: u64,
}
impl ConnectionCipherTriplet {
    pub fn new_from_old_init_only(mut current: noise::StatelessTransportState) -> Self {
        current.rekey_outgoing();
        current.rekey_incoming();
        let mut new = current.clone();
        new.rekey_incoming();
        Self {
            old: None,
            current,
            new,
            outgoing_epoch: 0,
            incoming_epoch: 0,
            incoming_largest: [None; 2],
            incoming_current_min: [None; 2],
            incoming_older_max: [None; 2],
            incoming_previous_floor: [None; 2],
            outgoing_started_ns: None,
            outgoing_confirmed: true,
            outgoing_first_data_nonce: None,
            previous_until_ns: 0,
        }
    }
    fn erase_old(&mut self) {
        if let Some(mut old) = self.old.take() {
            // A manual rekey overwrites both stored ChaChaPoly key arrays.
            old.rekey_manually(Some(&[0; 32]), Some(&[0; 32]));
        }
    }
    fn expire_previous(&mut self, now: u64) {
        if now > self.previous_until_ns {
            self.erase_old();
        }
    }
    pub fn ratchet_forward_incoming(&mut self) -> bool {
        let Some(epoch) = self.incoming_epoch.checked_add(1) else {
            return false;
        };
        self.erase_old();
        std::mem::swap(&mut self.current, &mut self.new);
        self.old = Some(std::mem::replace(&mut self.new, self.current.clone()));
        self.new.rekey_incoming();
        self.incoming_epoch = epoch;
        self.incoming_previous_floor = self.incoming_older_max;
        self.incoming_older_max = self.incoming_largest;
        self.incoming_current_min = [None; 2];
        true
    }
    pub fn advance_outgoing(&mut self) -> bool {
        let Some(epoch) = self.outgoing_epoch.checked_add(1) else {
            return false;
        };
        if !self.outgoing_confirmed {
            return false;
        }
        if let Some(old) = &mut self.old {
            old.rekey_outgoing();
        }
        self.current.rekey_outgoing();
        self.new.rekey_outgoing();
        self.outgoing_epoch = epoch;
        self.outgoing_started_ns = None;
        self.outgoing_confirmed = false;
        self.outgoing_first_data_nonce = None;
        true
    }
    fn confirm_outgoing(&mut self, highest_receipt: u64) {
        if self
            .outgoing_first_data_nonce
            .is_some_and(|first| highest_receipt >= first)
        {
            self.outgoing_confirmed = true;
        }
    }
    fn prepare_outgoing(&mut self, now: u64, nonce: u64) -> Option<u32> {
        let aged = self
            .outgoing_started_ns
            .is_some_and(|t| now.saturating_sub(t) >= REKEY_AGE_NS);
        if aged && self.outgoing_confirmed && !self.advance_outgoing() {
            return None;
        }
        self.outgoing_started_ns.get_or_insert(now);
        if !crate::sequence::is_ack_space(nonce) {
            self.outgoing_first_data_nonce.get_or_insert(nonce);
        }
        Some(self.outgoing_epoch)
    }
    fn record_incoming(&mut self, space: usize, counter: u64, previous: bool) {
        let largest = &mut self.incoming_largest[space];
        *largest = Some(largest.unwrap_or(counter).max(counter));
        if previous {
            let floor = &mut self.incoming_older_max[space];
            *floor = Some(floor.unwrap_or(counter).max(counter));
        } else {
            let min = &mut self.incoming_current_min[space];
            *min = Some(min.unwrap_or(counter).min(counter));
        }
    }
    fn open(
        &mut self,
        nonce: u64,
        phase: u32,
        header: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
        now: u64,
    ) -> Result<usize, noise::Error> {
        self.expire_previous(now);
        let space = crate::sequence::is_ack_space(nonce) as usize;
        let counter = nonce & !crate::sequence::ACK_SPACE;
        if counter >= crate::sequence::ACK_SPACE - 1 {
            return Err(noise::Error::Decrypt);
        }
        if phase == self.incoming_epoch & 1 {
            if self.incoming_older_max[space].is_some_and(|floor| counter <= floor) {
                return Err(noise::Error::Decrypt);
            }
            let n = self
                .current
                .read_message_with_additional_data(nonce, header, ciphertext, out)?;
            self.record_incoming(space, counter, false);
            return Ok(n);
        }
        // Previous and next have the same parity. Try only retained previous, then prederived next, with monotone
        // per-space epoch boundaries. Stateless AEAD never changes keys/nonce state on either failed trial; next
        // authenticates the original ciphertext, not the scratch output.
        if phase <= 1
            && now <= self.previous_until_ns
            && self.incoming_previous_floor[space].is_none_or(|floor| counter > floor)
            && self.incoming_current_min[space].is_none_or(|min| counter < min)
        {
            if let Some(old) = &self.old {
                if let Ok(n) = old.read_message_with_additional_data(nonce, header, ciphertext, out)
                {
                    self.record_incoming(space, counter, true);
                    return Ok(n);
                }
            }
        }
        if phase > 1
            || self.incoming_epoch == u32::MAX
            || self.incoming_largest[space].is_some_and(|max| counter <= max)
        {
            return Err(noise::Error::Decrypt);
        }
        let n = self
            .new
            .read_message_with_additional_data(nonce, header, ciphertext, out)?;
        if !self.ratchet_forward_incoming() {
            return Err(noise::Error::Decrypt);
        }
        self.previous_until_ns = now.saturating_add(PREVIOUS_KEY_NS);
        self.record_incoming(space, counter, false);
        Ok(n)
    }
}
impl Drop for ConnectionCipherTriplet {
    fn drop(&mut self) {
        self.erase_old();
        self.current.rekey_manually(Some(&[0; 32]), Some(&[0; 32]));
        self.new.rekey_manually(Some(&[0; 32]), Some(&[0; 32]));
    }
}
/// Seal once per nonce. Every send attempt consumes it, including local drops.
/// None closes the connection before actual nonce or epoch exhaustion. A connection without
/// installed keys (only possible mid-construction) cannot send: there is no plaintext mode.
fn seal_connected_packet(
    cipher: &mut Option<ConnectionCipherTriplet>,
    prefix: u16,
    nonce: u64,
    payload: &[u8],
    out: &mut [u8],
    now: u64,
) -> Option<usize> {
    if nonce == u64::MAX || nonce == crate::sequence::ACK_SPACE - 1 {
        return None;
    }
    let c = cipher.as_mut()?;
    let epoch = c.prepare_outgoing(now, nonce)?;
    store_u16(&mut out[..2], prefix);
    store_u32(
        &mut out[2..6],
        (nonce as u32 & crate::sequence::COUNTER_MASK) | ((epoch & 1) << 31),
    );
    let (header, body) = out.split_at_mut(CONNECTED_HEADER_SIZE);
    let n = c
        .current
        .write_message_with_additional_data(nonce, header, payload, body)
        .ok()?;
    Some(CONNECTED_HEADER_SIZE + n)
}
#[derive(Debug)]
pub enum ConnectionState {
    SendingClientHello {
        magic1: u64,
        last_sent_time_ns: u64,
        hello_packet_payload: Vec<u8>,
        handshake: noise::HandshakeState,
    },
    SendingServerHello {
        cipher: ConnectionCipherTriplet,
        magic1: u64,
        magic2: u64,
        last_sent_time_ns: u64,
        hello_packet_payload: Vec<u8>,
        /// pqIK3 responder: the paced ServerHello flight. Then `hello_packet_payload`
        /// is empty and `last_sent_time_ns` is u64::MAX (no stp-level retry).
        pq: Option<Box<PqServerHelloState>>,
    },
    /// pqIK3 initiator before its keys are installed: KeyFetch, then the ClientHello flight.
    SendingClientHelloPq(Box<PqInitiating>),
    Connected(ConnectionStateConnected),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectedSendKind {
    Ack,
    Data,
    Keepalive,
    MtuProbe,
    Outage,
    Reachability,
    ReachabilityCurrent,
}
impl ConnectedSendKind {
    fn is_generic(self) -> bool {
        matches!(self, Self::Reachability | Self::ReachabilityCurrent)
    }
}
#[derive(Debug)]
pub struct ConnectionStateConnected {
    target_state: crate::target_validation::RiskState,
    /// The current delivery window saw the sender limited (`note_risk_limited`): PQ risk ratchet input.
    risk_window_limited: bool,
    /// PQ risk input: the data rate actually sent while backlogged.
    risk_send: RiskSendRate,
    /// Directional transport keys. Always Some on a live association; None only while a
    /// handshake completion installs them (and in unit tests), and then nothing is sent or accepted.
    pub cipher: Option<ConnectionCipherTriplet>,
    /// Self-migration schedule; Some only on the initiator of a PQ association.
    pub pq_migration: Option<Box<PqMigration>>,
    pub magic1: u64,
    pub magic2: u64,
    pub send_sequence_number: u64,
    pub send_ack_sequence_number: u64,
    pub receive_sequences: crate::sequence::ReceiveSequences,
    target_dup_receive: Option<Box<crate::sequence::ReceiveSequences>>,
    pub last_sent_data_packet: u64,
    pub last_ack_received_time: u64,
    /// When positive receipts last resumed after >= P4_GATE_SILENCE_NS without one.
    p4_feedback_resume_ns: u64,
    last_peer_packet_received_time: u64,
    pub last_status_print_time: u64,
    pub packet_since_last_print: u64,
    pub packet_lost_since_last_print: u64,
    pub max_in_flight_since_last_print: u64,
    pub ack_timer: u64,
    active_ack_feedback: bool,
    pub ack_receiver: crate::ack::AckReceiver,
    pub highest_peer_acked: Option<u64>,
    pub peer_ack_delay_us: u32,
    pub peer_ce_count: u64,
    loss_timer: LossTimer,
    ack_hole: AckHole,
    delivery_growth: DeliveryGrowth,
    startup: crate::startup::Startup,
    delay: DelayResponse,
    regrowth: Regrowth,
    loss_undo: LossUndo,
    ack_capacity: AckCapacity,
    pub send_time_band: [u64; 1024],
    pub send_time_band_head_index: u64,
    pub RTT_sample_sums: [u32; 16],
    pub RTT_sample_counts: [u16; 16],
    pub RTT_sample_cursor: u64,
    target_min_rtt_ns: u64,
    /// When a pacing-limited pass expects a batch of credit (0: not pacing-limited).
    pace_wake_ns: u64,
    pub RTT_mean: u16,
    pub RTT_mean_cursor: u64,
    pub ack_arrival_times: [u64; 16],
    pub ack_pace_estimate: u16,
    pub packets_waiting_ack_field: [u64; PACKETS_WAITING_ACK_WORDS],
    rand_background_bits: Option<Box<[u64]>>,
    pub packets_waiting_ack_tail: u64,
    active_send_frontier: u64,
    // Unlike active_send_frontier, excludes all protocol-only traffic.
    application_send_frontier: u64,
    pub current_tu: u64,
    recovery: crate::mtu_recovery::Recovery,
    deferred_tu: Option<u64>,
    tu_assessment_settled: bool,
    pub last_sent_tu_probe_time_ns: u64,
    pub tu_probe_sequence_number: u64,
    pub tu_probe_size: u64,
    pub tu_probe_failed_count: u64,
    tu_probe_obsolete: bool,
    pub packets_in_flight: u64,
    // Physical accepted-event time; application/RTT/local curve slides never move it.
    loss_guard_ns: u64,
    pub congestion_event_time_ns: u64,
    pub congestion_event_rate_upps: u64,
    pub cc_startup_done: bool,
    outage: OutageState,
    pub stats: ConnectionStats,
    pub loss_window_start_ns: u64,
    pub loss_count_in_window: u64,
    local_service: LocalService,
    out_share: OutShare,
    gate: GateHold,
    receive_cap: ReceiveCap,
    pub is_app_limited: bool,
    pub app_limit_time_offset: u64,
    pub ecn_congestion_received: bool,
    pub ecn_oldest_send_time: u64,
    pub ecn_oldest_seq: u64,
    pub accepted_cc_events: Vec<AcceptedCcEvent>,
    pub accepted_cc_dropped: u64,
    pub accepted_cc_missing_anchor: u64,
    pub declared_lost_field: Box<[u64; PACKETS_WAITING_ACK_WORDS]>,
    pub rx_tracker: RxSeqTracker,
    /// Per-packet send records over the whole window: what ACK and startup accounting read.
    pub(crate) sent_records: SentRecords,
}
impl ConnectionStateConnected {
    fn startup_active(&self) -> bool {
        !self.cc_startup_done
    }
    /// Delivery-evidence ceiling multiplier: 4 only while startup is active,
    /// otherwise 2 (post-startup).
    fn delivery_allowance(&self) -> u64 {
        if self.startup_active() { 4 } else { 2 }
    }
    fn startup_rate(&self, progress: Option<u64>) -> u64 {
        let s = &self.startup;
        s.rate(
            progress.unwrap_or(s.progress_ns),
            self.current_tu,
            self.congestion_event_rate_upps,
        )
    }
    fn startup_backoff_rate(&self) -> u64 {
        let s = &self.startup;
        self.startup_rate(Some(s.progress_ns.saturating_sub(s.rtt_ns)))
    }
    /// Data-active: application data unsent, or a DATA packet not yet acknowledged or declared lost
    /// (`packets_waiting_ack_tail` < `application_send_frontier`). Keep-alives, reachability and
    /// outage probes alone do not count. Conservative: an older unresolved probe below the last DATA
    /// packet keeps it true until that probe is resolved.
    pub(crate) fn data_active(&self, unsent: bool) -> bool {
        unsent || self.packets_waiting_ack_tail < self.application_send_frontier
    }
    /// Marks the current delivery window limited (application-limited, in an outage, or not data-active): its sample does not count for the PQ risk anchor ratchet.
    fn note_risk_limited(&mut self, data_active: bool) {
        if !data_active || self.is_app_limited || self.outage.since_ns.is_some() {
            self.risk_window_limited = true;
        }
    }
    fn pace_quantum_ns(&self) -> u64 {
        crate::startup::pace_quantum_ns(self.delay.base_rtt_ns())
    }
    fn data_pacing_ready(&self, allowed_flight: u64) -> bool {
        self.packets_in_flight < allowed_flight && self.startup.pacing.ready(self.current_tu)
    }
    fn startup_sample(&mut self, rtt: u64, now: u64) {
        if !self.startup_active() || self.outage.since_ns.is_some() {
            return;
        }
        let s = &mut self.startup;
        if s.rtt_ns != 0 {
            return;
        }
        let seed = crate::startup::seed(rtt);
        if seed == 0 {
            return;
        }
        let charge = network_charge(self.current_tu);
        let rate = local_rate_limit(seed / charge, s.max_pps);
        s.rtt_ns = rtt;
        s.seed_ubps = rate * charge;
        s.progress_ns = 0;
        s.ack_ns = now;
        // Invalidate a bootstrap grant immediately, including repeated services
        // at this exact clock. Debt survives the rate transition.
        s.pacing.startup_packets = 0;
        s.pacing.reset(now);
        self.congestion_event_rate_upps = rate;
        self.congestion_event_time_ns = now;
        self.reset_local_guard(now);
        self.app_limit_time_offset = 0;
        self.delivery_growth = DeliveryGrowth::new(now, rate);
    }
    /// The pool dissolved and this is its only data-active member: its controller continues from
    /// the pool's delivery rate (`e_pps`, full packets/s) if it is below that.
    fn pool_handoff(&mut self, now: u64, e_pps: u64) {
        if !self.cc_startup_done || self.outage.since_ns.is_some() {
            return;
        }
        let before = self.stats.cc_rate_upps;
        let rate = local_rate_limit(e_pps.saturating_mul(1_000_000), self.startup.max_pps);
        if before >= rate {
            return;
        }
        self.congestion_event_rate_upps = rate;
        self.congestion_event_time_ns = now;
        self.reset_local_guard(now);
        self.app_limit_time_offset = 0;
        self.delivery_growth = DeliveryGrowth::new(now, rate);
        self.stats.cc_rate_upps = rate;
    }
    fn startup_delivered(&mut self, now: u64, bytes: u64) {
        if !self.startup_active() {
            return;
        }
        let paused =
            self.is_app_limited || self.out_share.held || self.outage.since_ns.is_some();
        let now = now.max(self.startup.ack_ns);
        self.startup.delivered(
            now,
            bytes,
            self.current_tu,
            self.congestion_event_rate_upps,
            paused,
        );
    }
    fn startup_first_congestion(&mut self, now: u64, bootstrap_ubps: u64, cc: &CongestionPolicy) {
        if !self.startup_active() || self.startup.rtt_ns == 0 {
            return;
        }
        update_connection_rtt(self, now, cc);
        // One ACK can promote TU before delivering the first RTT/CE. Compare
        // network-byte rates, not a pre-promotion packet rate with a new-TU seed.
        let bootstrap = (bootstrap_ubps / network_charge(self.current_tu)).max(1);
        self.congestion_event_rate_upps = self.congestion_event_rate_upps.min(bootstrap);
        self.cc_startup_done = true;
        self.congestion_event_time_ns = now;
        self.reset_local_guard(now);
        self.app_limit_time_offset = 0;
        self.loss_count_in_window = 0;
        self.delivery_growth = DeliveryGrowth::new(now, self.congestion_event_rate_upps);
        self.ecn_congestion_received = false;
        // A CE that ends startup regrows like any CE event (Marked), with its absolute slope.
        self.regrowth.ce_event();
        push_accepted_cc_event(
            self,
            AcceptedCcEvent {
                kind: CC_EVENT_CE,
                evidence_seq: self.ecn_oldest_seq,
                evidence_sent_ns: self.ecn_oldest_send_time,
                feedback_ns: now,
            },
        );
    }
    fn startup_tu(&mut self, tu: u64, now: u64) {
        let s = &mut self.startup;
        if tu == self.current_tu {
            return;
        }
        let old = network_charge(self.current_tu);
        let charge = network_charge(tu);
        if !self.cc_startup_done && s.seed_ubps != 0 && s.rtt_ns != 0 {
            let raw = crate::startup::byte_rate(s.seed_ubps, s.rtt_ns, s.progress_ns, s.hint) / old;
            let limited = local_rate_limit(raw, s.max_pps);
            if limited < raw {
                // Discard hidden exponential progress behind a local packet cap
                // before a larger TU can release it as a network-byte jump.
                let ceiling = self
                    .delivery_growth
                    .ceiling()
                    .max(self.delivery_growth.last_rate_upps)
                    .max(1);
                let target = limited.min(ceiling) * old;
                if target < s.seed_ubps {
                    s.seed_ubps = target;
                    s.progress_ns = 0;
                } else {
                    let (mut lo, mut hi) = (0, s.progress_ns);
                    while lo < hi {
                        let mid = lo + (hi - lo).div_ceil(2);
                        if crate::startup::byte_rate(s.seed_ubps, s.rtt_ns, mid, s.hint) <= target {
                            lo = mid;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    s.progress_ns = lo;
                }
                s.ack_ns = now;
            }
        }
        // Integer conversion must not erase the one-micropps floor
        // (notably max_pps=0). Zero actual rate still means no service sample.
        self.congestion_event_rate_upps =
            rate_mul_div(self.congestion_event_rate_upps, old, charge).max(1);
        if self.stats.cc_rate_upps != 0 {
            self.stats.cc_rate_upps = rate_mul_div(self.stats.cc_rate_upps, old, charge).max(1);
        }
        self.delay.rescale(old, charge);
        self.ack_capacity.rescale(old, charge);
        crate::target_validation::risk_rescale(&self.target_state, old, charge);
        let d = &mut self.delivery_growth;
        d.last_rate_upps = rate_mul_div(d.last_rate_upps, old, charge).max(1);
        d.fresh =
            DeliveryEvidence::new(now, rate_mul_div(d.fresh.ceiling_upps, old, charge).max(1));
        d.shadow =
            DeliveryEvidence::new(now, rate_mul_div(d.shadow.ceiling_upps, old, charge).max(1));
        d.receipt_not_before_ns = now;
        d.epoch_ns = now;
    }
}
pub fn new_connection_state_connected(
    cipher: Option<ConnectionCipherTriplet>,
    magic1: u64,
    magic2: u64,
    timestamp_ns: u64,
) -> ConnectionState {
    ConnectionState::Connected(ConnectionStateConnected {
        risk_window_limited: true,
        risk_send: RiskSendRate::default(),
        target_state: Default::default(),
        cipher,
        pq_migration: None,
        magic1,
        magic2,
        send_sequence_number: 0,
        send_ack_sequence_number: crate::sequence::ACK_SPACE,
        receive_sequences: Default::default(),
        target_dup_receive: None,
        last_sent_data_packet: 0,
        last_ack_received_time: timestamp_ns,
        p4_feedback_resume_ns: 0,
        last_peer_packet_received_time: timestamp_ns,
        last_status_print_time: timestamp_ns,
        packet_since_last_print: 0,
        packet_lost_since_last_print: 0,
        max_in_flight_since_last_print: 0,
        ack_timer: u64::MAX,
        active_ack_feedback: false,
        ack_receiver: Default::default(),
        highest_peer_acked: None,
        peer_ack_delay_us: 0,
        peer_ce_count: 0,
        loss_timer: LossTimer::default(),
        ack_hole: AckHole::default(),
        delivery_growth: DeliveryGrowth::new(timestamp_ns, RATE_FLOOR_UPPS),
        startup: crate::startup::Startup::new(
            timestamp_ns,
            DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND,
            None,
        ),
        delay: DelayResponse::default(),
        regrowth: Regrowth::default(),
        loss_undo: LossUndo::default(),
        ack_capacity: AckCapacity::default(),
        send_time_band: [0; 1024],
        send_time_band_head_index: 0,
        RTT_sample_sums: [0; 16],
        RTT_sample_counts: [0; 16],
        RTT_sample_cursor: 0,
        target_min_rtt_ns: u64::MAX,
        pace_wake_ns: 0,
        RTT_mean: u16::MAX,
        RTT_mean_cursor: 0,
        ack_arrival_times: [0; 16],
        ack_pace_estimate: 0,
        packets_waiting_ack_field: [0; PACKETS_WAITING_ACK_WORDS],
        rand_background_bits: None,
        packets_waiting_ack_tail: 0,
        active_send_frontier: 0,
        application_send_frontier: 0,
        current_tu: crate::mtu_recovery::MIN_TU,
        recovery: crate::mtu_recovery::Recovery::new_connection(
            timestamp_ns,
            ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64,
        ),
        deferred_tu: None,
        tu_assessment_settled: false,
        last_sent_tu_probe_time_ns: 0,
        tu_probe_sequence_number: u64::MAX,
        tu_probe_size: 0,
        tu_probe_failed_count: 0,
        tu_probe_obsolete: false,
        packets_in_flight: 0,
        loss_guard_ns: timestamp_ns,
        congestion_event_time_ns: 0,
        congestion_event_rate_upps: RATE_FLOOR_UPPS,
        cc_startup_done: false,
        outage: OutageState::default(),
        stats: ConnectionStats::default(),
        loss_window_start_ns: 0,
        loss_count_in_window: 0,
        local_service: LocalService::default(),
        out_share: OutShare::default(),
        gate: GateHold::default(),
        receive_cap: ReceiveCap::default(),
        is_app_limited: false,
        app_limit_time_offset: 0,
        ecn_congestion_received: false,
        ecn_oldest_send_time: 0,
        ecn_oldest_seq: 0,
        accepted_cc_events: Vec::new(),
        accepted_cc_dropped: 0,
        accepted_cc_missing_anchor: 0,
        declared_lost_field: Box::new([0; PACKETS_WAITING_ACK_WORDS]),
        rx_tracker: RxSeqTracker::default(),
        sent_records: SentRecords::default(),
    })
}
impl ConnectionState {
    pub fn is_connected(&self) -> bool {
        if let ConnectionState::Connected(_) = self {
            true
        } else {
            false
        }
    }
}
/// Bootstrap rate before the first usable RTT seeds startup (100 packets/s).
/// Despite the historical name it is not a floor: rates may go below it.
pub const RATE_FLOOR_UPPS: u64 = 100 * 1_000_000;
#[derive(Debug, Clone, Copy, Default)]
pub struct SlipstreamInfo {
    pub heads_evaluated: u64,
    pub heads_eligible: u64,
    pub ineligible_short: u64,
    pub ineligible_long: u64,
    pub ineligible_other: u64,
    pub follower_starts_tiny_whole_or_packed: u64,
    pub follower_starts_ordinary_fec: u64,
    pub follower_starts_segmented_giant: u64,
    pub head_packets_alternated: u64,
    pub follower_packets: u64,
    pub head_promotions: u64,
    pub max_concurrent_started_messages: u64,
    pub recursive_windows: u64,
    pub rtt_ns_min: u64,
    pub rtt_ns_max: u64,
    pub fair_share_pps_min: f64,
    pub fair_share_pps_max: f64,
}
impl SlipstreamInfo {
    fn merge(&mut self, other: Self) {
        macro_rules! add { ($($f:ident),*) => { $(self.$f += other.$f;)* }; }
        add!(
            heads_evaluated,
            heads_eligible,
            ineligible_short,
            ineligible_long,
            ineligible_other,
            follower_starts_tiny_whole_or_packed,
            follower_starts_ordinary_fec,
            follower_starts_segmented_giant,
            head_packets_alternated,
            follower_packets,
            head_promotions,
            recursive_windows
        );
        self.max_concurrent_started_messages = self
            .max_concurrent_started_messages
            .max(other.max_concurrent_started_messages);
        if other.heads_evaluated > 0 {
            if self.heads_evaluated == other.heads_evaluated {
                self.rtt_ns_min = other.rtt_ns_min;
                self.fair_share_pps_min = other.fair_share_pps_min;
            } else {
                self.rtt_ns_min = self.rtt_ns_min.min(other.rtt_ns_min);
                self.fair_share_pps_min = self.fair_share_pps_min.min(other.fair_share_pps_min);
            }
            self.rtt_ns_max = self.rtt_ns_max.max(other.rtt_ns_max);
            self.fair_share_pps_max = self.fair_share_pps_max.max(other.fair_share_pps_max);
        }
    }
}
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionStats {
    /// Maintenance bytes explicitly exempted after the byte-debt cap.
    pub network_maintenance_exempt_bytes: u64,
    pub slipstream: SlipstreamInfo,
    /// Startup retention diagnostics (PROTOCOL.md, "Startup retention").
    pub startup_retain: StartupRetainInfo,
    pub category_bonus_messages: u64,
    pub category_bonus_repairs: u64,
    pub event_repair: EventRepairInfo,
    pub budget_base: BudgetBaseInfo,
    pub risk_trace: RiskTraceInfo,
    pub rand_bg_packets: u64,
    pub rand_bg_lost: u64,
    pub rand_p_ppm: u64,
    pub rand_p_base_ppm: u64,
    pub dup_datagrams: u64,
    pub dup_bytes: u64,
    pub dup_messages: u64,
    pub dup_fallbacks: u64,
    /// PQ piece trains started (symbols sent as pieces below TU 627) and abandoned unfinished.
    pub pq_piece_trains: u64,
    pub pq_piece_trains_abandoned: u64,
    pub rtt_us: u64,
    pub cc_rate_upps: u64,
    /// Recent minimum RTT the delay bound is taken from (zero before the first sample).
    pub cc_min_rtt_ns: u64,
    /// Current regime at the protocol snapshot boundary: COMPETE (Cubic window) instead of SOLO (delay bound).
    pub cc_compete: bool,
    pub cc_drain_probes: u64,
    pub cc_regime_switches: u64,
    /// Loss events undone because every packet judged lost was acknowledged after all.
    pub cc_loss_events_undone: u64,
    /// First usable RTT and delivered-work clock of startup (zero before the first seed).
    pub startup_rtt_ns: u64,
    pub startup_active_time_ns: u64,
    pub cc_app_limited_entries: u64,
    /// Current application-empty flag at the protocol snapshot boundary.
    pub cc_app_limited: bool,
    /// Data is waiting and the pump-wide outgoing cap (`RateLimits::out_total`)
    /// sets this connection's rate; its curve and startup clocks are paused.
    pub cc_out_total_limited: bool,
    /// Cumulative curve time excluded while the pump-wide outgoing cap held this
    /// connection. Zero without `RateLimits::out_total`.
    pub cc_out_total_paused_ns: u64,
    /// Last owner-assessed eligible-service limitation, not inferred at snapshot time.
    pub cc_local_service_limited: bool,
    /// Last assessed reason bits: WORK=1, LATE_CALL=4 (or zero; bit 2 is retired).
    pub cc_local_service_reason: u64,
    /// Cumulative OR of observed local-service reasons.
    pub cc_local_service_reasons: u64,
    pub cc_local_service_episodes: u64,
    /// Eligible pacing time forfeited to local service, in wall nanoseconds.
    /// Cumulative through the last owner assessment, not the whole wall gap.
    /// Overlap with app-empty counts once here; this is not total app+local time.
    pub cc_local_service_paused_ns: u64,
    pub cc_local_service_late_entries: u64,
    pub cc_local_service_work_entries: u64,
    /// Monotonic nanoseconds of the last owner assessment; snapshot reads do not advance it.
    pub cc_local_service_observed_ns: u64,
    pub udp_payload_tu: u64,
    pub pacing_batches: u64,
    pub pacing_packets: u64,
    pub pacing_max_burst: u64,
    pub pacing_burst_hist: [u64; 7],
    pub pacing_error_samples: u64,
    pub pacing_error_abs_sum_ns: u64,
    pub pacing_error_max_ns: u64,
    pub pacing_history_records: u64,
    pub network_cpu_user_us: u64,
    pub network_cpu_sys_us: u64,
    pub pacing_commanded_packets: u64,
    /// Connected packet attempts, including local drops; not delivery receipts.
    pub packets_sent: u64,
    pub bytes_sent: u64,
    /// ACK attempts, including local drops.
    pub ack_packets_sent: u64,
    pub ack_bytes_sent: u64,
    /// All connected datagrams refused locally (data, ACK and probe attempts).
    pub local_send_drops: u64,
    pub local_send_drop_bytes: u64,
    pub last_local_send_error: Option<i32>,
    pub ack_app_overload_ce_sent: u64,
    pub ack_packets_received: u64,
    pub ack_delay_us_max: u32,
    pub rtt_samples: u64,
    pub packets_lost: u64,
    pub fec_loss_estimate: f64,
    pub fec_last_loss_sample: f64,
    pub spurious_losses: u64,
    pub tu_probes_lost: u64,
    pub seq_numbers_used: u64,
    pub rx_packets: u64,
    pub rx_seq_span: u64,
    pub rx_lost: u64,
    pub rx_reordered: u64,
    pub rx_late_beyond_window: u64,
    pub rx_duplicates: u64,
    pub rx_burst_hist: [u64; 7],
    pub rx_bursts: u64,
    pub rx_messages_completed: u64,
    pub rx_app_overload_ce_marks: u64,
    /// Data packets over a local receive cap (`RateLimits::in_*`), counted as CE.
    pub rx_rate_cap_ce_marks: u64,
    pub rx_partial_evicted: u64,
    pub rx_partial_evicted_bytes: u64,
    pub rx_insert_failures: u64,
    pub rx_stale_fragments: u64,
    pub rx_stale_identity_frames: u64,
    pub fec_decode_last_tail_ns: u64,
    pub fec_decode_max_tail_ns: u64,
    pub fec_ingress_dropped_blocks: u64,
    pub fec_decode_admission_refusals: u64,
    pub fec_decode_timeouts: u64,
    pub fec_decode_preemptions: u64,
    pub fec_worker_limit_events: u64,
    pub fec_decode_peak_workers: u64,
    pub rx_plain_admission_refusals: u64,
    /// Packets (data and probes) first acknowledged by the peer.
    pub packets_acked: u64,
}
pub const RX_BURST_CLASS_MAX: [u64; 6] = [1, 2, 4, 8, 16, 64];
pub const RX_BURST_CLASS_NAMES: [&str; 7] = ["1", "2", "3-4", "5-8", "9-16", "17-64", "65+"];
pub const RX_REORDER_WINDOW: u64 = 1024;
#[derive(Debug, Clone)]
pub struct RxSeqTracker {
    base: u64,
    highest_plus1: u64,
    bits: [u64; (RX_REORDER_WINDOW / 64) as usize],
    run: u64,
}
impl Default for RxSeqTracker {
    fn default() -> Self {
        RxSeqTracker {
            base: 0,
            highest_plus1: 0,
            bits: [0; (RX_REORDER_WINDOW / 64) as usize],
            run: 0,
        }
    }
}
impl RxSeqTracker {
    fn close_run(&mut self, stats: &mut ConnectionStats) {
        if self.run > 0 {
            let class = RX_BURST_CLASS_MAX
                .iter()
                .position(|&m| self.run <= m)
                .unwrap_or(6);
            stats.rx_burst_hist[class] += 1;
            stats.rx_bursts += 1;
            self.run = 0;
        }
    }
    fn finalize_to(&mut self, new_base: u64, stats: &mut ConnectionStats) {
        let bitmap_end = new_base.min(self.base + RX_REORDER_WINDOW);
        while self.base < bitmap_end {
            let i = (self.base % RX_REORDER_WINDOW) as usize;
            let got = self.bits[i / 64] & (1u64 << (i % 64)) != 0;
            self.bits[i / 64] &= !(1u64 << (i % 64));
            if got {
                self.close_run(stats);
            } else {
                self.run += 1;
            }
            self.base += 1;
        }
        if new_base > self.base {
            self.run += new_base - self.base;
            self.base = new_base;
        }
    }
    pub fn provisional_bursts(&self, stats: &mut ConnectionStats) {
        let mut t = self.clone();
        t.finalize_to(t.highest_plus1, stats);
        t.close_run(stats);
    }
    pub fn on_packet(&mut self, seq: u64, stats: &mut ConnectionStats) {
        if seq < self.base {
            stats.rx_packets += 1;
            stats.rx_reordered += 1;
            stats.rx_late_beyond_window += 1;
        } else {
            if seq >= self.base + RX_REORDER_WINDOW {
                self.finalize_to(seq + 1 - RX_REORDER_WINDOW, stats);
            }
            let i = (seq % RX_REORDER_WINDOW) as usize;
            if self.bits[i / 64] & (1u64 << (i % 64)) != 0 {
                stats.rx_duplicates += 1;
                return;
            }
            self.bits[i / 64] |= 1u64 << (i % 64);
            stats.rx_packets += 1;
            if seq < self.highest_plus1 {
                stats.rx_reordered += 1;
            }
        }
        self.highest_plus1 = self.highest_plus1.max(seq + 1);
        stats.rx_seq_span = self.highest_plus1;
        stats.rx_lost = self.highest_plus1.saturating_sub(stats.rx_packets);
    }
}
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkThreadStats {
    pub kernel_rx_drops: Option<u64>,
    pub loop_iterations: u64,
    /// Times the pump thread blocked (timed sleep or socket/notify wait) between passes.
    pub waits: u64,
    pub max_loop_gap_ns: u64,
    pub loop_gaps_over_1ms: u64,
    pub loop_gaps_over_10ms: u64,
    pub loop_gaps_over_100ms: u64,
    pub recv_queue_dropped_messages: u64,
    /// Longest pass of the deferred FEC decode service (one bounded slice over every due
    /// connection, `FEC_DECODE_SLICE_NS` plus the overshoot of its last step).
    pub fec_decode_max_slice_ns: u64,
}
pub fn send_history_time_ns(t: u64) -> u64 {
    (t / 0x400000) * 0x400000
}
pub fn get_send_time_for_sequence_number(
    sequence_number: u64,
    send_time_band: &[u64; 1024],
    send_time_band_head_index: u64,
) -> u64 {
    if sequence_number >= send_time_band[(send_time_band_head_index % 1024) as usize] {
        return u64::MAX;
    }
    let mut cursor = send_time_band_head_index;
    while cursor > send_time_band_head_index.saturating_sub(1023) {
        if send_time_band[((cursor - 1) % 1024) as usize] <= sequence_number
            && sequence_number < send_time_band[(cursor % 1024) as usize]
        {
            return cursor * 0x400000;
        }
        cursor -= 1;
    }
    0
}
#[derive(Debug, PartialEq, Eq)]
enum PositiveReceipt {
    PendingData,
    PendingProbe,
    LateData,
    PreOutage,
}
impl PositiveReceipt {
    fn is_data(&self) -> bool {
        matches!(self, Self::PendingData | Self::LateData)
    }
    fn is_pending(&self) -> bool {
        matches!(self, Self::PendingData | Self::PendingProbe)
    }
}
impl ConnectionStateConnected {
    fn peer_expired(&self, now: u64, authenticated_peer_liveness: bool) -> bool {
        let last_activity = if authenticated_peer_liveness {
            self.last_ack_received_time
                .max(self.last_peer_packet_received_time)
        } else {
            self.last_ack_received_time
        };
        OutageState::expired(now, last_activity)
    }
    fn send_exhausted(&self, buf: &SendQueues) -> bool {
        self.send_sequence_number >= crate::sequence::ACK_SPACE - 1
            || self.send_ack_sequence_number == u64::MAX
            || buf
                .queues
                .first()
                .and_then(|q| q.package_allocator.as_ref())
                .is_some_and(|ids| ids.load(std::sync::atomic::Ordering::Relaxed) == u64::MAX)
    }
    fn reserve_ack_nonce(&mut self) -> Option<u64> {
        let nonce = self.send_ack_sequence_number;
        if nonce == u64::MAX {
            return None;
        }
        self.send_ack_sequence_number = nonce.checked_add(1)?;
        Some(nonce)
    }
    fn promote_tu(&mut self, tu: u64, now: u64) {
        self.apply_effective_tu(tu, now);
    }
    fn apply_effective_tu(&mut self, tu: u64, now: u64) {
        if tu < self.current_tu {
            self.tu_probe_failed_count = 0;
            self.tu_probe_obsolete = true;
        }
        self.startup_tu(tu, now);
        self.recovery.effective_tu(self.current_tu, tu, now);
        self.current_tu = tu;
    }
    fn upward_probe_deadline(&self, now: u64) -> u64 {
        self.recovery
            .upward_plan(
                self.current_tu,
                self.last_sent_tu_probe_time_ns,
                self.tu_probe_failed_count,
                now,
            )
            .map_or(u64::MAX, |(_, due)| due)
    }
    fn refresh_tu_startup(&mut self, now: u64) {
        self.recovery.refresh_startup(
            self.current_tu,
            self.last_sent_tu_probe_time_ns,
            self.tu_probe_failed_count,
            now,
        );
    }
    /// When the next upward TU probe is due, if one is planned (read-only).
    fn upward_probe_due(&self, now: u64) -> Option<u64> {
        self.recovery
            .upward_plan(
                self.current_tu,
                self.last_sent_tu_probe_time_ns,
                self.tu_probe_failed_count,
                now,
            )
            .map(|(_, due)| due)
    }
    fn prepare_upward_probe(&mut self, now: u64) -> bool {
        self.refresh_tu_startup(now);
        let Some((size, due)) = self.recovery.upward_plan(
            self.current_tu,
            self.last_sent_tu_probe_time_ns,
            self.tu_probe_failed_count,
            now,
        ) else {
            return false;
        };
        if now < due {
            return false;
        }
        self.recovery.upward_issued(size);
        self.tu_probe_size = size;
        self.tu_probe_obsolete = false;
        true
    }
    fn finish_upward_probe(&mut self, success: bool, sent: u64, now: u64) {
        self.tu_probe_sequence_number = u64::MAX;
        if self.tu_probe_obsolete || self.tu_probe_size <= self.current_tu {
            self.recovery.upward_finished(self.tu_probe_size, false);
            return;
        }
        if success {
            if self.outage.since_ns.is_some()
                || !self.recovery.can_promote(self.tu_probe_size, sent, now)
            {
                self.recovery.upward_finished(self.tu_probe_size, false);
                return;
            }
            self.promote_tu(self.tu_probe_size, now);
            self.tu_probe_failed_count = 0;
            self.recovery.upward_finished(self.tu_probe_size, true);
        } else if !self.recovery.upward_lost(self.tu_probe_size) {
            self.recovery
                .upward_failed(self.current_tu, self.tu_probe_size, now);
            self.tu_probe_failed_count = self.tu_probe_failed_count.saturating_add(1);
        }
        self.refresh_tu_startup(now);
    }
    fn downshift_for_recovery(&mut self, copy_pending: bool, now: u64) {
        if copy_pending {
            self.tu_probe_obsolete = true;
            self.deferred_tu = Some(crate::mtu_recovery::MIN_TU);
        } else {
            self.promote_tu(crate::mtu_recovery::MIN_TU, now);
        }
    }
    fn ack_sample_size_matches(&self, ack: &crate::ack::BitmapAck) -> bool {
        let expected = self.recovery.sent_bytes(ack.sample_seq).or_else(|| {
            (ack.sample_seq == self.tu_probe_sequence_number
                && ack.sample_seq < self.send_sequence_number)
                .then_some(self.tu_probe_size as u16)
        });
        expected.is_none_or(|bytes| bytes == ack.sample_udp_payload_bytes)
    }
    fn decode_peer_ack(&self, payload: &[u8]) -> Option<crate::ack::BitmapAck> {
        let ack = crate::ack::BitmapAck::decode(payload)?;
        (ack.highest < self.send_sequence_number && self.ack_sample_size_matches(&ack))
            .then_some(ack)
    }
    fn on_positive_receipt(&mut self, sequence: u64, now: u64) -> bool {
        if now.saturating_sub(self.last_ack_received_time) >= P4_GATE_SILENCE_NS {
            self.p4_feedback_resume_ns = now;
        }
        self.last_ack_received_time = now;
        self.outage.pending_since_ns = None;
        self.recovery.acknowledged(sequence, now, self.current_tu)
    }
    /// The send record a unique positive receipt consumes: (exact send time, delivered
    /// ordinary DATA bytes, 0 for maintenance) and the UDP bytes sent. Covers the whole
    /// window, as PROTOCOL.md counts every unique positive DATA receipt.
    fn take_receipt_record(&mut self, index: u64) -> (Option<(u64, u64)>, Option<u16>) {
        let r = self.sent_records.take(index);
        (
            r.map(|r| (r.time, if r.ordinary { r.bytes as u64 } else { 0 })),
            r.map(|r| r.bytes),
        )
    }
    fn take_positive_receipt(&mut self, index: u64) -> Option<PositiveReceipt> {
        let bit = index % PACKETS_WAITING_ACK_CAPACITY;
        let mask = 1u64 << (bit % 64);
        if index >= self.packets_waiting_ack_tail && index < self.send_sequence_number {
            let word = &mut self.packets_waiting_ack_field[(bit / 64) as usize];
            if *word & mask == 0 {
                return None;
            }
            *word &= !mask;
            Some(if index == self.tu_probe_sequence_number {
                PositiveReceipt::PendingProbe
            } else {
                PositiveReceipt::PendingData
            })
        } else if index < self.packets_waiting_ack_tail
            && self.packets_waiting_ack_tail - index <= PACKETS_WAITING_ACK_CAPACITY
        {
            let word = &mut self.declared_lost_field[(bit / 64) as usize];
            if *word & mask == 0 {
                return None;
            }
            *word &= !mask;
            Some(if index < self.outage.ignore_loss_before_seq {
                PositiveReceipt::PreOutage
            } else {
                PositiveReceipt::LateData
            })
        } else {
            None
        }
    }
    /// P4 forget cap: max(250 ms, loss timeout + 2 * SRTT + 10 ms), with the loss timeout
    /// 2 * rtt_mean + 10 ms.
    fn p4_forget_hold_ns(&self) -> u64 {
        let rtt_ns = self.RTT_mean as u64 * 100_000;
        let loss_timeout_ns = (rtt_ns as f64 * crate::ship::CC.loss_timeout_rtts) as u64
            + crate::ship::ACK.max_delay_us as u64 * 1000;
        p4_forget_hold_ns(loss_timeout_ns, self.loss_timer.srtt_ns)
    }
    fn send_time(&self, sequence: u64) -> u64 {
        get_send_time_for_sequence_number(
            sequence,
            &self.send_time_band,
            self.send_time_band_head_index,
        )
    }
    fn observe_application_frame(&mut self, frame: &WireFrame<'_>) {
        if !matches!(frame, WireFrame::Unknown) {
            self.recovery.application_activity();
        }
    }
    fn admit_application_frame(&mut self, frame: &WireFrame<'_>, index: &ReceiveIndex) -> bool {
        // A fresh packet nonce carrying a stale repair identity is still app
        // traffic; reset before deciding whether its content can be retained.
        self.observe_application_frame(frame);
        !index.frame_is_stale(frame)
    }
    fn observe_feedback_payload(&mut self, payload: &[u8]) {
        self.active_ack_feedback |= payload.first() != Some(&0xff);
    }
    fn update_feedback_deadline(&mut self, now: u64) {
        self.ack_timer = self.ack_receiver.feedback_deadline(now);
        if self.ack_timer == u64::MAX {
            self.active_ack_feedback = false;
        }
    }
    fn account_send(&mut self, actual_ns: u64) {
        self.outage.pending_since_ns.get_or_insert(actual_ns);
        if self.send_sequence_number >= crate::sequence::ACK_SPACE - 1 {
            return;
        }
        increment_sequence_number_and_account(
            actual_ns,
            &mut self.send_sequence_number,
            &mut self.send_time_band,
            &mut self.send_time_band_head_index,
            &mut self.packets_waiting_ack_field,
        );
        self.active_send_frontier = self.send_sequence_number;
    }
}
// ring of in-flight sequence numbers; head-tail span must stay under capacity or bits alias
pub const PACKETS_WAITING_ACK_WORDS: usize = 4096;
pub const PACKETS_WAITING_ACK_CAPACITY: u64 = PACKETS_WAITING_ACK_WORDS as u64 * 64;
#[derive(Debug)]
struct PacketTags {
    pages: Box<[Option<Box<TagPage>>]>,
}
#[derive(Debug)]
struct TagPage {
    tags: [u128; 256],
    live: usize,
}
impl Default for PacketTags {
    fn default() -> Self {
        Self {
            pages: (0..PACKETS_WAITING_ACK_CAPACITY as usize / 256)
                .map(|_| None)
                .collect(),
        }
    }
}
impl PacketTags {
    fn get(&self, index: usize) -> u128 {
        self.pages[index / 256]
            .as_ref()
            .map_or(0, |p| p.tags[index % 256])
    }
    fn set(&mut self, index: usize, tag: u128) {
        let page = &mut self.pages[index / 256];
        if tag == 0 && page.is_none() {
            return;
        }
        let p = page.get_or_insert_with(|| {
            Box::new(TagPage {
                tags: [0; 256],
                live: 0,
            })
        });
        let old = std::mem::replace(&mut p.tags[index % 256], tag);
        p.live = p.live + usize::from(tag != 0) - usize::from(old != 0);
        if p.live == 0 {
            *page = None;
        }
    }
    fn take(&mut self, index: usize) -> u128 {
        let tag = self.get(index);
        if tag != 0 {
            self.set(index, 0);
        }
        tag
    }
}
/// What the sender put on the wire at one sequence: exact send time, UDP payload bytes, and
/// whether it was ordinary DATA. Spans the whole PACKETS_WAITING_ACK_CAPACITY window (the
/// pending window plus the late-receipt window behind it) so ACK accounting, startup delivered
/// work included, never loses a packet to a smaller history. Paged lazily; a page is freed when
/// its last live record is acknowledged or finalized as not lost.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SentRecord {
    sequence: u64,
    pub(crate) time: u64,
    pub(crate) bytes: u16,
    pub(crate) ordinary: bool,
    live: bool,
}
const SENT_PAGE: usize = 256;
#[derive(Debug)]
struct SentPage {
    slots: [SentRecord; SENT_PAGE],
    live: usize,
}
#[derive(Debug)]
pub(crate) struct SentRecords {
    pages: Box<[Option<Box<SentPage>>]>,
}
impl Default for SentRecords {
    fn default() -> Self {
        Self {
            pages: (0..PACKETS_WAITING_ACK_CAPACITY as usize / SENT_PAGE)
                .map(|_| None)
                .collect(),
        }
    }
}
impl SentRecords {
    fn slot(sequence: u64) -> (usize, usize) {
        let i = (sequence % PACKETS_WAITING_ACK_CAPACITY) as usize;
        (i / SENT_PAGE, i % SENT_PAGE)
    }
    pub(crate) fn record(&mut self, sequence: u64, time: u64, bytes: u64, ordinary: bool) {
        debug_assert!(bytes <= u16::MAX as u64);
        let (p, s) = Self::slot(sequence);
        let page = self.pages[p].get_or_insert_with(|| {
            Box::new(SentPage {
                slots: [SentRecord::default(); SENT_PAGE],
                live: 0,
            })
        });
        let slot = &mut page.slots[s];
        if !slot.live {
            page.live += 1;
        }
        *slot = SentRecord {
            sequence,
            time,
            bytes: bytes as u16,
            ordinary,
            live: true,
        };
    }
    pub(crate) fn get(&self, sequence: u64) -> Option<SentRecord> {
        let (p, s) = Self::slot(sequence);
        let r = self.pages[p].as_ref()?.slots[s];
        (r.live && r.sequence == sequence).then_some(r)
    }
    /// Removes and returns the record: a positive receipt, or finalization without loss.
    pub(crate) fn take(&mut self, sequence: u64) -> Option<SentRecord> {
        let (p, s) = Self::slot(sequence);
        let page = self.pages[p].as_mut()?;
        let slot = &mut page.slots[s];
        if !slot.live || slot.sequence != sequence {
            return None;
        }
        let r = *slot;
        slot.live = false;
        page.live -= 1;
        if page.live == 0 {
            self.pages[p] = None;
        }
        Some(r)
    }
    /// Tail finalization: a lost packet keeps its record for a late receipt (until the slot is
    /// reused one capacity later); anything else is done with it.
    pub(crate) fn finalized(&mut self, sequence: u64, lost: bool) {
        if !lost {
            self.take(sequence);
        }
    }
    #[cfg(test)]
    pub(crate) fn pages_in_use(&self) -> usize {
        self.pages.iter().filter(|p| p.is_some()).count()
    }
}
pub fn increment_sequence_number_and_account(
    send_time_ns: u64,
    send_sequence_number: &mut u64,
    send_time_band: &mut [u64; 1024],
    send_time_band_head_index: &mut u64,
    packets_waiting_ack_field: &mut [u64; PACKETS_WAITING_ACK_WORDS],
) {
    {
        let bit_index = *send_sequence_number % PACKETS_WAITING_ACK_CAPACITY;
        packets_waiting_ack_field[(bit_index / 64) as usize] |= 1u64 << (bit_index % 64);
    }
    let new_head_index = send_time_ns / 0x400000;
    if new_head_index >= *send_time_band_head_index + 1023 {
        let current = *send_sequence_number;
        for i in 0..1024 {
            send_time_band[i] = current;
        }
        send_time_band[(new_head_index % 1024) as usize] = current + 1;
        *send_time_band_head_index = new_head_index;
        *send_sequence_number = current + 1;
        return;
    }
    if new_head_index > *send_time_band_head_index {
        let current = *send_sequence_number;
        for i in *send_time_band_head_index + 1..new_head_index {
            send_time_band[(i % 1024) as usize] = current;
        }
        send_time_band[(new_head_index % 1024) as usize] = current + 1;
        *send_time_band_head_index = new_head_index;
        *send_sequence_number = current + 1;
        return;
    }
    *send_sequence_number += 1;
    send_time_band[(new_head_index % 1024) as usize] = *send_sequence_number;
}
pub fn get_connected<'a>(
    m: &'a HashMap<ConnectionKey, ConnectionTrackingData>,
    k: &ConnectionKey,
) -> Option<&'a ConnectionTrackingData> {
    let connection = m.get(k)?;
    if !connection.is_connected() {
        return None;
    }
    Some(connection)
}
pub fn get_connected_mut<'a>(
    m: &'a mut HashMap<ConnectionKey, ConnectionTrackingData>,
    k: &ConnectionKey,
) -> Option<&'a mut ConnectionTrackingData> {
    let connection = m.get_mut(k)?;
    if !connection.is_connected() {
        return None;
    }
    Some(connection)
}
pub fn connection_state_string(state: &ConnectionState) -> &'static str {
    match state {
        ConnectionState::SendingClientHello { .. } => "SendingClientHello",
        ConnectionState::SendingServerHello { .. } => "SendingServerHello",
        ConnectionState::SendingClientHelloPq(_) => "SendingClientHelloPq",
        ConnectionState::Connected(_) => "Connected",
    }
}
pub fn connect_to_endpoint(
    connections_map: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
    my_connect_keypair: &IdentityKeyPair,
    endpoint: &STPAddress,
    send_buffer_params: (u32, u32, u32),
    send_queue_count: usize,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    connection_receive_limit: ReceiveLimit,
    max_message_size: usize,
) {
    connect_to_endpoint_with_protocols(
        connections_map,
        my_connect_keypair,
        endpoint,
        send_buffer_params,
        send_queue_count,
        budget,
        connection_receive_limit,
        max_message_size,
        DEFAULT_APPLICATION_PROTOCOLS,
        None,
    );
}
fn connect_to_endpoint_with_protocols(
    connections_map: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
    my_connect_keypair: &IdentityKeyPair,
    endpoint: &STPAddress,
    send_buffer_params: (u32, u32, u32),
    send_queue_count: usize,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    connection_receive_limit: ReceiveLimit,
    max_message_size: usize,
    application_protocols: &[u64],
    my_static: Option<&noise::StaticKey>,
) {
    if my_connect_keypair.magic1 == CONNECT_MAGIC1_PQ3
        && (endpoint.key.len() != crate::pq_wire::ID_LEN || my_connect_keypair.pq.is_none())
    {
        return;
    }
    // Unknown selectors (including the reserved former plaintext value) cannot connect.
    if my_connect_keypair.magic1 != CONNECT_MAGIC1_PQ3
        && (crypto_string_from_connect_magic1(my_connect_keypair.magic1).is_none()
            || endpoint.key.len() != 32
            || my_connect_keypair.private.len() != 32
            // The IK offer has 32 slots: a longer list fails, never truncates.
            || application_protocols.len() > IK_MAX_APPLICATION_PROTOCOLS)
    {
        return;
    }
    let Some(receive_reservation) = budget.reserve(RECEIVE_CONNECTION_BYTES) else {
        return;
    };
    assert!(my_connect_keypair.magic1 == endpoint.magic1);
    let connection_state = if my_connect_keypair.magic1 == CONNECT_MAGIC1_PQ3 {
        // Key cache lookup, KeyFetch and the ClientHello flight run in the send pass
        // (service_pq_initiator), which owns the key cache and the pump clock.
        ConnectionState::SendingClientHelloPq(Box::new(PqInitiating {
            phase: PqPhase::Start,
            wake_ns: 0,
        }))
    } else {
        let magic2_block = build_magic2_client_block_with_protocols(application_protocols);
        let mut hello_packet_payload = vec![0u8; 1024];
        store_u48(&mut hello_packet_payload[0..6], my_connect_keypair.magic1);
        // A listening identity's static key carries its public half derived once (ListenTable);
        // another key derives it here.
        let derived;
        let my_static = match my_static {
            Some(k) => k,
            None => {
                derived = noise::StaticKey::new(&my_connect_keypair.private);
                &derived
            }
        };
        let mut handshake = noise_initiator_with(
            crypto_string_from_connect_magic1(my_connect_keypair.magic1).unwrap(),
            &hello_packet_payload[0..6],
            my_static,
            &endpoint.key,
        )
        .unwrap();
        let handshake_size = handshake
            .write_message(&magic2_block, &mut hello_packet_payload[6..])
            .unwrap();
        hello_packet_payload.truncate(6 + handshake_size);
        hello_packet_payload.shrink_to_fit();
        ConnectionState::SendingClientHello {
            magic1: my_connect_keypair.magic1,
            last_sent_time_ns: 0,
            hello_packet_payload,
            handshake,
        }
    };
    connections_map.insert(
        ConnectionKey::from(endpoint),
        ConnectionTrackingData {
            replacement: None,
            peer_hello_digest: None,
            last_hello_work_ns: 0,
            receive_reservation,
            receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(
                budget,
                connection_receive_limit.for_magic(my_connect_keypair.magic1),
            )
            .with_worker_limit(receive_worker_limit_for(my_connect_keypair.magic1, max_message_size, send_queue_count)),
            creation_time_ns: monotonic_clock_ns(),
            my_ip: Ipv6Addr::UNSPECIFIED,
            my_interface: 0,
            my_transport_identity_keypair: my_connect_keypair.clone(),
            two_byte_send_prefix: load_u16(&my_connect_keypair.public[0..2]) << 1,
            other_ip: endpoint.ip,
            other_port: endpoint.port,
            other_transport_identity: endpoint.key.clone(),
            connection_state,
            handshake_hash: [0u8; 64],
            unreliable_send_buffer: SendQueues::new(send_queue_count, send_buffer_params)
                .with_magic1(my_connect_keypair.magic1),
            receive_index: ReceiveIndex::default(),
            unreliable_reassembly: ReassemblySlot::new_ring(1024),
            pq_pieces: Default::default(),
            unreliable_fec: FecRecvSlot::new_ring(1024),
        },
    );
}
/// Receive-path context for `pq_client_hello`.
struct PqHelloContext<'a> {
    now: u64,
    ip: Ipv6Addr,
    port: u16,
    destination: PacketDestination,
    budget: &'a std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    connection_receive_limit: ReceiveLimit,
    max_message_size: usize,
    send_queue_count: usize,
    send_buffer_params: (u32, u32, u32),
}
/// Pump-side listen table (`LockfreeEndpoint::try_listen` / `stop_listen`): per slot the
/// control-ring sequence number and identity of the last admitted Listen record. An entry
/// is live while its sequence number is at least the slot's `listen_min_seq`, which
/// `stop_listen` raises to the endpoint's control sequence at the moment of the call: the
/// stop takes effect at once and voids every older Listen record still in the ring.
pub(crate) struct ListenTable {
    entries: Vec<Option<(u64, IdentityKeyPair)>>,
    /// Per slot, the entry's Noise static key with its public half derived once at install,
    /// reused by every IK handshake with that identity (hello_backlog, connect_to_endpoint).
    statics: Vec<Option<noise::StaticKey>>,
    popped: u64,
}
impl ListenTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: (0..crate::lockfree::LISTEN_SLOTS).map(|_| None).collect(),
            statics: (0..crate::lockfree::LISTEN_SLOTS).map(|_| None).collect(),
            popped: 0,
        }
    }
    /// The sequence number of the control record just popped (every record, in ring order).
    fn next_seq(&mut self) -> u64 {
        let seq = self.popped;
        self.popped += 1;
        seq
    }
    fn live(seq: u64, slot: usize, stops: Option<&[std::sync::atomic::AtomicU64]>) -> bool {
        stops.is_none_or(|stops| seq >= stops[slot].load(std::sync::atomic::Ordering::SeqCst))
    }
    fn install(
        &mut self,
        seq: u64,
        request: crate::lockfree::ListenRequest,
        stops: &[std::sync::atomic::AtomicU64],
    ) {
        if Self::live(seq, request.slot, Some(stops)) {
            let noise_static = crypto_string_from_connect_magic1(request.identity.magic1)
                .map(|_| noise::StaticKey::new(&request.identity.private));
            self.statics[request.slot] = noise_static;
            self.entries[request.slot] = Some((seq, request.identity));
        }
    }
    /// Drop (and so zeroize) entries voided by stop_listen.
    fn sweep(&mut self, stops: &[std::sync::atomic::AtomicU64]) {
        for (slot, entry) in self.entries.iter_mut().enumerate() {
            if entry
                .as_ref()
                .is_some_and(|(seq, _)| !Self::live(*seq, slot, Some(stops)))
            {
                *entry = None;
                self.statics[slot] = None;
            }
        }
    }
    /// The cached Noise static key of `identity` if it is (still) in the table.
    pub(crate) fn static_key(&self, identity: &IdentityKeyPair) -> Option<&noise::StaticKey> {
        self.entries
            .iter()
            .zip(&self.statics)
            .find_map(|(entry, noise_static)| {
                let (_, kp) = entry.as_ref()?;
                (kp == identity).then_some(noise_static.as_ref()?)
            })
    }
    pub(crate) fn active<'a>(
        &'a self,
        stops: Option<&'a [std::sync::atomic::AtomicU64]>,
    ) -> impl Iterator<Item = &'a IdentityKeyPair> + 'a {
        self.entries.iter().enumerate().filter_map(move |(slot, entry)| {
            let (seq, identity) = entry.as_ref()?;
            Self::live(*seq, slot, stops).then_some(identity)
        })
    }
}
/// The local identities an incoming handshake (or KeyFetch) from ip:port with this magic1 may
/// be answered with: ONLY the live listening identities with that magic1 (strict responder
/// rule). An existing association or attempt with the same peer address lends its identity
/// to nothing: after `stop_listen`, or for an identity that never listened, an established
/// association keeps running but the peer cannot replace, re-key or pqIK3-migrate it, and a
/// simultaneous connect toward such an identity resolves only through our own attempt, and
/// only when the tie-break makes the peer's side the responder (our key is the smaller one);
/// otherwise neither side answers and both attempts time out (tests/listen.rs).
/// Callers: the IK and pqIK3/KeyFetch receive paths and hello_backlog.
fn handshake_identities<'a>(
    listen: &'a ListenTable,
    stops: Option<&'a [std::sync::atomic::AtomicU64]>,
    magic1: u64,
) -> Vec<&'a IdentityKeyPair> {
    listen
        .active(stops)
        .filter(|kp| kp.magic1 == magic1 && (magic1 != CONNECT_MAGIC1_PQ3 || kp.pq.is_some()))
        .collect()
}
/// Responder path of one pqIK3 ClientHello fragment (docs/PQ_HANDSHAKE.md §3.3–§3.5):
/// reassembly; on a complete ClientHello digest dedupe, the work gates, read_message_1,
/// application-protocol negotiation, write_message_2 and the paced ServerHello flight.
/// The resulting entry (new, simultaneous-initiation responder, or replacement
/// candidate) is SendingServerHello until the first AEAD-valid transport packet: no
/// identity is reported and no data delivered before that confirmation.
fn pq_client_hello(
    pq_pump: &mut PqPump,
    connections_map: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
    my_keypairs: &[&IdentityKeyPair],
    application_protocols: &[u64],
    replacement_work: &mut ReplacementRate,
    is_waiting: impl Fn(&ConnectionKey) -> bool,
    cx: PqHelloContext,
    datagram: &[u8],
) {
    use crate::pq_wire::ClientHelloEvent;
    let now = cx.now;
    let (flight, body) = match pq_pump.responder.on_client_hello(now, cx.ip, cx.port, datagram) {
        // A fragment of an already-answered ClientHello; a whole fresh copy after the
        // ServerHello flight finished restarts it: poll soon.
        ClientHelloEvent::Answered => {
            pq_pump.note_reply(cx.ip, cx.port, cx.destination);
            return;
        }
        ClientHelloEvent::Complete { key, body, .. } => (key, body),
        _ => return,
    };
    let digest = *blake3::hash(&body[..]).as_bytes();
    // Delayed-duplicate dedupe: a ClientHello some entry already processed is never
    // processed again. If its answer is still unconfirmed (the pq_wire record expired
    // under a whole-flight resend), re-send the kept ServerHello instead.
    if let Some(conn) = connections_map.values_mut().find(|c| {
        c.peer_hello_digest == Some(digest)
            || c.replacement.as_ref().is_some_and(|r| r.peer_hello_digest == Some(digest))
    }) {
        let prefix = conn.two_byte_send_prefix;
        let state = if conn.peer_hello_digest == Some(digest) {
            &mut conn.connection_state
        } else {
            &mut conn.replacement.as_mut().unwrap().connection_state
        };
        if let ConnectionState::SendingServerHello { pq: Some(answer), .. } = state {
            if pq_pump.responder.start_reply(now, &flight, prefix, &answer.body) {
                answer.flight = flight;
                pq_pump.note_reply(cx.ip, cx.port, cx.destination);
                return;
            }
        }
        pq_pump.responder.reject(&flight);
        return;
    }
    // Work gates before any public-key operation (§3.5): the IK candidate gate for live
    // PQ associations from this source, then the pump-wide handshake rate.
    let candidate_count = connections_map
        .values()
        .filter(|c| c.replacement.is_some())
        .count();
    let mut blocked = false;
    for c in connections_map.values_mut().filter(|c| {
        c.is_connected()
            && c.other_ip == cx.ip
            && c.other_port == cx.port
            && c.my_transport_identity_keypair.pq.is_some()
    }) {
        blocked |= !c.admit_replacement_work(digest, candidate_count, now, replacement_work);
    }
    if blocked || !pq_pump.admit_work(now) {
        pq_pump.responder.reject(&flight);
        return;
    }
    let Some((my_kp, responder)) = my_keypairs.iter().find_map(|kp| {
        let kp: &IdentityKeyPair = kp;
        let pq = kp.pq.as_ref()?;
        crate::pq3::Responder::read_message_1(&pq.0, &body[..])
            .ok()
            .map(|r| (kp, r))
    }) else {
        pq_pump.responder.reject(&flight);
        return;
    };
    let peer_id = *responder.peer().id();
    // Same offer/choice semantics as IK's magic2 block, over 64 slots: the 513-byte
    // offer, the 8-byte choice the little-endian chosen magic2.
    let Some(chosen_magic2) =
        negotiate_pq_magic2_with_protocols(responder.offer(), application_protocols)
    else {
        pq_pump.responder.reject(&flight);
        return;
    };
    let connection_key = ConnectionKey {
        ip: cx.ip,
        port: cx.port,
        key_15_bits: crate::pq_wire::sender_prefix_for(&peer_id),
    };
    let my_prefix = load_u16(&my_kp.public[0..2]) << 1;
    let answered = match connections_map.get_mut(&connection_key) {
        Some(existing)
            if existing.my_transport_identity_keypair == *my_kp
                && existing.other_transport_identity[..] == peer_id[..] =>
        {
            match existing.connection_state {
                ConnectionState::Connected(_) => existing.prepare_pq_replacement(
                    responder,
                    digest,
                    chosen_magic2,
                    &flight,
                    &mut pq_pump.responder,
                    now,
                    cx.budget,
                    cx.connection_receive_limit,
                    cx.max_message_size,
                    cx.send_queue_count,
                    cx.send_buffer_params,
                ),
                ConnectionState::SendingClientHelloPq(_) => {
                    // Simultaneous initiation: the side with the larger 32-byte id
                    // becomes the responder, as IK compares static keys.
                    existing.peer_hello_digest = Some(digest);
                    if peer_id[..] < my_kp.public[..] {
                        match pq_answer(responder, chosen_magic2, &flight, my_prefix, &mut pq_pump.responder, now) {
                            Some((cipher, handshake_hash, answer)) => {
                                existing.handshake_hash = handshake_hash;
                                existing.connection_state = ConnectionState::SendingServerHello {
                                    cipher,
                                    magic1: CONNECT_MAGIC1_PQ3,
                                    magic2: chosen_magic2,
                                    last_sent_time_ns: u64::MAX,
                                    hello_packet_payload: Vec::new(),
                                    pq: Some(answer),
                                };
                                pin_source(existing, cx.destination);
                                true
                            }
                            None => false,
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            }
        }
        Some(_) => false,
        None => 'new: {
            if is_waiting(&connection_key) {
                break 'new false;
            }
            let Some(receive_reservation) = cx.budget.reserve(RECEIVE_CONNECTION_BYTES) else {
                break 'new false;
            };
            let Some((cipher, handshake_hash, answer)) =
                pq_answer(responder, chosen_magic2, &flight, my_prefix, &mut pq_pump.responder, now)
            else {
                break 'new false;
            };
            connections_map.insert(
                connection_key,
                ConnectionTrackingData {
                    replacement: None,
                    peer_hello_digest: Some(digest),
                    last_hello_work_ns: 0,
                    receive_reservation,
                    receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(
                        cx.budget,
                        cx.connection_receive_limit.pq,
                    )
                    .with_worker_limit(receive_worker_limit_for(
                        CONNECT_MAGIC1_PQ3,
                        cx.max_message_size,
                        cx.send_queue_count,
                    )),
                    creation_time_ns: now,
                    my_ip: cx.destination.address,
                    my_interface: cx.destination.interface,
                    my_transport_identity_keypair: my_kp.clone(),
                    two_byte_send_prefix: my_prefix,
                    other_ip: cx.ip,
                    other_port: cx.port,
                    other_transport_identity: peer_id.to_vec(),
                    connection_state: ConnectionState::SendingServerHello {
                        cipher,
                        magic1: CONNECT_MAGIC1_PQ3,
                        magic2: chosen_magic2,
                        last_sent_time_ns: u64::MAX,
                        hello_packet_payload: Vec::new(),
                        pq: Some(answer),
                    },
                    handshake_hash,
                    unreliable_send_buffer: SendQueues::new(cx.send_queue_count, cx.send_buffer_params)
                        .with_magic1(CONNECT_MAGIC1_PQ3),
                    receive_index: ReceiveIndex::default(),
                    unreliable_reassembly: ReassemblySlot::new_ring(1024),
            pq_pieces: Default::default(),
                    unreliable_fec: FecRecvSlot::new_ring(1024),
                },
            );
            true
        }
    };
    if answered {
        pq_pump.note_reply(cx.ip, cx.port, cx.destination);
    } else {
        // pq_answer already consumed a failed start_reply; reject is a no-op then.
        pq_pump.responder.reject(&flight);
    }
}
/// Outcome of servicing a pqIK3 initiator entry in the send pass.
enum PqInitiatorService {
    Keep,
    TimedOut,
    Failed(ConnectFailure),
}
/// Connect deadline of every handshake attempt (same 30 s as IK's retry lifetime).
const PQ_CONNECT_TIMEOUT_NS: u64 = 30_000_000_000;
/// Drive a pqIK3 initiator before keys are installed (docs/PQ_HANDSHAKE.md §3.2, §4):
/// key cache lookup, the single KeyFetchRequest and its timeout, BLAKE3 id
/// verification of the fetched blob, write_message_1 and the paced ClientHello flight
/// with whole-flight resend until `deadline`. `send` transmits one datagram.
fn service_pq_initiator(
    attempt: &mut PqInitiating,
    me: &PqIdentity,
    peer_id: &[u8; crate::pq_wire::ID_LEN],
    pq_pump: &mut PqPump,
    now: u64,
    deadline: u64,
    application_protocols: &[u64],
    mut send: impl FnMut(&[u8]),
) -> PqInitiatorService {
    use crate::pq_wire::{InitiatorStatus, KeyFetchStatus};
    if now >= deadline {
        return PqInitiatorService::TimedOut;
    }
    loop {
        let peer = match &mut attempt.phase {
            PqPhase::Start => match pq_pump.cached_peer(peer_id) {
                Some(peer) => peer,
                None => {
                    let (client, request) = crate::pq_wire::KeyFetchClient::start(peer_id, now);
                    attempt.phase = PqPhase::FetchingKey {
                        client,
                        request: Some(Box::new(request)),
                    };
                    continue;
                }
            },
            PqPhase::FetchingKey { client, request } => {
                if let Some(request) = request.take() {
                    send(&request[..]);
                } else if let Some(request) = client.resend_due(now) {
                    send(&request[..]);
                }
                match client.poll(now) {
                    KeyFetchStatus::Pending { wake } => {
                        attempt.wake_ns = wake.min(deadline);
                        return PqInitiatorService::Keep;
                    }
                    KeyFetchStatus::Failed => {
                        return PqInitiatorService::Failed(ConnectFailure::KeyFetchFailed);
                    }
                    KeyFetchStatus::Complete => {
                        let blob = client.blob().expect("complete");
                        // A blob whose BLAKE3 hash is not the addressed id is never
                        // cached or used (§4.1); KeyFetch sends no second request.
                        match crate::pq3::PeerPublicKeys::from_blob_with_id(blob, peer_id) {
                            Ok(peer) => {
                                pq_pump.key_cache.put(peer_id, blob);
                                std::sync::Arc::new(peer)
                            }
                            Err(_) => {
                                return PqInitiatorService::Failed(ConnectFailure::KeyFetchFailed)
                            }
                        }
                    }
                }
            }
            PqPhase::Hello { flight, .. } => {
                return match flight.poll(now, |d| send(&d[..])) {
                    InitiatorStatus::Sending { wake } => {
                        attempt.wake_ns = wake;
                        PqInitiatorService::Keep
                    }
                    // Keys are installed by the receive path as soon as the ServerHello
                    // completes; only the connect deadline remains.
                    InitiatorStatus::Complete => {
                        attempt.wake_ns = deadline;
                        PqInitiatorService::Keep
                    }
                    InitiatorStatus::TimedOut => PqInitiatorService::TimedOut,
                };
            }
        };
        // Keys known: build the ClientHello and start its flight (§3.2).
        let offer = build_pq_magic2_client_block_with_protocols(application_protocols);
        let mut rng = crate::random::rng();
        let mut body = Box::new([0u8; crate::pq_wire::CLIENT_HELLO_BODY_LEN]);
        let initiator =
            crate::pq3::Initiator::write_message_1(me.0.clone(), peer, &offer, &mut rng, &mut body);
        let mut hs_id = [0u8; crate::pq_wire::HS_ID_LEN];
        rng.fill_bytes(&mut hs_id);
        let flight = crate::pq_wire::InitiatorFlight::new(
            hs_id,
            crate::pq_wire::sender_prefix_for(peer_id),
            &body,
            now,
            deadline,
        );
        attempt.phase = PqPhase::Hello {
            initiator: Some(initiator),
            flight,
            hs_id,
            body,
        };
    }
}
const VERBOSE: bool = 0 != (1);
macro_rules! pod { ($($item:item)*) => { $(#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)] $item)* }; }
fn segment_reassembly_peak(total: usize) -> usize {
    segment_reassembly_peak_with(total, FEC_SEGMENT_BYTES)
}
fn segment_reassembly_peak_with(total: usize, unit_cap: usize) -> usize {
    total + total.div_ceil(2) + total.min(unit_cap) + 256 + total.div_ceil(unit_cap) * 64
}
/// Per-connection receive memory caps, one per connect magic. The IK value is exactly the pre-PQ-FEC one.
#[derive(Clone, Copy, Debug)]
pub struct ReceiveLimit {
    pub(crate) ik: usize,
    pub(crate) pq: usize,
}
impl ReceiveLimit {
    pub(crate) fn for_magic(self, magic1: u64) -> usize {
        if magic1 == CONNECT_MAGIC1_PQ3 { self.pq } else { self.ik }
    }
}
/// Decode workers per send queue on a PQ connection: a 32 MiB unit is large, and a sender has at most its active
/// unit and one prefetched unit in flight per queue.
const PQ_FEC_WORKERS_PER_QUEUE: usize = 2;
fn receive_worker_capacity_dimension_pq(max_message_size: usize, queues: usize) -> usize {
    let unit = max_message_size.min(crate::fec_pq::UNIT_CAP);
    if unit.div_ceil(crate::fec_pq::MIN_SYMBOL) <= FEC_INLINE_MAX_BLOCKS {
        return 0;
    }
    (queues * max_message_size.div_ceil(unit).min(PQ_FEC_WORKERS_PER_QUEUE)).min(MAX_FEC_DECODE_WORKERS)
}
pub(crate) fn receive_worker_limit_for(magic1: u64, max_message_size: usize, queues: usize) -> usize {
    let dimension = if magic1 == CONNECT_MAGIC1_PQ3 {
        receive_worker_capacity_dimension_pq(max_message_size, queues)
    } else {
        receive_worker_capacity_dimension(max_message_size, queues)
    };
    if dimension == 0 { 0 } else { MAX_FEC_DECODE_WORKERS }
}
/// The PQ counterpart of `receive_connection_memory_limit`: 32 MiB units, every symbol size the wire allows,
/// plus the bounded partial-symbol (piece) state.
pub fn receive_connection_memory_limit_pq(max_message_size: usize, queues: usize) -> Option<usize> {
    if !(1..=64).contains(&queues) {
        return None;
    }
    let max_message_size = max_message_size.min(MAX_JUMBOGRAM_LEN);
    let cap = crate::fec_pq::UNIT_CAP;
    let unit = max_message_size.min(cap);
    let workers = receive_worker_capacity_dimension_pq(max_message_size, queues);
    let mut decoder = 0;
    for code in 0..=255u8 {
        let Some(s) = crate::fec_pq::symbol_from_code(code) else {
            continue;
        };
        let Some(layout) = crate::fec::MessageLayout::new_pq(unit, s) else {
            continue;
        };
        let ingress = (unit + u16::MAX as usize + layout.k * FEC_INGRESS_SLOT_BYTES).min(MAX_FEC_INGRESS_BYTES);
        decoder = decoder.max(crate::fec::receive_memory_charge(layout, workers != 0, ingress)?);
    }
    let codecs = if workers != 0 { workers } else { queues };
    let metadata = 1024 * (256 + max_message_size.div_ceil(cap) * 64);
    queues
        .checked_mul(segment_reassembly_peak_with(max_message_size, cap))?
        .checked_add(codecs.checked_mul(decoder)?)?
        .checked_add(metadata)?
        .checked_add(crate::fec_pq::PIECE_STATE_BYTES)
}
const SEGMENT_ROOT_METADATA: usize = 256;
const FEC_INGRESS_SLOT_BYTES: usize = std::mem::size_of::<(u32, Vec<u8>)>() + 128;
fn fec_ingress_bytes(layout: crate::fec::MessageLayout) -> usize {
    (layout.k * (layout.block_bytes + FEC_INGRESS_SLOT_BYTES)).min(MAX_FEC_INGRESS_BYTES)
}
const FEC_WORKERS_PER_QUEUE: usize = 8;
fn receive_worker_capacity_dimension(max_message_size: usize, queues: usize) -> usize {
    let unit = max_message_size.min(FEC_SEGMENT_BYTES);
    if unit.div_ceil(FEC_MIN_BLOCK_BYTES) <= FEC_INLINE_MAX_BLOCKS {
        return 0;
    }
    (queues * max_message_size.div_ceil(unit).min(FEC_WORKERS_PER_QUEUE))
        .min(MAX_FEC_DECODE_WORKERS)
}
fn receive_worker_limit(max_message_size: usize, queues: usize) -> usize {
    if receive_worker_capacity_dimension(max_message_size, queues) == 0 {
        0
    } else {
        MAX_FEC_DECODE_WORKERS
    }
}
pub fn receive_connection_memory_limit(max_message_size: usize, queues: usize) -> Option<usize> {
    if !(1..=64).contains(&queues) {
        return None;
    }
    let max_message_size = max_message_size.min(MAX_JUMBOGRAM_LEN);
    let unit = max_message_size.min(FEC_SEGMENT_BYTES);
    let workers = receive_worker_capacity_dimension(max_message_size, queues);
    let decoder = if unit > FEC_MIN_BLOCK_BYTES {
        let layout = wire_fec_layout(unit, FEC_MIN_BLOCK_BYTES)?;
        let ingress = (unit + u16::MAX as usize + layout.k * FEC_INGRESS_SLOT_BYTES)
            .min(MAX_FEC_INGRESS_BYTES);
        crate::fec::receive_memory_charge(layout, workers != 0, ingress)?
    } else {
        0
    };
    let codecs = if workers != 0 { workers } else { queues };
    let metadata = 1024 * (256 + max_message_size.div_ceil(FEC_SEGMENT_BYTES) * 64);
    queues
        .checked_mul(segment_reassembly_peak(max_message_size))?
        .checked_add(codecs.checked_mul(decoder)?)?
        .checked_add(metadata)
}
#[derive(Debug, Default)]
struct SegmentParts {
    desc: Vec<(u32, Vec<u8>)>,
    bytes: usize,
    part_capacity: usize,
}
impl SegmentParts {
    fn with_capacity(n: usize) -> Self {
        Self {
            desc: Vec::with_capacity(n),
            bytes: 0,
            part_capacity: 0,
        }
    }
    fn capacity(&self) -> usize {
        self.desc.capacity()
    }
    fn reserve_exact(&mut self, additional: usize) {
        self.desc.reserve_exact(additional)
    }
    fn position(&self, offset: u32) -> usize {
        self.desc.partition_point(|p| p.0 > offset)
    }
    fn contains(&self, offset: u32) -> bool {
        self.desc
            .get(self.position(offset))
            .is_some_and(|p| p.0 == offset)
    }
    fn insert(&mut self, offset: u32, part: Vec<u8>) {
        debug_assert!(!self.contains(offset) && self.desc.len() < self.desc.capacity());
        self.bytes += part.len();
        self.part_capacity += part.capacity();
        let i = self.position(offset);
        self.desc.insert(i, (offset, part));
    }
    fn next_len(&self, prefix: usize) -> Option<usize> {
        self.desc
            .last()
            .filter(|p| p.0 as usize == prefix)
            .map(|p| p.1.len())
    }
    fn pop_next(&mut self) -> Vec<u8> {
        let (_, part) = self.desc.pop().expect("joinable part");
        self.bytes -= part.len();
        self.part_capacity -= part.capacity();
        part
    }
}
impl std::ops::Deref for SegmentParts {
    type Target = [(u32, Vec<u8>)];
    fn deref(&self) -> &Self::Target {
        &self.desc
    }
}
#[derive(Debug, Default)]
pub struct ReassemblySlot {
    reservation: Option<crate::receive_memory::Reservation>,
    pub buf: Vec<u8>,
    pub total_len: Option<u32>,
    pub received: Vec<(u32, u32)>,
    pub package_id: u64,
    completed: bool,
    segment_parts: Option<SegmentParts>,
    segment_extents: Vec<(u32, u32)>,
    /// The root's units are PQ units (`FecSegment::valid_pq`), set on admission.
    segment_pq: bool,
    last_segment_ns: u64,
    /// PQ roots: bytes of the next joinable part already copied into `buf`'s spare
    /// capacity, as (buf address, part offset, bytes), so a 32 MiB unit joins in
    /// [`PQ_FLUSH_STEP_BYTES`] steps ([`Self::segment_flush_pending`]).
    segment_copied: Option<(usize, u32, usize)>,
}
impl ReassemblySlot {
    pub fn new() -> Self {
        Self {
            reservation: None,
            buf: Vec::new(),
            total_len: None,
            received: Vec::new(),
            package_id: 0,
            completed: false,
            segment_parts: None,
            segment_extents: Vec::new(),
            segment_pq: false,
            last_segment_ns: 0,
            segment_copied: None,
        }
    }
    /// A PQ root with a joinable part left to copy by [`Self::flush_contiguous_segment`]
    /// (the pump's flush service).
    fn segment_flush_pending(&self) -> bool {
        self.segment_pq
            && !self.completed
            && self.segment_parts.as_ref().is_some_and(|p| p.next_len(self.buf.len()).is_some())
    }
    pub fn bytes_received(&self) -> u64 {
        self.segment_parts.as_ref().map_or_else(
            || self.received.iter().map(|&(s, e)| (e - s) as u64).sum(),
            |parts| self.buf.len() as u64 + parts.bytes as u64,
        )
    }
    pub fn new_ring(size: usize) -> Vec<ReassemblySlot> {
        let mut vec = Vec::with_capacity(size);
        for _ in 0..size {
            vec.push(Self::new());
        }
        vec
    }
    fn admit(
        &mut self,
        offset: usize,
        len: usize,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    ) -> bool {
        if self.completed {
            return true;
        }
        if self.segment_parts.is_some() {
            return false;
        }
        let Some(end) = offset.checked_add(len).filter(|&n| n <= FEC_SEGMENT_BYTES) else {
            return false;
        };
        // Each insert splices the sorted range list, a memmove of the whole tail. Memory is
        // charged per range, but a hostile peer sending tiny disjoint fragments of one 2 MiB
        // message could still grow the list to ~1M ranges and make every later fragment cost
        // megabytes of copying. Legitimate fragments are hundreds of bytes, so a message
        // leaves at most a few thousand gaps; a fragment that would open a range past the
        // cap is withheld like a memory refusal and retransmitted later.
        if len > 0 && self.received.len() >= MAX_PLAIN_RANGES {
            let (start, end) = (offset as u32, end as u32);
            let first = self.received.partition_point(|&(_, e)| e < start);
            if first == self.received.len() || self.received[first].0 > end {
                return false;
            }
        }
        let buf_cap = end.max(self.buf.capacity());
        let range_cap = if self.received.len() == self.received.capacity() {
            (self.received.capacity() * 2).max(4)
        } else {
            self.received.capacity()
        };
        let Some(bytes) = range_cap
            .checked_mul(8)
            .and_then(|r| buf_cap.checked_add(r)?.checked_add(256))
        else {
            return false;
        };
        match &mut self.reservation {
            Some(r) => {
                if !r.grow(bytes) {
                    return false;
                }
            }
            None => {
                let Some(r) = budget.reserve(bytes) else {
                    return false;
                };
                self.reservation = Some(r);
            }
        }
        if buf_cap > self.buf.capacity() {
            self.buf.reserve_exact(buf_cap - self.buf.len());
        }
        if range_cap > self.received.capacity() {
            self.received.reserve_exact(range_cap - self.received.len());
        }
        true
    }
    fn admit_segment(
        &mut self,
        segment: FecSegment,
        layout: crate::fec::MessageLayout,
        block_id: u32,
        data_len: usize,
        now_ns: u64,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    ) -> bool {
        if !(if layout.pq { segment.valid_pq(layout.len) } else { segment.valid(layout.len) })
            || segment.total as usize > budget.limit()
            || !valid_fec_symbol(layout, block_id, data_len)
        {
            return false;
        }
        let in_use = self.completed || self.total_len.is_some() || !self.received.is_empty();
        if in_use && self.package_id != segment.root {
            if segment.root < self.package_id {
                return false;
            }
            *self = Self::new();
        }
        self.package_id = segment.root;
        if self.completed {
            return true;
        }
        if self.segment_parts.is_some() && self.segment_pq != layout.pq {
            return false;
        }
        self.segment_pq = layout.pq;
        if self.total_len.is_some_and(|n| n != segment.total)
            || (!self.buf.is_empty() && self.segment_parts.is_none())
            || !self.received.is_empty()
        {
            return false;
        }
        if self.segment_parts.is_none() {
            let Some(r) = budget.reserve(
                SEGMENT_ROOT_METADATA
                    + 4 * std::mem::size_of::<(u32, u32)>()
                    + 4 * std::mem::size_of::<(u32, Vec<u8>)>(),
            ) else {
                return false;
            };
            self.reservation = Some(r);
            self.segment_parts = Some(SegmentParts::with_capacity(4));
            self.segment_extents = Vec::with_capacity(4);
            self.total_len = Some(segment.total);
        }
        self.bind_segment_extent(segment, layout.len, now_ns)
    }
    fn bind_segment_extent(&mut self, segment: FecSegment, len: usize, now_ns: u64) -> bool {
        let (offset, end) = (segment.offset as usize, segment.offset as usize + len);
        let ext = &self.segment_extents;
        let i = ext.partition_point(|e| (e.0 as usize) < offset);
        if ext
            .get(i)
            .is_some_and(|e| e.0 as usize == offset && e.1 as usize == len)
        {
            self.last_segment_ns = now_ns;
            return true;
        }
        if ext.get(i).is_some_and(|e| (e.0 as usize) < end)
            || i > 0 && ext[i - 1].0 as usize + ext[i - 1].1 as usize > offset
        {
            return false;
        }
        if self.segment_extents.len() == self.segment_extents.capacity() {
            let cap = (self.segment_extents.capacity() * 2).max(4);
            let Some(parts_cap) = self.segment_parts.as_ref().map(|p| p.capacity().max(cap)) else {
                return false;
            };
            let charge = self.segment_charge(cap, Some(parts_cap), 0);
            let Some(reservation) = self.reservation.as_mut() else {
                return false;
            };
            if !reservation.grow(charge) {
                return false;
            }
            self.segment_extents
                .reserve_exact(cap - self.segment_extents.len());
            let parts = self.segment_parts.as_mut().unwrap();
            parts.reserve_exact(parts_cap - parts.len());
        }
        self.segment_extents.insert(i, (segment.offset, len as u32));
        self.last_segment_ns = now_ns;
        true
    }
    fn segment_charge(&self, extent_cap: usize, parts_cap: Option<usize>, extra: usize) -> usize {
        let parts = self.segment_parts.as_ref();
        SEGMENT_ROOT_METADATA
            + extent_cap * std::mem::size_of::<(u32, u32)>()
            + parts_cap.unwrap_or_else(|| parts.map_or(0, |p| p.capacity()))
                * std::mem::size_of::<(u32, Vec<u8>)>()
            + self.buf.capacity()
            + parts.map_or(0, |p| p.part_capacity)
            + extra
    }
    fn segment_covered(&self, segment: FecSegment, len: usize) -> bool {
        self.package_id == segment.root
            && (self.completed
                || self.segment_parts.is_some() && segment.offset as usize + len <= self.buf.len())
    }
    fn finish_segment(
        &mut self,
        segment: FecSegment,
        message: Vec<u8>,
        mut donor: crate::receive_memory::Reservation,
    ) -> Option<(Vec<u8>, crate::receive_memory::Reservation)> {
        let bound = self.package_id == segment.root
            && !self.completed
            && self.total_len == Some(segment.total)
            && (if self.segment_pq { segment.valid_pq(message.len()) } else { segment.valid(message.len()) })
            && self
                .segment_extents
                .binary_search(&(segment.offset, message.len() as u32))
                .is_ok()
            && self.reservation.is_some()
            && donor.bytes() >= message.capacity()
            && self.segment_parts.as_ref().is_some_and(|parts| {
                segment.offset as usize >= self.buf.len()
                    && parts.len() < parts.capacity()
                    && !parts.contains(segment.offset)
            });
        if !bound {
            drop(message);
            drop(donor);
            return None;
        }
        donor.shrink(message.capacity());
        if let Err(donor) = self.reservation.as_mut().unwrap().absorb(donor) {
            drop(message);
            drop(donor);
            return None;
        }
        self.segment_parts
            .as_mut()
            .unwrap()
            .insert(segment.offset, message);
        self.flush_contiguous_segment()
    }
    fn flush_contiguous_segment(
        &mut self,
    ) -> Option<(Vec<u8>, crate::receive_memory::Reservation)> {
        if self.completed {
            return None;
        }
        let total = self.total_len? as usize;
        let metadata = SEGMENT_ROOT_METADATA
            + self.segment_extents.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.segment_parts.as_ref()?.capacity() * std::mem::size_of::<(u32, Vec<u8>)>();
        let parts = self.segment_parts.as_mut()?;
        let reservation = self.reservation.as_mut()?;
        let mut bytes: usize = parts.part_capacity;
        let mut step_left = PQ_FLUSH_STEP_BYTES;
        while let Some(next_len) = parts.next_len(self.buf.len()) {
            if self.buf.is_empty() {
                let part = parts.pop_next();
                bytes -= part.capacity();
                self.buf = part;
            } else {
                let end = self.buf.len() + next_len;
                if end > self.buf.capacity() {
                    let geometric = (self.buf.capacity() * 2).max(end).min(total);
                    let capacity = if reservation.grow(metadata + geometric + bytes) {
                        geometric
                    } else if reservation.grow(metadata + end + bytes) {
                        end
                    } else {
                        return None;
                    };
                    self.buf.reserve_exact(capacity - self.buf.len());
                }
                if self.segment_pq {
                    // PQ units are up to 32 MiB: copy in bounded steps into the spare
                    // capacity; `buf.len()` advances only once the whole part is in.
                    let at = (self.buf.as_ptr() as usize, self.buf.len() as u32);
                    let mut copied = match self.segment_copied {
                        Some((p, o, c)) if (p, o) == at => c,
                        _ => 0,
                    };
                    let part = &parts.last().expect("joinable part").1;
                    let to = next_len.min(copied + step_left);
                    let spare = &mut self.buf.spare_capacity_mut()[copied..to];
                    for (d, s) in spare.iter_mut().zip(&part[copied..to]) {
                        d.write(*s);
                    }
                    step_left -= to - copied;
                    copied = to;
                    if copied < next_len {
                        self.segment_copied = Some((at.0, at.1, copied));
                        return None;
                    }
                    self.segment_copied = None;
                    let part = parts.pop_next();
                    // SAFETY: `spare_capacity_mut()[..next_len]` was written above, in this
                    // or earlier calls at the same buffer address and length (checked by
                    // `segment_copied`); `end <= capacity` was ensured above.
                    unsafe { self.buf.set_len(end) };
                    bytes -= part.capacity();
                } else {
                    let part = parts.pop_next();
                    self.buf.extend_from_slice(&part);
                    bytes -= part.capacity();
                }
            }
            reservation.shrink(metadata + self.buf.capacity() + bytes);
        }
        if self.buf.len() != total {
            return None;
        }
        self.segment_parts = None;
        self.segment_extents = Vec::new();
        let message = std::mem::take(&mut self.buf);
        let mut reservation = self.reservation.take().unwrap();
        reservation.shrink(message.capacity() + 256);
        self.completed = true;
        self.total_len = None;
        Some((message, reservation))
    }
    fn take_complete(&mut self) -> Vec<u8> {
        self.reservation = None;
        self.completed = true;
        self.received = Vec::new();
        self.total_len = None;
        std::mem::take(&mut self.buf)
    }
    pub fn insert(&mut self, offset: usize, data: &[u8], is_fin: bool) -> (bool, bool) {
        if self.completed {
            return (true, false);
        }
        let Some(end) = offset
            .checked_add(data.len())
            .filter(|&n| n <= FEC_SEGMENT_BYTES)
        else {
            return (false, false);
        };
        let start = offset as u32;
        let end = end as u32;
        if is_fin {
            if let Some(existing) = self.total_len {
                if existing != end {
                    return (false, false);
                }
            } else {
                if let Some(&(_, last_end)) = self.received.last() {
                    if last_end > end {
                        return (false, false);
                    }
                }
                self.total_len = Some(end);
                self.buf.resize(end as usize, 0);
            }
        }
        if data.is_empty() {
            if let Some(tl) = self.total_len {
                if start > tl {
                    return (false, false);
                }
            }
            let complete = self.total_len.is_some_and(|tl| {
                tl == 0 || (self.received.len() == 1 && self.received[0] == (0, tl))
            });
            return (true, complete);
        }
        if let Some(tl) = self.total_len {
            if start >= tl || end > tl {
                return (false, false);
            }
        }
        if end as usize > self.buf.len() {
            self.buf.resize(end as usize, 0);
        }
        let first = self.received.partition_point(|&(_, e)| e < start);
        let last = self.received.partition_point(|&(s, _)| s <= end);
        for &(rs, re) in &self.received[first..last] {
            let ov_start = start.max(rs) as usize;
            let ov_end = end.min(re) as usize;
            if ov_start < ov_end {
                let data_off = ov_start - offset;
                if self.buf[ov_start..ov_end] != data[data_off..data_off + (ov_end - ov_start)] {
                    return (false, false);
                }
            }
        }
        self.buf[offset..offset + data.len()].copy_from_slice(data);
        let merged_start = if first < last {
            self.received[first].0.min(start)
        } else {
            start
        };
        let merged_end = if first < last {
            self.received[last - 1].1.max(end)
        } else {
            end
        };
        self.received
            .splice(first..last, std::iter::once((merged_start, merged_end)));
        let complete = self
            .total_len
            .is_some_and(|tl| self.received.len() == 1 && self.received[0] == (0, tl));
        (true, complete)
    }
}
#[derive(Default)]
pub struct FecRecvSlot {
    pub package_id: u64,
    segment: Option<FecSegment>,
    state: FecRecvState,
    reservation: Option<crate::receive_memory::Reservation>,
    blocks_received: u32,
    last_block_ns: u64,
    recovery_resume_ns: Option<u64>,
    ingress_dropped: u64,
    admission_refused: bool,
    worker_limit_refused: bool,
}
#[derive(Default)]
enum FecRecvState {
    #[default]
    Empty,
    SourceOnly(Box<crate::fec::SourceOnly>),
    Inline(Box<crate::fec::MessageDecoder>),
    Worker {
        tx: std::sync::mpsc::SyncSender<(u32, Vec<u8>)>,
        job: Option<Box<FecDecodeJob>>,
        message_len: usize,
        block_bytes: usize,
        generation: std::sync::Arc<()>,
    },
    Done,
}
impl std::fmt::Debug for FecRecvSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = match &self.state {
            FecRecvState::Empty => "empty",
            FecRecvState::SourceOnly(_) => "source-only",
            FecRecvState::Inline(_) => "inline",
            FecRecvState::Worker { .. } => "worker",
            FecRecvState::Done => "done",
        };
        write!(
            f,
            "FecRecvSlot {{ package_id: {}, state: {st} }}",
            self.package_id
        )
    }
}
impl FecRecvSlot {
    pub fn new_ring(size: usize) -> Vec<FecRecvSlot> {
        (0..size).map(|_| FecRecvSlot::default()).collect()
    }
    pub fn in_use(&self) -> bool {
        !matches!(self.state, FecRecvState::Empty)
    }
    fn last_active_ns(&self) -> u64 {
        self.last_block_ns.max(self.recovery_resume_ns.unwrap_or(0))
    }
    pub fn bytes_received(&self) -> u64 {
        self.blocks_received as u64 * self.params().map_or(0, |p| p.1) as u64
    }
    fn params(&self) -> Option<(usize, usize)> {
        match &self.state {
            FecRecvState::SourceOnly(s) => Some((s.layout.len, s.layout.block_bytes)),
            FecRecvState::Inline(d) => Some((d.message_len(), d.block_bytes())),
            FecRecvState::Worker {
                message_len,
                block_bytes,
                ..
            } => Some((*message_len, *block_bytes)),
            _ => None,
        }
    }
}
pub const MAX_FEC_DECODE_WORKERS: usize = 8;
pub const MAX_FEC_INGRESS_BYTES: usize = 32 << 20;
fn fec_inactive_grace_ns(rtt: u16, _pressure: bool) -> u64 {
    let rtt_ns = if rtt == u16::MAX {
        0
    } else {
        rtt as u64 * 100_000
    };
    (4 * rtt_ns).max(2_000_000_000)
}
fn retire_inactive_segment_roots(slots: &mut [ReassemblySlot], now_ns: u64, grace_ns: u64) {
    for slot in slots {
        if !slot.completed
            && slot.reservation.is_some()
            && now_ns.saturating_sub(slot.last_segment_ns) > grace_ns
        {
            *slot = ReassemblySlot::new();
        }
    }
}
/// Makes room in one connection after its receive budget refused a unit or a
/// segment root: retires the least recently active incomplete unit or root that
/// has been idle for more than `grace_ns`. Returns whether one was retired.
fn retire_idle_for_room(
    plain: &mut [ReassemblySlot],
    fec: &mut [FecRecvSlot],
    now_ns: u64,
    grace_ns: u64,
) -> bool {
    let unit = fec
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            matches!(
                s.state,
                FecRecvState::SourceOnly(_) | FecRecvState::Inline(_) | FecRecvState::Worker { .. }
            ) && now_ns.saturating_sub(s.last_active_ns()) > grace_ns
        })
        .min_by_key(|(_, s)| s.last_active_ns())
        .map(|(i, s)| (s.last_active_ns(), i));
    let root = plain
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            !s.completed
                && s.reservation.is_some()
                && now_ns.saturating_sub(s.last_segment_ns) > grace_ns
        })
        .min_by_key(|(_, s)| s.last_segment_ns)
        .map(|(i, s)| (s.last_segment_ns, i));
    match (unit, root) {
        (Some(u), r) if r.is_none_or(|r| u.0 <= r.0) => {
            fec[u.1].state = FecRecvState::Done;
            fec[u.1].reservation = None;
            true
        }
        (_, Some(r)) => {
            plain[r.1] = ReassemblySlot::new();
            true
        }
        _ => false,
    }
}
fn sweep_segment_roots_bounded(
    slots: &mut [ReassemblySlot],
    cursor: &mut usize,
    now_ns: u64,
    grace_ns: u64,
    mut checkpoint: impl FnMut() -> bool,
    mut deliver: impl FnMut(Vec<u8>, crate::receive_memory::Reservation),
) -> (u64, bool) {
    let mut delivered = 0;
    while *cursor < slots.len() {
        if checkpoint() {
            return (delivered, false);
        }
        let slot = &mut slots[*cursor];
        let joinable = !slot.completed
            && slot
                .segment_parts
                .as_ref()
                .is_some_and(|parts| parts.next_len(slot.buf.len()).is_some());
        if joinable {
            if let Some((message, reservation)) = slot.flush_contiguous_segment() {
                delivered += 1;
                deliver(message, reservation);
            }
        }
        retire_inactive_segment_roots(std::slice::from_mut(slot), now_ns, grace_ns);
        *cursor += 1;
    }
    (delivered, true)
}
fn sweep_entry_root_checkpoint(budget: &mut crate::pump::Deadline) -> impl FnMut() -> bool + '_ {
    sweep_entry_root_checkpoint_with_clock(budget, monotonic_clock_ns)
}
fn sweep_entry_root_checkpoint_with_clock<'a>(
    budget: &'a mut crate::pump::Deadline,
    mut clock: impl FnMut() -> u64 + 'a,
) -> impl FnMut() -> bool + 'a {
    let mut first_root_prepaid = true;
    move || {
        if std::mem::take(&mut first_root_prepaid) {
            return false;
        }
        if budget.sampled(clock()) {
            true
        } else {
            budget.progressed();
            false
        }
    }
}
fn valid_fec_symbol(layout: crate::fec::MessageLayout, block_id: u32, data_len: usize) -> bool {
    let expect = if (block_id as usize) < layout.k {
        crate::fec::block_len(layout.len, layout.block_bytes, block_id)
    } else {
        layout.block_bytes
    };
    data_len == expect
}
fn retire_inactive_fec_workers(
    slots: &mut [FecRecvSlot],
    now_ns: u64,
    grace_ns: u64,
    oldest_only: bool,
) -> u64 {
    let eligible = |s: &FecRecvSlot| {
        (matches!(s.state, FecRecvState::Worker { .. })
            || (!oldest_only
                && matches!(
                    s.state,
                    FecRecvState::SourceOnly(_) | FecRecvState::Inline(_)
                )))
            && now_ns.saturating_sub(s.last_active_ns()) > grace_ns
    };
    if oldest_only {
        if let Some(index) = slots
            .iter()
            .enumerate()
            .filter(|(_, s)| eligible(s))
            .min_by_key(|(_, s)| s.last_active_ns())
            .map(|(i, _)| i)
        {
            slots[index].state = FecRecvState::Done;
            return 1;
        }
        return 0;
    }
    let mut retired = 0;
    for slot in slots {
        if eligible(slot) {
            slot.state = FecRecvState::Done;
            slot.reservation = None;
            retired += 1;
        }
    }
    retired
}
struct FecCompletion {
    connection_key: ConnectionKey,
    package_id: u64,
    message: Vec<u8>,
    reservation: crate::receive_memory::Reservation,
    decoder_generation: std::sync::Arc<()>,
    connection_generation: std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
}
impl FecCompletion {
    fn owns(
        &self,
        slot: &FecRecvSlot,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    ) -> bool {
        self.package_id == slot.package_id
            && std::sync::Arc::ptr_eq(&self.connection_generation, budget)
            && matches!(&slot.state, FecRecvState::Worker { generation, .. } if std::sync::Arc::ptr_eq(generation, &self.decoder_generation))
    }
}
struct FecDecodeJob {
    rx: std::sync::mpsc::Receiver<(u32, Vec<u8>)>,
    decoder: crate::fec::WorkerDecoder,
    reservation: Option<crate::receive_memory::Reservation>,
    /// The unit's package id (its completion's).
    package_id: u64,
    _guard: FecWorkerGuard,
}
struct FecWorkerGuard(
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    Option<std::sync::Arc<NetworkWake>>,
);
impl Drop for FecWorkerGuard {
    fn drop(&mut self) {
        self.1.release_worker();
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        if let Some(wake) = &self.2 {
            wake.notify();
        }
    }
}
fn fec_receive_block_waking(
    slot: &mut FecRecvSlot,
    connection_key: ConnectionKey,
    package_id: u64,
    message_len: usize,
    block_bytes: usize,
    pq: bool,
    block_id: u32,
    data: &[u8],
    done_tx: &std::sync::mpsc::Sender<FecCompletion>,
    workers: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    wake: Option<std::sync::Arc<NetworkWake>>,
) -> Option<(Vec<u8>, crate::receive_memory::Reservation)> {
    use crate::fec::*;
    if matches!(slot.state, FecRecvState::Done) {
        return None;
    }
    slot.blocks_received = slot.blocks_received.saturating_add(1);
    let layout = if pq {
        MessageLayout::new_pq(message_len, block_bytes)?
    } else {
        MessageLayout::new(message_len, block_bytes)?
    };
    if !valid_fec_symbol(layout, block_id, data.len()) {
        return None;
    }
    if slot
        .params()
        .is_some_and(|p| p != (message_len, block_bytes))
    {
        return None;
    }
    if !slot.in_use() {
        let worker = layout.k > FEC_INLINE_MAX_BLOCKS;
        let ingress_bytes = fec_ingress_bytes(layout);
        let source_only = !worker && (block_id as usize) < layout.k;
        let charge = if source_only {
            SourceOnly::charge(layout)?
        } else {
            receive_memory_charge(layout, worker, ingress_bytes)?
        };
        let reservation = if !worker
            || workers.load(std::sync::atomic::Ordering::Acquire) < MAX_FEC_DECODE_WORKERS
        {
            budget.reserve(charge)
        } else {
            slot.worker_limit_refused = true;
            None
        };
        let Some(reservation) = reservation else {
            slot.admission_refused = true;
            slot.ingress_dropped += 1;
            return None;
        };
        if worker {
            if !budget.acquire_worker() {
                slot.worker_limit_refused = true;
                slot.admission_refused = true;
                slot.ingress_dropped += 1;
                return None;
            }
            let (tx, rx) = std::sync::mpsc::sync_channel::<(u32, Vec<u8>)>(ingress_slots(
                ingress_bytes,
                block_bytes,
            ));
            workers.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let guard = FecWorkerGuard(workers.clone(), budget.clone(), None);
            let generation = std::sync::Arc::new(());
            let Some(decoder) = crate::fec::WorkerDecoder::new(layout, block_id) else {
                drop(guard);
                slot.ingress_dropped += 1;
                return None;
            };
            let job = Box::new(FecDecodeJob {
                rx,
                decoder,
                reservation: Some(reservation),
                package_id,
                _guard: guard,
            });
            slot.state = FecRecvState::Worker {
                tx,
                job: Some(job),
                message_len,
                block_bytes,
                generation,
            };
        } else if source_only {
            slot.reservation = Some(reservation);
            slot.state = FecRecvState::SourceOnly(Box::new(SourceOnly::new(layout)));
        } else {
            slot.state = match MessageDecoder::with_layout(layout) {
                Some(d) => {
                    slot.reservation = Some(reservation);
                    FecRecvState::Inline(Box::new(d))
                }
                None => {
                    FecRecvState::Done
                }
            };
        }
    }
    if let FecRecvState::SourceOnly(source) = &mut slot.state {
        if (block_id as usize) < layout.k {
            let Ok((status, fresh)) = source.insert(block_id, data) else {
                return None;
            };
            if fresh {
                slot.last_block_ns = monotonic_clock_ns();
            }
            if status == DecodeStatus::Done {
                let message = std::mem::take(&mut source.output);
                slot.state = FecRecvState::Done;
                return Some((message, slot.reservation.take()?));
            }
            return None;
        }
        if source.native_failed {
            slot.ingress_dropped += 1;
            return None;
        }
        let charge = receive_memory_charge(layout, false, 0)?;
        let Some(native_reservation) = budget.reserve(charge) else {
            slot.admission_refused = true;
            slot.ingress_dropped += 1;
            return None;
        };
        let upgraded = source.decoder().and_then(|mut dec| {
            let status = dec.add(block_id, data)?;
            let message = if status == DecodeStatus::Done {
                Some(dec.recover().ok_or(DecodeError::Failed(-1))?)
            } else {
                None
            };
            Ok((dec, message))
        });
        match upgraded {
            Ok((dec, message)) => {
                slot.state = if message.is_some() {
                    FecRecvState::Done
                } else {
                    FecRecvState::Inline(Box::new(dec))
                };
                slot.reservation = Some(native_reservation);
                slot.last_block_ns = monotonic_clock_ns();
                return message.map(|m| (m, slot.reservation.take().unwrap()));
            }
            Err(_) => {
                source.native_failed = true;
                slot.ingress_dropped += 1;
                return None;
            }
        }
    }
    match &mut slot.state {
        FecRecvState::Inline(dec) => {
            slot.last_block_ns = monotonic_clock_ns();
            match dec.add(block_id, data) {
                Ok(DecodeStatus::NeedMore) => {
                    None
                }
                Err(DecodeError::BadBlock) => {
                    None
                }
                Ok(DecodeStatus::Done) => {
                    let m = dec.recover();
                    slot.state = FecRecvState::Done;
                    let r = slot.reservation.take()?;
                    m.map(|m| (m, r))
                }
                Err(DecodeError::Failed(_)) => {
                    slot.state = FecRecvState::Done;
                    slot.reservation = None;
                    None
                }
            }
        }
        FecRecvState::Worker {
            tx,
            job,
            generation,
            ..
        } => {
            match tx.try_send((block_id, data.to_vec())) {
                Ok(()) => {
                    slot.last_block_ns = monotonic_clock_ns();
                    slot.recovery_resume_ns = None;
                }
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    slot.ingress_dropped += 1
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                }
            }
            if let Some(active) = job {
                if let Ok((id, block)) = active.rx.try_recv() {
                    let r = active.decoder.add(id, &block);
                    fec_job_result(job, r, generation, connection_key, package_id, done_tx, budget);
                }
            }
            None
        }
        _ => None,
    }
}
/// Completes or drops a worker-slot decode job after `add` or `run` returned `r`.
fn fec_job_result(
    job: &mut Option<Box<FecDecodeJob>>,
    r: Result<crate::fec::DecodeStatus, crate::fec::DecodeError>,
    generation: &std::sync::Arc<()>,
    connection_key: ConnectionKey,
    package_id: u64,
    done_tx: &std::sync::mpsc::Sender<FecCompletion>,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
) {
    use crate::fec::*;
    let Some(active) = job else { return };
    match r {
        Ok(DecodeStatus::Done) => {
            if let Some(message) = active.decoder.recover() {
                let reservation = active.reservation.take().unwrap();
                let _ = done_tx.send(FecCompletion {
                    connection_key,
                    package_id,
                    message,
                    reservation,
                    decoder_generation: generation.clone(),
                    connection_generation: budget.clone(),
                });
            }
            *job = None;
        }
        Err(DecodeError::Failed(_)) => {
            *job = None;
        }
        _ => {}
    }
}
impl FecRecvSlot {
    /// A worker slot whose decoder has deferred work (PQ replay, solve, recovery) that
    /// needs no new blocks: the pump's decode service advances it.
    fn decode_pending(&self) -> bool {
        matches!(&self.state, FecRecvState::Worker { job: Some(j), .. } if j.decoder.pending())
    }
    /// Advances deferred decode work within `work`; a finished unit is sent on `done_tx`
    /// like a block-completed one. True while work remains.
    fn decode_service(
        &mut self,
        connection_key: ConnectionKey,
        done_tx: &std::sync::mpsc::Sender<FecCompletion>,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
        work: &mut crate::wirehair::EncodeBudget,
    ) -> bool {
        let FecRecvState::Worker { job, generation, .. } = &mut self.state else {
            return false;
        };
        let Some(active) = job else { return false };
        let package_id = active.package_id;
        if !active.decoder.pending() {
            return false;
        }
        let r = active.decoder.run(work);
        fec_job_result(job, r, generation, connection_key, package_id, done_tx, budget);
        self.decode_pending()
    }
}
// Largest unreliable message a receiver reassembles; a peer sending a bigger one is disconnected. u32 lengths and
// offsets fit 1 GiB; FEC kind 2 partitions it into bounded Wirehair codecs. Both ends need this limit (and kind 2
// support for messages above 64000 packets).
pub const MAX_JUMBOGRAM_LEN: usize = 1 << 30;
#[derive(Default)]
pub struct NetworkThreadPush {
    pub initiate_connections: Vec<STPAddress>,
    pub wanted_connections: Vec<(STPAddress, [u8; 64])>,
    pub send_unreliable: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
}
#[derive(Default)]
pub struct NetworkThreadPull {
    pub exchange_processing_ns: u64,
    pub current_connections: Vec<(STPAddress, [u8; 64])>,
    pub received_unreliable_messages: VecDeque<(ConnectionKey, Vec<u8>)>,
    pub send_unreliable_rejected: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
    pub send_unreliable_oversized: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
    pub send_unreliable_invalid_queue: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
    pub unreliable_send_free_bytes: Vec<(ConnectionKey, usize, u64)>,
    pub connection_stats: Vec<(ConnectionKey, ConnectionStats)>,
    pub thread_stats: NetworkThreadStats,
}
pub use crate::pump::Pump;
pub(crate) use crate::port::Endpoint;
use crate::lockfree::{
    ConnectFailure, Control, DisconnectReason, Event as RingEvent, ReceiveMaximumResult,
};
pub use crate::lockfree::{LockfreeEndpoint, RingConfig, SendQueueConfig};
use crate::lockfree::{NativeEvent, PeerSend};
use crate::port::{Port, Ready as CoreReady};
/// Pin an association to the local address its peer reached it on, the first time that is known.
fn pin_source(connection: &mut ConnectionTrackingData, destination: PacketDestination) {
    if connection.my_ip.is_unspecified() {
        connection.my_ip = destination.address;
        connection.my_interface = destination.interface;
    }
}
fn refresh_clock_ns(_port: u16) -> u64 {
    monotonic_clock_ns()
}
// Network changes (see netwatch.rs). The OS watcher is polled at the start of every pump iteration: one system call
// (an atomic on Windows) when nothing happened. A hit only schedules the per-peer check, which runs once the events
// have been quiet for NETWORK_QUIET_NS, and at most NETWORK_SETTLE_CAP_NS after the first of them. Without a
// watcher the check runs every NETWORK_FALLBACK_NS.
const NETWORK_QUIET_NS: u64 = 1_000_000_000;
const NETWORK_SETTLE_CAP_NS: u64 = 3_000_000_000;
const NETWORK_FALLBACK_NS: u64 = 5_000_000_000;
const NETWORK_WATCH_POLL_NS: u64 = 1_000_000;
#[derive(Default)]
struct LocalAddressRefresh {
    waiting: HashMap<ConnectionKey, (STPAddress, IdentityKeyPair, u64)>,
    retrying: std::collections::HashSet<ConnectionKey>,
    opened: bool,
    watch: Option<crate::netwatch::NetWatch>,
    query: Option<crate::netwatch::PathQuery>,
    // Monotonic times of the first and the latest unchecked event; 0 when no check is pending.
    first_event_ns: u64,
    last_event_ns: u64,
    next_fallback_ns: u64,
    // The watcher is read at most once per NETWORK_WATCH_POLL_NS: each read is a syscall, and a busy pump passes
    // thousands of times a second. Its events settle over far longer, so the delay is invisible.
    next_watch_poll_ns: u64,
    // The last `source_failures()` count seen; a new one makes the check due at once.
    source_failures: u64,
    addresses: Vec<crate::netwatch::LocalAddress>,
}
impl LocalAddressRefresh {
    /// Poll the watcher (opening it on first use). True on a hit.
    fn poll(&mut self, now: u64) -> bool {
        if !self.opened {
            self.opened = true;
            self.watch = crate::netwatch::NetWatch::open();
            self.query = crate::netwatch::PathQuery::open();
            self.next_fallback_ns = now.saturating_add(NETWORK_FALLBACK_NS);
            self.source_failures = source_failures();
        }
        let failures = source_failures();
        if failures != self.source_failures {
            self.source_failures = failures;
            self.check_now(now);
            return true;
        }
        let hit = match &mut self.watch {
            Some(_) if now < self.next_watch_poll_ns => false,
            Some(watch) => {
                self.next_watch_poll_ns = now.saturating_add(NETWORK_WATCH_POLL_NS);
                watch.poll()
            }
            None => now >= self.next_fallback_ns,
        };
        if !hit {
            return false;
        }
        if self.watch.is_none() {
            // The timer is the event; it needs no settling.
            self.next_fallback_ns = now.saturating_add(NETWORK_FALLBACK_NS);
            self.check_now(now);
            return true;
        }
        if self.first_event_ns == 0 {
            self.first_event_ns = now.max(1);
        }
        self.last_event_ns = now;
        true
    }
    /// Make the pending check due immediately (a send failed because its source address is gone).
    fn check_now(&mut self, now: u64) {
        self.first_event_ns = now.saturating_sub(NETWORK_SETTLE_CAP_NS).max(1);
        self.last_event_ns = self.first_event_ns;
    }
    /// The next time the pump must wake for network-change work: a pending check, or the fallback timer.
    fn network_deadline_ns(&self) -> Option<u64> {
        match (self.check_due_ns(), self.opened && self.watch.is_none()) {
            (Some(due), _) => Some(due),
            (None, true) => Some(self.next_fallback_ns),
            (None, false) => None,
        }
    }
    /// When the pending per-peer check is due, if one is pending.
    fn check_due_ns(&self) -> Option<u64> {
        if self.first_event_ns == 0 {
            return None;
        }
        Some(
            self.last_event_ns
                .saturating_add(NETWORK_QUIET_NS)
                .min(self.first_event_ns.saturating_add(NETWORK_SETTLE_CAP_NS)),
        )
    }
    /// The per-peer check. Each association pinned to a local source is examined on its own; the broken ones are
    /// torn down and remembered for a restart, every other association keeps running untouched. Returns the peers
    /// torn down, or None when the check could not run (no route/address query on this platform, or the address
    /// table could not be read: a failed lookup is never evidence of a change).
    fn check(
        &mut self,
        socket: &mut SockHandle,
        bind_ip: Option<std::net::IpAddr>,
        connections: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
        rings: &mut RingState,
        now: u64,
    ) -> Option<Vec<ConnectionKey>> {
        use crate::netwatch::{check_path, is_link_local, is_loopback, RouteAnswer};
        self.first_event_ns = 0;
        let query = self.query.as_mut()?;
        if !query.addresses(&mut self.addresses) {
            return None;
        }
        let pin = refresh_udp_send_source(socket, bind_ip, &self.addresses);
        let pins = udp_pins_source(*socket);
        let mut broken = Vec::new();
        for (peer, conn) in connections.iter() {
            // An association without a pinned source has not heard from its peer yet; the kernel picks its
            // source per send, so it follows the new route by itself.
            if conn.my_ip.is_unspecified() || is_loopback(peer.ip) {
                continue;
            }
            let route = if is_link_local(peer.ip) {
                RouteAnswer::Unknown
            } else {
                query.route(peer.ip, 0)
            };
            let mut verdict = check_path(conn.my_ip, conn.my_interface, peer.ip, &self.addresses, route);
            // Where sends cannot carry their source (cosmo on a non-Linux host, Windows without WSASendMsg) they
            // leave from the endpoint's IPv6 pin or the kernel's choice. If that is no longer the address the peer
            // knows us by, the peer drops them.
            if !pins && !verdict.broken() && !is_link_local(peer.ip) {
                let sender = match (pin, route) {
                    (Some(pin), _) if peer.ip.to_ipv4_mapped().is_none() => pin,
                    (_, RouteAnswer::Route(route)) if !route.local => route.source,
                    _ => conn.my_ip,
                };
                if !sender.is_unspecified() && sender != conn.my_ip {
                    verdict = crate::netwatch::PathVerdict::InterfaceMoved;
                }
            }
            if verdict.broken() {
                broken.push(*peer);
            }
        }
        for peer in &broken {
            self.fail(*peer, connections, rings, now);
        }
        Some(broken)
    }
    /// Tear one association down for a network change and remember it for a restart.
    fn fail(
        &mut self,
        peer: ConnectionKey,
        connections: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
        rings: &mut RingState,
        now: u64,
    ) {
        let Some(old) = connections.remove(&peer) else {
            return;
        };
        // Save only live associations and locally requested/restarted attempts. An
        // unsolicited incomplete incoming handshake is not a remembered peer.
        if old.is_connected() || rings.connects.contains_key(&peer) || self.retrying.contains(&peer) {
            let address = old.address();
            // Native established peers acquire lifecycle ownership at schedule
            // time, including when resources prevent constructing a handshake.
            if rings.peers.contains_key(&peer) {
                rings.connects.entry(peer).or_insert_with(|| address.clone());
            }
            let started = if old.is_connected() {
                now
            } else {
                old.creation_time_ns
            };
            self.waiting
                .insert(peer, (address, old.my_transport_identity_keypair.clone(), started));
        }
        // Dropping old also drops candidates, admitted sends, decoder ingress,
        // receive reservations and all cipher/counter state.
        self.retrying.remove(&peer);
        if rings.peers.remove(&peer).is_some() {
            let association = rings.close_peer(peer);
            rings.pending.push_back(NativeEvent {
                event: RingEvent::Disconnected {
                    peer,
                    reason: DisconnectReason::NetworkChanged,
                },
                association,
            });
        }
        // A pending outbound request stays: changing interfaces retries the same
        // logical connect, it is not a timeout or a cancellation.
    }
    fn expire(
        &mut self,
        now: u64,
        connections: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
        rings: &mut RingState,
    ) {
        // One logical 30-second attempt includes waiting for construction. Once
        // constructed, the core creation time carries this same original start.
        self.waiting.retain(|peer, (_, _, started)| {
            if now < started.saturating_add(30_000_000_000) {
                return true;
            }
            rings.disconnected(*peer, DisconnectReason::TimedOut);
            false
        });
        self.retrying.retain(|peer| {
            let Some(conn) = connections.get(peer) else {
                return false;
            };
            if conn.is_connected() {
                return false;
            }
            if now < conn.creation_time_ns.saturating_add(30_000_000_000) {
                return true;
            }
            connections.remove(peer);
            rings.disconnected(*peer, DisconnectReason::TimedOut);
            false
        });
    }
    fn cancel(&mut self, peer: &ConnectionKey) {
        self.waiting.remove(peer);
        self.retrying.remove(peer);
    }
}
#[derive(Default)]
struct RingState {
    peers: HashMap<ConnectionKey, [u8; 64]>,
    connects: HashMap<ConnectionKey, STPAddress>,
    pending: VecDeque<NativeEvent>,
    send_peers: HashMap<ConnectionKey, std::sync::Arc<PeerSend>>,
    scan: VecDeque<(ConnectionKey, std::sync::Arc<PeerSend>, usize)>,
    control_turn: bool,
}
fn application_receive_full(port: &Port) -> bool {
    port.native.get().is_some_and(|n| !n.events.has_space())
}
impl RingState {
    fn close_peer(&mut self, peer: ConnectionKey) -> Option<std::sync::Arc<PeerSend>> {
        let association = self.send_peers.remove(&peer);
        self.scan.retain(|(p, _, _)| *p != peer);
        if let Some(association) = &association {
            association.close();
        }
        association
    }
    fn new_peer(&mut self, port: &Port, peer: ConnectionKey) -> std::sync::Arc<PeerSend> {
        let n = port.native.get().unwrap();
        let association = PeerSend::new(n.budget.clone(), n.send_slots);
        self.send_peers.insert(peer, association.clone());
        self.scan.push_back((peer, association.clone(), 0));
        association
    }
    fn next_send(&mut self) -> Option<(ConnectionKey, std::sync::Arc<PeerSend>, usize)> {
        let (peer, association, queue) = self.scan.pop_front()?;
        self.scan.push_back((
            peer,
            association.clone(),
            (queue + 1) % association.queues.len(),
        ));
        Some((peer, association, queue))
    }
    fn connected(&mut self, port: &Port, address: STPAddress, hash: [u8; 64], magic2: u64) -> bool {
        let Some(n) = port.native.get() else {
            return true;
        };
        let peer = address.connection_key();
        if self.peers.get(&peer) == Some(&hash) {
            return true;
        }
        if !self.pending.is_empty() || !n.events.has_space() {
            n.counters
                .inbound_refused_full
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        let association = self.new_peer(port, peer);
        assert!(
            n.emit_association(
                &port.ready,
                RingEvent::Connected {
                    peer,
                    address,
                    handshake_hash: hash,
                    magic2,
                },
                Some(association)
            )
            .is_ok()
        );
        self.peers.insert(peer, hash);
        self.connects.remove(&peer);
        true
    }
    fn replaced(&mut self, port: &Port, address: STPAddress, hash: [u8; 64], magic2: u64) -> bool {
        let Some(n) = port.native.get() else {
            return true;
        };
        // Reserve bounded lifecycle ownership before the old association can be discarded.
        // A capacity-one ring is supported; Connected may wait pump-side behind Disconnected.
        if !self.pending.is_empty() || !n.events.has_space() || self.pending.try_reserve(2).is_err()
        {
            return false;
        }
        let peer = address.connection_key();
        let old = self.close_peer(peer);
        let fresh = self.new_peer(port, peer);
        self.pending.push_back(NativeEvent {
            event: RingEvent::Disconnected {
                peer,
                reason: DisconnectReason::Replaced,
            },
            association: old,
        });
        self.pending.push_back(NativeEvent {
            event: RingEvent::Connected {
                peer,
                address,
                handshake_hash: hash,
                magic2,
            },
            association: Some(fresh),
        });
        self.peers.insert(peer, hash);
        self.connects.remove(&peer);
        self.flush(port);
        true
    }
    /// Report a pending connect as failed with a specific reason (the following
    /// `disconnected` then finds no pending connect and reports nothing more).
    fn connect_failed(&mut self, peer: ConnectionKey, reason: ConnectFailure) {
        if let Some(address) = self.connects.remove(&peer) {
            self.pending
                .push_back(RingEvent::ConnectFailed { address, reason }.into());
        }
    }
    fn disconnected(&mut self, peer: ConnectionKey, reason: DisconnectReason) {
        if self.peers.remove(&peer).is_some() {
            let association = self.close_peer(peer);
            self.pending.push_back(NativeEvent {
                event: RingEvent::Disconnected { peer, reason },
                association,
            });
        }
        if let Some(address) = self.connects.remove(&peer) {
            // An explicit disconnect silently retires an unfinished attempt. Do
            // not retract an outcome already committed to the ordered stream.
            if reason != DisconnectReason::Local {
                self.pending.push_back(
                    RingEvent::ConnectFailed {
                        address,
                        reason: ConnectFailure::TimedOut,
                    }
                    .into(),
                );
            }
        }
    }
    fn message(&self, port: &Port, peer: ConnectionKey, data: Vec<u8>) {
        let n = port.native.get().unwrap();
        if !self.peers.contains_key(&peer) {
            return;
        }
        if self
            .pending
            .iter()
            .any(|event| matches!(&event.event, RingEvent::Connected { peer: p, .. } if *p == peer))
            || n.emit(&port.ready, RingEvent::Message { peer, data })
                .is_err()
        {
            n.counters
                .receive_dropped_full
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            n.counters
                .received
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    fn flush(&mut self, port: &Port) {
        let n = port.native.get().unwrap();
        for _ in 0..32 {
            if !n.events.has_space() {
                break;
            }
            let Some(event) = self.pending.pop_front() else {
                break;
            };
            assert!(
                n.emit_association(&port.ready, event.event, event.association)
                    .is_ok()
            );
        }
    }
}
impl Drop for RingState {
    fn drop(&mut self) {
        for association in self.send_peers.values() {
            association.close();
        }
    }
}
struct NetworkExit(std::sync::Arc<Port>);
impl Drop for NetworkExit {
    fn drop(&mut self) {
        self.0
            .exited
            .store(true, std::sync::atomic::Ordering::Release);
        self.0.ready.notify();
    }
}
/// Named-field constructor arguments. A pump starts with no identities: listen with
/// `LockfreeEndpoint::try_listen` and connect with `LockfreeEndpoint::try_connect(&from, ..)`.
pub struct PumpConfig {
    pub port: u16,
    pub max_pps: Option<u64>,
    pub send_buffer_params: (u32, u32, u32),
    pub max_message_size: usize,
    pub options: NetworkThreadOptions,
}
pub fn new(config: PumpConfig) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        config.port,
        config.max_pps,
        config.send_buffer_params,
        config.max_message_size,
        config.options,
    )
}
pub fn new_pump(
    port: u16,
    max_pps: Option<u64>,
    bounds: (u32, u32, u32),
    maximum: usize,
) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(port, max_pps, bounds, maximum, Default::default())
}
pub fn new_pump_with_options(
    port: u16,
    max_pps: Option<u64>,
    bounds: (u32, u32, u32),
    maximum: usize,
    options: NetworkThreadOptions,
) -> (Pump, LockfreeEndpoint) {
    let rings = options.rings;
    let send_queue = options.send_queue.clone();
    let (pump, endpoint) =
        new_reference_pump_with_options(port, max_pps, bounds, maximum, options);
    (pump, endpoint.into_rings(rings, send_queue))
}
pub(crate) fn new_reference_pump(
    my_port: u16,
    max_pps: Option<u64>,
    send_buffer_params: (u32, u32, u32),
    max_message_size: usize,
) -> (Pump, Endpoint) {
    new_reference_pump_with_options(
        my_port,
        max_pps,
        send_buffer_params,
        max_message_size,
        NetworkThreadOptions::default(),
    )
}
#[derive(Debug, Clone, Copy)]
pub(crate) struct CongestionPolicy {
    pub beta: f64,
    pub recovery_rtts: u64,
    pub rate_rp: f64,
    pub rate_pg: f64,
    pub rate_gs: f64,
    pub time_pg: f64,
    pub time_gs: f64,
    pub loss_threshold: u64,
    pub loss_timeout_rtts: f64,
    pub event_guard_rtts: f64,
    pub initial_rate_upps: u64,
    pub max_growth_uppsps: f64,
    pub relative_growth_per_rtt: f64,
}
#[derive(Debug, Clone)]
pub struct NetworkThreadOptions {
    /// Owned application IDs in client preference order, also the responder's
    /// supported set. Must contain 1..=64 distinct nonzero IDs; a Noise IK
    /// connect with more than 32 fails (ConnectFailed InvalidAddress); pqIK3 offers
    /// up to 64. Defaults to Crosslink.
    /// Captured at construction and retained across replacements/source refreshes.
    pub application_protocols: Vec<u64>,
    /// The only startup option: advisory network bytes/s (including 48 B
    /// IPv6+UDP overhead) for the startup shoulder. `None` resolves at
    /// construction to `DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND`
    /// (131_072_000 = 125 MiB/s); `Some(n)` overrides it; `Some(0)` is
    /// explicitly unknown (no shoulder). A shoulder hint, not a cap.
    pub expected_send_bytes_per_second: Option<u64>,
    pub rings: RingConfig,
    pub send_queue: SendQueueConfig,
    pub send_queue_count: usize,
    /// Optional packet-rate caps in both directions; all unlimited by default.
    pub rate_limits: RateLimits,
    pub receive_memory: Option<std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>>,
    pub bind_ip: Option<std::net::IpAddr>,
    /// pqIK3 key cache, reassembly and KeyFetch limits; used only with a
    /// `CONNECT_MAGIC1_PQ3` keypair.
    pub pq: PqOptions,
    /// Initial receive admission maximum, in bytes, of every new association
    /// (fresh, restart, replacement) until `Control::SetReceiveMaximum`
    /// changes that association's. `None` (default) is `max_message_size`;
    /// must be `1..=max_message_size` (after its 1 GiB clamp). Receive memory
    /// stays sized by `max_message_size`, the ceiling.
    pub receive_maximum: Option<usize>,
}
impl Default for NetworkThreadOptions {
    fn default() -> Self {
        Self {
            application_protocols: DEFAULT_APPLICATION_PROTOCOLS.to_vec(),
            expected_send_bytes_per_second: None,
            rings: RingConfig::default(),
            send_queue: SendQueueConfig::default(),
            send_queue_count: 1,
            rate_limits: RateLimits::default(),
            receive_memory: None,
            bind_ip: None,
            pq: PqOptions::default(),
            receive_maximum: None,
        }
    }
}
/// Construction path for every new sending association of a pump: resolves the
/// optional startup hint (`None` -> default, `Some(n)` -> n, including 0).
pub(crate) fn new_connected_with_startup(
    expected_send_bytes_per_second: Option<u64>,
    max_pps: Option<u64>,
    cipher: Option<ConnectionCipherTriplet>,
    magic1: u64,
    magic2: u64,
    now: u64,
) -> ConnectionState {
    let mut connection = new_connection_state_connected(cipher, magic1, magic2, now);
    if let ConnectionState::Connected(state) = &mut connection {
        let hint =
            expected_send_bytes_per_second.unwrap_or(DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND);
        state.startup = crate::startup::Startup::new(now, hint, max_pps);
        // pqIK3 starts at the handshake datagram size instead of MIN_TU: every Connected for
        // pqIK3 (fresh, replacement or self-migration) is created only after this endpoint's own
        // sending direction carried 448-byte handshake datagrams. The initiator holds a complete
        // ServerHello, which the responder sends only for a complete ClientHello (C->S); the
        // responder holds the initiator's first AEAD-valid packet, which needs the complete
        // ServerHello (S->C). MIN_TU stays the floor for probing, failed probes and recovery.
        if magic1 == CONNECT_MAGIC1_PQ3 && state.current_tu == crate::mtu_recovery::MIN_TU {
            state.current_tu = PQ_HANDSHAKE_TU;
        }
    }
    connection
}
/// Initial TU of a pqIK3 connection: the size of every pqIK3 handshake datagram.
pub(crate) const PQ_HANDSHAKE_TU: u64 = crate::pq_wire::PQ_DATAGRAM_SIZE as u64;
const _: () = assert!(
    PQ_HANDSHAKE_TU > crate::mtu_recovery::MIN_TU
        && PQ_HANDSHAKE_TU < crate::mtu_recovery::STARTUP_TU
        && PQ_HANDSHAKE_TU <= ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64
);
/// `max_message_size` is required local application configuration in both directions, clamped to 1 GiB. Oversized
/// submissions return in `send_unreliable_oversized`. Both applications must configure compatible limits; no
/// negotiation is added. Panics synchronously if its receive cap plus bookkeeping cannot fit the budget.
pub(crate) fn new_reference_pump_with_options(
    my_port: u16,
    max_pps: Option<u64>,
    send_buffer_params: (u32, u32, u32),
    max_message_size: usize,
    options: NetworkThreadOptions,
) -> (Pump, Endpoint) {
    assert!(
        validate_application_protocols(&options.application_protocols),
        "application_protocols must contain 1..=64 distinct nonzero IDs"
    );
    let application_protocols = options.application_protocols;
    let expected_send_bytes_per_second = options.expected_send_bytes_per_second;
    // Runtime-changeable through `Control::SetRateLimits`. The constructor's
    // `max_pps` stays a fixed bound: a runtime change never lifts it.
    let mut rate_limits = options.rate_limits;
    let constructor_max_pps = max_pps;
    let mut max_pps = rate_limits.out_per_connection_with(constructor_max_pps);
    let new_connected = move |max_pps, cipher, magic1, magic2, now| {
        new_connected_with_startup(
            expected_send_bytes_per_second,
            max_pps,
            cipher,
            magic1,
            magic2,
            now,
        )
    };
    let bind_ip = options.bind_ip;
    let pq_options = options.pq;
    let send_queue_count = options.send_queue_count;
    assert!(
        (1..=64).contains(&send_queue_count),
        "send_queue_count must be 1..=64"
    );
    static DEFAULT_RECEIVE_MEMORY: std::sync::OnceLock<
        std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    > = std::sync::OnceLock::new();
    let receive_memory = options.receive_memory.unwrap_or_else(|| {
        DEFAULT_RECEIVE_MEMORY
            .get_or_init(|| std::sync::Arc::new(Default::default()))
            .clone()
    });
    let max_message_size = max_message_size.min(MAX_JUMBOGRAM_LEN);
    let receive_maximum = options.receive_maximum.unwrap_or(max_message_size);
    assert!(
        options.receive_maximum.is_none() || (1..=max_message_size).contains(&receive_maximum),
        "receive_maximum must be 1..=max_message_size ({max_message_size})"
    );
    let connection_receive_limit = ReceiveLimit {
        ik: receive_connection_memory_limit(max_message_size, send_queue_count)
            .expect("receive cap arithmetic overflow"),
        pq: receive_connection_memory_limit_pq(max_message_size, send_queue_count)
            .expect("receive cap arithmetic overflow"),
    };
    // Only the IK cap is asserted against the process budget (unchanged). A larger PQ cap is still safe: admission
    // charges the shared process budget and refuses what does not fit.
    assert!(
        connection_receive_limit
            .ik
            .checked_add(RECEIVE_CONNECTION_BYTES)
            .is_some_and(|n| n <= receive_memory.limit()),
        "max_message_size={max_message_size} with {send_queue_count} queues requires {} receive bytes plus connection bookkeeping; process budget is {}",
        connection_receive_limit.ik,
        receive_memory.limit()
    );
    let cc = crate::ship::CC;
    socket_setup();
    monotonic_clock_setup();
    let socket =
        setup_and_bind_udp_socket_on(my_port, bind_ip).expect("Failed to bind socket, try again.");
    let inner = Port::new(max_message_size, send_queue_count);
    let thread_inner = inner.clone();
    {
        let exit = NetworkExit(thread_inner.clone());
        struct SocketOwner(SockHandle);
        impl Drop for SocketOwner {
            fn drop(&mut self) {
                unsafe {
                    self.0.close();
                }
            }
        }
        let mut socket_owner = SocketOwner(socket);
        let mut packet_memory_encrypted = new_packet_memory();
        let mut packet_memory_recv = new_packet_memory();
        let mut packet_memory_send = new_packet_memory();
        let mut receive_queue = ReceiveQueue::default();
        let (mut fec_done_tx, mut fec_done_rx) = std::sync::mpsc::channel::<FecCompletion>();
        // Connections with deferred FEC decode work (FecRecvSlot::decode_pending).
        let mut fec_decode_due: Vec<ConnectionKey> = Vec::new();
        // PQ segment roots with a joinable unit still being copied in (segment_flush_pending).
        let mut segment_flush_due: Vec<(ConnectionKey, u64)> = Vec::new();
        let fec_workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut fec_sweep_ns = 0;
        let authenticated_peer_liveness = true;
        let mut receive_queue_report_time_ns = 0u64;
        let mut thread_stats = NetworkThreadStats::default();
        let mut last_loop_start_ns = 0u64;
        let mut kernel_drops_read_ns = 0u64;
        let mut cpu_read_ns = 0u64;
        let mut network_cpu = (0u64, 0u64);
        let mut connections_map = HashMap::<ConnectionKey, ConnectionTrackingData>::new();
        let mut out_total = OutTotal::default();
        // The pool window (`pool_window`) and its pump-wide send gate, and the connection
        // that took the gate's last packet: the next service pass starts after it.
        let mut pool_win = pool_window::Window::new(network_charge(1500));
        let mut pool_gate = PoolGate::default();
        let mut gate_last = None::<ConnectionKey>;
        // Bytes acknowledged pump-wide (wire size), cumulative: the window's growth signal.
        let mut pool_acked_bytes = 0u64;
        // The pooled predicate (>= 2 connections data-active), set once per service pass, and
        // its value in the previous pass (the pool dissolves on the edge).
        let mut pool_pooled = false;
        let mut pool_was_pooled = false;
        let mut in_total = ReceiveCap::default();
        let mut ready_peers = HashMap::new();
        let mut ring_state = RingState::default();
        let mut replacement_work = ReplacementRate::default();
        // Inbound Noise ClientHellos waiting for their handshake (hello_backlog).
        let mut hellos = hello_backlog::HelloBacklog::default();
        let mut replacement_responses = ReplacementRate::default();
        let mut pq_pump = PqPump::new(&pq_options, monotonic_clock_ns());
        let pq_migration_interval_ns =
            u64::try_from(pq_options.self_migration_interval.as_nanos()).unwrap_or(u64::MAX).max(1);
        let pq_migration_timeout_ns =
            u64::try_from(pq_options.self_migration_timeout.as_nanos()).unwrap_or(u64::MAX).max(1);
        // Identities admitted by try_listen (LockfreeEndpoint); none at construction.
        let mut listen_table = ListenTable::new();
        let mut receive_notified = false;
        let mut ready_used = 0usize;
        let mut receive_round = 0usize;
        let mut receiving = true;
        let mut send_keys = VecDeque::<ConnectionKey>::new();
        let mut pump_idle = PumpIdle::default();
        let mut walk_keys = Vec::<ConnectionKey>::new();
        let mut views = Vec::<pool_window::View>::new();
        let mut fec_sweep_keys = VecDeque::<ConnectionKey>::new();
        let mut fec_sweep_root_index = 0usize;
        let mut active_wait = None::<std::time::Instant>;
        let mut rx_moderation = RxModeration::default();
        // End of a receive-moderation hold for the pending active wait.
        let mut rx_hold = None::<std::time::Instant>;
        let mut wake_hint = Some(std::time::Instant::now());
        let mut pending_receive = None;
        let mut refresh = LocalAddressRefresh::default();
        let mut service_call = 0u64;
        let run = move |mut budget: crate::pump::Deadline| {
            service_call = service_call.wrapping_add(1);
            let service_entered_ns = monotonic_clock_ns();
            let mut socket = socket_owner.0;
            let caller_deadline = budget.instant;
            // Ties the socket and exit owners to the service closure without holding a borrow.
            let _ = (&exit, &socket_owner);
            if !budget.work_allowed {
                return wake_hint;
            }
            loop {
                let network_now = monotonic_clock_ns();
                if refresh.poll(network_now) {
                    if let Some(n) = thread_inner.native.get() {
                        n.counters
                            .network_events
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                if refresh.check_due_ns().is_some_and(|due| network_now >= due) {
                    let checked = refresh.check(
                        &mut socket_owner.0,
                        bind_ip,
                        &mut connections_map,
                        &mut ring_state,
                        network_now,
                    );
                    socket = socket_owner.0;
                    // A network check may tear down or re-pin any connection.
                    pump_idle.wake_all();
                    if let Some(broken) = checked {
                        if let Some(n) = thread_inner.native.get() {
                            n.counters
                                .network_checks
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            n.counters
                                .network_teardowns
                                .fetch_add(broken.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                        if !broken.is_empty() {
                            for peer in &broken {
                                receive_queue.discard_peer(*peer);
                                ready_peers.remove(peer);
                            }
                            wake_hint = Some(std::time::Instant::now());
                            thread_inner.transport_ready();
                            if thread_inner.native.get().is_some() {
                                ring_state.flush(&thread_inner);
                            }
                        }
                    }
                }
                if let Some(until) = active_wait {
                    // Active work: wait for the socket (ACK or data), an application or
                    // worker notify, or the pacer/timer deadline `until`, whichever is first.
                    // Not skipped for a pending request: admission can stay backpressured
                    // while sending, and `until` is at most ACTIVE_RETRY_NS unless every
                    // active peer is pacing-limited.
                    thread_stats.waits += 1;
                    let hold = rx_hold.take().map(|h| h.min(until));
                    thread_inner.wake.wait_for(
                        socket,
                        hold.unwrap_or(until)
                            .saturating_duration_since(std::time::Instant::now())
                            .min(
                                caller_deadline
                                    .saturating_duration_since(std::time::Instant::now()),
                            ),
                        hold.is_none(),
                    );
                    let now = std::time::Instant::now();
                    if now >= caller_deadline {
                        if now >= until && budget.unit_owed() {
                            active_wait = None;
                        } else if !(budget.command_owed() && thread_inner.has_request()) {
                            return Some(until);
                        }
                    } else {
                        active_wait = None;
                    }
                }
                if budget.expired() {
                    return wake_hint;
                }
                if thread_inner.stop.load(std::sync::atomic::Ordering::Acquire) {
                    connections_map.clear();
                    for association in ring_state.send_peers.values() {
                        association.close();
                    }
                    return None;
                }
                {
                    let t = monotonic_clock_ns();
                    if budget.sampled(t) {
                        return wake_hint;
                    }
                    if last_loop_start_ns != 0 {
                        let gap = t.saturating_sub(last_loop_start_ns);
                        thread_stats.max_loop_gap_ns = thread_stats.max_loop_gap_ns.max(gap);
                        if gap > 1_000_000 {
                            thread_stats.loop_gaps_over_1ms += 1;
                        }
                        if gap > 10_000_000 {
                            thread_stats.loop_gaps_over_10ms += 1;
                        }
                        if gap > 100_000_000 {
                            thread_stats.loop_gaps_over_100ms += 1;
                        }
                    }
                    last_loop_start_ns = t;
                    thread_stats.loop_iterations += 1;
                }
                if !budget.command_owed()
                    && thread_inner.has_request()
                    && std::time::Instant::now() >= caller_deadline
                {
                    return wake_hint;
                }
                if let Some(n) = thread_inner.native.get() {
                    ring_state.flush(&thread_inner);
                    for scan_index in 0..if active_wait.is_some() { 1 } else { 32 } {
                        if (scan_index != 0 || !budget.command_owed())
                            && std::time::Instant::now() >= caller_deadline
                        {
                            break;
                        }
                        let mut ring_admitted = false;
                        let prefer_control = ring_state.control_turn
                            || n.budget.pending.load(std::sync::atomic::Ordering::Acquire) == 0;
                        ring_state.control_turn = !ring_state.control_turn;
                        if ring_state.pending.is_empty() && prefer_control {
                            if let Some(control) = unsafe { n.control.pop() } {
                                n.input_drained(&thread_inner.ready, true);
                                let control_seq = listen_table.next_seq();
                                listen_table.sweep(&n.listen_min_seq);
                                pump_idle.wake_all();
                                match control {
                                    Control::Listen(request) => {
                                        listen_table.install(control_seq, request, &n.listen_min_seq);
                                    }
                                    Control::Connect { from, address } => {
                                        let peer = address.connection_key();
                                        if connections_map.contains_key(&peer)
                                            || refresh.waiting.contains_key(&peer)
                                        {
                                            // The existing association/restart owns its lifecycle
                                            // and timers. Still account for this control admission
                                            // through the shared tail below.
                                        } else if from.magic1 == address.magic1
                                            && from.public != address.key
                                        {
                                            connect_to_endpoint_with_protocols(
                                                &mut connections_map,
                                                &from,
                                                &address,
                                                send_buffer_params,
                                                send_queue_count,
                                                &receive_memory,
                                                connection_receive_limit,
                                                max_message_size,
                                                &application_protocols,
                                                listen_table.static_key(&from),
                                            );
                                            if connections_map.contains_key(&peer) {
                                                ring_state.connects.insert(peer, address);
                                            } else {
                                                ring_state.pending.push_back(
                                                    RingEvent::ConnectFailed {
                                                        address,
                                                        reason: ConnectFailure::InvalidAddress,
                                                    }
                                                    .into(),
                                                );
                                            }
                                        } else {
                                            ring_state.pending.push_back(
                                                RingEvent::ConnectFailed {
                                                    address,
                                                    reason: ConnectFailure::InvalidAddress,
                                                }
                                                .into(),
                                            );
                                        }
                                    }
                                    Control::Disconnect(peer) => {
                                        refresh.cancel(&peer);
                                        connections_map.remove(&peer);
                                        ring_state.disconnected(peer, DisconnectReason::Local);
                                    }
                                    Control::DisconnectAssociation {
                                        peer,
                                        handshake_hash,
                                    } => {
                                        // Only the association the application named: a
                                        // replacement/restart since publishes a new hash.
                                        if ring_state.peers.get(&peer) == Some(&handshake_hash) {
                                            refresh.cancel(&peer);
                                            connections_map.remove(&peer);
                                            ring_state
                                                .disconnected(peer, DisconnectReason::Local);
                                        }
                                    }
                                    Control::SetReceiveMaximum {
                                        peer,
                                        handshake_hash,
                                        bytes,
                                        token,
                                    } => {
                                        let result = match connections_map.get_mut(&peer) {
                                            _ if bytes == 0 || bytes > max_message_size => {
                                                ReceiveMaximumResult::Invalid
                                            }
                                            Some(conn)
                                                if conn.is_connected()
                                                    && ring_state.peers.contains_key(&peer) =>
                                            {
                                                if conn.handshake_hash != handshake_hash
                                                    || ring_state.peers.get(&peer)
                                                        != Some(&handshake_hash)
                                                {
                                                    ReceiveMaximumResult::StaleAssociation
                                                } else {
                                                    conn.receive_index.maximum = bytes;
                                                    ReceiveMaximumResult::Applied
                                                }
                                            }
                                            _ => ReceiveMaximumResult::UnknownPeer,
                                        };
                                        ring_state.pending.push_back(
                                            RingEvent::ReceiveMaximum {
                                                peer,
                                                handshake_hash,
                                                bytes,
                                                token,
                                                result,
                                            }
                                            .into(),
                                        );
                                    }
                                    Control::SetRateLimits(limits) => {
                                        rate_limits = limits;
                                        max_pps = limits
                                            .out_per_connection_with(constructor_max_pps);
                                        for conn in connections_map.values_mut() {
                                            if let ConnectionState::Connected(state) =
                                                &mut conn.connection_state
                                            {
                                                state.startup.max_pps = max_pps;
                                            }
                                        }
                                    }
                                }
                                ring_admitted = true;
                            }
                        }
                        if !ring_admitted
                            && n.budget.pending.load(std::sync::atomic::Ordering::Acquire) != 0
                        {
                            if let Some((peer, association, queue)) = ring_state.next_send() {
                                if let Some(lane) = association.queues[queue].get() {
                                    if let Some(message) = unsafe { lane.ring.peek() } {
                                        let fits = connections_map
                                            .get_mut(&peer)
                                            .filter(|c| c.is_connected())
                                            .is_some_and(|conn| {
                                                message.payload.len() as u64
                                                    <= conn.unreliable_send_buffer.queues[queue]
                                                        .free_bytes()
                                            });
                                        if fits {
                                            let message = unsafe { lane.ring.pop() }.unwrap();
                                            pump_idle.wake(&peer);
                                            n.budget
                                                .pending
                                                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                                            n.budget.released();
                                            let buf = &mut connections_map
                                                .get_mut(&peer)
                                                .unwrap()
                                                .unreliable_send_buffer;
                                            buf.queues[queue].queued_ledger.admit(message.charge);
                                            let rejected = buf.submit_classified_messages(
                                                queue,
                                                vec![(message.class, message.payload)],
                                            );
                                            assert!(
                                                rejected.is_empty(),
                                                "peeked credit must admit the lane head"
                                            );
                                            if let ConnectionState::Connected(state) = &mut connections_map
                                                .get_mut(&peer).unwrap().connection_state {
                                                state.recovery.application_activity();
                                            }
                                            n.counters
                                                .sent
                                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            ring_admitted = true;
                                        } else {
                                            n.counters
                                                .send_head_blocked
                                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        }
                        // The cooperative allowance is one candidate scan, not one successful
                        // admission: empty and credit-blocked lanes consume it too.
                        budget.admitted();
                        if !ring_admitted
                            && n.budget.pending.load(std::sync::atomic::Ordering::Acquire) == 0
                        {
                            break;
                        }
                    }
                    if let Some(until) = active_wait {
                        return Some(until);
                    }
                }
                if let Some((mut req, disconnect)) = thread_inner.take_request() {
                    budget.admitted();
                    // The exchange may reach any connection (sends, connects, kills).
                    pump_idle.wake_all();
                    if let Some(peer) = disconnect {
                        refresh.cancel(&peer);
                        connections_map.remove(&peer);
                    }
                    let exchange_started = std::time::Instant::now();
                    let current_time_now_ns = monotonic_clock_ns();
                    if thread_inner.is_reference() {
                        connections_map.retain(|key, value| {
                            let stp_address = value.address();
                            if value.creation_time_ns + 30_000_000_000 < current_time_now_ns
                                && req
                                    .wanted_connections
                                    .iter()
                                    .position(|(x, _)| x == &stp_address)
                                    .is_none()
                                && value.is_connected()
                            {
                                println!(
                                    "############################# KILLING CONNECTION {:?}",
                                    value
                                );
                                refresh.retrying.remove(key);
                                return false;
                            }
                            true
                        });
                    }
                    for w in &req.initiate_connections {
                        // The reference exchange names no local identity: connect from the
                        // first listening identity with the address's magic1.
                        let Some(keypair) = listen_table
                            .active(None)
                            .find(|kp| kp.magic1 == w.magic1)
                            .cloned()
                        else {
                            continue;
                        };
                        if listen_table.active(None).any(|kp| kp.public == w.key) {
                            continue;
                        }
                        let key = ConnectionKey {
                            ip: w.ip,
                            port: w.port,
                            key_15_bits: load_u16(&w.key[0..2]) << 1,
                        };
                        if connections_map.contains_key(&key) || refresh.waiting.contains_key(&key)
                        {
                            continue;
                        }
                        connect_to_endpoint_with_protocols(
                            &mut connections_map,
                            &keypair,
                            w,
                            send_buffer_params,
                            send_queue_count,
                            &receive_memory,
                            connection_receive_limit,
                            max_message_size,
                            &application_protocols,
                            listen_table.static_key(&keypair),
                        );
                        if connections_map.contains_key(&key) {
                            refresh.retrying.insert(key);
                        }
                    }
                    let mut resp = NetworkThreadPull::default();
                    req.send_unreliable
                        .sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
                    let mut i = 0;
                    while i < req.send_unreliable.len() {
                        let key = req.send_unreliable[i].0;
                        let queue = req.send_unreliable[i].1;
                        let mut j = i;
                        while j < req.send_unreliable.len()
                            && req.send_unreliable[j].0 == key
                            && req.send_unreliable[j].1 == queue
                        {
                            j += 1;
                        }
                        let mut batch = Vec::with_capacity(j - i);
                        while i < j {
                            let (dscp, message) = (
                                req.send_unreliable[i].2,
                                std::mem::take(&mut req.send_unreliable[i].3),
                            );
                            if message.len() > max_message_size {
                                resp.send_unreliable_oversized
                                    .push((key, queue, dscp, message));
                            } else {
                                batch.push((dscp, message));
                            }
                            i += 1;
                        }
                        let rejected = if let Some(tracking_data) = connections_map.get_mut(&key) {
                            if queue >= tracking_data.unreliable_send_buffer.queues.len() {
                                resp.send_unreliable_invalid_queue.extend(
                                    batch.into_iter().map(|(dscp, m)| (key, queue, dscp, m)),
                                );
                                continue;
                            }
                            if !tracking_data.is_connected() {
                                batch
                            } else {
                                let count = batch.len();
                                let rejected = tracking_data
                                    .unreliable_send_buffer
                                    .submit_classified_messages(queue, batch);
                                if rejected.len() < count {
                                    if let ConnectionState::Connected(state) = &mut tracking_data.connection_state {
                                        state.recovery.application_activity();
                                    }
                                }
                                rejected
                            }
                        } else {
                            batch
                        };
                        resp.send_unreliable_rejected
                            .extend(rejected.into_iter().map(|(dscp, m)| (key, queue, dscp, m)));
                    }
                    if thread_inner.wants_stats() {
                        resp.unreliable_send_free_bytes = connections_map
                            .iter_mut()
                            .flat_map(|(key, value)| {
                                value
                                    .unreliable_send_buffer
                                    .free_bytes()
                                    .into_iter()
                                    .enumerate()
                                    .map(|(q, bytes)| (*key, q, bytes))
                            })
                            .collect();
                        if current_time_now_ns.saturating_sub(cpu_read_ns) >= 100_000_000 {
                            cpu_read_ns = current_time_now_ns;
                            #[cfg(target_os = "linux")]
                            if let Some(cpu) = crate::platform::sys::thread_cpu_time_us() {
                                network_cpu = cpu;
                            }
                        }
                        resp.connection_stats = connections_map
                            .iter()
                            .filter_map(|(key, value)| match &value.connection_state {
                                ConnectionState::Connected(c) => {
                                    let mut st = c.stats;
                                    st.cc_app_limited = c.is_app_limited;
                                    st.cc_out_total_limited = c.out_share.held;
                                    {
                                        (
                                            st.rand_bg_packets,
                                            st.rand_bg_lost,
                                            st.rand_p_ppm,
                                            st.rand_p_base_ppm,
                                        ) = crate::target_validation::rand_counters(
                                            &c.target_state,
                                        );
                                        st.risk_trace = crate::target_validation::risk_trace(&c.target_state);
                                    }
                                    for q in &value.unreliable_send_buffer.queues {
                                        st.slipstream.merge(q.slipstream_info);
                                        st.category_bonus_messages += q.category_bonus_messages;
                                        st.category_bonus_repairs += q.category_bonus_repairs;
                                        st.event_repair.merge(q.event_info());
                                        st.budget_base.merge(*q.budget_sink.lock().unwrap());
                                    }
                                    st.startup_retain =
                                        value.unreliable_send_buffer.startup_retain_info();
                                    st.event_repair.accepted_dropped += c.accepted_cc_dropped;
                                    st.event_repair.missing_anchor += c.accepted_cc_missing_anchor;
                                    st.fec_decode_peak_workers =
                                        value.receive_budget.worker_peak() as u64;
                                    st.seq_numbers_used = c.send_sequence_number;
                                    st.udp_payload_tu = c.current_tu;
                                    st.startup_rtt_ns = c.startup.rtt_ns;
                                    st.startup_active_time_ns = c.startup.progress_ns;
                                    c.delay.snapshot(&mut st);
                                    st.network_cpu_user_us = network_cpu.0;
                                    st.network_cpu_sys_us = network_cpu.1;
                                    c.rx_tracker.provisional_bursts(&mut st);
                                    if let Some(a) = &value.unreliable_send_buffer.fec_adaptive {
                                        st.fec_loss_estimate = a.p;
                                        st.fec_last_loss_sample = a.tracker.last_sample();
                                    }
                                    Some((*key, st))
                                }
                                _ => None,
                            })
                            .collect();
                        if current_time_now_ns.saturating_sub(kernel_drops_read_ns) >= 100_000_000 {
                            kernel_drops_read_ns = current_time_now_ns;
                            thread_stats.kernel_rx_drops = udp_socket_kernel_rx_drops(socket);
                        }
                        thread_stats.recv_queue_dropped_messages =
                            receive_queue.dropped_messages_total;
                        resp.thread_stats = thread_stats;
                    }
                    if thread_inner.wants_snapshot() {
                        resp.current_connections = connections_map
                            .iter()
                            .filter_map(|(key, value)| {
                                if value.is_connected() {
                                    Some((value.address().clone(), value.handshake_hash))
                                } else {
                                    None
                                }
                            })
                            .collect();
                        resp.received_unreliable_messages = receive_queue.take();
                        receive_notified = false;
                        ready_used = connections_map
                            .values()
                            .flat_map(|c| &c.unreliable_send_buffer.queues)
                            .map(|q| q.queue_bytes_filled as usize)
                            .sum();
                    }
                    if !thread_inner.is_reference() && !resp.send_unreliable_rejected.is_empty() {
                        ready_used = connections_map
                            .values()
                            .flat_map(|c| &c.unreliable_send_buffer.queues)
                            .map(|q| q.queue_bytes_filled as usize)
                            .sum();
                    }
                    resp.exchange_processing_ns =
                        exchange_started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                    thread_inner.publish(resp);
                } else {
                    refresh.expire(
                        refresh_clock_ns(my_port),
                        &mut connections_map,
                        &mut ring_state,
                    );
                    if let Some((&peer, (address, identity, started))) =
                        refresh.waiting.iter().next()
                    {
                        if budget.sampled(monotonic_clock_ns()) {
                            return Some(std::time::Instant::now());
                        }
                        connect_to_endpoint_with_protocols(
                            &mut connections_map,
                            identity,
                            address,
                            send_buffer_params,
                            send_queue_count,
                            &receive_memory,
                            connection_receive_limit,
                            max_message_size,
                            &application_protocols,
                            listen_table.static_key(identity),
                        );
                        budget.progressed();
                        pump_idle.wake(&peer);
                        if let Some(conn) = connections_map.get_mut(&peer) {
                            // Timing metadata only: no old transport state crosses the reset.
                            // Waiting or another source change cannot grant a fresh 30 seconds.
                            conn.creation_time_ns = *started;
                            refresh.waiting.remove(&peer);
                            refresh.retrying.insert(peer);
                            // One fresh handshake construction is a cooperative unit.
                            // Return through the normal deadline check before the next.
                            continue;
                        }
                        // A still-accounted old decoder or another pump can temporarily
                        // consume the process budget. Keep the remembered peer for retry.
                    }
                    let mut should_sleep = true;
                    while receiving && receive_round < MAX_RECV_PACKETS_PER_TICK {
                        if budget.expired() {
                            return Some(std::time::Instant::now());
                        }
                        let (packet, destination) = if let Some(pending) = pending_receive.take() {
                            pending
                        } else {
                            let mut destination = PacketDestination::default();
                            match udp_recv_with_destination(
                                socket,
                                &mut packet_memory_encrypted[..],
                                &mut destination,
                            ) {
                                Ok(packet) => {
                                    if budget.sampled(packet.6) {
                                        pending_receive = Some((packet, destination));
                                        return Some(std::time::Instant::now());
                                    }
                                    (packet, destination)
                                }
                                Err(_) => break,
                            }
                        };
                        receive_round += 1;
                        budget.progressed();
                        let (
                            buf_len,
                            other_ip_addr,
                            other_port,
                            ecn_marked,
                            ecn_enabled,
                            service_class,
                            timestamp_ns,
                        ) = packet;
                        if buf_len < 6 {
                            continue;
                        }
                        should_sleep = false;
                        let first_six_bytes = load_u48(&packet_memory_encrypted[0..6]);
                        if first_six_bytes & 1 != 0 {
                            pump_idle.wake_address(&other_ip_addr, other_port);
                            // pqIK3 selectors (docs/PQ_HANDSHAKE.md §3.1) come before the
                            // IK tests. KeyFetch answers need no event slot and
                            // are sent once, so they bypass the event-ring gate below.
                            let listen_stops =
                                thread_inner.native.get().map(|n| &n.listen_min_seq[..]);
                            // PQ selectors are classified only while some pqIK3 identity can
                            // answer (one is listening); otherwise the receive path stays the
                            // IK one.
                            let mut pq_identities = Vec::new();
                            let mut pq_selector =
                                crate::pq_wire::classify_selector(&packet_memory_encrypted[..buf_len]);
                            if pq_selector.is_some() {
                                pq_identities = handshake_identities(
                                    &listen_table,
                                    listen_stops,
                                    CONNECT_MAGIC1_PQ3,
                                );
                                if pq_identities.is_empty() {
                                    pq_selector = None;
                                }
                            }
                            if pq_selector == Some(crate::pq_wire::PqSelector::KeyFetchRequest) {
                                let outcome = pq_pump.key_fetch_server.on_request(
                                    timestamp_ns,
                                    other_ip_addr,
                                    other_port,
                                    &packet_memory_encrypted[..buf_len],
                                    |id| {
                                        pq_identities.iter().find_map(|kp| {
                                            kp.pq
                                                .as_ref()
                                                .filter(|pq| pq.id() == id)
                                                .map(|pq| pq.public_key_blob())
                                        })
                                    },
                                );
                                if outcome == crate::pq_wire::KeyFetchRequestOutcome::Accepted {
                                    pq_pump.note_reply(other_ip_addr, other_port, destination);
                                }
                                continue;
                            }
                            if let Some(n) = thread_inner.native.get() {
                                if !n.events.has_space() || !ring_state.pending.is_empty() {
                                    n.counters
                                        .inbound_refused_full
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    continue;
                                }
                            }
                            if pq_selector.is_some() {
                                pq_client_hello(
                                    &mut pq_pump,
                                    &mut connections_map,
                                    &pq_identities,
                                    &application_protocols,
                                    &mut replacement_work,
                                    |key| refresh.waiting.contains_key(key),
                                    PqHelloContext {
                                        now: timestamp_ns,
                                        ip: other_ip_addr,
                                        port: other_port,
                                        destination,
                                        budget: &receive_memory,
                                        connection_receive_limit,
                                        max_message_size,
                                        send_queue_count,
                                        send_buffer_params,
                                    },
                                    &packet_memory_encrypted[..buf_len],
                                );
                                continue;
                            }
                            let magic1 = first_six_bytes;
                            // Only hello-sized packets can use an identity: junk with a known
                            // magic1 costs no listen-table scan.
                            let my_keypairs = if buf_len == 359
                                && crypto_string_from_connect_magic1(magic1).is_some()
                            {
                                handshake_identities(
                                    &listen_table,
                                    listen_stops,
                                    magic1,
                                )
                            } else {
                                Vec::new()
                            };
                            if crypto_string_from_connect_magic1(magic1).is_some() {
                                for key_i in 0..my_keypairs.len() {
                                    let my_kp: &IdentityKeyPair = &my_keypairs[key_i];
                                    if my_kp.magic1 == magic1 {
                                        if buf_len != 359 {
                                            continue;
                                        }
                                        let hello_digest =
                                            *blake3::hash(&packet_memory_encrypted[..buf_len])
                                                .as_bytes();
                                        let candidate_count = connections_map
                                            .values()
                                            .filter(|c| c.replacement.is_some())
                                            .count();
                                        // The encrypted static key is not available until DH. Source/local profile
                                        // only selects a cheap work gate, never authorizes replacement.
                                        let mut blocked = false;
                                        for c in connections_map.values_mut().filter(|c| {
                                            c.is_connected()
                                                && c.other_ip == other_ip_addr
                                                && c.other_port == other_port
                                                && c.my_transport_identity_keypair == *my_kp
                                        }) {
                                            blocked |= !c.admit_replacement_work(
                                                hello_digest,
                                                candidate_count,
                                                timestamp_ns,
                                                &mut replacement_work,
                                            );
                                        }
                                        if blocked {
                                            continue;
                                        }
                                        // The handshake runs later, in slices (hello_backlog).
                                        let Ok(identity) = <[u8; 32]>::try_from(&my_kp.public[..]) else {
                                            continue;
                                        };
                                        let offer = hellos.offer(
                                            &packet_memory_encrypted[..buf_len],
                                            hello_digest,
                                            identity,
                                            other_ip_addr,
                                            other_port,
                                            destination,
                                            timestamp_ns,
                                        );
                                        if let Some(n) = thread_inner.native.get() {
                                            let counter = match offer {
                                                hello_backlog::Offer::Queued => &n.counters.hello_queued,
                                                hello_backlog::Offer::Duplicate => &n.counters.hello_duplicates,
                                                hello_backlog::Offer::Full => &n.counters.hello_backlog_full,
                                            };
                                            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        } else {
                            'conn: {
                                let connection_key = ConnectionKey {
                                    ip: other_ip_addr,
                                    port: other_port,
                                    key_15_bits: first_six_bytes as u16,
                                };
                                pump_idle.wake(&connection_key);
                                // A restart's ServerHello (client side) or simultaneous
                                // confirmation (server side) may arrive after this tick's
                                // expiry: recheck the total deadline before it connects.
                                if refresh.retrying.contains(&connection_key)
                                    && connections_map.get(&connection_key).is_some_and(|c| {
                                        matches!(
                                            c.connection_state,
                                            ConnectionState::SendingClientHello { .. }
                                                | ConnectionState::SendingServerHello { .. }
                                        )
                                    })
                                {
                                    refresh.expire(
                                        refresh_clock_ns(my_port),
                                        &mut connections_map,
                                        &mut ring_state,
                                    );
                                }
                                let Some(existing_connection) =
                                    connections_map.get_mut(&connection_key)
                                else {
                                    break 'conn;
                                };
                                if !existing_connection.is_connected()
                                    && thread_inner.native.get().is_some_and(|n| {
                                        !n.events.has_space() || !ring_state.pending.is_empty()
                                    })
                                {
                                    thread_inner
                                        .native
                                        .get()
                                        .unwrap()
                                        .counters
                                        .inbound_refused_full
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    break 'conn;
                                }
                                let mut preopened = None;
                                if let ConnectionState::Connected(live) =
                                    &mut existing_connection.connection_state
                                {
                                    if live.cipher.is_some() {
                                        match open_live_packet(
                                            live,
                                            &packet_memory_encrypted[..buf_len],
                                            &mut packet_memory_recv[..],
                                            timestamp_ns,
                                        ) {
                                            Ok((nonce, n)) => preopened = Some((nonce, n)),
                                            Err(_) => {
                                                if existing_connection
                                                    .replacement
                                                    .as_ref()
                                                    .is_some_and(|r| {
                                                        r.replacement_expired(timestamp_ns)
                                                    })
                                                {
                                                    existing_connection.replacement = None;
                                                }
                                                let Some(candidate) =
                                                    existing_connection.replacement.as_mut()
                                                else {
                                                    // Initiator mid self-migration (§3.6): ServerHello
                                                    // fragments of the fresh handshake to this peer.
                                                    let Some(migration) = live
                                                        .pq_migration
                                                        .as_deref_mut()
                                                        .filter(|m| m.attempt.is_some())
                                                    else {
                                                        break 'conn;
                                                    };
                                                    // Event capacity is checked before the ServerHello
                                                    // may complete (the flight is resent until then).
                                                    if thread_inner.native.get().is_some_and(|n| {
                                                        !n.events.has_space()
                                                            || !ring_state.pending.is_empty()
                                                    }) {
                                                        break 'conn;
                                                    }
                                                    let Some((new_cipher, hash, magic2)) =
                                                        pq_migration_reply(
                                                            migration,
                                                            &packet_memory_encrypted[..buf_len],
                                                            connection_key.key_15_bits,
                                                            timestamp_ns,
                                                        )
                                                    else {
                                                        break 'conn;
                                                    };
                                                    let counters = thread_inner.native.get().map(|n| &n.counters);
                                                    let failed = || {
                                                        if let Some(c) = counters {
                                                            c.pq_migration_failures.fetch_add(
                                                                1,
                                                                std::sync::atomic::Ordering::Relaxed,
                                                            );
                                                        }
                                                    };
                                                    // The attempt is over: on any refusal below the old
                                                    // association continues and the next attempt starts
                                                    // one interval after this one did.
                                                    if magic2 != live.magic2 {
                                                        failed();
                                                        break 'conn;
                                                    }
                                                    let Some(receive_reservation) =
                                                        receive_memory.reserve(RECEIVE_CONNECTION_BYTES)
                                                    else {
                                                        failed();
                                                        break 'conn;
                                                    };
                                                    // Confirmed parallel replacement, initiator side: a
                                                    // brand-new association (nothing carries over) with the
                                                    // same peer, socket and identity. Connected with
                                                    // last_sent_data_packet unset: the next send pass emits
                                                    // a keepalive under the new keys, which confirms the
                                                    // responder's candidate (§3.3).
                                                    let mut new_state = new_connected(
                                                        max_pps,
                                                        Some(new_cipher),
                                                        CONNECT_MAGIC1_PQ3,
                                                        magic2,
                                                        timestamp_ns,
                                                    );
                                                    if let ConnectionState::Connected(ref mut state) = new_state {
                                                        state.pq_migration = Some(Box::new(PqMigration::new(
                                                            migration.peer.clone(),
                                                            timestamp_ns.saturating_add(pq_migration_interval_ns),
                                                        )));
                                                    }
                                                    let fresh = existing_connection.successor(
                                                        new_state,
                                                        hash,
                                                        None,
                                                        receive_reservation,
                                                        timestamp_ns,
                                                        &receive_memory,
                                                        connection_receive_limit,
                                                        max_message_size,
                                                        send_queue_count,
                                                        send_buffer_params,
                                                    );
                                                    // Disconnected { Replaced } for the old association
                                                    // after all its events, then Connected for the new one.
                                                    if !ring_state.replaced(
                                                        &thread_inner,
                                                        fresh.address(),
                                                        hash,
                                                        magic2,
                                                    ) {
                                                        failed();
                                                        break 'conn;
                                                    }
                                                    // Every old session-owned queue, replay/ACK/CC/MTU/FEC
                                                    // object and budget dies here, as on the responder.
                                                    *existing_connection = *fresh;
                                                    pin_source(existing_connection, destination);
                                                    receive_queue.discard_peer(connection_key);
                                                    if let Some(c) = counters {
                                                        c.pq_migrations
                                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                                    }
                                                    break 'conn;
                                                };
                                                // Admission capacity is checked before any confirmation state is committed.
                                                if thread_inner.native.get().is_some_and(|n| {
                                                    !n.events.has_space()
                                                        || !ring_state.pending.is_empty()
                                                }) {
                                                    break 'conn;
                                                }
                                                let ConnectionState::SendingServerHello {
                                                    cipher,
                                                    magic1,
                                                    magic2,
                                                    ..
                                                } = &mut candidate.connection_state
                                                else {
                                                    unreachable!();
                                                };
                                                let wire = load_u32(&packet_memory_encrypted[2..6]);
                                                let ack = buf_len
                                                    == CONNECTED_HEADER_SIZE
                                                        + crate::ack::ACK_PAYLOAD_LEN
                                                        + 16;
                                                let nonce =
                                                    crate::sequence::reconstruct(wire, None, ack);
                                                let Ok(n) = cipher.open(
                                                    nonce,
                                                    wire >> 31,
                                                    &packet_memory_encrypted
                                                        [..CONNECTED_HEADER_SIZE],
                                                    &packet_memory_encrypted
                                                        [CONNECTED_HEADER_SIZE..buf_len],
                                                    &mut packet_memory_recv[..],
                                                    timestamp_ns,
                                                ) else {
                                                    break 'conn;
                                                };
                                                let selected_magic2 = *magic2;
                                                let new_state = new_connected(
                                                    max_pps,
                                                    Some(cipher.clone()),
                                                    *magic1,
                                                    *magic2,
                                                    timestamp_ns,
                                                );
                                                if !ring_state.replaced(
                                                    &thread_inner,
                                                    candidate.address(),
                                                    candidate.handshake_hash,
                                                    selected_magic2,
                                                ) {
                                                    break 'conn;
                                                }
                                                if let ConnectionState::SendingServerHello {
                                                    pq: Some(pq_server),
                                                    ..
                                                } = &candidate.connection_state
                                                {
                                                    // First AEAD-valid packet: confirmation (§3.3).
                                                    pq_pump.responder.confirm(&pq_server.flight);
                                                    pq_pump.key_cache.put(
                                                        pq_server.peer.id(),
                                                        pq_server.peer.blob(),
                                                    );
                                                }
                                                candidate.connection_state = new_state;
                                                // Every old session-owned queue, replay/ACK/CC/MTU/FEC object and budget
                                                // dies here. Worker completions carry the old budget Arc and cannot match.
                                                let replacement =
                                                    existing_connection.replacement.take().unwrap();
                                                *existing_connection = *replacement;
                                                receive_queue.discard_peer(connection_key);
                                                preopened = Some((nonce, n));
                                            }
                                        }
                                    }
                                }
                                match &mut existing_connection.connection_state {
                                    ConnectionState::SendingClientHello {
                                        magic1,
                                        last_sent_time_ns,
                                        hello_packet_payload,
                                        handshake,
                                    } => {
                                        if first_six_bytes >> 16 == 0xffff_ffff && buf_len >= 6 + 32
                                        {
                                            if let Ok(payload_len) = handshake.read_message(
                                                &packet_memory_encrypted[6..buf_len],
                                                &mut packet_memory_recv[..],
                                            ) {
                                                debug_assert!(handshake.is_handshake_finished());
                                                existing_connection.handshake_hash =
                                                    get_handshake_hash(handshake);
                                                let server_magic2 = (payload_len == SERVER_HELLO_PAYLOAD_LEN)
                                                    .then(|| load_u64(&packet_memory_recv[0..8]));
                                                let Some(server_magic2) = server_magic2.filter(|id|
                                                    validate_magic2_with_protocols(*id, &application_protocols)
                                                ) else {
                                                    // Authentication completed Noise; this attempt cannot be
                                                    // retried. Drop its handshake and identity copy now, not
                                                    // on the ordinary handshake timeout. Unauthenticated
                                                    // read errors below still leave the attempt retryable.
                                                    refresh.retrying.remove(&connection_key);
                                                    connections_map.remove(&connection_key);
                                                    ring_state.disconnected(connection_key, DisconnectReason::TimedOut);
                                                    break 'conn;
                                                };
                                                if VERBOSE {
                                                    println!(
                                                        "Connected to new server {:?}",
                                                        handshake.get_remote_static().unwrap()
                                                    );
                                                }
                                                let new_state = new_connected(
                                                    max_pps,
                                                    None,
                                                    *magic1,
                                                    server_magic2,
                                                    timestamp_ns,
                                                );
                                                let old_state = std::mem::replace(
                                                    &mut existing_connection.connection_state,
                                                    new_state,
                                                );
                                                let ConnectionState::SendingClientHello {
                                                    handshake,
                                                    ..
                                                } = old_state
                                                else {
                                                    panic!();
                                                };
                                                let ConnectionState::Connected(ref mut state) =
                                                    existing_connection.connection_state
                                                else {
                                                    panic!();
                                                };
                                                state.cipher = Some(
                                                    ConnectionCipherTriplet::new_from_old_init_only(
                                                        handshake
                                                            .into_stateless_transport_mode()
                                                            .expect(
                                                                "Cannot fail given assert above.",
                                                            ),
                                                    ),
                                                );
                                                pin_source(existing_connection, destination);
                                                assert!(ring_state.connected(
                                                    &thread_inner,
                                                    existing_connection.address(),
                                                    existing_connection.handshake_hash,
                                                    server_magic2,
                                                ));
                                            }
                                        }
                                        break 'conn;
                                    }
                                    ConnectionState::SendingClientHelloPq(attempt) => {
                                        // PQ reply datagrams: [prefix][ff ff ff][code], code != ff
                                        // (docs/PQ_HANDSHAKE.md §3.1); only pending PQ entries test it.
                                        use crate::pq_wire::{FragmentOutcome, PqReply};
                                        let datagram = &packet_memory_encrypted[..buf_len];
                                        let Some((_, reply)) = crate::pq_wire::classify_reply(datagram)
                                        else {
                                            break 'conn;
                                        };
                                        match (&mut attempt.phase, reply) {
                                            (
                                                PqPhase::FetchingKey { client, .. },
                                                PqReply::KeyFetchResponse(_),
                                            ) => {
                                                if client.on_datagram(datagram) == FragmentOutcome::Complete {
                                                    // The send pass verifies the blob and starts the flight.
                                                    attempt.wake_ns = 0;
                                                }
                                            }
                                            (
                                                PqPhase::Hello { initiator, flight, hs_id, body },
                                                PqReply::ServerHello(_),
                                            ) => {
                                                if flight.on_datagram(datagram) != FragmentOutcome::Complete {
                                                    break 'conn;
                                                }
                                                let taken =
                                                    initiator.take().expect("initiator present until completion");
                                                let peer_keys = taken.remote().clone();
                                                let result = taken.read_message_2(flight.server_hello().unwrap());
                                                let (established, choice) = match result {
                                                    Ok(ok) => ok,
                                                    Err((back, _)) => {
                                                        // Corrupt or forged ServerHello fragments: resend
                                                        // the same ClientHello (same hs_id) and reassemble
                                                        // afresh until the connect deadline.
                                                        *initiator = Some(back);
                                                        *flight = crate::pq_wire::InitiatorFlight::new(
                                                            *hs_id,
                                                            connection_key.key_15_bits,
                                                            body,
                                                            timestamp_ns,
                                                            existing_connection
                                                                .creation_time_ns
                                                                .saturating_add(PQ_CONNECT_TIMEOUT_NS),
                                                        );
                                                        attempt.wake_ns = 0;
                                                        break 'conn;
                                                    }
                                                };
                                                let server_magic2 = load_u64(&choice);
                                                if !validate_magic2_with_protocols(
                                                    server_magic2,
                                                    &application_protocols,
                                                ) {
                                                    refresh.retrying.remove(&connection_key);
                                                    connections_map.remove(&connection_key);
                                                    ring_state.disconnected(
                                                        connection_key,
                                                        DisconnectReason::TimedOut,
                                                    );
                                                    break 'conn;
                                                }
                                                // 32-byte BLAKE3 handshake hash, zero-padded to the
                                                // 64-byte event field (IK fills all 64 with BLAKE2b).
                                                existing_connection.handshake_hash = [0u8; 64];
                                                existing_connection.handshake_hash[..32]
                                                    .copy_from_slice(&established.handshake_hash);
                                                let mut new_state = new_connected(
                                                    max_pps,
                                                    None,
                                                    CONNECT_MAGIC1_PQ3,
                                                    server_magic2,
                                                    timestamp_ns,
                                                );
                                                if let ConnectionState::Connected(ref mut state) = new_state {
                                                    // Same single-REKEY install as IK.
                                                    state.cipher = Some(
                                                        ConnectionCipherTriplet::new_from_old_init_only(
                                                            established.transport,
                                                        ),
                                                    );
                                                    // Only the initiator redials for self-migration (§3.6).
                                                    state.pq_migration = Some(Box::new(PqMigration::new(
                                                        peer_keys,
                                                        timestamp_ns.saturating_add(pq_migration_interval_ns),
                                                    )));
                                                }
                                                // Connected with last_sent_data_packet unset: the next
                                                // send pass emits a keepalive at the initial TU, the
                                                // first client message that confirms us (§3.3).
                                                existing_connection.connection_state = new_state;
                                                pin_source(existing_connection, destination);
                                                assert!(ring_state.connected(
                                                    &thread_inner,
                                                    existing_connection.address(),
                                                    existing_connection.handshake_hash,
                                                    server_magic2,
                                                ));
                                            }
                                            _ => {}
                                        }
                                        break 'conn;
                                    }
                                    ConnectionState::SendingServerHello {
                                        cipher,
                                        magic1,
                                        magic2,
                                        last_sent_time_ns,
                                        hello_packet_payload,
                                        pq: pq_server,
                                    } => {
                                        if buf_len < CONNECTED_HEADER_SIZE {
                                            break 'conn;
                                        }
                                        let wire = load_u32(&packet_memory_encrypted[2..6]);
                                        let is_ack = buf_len
                                            == CONNECTED_HEADER_SIZE
                                                + crate::ack::ACK_PAYLOAD_LEN
                                                + 16;
                                        let nonce =
                                            crate::sequence::reconstruct(wire, None, is_ack);
                                        let epoch = wire >> 31;
                                        let Ok(n) = cipher.open(
                                            nonce,
                                            epoch,
                                            &packet_memory_encrypted[..CONNECTED_HEADER_SIZE],
                                            &packet_memory_encrypted
                                                [CONNECTED_HEADER_SIZE..buf_len],
                                            &mut packet_memory_recv[..],
                                            timestamp_ns,
                                        ) else {
                                            break 'conn;
                                        };
                                        preopened = Some((nonce, n));
                                        if let Some(pq_server) = pq_server.take() {
                                            // The first AEAD-valid transport packet confirms the
                                            // initiator (docs/PQ_HANDSHAKE.md §3.3): stop the
                                            // ServerHello flight and cache its now-proven keys.
                                            pq_pump.responder.confirm(&pq_server.flight);
                                            pq_pump
                                                .key_cache
                                                .put(pq_server.peer.id(), pq_server.peer.blob());
                                        }
                                        if VERBOSE {
                                            println!(
                                                "Connected to new client {:?}",
                                                existing_connection.other_transport_identity
                                            );
                                        }
                                        existing_connection.connection_state =
                                            new_connected(
                                                max_pps,
                                                Some(cipher.clone()),
                                                *magic1,
                                                *magic2,
                                                timestamp_ns,
                                            );
                                    }
                                    ConnectionState::Connected(_) => (),
                                }
                                pin_source(existing_connection, destination);
                                if !ring_state.connected(
                                    &thread_inner,
                                    existing_connection.address(),
                                    existing_connection.handshake_hash,
                                    match &existing_connection.connection_state {
                                        ConnectionState::Connected(state) => state.magic2,
                                        _ => unreachable!(),
                                    },
                                ) {
                                    break 'conn;
                                }
                                if let ConnectionState::Connected(state) =
                                    &mut existing_connection.connection_state
                                {
                                    if buf_len < CONNECTED_HEADER_SIZE {
                                        break 'conn;
                                    }
                                    let wire = load_u32(&packet_memory_encrypted[2..6]);
                                    let wire_is_ack = buf_len
                                        == CONNECTED_HEADER_SIZE
                                            + crate::ack::ACK_PAYLOAD_LEN
                                            + 16;
                                    let nonce = state
                                        .receive_sequences
                                        .compact_candidate(wire, wire_is_ack);
                                    let epoch = wire >> 31;
                                    let payload;
                                    if let Some((opened_nonce, n)) = preopened {
                                        debug_assert_eq!(opened_nonce, nonce);
                                        payload = &packet_memory_recv[..n];
                                    } else if let Some(cipher) = &mut state.cipher {
                                        let Ok(n) = cipher.open(
                                            nonce,
                                            epoch,
                                            &packet_memory_encrypted[..CONNECTED_HEADER_SIZE],
                                            &packet_memory_encrypted
                                                [CONNECTED_HEADER_SIZE..buf_len],
                                            &mut packet_memory_recv[..],
                                            timestamp_ns,
                                        ) else {
                                            break 'conn;
                                        };
                                        payload = &packet_memory_recv[..n];
                                    } else {
                                        // No installed keys: nothing is accepted unauthenticated.
                                        break 'conn;
                                    }
                                    let is_ack = payload.len() == crate::ack::ACK_PAYLOAD_LEN;
                                    if is_ack != wire_is_ack {
                                        break 'conn;
                                    }
                                    state.receive_sequences.authenticated(nonce);
                                    if !state.receive_sequences.commit(nonce) {
                                        break 'conn;
                                    }
                                    if !is_ack {
                                        state.rx_tracker.on_packet(nonce, &mut state.stats);
                                    }
                                    if !connected_payload_admitted(payload.len()) {
                                        break 'conn;
                                    }
                                    service_connection(state, monotonic_clock_ns(), service_call, service_entered_ns);
                                    if payload.len() == crate::ack::ACK_PAYLOAD_LEN {
                                        let bitmap_ack =
                                            if payload.len() == crate::ack::ACK_PAYLOAD_LEN {
                                                let Some(a) = state.decode_peer_ack(payload) else {
                                                    break 'conn;
                                                };
                                                state.last_peer_packet_received_time = timestamp_ns;
                                                if let Some(cipher) = &mut state.cipher {
                                                    cipher.confirm_outgoing(a.highest);
                                                }
                                                state.peer_ack_delay_us = a.delay_us;
                                                Some(a)
                                            } else {
                                                None
                                            };
                                        if state.outage.since_ns.is_some() {
                                            if !bitmap_ack.as_ref().is_some_and(|a| {
                                                recent_outage_probe_acked(state, a, timestamp_ns)
                                            }) {
                                                break 'conn;
                                            }
                                            drain_accepted_cc_events(
                                                state,
                                                &mut existing_connection.unreliable_send_buffer,
                                            );
                                            resume_outage(
                                                state,
                                                &mut existing_connection.unreliable_send_buffer,
                                                &mut existing_connection.unreliable_fec,
                                                timestamp_ns,
                                                max_pps,
                                            );
                                        }
                                        state.stats.ack_packets_received += 1;
                                        let before_seed = state.startup.rtt_ns;
                                        let bootstrap_ubps = congestion_discovery_rate(state, state.congestion_event_rate_upps, max_pps)
                                            .saturating_mul(network_charge(state.current_tu));
                                        let mut delivered_network_bytes = 0u64;
                                        let mut RTT_acc = 0u64;
                                        let mut RTT_count = 0u64;
                                        let mut ack_latency_ns = 0u64;
                                        let mut data_ack_progress = false;
                                        let mut newly_acked_data = 0u64;
                                        let mut delivery_latency_ns = 0u64;
                                        let mut shadow_acked_data = 0u64;
                                        let mut shadow_latency_ns = 0u64;
                                        let mut oldest_newly_acked_send_time: u64 = u64::MAX;
                                        let mut oldest_newly_acked_seq: u64 = 0;
                                        let relevant_ack = bitmap_ack.as_ref().map(|a| {
                                            a.relevant(
                                                &state.packets_waiting_ack_field,
                                                &state.declared_lost_field[..],
                                            )
                                        });
                                        let indices = relevant_ack
                                            .iter()
                                            .flat_map(crate::ack::BitmapAck::acknowledged);
                                        let mut small_recovery_proof = false;
                                        for index in indices {
                                            if index < state.send_sequence_number {
                                                state.highest_peer_acked = Some(
                                                    state
                                                        .highest_peer_acked
                                                        .unwrap_or(index)
                                                        .max(index),
                                                );
                                            }
                                            let Some(receipt) = state.take_positive_receipt(index)
                                            else {
                                                continue;
                                            };
                                            existing_connection
                                                .unreliable_send_buffer
                                                .fec_on_packet_acked(index);
                                            // Positive admission is unique: take the packet's own
                                            // send record (exact send time and UDP bytes) over the
                                            // whole window. Only ordinary DATA is delivered work.
                                            let (retained, pool_sent_bytes) =
                                                state.take_receipt_record(index);
                                            let probe_sent_ns = state.last_sent_tu_probe_time_ns;
                                            small_recovery_proof |=
                                                state.on_positive_receipt(index, timestamp_ns);
                                            let sent_ns = retained.map_or_else(|| state.send_time(index), |(time, _)| time);
                                            if receipt.is_pending() {
                                                state.stats.packets_acked += 1;
                                                pool_acked_bytes += network_charge(match pool_sent_bytes {
                                                    Some(b) if b > 0 => b as u64,
                                                    _ => state.current_tu,
                                                });
                                                if sent_ns != 0 && sent_ns != u64::MAX {
                                                    if sent_ns < oldest_newly_acked_send_time {
                                                        oldest_newly_acked_seq = index;
                                                    }
                                                    oldest_newly_acked_send_time =
                                                        oldest_newly_acked_send_time.min(sent_ns);
                                                }
                                                if receipt == PositiveReceipt::PendingProbe {
                                                    // An owned pending_receive may outlive proof freshness.
                                                    // Keep receipt time for RTT, but validate at TU commit.
                                                    state.finish_upward_probe(
                                                        true,
                                                        probe_sent_ns,
                                                        monotonic_clock_ns(),
                                                    );
                                                } else {
                                                    state.ack_hole.acknowledged(index);
                                                    data_ack_progress = true;
                                                    assert!(
                                                        state.packets_in_flight > 0,
                                                        "packets_in_flight underflow"
                                                    );
                                                    state.packets_in_flight -= 1;
                                                }
                                            } else {
                                                state.stats.spurious_losses += 1;
                                                if receipt == PositiveReceipt::PreOutage {
                                                    state.outage.ignored_spurious += 1;
                                                }
                                            }
                                            if sent_ns != 0 && sent_ns != u64::MAX {
                                                let raw = timestamp_ns.saturating_sub(sent_ns);
                                                ack_latency_ns = ack_latency_ns.max(raw);
                                                if receipt.is_data() {
                                                    if let Some(latency) = state
                                                        .delivery_growth
                                                        .shadow_receipt_latency(
                                                            timestamp_ns,
                                                            sent_ns,
                                                        )
                                                    {
                                                        shadow_acked_data += 1;
                                                        if let Some((_, bytes)) = retained.filter(|(_, bytes)| *bytes != 0) {
                                                            delivered_network_bytes = delivered_network_bytes.saturating_add(network_charge(bytes));
                                                        }
                                                        shadow_latency_ns =
                                                            shadow_latency_ns.max(latency);
                                                    }
                                                    if let Some(latency) = state
                                                        .delivery_growth
                                                        .receipt_latency(timestamp_ns, sent_ns)
                                                    {
                                                        newly_acked_data += 1;
                                                        delivery_latency_ns =
                                                            delivery_latency_ns.max(latency);
                                                    }
                                                }
                                                if bitmap_ack
                                                    .as_ref()
                                                    .is_none_or(|a| index == a.sample_seq)
                                                {
                                                    let delay = bitmap_ack
                                                        .as_ref()
                                                        .map_or(0, |a| a.delay_us as u64 * 1000);
                                                    if delay < raw {
                                                        observe_rtt_sample(
                                                            state,
                                                            (raw - delay).max(100_000),
                                                            timestamp_ns,
                                                        );
                                                        RTT_acc +=
                                                            (raw - delay).max(100_000) / 100_000;
                                                        RTT_count += 1;
                                                    }
                                                }
                                            }
                                        }
                                        if small_recovery_proof
                                            && state.current_tu > crate::mtu_recovery::MIN_TU
                                            && state.recovery.ready(timestamp_ns, state.current_tu)
                                        {
                                            state.recovery.downshifted(timestamp_ns);
                                            state.downshift_for_recovery(
                                                existing_connection
                                                    .unreliable_send_buffer
                                                    .target_copy_pending(),
                                                timestamp_ns,
                                            );
                                        }
                                        if ack_latency_ns != 0 {
                                            state.loss_timer.observe(ack_latency_ns);
                                        }
                                        state.ack_capacity.acknowledged(timestamp_ns, newly_acked_data);
                                        state.ack_capacity.recent_acknowledged(
                                            timestamp_ns,
                                            newly_acked_data,
                                            state.RTT_mean as u64 * 100_000,
                                        );
                                        // The bucket clock stops once this ACK resolved the last DATA in flight.
                                        let unsent = existing_connection.unreliable_send_buffer.has_unsent_data();
                                        let active = state.data_active(unsent);
                                        state.ack_capacity.data_active(timestamp_ns, active);
                                        let delivery_sample = state.delivery_growth.acknowledged_samples(
                                            timestamp_ns,
                                            (newly_acked_data, delivery_latency_ns),
                                            (shadow_acked_data, shadow_latency_ns),
                                            state.RTT_mean as u64 * 100_000,
                                            1,
                                            state.delivery_allowance(),
                                        );
                                        state.note_risk_limited(active);
                                        if let Some((rate, span)) = delivery_sample {
                                            // PQ risk anchor ratchet (PROTOCOL.md, "Design loss and risk").
                                            let limited = std::mem::take(&mut state.risk_window_limited);
                                            state.delivery_growth.backlogged = !limited;
                                            state.note_risk_limited(active);
                                            crate::target_validation::risk_delivery(
                                                &state.target_state,
                                                span,
                                                rate,
                                                limited,
                                            );
                                        }
                                        state.startup_delivered(timestamp_ns, delivered_network_bytes);
                                        state.loss_undo_check(timestamp_ns, &cc);
                                        if data_ack_progress {
                                            observe_ack_hole(state, timestamp_ns, &cc, max_pps);
                                            drain_accepted_cc_events(
                                                state,
                                                &mut existing_connection.unreliable_send_buffer,
                                            );
                                        }
                                        let ce_feedback = bitmap_ack.as_ref().is_some_and(|a| {
                                            crate::ack::update_ce_count_bounded(
                                                &mut state.peer_ce_count,
                                                a.ce_count,
                                                state.send_sequence_number,
                                            )
                                        });
                                        if ecn_marked || ce_feedback {
                                            let anchor = if oldest_newly_acked_send_time != u64::MAX
                                            {
                                                oldest_newly_acked_send_time
                                            } else {
                                                bitmap_ack
                                                    .as_ref()
                                                    .map_or(0, |a| state.send_time(a.sample_seq))
                                            };
                                            let anchor_seq =
                                                if oldest_newly_acked_send_time != u64::MAX {
                                                    oldest_newly_acked_seq
                                                } else {
                                                    bitmap_ack.as_ref().map_or(0, |a| a.sample_seq)
                                                };
                                            if anchor != 0 && anchor != u64::MAX {
                                                state.ecn_congestion_received = true;
                                                state.ecn_oldest_send_time = anchor;
                                                state.ecn_oldest_seq = anchor_seq;
                                            }
                                        }
                                        if RTT_count > 0 {
                                            state.stats.rtt_samples += RTT_count;
                                            let slot = (state.RTT_sample_cursor % 16) as usize;
                                            state.RTT_sample_sums[slot] = RTT_acc as u32;
                                            state.RTT_sample_counts[slot] = RTT_count as u16;
                                            state.ack_arrival_times[slot] = timestamp_ns;
                                            state.RTT_sample_cursor += 1;
                                            let n = (state.RTT_sample_cursor as usize).min(16);
                                            if n >= 2 {
                                                // A gap up to the peer's ACK delay is its
                                                // ACK pacing whatever the RTT: below
                                                // every_packets per max_delay its ACKs are
                                                // timer-driven. Clamped at 2 RTT alone, a
                                                // slow sender on a short path was allowed
                                                // one or two packets in flight per delayed
                                                // ACK and sent at a fraction of its rate.
                                                let clamp_ns = (state.RTT_mean as u64 * 200_000)
                                                    .max(crate::ship::ACK.max_delay_us as u64 * 1000);
                                                let mut gap_sum = 0u64;
                                                let mut gap_count = 0u64;
                                                for i in 1..n {
                                                    let cur = state.ack_arrival_times[((state
                                                        .RTT_sample_cursor
                                                        - 1
                                                        - (i as u64 - 1))
                                                        % 16)
                                                        as usize];
                                                    let prev = state.ack_arrival_times[((state
                                                        .RTT_sample_cursor
                                                        - 1
                                                        - i as u64)
                                                        % 16)
                                                        as usize];
                                                    if prev != 0 && cur > prev {
                                                        gap_sum += (cur - prev).min(clamp_ns);
                                                        gap_count += 1;
                                                    }
                                                }
                                                if gap_count > 0 {
                                                    let mean_ns = gap_sum / gap_count;
                                                    let mut max_ns = mean_ns;
                                                    for i in 1..n {
                                                        let cur = state.ack_arrival_times[((state
                                                            .RTT_sample_cursor
                                                            - 1
                                                            - (i as u64 - 1))
                                                            % 16)
                                                            as usize];
                                                        let prev = state.ack_arrival_times[((state
                                                            .RTT_sample_cursor
                                                            - 1
                                                            - i as u64)
                                                            % 16)
                                                            as usize];
                                                        if prev != 0 && cur > prev {
                                                            let gap = cur - prev;
                                                            if gap <= mean_ns * 2 {
                                                                max_ns = max_ns.max(gap);
                                                            }
                                                        }
                                                    }
                                                    state.ack_pace_estimate =
                                                        (max_ns / 100_000) as u16;
                                                }
                                            }
                                        }
                                        if before_seed == 0 && (ecn_marked || ce_feedback) {
                                            state.startup_first_congestion(timestamp_ns, bootstrap_ubps, &cc);
                                        }
                                        break 'conn;
                                    }
                                    // This is not an ack packet. AEAD, nonce-space/type, replay and minimum-size admission have
                                    // all succeeded.
                                    state.last_peer_packet_received_time = timestamp_ns;
                                    // Authentication/replay admission precedes allocation, but positive receipt follows it. A
                                    // memory-erased packet must look lost to the sender.
                                    let mut memory_erased = false;
                                    let mut remaining_payload = payload;
                                    let (
                                        target_skip_whole,
                                        mut target_whole_reservations,
                                        target_erased,
                                    ) = target_dup_prepare(
                                        &mut state.target_dup_receive,
                                        nonce,
                                        payload,
                                        &existing_connection.receive_budget,
                                    );
                                    {
                                        memory_erased |= target_erased;
                                    }
                                    let pq_fec = existing_connection.my_transport_identity_keypair.magic1
                                        == CONNECT_MAGIC1_PQ3;
                                    // PQ pieces (PROTOCOL.md "PQ symbol pieces"): a datagram that is a piece is held until its
                                    // train completes, then the reassembled symbol frame is processed as if received whole.
                                    let assembled;
                                    if pq_fec
                                        && remaining_payload
                                            .first()
                                            .is_some_and(|&k| crate::fec_pq::piece_kind(k).is_some())
                                    {
                                        let pieces = &mut existing_connection.pq_pieces;
                                        if pieces.reservation.is_none() {
                                            pieces.reservation = existing_connection
                                                .receive_budget
                                                .reserve(crate::fec_pq::PIECE_STATE_BYTES);
                                        }
                                        remaining_payload = &[];
                                        if pieces.reservation.is_some() {
                                            if let crate::fec_pq::PieceInput::Complete(frame) = pieces.push(nonce, payload) {
                                                assembled = frame;
                                                remaining_payload = &assembled[..];
                                            }
                                        } else {
                                            memory_erased = true;
                                        }
                                    }
                                    while let Some((frame, consumed)) = if pq_fec {
                                        read_frame_pq(remaining_payload)
                                    } else {
                                        read_frame(remaining_payload)
                                    } {
                                        remaining_payload = &remaining_payload[consumed..];
                                        if matches!(frame, WireFrame::Unknown) {
                                            continue;
                                        }
                                        if !state.admit_application_frame(
                                            &frame, &existing_connection.receive_index,
                                        )
                                        {
                                            state.stats.rx_stale_identity_frames += 1;
                                            continue;
                                        }
                                        if let WireFrame::Whole(data) = frame {
                                            if data.len()
                                                > existing_connection
                                                    .receive_index
                                                    .current_maximum(receive_maximum)
                                            {
                                                break 'conn;
                                            }
                                            if target_skip_whole {
                                                continue;
                                            }
                                            let preallocated =
                                                target_whole_reservations.pop_front();
                                            let Some(reservation) = preallocated.or_else(|| {
                                                existing_connection
                                                    .receive_budget
                                                    .reserve(data.len() + 256)
                                            }) else {
                                                memory_erased = true;
                                                continue;
                                            };
                                            state.stats.rx_messages_completed += 1;
                                            if thread_inner.is_reference() {
                                                receive_queue.push_reserved(
                                                    connection_key,
                                                    data.to_vec(),
                                                    MAX_RECV_QUEUE_BYTES,
                                                    Some(reservation),
                                                );
                                            } else {
                                                ring_state.message(
                                                    &thread_inner,
                                                    connection_key,
                                                    data.to_vec(),
                                                );
                                            }
                                            continue;
                                        }
                                        if let WireFrame::Fec {
                                            kind,
                                            id: package_id,
                                            block_id,
                                            message_len,
                                            block_bytes,
                                            segment,
                                            data,
                                        } = frame
                                        {
                                            let admission_maximum =
                                                existing_connection.receive_index.admission_maximum(
                                                    segment.map_or(package_id, |s| s.root),
                                                    receive_maximum,
                                                );
                                            if message_len > admission_maximum
                                                || segment.is_some_and(|s| {
                                                    s.total as usize > admission_maximum
                                                })
                                            {
                                                if VERBOSE {
                                                    println!(
                                                        "Error, FEC message exceeds the connection's receive maximum ({admission_maximum}) from {connection_key:?}. Disconnecting..."
                                                    );
                                                }
                                                refresh.retrying.remove(&connection_key);
                                                connections_map.remove(&connection_key);
                                                ring_state.disconnected(
                                                    connection_key,
                                                    DisconnectReason::TimedOut,
                                                );
                                                break 'conn;
                                            }
                                            let Some(layout) = (if pq_fec {
                                                wire_fec_layout_pq(message_len, block_bytes, segment)
                                            } else {
                                                wire_fec_layout(message_len, block_bytes)
                                            }) else {
                                                continue;
                                            };
                                            if !valid_fec_symbol(layout, block_id, data.len()) {
                                                continue;
                                            }
                                            if (kind == STP_EXT_KIND_GROUPED_FEC)
                                                != (layout.groups > 1)
                                            {
                                                continue;
                                            }
                                            if segment.is_some_and(|s| {
                                                !(if pq_fec { s.valid_pq(message_len) } else { s.valid(message_len) })
                                                    || s.root == package_id
                                            }) {
                                                continue;
                                            }
                                            let Some(slot_idx) =
                                                existing_connection.receive_index.admit_at(
                                                    package_id,
                                                    &mut existing_connection.unreliable_reassembly,
                                                    &mut existing_connection.unreliable_fec,
                                                    timestamp_ns,
                                                    fec_inactive_grace_ns(state.RTT_mean, true),
                                                )
                                            else {
                                                memory_erased = true;
                                                continue;
                                            };
                                            if !existing_connection.receive_index.claim(
                                                package_id,
                                                ReceiveRole::Fec {
                                                    message_len,
                                                    block_bytes,
                                                    segment,
                                                },
                                            ) {
                                                continue;
                                            }
                                            if let Some(segment) = segment {
                                                let Some(root_idx) =
                                                    existing_connection.receive_index.admit_at(
                                                        segment.root,
                                                        &mut existing_connection
                                                            .unreliable_reassembly,
                                                        &mut existing_connection.unreliable_fec,
                                                        timestamp_ns,
                                                        fec_inactive_grace_ns(state.RTT_mean, true),
                                                    )
                                                else {
                                                    memory_erased = true;
                                                    continue;
                                                };
                                                if !existing_connection.receive_index.claim(
                                                    segment.root,
                                                    ReceiveRole::Root {
                                                        total: segment.total,
                                                    },
                                                ) {
                                                    continue;
                                                }
                                                if existing_connection.receive_index.get(package_id)
                                                    != Some(slot_idx)
                                                {
                                                    memory_erased = true;
                                                    continue;
                                                }
                                                let fec_root = &mut existing_connection
                                                    .unreliable_fec[root_idx];
                                                if fec_root.in_use()
                                                    && fec_root.package_id != segment.root
                                                {
                                                    if segment.root < fec_root.package_id {
                                                        continue;
                                                    }
                                                    *fec_root = FecRecvSlot::default();
                                                }
                                                if !existing_connection.unreliable_reassembly
                                                    [root_idx]
                                                    .admit_segment(
                                                        segment,
                                                        layout,
                                                        block_id,
                                                        data.len(),
                                                        timestamp_ns,
                                                        &existing_connection.receive_budget,
                                                    )
                                                {
                                                    retire_idle_for_room(
                                                        &mut existing_connection
                                                            .unreliable_reassembly,
                                                        &mut existing_connection.unreliable_fec,
                                                        timestamp_ns,
                                                        fec_inactive_grace_ns(state.RTT_mean, true),
                                                    );
                                                    memory_erased = true;
                                                    continue;
                                                }
                                                if existing_connection.unreliable_reassembly
                                                    [root_idx]
                                                    .segment_covered(segment, message_len)
                                                {
                                                    continue;
                                                }
                                            }
                                            {
                                                let slot = &mut existing_connection.unreliable_fec
                                                    [slot_idx];
                                                if slot.in_use() && slot.package_id != package_id {
                                                    if package_id < slot.package_id {
                                                        state.stats.rx_stale_fragments += 1;
                                                        continue;
                                                    }
                                                    if !matches!(slot.state, FecRecvState::Done) {
                                                        state.stats.rx_partial_evicted += 1;
                                                        state.stats.rx_partial_evicted_bytes +=
                                                            slot.bytes_received();
                                                    }
                                                    *slot = FecRecvSlot::default();
                                                }
                                                if slot.in_use() && slot.segment != segment {
                                                    continue;
                                                }
                                                slot.segment = segment;
                                                slot.package_id = package_id;
                                                let plain = &mut existing_connection
                                                    .unreliable_reassembly[slot_idx];
                                                if (plain.completed
                                                    || plain.total_len.is_some()
                                                    || !plain.received.is_empty())
                                                    && plain.package_id != package_id
                                                    && package_id > plain.package_id
                                                {
                                                    if !plain.completed {
                                                        state.stats.rx_partial_evicted += 1;
                                                    }
                                                    state.stats.rx_partial_evicted_bytes +=
                                                        plain.bytes_received();
                                                    *plain = ReassemblySlot::new();
                                                }
                                            }
                                            if layout.k > FEC_INLINE_MAX_BLOCKS
                                                && !existing_connection.unreliable_fec[slot_idx]
                                                    .in_use()
                                                && (fec_workers
                                                    .load(std::sync::atomic::Ordering::Acquire)
                                                    >= MAX_FEC_DECODE_WORKERS
                                                    || existing_connection
                                                        .receive_budget
                                                        .worker_limit_reached())
                                            {
                                                let grace =
                                                    fec_inactive_grace_ns(state.RTT_mean, true);
                                                let retired = retire_inactive_fec_workers(
                                                    &mut existing_connection.unreliable_fec,
                                                    timestamp_ns,
                                                    grace,
                                                    true,
                                                );
                                                state.stats.fec_decode_preemptions += retired;
                                                state.stats.fec_worker_limit_events += retired;
                                            }
                                            existing_connection.receive_index.accept(
                                                package_id,
                                                segment.map(|s| s.root),
                                                receive_maximum,
                                            );
                                            let worker_refused_before = existing_connection
                                                .unreliable_fec[slot_idx]
                                                .worker_limit_refused;
                                            let refused_before = existing_connection.unreliable_fec
                                                [slot_idx]
                                                .admission_refused;
                                            let dropped_before = existing_connection.unreliable_fec
                                                [slot_idx]
                                                .ingress_dropped;
                                            let fec_result =
                                                fec_receive_block_waking(
                                                    &mut existing_connection.unreliable_fec
                                                        [slot_idx],
                                                    connection_key,
                                                    package_id,
                                                    message_len,
                                                    block_bytes,
                                                    pq_fec,
                                                    block_id,
                                                    data,
                                                    &fec_done_tx,
                                                    &fec_workers,
                                                    &existing_connection.receive_budget,
                                                    Some(thread_inner.wake.clone()),
                                                );
                                            if existing_connection.unreliable_fec[slot_idx]
                                                .decode_pending()
                                                && !fec_decode_due.contains(&connection_key)
                                            {
                                                fec_decode_due.push(connection_key);
                                            }
                                            if let Some((message, mut _reservation)) = fec_result
                                            {
                                                let completed = if let Some(segment) = segment {
                                                    let Some(root_idx) =
                                                        existing_connection.receive_index.admit_at(
                                                            segment.root,
                                                            &mut existing_connection
                                                                .unreliable_reassembly,
                                                            &mut existing_connection.unreliable_fec,
                                                            timestamp_ns,
                                                            fec_inactive_grace_ns(
                                                                state.RTT_mean,
                                                                true,
                                                            ),
                                                        )
                                                    else {
                                                        memory_erased = true;
                                                        drop(message);
                                                        continue;
                                                    };
                                                    _reservation.shrink(message.capacity());
                                                    let root = &mut existing_connection
                                                        .unreliable_reassembly[root_idx];
                                                    let done =
                                                        root.finish_segment(segment, message, _reservation);
                                                    if root.segment_flush_pending()
                                                        && !segment_flush_due
                                                            .contains(&(connection_key, segment.root))
                                                    {
                                                        segment_flush_due.push((connection_key, segment.root));
                                                    }
                                                    done
                                                } else {
                                                    Some((message, _reservation))
                                                };
                                                if let Some((message, reservation)) = completed {
                                                    state.stats.rx_messages_completed += 1;
                                                    if thread_inner.is_reference() {
                                                        receive_queue.push_reserved(
                                                            connection_key,
                                                            message,
                                                            MAX_RECV_QUEUE_BYTES,
                                                            Some(reservation),
                                                        );
                                                    } else {
                                                        ring_state.message(
                                                            &thread_inner,
                                                            connection_key,
                                                            message,
                                                        );
                                                    }
                                                }
                                            }
                                            memory_erased |= existing_connection.unreliable_fec
                                                [slot_idx]
                                                .ingress_dropped
                                                != dropped_before;
                                            state.stats.fec_ingress_dropped_blocks +=
                                                existing_connection.unreliable_fec[slot_idx]
                                                    .ingress_dropped
                                                    - dropped_before;
                                            if !refused_before
                                                && existing_connection.unreliable_fec[slot_idx]
                                                    .admission_refused
                                            {
                                                state.stats.fec_decode_admission_refusals += 1;
                                            }
                                            if !worker_refused_before
                                                && existing_connection.unreliable_fec[slot_idx]
                                                    .worker_limit_refused
                                            {
                                                state.stats.fec_worker_limit_events += 1;
                                            }
                                            let refused_unit =
                                                &existing_connection.unreliable_fec[slot_idx];
                                            if refused_unit.ingress_dropped != dropped_before
                                                && refused_unit.admission_refused
                                                && !refused_unit.worker_limit_refused
                                                && !refused_unit.in_use()
                                            {
                                                // The receive budget refused a new unit: free the
                                                // oldest idle one so a later block of it fits.
                                                retire_idle_for_room(
                                                    &mut existing_connection.unreliable_reassembly,
                                                    &mut existing_connection.unreliable_fec,
                                                    timestamp_ns,
                                                    fec_inactive_grace_ns(state.RTT_mean, true),
                                                );
                                            }
                                            continue;
                                        }
                                        let WireFrame::Plain {
                                            fin: is_fin,
                                            id: package_id,
                                            offset,
                                            data: frag_data,
                                        } = frame
                                        else {
                                            continue;
                                        };
                                        let frag_offset = offset as u64;
                                        let frag_len = frag_data.len() as u64;
                                        if frag_offset + frag_len > u32::MAX as u64 {
                                            refresh.retrying.remove(&connection_key);
                                            connections_map.remove(&connection_key);
                                            ring_state.disconnected(
                                                connection_key,
                                                DisconnectReason::TimedOut,
                                            );
                                            break 'conn;
                                        }
                                        let admission_maximum = existing_connection
                                            .receive_index
                                            .admission_maximum(package_id, receive_maximum);
                                        if frag_offset + frag_len > admission_maximum as u64 {
                                            if VERBOSE {
                                                println!(
                                                    "Error, frag_offset + frag_len ({}) exceeds the connection's receive maximum ({admission_maximum}) from {connection_key:?}. Disconnecting...",
                                                    frag_offset + frag_len
                                                );
                                            }
                                            refresh.retrying.remove(&connection_key);
                                            connections_map.remove(&connection_key);
                                            ring_state.disconnected(
                                                connection_key,
                                                DisconnectReason::TimedOut,
                                            );
                                            break 'conn;
                                        }
                                        let Some(slot_idx) =
                                            existing_connection.receive_index.admit_at(
                                                package_id,
                                                &mut existing_connection.unreliable_reassembly,
                                                &mut existing_connection.unreliable_fec,
                                                timestamp_ns,
                                                fec_inactive_grace_ns(state.RTT_mean, true),
                                            )
                                        else {
                                            memory_erased = true;
                                            continue;
                                        };
                                        if !existing_connection
                                            .receive_index
                                            .claim(package_id, ReceiveRole::Plain)
                                        {
                                            continue;
                                        }
                                        {
                                            let slot = &mut existing_connection
                                                .unreliable_reassembly[slot_idx];
                                            let slot_in_use = slot.completed
                                                || slot.total_len.is_some()
                                                || !slot.received.is_empty();
                                            if slot_in_use && slot.package_id != package_id {
                                                if package_id < slot.package_id {
                                                    state.stats.rx_stale_fragments += 1;
                                                    continue;
                                                }
                                                if !slot.completed {
                                                    state.stats.rx_partial_evicted += 1;
                                                }
                                                state.stats.rx_partial_evicted_bytes +=
                                                    slot.bytes_received();
                                                *slot = ReassemblySlot::new();
                                            }
                                            slot.package_id = package_id;
                                            let fec =
                                                &mut existing_connection.unreliable_fec[slot_idx];
                                            if fec.in_use()
                                                && fec.package_id != package_id
                                                && package_id > fec.package_id
                                            {
                                                if !matches!(fec.state, FecRecvState::Done) {
                                                    state.stats.rx_partial_evicted += 1;
                                                    state.stats.rx_partial_evicted_bytes +=
                                                        fec.bytes_received();
                                                }
                                                *fec = FecRecvSlot::default();
                                            }
                                        }
                                        if !existing_connection.unreliable_reassembly[slot_idx]
                                            .admit(
                                                frag_offset as usize,
                                                frag_data.len(),
                                                &existing_connection.receive_budget,
                                            )
                                        {
                                            state.stats.rx_plain_admission_refusals += 1;
                                            memory_erased = true;
                                            continue;
                                        }
                                        let (mut success, mut complete) = existing_connection
                                            .unreliable_reassembly[slot_idx]
                                            .insert(frag_offset as usize, frag_data, is_fin);
                                        if !success {
                                            state.stats.rx_insert_failures += 1;
                                            existing_connection.unreliable_reassembly[slot_idx] =
                                                ReassemblySlot::new();
                                            existing_connection.unreliable_reassembly[slot_idx]
                                                .package_id = package_id;
                                            if !existing_connection.unreliable_reassembly[slot_idx]
                                                .admit(
                                                    frag_offset as usize,
                                                    frag_data.len(),
                                                    &existing_connection.receive_budget,
                                                )
                                            {
                                                state.stats.rx_plain_admission_refusals += 1;
                                                memory_erased = true;
                                                continue;
                                            }
                                            (success, complete) = existing_connection
                                                .unreliable_reassembly[slot_idx]
                                                .insert(frag_offset as usize, frag_data, is_fin);
                                            assert!(success);
                                        }
                                        existing_connection.receive_index.accept(
                                            package_id,
                                            None,
                                            receive_maximum,
                                        );
                                        existing_connection.unreliable_reassembly[slot_idx]
                                            .last_segment_ns = timestamp_ns;
                                        if complete {
                                            state.stats.rx_messages_completed += 1;
                                            let reservation = existing_connection
                                                .unreliable_reassembly[slot_idx]
                                                .reservation
                                                .take();
                                            let completed = existing_connection
                                                .unreliable_reassembly[slot_idx]
                                                .take_complete();
                                            if thread_inner.is_reference() {
                                                receive_queue.push_reserved(
                                                    connection_key,
                                                    completed,
                                                    MAX_RECV_QUEUE_BYTES,
                                                    reservation,
                                                );
                                            } else {
                                                ring_state.message(
                                                    &thread_inner,
                                                    connection_key,
                                                    completed,
                                                );
                                            }
                                        }
                                    }
                                    if !memory_erased {
                                        state.observe_feedback_payload(payload);
                                        let app_full = application_receive_full(&thread_inner);
                                        // Local receive caps: both meters account every
                                        // frame-carrying packet (not padding-only keepalives
                                        // and probes); one over either cap is delivered but
                                        // reported as CE.
                                        let over_cap = payload.first() != Some(&0xff)
                                            && (rate_limits.in_per_connection.is_some_and(|pps| {
                                                !state.receive_cap.admit(pps, timestamp_ns)
                                            }) | rate_limits.in_total.is_some_and(|pps| {
                                                !in_total.admit(pps, timestamp_ns)
                                            }));
                                        let unique = state.ack_receiver.receive_with_rtt(
                                            nonce,
                                            timestamp_ns,
                                            ecn_marked || app_full || over_cap,
                                            &mut state.ack_timer,
                                            state.stats.rtt_us,
                                            buf_len,
                                        );
                                        if unique && !ecn_marked {
                                            state.stats.rx_app_overload_ce_marks += app_full as u64;
                                            state.stats.rx_rate_cap_ce_marks += over_cap as u64;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Queued handshakes take their share of the pass (hello_backlog).
                    if receiving && !hellos.is_empty() {
                        should_sleep = false;
                        let mut cx = hello_backlog::HelloContext {
                            listen: &listen_table,
                            listen_stops: thread_inner.native.get().map(|n| &n.listen_min_seq[..]),
                            application_protocols: &application_protocols,
                            packet_memory_recv: &mut packet_memory_recv[..],
                            packet_memory_send: &mut packet_memory_send[..],
                            connections: &mut connections_map,
                            pump_idle: &mut pump_idle,
                            waiting: &refresh.waiting,
                            receive_memory: &receive_memory,
                            connection_receive_limit,
                            max_message_size,
                            send_queue_count,
                            send_buffer_params,
                        };
                        let input_waiting = receive_round >= MAX_RECV_PACKETS_PER_TICK;
                        if !hellos.service(&mut budget, &mut cx, input_waiting) {
                            return Some(std::time::Instant::now());
                        }
                    }
                    if receiving {
                        receiving = false;
                        rx_moderation.drained(monotonic_clock_ns(), receive_round);
                        receive_round = 0;
                        // Parked peers whose own deadline or slow-lane tick has come.
                        pump_idle.wake_due(network_now);
                        pump_idle.sync(&connections_map);
                        send_keys.extend(pump_idle.active.keys().copied());
                        // Pool views: parked peers are unchanged since parking, so their
                        // views are the ones cached then.
                        views.clear();
                        views.extend(pump_idle.peers.values().filter(|p| !p.3).filter_map(|p| p.2));
                        views.extend(
                            pump_idle
                                .active
                                .keys()
                                .filter_map(|k| pool_view(k, connections_map.get(k)?)),
                        );
                        // The pooled predicate, once per pass: >= 2 connections data-active.
                        pool_pooled = views.iter().filter(|v| v.active).nth(1).is_some();
                        // At the dissolve the survivor's controller starts at the pool's rate E.
                        if pool_was_pooled && !pool_pooled {
                            if let Some(e) = pool_win.pool_handoff_pps() {
                                let now = monotonic_clock_ns();
                                for tracking in connections_map.values_mut() {
                                    let unsent = tracking.unreliable_send_buffer.has_unsent_data();
                                    if let ConnectionState::Connected(st) = &mut tracking.connection_state {
                                        if st.data_active(unsent) {
                                            st.pool_handoff(now, e);
                                        }
                                    }
                                }
                            }
                        }
                        pool_was_pooled = pool_pooled;
                        // Pool window: budget W - B with >= 2 active connections, else no gate.
                        let now = monotonic_clock_ns();
                        pool_gate.budget = pool_win.pass_quiet(
                            now,
                            &views,
                            pump_idle.quiet,
                            pool_acked_bytes,
                            pool_gate.refusals,
                        );
                        let gated = pool_gate.budget.is_some();
                        // With the gate: how many connections have DATA waiting as this pass
                        // starts (messages submitted since the last pass count before their
                        // connection is served).
                        let waiting_at_start = if gated {
                            connections_map
                                .values()
                                .filter(|c| c.unreliable_send_buffer.has_unsent_data())
                                .count() as u32
                        } else {
                            0
                        };
                        pool_gate.pass_start(waiting_at_start);
                        // With the gate, each pass starts after the connection that took the
                        // last gated packet, so no connection is systematically served first
                        // (the map's order is fixed).
                        if gated {
                            if let Some(i) = gate_last
                                .and_then(|k| send_keys.iter().position(|x| *x == k))
                            {
                                send_keys.rotate_left(i + 1);
                            }
                        }
                    }
                    if budget.expired() {
                        return Some(std::time::Instant::now());
                    }
                    // Deferred FEC decode work (PQ solves) in a bounded slice per pass, so no
                    // unit's solve stalls the receive path; completions are drained just below.
                    if !fec_decode_due.is_empty() {
                        let slice_start = monotonic_clock_ns();
                        let mut work = crate::wirehair::EncodeBudget::until(
                            std::time::Instant::now()
                                + std::time::Duration::from_nanos(FEC_DECODE_SLICE_NS),
                        );
                        let mut i = 0;
                        while i < fec_decode_due.len() {
                            let key = fec_decode_due[i];
                            let mut more = false;
                            if let Some(conn) = connections_map.get_mut(&key) {
                                for slot in conn.unreliable_fec.iter_mut() {
                                    if slot.decode_pending() {
                                        more |= slot.decode_service(
                                            key,
                                            &fec_done_tx,
                                            &conn.receive_budget,
                                            &mut work,
                                        );
                                    }
                                }
                            }
                            if more {
                                i += 1;
                            } else {
                                fec_decode_due.swap_remove(i);
                            }
                        }
                        thread_stats.fec_decode_max_slice_ns = thread_stats
                            .fec_decode_max_slice_ns
                            .max(monotonic_clock_ns().saturating_sub(slice_start));
                        budget.progressed();
                        if !fec_decode_due.is_empty() {
                            should_sleep = false;
                        }
                    }
                    // PQ units join their root in bounded copy steps (IK joins at once).
                    if !segment_flush_due.is_empty() {
                        let deadline = std::time::Instant::now()
                            + std::time::Duration::from_nanos(FEC_DECODE_SLICE_NS);
                        let mut i = 0;
                        while i < segment_flush_due.len() {
                            let (key, root) = segment_flush_due[i];
                            let mut more = false;
                            if let Some(conn) = connections_map.get_mut(&key) {
                                if let Some(idx) = conn.receive_index.get(root) {
                                    let slot = &mut conn.unreliable_reassembly[idx];
                                    while slot.package_id == root
                                        && slot.segment_flush_pending()
                                        && std::time::Instant::now() < deadline
                                    {
                                        if let Some((message, reservation)) =
                                            slot.flush_contiguous_segment()
                                        {
                                            pump_idle.wake(&key);
                                            if let ConnectionState::Connected(c) =
                                                &mut conn.connection_state
                                            {
                                                c.stats.rx_messages_completed += 1;
                                            }
                                            if thread_inner.is_reference() {
                                                receive_queue.push_reserved(
                                                    key,
                                                    message,
                                                    MAX_RECV_QUEUE_BYTES,
                                                    Some(reservation),
                                                );
                                            } else {
                                                ring_state.message(&thread_inner, key, message);
                                            }
                                            break;
                                        }
                                    }
                                    more = slot.package_id == root && slot.segment_flush_pending();
                                }
                            }
                            if more {
                                i += 1;
                            } else {
                                segment_flush_due.swap_remove(i);
                            }
                        }
                        budget.progressed();
                        if !segment_flush_due.is_empty() {
                            should_sleep = false;
                        }
                    }
                    while !budget.checkpoint() {
                        let Ok(completion) = fec_done_rx.try_recv() else {
                            break;
                        };
                        budget.progressed();
                        let key = completion.connection_key;
                        pump_idle.wake(&key);
                        if let Some(conn) = connections_map.get_mut(&key) {
                            let Some(idx) = conn.receive_index.get(completion.package_id) else {
                                continue;
                            };
                            let slot = &mut conn.unreliable_fec[idx];
                            if !completion.owns(slot, &conn.receive_budget) {
                                continue;
                            }
                            let FecCompletion {
                                message,
                                reservation: mut _reservation,
                                ..
                            } = completion;
                            let tail = monotonic_clock_ns().saturating_sub(slot.last_block_ns);
                            slot.state = FecRecvState::Done;
                            let completed = if let Some(segment) = slot.segment {
                                let Some(root_idx) = conn.receive_index.get(segment.root) else {
                                    drop(message);
                                    continue;
                                };
                                _reservation.shrink(message.capacity());
                                let root = &mut conn.unreliable_reassembly[root_idx];
                                let done = root.finish_segment(segment, message, _reservation);
                                if root.segment_flush_pending()
                                    && !segment_flush_due.contains(&(key, segment.root))
                                {
                                    segment_flush_due.push((key, segment.root));
                                }
                                done
                            } else {
                                Some((message, _reservation))
                            };
                            if let ConnectionState::Connected(c) = &mut conn.connection_state {
                                if completed.is_some() {
                                    c.stats.rx_messages_completed += 1;
                                }
                                c.stats.fec_decode_last_tail_ns = tail;
                                c.stats.fec_decode_max_tail_ns =
                                    c.stats.fec_decode_max_tail_ns.max(tail);
                            }
                            if let Some((message, reservation)) = completed {
                                if thread_inner.is_reference() {
                                    receive_queue.push_reserved(
                                        key,
                                        message,
                                        MAX_RECV_QUEUE_BYTES,
                                        Some(reservation),
                                    );
                                } else {
                                    ring_state.message(&thread_inner, key, message);
                                }
                            }
                        }
                    }
                    let current_time_now_ns = monotonic_clock_ns();
                    if budget.sampled(current_time_now_ns) {
                        return Some(std::time::Instant::now());
                    }
                    if fec_sweep_keys.is_empty()
                        && current_time_now_ns.saturating_sub(fec_sweep_ns) >= 100_000_000
                    {
                        // Only connections holding receive state (charged memory or a
                        // decode worker) have anything for the backstop to retire or join.
                        fec_sweep_keys.extend(
                            connections_map
                                .iter()
                                .filter(|(_, c)| {
                                    matches!(c.connection_state, ConnectionState::Connected(_))
                                        && !c.receive_budget.holds_nothing()
                                })
                                .map(|(k, _)| *k),
                        );
                        fec_sweep_ns = current_time_now_ns;
                    }
                    while let Some(key) = fec_sweep_keys.front().copied() {
                        if budget.sampled(monotonic_clock_ns()) {
                            return Some(std::time::Instant::now());
                        }
                        budget.progressed();
                        if let Some(conn) = connections_map.get_mut(&key) {
                            if let ConnectionState::Connected(c) = &mut conn.connection_state {
                                // An idle incomplete unit or root is kept while there is room: a
                                // stalled path often delivers its blocks seconds later. Only the
                                // backstop retires it here; earlier retirement happens on demand
                                // (`admit_at`, the worker limit, `retire_idle_for_room`).
                                let grace = OUTAGE_TIMEOUT_NS;
                                if fec_sweep_root_index == 0 {
                                    c.stats.fec_decode_timeouts += retire_inactive_fec_workers(
                                        &mut conn.unreliable_fec,
                                        current_time_now_ns,
                                        grace,
                                        false,
                                    );
                                }
                                let (delivered, done) = sweep_segment_roots_bounded(
                                    &mut conn.unreliable_reassembly,
                                    &mut fec_sweep_root_index,
                                    current_time_now_ns,
                                    grace,
                                    sweep_entry_root_checkpoint(&mut budget),
                                    |message, reservation| {
                                        if thread_inner.is_reference() {
                                            receive_queue.push_reserved(
                                                key,
                                                message,
                                                MAX_RECV_QUEUE_BYTES,
                                                Some(reservation),
                                            );
                                        } else {
                                            ring_state.message(&thread_inner, key, message);
                                        }
                                    },
                                );
                                c.stats.rx_messages_completed += delivered;
                                if !done {
                                    return Some(std::time::Instant::now());
                                }
                            }
                        }
                        fec_sweep_keys.pop_front();
                        fec_sweep_root_index = 0;
                    }
                    if receive_queue_report_time_ns + 10_000_000_000 <= current_time_now_ns {
                        if receive_queue.dropped_messages > 0
                            || receive_queue.peak_bytes > MAX_RECV_QUEUE_BYTES / 8
                        {
                            println!(
                                "STP port {my_port}: receive queue peaked at {} messages / {} B in the last 10s (cap {MAX_RECV_QUEUE_BYTES} B); dropped {} messages / {} B",
                                receive_queue.peak_messages,
                                receive_queue.peak_bytes,
                                receive_queue.dropped_messages,
                                receive_queue.dropped_bytes
                            );
                        }
                        receive_queue.peak_messages = receive_queue.messages.len();
                        receive_queue.peak_bytes = receive_queue.bytes;
                        receive_queue.dropped_messages = 0;
                        receive_queue.dropped_bytes = 0;
                        receive_queue_report_time_ns = current_time_now_ns;
                    }
                    out_total.update(
                        rate_limits.out_total,
                        current_time_now_ns,
                        connections_map.values_mut().filter_map(|conn| {
                            match &mut conn.connection_state {
                                ConnectionState::Connected(c) => Some((
                                    &mut c.out_share,
                                    c.send_sequence_number,
                                    c.outage.since_ns.is_some(),
                                )),
                                _ => None,
                            }
                        }),
                    );
                    if pq_pump.wake_ns <= current_time_now_ns {
                        // pqIK3 pump-wide flights: paced ServerHello copies and KeyFetch
                        // responses, sent from the local address the request arrived at.
                        let now = current_time_now_ns;
                        let sources = &pq_pump.reply_sources;
                        let source_for = |ip: Ipv6Addr, port: u16| {
                            sources.get(&(ip, port)).copied().unwrap_or_default()
                        };
                        let a = pq_pump.responder.poll(now, |key, d| {
                            udp_send_from(socket, source_for(key.ip, key.port), key.ip, key.port, &d[..], Dscp::Af21, false);
                        });
                        let b = pq_pump.key_fetch_server.poll(now, |ip, port, d| {
                            udp_send_from(socket, source_for(ip, port), ip, port, &d[..], Dscp::Af21, false);
                        });
                        pq_pump.wake_ns = a.unwrap_or(u64::MAX).min(b.unwrap_or(u64::MAX));
                        if pq_pump.wake_ns == u64::MAX {
                            pq_pump.reply_sources.clear();
                        }
                    }
                    while let Some(connection_key) = send_keys.front().copied() {
                        if budget.checkpoint() {
                            return Some(std::time::Instant::now());
                        }
                        send_keys.pop_front();
                        let Some(connection_tracking_data) =
                            connections_map.get_mut(&connection_key)
                        else {
                            continue;
                        };
                        // estart2: the gate opened at the pass start for at most
                        // one active connection, but messages that arrive during
                        // the pass make others active: the second connection
                        // served with DATA arms the gate for the rest of the pass
                        // (estart1 left the whole pass open: a 40-connection
                        // pulse then left at once).
                        let source = connection_tracking_data.source();
                        connection_tracking_data.service_replacement(
                            current_time_now_ns,
                            &mut replacement_responses,
                            |ip, port, flight| {
                                udp_send_from(
                                    socket,
                                    source,
                                    ip,
                                    port,
                                    flight,
                                    Dscp::Af21,
                                    false,
                                )
                            },
                        );
                        if let ConnectionState::Connected(state) =
                            &mut connection_tracking_data.connection_state
                        {
                            // Hourly self-migration (§3.6): only the PQ initiator holds a
                            // schedule; it redials from this association's own socket.
                            if let (Some(migration), Some(me), Ok(peer_id)) = (
                                state.pq_migration.as_deref_mut(),
                                &connection_tracking_data.my_transport_identity_keypair.pq,
                                <[u8; crate::pq_wire::ID_LEN]>::try_from(
                                    &connection_tracking_data.other_transport_identity[..],
                                ),
                            ) {
                                let (ip, port) = (
                                    connection_tracking_data.other_ip,
                                    connection_tracking_data.other_port,
                                );
                                let outcome = service_pq_migration(
                                    migration,
                                    me,
                                    crate::pq_wire::sender_prefix_for(&peer_id),
                                    state.magic2,
                                    current_time_now_ns,
                                    pq_migration_interval_ns,
                                    pq_migration_timeout_ns,
                                    |d| {
                                        udp_send_from(socket, source, ip, port, d, Dscp::Af21, false);
                                    },
                                );
                                if let Some(n) = thread_inner.native.get() {
                                    let counter = match outcome {
                                        PqMigrationService::Idle => None,
                                        PqMigrationService::Started => Some(&n.counters.pq_migrations_started),
                                        PqMigrationService::Failed => Some(&n.counters.pq_migration_failures),
                                    };
                                    if let Some(counter) = counter {
                                        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        let connection_key = &connection_key;
                        let mut pq_connect_failure = None;
                        let keep = (|| {
                            match &mut connection_tracking_data.connection_state {
                                ConnectionState::SendingClientHelloPq(attempt) => {
                                    let Some(me) = &connection_tracking_data.my_transport_identity_keypair.pq
                                    else {
                                        return false;
                                    };
                                    let Ok(peer_id) = <[u8; crate::pq_wire::ID_LEN]>::try_from(
                                        &connection_tracking_data.other_transport_identity[..],
                                    ) else {
                                        return false;
                                    };
                                    let (ip, port) = (
                                        connection_tracking_data.other_ip,
                                        connection_tracking_data.other_port,
                                    );
                                    return match service_pq_initiator(
                                        attempt,
                                        me,
                                        &peer_id,
                                        &mut pq_pump,
                                        current_time_now_ns,
                                        connection_tracking_data
                                            .creation_time_ns
                                            .saturating_add(PQ_CONNECT_TIMEOUT_NS),
                                        &application_protocols,
                                        |d| {
                                            udp_send_from(socket, source, ip, port, d, Dscp::Af21, false);
                                        },
                                    ) {
                                        PqInitiatorService::Keep => true,
                                        PqInitiatorService::TimedOut => false,
                                        PqInitiatorService::Failed(reason) => {
                                            pq_connect_failure = Some(reason);
                                            false
                                        }
                                    };
                                }
                                ConnectionState::SendingClientHello {
                                    magic1,
                                    last_sent_time_ns,
                                    hello_packet_payload,
                                    handshake,
                                } => {
                                    return retry_handshake(
                                        connection_tracking_data.creation_time_ns,
                                        last_sent_time_ns,
                                        current_time_now_ns,
                                        30_000_000_000,
                                        || {
                                            udp_send_from(
                                                socket, source,
                                                connection_tracking_data.other_ip,
                                                connection_tracking_data.other_port,
                                                &hello_packet_payload,
                                                Dscp::Af21,
                                                false,
                                            )
                                        },
                                    );
                                }
                                ConnectionState::SendingServerHello {
                                    magic1,
                                    magic2: _,
                                    cipher,
                                    last_sent_time_ns,
                                    hello_packet_payload,
                                    pq: _,
                                } => {
                                    cipher.expire_previous(current_time_now_ns);
                                    return retry_handshake(
                                        connection_tracking_data.creation_time_ns,
                                        last_sent_time_ns,
                                        current_time_now_ns,
                                        15_000_000_000,
                                        || {
                                            udp_send_from(
                                                socket, source,
                                                connection_tracking_data.other_ip,
                                                connection_tracking_data.other_port,
                                                &hello_packet_payload,
                                                Dscp::Af21,
                                                false,
                                            )
                                        },
                                    );
                                }
                                ConnectionState::Connected(state) => {
                                    // The per-iteration baseline sample is re-taken in every
                                    // service call before resumed send_keys are processed.
                                    service_connection(state, current_time_now_ns, service_call, service_entered_ns);
                                    debug_assert!(
                                        state.magic2 != 0,
                                        "Connection entered Connected state without negotiating magic2"
                                    );
                                    if let Some(cipher) = &mut state.cipher {
                                        cipher.expire_previous(current_time_now_ns);
                                    }
                                    if state.send_exhausted(
                                        &connection_tracking_data.unreliable_send_buffer,
                                    ) {
                                        return false;
                                    }
                                    if state.peer_expired(
                                        current_time_now_ns,
                                        authenticated_peer_liveness,
                                    ) {
                                        if VERBOSE {
                                            println!(
                                                "Disconnected from: {:?}.",
                                                connection_tracking_data.other_transport_identity
                                            );
                                        }
                                        return false;
                                    }
                                    prepare_connected_send_tick(
                                        state,
                                        &mut connection_tracking_data.unreliable_send_buffer,
                                        current_time_now_ns,
                                    );
                                    // Pool window gate: while the pump is pooled, the data-class
                                    // datagrams of a data-active connection draw on the window's
                                    // budget, at most one per connection per pass. ACK-only
                                    // datagrams, and probes and keep-alives of a connection that is
                                    // not data-active, are not gated.
                                    let data_waiting = connection_tracking_data
                                        .unreliable_send_buffer
                                        .has_unsent_data();
                                    let data_active = state.data_active(data_waiting);
                                    state.ack_capacity.data_active(current_time_now_ns, data_active);
                                    state.note_risk_limited(data_active);
                                    let gated = pool_gate.budget.is_some() && data_active;
                                    let mut gate_took = false;
                                    let mut gate_refused = false;
                                    if gated && data_waiting {
                                        pool_gate.note_waiting();
                                    }
                                    if current_time_now_ns > state.ack_timer {
                                        {
                                            let Some(virtual_nonce) = state.reserve_ack_nonce()
                                            else {
                                                return false;
                                            };
                                            let a = state.ack_receiver.ack(current_time_now_ns);
                                            state.stats.ack_delay_us_max =
                                                state.stats.ack_delay_us_max.max(a.delay_us);
                                            let encoded = a.encode();
                                            let Some(o) = seal_connected_packet(
                                                &mut state.cipher,
                                                connection_tracking_data.two_byte_send_prefix,
                                                virtual_nonce,
                                                &encoded,
                                                &mut packet_memory_send[..],
                                                current_time_now_ns,
                                            ) else {
                                                return false;
                                            };
                                            let ack_overload =
                                                application_receive_full(&thread_inner);
                                            let sent = udp_send_from(
                                                socket, source,
                                                connection_tracking_data.other_ip,
                                                connection_tracking_data.other_port,
                                                &packet_memory_send[..o],
                                                Dscp::Af21,
                                                ack_overload,
                                            );
                                            if sent.error.is_none() && ack_overload {
                                                state.stats.ack_app_overload_ce_sent += 1;
                                            }
                                            finish_connected_send(
                                                state,
                                                &mut connection_tracking_data
                                                    .unreliable_send_buffer,
                                                ConnectedSendKind::Ack,
                                                sent,
                                                current_time_now_ns,
                                                &packet_memory_send[..o],
                                                &[],
                                                connection_tracking_data.two_byte_send_prefix,
                                            );
                                            state.update_feedback_deadline(current_time_now_ns);
                                        }
                                    }
                                    if state.outage.since_ns.is_none()
                                        && state.send_sequence_number
                                            > state.packets_waiting_ack_tail
                                        && state.outage.pending_since_ns.is_some_and(|start| {
                                            current_time_now_ns.saturating_sub(
                                                start.max(state.last_ack_received_time),
                                            ) >= OUTAGE_ACK_SILENCE_NS
                                        })
                                    {
                                        enter_outage(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                            current_time_now_ns,
                                            connection_tracking_data.two_byte_send_prefix,
                                        );
                                    }
                                    if state.outage.since_ns.is_none()
                                        && current_time_now_ns >= state.recovery.next_probe
                                        && !connection_tracking_data
                                            .unreliable_send_buffer
                                            .target_copy_pending()
                                        && state.send_sequence_number
                                            - state.packets_waiting_ack_tail
                                            < PACKETS_WAITING_ACK_CAPACITY - 1
                                        && !state.gate.probe_defers(
                                            gated,
                                            data_waiting,
                                            pool_gate.others_waiting(data_waiting),
                                            current_time_now_ns,
                                            state.recovery.next_probe,
                                        )
                                        && gate_ready(&pool_gate, gated, gate_took,
                                            &mut gate_refused,
                                        )
                                    {
                                        let probe_size =
                                            state.recovery.probe_size(state.current_tu);
                                        let kind = if probe_size == crate::mtu_recovery::MIN_TU {
                                            ConnectedSendKind::Reachability
                                        } else {
                                            ConnectedSendKind::ReachabilityCurrent
                                        };
                                        let payload_len = probe_size as usize
                                - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
                                        packet_memory_send[..payload_len].fill(0xff);
                                        let Some(packet_len) = seal_connected_packet(
                                            &mut state.cipher,
                                            connection_tracking_data.two_byte_send_prefix,
                                            state.send_sequence_number,
                                            &packet_memory_send[..payload_len],
                                            &mut packet_memory_encrypted[..],
                                            current_time_now_ns,
                                        ) else {
                                            return false;
                                        };
                                        let sent = udp_send_from(
                                            socket, source,
                                            connection_tracking_data.other_ip,
                                            connection_tracking_data.other_port,
                                            &packet_memory_encrypted[..packet_len],
                                            Dscp::BestEffort,
                                            false,
                                        );
                                        finish_connected_send(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                            kind,
                                            sent,
                                            current_time_now_ns,
                                            &packet_memory_encrypted[..packet_len],
                                            &[],
                                            connection_tracking_data.two_byte_send_prefix,
                                        );
                                        gate_take(&mut pool_gate, gated, network_charge(state.current_tu), &mut gate_took);
                            state.gate.probe_yielded = false;
                                    }
                                    if state.outage.since_ns.is_some() {
                                        if !send_outage_probe_if_due(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                            connection_tracking_data.two_byte_send_prefix,
                                            current_time_now_ns,
                                            &mut packet_memory_send[..],
                                            &mut packet_memory_encrypted[..],
                                            |packet, dscp| udp_send_from(
                                                socket, source,
                                                connection_tracking_data.other_ip,
                                                connection_tracking_data.other_port,
                                                packet,
                                                dscp,
                                                false,
                                            ),
                                        ) { return false; }
                                        return true;
                                    }
                                    if state.congestion_event_time_ns == 0 {
                                        state.congestion_event_rate_upps = cc.initial_rate_upps;
                                        state.congestion_event_time_ns = current_time_now_ns;
                                        state.reset_local_guard(current_time_now_ns);
                                    }
                                    state.anchor_paused(current_time_now_ns);
                                    state.out_hold_pause(current_time_now_ns);
                                    update_connection_rtt(state, current_time_now_ns, &cc);
                                    // Seals happen during packet building, before the send commits.
                                    // Use this tick's RTT, but leave existing expiry snapshots fixed.
                                    connection_tracking_data.unreliable_send_buffer
                                        .p4_refresh_hold(state.p4_forget_hold_ns());
                                    let time_to_bandwidth_recovery = curve_k_ns(&cc, state.RTT_mean);
                                    let (ce_seq, ce_sent) =
                                        (state.ecn_oldest_seq, state.ecn_oldest_send_time);
                                    if apply_ecn_congestion(
                                        state,
                                        current_time_now_ns,
                                        &cc,
                                        max_pps,
                                    ) {
                                        accept_cc_event(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                            AcceptedCcEvent {
                                                kind: CC_EVENT_CE,
                                                evidence_seq: ce_seq,
                                                evidence_sent_ns: ce_sent,
                                                feedback_ns: current_time_now_ns,
                                            },
                                        );
                                    }
                                    // First-sample CE can queue a startup handoff during RX.
                                    // Drain it before timeout/FEC finalization, even without a cut here.
                                    drain_accepted_cc_events(
                                        state,
                                        &mut connection_tracking_data.unreliable_send_buffer,
                                    );
                                    let time_to_considered_dropped = state.loss_timer.timeout_ns(
                                        state.RTT_mean as u64 * 100_000,
                                        current_time_now_ns
                                            .saturating_sub(state.last_ack_received_time),
                                        &cc,
                                    );
                                    assert!(
                                        state.send_sequence_number - state.packets_waiting_ack_tail
                                            < PACKETS_WAITING_ACK_CAPACITY
                                    );
                                    while state.packets_waiting_ack_tail
                                        < state.send_sequence_number
                                    {
                                        if budget.checkpoint() {
                                            return true;
                                        }
                                        let bit_index = state.packets_waiting_ack_tail
                                            % PACKETS_WAITING_ACK_CAPACITY;
                                        state.declared_lost_field[(bit_index / 64) as usize] &=
                                            !(1u64 << (bit_index % 64));
                                        if state.packets_waiting_ack_field
                                            [(bit_index / 64) as usize]
                                            & (1u64 << (bit_index % 64))
                                            != 0
                                        {
                                            let mut send_time =
                                                state.send_time(state.packets_waiting_ack_tail);
                                            let original_send_time = send_time;
                                            if send_time != 0
                                                && (state.RTT_mean == 0
                                                    || send_age_ns(current_time_now_ns, send_time)
                                                        < time_to_considered_dropped)
                                            {
                                                break;
                                            }
                                            if send_time == 0 {
                                                let history_ns = 4_295_000_000;
                                                send_time =
                                                    current_time_now_ns.saturating_sub(history_ns);
                                            }
                                            if state.packets_waiting_ack_tail
                                                == state.tu_probe_sequence_number
                                            {
                                                state.finish_upward_probe(
                                                    false,
                                                    state.last_sent_tu_probe_time_ns,
                                                    current_time_now_ns,
                                                );
                                                state.stats.tu_probes_lost += 1;
                                            } else {
                                                let trigger = count_congestion_signal(
                                                    state,
                                                    state.packets_waiting_ack_tail,
                                                    send_time,
                                                    current_time_now_ns,
                                                    &cc,
                                                );
                                                if trigger {
                                                    if apply_loss_congestion(
                                                        state,
                                                        send_time,
                                                        current_time_now_ns,
                                                        &cc,
                                                        max_pps,
                                                    ) {
                                                        let seq = state.packets_waiting_ack_tail;
                                                        accept_cc_event(
                                                            state,
                                                            &mut connection_tracking_data
                                                                .unreliable_send_buffer,
                                                            AcceptedCcEvent {
                                                                kind: CC_EVENT_TIMEOUT,
                                                                evidence_seq: seq,
                                                                evidence_sent_ns:
                                                                    original_send_time,
                                                                feedback_ns: current_time_now_ns,
                                                            },
                                                        );
                                                    }
                                                }
                                                assert!(
                                                    state.packets_in_flight > 0,
                                                    "packets_in_flight underflow"
                                                );
                                                state.packets_in_flight -= 1;
                                                state.packet_lost_since_last_print += 1;
                                                state.stats.packets_lost += 1;
                                                if state.packets_waiting_ack_tail
                                                    < state.outage.ignore_loss_before_seq
                                                {
                                                    state.outage.ignored_losses += 1;
                                                }
                                                state.declared_lost_field
                                                    [(bit_index / 64) as usize] |=
                                                    1u64 << (bit_index % 64);
                                            }
                                        }
                                        state.packets_waiting_ack_field
                                            [(bit_index / 64) as usize] &=
                                            !(1u64 << (bit_index % 64));
                                        let lost = state.declared_lost_field
                                            [(bit_index / 64) as usize]
                                            & (1u64 << (bit_index % 64))
                                            != 0;
                                        if state.packets_waiting_ack_tail
                                            >= state.outage.ignore_loss_before_seq
                                        {
                                            if let Some(a) = &mut connection_tracking_data
                                                .unreliable_send_buffer
                                                .fec_adaptive
                                            {
                                                a.on_sequence_finalized(
                                                    state.packets_waiting_ack_tail,
                                                    lost,
                                                    current_time_now_ns,
                                                );
                                            }
                                        }
                                        state.recovery.packet_finalized(
                                            state.packets_waiting_ack_tail, lost,
                                        );
                                        state
                                            .sent_records
                                            .finalized(state.packets_waiting_ack_tail, lost);
                                        rand_finalize_packet(
                                            state,
                                            state.packets_waiting_ack_tail,
                                            lost,
                                        );
                                        drain_accepted_cc_events(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                        );
                                        connection_tracking_data
                                            .unreliable_send_buffer
                                            .fec_on_packet_finalized(
                                                state.packets_waiting_ack_tail,
                                                lost,
                                            );
                                        state.packets_waiting_ack_tail += 1;
                                    }
                                    state.congestion_event_rate_upps =
                                        state.congestion_event_rate_upps.max(1);
                                    state.delay_pre_rate(current_time_now_ns, &cc, max_pps);
                                    let (allowed_bandwidth_upps, cubic_mode) = if state
                                        .is_app_limited
                                    {
                                        (
                                            state_rate(
                                                state,
                                                state.app_limit_time_offset,
                                                time_to_bandwidth_recovery,
                                                &cc,
                                            )
                                            .0,
                                            'A',
                                        )
                                    } else {
                                        state_rate(
                                            state,
                                            current_time_now_ns - state.congestion_event_time_ns,
                                            time_to_bandwidth_recovery,
                                            &cc,
                                        )
                                    };
                                    // In COMPETE the Cubic window proposes the rate (mode 'C'); the local and
                                    // delivery-growth limits below apply to it unchanged.
                                    let (allowed_bandwidth_upps, cubic_mode) = match state.compete_rate(
                                        current_time_now_ns,
                                        allowed_bandwidth_upps,
                                        max_pps,
                                    ) {
                                        Some(rate) => (rate, 'C'),
                                        None => (allowed_bandwidth_upps, cubic_mode),
                                    };
                                    let allowed_bandwidth_upps = state.queue_clamp(
                                        current_time_now_ns,
                                        allowed_bandwidth_upps,
                                        &cc,
                                        max_pps,
                                    );
                                    let allowed_bandwidth_upps = local_rate_limit(
                                        allowed_bandwidth_upps.max(1),
                                        max_pps,
                                    );
                                    // Pump-wide outgoing cap: the shared level bounds the
                                    // rate like `max_pps`. `out_held`: the level, not the
                                    // curve or delivery evidence, is what binds.
                                    let out_want = state.delivery_growth.bound(allowed_bandwidth_upps);
                                    let out_held = allowed_bandwidth_upps > out_total.level_upps
                                        && state.delivery_growth.bound(out_total.level_upps)
                                            == out_total.level_upps;
                                    let allowed_bandwidth_upps = state
                                        .delivery_growth
                                        .limit(allowed_bandwidth_upps.min(out_total.level_upps));
                                    // While the pump is pooled the window bounds the total: a
                                    // connection's own controller (collapsed to its gated delivery)
                                    // is not the limit below the pool's delivery per active connection.
                                    let allowed_bandwidth_upps = match pool_gate.budget.and_then(|_| pool_win.pool_floor_pps()) {
                                        Some(f) => allowed_bandwidth_upps
                                            .max(local_rate_limit(f.saturating_mul(1_000_000), max_pps)),
                                        None => allowed_bandwidth_upps,
                                    };
                                    state.stats.cc_rate_upps = allowed_bandwidth_upps;
                                    // Gated: the FEC and risk planning hint (`PoolGate::share`).
                                    state.gate.plan_upps =
                                        gated.then(|| pool_gate.share(pool_window::PLAN_TOTAL, data_waiting));
                                    let (risk_rate, risk_app) = if state.delay_quiets_risk(current_time_now_ns) {
                                        (0, None)
                                    } else {
                                        let rate = allowed_bandwidth_upps
                                            .min(state.gate.plan_upps.unwrap_or(u64::MAX));
                                        // Headroom the sender never uses is not probing; the risk ratio reads
                                        // the rate it actually sends at. Backlogged: the measured send rate.
                                        // Not backlogged: the recent send rate here, plus each new root's own
                                        // packets at its admission (`root_send_rate`). Both handshakes.
                                        match state.risk_send.rate(current_time_now_ns) {
                                            Some(sent) => (rate.min(sent), None),
                                            None => {
                                                let recent = state.risk_send.recent(current_time_now_ns).min(rate);
                                                (recent, Some((recent, rate, state.risk_send.tail(current_time_now_ns))))
                                            }
                                        }
                                    };
                                    crate::target_validation::risk_rate(
                                        &state.target_state,
                                        risk_rate,
                                        state.congestion_event_rate_upps,
                                        cubic_mode,
                                        if state.RTT_mean == u16::MAX {
                                            0
                                        } else {
                                            state.RTT_mean as u64 * 100_000
                                        },
                                        risk_app,
                                    );
                                    let allowed_packets_in_flight = state
                                        .allowed_flight(current_time_now_ns, allowed_bandwidth_upps);
                                    let mut packet_send_allowance_now = state.startup.pacing.grant(
                                        allowed_bandwidth_upps,
                                        state.current_tu,
                                        current_time_now_ns,
                                        // Held at the send gate: no credit builds up
                                        // beyond one packet, so no burst on release.
                                        state.is_app_limited
                                            || (gated && state.gate.refused),
                                        state.pace_quantum_ns(),
                                    );
                                    let pacing_first_sequence = state.send_sequence_number;
                                    let local_drops_before = state.stats.local_send_drops;
                                    state.stats.pacing_commanded_packets +=
                                        packet_send_allowance_now;
                                    state.current_tu = state.current_tu.min(
                                        ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE
                                            as u64,
                                    );
                                    if !connection_tracking_data.unreliable_send_buffer.target_copy_pending() && state.send_sequence_number - state.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1 && state.current_tu != ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64 && state.tu_probe_sequence_number == u64::MAX && !(gated && (data_waiting || pool_gate.others_waiting(data_waiting)) && GateHold::tu_probe_defers(state.upward_probe_due(current_time_now_ns), current_time_now_ns)) && gate_ready(&pool_gate, gated, gate_took, &mut gate_refused) && state.prepare_upward_probe(current_time_now_ns) {
                            let payload_size = state.tu_probe_size as usize - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
                            let null_bytes = [0xffu8; ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE];
                            let virtual_nonce = state.send_sequence_number;
                            let Some(packet_len) = seal_connected_packet(&mut state.cipher, connection_tracking_data.two_byte_send_prefix,
                                virtual_nonce, &null_bytes[..payload_size], &mut packet_memory_encrypted[..], current_time_now_ns) else { return false; };
                            let send_time_ns = udp_send_from(socket, source, connection_tracking_data.other_ip, connection_tracking_data.other_port, &packet_memory_encrypted[0..packet_len], Dscp::BestEffort, false);
                            finish_connected_send(state, &mut connection_tracking_data.unreliable_send_buffer,
                                ConnectedSendKind::MtuProbe, send_time_ns, current_time_now_ns, &packet_memory_encrypted[..packet_len],
                                &[], connection_tracking_data.two_byte_send_prefix);
                            gate_take(&mut pool_gate, gated, network_charge(state.current_tu), &mut gate_took); }
                                    let payload_size = state.current_tu as usize - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
                                    if !connection_tracking_data
                                        .unreliable_send_buffer
                                        .target_copy_pending()
                                        && state.send_sequence_number
                                            - state.packets_waiting_ack_tail
                                            < PACKETS_WAITING_ACK_CAPACITY - 1
                                        && state.last_sent_data_packet + 15_000_000_000 / 3
                                            < current_time_now_ns
                                        && gate_ready(&pool_gate, gated, gate_took,
                                            &mut gate_refused,
                                        )
                                    {
                                        let null_bytes = [0xffu8; ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE];
                                        let virtual_nonce = state.send_sequence_number;
                                        let Some(packet_len) = seal_connected_packet(
                                            &mut state.cipher,
                                            connection_tracking_data.two_byte_send_prefix,
                                            virtual_nonce,
                                            &null_bytes[..payload_size],
                                            &mut packet_memory_encrypted[..],
                                            current_time_now_ns,
                                        ) else {
                                            return false;
                                        };
                                        let send_time_ns = udp_send_from(
                                            socket, source,
                                            connection_tracking_data.other_ip,
                                            connection_tracking_data.other_port,
                                            &packet_memory_encrypted[0..packet_len],
                                            Dscp::Af21,
                                            false,
                                        );
                                        finish_connected_send(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                            ConnectedSendKind::Keepalive,
                                            send_time_ns,
                                            current_time_now_ns,
                                            &packet_memory_encrypted[..packet_len],
                                            &[],
                                            connection_tracking_data.two_byte_send_prefix,
                                        );
                                        packet_send_allowance_now =
                                            packet_send_allowance_now.saturating_sub(1);
                                        gate_take(&mut pool_gate, gated, network_charge(state.current_tu), &mut gate_took);
                                    }
                                    connection_tracking_data.unreliable_send_buffer.set_rate(
                                        rate_mul_div(
                                            allowed_bandwidth_upps,
                                            payload_size as u64,
                                            1_000_000,
                                        ),
                                    );
                                    {
                                        let buf =
                                            &mut connection_tracking_data.unreliable_send_buffer;
                                        let a = buf.fec_adaptive.get_or_insert_with(|| {
                                            crate::fec_adapt::FecAdaptiveState::new(
                                                crate::ship::FEC,
                                                current_time_now_ns,
                                            )
                                        });
                                        a.on_tick(current_time_now_ns);
                                        if a.base_parity_active() || a.budget_base_active() {
                                            let known =
                                                state.RTT_mean != 0 && state.RTT_mean != u16::MAX;
                                            // With the send gate, plan repairs at the rate
                                            // the gate gives this connection now.
                                            let plan_upps = allowed_bandwidth_upps
                                                .min(state.gate.plan_upps.unwrap_or(u64::MAX));
                                            a.set_base_context(
                                                current_time_now_ns,
                                                plan_upps,
                                                known.then_some(time_to_considered_dropped),
                                            );
                                        }
                                        buf.set_overhead();
                                    }
                                    let mut unreliable_payload_size = 0;
                                    let mut attempted_fill = false;
                                    let mut data_refused = false;
                                    drain_accepted_cc_events(
                                        state,
                                        &mut connection_tracking_data.unreliable_send_buffer,
                                    );
                                    while state.current_tu as usize == payload_size + total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap()
                            && !budget.expired() && state.send_sequence_number - state.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1 && packet_send_allowance_now > 0 && state.data_pacing_ready(allowed_packets_in_flight) && gate_ready(&pool_gate, gated, gate_took, &mut data_refused) && {
                            attempted_fill = true;
                            connection_tracking_data.unreliable_send_buffer.fec_prepare_packet(state.send_sequence_number);
                            { unreliable_payload_size = connection_tracking_data.unreliable_send_buffer.fill_packet(&mut packet_memory_send[..payload_size]); }
                            unreliable_payload_size > 0 } {
                            // Every datagram with application data is exactly its queue's TU, at most the current TU.
                            assert!(unreliable_payload_size <= payload_size, "application data exceeds the current TU");
                            if unreliable_payload_size < payload_size {
                                QUEUE_TU_BELOW_CURRENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            let virtual_nonce = state.send_sequence_number;
                            let Some(packet_len) = seal_connected_packet(&mut state.cipher, connection_tracking_data.two_byte_send_prefix,
                                virtual_nonce, &packet_memory_send[..unreliable_payload_size], &mut packet_memory_encrypted[..], current_time_now_ns) else { return false; };
                            should_sleep = false;
                            let send_time_ns = udp_send_from(socket, source, connection_tracking_data.other_ip, connection_tracking_data.other_port, &packet_memory_encrypted[0..packet_len], connection_tracking_data.unreliable_send_buffer.last_dscp, false);
                            budget.sampled(send_time_ns.attempted_at_ns);
                            budget.progressed();
                            finish_connected_send(state, &mut connection_tracking_data.unreliable_send_buffer,
                                ConnectedSendKind::Data, send_time_ns, current_time_now_ns, &packet_memory_encrypted[..packet_len],
                                &packet_memory_send[..unreliable_payload_size], connection_tracking_data.two_byte_send_prefix);
                            gate_take(&mut pool_gate, gated, network_charge(packet_len as u64), &mut gate_took);
                            state.gate.probe_yielded |= state.gate.probe_deferred;
                            packet_send_allowance_now = packet_send_allowance_now.saturating_sub(1); }
                                    let pacing_burst =
                                        state.send_sequence_number - pacing_first_sequence;
                                    if pacing_burst != 0 {
                                        state.stats.pacing_batches += 1;
                                        state.stats.pacing_packets += pacing_burst;
                                        state.stats.pacing_max_burst =
                                            state.stats.pacing_max_burst.max(pacing_burst);
                                        let class = RX_BURST_CLASS_MAX
                                            .iter()
                                            .position(|n| pacing_burst <= *n)
                                            .unwrap_or(6);
                                        state.stats.pacing_burst_hist[class] += 1;
                                    }
                                    let has_data = connection_tracking_data
                                        .unreliable_send_buffer
                                        .has_unsent_data();
                                    let observed_ns = monotonic_clock_ns();
                                    update_app_limit(state, current_time_now_ns, has_data);
                                    // Refused by the send gate: held like the shared level
                                    // holds (curve and startup clocks paused).
                                    let gate_refused = gated
                                        && (gate_refused || (data_refused && has_data));
                                    if gated {
                                        state.gate.service(gate_refused, &mut pool_gate.refusals);
                                        if gate_took {
                                            gate_last = Some(*connection_key);
                                        }
                                    }
                                    state.delay.pass_end(
                                        has_data && state.packets_in_flight >= allowed_packets_in_flight,
                                        has_data,
                                    );
                                    state.out_hold_set(
                                        has_data && (out_held || gate_refused),
                                        if has_data { out_want } else { 0 },
                                        current_time_now_ns,
                                    );
                                    let eligible = local_service_has_work(has_data, attempted_fill, unreliable_payload_size)
                                        && !gate_refused
                                        && state.outage.since_ns.is_none()
                                        && state.send_sequence_number - state.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1
                                        && state.packets_in_flight < allowed_packets_in_flight
                                        && state.stats.local_send_drops == local_drops_before;
                                    // Pacing-limited: the pump wakes for this peer when a
                                    // batch of credit has accrued, not on the active-retry poll.
                                    let pacing_wait = if packet_send_allowance_now > 0
                                        && state.startup.pacing.ready(state.current_tu) {
                                        0
                                    } else {
                                        state.startup.pacing.batch_wait_ns(
                                            allowed_bandwidth_upps,
                                            state.current_tu,
                                            state.pace_quantum_ns(),
                                        ).max(1)
                                    };
                                    state.pace_wake_ns = if eligible && pacing_wait > 0 {
                                        state.startup.pacing.last_ns.saturating_add(pacing_wait)
                                    } else { 0 };
                                    local_service_obligation(state, observed_ns, service_call, eligible, pacing_wait);
                                    if state.last_status_print_time + 1_000_000_000
                                        < current_time_now_ns
                                    {
                                        state.last_status_print_time = current_time_now_ns;
                                        state.packet_since_last_print = 0;
                                        state.packet_lost_since_last_print = 0;
                                        state.max_in_flight_since_last_print =
                                            state.packets_in_flight;
                                    }
                                }
                            }
                            true
                        })();
                        budget.progressed();
                        if !keep {
                            if let Some(reason) = pq_connect_failure {
                                ring_state.connect_failed(*connection_key, reason);
                            }
                            refresh.retrying.remove(connection_key);
                            connections_map.remove(connection_key);
                            pump_idle.removed(connection_key);
                            ring_state.disconnected(*connection_key, DisconnectReason::TimedOut);
                        }
                    }
                    receiving = true;
                    budget.progressed();
                    if thread_inner.native.get().is_some() {
                        // A peer can only be gone after a connection went away.
                        if pump_idle.take_changed(
                            connections_map.len() + refresh.waiting.len(),
                            network_now,
                        ) {
                            let gone: Vec<_> = ring_state
                                .peers
                                .keys()
                                .chain(ring_state.connects.keys())
                                .copied()
                                .filter(|k| {
                                    !connections_map.contains_key(k)
                                        && !refresh.waiting.contains_key(k)
                                })
                                .collect();
                            for peer in gone {
                                ring_state.disconnected(peer, DisconnectReason::TimedOut);
                            }
                        }
                        ring_state.flush(&thread_inner);
                    }
                    if thread_inner
                        .ready
                        .enabled
                        .load(std::sync::atomic::Ordering::Acquire)
                    {
                        // Idle peers are connected and unchanged since classification
                        // (any change wakes them first); their queued bytes are cached.
                        pump_idle.sync(&connections_map);
                        let mut connected = pump_idle.len();
                        let mut changed = false;
                        let mut used = pump_idle.used;
                        for key in pump_idle.active.keys() {
                            let Some(conn) = connections_map.get(key) else {
                                continue;
                            };
                            used = used.saturating_add(
                                conn.unreliable_send_buffer
                                    .queues
                                    .iter()
                                    .map(|q| q.queue_bytes_filled as usize)
                                    .sum::<usize>(),
                            );
                            if conn.is_connected() {
                                connected += 1;
                                changed |= ready_peers.get(key) != Some(&conn.handshake_hash);
                            }
                        }
                        changed |= connected != ready_peers.len();
                        if changed {
                            ready_peers.clear();
                            ready_peers.extend(
                                connections_map
                                    .iter()
                                    .filter(|(_, c)| c.is_connected())
                                    .map(|(k, c)| (*k, c.handshake_hash)),
                            );
                        }
                        let receive_ready = !receive_notified && !receive_queue.messages.is_empty();
                        receive_notified |= receive_ready;
                        let space_ready = thread_inner.send_space_ready(used, ready_used);
                        ready_used = used;
                        if changed || receive_ready || space_ready {
                            thread_inner.transport_ready();
                        }
                    }
                    if should_sleep {
                        let now = monotonic_clock_ns();
                        let mut deadline = now.saturating_add(100_000_000);
                        let mut include = |due| {
                            deadline = deadline.min(next_service_deadline(now, due));
                        };
                        include(fec_sweep_ns.saturating_add(100_000_000));
                        if let Some(due) = refresh.network_deadline_ns() {
                            include(due);
                        }
                        for (_, _, started) in refresh.waiting.values() {
                            include(started.saturating_add(30_000_000_000));
                        }
                        // pqIK3 responder flights and KeyFetch responses (pq_wire poll wakes).
                        include(pq_pump.wake_ns);
                        let mut active_retry = false;
                        let mut rx_hold_cap = RX_MOD_MAX_NS;
                        if pump_idle.slow_lane_ns <= now {
                            pump_idle.slow_lane_ns = now.saturating_add(PUMP_SLOW_LANE_NS);
                        }
                        let slow_lane_ns = pump_idle.slow_lane_ns;
                        pump_idle.sync(&connections_map);
                        walk_keys.clear();
                        walk_keys.extend(pump_idle.active.keys().copied());
                        for key in &walk_keys {
                            let Some(conn) = connections_map.get(key) else {
                                continue;
                            };
                            // This connection's own earliest service deadline.
                            let mut conn_due = u64::MAX;
                            let mut idle_candidate = false;
                            let mut park_candidate = false;
                            {
                            let mut include = |due| {
                                conn_due = conn_due.min(next_service_deadline(now, due));
                            };
                                if let Some(candidate) = &conn.replacement {
                                    if let ConnectionState::SendingServerHello {
                                        last_sent_time_ns,
                                        ..
                                    } = &candidate.connection_state
                                    {
                                        include(last_sent_time_ns.saturating_add(2_500_000_001));
                                        include(
                                            candidate
                                                .creation_time_ns
                                                .saturating_add(REPLACEMENT_LIFETIME_NS + 1),
                                        );
                                    }
                                }
                                let cipher = match &conn.connection_state {
                                    ConnectionState::Connected(c) => c.cipher.as_ref(),
                                    ConnectionState::SendingServerHello { cipher, .. } => Some(cipher),
                                    _ => None,
                                };
                                if let Some(cipher) = cipher.filter(|c| c.old.is_some()) {
                                    include(cipher.previous_until_ns.saturating_add(1));
                                }
                                match &conn.connection_state {
                                    ConnectionState::Connected(c) => {
                                        rx_moderation.path(c.target_min_rtt_ns);
                                        if let Some(m) = &c.pq_migration {
                                            include(m.wake_ns());
                                        }
                                        // Held at the pool window's gate: its unsent data is
                                        // served again at once (the budget is recomputed every
                                        // pass), not at the active-retry poll.
                                        let gate_held = pool_gate.budget.is_some() && c.gate.refused;
                                        let has_unsent = conn.unreliable_send_buffer.has_unsent_data();
                                        if gate_held && has_unsent {
                                            include(now);
                                        }
                                        if needs_active_retry(c, has_unsent && !gate_held) {
                                            active_retry = true;
                                            if c.pace_wake_ns != 0 && c.outage.since_ns.is_none() {
                                                // Pacing-limited: due when a batch of credit has
                                                // accrued (ACKs and application work end the wait
                                                // sooner), and at its own send-side timers.
                                                include(c.pace_wake_ns.max(now.saturating_add(PACE_MIN_WAIT_NS)));
                                                include(parked_send_deadline(c, now, &cc));
                                            } else if active_sending(c, has_unsent && !gate_held) {
                                                include(now.saturating_add(ACTIVE_RETRY_NS));
                                            }
                                            // Only ACK feedback pending: due at its ACK timer
                                            // (included below) or the next datagram, no poll.
                                            rx_hold_cap = rx_hold_cap.min(c.pace_quantum_ns());
                                        } else {
                                            // Nothing to send now: served at its own
                                            // deadlines, not on every pass.
                                            park_candidate = !has_unsent && !gate_held;
                                            idle_candidate = !has_unsent
                                                && c.outage.since_ns.is_none()
                                                && c.ack_timer == u64::MAX
                                                && c.send_sequence_number == c.packets_waiting_ack_tail
                                                && c.tu_probe_sequence_number == u64::MAX
                                                && c.cipher.as_ref().is_none_or(|x| x.old.is_none())
                                                && conn.replacement.is_none()
                                                && c.pq_migration.is_none()
                                                && !conn.unreliable_send_buffer.target_copy_pending()
                                                && now.saturating_sub(
                                                    c.last_sent_data_packet
                                                        .max(c.last_peer_packet_received_time),
                                                ) >= PUMP_IDLE_HOLD_NS;
                                            include(parked_send_deadline(c, now, &cc));
                                        }
                                        include(conn.unreliable_send_buffer.p4_forget_deadline());
                                        include(c.ack_timer.saturating_add(1));
                                        if c.outage.since_ns.is_none()
                                            && !conn.unreliable_send_buffer.target_copy_pending()
                                            && c.send_sequence_number - c.packets_waiting_ack_tail
                                                < PACKETS_WAITING_ACK_CAPACITY - 1
                                        {
                                            include(c.recovery.next_probe);
                                        }
                                        include(c.last_sent_data_packet.saturating_add(5_000_000_001));
                                        let last_activity = if authenticated_peer_liveness {
                                            c.last_ack_received_time
                                                .max(c.last_peer_packet_received_time)
                                        } else {
                                            c.last_ack_received_time
                                        };
                                        include(last_activity.saturating_add(OUTAGE_TIMEOUT_NS));
                                        if c.outage.since_ns.is_none() && !conn.unreliable_send_buffer.target_copy_pending()
                                        && c.send_sequence_number - c.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1
                                        && c.current_tu != ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64
                                        && c.tu_probe_sequence_number == u64::MAX {
                                        include(c.upward_probe_deadline(now)); }
                                    }
                                    ConnectionState::SendingClientHello {
                                        last_sent_time_ns, ..
                                    } => {
                                        include(last_sent_time_ns.saturating_add(2_500_000_001));
                                        include(conn.creation_time_ns.saturating_add(30_000_000_001));
                                    }
                                    ConnectionState::SendingServerHello {
                                        last_sent_time_ns, ..
                                    } => {
                                        include(last_sent_time_ns.saturating_add(2_500_000_001));
                                        include(conn.creation_time_ns.saturating_add(15_000_000_001));
                                    }
                                    ConnectionState::SendingClientHelloPq(attempt) => {
                                        include(attempt.wake_ns);
                                        include(conn.creation_time_ns.saturating_add(30_000_000_001));
                                    }
                                }
                            }
                            // Idle: quiet, nothing pending, and no deadline before the
                            // slow lane, which then serves it exactly as a pass would.
                            let parkable = park_candidate
                                && conn.replacement.is_none()
                                && !refresh.retrying.contains(key)
                                && !refresh.waiting.contains_key(key);
                            let park_until = if !parkable {
                                None
                            } else if idle_candidate {
                                Some(conn_due.min(slow_lane_ns))
                            } else {
                                Some(conn_due.min(now.saturating_add(PUMP_PARK_MAX_NS)))
                            };
                            if let Some(until) = park_until {
                                let view = pool_view(key, conn);
                                let quiet = idle_candidate
                                    && view.is_some_and(|v| v.inflight_pkts == 0 && !v.active);
                                if quiet {
                                    pool_win.quiet(view.unwrap().key);
                                }
                                pump_idle.park(
                                    *key,
                                    until,
                                    view,
                                    quiet,
                                    conn.unreliable_send_buffer
                                        .queues
                                        .iter()
                                        .map(|q| q.queue_bytes_filled as usize)
                                        .sum::<usize>(),
                                );
                            } else {
                                include(conn_due);
                            }
                        }
                        if let Some(due) = pump_idle.next_due() {
                            include(due);
                        }
                        wake_hint = Some(
                            std::time::Instant::now()
                                + std::time::Duration::from_nanos(deadline.saturating_sub(now)),
                        );
                        // Receive moderation: a steady stream is drained in batches.
                        let hold_ns = rx_moderation.hold_ns(now, rx_hold_cap).min(deadline.saturating_sub(now));
                        if active_retry {
                            let wait_start = std::time::Instant::now();
                            active_wait = Some(
                                wait_start + std::time::Duration::from_nanos(deadline.saturating_sub(now)),
                            );
                            rx_hold = (hold_ns > 0)
                                .then(|| wait_start + std::time::Duration::from_nanos(hold_ns));
                            wake_hint = active_wait;
                        } else if !thread_inner.has_request() {
                            thread_stats.waits += 1;
                            let wait_ns = if hold_ns > 0 { hold_ns } else { deadline.saturating_sub(now) };
                            thread_inner.wake.wait_for(
                                socket,
                                std::time::Duration::from_nanos(wait_ns).min(
                                    caller_deadline
                                        .saturating_duration_since(std::time::Instant::now()),
                                ),
                                hold_ns == 0,
                            );
                        }
                    }
                }
            }
        };
        let pump = Pump {
            run: Box::new(run),
            wakeup: Some(std::time::Instant::now()),
        };
        (pump, Endpoint { inner })
    }
}
/// The rate curve `t_ns` after a congestion event of `class` that set the anchor rate `r_max`.
pub(crate) fn cubic_rate_with_options(
    t_ns: u64,
    r_max: u64,
    k_ns: u64,
    cc: &CongestionPolicy,
    class: EventClass,
) -> (u64, char) {
    if k_ns == 0 {
        return (r_max.min(MAX_CC_RATE_UPPS), 'R');
    }
    let t = t_ns as f64;
    let r = r_max as f64;
    let k = k_ns as f64;
    let drop = r * (1.0 - cc.beta);
    let rtt_seconds = k / (cc.recovery_rtts as f64 * 1e9);
    let floor = class.regrowth_uppsps(r);
    let ceiling = cc.max_growth_uppsps;
    let min_growth = floor / 1e9 * t;
    let linear_cap_slope = ceiling / 1e9;
    let finish = |rate: u64, mode| {
        let absolute = r * cc.beta + (floor + ceiling) / 1e9 * t;
        let relative =
            r * cc.beta * (cc.relative_growth_per_rtt * t / (rtt_seconds * 1e9)).exp() + min_growth;
        (
            rate.min(relative.min(absolute) as u64)
                .min(MAX_CC_RATE_UPPS),
            mode,
        )
    };
    let r_rp = r * cc.rate_rp;
    let r_drop = r_rp - r * cc.beta;
    if t <= k {
        let p = 1.0 - t / k;
        let rate = r_rp - r_drop * p * p + min_growth;
        return finish((rate.max(r * cc.beta)) as u64, 'R');
    }
    let dt = t - k;
    let t_pg = (cc.time_pg - 1.0) * k;
    let t_gs = (cc.time_gs - 1.0) * k;
    let r_pg = r * cc.rate_pg;
    let r_gs = r * cc.rate_gs;
    let p_slope = (r_pg - r_rp) / t_pg;
    if dt <= t_pg {
        let rate = r_rp + p_slope * dt + min_growth;
        let capped = r_rp + linear_cap_slope * dt + min_growth;
        let rate = rate.min(capped);
        let rate = if rate.is_finite() { rate } else { r };
        return finish(rate as u64, 'P');
    }
    let g_dt = t_gs - t_pg;
    let a = (r_gs - r_pg - p_slope * g_dt) / (g_dt * g_dt);
    if dt <= t_gs {
        let u = dt - t_pg;
        let rate = r_pg + p_slope * u + a * u * u + min_growth;
        let capped = r + linear_cap_slope * dt + min_growth;
        let rate = rate.min(capped);
        let rate = if rate.is_finite() { rate } else { r };
        return finish(rate as u64, 'G');
    }
    let g_exit_slope = p_slope + 2.0 * a * g_dt;
    let k_s = k * 3.0;
    let s_amplitude = drop * 10.0;
    let u = dt - t_gs;
    let ps = u / k_s;
    let ps2 = ps * ps;
    let ps5 = ps2 * ps2 * ps;
    let rate = r_gs + g_exit_slope * u + s_amplitude * ps5 * ps5 + min_growth;
    let capped = r + linear_cap_slope * dt + min_growth;
    let uncapped = rate;
    let rate = rate.min(capped);
    let rate = if rate.is_finite() { rate } else { r };
    let mode = if uncapped > capped { 'L' } else { 'S' };
    finish(rate as u64, mode)
}
pub(crate) fn service_connections(
    endpoint: &Endpoint,
    mut req: NetworkThreadPush,
) -> Option<NetworkThreadPull> {
    let _exchange = endpoint.inner.exchange.lock().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if endpoint.is_finished()
            || endpoint
                .inner
                .stop
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        match endpoint.submit(req) {
            Ok(()) => break,
            Err(returned) => req = returned,
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_micros(25));
    }
    loop {
        if endpoint.is_finished() {
            return None;
        }
        if let Some(response) = endpoint.try_take() {
            return Some(response);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_micros(25));
    }
}
pub fn get_handshake_hash(handshake: &noise::HandshakeState) -> [u8; 64] {
    let handshake_hash_slice = handshake.get_handshake_hash();
    assert!(handshake_hash_slice.len() <= 64);
    let mut handshake_hash = [0u8; 64];
    handshake_hash[..handshake_hash_slice.len()].copy_from_slice(handshake_hash_slice);
    handshake_hash
}
use crate::helpers::*;
pub use crate::native_sockets::Dscp;
use crate::native_sockets::*;
/// Every datagram the pump sends: the native send, metered for the pool pacer's peaks.
#[inline]
fn udp_send_with_congestion_and_dscp(
    udp_socket: SockHandle,
    dst_ip6: std::net::Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
    dscp: Dscp,
    ecn_signal: bool,
) -> SendAttempt {
    let r = crate::native_sockets::udp_send_with_congestion_and_dscp(udp_socket, dst_ip6, dst_port, payload, dscp, ecn_signal);
    r
}
const OUTAGE_ACK_SILENCE_NS: u64 = 2_000_000_000;
const OUTAGE_TIMEOUT_NS: u64 = 120_000_000_000;
const OUTAGE_FIRST_PROBE_NS: u64 = 250_000_000;
const OUTAGE_MAX_PROBE_NS: u64 = 3_900_000_000;
const OUTAGE_MIN_PROOF_AGE_NS: u64 = 4_000_000_000;
const OUTAGE_PROBE_RECORDS: usize = 32;
#[derive(Debug, Default)]
struct OutageState {
    since_ns: Option<u64>,
    pending_since_ns: Option<u64>,
    next_probe_ns: u64,
    probe_interval_ns: u64,
    resume_rate_upps: u64,
    ignore_loss_before_seq: u64,
    probes: [(u64, u64); OUTAGE_PROBE_RECORDS],
    probe_cursor: usize,
    max_probe_age_ns: u64,
    ignored_losses: u64,
    ignored_spurious: u64,
    pre_anchor_upps: u64,
    pre_startup_done: bool,
}
fn recent_outage_probe_acked(
    state: &ConnectionStateConnected,
    ack: &crate::ack::BitmapAck,
    now: u64,
) -> bool {
    let Some(since) = state.outage.since_ns else {
        return false;
    };
    state.outage.probes.iter().any(|&(seq, sent)| {
        let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
        sent != 0
            && sent >= since
            && sent <= now
            && (ack.sample_seq == seq || ack.contains(seq))
            && seq >= state.packets_waiting_ack_tail
            && seq < state.send_sequence_number
            && state.packets_waiting_ack_field[(bit / 64) as usize] & (1 << (bit % 64)) != 0
            && now - sent <= state.outage.max_probe_age_ns.max(OUTAGE_MIN_PROOF_AGE_NS)
    })
}
fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
impl OutageState {
    fn enter(&mut self, now: u64, rate: u64) {
        self.since_ns = Some(now);
        self.probes.fill((0, 0));
        self.probe_cursor = 0;
        self.next_probe_ns = now;
        self.probe_interval_ns = OUTAGE_FIRST_PROBE_NS;
        self.resume_rate_upps = rate.min(crate::ship::CC.initial_rate_upps);
    }
    fn record_probe(&mut self, sequence: u64, sent: u64) {
        self.probes[self.probe_cursor] = (sequence, sent);
        self.probe_cursor = (self.probe_cursor + 1) % OUTAGE_PROBE_RECORDS;
    }
    fn probe_due(&self, now: u64) -> bool {
        self.since_ns.is_some() && now >= self.next_probe_ns
    }
    fn probe_sent(&mut self, now: u64) {
        // Jitter each gap to [3/4, 5/4) of the ladder step. The exact 250 ms * 2^k / 3.9 s ladder
        // is commensurate with periodic loss (a 50 ms burst schedule): once one probe hit a burst,
        // every later probe did too and the outage never ended. The hash of the send time is enough
        // to break the phase lock, and is deterministic for a given clock.
        let interval = self.probe_interval_ns;
        let jitter = splitmix64(now) % (interval / 2).max(1);
        self.next_probe_ns = now.saturating_add(interval - interval / 4 + jitter);
        self.probe_interval_ns = self
            .probe_interval_ns
            .saturating_mul(2)
            .min(OUTAGE_MAX_PROBE_NS);
    }
    fn expired(now: u64, last_ack: u64) -> bool {
        now.saturating_sub(last_ack) >= OUTAGE_TIMEOUT_NS
    }
}
// Shared by the Pump and deterministic packet-path tests. The callback replaces
// only the socket attempt; construction, nonce consumption and commit are common.
fn send_outage_probe_if_due(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    prefix: u16,
    now: u64,
    packet_memory_send: &mut [u8],
    packet_memory_encrypted: &mut [u8],
    mut send: impl FnMut(&[u8], Dscp) -> SendAttempt,
) -> bool {
    if !state.outage.probe_due(now) {
        return true;
    }
    let seq = state.send_sequence_number;
    // Preserve the copy's original+1 nonce; only the
    // first outage slot can have an application copy.
    let probe_size = if buf.target_copy_pending() {
        state.current_tu
    } else {
        state.recovery.probe_size(state.current_tu)
    };
    let mut kind = if probe_size == crate::mtu_recovery::MIN_TU {
        ConnectedSendKind::Reachability
    } else {
        ConnectedSendKind::ReachabilityCurrent
    };
    let probe_payload_len = probe_size as usize - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
    packet_memory_send[..probe_payload_len].fill(0xff);
    if probe_size == state.current_tu && buf.target_copy_pending() {
        kind = ConnectedSendKind::Outage;
        buf.fec_prepare_packet(seq);
        // The copy carries application data, so it
        // keeps the probe's full current-TU size.
        let copied = buf.take_target_copy(&mut packet_memory_send[..probe_payload_len]);
        assert_eq!(copied, probe_payload_len, "application data must fill the current TU");
    }
    let probe_dscp = if target_is_copy(&packet_memory_send[..probe_payload_len]) {
        buf.last_dscp
    } else {
        Dscp::BestEffort
    };
    let Some(packet_len) = seal_connected_packet(
        &mut state.cipher,
        prefix,
        seq,
        &packet_memory_send[..probe_payload_len],
        &mut packet_memory_encrypted[..],
        now,
    ) else {
        return false;
    };
    let send_time = send(&packet_memory_encrypted[..packet_len], probe_dscp);
    finish_connected_send(
        state,
        buf,
        kind,
        send_time,
        now,
        &packet_memory_encrypted[..packet_len],
        &packet_memory_send[..probe_payload_len],
        prefix,
    );
    true
}

// Finalize probes which can no longer prove resumption without feeding CC loss.
fn drain_outage_until(
    state: &mut ConnectionStateConnected, buf: &mut SendQueues, until: u64,
) {
    while state.packets_waiting_ack_tail < until {
        let seq = state.packets_waiting_ack_tail;
        let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
        let pending = state.packets_waiting_ack_field[(bit / 64) as usize] & (1 << (bit % 64)) != 0;
        let lost = pending && seq != state.tu_probe_sequence_number;
        if pending {
            if lost {
                state.packets_in_flight = state
                    .packets_in_flight
                    .checked_sub(1)
                    .expect("outage flight underflow");
                state.stats.packets_lost += 1;
                state.outage.ignored_losses += 1;
                state.packet_lost_since_last_print += 1;
                state.declared_lost_field[(bit / 64) as usize] |= 1 << (bit % 64);
            } else {
                state.stats.tu_probes_lost += 1;
            }
        }
        state.packets_waiting_ack_field[(bit / 64) as usize] &= !(1 << (bit % 64));
        drain_accepted_cc_events(state, buf);
        state.recovery.packet_finalized(seq, lost);
        state.sent_records.finalized(seq, lost);
        rand_finalize_packet(state, seq, lost);
        buf.fec_on_packet_finalized(seq, lost);
        state.packets_waiting_ack_tail += 1;
    }
}
fn enter_outage(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    now: u64,
    prefix: u16,
) {
    state.startup.pacing.startup_packets = 0;
    state.outage.pre_anchor_upps = state.congestion_event_rate_upps;
    state.outage.pre_startup_done = state.cc_startup_done;
    state.outage.enter(now, state.stats.cc_rate_upps.max(1));
    // No DATA is paced in an outage: nothing is held by, or claimed from, the
    // pump-wide outgoing cap (the service path returns before it would say so).
    state.out_hold_set(false, 0, now);
    state.recovery.application_activity();
    state.retire_local_plan();
    state.outage.max_probe_age_ns = OUTAGE_MIN_PROOF_AGE_NS.max(2 * state.RTT_mean as u64 * 100_000);
    for q in &mut buf.queues {
        q.fec_now_ns = now;
        q.fec_prune_retained();
    }
    drain_outage_until(state, buf, state.send_sequence_number);
    state.tu_probe_sequence_number = u64::MAX;
    state.recovery.startup_cancel();
    state.ecn_congestion_received = false;
    state.loss_count_in_window = 0;
    state.stats.cc_rate_upps = 0;
    println!(
        "outage entered at {} ns after {} ms ACK silence",
        now,
        now.saturating_sub(state.last_ack_received_time) / 1_000_000
    );
}
fn resume_outage(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    slots: &mut [FecRecvSlot],
    now: u64,
    max_pps: Option<u64>,
) {
    let Some(since) = state.outage.since_ns.take() else {
        return;
    };
    let paused = now.saturating_sub(since);
    state.recovery.application_activity();
    state.recovery.next_probe = now.saturating_add(crate::mtu_recovery::PERIOD);
    state.recovery.outage_resumed(now);
    for q in &mut buf.queues {
        for retained in q.fec_retained.values_mut() {
            retained.expires_ns = retained.expires_ns.saturating_add(paused);
            if let Some(deadline) = &mut retained.slot.retained_until_ns {
                *deadline = deadline.saturating_add(paused);
            }
        }
        for slot in [&mut q.fec_send_slot, &mut q.fec_suspended]
            .into_iter()
            .flatten()
        {
            slot.send_started_ns = slot.send_started_ns.saturating_add(paused);
            if let Some(deadline) = &mut slot.retained_until_ns {
                *deadline = deadline.saturating_add(paused);
            }
        }
    }
    if buf.fec_adaptive.is_some() {
        buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, now));
    }
    for slot in slots {
        if matches!(slot.state, FecRecvState::Worker { .. }) && slot.recovery_resume_ns.is_none() {
            slot.recovery_resume_ns = Some(now);
        }
    }
    state.outage.ignore_loss_before_seq = state.send_sequence_number;
    // A short outage after startup keeps the pre-outage anchor; every other
    // resume restarts from the retained resume rate. Startup never re-arms.
    let short = paused <= 1_000_000_000 && state.outage.pre_startup_done;
    state.congestion_event_rate_upps = if short {
        local_rate_limit(state.outage.pre_anchor_upps, max_pps).max(1)
    } else {
        local_rate_limit(state.outage.resume_rate_upps, max_pps).max(1)
    };
    state.startup.ack_ns = now;
    state.startup.pacing.reset(now);
    state.congestion_event_time_ns = now;
    state.reset_local_guard(now);
    state.delivery_growth = DeliveryGrowth::new(now, state.congestion_event_rate_upps);
    state.cc_startup_done = true;
    state.ack_arrival_times.fill(0);
    state.ack_pace_estimate = 0;
    state.last_sent_data_packet = now;
    state.loss_count_in_window = 0;
    state.loss_window_start_ns = now;
    state.app_limit_time_offset = 0;
    state.delay.resume_outage(now);
    state.tu_probe_failed_count = 0;
    println!(
        "outage resumed after {} ms at {} pps",
        paused / 1_000_000,
        state.congestion_event_rate_upps / 1_000_000
    );
}
fn take_ecn_signal(state: &mut ConnectionStateConnected, guard_rtts: f64) -> bool {
    let pending = std::mem::take(&mut state.ecn_congestion_received);
    let eligible = pending
        && state.ecn_oldest_send_time
            > state
                .guard_time_ns()
                .saturating_add((state.RTT_mean as f64 * 100_000.0 * guard_rtts) as u64);
    if eligible {
        state.loss_count_in_window = 0;
    }
    eligible
}
fn retry_handshake(
    created: u64,
    last_sent: &mut u64,
    now: u64,
    lifetime: u64,
    send: impl FnOnce() -> SendAttempt,
) -> bool {
    if now.saturating_sub(created) > lifetime {
        return false;
    }
    if last_sent.saturating_add(2_500_000_000) < now {
        // Retry the saved flight on schedule even when this attempt is dropped
        // locally; a persistent socket error must not create a hot retry loop.
        let _ = send();
        *last_sent = if *last_sent == 0 {
            now - 2_500_000_000 + 10_000_000
        } else {
            now
        };
    }
    true
}
fn prepare_connected_send_tick(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    now: u64,
) {
    if !buf.target_state.same_connection(&state.target_state) {
        buf.target_state = state.target_state.clone();
        for q in &mut buf.queues {
            q.target_state = state.target_state.clone();
            if let Some(root) = &q.budget_root {
                root.lock().unwrap().target_state = state.target_state.clone();
            }
            for context in &mut q.interleave_parked {
                if let Some(root) = &context.budget_root {
                    root.lock().unwrap().target_state = state.target_state.clone();
                }
            }
        }
    }
    drain_accepted_cc_events(state, buf);
    if state.outage.since_ns.is_none() {
        buf.set_time(now, state.RTT_mean as u64 * 100_000);
    }
    buf.startup_service(now, state.startup_active());
    buf.p4_service(
        now,
        state.p4_forget_hold_ns(),
        Some((state.p4_feedback_resume_ns, state.last_ack_received_time)),
        state.outage.since_ns.is_some(),
    );
    state.refresh_tu_startup(now);
    if !state.tu_assessment_settled
        && !state.recovery.assessment_unresolved()
        && !state.deferred_tu.is_some_and(|tu| tu > state.current_tu)
    {
        state.tu_assessment_settled = true;
    }
    buf.set_tu_unresolved(!state.tu_assessment_settled);
    buf.set_startup_geometry_guard(state.recovery.geometry_guard_active());
    let exposure = buf.exposure_snapshot(state.stats.cc_rate_upps, state.RTT_mean);
    buf.set_exposure(exposure);
    let deadline = std::time::Instant::now() + std::time::Duration::from_nanos(FEC_ENCODE_SLICE_NS);
    for q in &mut buf.queues {
        q.fec_encode_service(crate::wirehair::EncodeBudget::until(deadline));
    }
    if !generic_probe_idle(state, buf) {
        state.recovery.application_activity();
    }
}
// Generic flight, ACKs and keepalives must not keep an otherwise quiet peer
// active. Retained application repair/codec work and size/outage recovery do.
fn generic_probe_idle(state: &ConnectionStateConnected, buf: &SendQueues) -> bool {
    state.outage.since_ns.is_none()
        && state.packets_waiting_ack_tail >= state.application_send_frontier
        && !buf.has_unsent_data()
        && !buf.queues.iter().any(|q| {
            q.fec_send_slot.is_some()
                || q.fec_suspended.is_some()
                || !q.fec_retained.is_empty()
                || !q.plain_retained.is_empty()
        })
        && !state.recovery.assessment_unresolved()
        && !state.recovery.geometry_guard_active()
        && state.deferred_tu.is_none()
        && state.tu_probe_sequence_number == u64::MAX
}
/// Commit every connected attempt exactly once. A local error is packet loss,
/// not a reason to retain ciphertext, freeze pacing or block ACK/recovery work.
fn finish_connected_send(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    kind: ConnectedSendKind,
    attempt: SendAttempt,
    now: u64,
    bytes: &[u8],
    plaintext: &[u8],
    prefix: u16,
) {
    if let Some(error) = attempt.error {
        state.stats.local_send_drops += 1;
        state.stats.local_send_drop_bytes += bytes.len() as u64;
        state.stats.last_local_send_error = Some(error);
    } else if kind == ConnectedSendKind::Data
        || kind != ConnectedSendKind::Ack && target_is_copy(plaintext)
    {
        buf.p4_on_data_sent(state.send_sequence_number, attempt.attempted_at_ns);
    }
    commit_connected_send(
        state,
        buf,
        kind,
        attempt.attempted_at_ns,
        bytes.len(),
        plaintext,
        prefix,
    );
    if kind == ConnectedSendKind::Ack {
        update_app_limit(state, now, buf.has_unsent_data());
    }
}
fn rand_finalize_packet(state: &mut ConnectionStateConnected, seq: u64, lost: bool) {
    let Some(bits) = state.rand_background_bits.as_mut() else {
        return;
    };
    let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
    let mask = 1u64 << (bit % 64);
    let background = bits[(bit / 64) as usize] & mask != 0;
    bits[(bit / 64) as usize] &= !mask;
    crate::target_validation::rand_resolved(&state.target_state, background, lost);
}
fn commit_connected_send(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    kind: ConnectedSendKind,
    sent: u64,
    len: usize,
    plaintext: &[u8],
    prefix: u16,
) {
    let startup = &mut state.startup;
    let exempt = startup.pacing.charge(state.current_tu, len as u64, kind == ConnectedSendKind::Data);
    state.stats.network_maintenance_exempt_bytes = state.stats.network_maintenance_exempt_bytes.saturating_add(exempt);
    // ACKs and upward TU probes pay pacing debt but do not enter packets_in_flight.
    // Pricing the flight by a failed probe would shrink it until it drained to zero.
    if !matches!(kind, ConnectedSendKind::Ack | ConnectedSendKind::MtuProbe) {
        if state.packets_in_flight == 0 { startup.flight_charge = 0; }
        startup.flight_charge = startup.flight_charge.max(network_charge(len as u64));
    }
    if kind == ConnectedSendKind::Ack {
        state.ack_receiver.sent(sent);
        state.stats.ack_packets_sent += 1;
        state.stats.ack_bytes_sent += len as u64;
        return;
    }
    let seq = state.send_sequence_number;
    if crate::target_validation::rand_enabled() {
        let background = kind == ConnectedSendKind::Data
            && crate::target_validation::rand_background(
                &state.target_state,
                state.outage.since_ns.is_some(),
            );
        let bits = state
            .rand_background_bits
            .get_or_insert_with(|| vec![0; PACKETS_WAITING_ACK_WORDS].into_boxed_slice());
        let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
        bits[(bit / 64) as usize] &= !(1u64 << (bit % 64));
        if background {
            bits[(bit / 64) as usize] |= 1u64 << (bit % 64);
        }
    }
    {
        state.stats.dup_fallbacks = buf.target_dup_fallbacks;
        state.stats.pq_piece_trains = buf.piece_trains_sent;
        state.stats.pq_piece_trains_abandoned = buf.piece_trains_abandoned;
        if target_is_copy(plaintext) {
            state.stats.dup_datagrams += 1;
            state.stats.dup_bytes += len as u64;
            state.stats.dup_messages += target_dup_counts(plaintext).0;
            if kind != ConnectedSendKind::Data {
                buf.queued_commit(seq);
            }
        }
    }
    if kind != ConnectedSendKind::Data {
        buf.fec_prepare_packet(seq);
    }
    let active_frontier = state.active_send_frontier;
    state.account_send(sent);
    if kind.is_generic() {
        state.active_send_frontier = active_frontier;
    }
    if kind == ConnectedSendKind::Data || target_is_copy(plaintext) {
        state.application_send_frontier = state.send_sequence_number;
        state.recovery.application_activity();
    }
    state.recovery.sent(
        seq,
        len as u64,
        sent,
        kind == ConnectedSendKind::Data,
        kind.is_generic(),
    );
    state
        .sent_records
        .record(seq, sent, len as u64, kind == ConnectedSendKind::Data);
    if kind.is_generic() {
        let idle = generic_probe_idle(state, buf);
        state.recovery.scheduled_probe_sent(sent, len as u64, idle);
    }
    state.packet_since_last_print += 1;
    if kind == ConnectedSendKind::MtuProbe {
        state.tu_probe_sequence_number = seq;
        state.last_sent_tu_probe_time_ns = sent;
        return;
    }
    if kind == ConnectedSendKind::Data {
        buf.fec_on_data_committed(seq, sent);
        if let Some(a) = &mut buf.fec_adaptive {
            a.on_data_sent(seq);
        }
    }
    if kind == ConnectedSendKind::Outage || (kind.is_generic() && state.outage.since_ns.is_some()) {
        // An overwritten or over-age proof cannot resume the association.
        // Reclaim its pending slot even if incoming-only traffic keeps it alive.
        let overwritten = state.outage.probes[state.outage.probe_cursor];
        let mut until = state.packets_waiting_ack_tail;
        if overwritten.1 != 0 { until = until.max(overwritten.0 + 1); }
        for &(old_seq, old_sent) in &state.outage.probes {
            if old_sent != 0 && sent.saturating_sub(old_sent)
                > state.outage.max_probe_age_ns.max(OUTAGE_MIN_PROOF_AGE_NS) {
                until = until.max(old_seq + 1);
            }
        }
        drain_outage_until(state, buf, until);
        state.outage.record_probe(seq, sent);
        if kind == ConnectedSendKind::Outage {
            state.recovery.scheduled_probe_sent(sent, len as u64, false);
        }
        state.outage.probe_sent(sent);
    }
    state.last_sent_data_packet = sent;
    state.packets_in_flight += 1;
    state.stats.packets_sent += 1;
    state.stats.bytes_sent += len as u64;
    let srtt = if state.RTT_mean == u16::MAX { 0 } else { state.RTT_mean as u64 * 100_000 };
    let limited = state.is_app_limited || state.outage.since_ns.is_some();
    state.risk_send.sent(sent, srtt, limited);
    if !buf.target_copy_pending() || state.deferred_tu.is_some_and(|tu| tu >= state.current_tu) {
        if let Some(tu) = state.deferred_tu.take() {
            state.apply_effective_tu(tu, sent);
        }
    }
    state.max_in_flight_since_last_print = state
        .max_in_flight_since_last_print
        .max(state.packets_in_flight);
}
fn update_app_limit(state: &mut ConnectionStateConnected, now_ns: u64, has_data: bool) {
    if !has_data || state.is_app_limited {
        state.startup.ack_ns = now_ns;
    }
    if !has_data && !state.is_app_limited {
        state.stats.cc_app_limited_entries += 1;
        state.app_limit_time_offset = now_ns.saturating_sub(state.congestion_event_time_ns);
        state.delivery_growth.app_limited_since_ns = now_ns;
        state.is_app_limited = true;
        state.risk_window_limited = true;
        state.risk_send.limited = true;
    } else if has_data && state.is_app_limited {
        let quiet_start = state.delivery_growth.app_limited_since_ns;
        state.delivery_growth.resume_after_quiet(now_ns, now_ns.saturating_sub(quiet_start), state.RTT_mean as u64 * 100_000);
        state.congestion_event_time_ns = now_ns.saturating_sub(state.app_limit_time_offset);
        state.is_app_limited = false;
    }
}

/// The RTT that times the rate curve. Up to 100 ms it is the smoothed RTT; above, each further 100 ms counts for
/// less (100 -> 100, 200 -> 150, 300 -> 180, 400 -> 210, 600 -> 240 ms, then 15%), since no path is much longer
/// than 300 ms and what lies beyond is mostly queue: a sender sharing a queue another flow keeps full still climbs
/// at a pace close to the path's own.
pub(crate) fn curve_rtt_ns(rtt_ns: u64) -> u64 {
    const MS: u64 = 1_000_000;
    const KNOTS: [(u64, u64); 6] = [
        (0, 0),
        (100 * MS, 100 * MS),
        (200 * MS, 150 * MS),
        (300 * MS, 180 * MS),
        (400 * MS, 210 * MS),
        (600 * MS, 240 * MS),
    ];
    for w in KNOTS.windows(2) {
        let ((x0, y0), (x1, y1)) = (w[0], w[1]);
        if rtt_ns <= x1 {
            return y0 + (rtt_ns - x0) * (y1 - y0) / (x1 - x0);
        }
    }
    let (x, y) = KNOTS[KNOTS.len() - 1];
    y + (rtt_ns - x) * 15 / 100
}
/// The time unit K of the rate curve for a smoothed RTT in the 100 us units of `RTT_mean`.
pub(crate) fn curve_k_ns(cc: &CongestionPolicy, rtt_mean: u16) -> u64 {
    cc.recovery_rtts * curve_rtt_ns(rtt_mean as u64 * 100_000)
}
fn state_rate(
    state: &ConnectionStateConnected,
    t_ns: u64,
    k_ns: u64,
    cc: &CongestionPolicy,
) -> (u64, char) {
    if state.startup_active() {
        return (state.startup_rate(None), 'I');
    }
    cubic_rate_with_options(
        t_ns,
        state.congestion_event_rate_upps,
        k_ns,
        cc,
        state.regrowth.class,
    )
}
// Age on the new-K curve that first reaches the old-K rate at `current_t`, searched from the original lower bound. The
// original upper bound is only a first guess: it doubles (saturating) until reached. Invariant: hi reaches the rate,
// and lo is the original bound or lo - 1 does not. None means no u64 age reaches it.
fn rtt_reanchor_age(
    current_t: u64,
    anchor_upps: u64,
    old_k: u64,
    new_k: u64,
    cc: &CongestionPolicy,
    class: EventClass,
) -> Option<u64> {
    let (old_rate, _) = cubic_rate_with_options(current_t, anchor_upps, old_k, cc, class);
    let reaches = |t| cubic_rate_with_options(t, anchor_upps, new_k, cc, class).0 >= old_rate;
    let mut lo = if new_k >= old_k { current_t } else { 0u64 };
    let mut hi = if new_k >= old_k {
        current_t.saturating_mul(2).saturating_add(new_k)
    } else {
        current_t
    };
    while !reaches(hi) {
        if hi == u64::MAX {
            return None;
        }
        lo = hi + 1;
        hi = hi.saturating_add(hi.max(1));
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if reaches(mid) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(hi)
}
fn observe_rtt_sample(
    state: &mut ConnectionStateConnected,
    sample: u64,
    now: u64,
) {
    // The minimum is used by FEC risk, never as congestion-cut evidence.
    state.target_min_rtt_ns = state.target_min_rtt_ns.min(sample);
    crate::target_validation::risk_rtt(&state.target_state, sample, state.target_min_rtt_ns);
    state.delay.sample(sample, now, state.startup_active());
    state.startup_sample(sample, now);
}
fn update_connection_rtt(state: &mut ConnectionStateConnected, now: u64, cc: &CongestionPolicy) {
    if state.RTT_sample_cursor != state.RTT_mean_cursor {
        state.RTT_mean_cursor = state.RTT_sample_cursor;
        let previous_rtt_mean = state.RTT_mean;
        let n = (state.RTT_sample_cursor as usize).min(16);
        if n > 0 {
            let mut total_sum = 0u64;
            let mut total_count = 0u64;
            for i in 0..n {
                total_sum += state.RTT_sample_sums[i] as u64;
                total_count += state.RTT_sample_counts[i] as u64;
            }
            state.RTT_mean = quantized_rtt_mean(total_sum, total_count);
            state.stats.rtt_us = state.RTT_mean as u64 * 100;
        }
        if state.RTT_mean != previous_rtt_mean && !state.startup_active() {
            let old_k = curve_k_ns(cc, previous_rtt_mean);
            let new_k = curve_k_ns(cc, state.RTT_mean);
            let current_t = now.saturating_sub(state.congestion_event_time_ns);
            if previous_rtt_mean == u16::MAX {
                let first_t = new_k;
                state.congestion_event_time_ns = now.saturating_sub(first_t);
                if state.is_app_limited {
                    state.app_limit_time_offset = first_t;
                }
            } else if old_k > 0 && new_k > 0 {
                if let Some(hi) = rtt_reanchor_age(
                    current_t,
                    state.congestion_event_rate_upps,
                    old_k,
                    new_k,
                    cc,
                    state.regrowth.class,
                ) {
                    state.congestion_event_time_ns = now.saturating_sub(hi);
                    if state.is_app_limited {
                        state.app_limit_time_offset = hi;
                    }
                }
            }
        }
    }
}
fn quantized_rtt_mean(sum: u64, count: u64) -> u16 {
    (sum / count.max(1)).clamp(1, u16::MAX as u64) as u16
}
const ACK_HOLE_NEWER_PACKETS: usize = 3;
const ACK_HOLE_PENDING_RANGES: usize = 16;
#[derive(Debug)]
struct AckHole {
    newest: [Option<u64>; ACK_HOLE_NEWER_PACKETS],
    cursor: u64,
    confirmed_before: u64,
    pending: VecDeque<(u64, u64)>,
}
impl Default for AckHole {
    fn default() -> Self {
        Self {
            newest: [None; ACK_HOLE_NEWER_PACKETS],
            cursor: 0,
            confirmed_before: 0,
            pending: VecDeque::with_capacity(ACK_HOLE_PENDING_RANGES),
        }
    }
}
impl AckHole {
    fn acknowledged(&mut self, seq: u64) {
        if self.newest.contains(&Some(seq)) {
            return;
        }
        let mut incoming = Some(seq);
        for slot in &mut self.newest {
            if incoming > *slot {
                std::mem::swap(slot, &mut incoming);
            }
        }
    }
}
fn observe_ack_hole(
    state: &mut ConnectionStateConnected,
    now: u64,
    cc: &CongestionPolicy,
    max_pps: Option<u64>,
) -> Option<(u64, u64)> {
    if state.outage.since_ns.is_some() || state.RTT_mean == u16::MAX {
        return None;
    }
    let Some(third) = state.ack_hole.newest[ACK_HOLE_NEWER_PACKETS - 1] else {
        return None;
    };
    let grace = (state.RTT_mean as u64 * 100_000 / 16).max(1_000_000);
    let guard = state
        .guard_time_ns()
        .saturating_add((state.RTT_mean as f64 * 100_000.0 * cc.event_guard_rtts) as u64);
    let mut seq = state
        .ack_hole
        .cursor
        .max(state.packets_waiting_ack_tail)
        .max(state.outage.ignore_loss_before_seq);
    let covered = state
        .ack_hole
        .pending
        .back()
        .map_or(seq, |&(end, _)| end.max(seq));
    if third > covered {
        if state.ack_hole.pending.len() < ACK_HOLE_PENDING_RANGES {
            state.ack_hole.pending.push_back((third, now));
        } else {
            *state.ack_hole.pending.back_mut().unwrap() = (third, now);
        }
    }
    let mut cut = None;
    while let Some(&(end, since)) = state.ack_hole.pending.front() {
        if end > seq && now.saturating_sub(since) < grace {
            break;
        }
        state.ack_hole.pending.pop_front();
        while seq < end {
            let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
            let word = state.packets_waiting_ack_field[(bit / 64) as usize] >> (bit % 64);
            if word == 0 {
                seq = (seq + 64 - bit % 64).min(end);
                continue;
            }
            seq += word.trailing_zeros() as u64;
            if seq >= end {
                seq = end;
                break;
            }
            let sent = state.send_time(seq);
            if seq != state.tu_probe_sequence_number
                && sent != 0
                && sent != u64::MAX
                && sent > guard
            {
                let trigger = count_congestion_signal(state, seq, sent, now, cc);
                state.ack_hole.confirmed_before = seq + 1;
                if trigger {
                    if apply_loss_congestion(state, sent, now, cc, max_pps) {
                        push_accepted_cc_event(
                            state,
                            AcceptedCcEvent {
                                kind: CC_EVENT_EARLY,
                                evidence_seq: seq,
                                evidence_sent_ns: sent,
                                feedback_ns: now,
                            },
                        );
                    }
                    println!("congestion early ACK HOLE {seq} at {now} ns");
                    cut = Some((seq, sent));
                }
            }
            seq += 1;
        }
    }
    state.ack_hole.cursor = seq;
    cut
}
#[derive(Debug, Default)]
struct LossTimer {
    srtt_ns: u64,
    rttvar_ns: u64,
}
impl LossTimer {
    fn observe(&mut self, latency_ns: u64) {
        let sample = latency_ns.max(100_000);
        if self.srtt_ns == 0 {
            self.srtt_ns = sample;
            self.rttvar_ns = sample / 2;
        } else {
            self.rttvar_ns = (3 * self.rttvar_ns + self.srtt_ns.abs_diff(sample)) / 4;
            self.srtt_ns = (7 * self.srtt_ns + sample) / 8;
        }
    }
    fn timeout_ns(&self, rtt_ns: u64, since_ack_ns: u64, cc: &CongestionPolicy) -> u64 {
        let minimum = (rtt_ns as f64 * cc.loss_timeout_rtts) as u64
            + crate::ship::ACK.max_delay_us as u64 * 1000;
        minimum
            .max(
                self.srtt_ns
                    .saturating_add((4 * self.rttvar_ns).max(1_000_000)),
            )
            .max(since_ack_ns.saturating_mul(2).min(1_000_000_000))
    }
}
pub(crate) fn local_rate_limit(rate: u64, max_pps: Option<u64>) -> u64 {
    max_pps
        .map_or(rate, |limit| {
            rate.min(limit.saturating_mul(1_000_000).max(1))
        })
        .min(MAX_CC_RATE_UPPS)
}
fn congestion_discovery_rate(
    state: &ConnectionStateConnected,
    discovered: u64,
    max_pps: Option<u64>,
) -> u64 {
    let actual = state.stats.cc_rate_upps;
    local_rate_limit(
        if actual == 0 {
            discovered
        } else {
            discovered.min(actual)
        },
        max_pps,
    )
}
fn apply_ecn_congestion(
    state: &mut ConnectionStateConnected,
    now: u64,
    cc: &CongestionPolicy,
    max_pps: Option<u64>,
) -> bool {
    if !take_ecn_signal(state, cc.event_guard_rtts) {
        return false;
    }
    let k = curve_k_ns(cc, state.RTT_mean);
    let send_dt = state.ecn_oldest_send_time.saturating_sub(state.congestion_event_time_ns);
    let send_t_factor = send_dt as f64 / k as f64;
    let (_, send_mode) = state_rate(state, send_dt, k, cc);
    let discover_dt = if send_mode == 'P' {
        (k + send_dt) / 2
    } else {
        send_dt
    };
    let mut discovered = state_rate(
        state,
        discover_dt,
        k,
        cc,
    )
    .0;
    if send_mode == 'I' {
        discovered = state.startup_backoff_rate();
    } else if send_mode == 'G' || send_mode == 'S' {
        let r_pg = (state.congestion_event_rate_upps as f64 * cc.rate_pg) as u64;
        discovered = r_pg + ((discovered.saturating_sub(r_pg)) as f64 * 0.5) as u64;
    }
    // Retract synthetic startup credit on the cut that exits startup only, and only against backlogged
    // evidence: an idle or app-limited window measured the application, not the path (PROTOCOL.md, "Startup").
    // Ordinary-mode cuts must not mistake app-limited evidence for capacity.
    if state.startup_active() && state.delivery_growth.backlogged() {
        discovered = discovered.min(state.delivery_growth.ceiling());
    }
    // In COMPETE a CE event cuts the Cubic window like a loss event; the rate curve is not driving the rate.
    if let Some(rate) = state.compete_event(now) {
        discovered = rate;
    }
    state.regrowth.ce_event();
    state.congestion_event_rate_upps = congestion_discovery_rate(state, discovered, max_pps);
    state.congestion_event_time_ns = now;
    state.reset_local_guard(now);
    state.app_limit_time_offset = 0;
    state.cc_startup_done = true;
    crate::target_validation::risk_congestion(
        &state.target_state,
        state.congestion_event_rate_upps,
        if state.RTT_mean == u16::MAX {
            0
        } else {
            state.RTT_mean as u64 * 100_000
        },
        cc.event_guard_rtts,
        cc.recovery_rtts,
        true,
    );
    println!(
        "congestion event ECN CE ...  rate discovered: {} pps  sent:{send_mode}@{send_t_factor:.2}",
        state.congestion_event_rate_upps as f64 / 1000000.0
    );
    true
}
fn drain_accepted_cc_events(state: &mut ConnectionStateConnected, buf: &mut SendQueues) {
    if !state.accepted_cc_events.is_empty() {
        for e in std::mem::take(&mut state.accepted_cc_events) {
            buf.fec_event_repair(&e);
        }
    }
}
fn accept_cc_event(state: &mut ConnectionStateConnected, buf: &mut SendQueues, e: AcceptedCcEvent) {
    push_accepted_cc_event(state, e);
    drain_accepted_cc_events(state, buf);
}
/// The data rate a PQ sender actually sends at, measured over windows of at least the feedback interval
/// [`risk_feedback_ns`] (smoothed RTT plus the peer's maximum ACK delay), the shortest span any delivery
/// sample behind the risk anchor covers, so a pacing burst or a scheduling stall does not spike it and the
/// ratio compares rates measured on the same time scale (PROTOCOL.md, "Design loss and risk"). Only a window in which the sender
/// stayed backlogged (never application-limited, no outage) counts: an idle sender's rate says nothing about
/// the rate its next message is sent at, so `rate` is `None` and the risk ratio keeps the allowed rate.
/// The feedback interval of a smoothed RTT: `srtt + ACK.max_delay_us`, the minimum span of a delivery
/// sample ([`DeliveryEvidence`]).
fn risk_feedback_ns(srtt_ns: u64) -> u64 {
    srtt_ns.saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000)
}
#[derive(Debug, Default, Clone)]
struct RiskSendRate {
    start_ns: u64,
    packets: u64,
    limited: bool,
    srtt_ns: u64,
    /// The last closed window's rate (congestion-controller unit), with its end.
    last: Option<(u64, u64)>,
    /// The rate of the backlogged window right before `last`, if there was one.
    prev: Option<u64>,
    /// Send history for application-limited roots, limited sending included: buckets `(start, packets)`
    /// of width `W / 64` (`W = pq_app_window_ns(SRTT)`, two smoothed RTTs and at least 50 ms), newest last,
    /// covering at least the last W.
    hist: std::collections::VecDeque<(u64, u32)>,
}
impl RiskSendRate {
    fn sent(&mut self, now: u64, srtt_ns: u64, limited: bool) {
        self.srtt_ns = srtt_ns;
        if self.start_ns == 0 {
            self.start_ns = now.max(1);
            self.limited = limited;
        }
        let span = now.saturating_sub(self.start_ns);
        if srtt_ns != 0 && span >= risk_feedback_ns(srtt_ns) {
            let rate = rate_mul_div(self.packets, 1_000_000_000_000_000, span);
            let backlogged = !self.limited && !limited;
            self.prev = if backlogged { self.last.map(|l| l.0) } else { None };
            self.last = backlogged.then_some((rate, now));
            self.start_ns = now.max(1);
            self.packets = 0;
            self.limited = false;
        }
        self.packets += 1;
        self.limited |= limited;
        let w = crate::target_validation::pq_app_window_ns(srtt_ns);
        match self.hist.back_mut() {
            Some((start, n)) if now.saturating_sub(*start) < w / 64 => *n = n.saturating_add(1),
            _ => {
                self.hist.push_back((now, 1));
                while self.hist.len() > 2 && self.hist.get(1).is_some_and(|&(t, _)| now.saturating_sub(t) >= w) {
                    self.hist.pop_front();
                }
                if self.hist.len() > 256 {
                    self.hist.pop_front();
                }
            }
        }
    }
    /// Data packets sent in `(now - span_ns, now]`, the bucket straddling the boundary prorated.
    fn sent_within(&self, now: u64, span_ns: u64) -> f64 {
        let t0 = now.saturating_sub(span_ns);
        let mut total = 0.;
        let mut next_start = now;
        for &(start, n) in self.hist.iter().rev() {
            if start >= t0 {
                total += f64::from(n);
            } else {
                let width = next_start.saturating_sub(start).max(1);
                total += f64::from(n) * (next_start.saturating_sub(t0).min(width) as f64 / width as f64);
                break;
            }
            next_start = start;
        }
        total
    }
    /// Packets sent in the last `k W / 16`, `k = 0..=16`, for [`crate::target_validation::root_send_rate`].
    fn tail(&self, now: u64) -> [f64; 17] {
        let w = crate::target_validation::pq_app_window_ns(self.srtt_ns);
        std::array::from_fn(|k| self.sent_within(now, w * k as u64 / 16))
    }
    /// The backlogged send rate, if the last window closed within two feedback intervals and the sender
    /// has not been limited since; `None` otherwise. With two consecutive backlogged windows it is the
    /// lower of the two: sending sustained over two feedback intervals, not a burst confined to one.
    fn rate(&self, now: u64) -> Option<u64> {
        let (rate, end) = self.last?;
        let rate = self.prev.map_or(rate, |p| p.min(rate));
        (!self.limited && now.saturating_sub(end) <= 2 * risk_feedback_ns(self.srtt_ns.max(1))).then_some(rate)
    }
    /// The recent data send rate, application-limited sending included: the packets sent in the last
    /// `W = pq_app_window_ns(SRTT)` (two smoothed RTTs, at least 50 ms) over W. An idle sender's rate
    /// falls to 0 within W.
    fn recent(&self, now: u64) -> u64 {
        let w = crate::target_validation::pq_app_window_ns(self.srtt_ns);
        (self.sent_within(now, w) * 1e15 / w as f64) as u64
    }
}
fn push_accepted_cc_event(state: &mut ConnectionStateConnected, e: AcceptedCcEvent) {
    // Any accepted congestion event resets the PQ risk anchor ratchet to the new anchor.
    crate::target_validation::risk_event(&state.target_state, state.congestion_event_rate_upps);
    if e.evidence_sent_ns == 0 || e.evidence_sent_ns == u64::MAX {
        state.accepted_cc_missing_anchor += 1;
        return;
    }
    if state.accepted_cc_events.len() < CC_EVENT_QUEUE_CAP {
        state.accepted_cc_events.push(e);
    } else {
        state.accepted_cc_dropped += 1;
    }
}
#[derive(Debug)]
struct DeliveryEvidence {
    start_ns: u64,
    packets: u64,
    latency_ns: u64,
    oldest_send_ns: u64,
    previous_packets: u64,
    previous_coverage_ns: u64,
    ceiling_upps: u64,
}
impl DeliveryEvidence {
    fn new(now: u64, ceiling_upps: u64) -> Self {
        Self {
            start_ns: now,
            packets: 0,
            latency_ns: 0,
            oldest_send_ns: u64::MAX,
            previous_packets: 0,
            previous_coverage_ns: 0,
            ceiling_upps,
        }
    }
    fn acknowledged(
        &mut self,
        now: u64,
        packets: u64,
        latency_ns: u64,
        rtt_ns: u64,
        floor: u64,
        allowance: u64,
    ) -> bool {
        if packets == 0 {
            return false;
        }
        self.ceiling_upps = self.ceiling_upps.max(floor.saturating_mul(allowance));
        self.packets = self.packets.saturating_add(packets);
        self.latency_ns = self.latency_ns.max(latency_ns);
        self.oldest_send_ns = self.oldest_send_ns.min(now.saturating_sub(latency_ns));
        let span = now.saturating_sub(self.start_ns);
        let feedback = rtt_ns
            .saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000)
            .max(self.latency_ns)
            .max(1);
        let coverage = span.max(now.saturating_sub(self.oldest_send_ns));
        let elapsed = span.saturating_add(self.previous_coverage_ns).max(coverage);
        if elapsed >= feedback && (self.previous_packets != 0 || span >= feedback) {
            let delivered = self.packets.saturating_add(self.previous_packets);
            let rate = rate_mul_div(delivered, 1_000_000_000_000_000, elapsed);
            let ceiling = rate.max(floor).saturating_mul(allowance).min(MAX_CC_RATE_UPPS);
            self.ceiling_upps = if span < feedback {
                self.ceiling_upps.max(ceiling)
            } else {
                ceiling
            };
        }
        if span < feedback {
            return false;
        }
        self.previous_packets = self.packets;
        self.previous_coverage_ns = coverage;
        self.start_ns = now;
        self.packets = 0;
        self.latency_ns = 0;
        self.oldest_send_ns = u64::MAX;
        true
    }
}
#[derive(Debug)]
struct DeliveryGrowth {
    fresh: DeliveryEvidence,
    shadow: DeliveryEvidence,
    last_rate_upps: u64,
    receipt_not_before_ns: u64,
    epoch_ns: u64,
    app_limited_since_ns: u64,
    /// The last closed fresh window was backlogged: not application-limited, data-active and outside an
    /// outage throughout. Only such evidence measures the path; a startup exit anchors on nothing else.
    backlogged: bool,
}
impl DeliveryGrowth {
    fn new(now: u64, floor: u64) -> Self {
        Self {
            fresh: DeliveryEvidence::new(now, floor),
            shadow: DeliveryEvidence::new(now, floor),
            last_rate_upps: floor,
            receipt_not_before_ns: now,
            epoch_ns: now,
            app_limited_since_ns: now,
            backlogged: false,
        }
    }
    fn backlogged(&self) -> bool {
        self.backlogged
    }
    fn resume_after_quiet(&mut self, now: u64, quiet_ns: u64, rtt_ns: u64) {
        let feedback = rtt_ns.saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000);
        if quiet_ns < feedback {
            return;
        }
        self.fresh = DeliveryEvidence::new(now, self.fresh.ceiling_upps);
        self.shadow = DeliveryEvidence::new(now, self.shadow.ceiling_upps);
        self.receipt_not_before_ns = now;
        self.epoch_ns = now;
    }
    fn receipt_latency(&self, now: u64, sent: u64) -> Option<u64> {
        self.shadow_receipt_latency(now, sent)
            .filter(|_| sent >= self.receipt_not_before_ns)
    }
    fn shadow_receipt_latency(&self, now: u64, sent: u64) -> Option<u64> {
        (sent != 0 && sent != u64::MAX && sent >= self.epoch_ns).then(|| now.saturating_sub(sent))
    }
    fn acknowledged_samples(
        &mut self,
        now: u64,
        fresh: (u64, u64),
        shadow: (u64, u64),
        rtt_ns: u64,
        floor: u64,
        allowance: u64,
    ) -> Option<(u64, u64)> {
        let start = self.fresh.start_ns;
        let window = self.fresh.packets.saturating_add(fresh.0);
        let closed = self
            .fresh
            .acknowledged(now, fresh.0, fresh.1, rtt_ns, floor, allowance);
        if closed {
            self.receipt_not_before_ns = start;
        }
        self.shadow
            .acknowledged(now, shadow.0, shadow.1, rtt_ns, floor, allowance);
        // The closed fresh window as one delivery-rate sample: (rate, span).
        let span = now.saturating_sub(start);
        (closed && span != 0).then(|| (rate_mul_div(window, 1_000_000_000_000_000, span), span))
    }
    fn ceiling(&self) -> u64 {
        self.fresh.ceiling_upps.max(self.shadow.ceiling_upps)
    }
    fn bound(&self, proposed: u64) -> u64 {
        proposed.min(self.ceiling().max(self.last_rate_upps))
    }
    fn limit(&mut self, proposed: u64) -> u64 {
        let rate = self.bound(proposed);
        self.last_rate_upps = rate;
        rate
    }
}
fn apply_loss_congestion(
    state: &mut ConnectionStateConnected,
    send_time: u64,
    current_time_now_ns: u64,
    cc: &CongestionPolicy,
    max_pps: Option<u64>,
) -> bool {
    let rtt_ns = state.RTT_mean as u64 * 100_000;
    if send_time
        <= state
            .guard_time_ns()
            .saturating_add((rtt_ns as f64 * cc.event_guard_rtts) as u64)
    {
        return false;
    }
    let time_to_bandwidth_recovery = curve_k_ns(cc, state.RTT_mean);
    let send_dt = send_time.saturating_sub(state.congestion_event_time_ns);
    let send_t_factor = send_dt as f64 / time_to_bandwidth_recovery as f64;
    let (_, send_mode) = state_rate(
        state,
        send_dt,
        time_to_bandwidth_recovery,
        cc,
    );
    let now_dt = current_time_now_ns.saturating_sub(state.congestion_event_time_ns);
    let now_t_factor = now_dt as f64 / time_to_bandwidth_recovery as f64;
    let (_, now_mode) = state_rate(
        state,
        now_dt,
        time_to_bandwidth_recovery,
        cc,
    );
    let mut discovered = state_rate(
        state,
        send_dt,
        time_to_bandwidth_recovery,
        cc,
    )
    .0;
    if send_mode == 'I' {
        discovered = state.startup_backoff_rate();
    } else if send_mode != 'R' {
        let boundary = (state.congestion_event_rate_upps as f64 * cc.rate_rp) as u64;
        discovered = (discovered + boundary) / 2;
    }
    // Retract synthetic startup credit on the cut that exits startup only, and only against backlogged
    // evidence: an idle or app-limited window measured the application, not the path (PROTOCOL.md, "Startup").
    // Ordinary-mode cuts must not mistake app-limited evidence for capacity.
    if state.startup_active() && state.delivery_growth.backlogged() {
        discovered = discovered.min(state.delivery_growth.ceiling());
    }
    // The send rate can stand above what the path delivered: the anchor is at most the acknowledged rate.
    if let Some(capacity) = state.ack_capacity.loss_cap_upps(current_time_now_ns) {
        discovered = discovered.min(capacity);
    }
    let undo = state.loss_undo_event(current_time_now_ns, cc);
    state.delay.loss_event(current_time_now_ns);
    state.regrowth.loss_event();
    // In COMPETE the event cuts the Cubic window instead; the rate recorded below is the rate at the event.
    if let Some(rate) = state.compete_event(current_time_now_ns) {
        discovered = rate;
    }
    state.congestion_event_rate_upps = congestion_discovery_rate(state, discovered, max_pps);
    state.congestion_event_time_ns = current_time_now_ns;
    state.reset_local_guard(current_time_now_ns);
    state.loss_undo.event = undo;
    state.app_limit_time_offset = 0;
    state.loss_count_in_window = 0;
    state.cc_startup_done = true;
    crate::target_validation::risk_congestion(
        &state.target_state,
        state.congestion_event_rate_upps,
        if state.RTT_mean == u16::MAX {
            0
        } else {
            state.RTT_mean as u64 * 100_000
        },
        cc.event_guard_rtts,
        cc.recovery_rtts,
        false,
    );
    println!(
        "congestion event PACKET DROPPED {} ...  rate discovered: {} pps  now:{now_mode}@{now_t_factor:.2} sent:{send_mode}@{send_t_factor:.2}",
        state.packets_waiting_ack_tail,
        state.congestion_event_rate_upps as f64 / 1000000.0
    );
    true
}
fn count_congestion_signal(
    state: &mut ConnectionStateConnected,
    seq: u64,
    sent: u64,
    now: u64,
    cc: &CongestionPolicy,
) -> bool {
    if seq < state.ack_hole.confirmed_before {
        return false;
    }
    let rtt_ns = state.RTT_mean as u64 * 100_000;
    if now.saturating_sub(state.loss_window_start_ns) > rtt_ns {
        state.loss_window_start_ns = now;
        state.loss_count_in_window = 0;
    }
    let eligible = seq >= state.outage.ignore_loss_before_seq
        && sent
            > state
                .guard_time_ns()
                .saturating_add((rtt_ns as f64 * cc.event_guard_rtts) as u64);
    let trigger = count_congestion_loss(&mut state.loss_count_in_window, eligible, cc.loss_threshold);
    if eligible {
        state.loss_undo_signal(seq);
    }
    trigger
}
fn count_congestion_loss(count: &mut u64, eligible: bool, threshold: u64) -> bool {
    if !eligible {
        return false;
    }
    *count = count.saturating_add(1);
    *count >= threshold
}

/// A connection's id for the pool controller (distinct connections only).
/// The pool window's view of a connected connection.
fn pool_view(key: &ConnectionKey, tracking: &ConnectionTrackingData) -> Option<pool_window::View> {
    let ConnectionState::Connected(st) = &tracking.connection_state else {
        return None;
    };
    let unsent = tracking.unreliable_send_buffer.has_unsent_data();
    let charge = network_charge(st.current_tu);
    Some(pool_window::View {
        key: pool_conn_id(key),
        active: st.data_active(unsent),
        inflight_pkts: st.packets_in_flight,
        acked_pkts: st.stats.packets_acked,
        sent_pkts: st.stats.packets_sent,
        base_ns: st.delay.base_rtt_ns(),
        srtt_ns: if st.RTT_mean == u16::MAX { 0 } else { st.RTT_mean as u64 * 100_000 },
        acked_bytes: st.stats.packets_acked * charge,
        lost: st.stats.packets_lost,
        last_ack_ns: st.last_ack_received_time,
        sent_bytes: st.stats.bytes_sent,
    })
}
fn pool_conn_id(key: &ConnectionKey) -> u64 {
    let ip = u128::from(key.ip);
    (ip as u64) ^ ((ip >> 64) as u64) ^ ((key.port as u64) << 16) ^ key.key_15_bits as u64
}

#[path = "hello_backlog.rs"]
mod hello_backlog;
#[path = "congestion.rs"]
pub(crate) mod congestion;
#[path = "pool_window.rs"]
pub(crate) mod pool_window;
use congestion::{ack_capacity, delay_response, local_service, loss_undo, rate_cap, regrowth};
use delay_response::*;
use regrowth::*;
use loss_undo::*;
use ack_capacity::*;
use local_service::*;
pub use rate_cap::RateLimits;
use rate_cap::*;
pub use local_service::{LOCAL_SERVICE_LATE_CALL, LOCAL_SERVICE_WORK};
#[cfg(test)]
mod tests {
    use super::*;
    /// Brevis semantics: a message keeps the receive maximum it was admitted
    /// under (raise or lower); one not yet admitted uses the current maximum;
    /// a segmented unit inherits its root's snapshot.
    #[test]
    fn receive_maximum_snapshots_admitted_messages() {
        let mut index = ReceiveIndex::default();
        let mut plain: Vec<ReassemblySlot> = (0..4).map(|_| ReassemblySlot::new()).collect();
        let mut fec: Vec<FecRecvSlot> = (0..4).map(|_| FecRecvSlot::default()).collect();
        let initial = 1000;
        assert_eq!(index.current_maximum(initial), 1000);
        assert_eq!(index.admission_maximum(1, initial), 1000);
        index.admit_at(1, &mut plain, &mut fec, 0, 0).unwrap();
        index.accept(1, None, initial);
        // Lowered: in-flight message 1 keeps 1000; new message 2 gets 100.
        index.maximum = 100;
        assert_eq!(index.admission_maximum(1, initial), 1000);
        assert_eq!(index.admission_maximum(2, initial), 100);
        index.admit_at(2, &mut plain, &mut fec, 0, 0).unwrap();
        // Admitted (slot mapped) but no content stored yet: still the current one.
        assert_eq!(index.admission_maximum(2, initial), 100);
        index.accept(2, None, initial);
        // Raised: message 2 stays at 100, message 1 at 1000, a new one 5000.
        index.maximum = 5000;
        assert_eq!(index.admission_maximum(2, initial), 100);
        assert_eq!(index.admission_maximum(1, initial), 1000);
        assert_eq!(index.admission_maximum(3, initial), 5000);
        // Segmented: unit 4 of root 3 snapshots 5000 into the root; unit 5
        // admitted after a lowering inherits the root's 5000.
        index.admit_at(3, &mut plain, &mut fec, 0, 0).unwrap();
        index.admit_at(4, &mut plain, &mut fec, 0, 0).unwrap();
        index.accept(4, Some(3), initial);
        index.maximum = 10;
        assert_eq!(index.admission_maximum(3, initial), 5000);
        // A fresh index (restart, replacement) starts from the initial maximum.
        assert_eq!(ReceiveIndex::default().current_maximum(initial), 1000);
    }
    /// Ack capacity: the bucket clock runs only while data-active, so idle time does not dilute a bucket.
    #[test]
    fn ack_capacity_clock_runs_only_while_data_active() {
        const S: u64 = 1_000_000_000;
        let mut c = AckCapacity::default();
        // Handshake ACK while idle opens the clock; 5 s of idle run no bucket time.
        c.acknowledged(S, 3);
        c.data_active(S, false);
        c.acknowledged(6 * S, 1);
        assert_eq!(c.capacity_upps(), None, "idle time belongs to no bucket");
        // 0.9 s data-active: still no bucket closed, no cap.
        c.data_active(10 * S, true);
        c.acknowledged(10 * S + 900_000_000, 9_000);
        assert_eq!(c.capacity_upps(), None, "no cap before the first bucket closes");
        // Idle again for 20 s; ACKs meanwhile do not close it.
        c.data_active(10 * S + 900_000_000, false);
        c.acknowledged(30 * S, 0);
        assert_eq!(c.capacity_upps(), None);
        // Active again: 0.1 s more closes it at 1 s of data-active time: 10004 packets in 1 s.
        c.data_active(31 * S, true);
        c.acknowledged(31 * S + 100_000_000, 1_000);
        assert_eq!(c.capacity_upps(), Some(10_004_000_000));
        // A slower bucket does not lower the maximum; the spec mechanism would have said ~460 pps here.
        c.acknowledged(32 * S + 100_000_000, 5_000);
        assert_eq!(c.capacity_upps(), Some(10_004_000_000));
    }
    /// Ack capacity: a startup ramp inside the open bucket after an application-limited bucket closed is not
    /// capped at the application-limited rate: the recent window (one feedback interval) carries it.
    #[test]
    fn ack_capacity_recent_window_lifts_stale_bucket_cap() {
        const MS: u64 = 1_000_000;
        const S: u64 = 1_000_000_000;
        let rtt = 50 * MS;
        let mut c = AckCapacity::default();
        c.acknowledged(S, 0);
        c.recent_acknowledged(S, 0, rtt);
        c.data_active(S, true);
        // 1 s application-limited at 200 pps: one bucket closes at ~200 pps.
        for i in 1..=100 {
            c.acknowledged(S + i * 10 * MS, 2);
            c.recent_acknowledged(S + i * 10 * MS, 2, rtt);
        }
        assert_eq!(c.capacity_upps(), Some(200_000_000));
        // Ramp to 8000 pps for 300 ms, all in the open bucket.
        let t0 = 2 * S;
        for i in 1..=300 {
            c.acknowledged(t0 + i * MS, 8);
            c.recent_acknowledged(t0 + i * MS, 8, rtt);
        }
        assert_eq!(c.capacity_upps(), Some(200_000_000), "the bucket cap alone is stale");
        let cap = c.loss_cap_upps(t0 + 300 * MS).unwrap();
        assert!((7_900_000_000..=8_100_000_000).contains(&cap), "recent window carries the ramp: {cap}");
        // Long after the last window closed it no longer counts.
        assert_eq!(c.loss_cap_upps(t0 + 10 * S), Some(200_000_000));
        // A pause does not age it; the first window after the pause opens at its first ACK.
        c.data_active(t0 + 300 * MS, false);
        c.data_active(t0 + 20 * S, true);
        assert!(c.loss_cap_upps(t0 + 20 * S + 60 * MS).unwrap() > 7_900_000_000, "the pause does not age the window");
        c.acknowledged(t0 + 20 * S + 60 * MS, 8);
        c.recent_acknowledged(t0 + 20 * S + 60 * MS, 8, rtt);
        assert!(c.loss_cap_upps(t0 + 20 * S + 61 * MS).unwrap() > 7_900_000_000);
    }
    /// Startup delivered work counts every unique positive DATA receipt across the window, not
    /// only the last few thousand sends kept by the PMTU history (regression: 200 ms RTT froze
    /// startup progress once flight passed ~3840 packets).
    #[test]
    fn startup_receipts_counted_beyond_pmtu_history() {
        let ConnectionState::Connected(mut st) = new_connection_state_connected(None, 0, 0, 0) else { unreachable!() };
        let mut buf = SendQueues::new(2, (1_000_000, 64 << 20, 64 << 20));
        const N: u64 = 20_000;
        let len = 1200usize;
        let payload = vec![0u8; len];
        for i in 0..N {
            commit_connected_send(&mut st, &mut buf, ConnectedSendKind::Data, 1_000 + i, len, &payload, 0);
        }
        assert_eq!(st.send_sequence_number, N);
        // The flight is wider than the PMTU history: its oldest records are gone there.
        assert!(st.recovery.sent_bytes(0).is_none());
        assert!(st.sent_records.pages_in_use() > 0);
        let mut delivered = 0u64;
        for seq in 0..N {
            assert!(st.take_positive_receipt(seq).is_some());
            let (retained, sent) = st.take_receipt_record(seq);
            let (time, bytes) = retained.expect("send record kept across the window");
            assert_eq!((time, sent), (1_000 + seq, Some(len as u16)));
            delivered += network_charge(bytes);
        }
        assert_eq!(delivered, N * network_charge(len as u64));
        // Unique: a duplicate receipt finds nothing, and every page is released.
        assert_eq!(st.take_receipt_record(0), (None, None));
        assert_eq!(st.sent_records.pages_in_use(), 0);
    }
    /// Lost packets keep their record for a late receipt; finalized non-lost ones release it.
    #[test]
    fn sent_records_lifecycle() {
        let mut r = SentRecords::default();
        r.record(5, 10, 1200, true);
        r.record(6, 11, 100, false);
        r.finalized(5, true);
        r.finalized(6, false);
        assert_eq!(r.get(6).map(|x| x.bytes), None);
        assert_eq!(r.take(5).map(|x| (x.time, x.bytes, x.ordinary)), Some((10, 1200, true)));
        assert_eq!(r.pages_in_use(), 0);
        // A slot reused one capacity later belongs to the new sequence only.
        r.record(7, 1, 1, true);
        r.record(7 + PACKETS_WAITING_ACK_CAPACITY, 2, 2, true);
        assert!(r.get(7).is_none());
        assert_eq!(r.take(7 + PACKETS_WAITING_ACK_CAPACITY).map(|x| x.time), Some(2));
        assert_eq!(r.pages_in_use(), 0);
    }
    /// Data-active: unsent data or a DATA packet unresolved; probes and keep-alives alone are not.
    #[test]
    fn data_active_ignores_probes() {
        let ConnectionState::Connected(mut st) = new_connection_state_connected(None, 0, 0, 0) else { unreachable!() };
        assert!(!st.data_active(false));
        assert!(st.data_active(true));
        // Probes 3 and 4 in flight, no DATA ever sent.
        (st.packets_waiting_ack_tail, st.send_sequence_number) = (3, 5);
        assert!(!st.data_active(false));
        // DATA packet 3 sent (frontier 4) and still unresolved.
        st.application_send_frontier = 4;
        assert!(st.data_active(false));
        // It was acknowledged; probe 4 remains in flight.
        st.packets_waiting_ack_tail = 4;
        assert!(!st.data_active(false));
    }
    thread_local! {
        /// Reproduces the 6.x sender: encoders for k <= FEC_INLINE_MAX_BLOCKS built at
        /// enqueue, larger ones deferred to the first repair.
        pub(super) static DEFER_LARGE_ENCODER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    /// The 6.x encoder for a unit, while `DEFER_LARGE_ENCODER` is set.
    pub(super) fn six_x_encoder(
        k: u32,
        message: &std::sync::Arc<Vec<u8>>,
        block_bytes: usize,
    ) -> Option<FecEncoderState> {
        if !DEFER_LARGE_ENCODER.with(|d| d.get()) {
            return None;
        }
        if k as usize > FEC_INLINE_MAX_BLOCKS {
            return Some(FecEncoderState::Deferred);
        }
        Some(match crate::fec::encode_message(message.clone(), block_bytes) {
            Some(e) => FecEncoderState::Ready(e),
            None => FecEncoderState::Failed,
        })
    }
    type Symbol = (u64, u32, u32, u32, Vec<u8>);
    /// How a test sender builds its encoders.
    #[derive(Clone, Copy, Debug)]
    enum Encode {
        /// 6.x: large encoders built on demand at the first repair.
        SixX,
        /// This version, `fec_encode_service` with this many steps per send tick
        /// (`u64::MAX`: everything at enqueue, as 7.0.0-B did).
        Steps(u64),
        /// This version with a deadline of this many nanoseconds per send tick.
        Slice(u64),
    }
    #[derive(Default)]
    struct Drained {
        /// Every FEC symbol emitted, in order.
        symbols: Vec<Symbol>,
        /// Per source symbol: was its unit's encoder built when it was emitted?
        ready: Vec<bool>,
        /// Sends that found nothing to emit while data was still unsent (a unit waiting for
        /// its encoder).
        stalls: usize,
        /// Longest single `fec_encode_service` call.
        max_service: std::time::Duration,
        /// Units (segments) started.
        units: usize,
        /// Units whose encoder was already built at their first source symbol.
        units_ready_at_start: usize,
    }
    /// Drains messages through a sender queue, one send tick per packet; `payload(seq)` is the
    /// payload length offered for packet `seq`.
    fn drain_with(
        mode: Encode,
        messages: &[&[u8]],
        payload: impl Fn(u64) -> usize,
    ) -> (Drained, UnreliableSendBuffer) {
        DEFER_LARGE_ENCODER.with(|d| d.set(matches!(mode, Encode::SixX)));
        let mut q = UnreliableSendBuffer::new(1_000_000, 64 << 20, 64 << 20);
        q.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
        assert!(q.submit_messages(messages.iter().map(|m| m.to_vec()).collect()).is_empty());
        let mut d = Drained::default();
        let mut idle = 0;
        for seq in 0..1_000_000u64 {
            let budget = match mode {
                Encode::SixX => None,
                Encode::Steps(n) => Some(crate::wirehair::EncodeBudget::steps(n)),
                Encode::Slice(ns) => Some(crate::wirehair::EncodeBudget::until(
                    std::time::Instant::now() + std::time::Duration::from_nanos(ns),
                )),
            };
            if let Some(budget) = budget {
                let t = std::time::Instant::now();
                q.fec_encode_service(budget);
                d.max_service = d.max_service.max(t.elapsed());
            }
            q.fec_prepare_packet(seq);
            let pl = payload(seq);
            let frag = match q.next_fragment(pl, pl) {
                Some(UnreliableFragment::Fec {
                    package_id,
                    message_len,
                    block_bytes,
                    block_id,
                    data,
                    ..
                }) => Some((package_id, message_len, block_bytes as u32, block_id, data.to_vec())),
                Some(UnreliableFragment::Plain { .. }) => panic!("large message sent without FEC"),
                None => None,
            };
            let Some(frag) = frag else {
                if !q.has_unsent_data() {
                    break;
                }
                d.stalls += 1;
                idle += 1;
                assert!(idle < 100_000, "sender never resumes");
                continue;
            };
            idle = 0;
            let f = q.fec_send_slot.as_ref().expect("FEC slot while sending");
            let built = matches!(f.encoder, FecEncoderState::Ready(_));
            if frag.3 < f.k {
                d.ready.push(built);
            }
            if frag.3 == 0 {
                d.units += 1;
                d.units_ready_at_start += usize::from(built);
            }
            d.symbols.push(frag);
        }
        DEFER_LARGE_ENCODER.with(|d| d.set(false));
        (d, q)
    }
    fn test_message(len: usize, seed: u32) -> Vec<u8> {
        (0..len as u32)
            .map(|i| (i.wrapping_add(seed).wrapping_mul(2654435761) >> 13) as u8)
            .collect()
    }
    /// A sender with one 64 KiB unit whose source symbols were all emitted; the unit stays in
    /// the send slot.
    fn sent_unit(seed: u32) -> UnreliableSendBuffer {
        let mut q = UnreliableSendBuffer::new(1_000_000, 64 << 20, 64 << 20);
        q.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
        assert!(q.submit_messages(vec![test_message(64 << 10, seed)]).is_empty());
        for seq in 0..10_000u64 {
            q.fec_encode_service(crate::wirehair::EncodeBudget::steps(u64::MAX));
            q.fec_prepare_packet(seq);
            match q.next_fragment(1200, 1200) {
                Some(UnreliableFragment::Fec { block_id, .. }) => {
                    let f = q.fec_send_slot.as_ref().expect("FEC slot while sending");
                    if block_id + 1 >= f.k {
                        return q;
                    }
                }
                _ => panic!("unexpected fragment"),
            }
        }
        unreachable!()
    }
    /// P4 cap (c) must not forget a short unit whose last symbols are still unresolved: a lost
    /// tail with no later ACK is declared lost only after the loss timer (2x the time since the
    /// last ACK), which can be after the hold; forgetting first strands the message. Once every
    /// symbol is resolved the cap applies as before, and a delivered-enough unit is not held.
    #[test]
    fn p4_cap_waits_for_an_unresolved_tail_of_a_short_unit() {
        const MS: u64 = 1_000_000;
        let mut q = sent_unit(3);
        let f = q.fec_send_slot.as_mut().expect("unit slot after draining");
        let next_id = f.next_id;
        assert!(next_id >= f.k, "the unit sent its source symbols");
        // Every symbol was sent by t=0; the receiver acknowledged all but the last few, the
        // last receipt arriving just after the last send (the field pattern: since_commit 250 ms,
        // since_ack 232..249 ms).
        f.p4_last_commit_ns = 0;
        f.p4_expires_ns = 250 * MS;
        f.finalized_symbols = next_id - 3;
        f.p4_delivered = f.k - 3;
        let package = 7;
        q.fec_rescue_package = Some(package);
        q.p4_sealed = true;
        q.p4_forget_hold_ns = 250 * MS;
        q.p4_gate = Some((0, 5 * MS));
        q.p4_forget_expired(251 * MS);
        assert_eq!(q.p4_forgets[P4Forget::Cap as usize], 0, "short unit forgotten with an unresolved tail");
        assert!(q.fec_send_slot.is_some());
        assert_eq!(q.p4_forget_deadline(), u64::MAX, "no wake for a unit that cannot be forgotten yet");
        // The tail is declared lost (all resolved) and the repair plan has nothing left to send
        // (n = next_id): the cap applies.
        let f = q.fec_send_slot.as_mut().unwrap();
        f.finalized_symbols = next_id;
        f.n = next_id;
        q.p4_gate = Some((0, 240 * MS));
        q.p4_forget_expired(260 * MS);
        assert_eq!(q.p4_forgets[P4Forget::Cap as usize], 1);
        assert!(q.fec_send_slot.is_none());
    }
    /// P4 cap (c) must not forget a short unit whose loss was declared and whose repair is due but
    /// not yet sent: the declaration comes after the hold has passed, so the next service would
    /// forget the unit before pacing or the pool window lets the repair out. In an outage, or once
    /// the repair plan is exhausted (next_id = n), the cap applies again.
    #[test]
    fn p4_cap_waits_for_a_due_repair_of_a_short_unit() {
        const MS: u64 = 1_000_000;
        let mut q = sent_unit(5);
        let f = q.fec_send_slot.as_mut().expect("unit slot after draining");
        let next_id = f.next_id;
        assert!(next_id >= f.k, "the unit sent its source symbols");
        // Every symbol was sent by t=0 and is resolved: the last two were declared lost at
        // ~500 ms and the plan owes two repairs that have not gone out yet.
        f.p4_last_commit_ns = 0;
        f.p4_expires_ns = 250 * MS;
        f.finalized_symbols = next_id;
        f.lost = 2;
        f.p4_delivered = next_id - 2;
        f.n = next_id + 2;
        assert!(!f.p4_delivered_enough());
        q.fec_rescue_package = Some(7);
        q.p4_sealed = true;
        q.p4_forget_hold_ns = 250 * MS;
        q.p4_gate = Some((0, 495 * MS));
        q.p4_forget_expired(500 * MS);
        assert_eq!(q.p4_forgets[P4Forget::Cap as usize], 0, "short unit forgotten with a repair due");
        assert!(q.fec_send_slot.is_some());
        assert_eq!(q.p4_forget_deadline(), u64::MAX, "no wake for a unit that cannot be forgotten yet");
        // In an outage a due repair does not hold the cap.
        q.p4_outage = true;
        assert_ne!(q.p4_forget_deadline(), u64::MAX);
        q.p4_outage = false;
        // The repair plan is exhausted (every planned symbol sent and resolved): the cap applies.
        let f = q.fec_send_slot.as_mut().unwrap();
        f.next_id = f.n;
        f.finalized_symbols = f.n;
        q.p4_forget_expired(510 * MS);
        assert_eq!(q.p4_forgets[P4Forget::Cap as usize], 1);
        assert!(q.fec_send_slot.is_none());
    }
    #[test]
    fn p4_cap_still_forgets_a_delivered_enough_unit_with_an_unresolved_tail() {
        const MS: u64 = 1_000_000;
        let mut q = sent_unit(4);
        let f = q.fec_send_slot.as_mut().expect("unit slot after draining");
        f.p4_last_commit_ns = 0;
        f.p4_expires_ns = 250 * MS;
        f.finalized_symbols = f.next_id - 1;
        f.p4_delivered = f.k + 2;
        assert!(f.group_lost.len() <= 1, "single-group unit");
        q.fec_rescue_package = Some(7);
        q.p4_sealed = true;
        q.p4_forget_hold_ns = 250 * MS;
        q.p4_gate = Some((0, 5 * MS));
        q.p4_forget_expired(251 * MS);
        assert_eq!(q.p4_forgets[P4Forget::Cap as usize], 1);
    }
    /// Repair turns: a rescued unit whose every symbol is lost (a receiver refusing it for room:
    /// unacknowledged) raises its demand with each loss (loss top-up), so it never reaches
    /// next_id >= n. It must still give up its turn to the other ready units of the queue, whose
    /// completion would free that room; before, it kept the active rescue forever (picks 60 0 0).
    #[test]
    fn a_rescued_unit_whose_symbols_are_lost_yields_to_other_ready_units() {
        let mut q = UnreliableSendBuffer::new(1_000_000, 64 << 20, 64 << 20);
        q.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
        q.p4_open = true;
        for (package, seed) in [(10u64, 1u32), (11, 2), (12, 3)] {
            let mut f = sent_unit(seed).fec_send_slot.take().unwrap();
            f.finalized_symbols = f.next_id;
            f.n = f.next_id + 3;
            q.retain_fec(f, package);
        }
        assert_eq!(q.rescue_ready_count, 3);
        let mut picks = [0u32; 3];
        for seq in 1_000_000..1_000_060u64 {
            q.fec_encode_service(crate::wirehair::EncodeBudget::steps(u64::MAX));
            q.fec_prepare_packet(seq);
            match q.next_fragment(1200, 1200) {
                Some(UnreliableFragment::Fec { .. }) => {}
                _ => break,
            }
            let package = q.fec_rescue_package.expect("a rescue is active");
            let ordinal = q.fec_send_slot.as_ref().unwrap().next_id - 1;
            picks[(package - 10) as usize] += 1;
            let tag = (package as u128) << 64 | 1u128 << 32 | ordinal as u128;
            q.fec_finalize_tags(seq, package == 10, &[tag]);
        }
        assert!(
            picks[1] == 3 && picks[2] == 3,
            "ready units starved behind a unit that is always lost: picks {picks:?}"
        );
        assert_eq!(picks.iter().sum::<u32>(), 60, "the lost unit still gets its repairs");
    }
    // ---- Startup retention (PROTOCOL.md, "Startup retention") ----

    fn packet_tag(q: &UnreliableSendBuffer, seq: u64) -> u128 {
        q.fec_packet_tags
            .as_ref()
            .map_or(0, |tags| tags.get((seq % PACKETS_WAITING_ACK_CAPACITY) as usize))
    }
    /// Emits datagrams of one fragment each from `first` on while `more` accepts the fragment's
    /// message identity; returns (packet number, tag) of each and the next packet number.
    fn emit_while(
        q: &mut UnreliableSendBuffer,
        first: u64,
        mut more: impl FnMut(u64) -> bool,
    ) -> (Vec<(u64, u128)>, u64) {
        let mut sent = Vec::new();
        let mut seq = first;
        loop {
            q.fec_encode_service(crate::wirehair::EncodeBudget::steps(u64::MAX));
            q.fec_prepare_packet(seq);
            let package = match q.next_fragment(1200, 1200) {
                Some(UnreliableFragment::Fec { package_id, .. }) => package_id,
                Some(UnreliableFragment::Plain { package_id, .. }) => package_id,
                None => break,
            };
            let tag = packet_tag(q, seq);
            if tag != 0 {
                q.p4_tag_committed(seq, tag, q.p4_now_ns);
            }
            sent.push((seq, tag));
            seq += 1;
            if !more(package) {
                break;
            }
        }
        q.fec_prepare_packet(seq);
        (sent, seq)
    }
    // ---- Queue TU (PROTOCOL.md "Queue TU") ----

    fn queue_tu_queues() -> SendQueues {
        let mut s = SendQueues::new(2, (1_000_000, 64 << 20, 64 << 20));
        s.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
        s
    }
    /// One datagram at plaintext capacity `current` (the effective TU); returns its plaintext.
    fn queue_tu_fill(s: &mut SendQueues, seq: &mut u64, current: usize, duplicate: bool) -> Vec<u8> {
        for q in &mut s.queues {
            q.fec_encode_service(crate::wirehair::EncodeBudget::steps(u64::MAX));
        }
        s.fec_prepare_packet(*seq);
        let mut p = vec![0u8; current];
        let n = s.fill_packet_with_dup(&mut p, duplicate);
        *seq += 1;
        p.truncate(n);
        p
    }
    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// A raise waits for the queue's admitted unit to end; its next unit is admitted at the new TU.
    #[test]
    fn a_queue_keeps_its_tu_until_its_unit_ends_then_switches() {
        let mut s = queue_tu_queues();
        assert!(s.submit_messages(0, vec![test_message(64 << 10, 1), test_message(64 << 10, 2)]).is_empty());
        let mut seq = 0;
        assert_eq!(queue_tu_fill(&mut s, &mut seq, 1200, false).len(), 1200);
        let width = s.queues[0].fec_send_slot.as_ref().unwrap().block_bytes;
        let mut sizes = Vec::new();
        let mut second = None;
        for _ in 0..2000 {
            let p = queue_tu_fill(&mut s, &mut seq, 9000, false);
            if p.is_empty() {
                break;
            }
            if p.len() == 9000 && second.is_none() {
                second = s.queues[0].fec_send_slot.as_ref().map(|f| f.block_bytes);
            }
            sizes.push(p.len());
        }
        let old = sizes.iter().take_while(|&&n| n == 1200).count();
        assert!(old > 40, "the first unit keeps the old size after the raise: {old}");
        assert!(sizes[old..].iter().all(|&n| n == 9000), "switched once, never back: {sizes:?}");
        assert!(sizes.len() > old, "the second unit is sent at the new TU");
        let second = second.expect("second unit");
        assert!(second > width, "admitted at the new TU: {second} vs {width}");
    }

    /// An idle queue takes a raise at once; its datagrams are never packed with another queue's
    /// held smaller ones.
    #[test]
    fn an_idle_queue_switches_at_once_and_packs_only_equal_queue_tus() {
        let mut s = queue_tu_queues();
        assert!(s.submit_messages(0, vec![test_message(64 << 10, 3)]).is_empty());
        let mut seq = 0;
        assert_eq!(queue_tu_fill(&mut s, &mut seq, 1200, false).len(), 1200);
        let small = test_message(300, 4);
        assert!(s.submit_messages(1, vec![small.clone()]).is_empty());
        let mut carried = None;
        let mut sizes = Vec::new();
        for _ in 0..200 {
            let p = queue_tu_fill(&mut s, &mut seq, 9000, false);
            if p.is_empty() {
                break;
            }
            sizes.push(p.len());
            if contains(&p, &small) {
                carried = Some(p.len());
            }
        }
        assert_eq!(carried, Some(9000), "the idle queue switched at once");
        assert_eq!(s.queues[1].queue_payload_len, 9000);
        assert_eq!(s.queues[0].queue_payload_len, 1200);
        assert!(sizes.iter().all(|&n| n == 1200 || n == 9000));
        assert_eq!(sizes.iter().filter(|&&n| n == 9000).count(), 1, "the 1200 datagrams carry no 9000 frames");
    }

    /// A connection-wide decrease clamps every queue TU at once, including one that holds a unit.
    #[test]
    fn a_tu_decrease_clamps_every_queue() {
        let mut s = queue_tu_queues();
        assert!(s.submit_messages(0, vec![test_message(64 << 10, 5)]).is_empty());
        let mut seq = 0;
        assert_eq!(queue_tu_fill(&mut s, &mut seq, 4000, false).len(), 4000);
        assert!(s.submit_messages(1, vec![test_message(64 << 10, 6)]).is_empty());
        let p = queue_tu_fill(&mut s, &mut seq, 9000, false);
        assert!(p.len() == 4000 || p.len() == 9000);
        for _ in 0..50 {
            let p = queue_tu_fill(&mut s, &mut seq, 1000, false);
            assert_eq!(p.len(), 1000);
        }
        assert_eq!(s.queues[0].queue_payload_len, 1000);
        assert_eq!(s.queues[1].queue_payload_len, 1000);
    }

    /// A whole-duplicate copy keeps its original's queue TU in a data datagram; an outage probe
    /// carrying it is the current TU.
    #[test]
    fn a_copy_keeps_the_queue_tu_and_a_probe_carrying_it_is_the_current_tu() {
        let mut s = queue_tu_queues();
        let mut seq = 0;
        // A duplicated whole message at 1200; the TU rises before its copy, which stays 1200.
        assert!(s.submit_messages(0, vec![test_message(300, 7)]).is_empty());
        let original = queue_tu_fill(&mut s, &mut seq, 1200, true);
        assert_eq!(original.len(), 1200);
        assert!(s.target_copy_pending());
        let copy = queue_tu_fill(&mut s, &mut seq, 9000, false);
        assert_eq!(copy.len(), 1200);
        assert_eq!(copy[1..], original[1..]);
        // Another original at 1200; its copy goes in an outage probe at the current TU 9000.
        assert!(s.submit_messages(0, vec![test_message(300, 8)]).is_empty());
        let original = queue_tu_fill(&mut s, &mut seq, 1200, true);
        assert_eq!(original.len(), 1200);
        let mut probe = vec![0u8; 9000];
        s.fec_prepare_packet(seq);
        assert_eq!(s.take_target_copy(&mut probe), 9000);
        assert_eq!(probe[1..1200], original[1..]);
        assert!(probe[1200..].iter().all(|&b| b == 0xff));
    }

    fn startup_queue() -> UnreliableSendBuffer {
        let mut q = UnreliableSendBuffer::new(1_000_000, 64 << 20, 64 << 20);
        q.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
        q.startup_retain = true;
        q
    }

    /// A single-datagram message sent in startup whose datagram is declared lost is resent whole
    /// ahead of newer messages; an acknowledgment releases the plaintext and its quota.
    #[test]
    fn startup_retention_resends_a_lost_single_datagram_message_first() {
        let mut q = startup_queue();
        let msgs: Vec<Vec<u8>> = (0..4).map(|i| test_message(900, i)).collect();
        assert!(q.submit_messages(msgs[..3].to_vec()).is_empty());
        let (sent, seq) = emit_while(&mut q, 0, |_| true);
        assert_eq!(sent.len(), 3, "one whole message per datagram");
        assert_eq!(q.plain_retained.len(), 3);
        assert_eq!(q.retention_quota.used(), 2700);
        assert!(!q.startup_work());
        // B is acknowledged, A is declared lost; then a newer message D is accepted.
        q.p4_tag_acked(sent[1].0, sent[1].1);
        q.fec_on_packet_finalized(sent[1].0, false);
        q.fec_on_packet_finalized(sent[0].0, true);
        assert_eq!(q.plain_retained.len(), 2);
        assert!(q.startup_work(), "the resend is due");
        assert!(q.has_unsent_data());
        assert!(q.submit_messages(vec![msgs[3].clone()]).is_empty());
        q.fec_prepare_packet(seq);
        let Some(UnreliableFragment::Plain {
            is_fin: true,
            offset: 0,
            data,
            ..
        }) = q.next_fragment(1200, 1200)
        else {
            panic!("the lost message is resent whole first");
        };
        assert_eq!(data, &msgs[0][..], "A goes before D");
        let resend = (seq, packet_tag(&q, seq));
        assert_eq!(resend.1 >> 64, sent[0].1 >> 64, "same message, new datagram");
        assert_eq!(q.startup_info.plain_resends, 1);
        assert!(!q.startup_work());
        q.fec_prepare_packet(seq + 1);
        let Some(UnreliableFragment::Plain { data, .. }) = q.next_fragment(1200, 1200) else {
            panic!("the new message follows");
        };
        assert_eq!(data, &msgs[3][..]);
        let d = (seq + 1, packet_tag(&q, seq + 1));
        q.fec_prepare_packet(seq + 2);
        assert!(q.next_fragment(1200, 1200).is_none());
        // The resend, C and D are acknowledged: nothing stays retained.
        for (seq, tag) in [resend, sent[2], d] {
            q.p4_tag_acked(seq, tag);
            q.fec_on_packet_finalized(seq, false);
        }
        assert!(q.plain_retained.is_empty());
        assert_eq!(q.retention_quota.used(), 0);
        assert_eq!(q.startup_info.plain_messages, 4);
        assert_eq!(q.startup_info.released_unconfirmed, 0);
        assert!(!q.has_unsent_data());
    }

    /// A late acknowledgment of the datagram declared lost cancels the queued resend.
    #[test]
    fn startup_retention_drops_a_resend_when_the_lost_datagram_is_acknowledged() {
        let mut q = startup_queue();
        assert!(q.submit_messages(vec![test_message(900, 1), test_message(900, 2)]).is_empty());
        let (sent, _) = emit_while(&mut q, 0, |_| true);
        assert!(q.next_fragment(1200, 1200).is_none());
        q.fec_on_packet_finalized(sent[0].0, true);
        assert!(q.startup_work());
        q.p4_lost_acked(sent[0].0);
        assert!(!q.startup_work());
        assert_eq!(q.plain_retained.len(), 1);
        assert!(q.next_fragment(1200, 1200).is_none());
    }

    /// Without startup retention a single-datagram message is sent once and nothing is kept.
    #[test]
    fn single_datagram_messages_are_not_kept_outside_startup() {
        let mut q = startup_queue();
        q.startup_retain = false;
        assert!(q.submit_messages(vec![test_message(900, 1), test_message(900, 2)]).is_empty());
        let (sent, _) = emit_while(&mut q, 0, |_| true);
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().all(|&(_, tag)| tag == 0), "untagged datagrams");
        assert!(q.plain_retained.is_empty());
        assert_eq!(q.retention_quota.used(), 0);
        assert!(q.next_fragment(1200, 1200).is_none());
    }

    /// Sends one 64 KiB unit and then a newer one up to its first symbol. Returns the queue, the
    /// first unit's identity, its (packet, tag) list and the next packet number.
    fn unit_then_newer(retain: bool) -> (UnreliableSendBuffer, u64, Vec<(u64, u128)>, u64) {
        let mut q = startup_queue();
        q.startup_retain = retain;
        assert!(q.submit_messages(vec![test_message(64 << 10, 5)]).is_empty());
        let mut first = None;
        let (mut sent, seq) = emit_while(&mut q, 0, |package| {
            first.get_or_insert(package);
            true
        });
        let first = first.unwrap();
        assert!(sent.iter().all(|&(_, tag)| tag >> 64 == first as u128));
        assert!(q.submit_messages(vec![test_message(64 << 10, 6)]).is_empty());
        let (newer, seq) = emit_while(&mut q, seq, |package| package == first);
        let (last, rest) = newer.split_last().unwrap();
        assert_ne!(last.1 >> 64, first as u128, "the newer message started");
        sent.extend_from_slice(rest);
        (q, first, sent, seq)
    }

    /// Rule (b) passes over a unit sent in startup: it stays retained after a newer message is
    /// accepted, a loss it cannot cover is repaired ahead of the newer message, and k + 2
    /// receipts forget it.
    #[test]
    fn startup_retention_keeps_a_unit_past_a_newer_message_and_repairs_it_first() {
        let (mut q, first, sent, seq) = unit_then_newer(true);
        let r = q.fec_retained.get(&first).expect("kept past the newer message");
        assert!(r.slot.detached());
        assert_eq!(q.p4_forgets[P4Forget::Newer as usize], 0);
        assert_eq!(q.retention_quota.used(), 2 * (64 << 10));
        let k = r.slot.k;
        // Enough symbols are declared lost to leave it 5 short of k + 2 receipts; the rest are
        // acknowledged.
        let lost = sent.len() + 5 - (k as usize + 2);
        assert!(lost < sent.len());
        for (i, &(seq, tag)) in sent.iter().enumerate() {
            if i >= lost {
                q.p4_tag_acked(seq, tag);
            }
            q.fec_on_packet_finalized(seq, i < lost);
        }
        assert!(q.fec_retained.contains_key(&first), "kept until its deficit is repaired");
        assert!(q.startup_work(), "the deficit was planned");
        // The top-up repairs preempt the newer message.
        let (repairs, _) = emit_while(&mut q, seq, |package| package == first);
        let (last, repairs) = repairs.split_last().unwrap();
        assert_ne!(last.1 >> 64, first as u128);
        assert!(!repairs.is_empty());
        assert!(repairs.iter().all(|&(_, tag)| tag >> 64 == first as u128));
        assert!(repairs.len() >= 5, "at least the deficit");
        for (i, &(seq, tag)) in repairs.iter().enumerate() {
            assert!(q.fec_retained.contains_key(&first), "short of k + 2 after {i} repairs");
            q.p4_tag_acked(seq, tag);
            q.fec_on_packet_finalized(seq, false);
            if i == 4 {
                break;
            }
        }
        assert!(!q.fec_retained.contains_key(&first), "delivered: forgotten");
        assert_eq!(q.p4_forgets[P4Forget::Delivered as usize], 1);
        assert_eq!(q.retention_quota.used(), 64 << 10, "only the newer unit holds quota");
        assert_eq!(q.startup_info.released_unconfirmed, 0);
    }

    /// The code is systematic: receipts for every source symbol deliver a retained unit even
    /// with every repair lost, so it is released at once with no top-up. Losing one source
    /// symbol instead leaves it short of k + 2 receipts: topped up and kept until it has them.
    #[test]
    fn startup_retention_releases_a_unit_whose_source_symbols_are_all_acknowledged() {
        let symbols = |tag: u128| (tag as u32, ((tag >> 32) & 0xffff_ffff) as u32);
        // All source symbols acknowledged, every repair declared lost.
        let (mut q, first, sent, _) = unit_then_newer(true);
        let k = q.fec_retained[&first].slot.k;
        assert!(sent.iter().any(|&(_, tag)| symbols(tag).0 >= k), "repairs were sent too");
        for &(seq, tag) in &sent {
            let (from, count) = symbols(tag);
            assert!(from + count <= k || from >= k, "a datagram mixes source and repair");
            let source = from < k;
            if source {
                q.p4_tag_acked(seq, tag);
            }
            q.fec_on_packet_finalized(seq, !source);
        }
        assert!(!q.fec_retained.contains_key(&first), "delivered: released");
        assert_eq!(q.p4_forgets[P4Forget::Delivered as usize], 1);
        assert_eq!(q.startup_info.topup_rounds, 0);
        assert!(!q.startup_work(), "nothing planned for it");
        assert_eq!(q.retention_quota.used(), 64 << 10, "only the newer unit holds quota");

        // The same, except one source symbol is lost too: the receiver must decode from
        // repairs, so the unit is topped up to k + 2 receipts.
        let (mut q, first, sent, seq) = unit_then_newer(true);
        let k = q.fec_retained[&first].slot.k;
        let mut receipts = 0;
        for (i, &(seq, tag)) in sent.iter().enumerate() {
            let acked = i > 0 && symbols(tag).0 < k;
            if acked {
                q.p4_tag_acked(seq, tag);
                receipts += symbols(tag).1;
            }
            q.fec_on_packet_finalized(seq, !acked);
        }
        assert_eq!(symbols(sent[0].1).0, 0, "the lost datagram carries a source symbol");
        assert!(receipts < k + 2);
        assert!(q.fec_retained.contains_key(&first), "kept: decodes from repairs");
        // Loss repair or the top-up (whichever has the plan room) owes it repairs.
        assert!(q.startup_work(), "the deficit was planned");
        let (repairs, _) = emit_while(&mut q, seq, |package| package == first);
        let repairs = &repairs[..repairs.len() - 1];
        assert!(repairs.iter().all(|&(_, tag)| tag >> 64 == first as u128));
        for &(seq, tag) in repairs {
            assert!(q.fec_retained.contains_key(&first), "short of k + 2 at {receipts}");
            q.p4_tag_acked(seq, tag);
            q.fec_on_packet_finalized(seq, false);
            receipts += symbols(tag).1;
            if receipts >= k + 2 {
                break;
            }
        }
        assert!(receipts >= k + 2, "topped up to k + 2");
        assert!(!q.fec_retained.contains_key(&first), "delivered at k + 2: released");
        assert_eq!(q.p4_forgets[P4Forget::Delivered as usize], 1);
        assert_eq!(q.startup_info.released_unconfirmed, 0);
    }

    /// Outside startup rule (b) is unchanged: the newer message forgets the older unit.
    #[test]
    fn a_newer_message_still_forgets_a_unit_outside_startup() {
        let (q, first, _, _) = unit_then_newer(false);
        assert!(!q.fec_retained.contains_key(&first));
        assert_eq!(q.p4_forgets[P4Forget::Newer as usize], 1);
        assert_eq!(q.retention_quota.used(), 0);
        assert_eq!(q.startup_info, StartupRetainInfo::default());
    }

    /// A retained unit whose symbols were all resolved without k + 2 receipts and whose top-up
    /// rounds are spent is released under the forget cap, counted as unconfirmed.
    #[test]
    fn startup_retention_releases_a_unit_under_the_forget_cap() {
        let (mut q, first, sent, _) = unit_then_newer(true);
        for &(seq, _) in &sent {
            q.fec_on_packet_finalized(seq, true);
        }
        assert!(q.fec_retained.contains_key(&first));
        // Its latest accepted send plus the hold passes with the repairs never sent.
        let expires = q.fec_retained[&first].slot.p4_expires_ns;
        assert_ne!(expires, u64::MAX);
        q.p4_outage = true;
        q.p4_forget_expired(expires);
        assert!(!q.fec_retained.contains_key(&first));
        assert_eq!(q.p4_forgets[P4Forget::Cap as usize], 1);
        assert_eq!(q.startup_info.released_unconfirmed, 1);
    }

    /// With no room in the retention quota a new message waits: the queue reports no unsent
    /// data (application-limited), latches `stalled`, and resumes when a confirmation frees room.
    #[test]
    fn startup_retention_stalls_new_sending_when_the_quota_is_full() {
        let mut q = startup_queue();
        q.retention_quota = std::sync::Arc::new(RetentionQuota {
            byte_limit: 2000,
            slot_limit: 4096,
            used: std::sync::Mutex::new((0, 0)),
        });
        assert!(q.submit_messages((0..3).map(|i| test_message(900, i)).collect()).is_empty());
        let (sent, seq) = emit_while(&mut q, 0, |_| true);
        assert_eq!(sent.len(), 2, "the third message waits for room");
        assert!(q.startup_info.stalled);
        assert!(q.startup_blocked());
        assert!(!q.has_unsent_data(), "a held-back message is not unsent data");
        assert_eq!(q.message_queue.len(), 1);
        q.p4_tag_acked(sent[0].0, sent[0].1);
        q.fec_on_packet_finalized(sent[0].0, false);
        assert!(!q.startup_blocked());
        assert!(q.has_unsent_data());
        let (sent, _) = emit_while(&mut q, seq, |_| true);
        assert_eq!(sent.len(), 1);
        assert_eq!(q.plain_retained.len(), 2);
        assert!(q.startup_info.stalled, "sticky");
        assert_eq!(q.startup_info.unretained, 0);
    }

    /// A message no empty quota could hold is sent unretained instead of waiting forever.
    #[test]
    fn startup_retention_does_not_wait_for_a_message_larger_than_the_quota() {
        let mut q = startup_queue();
        q.retention_quota = std::sync::Arc::new(RetentionQuota {
            byte_limit: 500,
            slot_limit: 4096,
            used: std::sync::Mutex::new((0, 0)),
        });
        assert!(q.submit_messages(vec![test_message(900, 1)]).is_empty());
        let (sent, _) = emit_while(&mut q, 0, |_| true);
        assert_eq!(sent.len(), 1);
        assert!(q.plain_retained.is_empty());
        assert!(!q.startup_info.stalled);
        assert_eq!(q.startup_info.unretained, 1);
    }

    /// Startup retention is the default for a new connection (unless the process opted out with
    /// `STP_STARTUP_RETAIN=0`), and `set_startup_retain(false)` turns it off.
    #[test]
    fn startup_retention_is_on_by_default_and_can_be_turned_off() {
        let opted_out = std::env::var("STP_STARTUP_RETAIN").is_ok_and(|v| v == "0");
        let mut s = SendQueues::new(2, (1_000_000, 64 << 20, 64 << 20));
        s.startup_service(1_000, true);
        assert_eq!(s.queues.iter().all(|q| q.startup_retain), !opted_out);
        s.set_startup_retain(false);
        s.startup_service(2_000, true);
        assert!(s.queues.iter().all(|q| !q.startup_retain));
    }

    /// New retention ends with startup and never re-arms; a stalled sender stops retaining after
    /// the stall time limit, which also wakes the send path.
    #[test]
    fn startup_retention_ends_with_startup_or_the_stall_limit() {
        let mut s = SendQueues::new(2, (1_000_000, 64 << 20, 64 << 20));
        s.set_startup_retain(true);
        s.startup_service(1_000, true);
        assert!(s.queues.iter().all(|q| q.startup_retain));
        s.startup_service(2_000, false);
        assert!(s.queues.iter().all(|q| !q.startup_retain));
        s.startup_service(3_000, true);
        assert!(s.queues.iter().all(|q| !q.startup_retain), "never re-armed");
        assert!(!s.startup_retain_info().timed_out);

        let mut s = SendQueues::new(2, (1_000_000, 64 << 20, 64 << 20));
        s.set_startup_retain(true);
        s.startup_service(1_000, true);
        assert_eq!(s.startup_stall_deadline(), u64::MAX);
        // Queue 1 waits for more room than its quota has free.
        let lease = s.queues[1].retention_quota.acquire(20 << 20).unwrap();
        s.queues[1].startup_stall(StartupBlock {
            bytes: 20 << 20,
            ..Default::default()
        });
        assert!(s.queues[1].startup_blocked());
        s.startup_service(2_000, true);
        assert_eq!(s.startup_stall_deadline(), 2_000 + STARTUP_RETAIN_STALL_LIMIT_NS);
        assert_eq!(s.p4_forget_deadline(), 2_000 + STARTUP_RETAIN_STALL_LIMIT_NS);
        s.startup_service(2_000 + STARTUP_RETAIN_STALL_LIMIT_NS / 2, true);
        assert!(s.queues[0].startup_retain);
        assert_eq!(s.startup_stall_deadline(), 2_000 + STARTUP_RETAIN_STALL_LIMIT_NS);
        s.startup_service(2_000 + STARTUP_RETAIN_STALL_LIMIT_NS, true);
        assert!(s.queues.iter().all(|q| !q.startup_retain));
        let info = s.startup_retain_info();
        assert!(info.timed_out && info.stalled);
        assert_eq!(info.stall_ns, STARTUP_RETAIN_STALL_LIMIT_NS);
        assert_eq!(info.peak_bytes, 20 << 20);
        assert_eq!(s.startup_stall_deadline(), u64::MAX);
        drop(lease);
    }

    // ---- Idle incomplete units are retired for room, not by a fixed idle clock ----
    const SEC: u64 = 1_000_000_000;
    fn feed_unit(
        slot: &mut FecRecvSlot,
        package: u64,
        message: &[u8],
        blocks: std::ops::Range<u32>,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    ) -> Option<Vec<u8>> {
        let (tx, _rx) = std::sync::mpsc::channel();
        let workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let key = ConnectionKey {
            ip: std::net::Ipv6Addr::LOCALHOST,
            port: 1,
            key_15_bits: 0,
        };
        let mut done = None;
        for b in blocks {
            let at = b as usize * 1000;
            let r = fec_receive_block_waking(
                slot,
                key,
                package,
                message.len(),
                1000,
                false,
                b,
                &message[at..(at + 1000).min(message.len())],
                &tx,
                &workers,
                budget,
                None,
            );
            if let Some((m, _reservation)) = r {
                done = Some(m);
            }
        }
        done
    }
    /// A PQ root joins each 32 MiB unit in bounded copy steps, out-of-order units
    /// included, and delivers the exact message.
    #[test]
    fn pq_segments_join_in_bounded_steps() {
        let process = crate::receive_memory::ReceiveMemoryBudget::new(1 << 30);
        let budget =
            crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&process, 1 << 29);
        let cap = crate::fec_pq::UNIT_CAP;
        let total = 2 * cap + 5_000_017;
        let message: Vec<u8> = (0..total as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let mut root = ReassemblySlot::new();
        let s = 8192;
        let mut steps = 0;
        let mut out = None;
        for off in [cap, 0, 2 * cap] {
            let len = (total - off).min(cap);
            let segment = FecSegment { root: 9, total: total as u32, offset: off as u32 };
            let layout = crate::fec::MessageLayout::new_pq(len, s).unwrap();
            assert!(root.admit_segment(segment, layout, 0, s, 1, &budget));
            let r = budget.reserve(len).unwrap();
            let done = root.finish_segment(segment, message[off..off + len].to_vec(), r);
            assert!(done.is_none(), "a 32 MiB unit is not joined in one call");
            while root.segment_flush_pending() {
                steps += 1;
                if let Some((m, _r)) = root.flush_contiguous_segment() {
                    out = Some(m);
                }
            }
        }
        let out = out.expect("delivered");
        assert!(out == message);
        // Unit 0 is moved in; units 1 and 2 are copied, PQ_FLUSH_STEP_BYTES per call, the
        // first step of each inside `finish_segment`: 15 + 2 service steps.
        assert_eq!(PQ_FLUSH_STEP_BYTES, 2 << 20);
        assert_eq!(steps, 17);
    }
    /// A PQ worker unit: all K source blocks complete it with no solve; a loss pocket
    /// leaves the solve to the pump's decode service, in bounded steps, bit-exact.
    #[test]
    fn pq_worker_unit_solves_on_the_decode_service() {
        use crate::wirehair3 as w3;
        let process = crate::receive_memory::ReceiveMemoryBudget::new(1 << 30);
        let budget =
            crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&process, 1 << 28);
        let (s, k) = (576usize, 2000u32);
        let len = k as usize * s - 100;
        let message: Vec<u8> = (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        let desc = w3::Descriptor::new_pq(len as u64, s as u32).unwrap();
        let enc = w3::Encoder::new(desc, &message).unwrap();
        let key = ConnectionKey { ip: std::net::Ipv6Addr::LOCALHOST, port: 1, key_15_bits: 0 };
        let workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut pkt = vec![0u8; s];
        // The last case sends far more repairs than DECODER_EXTRA_ROWS before the
        // service runs (a sender keeps repairing while the solve is deferred).
        for (pocket, surplus) in [(0..0u32, 0u32), (700..760, 4), (100..200, 300)] {
            let (tx, rx) = std::sync::mpsc::channel();
            let mut slot = FecRecvSlot::default();
            let lost = pocket.len() as u32;
            let mut inline = None;
            for id in (k..k + lost + surplus).chain((0..k).filter(|i| !pocket.contains(i))) {
                let n = enc.emit_packet_into(id, &mut pkt).unwrap();
                if let Some((m, _r)) = fec_receive_block_waking(
                    &mut slot, key, 7, len, s, true, id, &pkt[..n], &tx, &workers, &budget, None,
                ) {
                    inline = Some(m);
                }
            }
            assert!(inline.is_none(), "a {k}-block unit is a worker unit");
            assert!(matches!(slot.state, FecRecvState::Worker { .. }));
            let mut steps = 0;
            while slot.decode_service(key, &tx, &budget, &mut crate::wirehair::EncodeBudget::steps(1)) {
                steps += 1;
                assert!(steps < 100_000);
            }
            assert!(!slot.decode_pending());
            assert_eq!(steps > 10, lost > 0, "only the pocket needs service steps ({steps})");
            let done = rx.try_recv().expect("unit completed");
            assert_eq!(done.package_id, 7);
            assert!(done.message == message, "bit-exact output");
        }
    }
    #[test]
    fn idle_units_are_kept_by_the_sweep_until_the_backstop() {
        let process = crate::receive_memory::ReceiveMemoryBudget::new(1 << 30);
        let budget =
            crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&process, 1 << 24);
        let message: Vec<u8> = (0..8000u32).map(|i| i as u8).collect();
        // A sender vanished mid-message: 6 units, each missing blocks.
        let mut fec: Vec<FecRecvSlot> = (0..6).map(|_| FecRecvSlot::default()).collect();
        for (i, slot) in fec.iter_mut().enumerate() {
            assert!(feed_unit(slot, i as u64 + 1, &message, 0..3, &budget).is_none());
            assert!(slot.in_use());
            slot.last_block_ns = 10 * SEC;
        }
        let held = budget.used();
        assert!(held > 0 && process.used() == held);
        // The periodic sweep uses the backstop: a long stall does not retire them.
        assert_eq!(
            retire_inactive_fec_workers(&mut fec, 10 * SEC + 60 * SEC, OUTAGE_TIMEOUT_NS, false),
            0
        );
        assert_eq!(budget.used(), held);
        // Past the backstop every idle unit goes and its memory returns.
        assert_eq!(
            retire_inactive_fec_workers(
                &mut fec,
                11 * SEC + OUTAGE_TIMEOUT_NS,
                OUTAGE_TIMEOUT_NS,
                false
            ),
            6
        );
        assert_eq!((budget.used(), process.used()), (0, 0));
        // Connection expiry drops the slots: memory returns as well.
        let mut fec: Vec<FecRecvSlot> = (0..6).map(|_| FecRecvSlot::default()).collect();
        for (i, slot) in fec.iter_mut().enumerate() {
            feed_unit(slot, i as u64 + 1, &message, 0..3, &budget);
        }
        assert!(budget.used() > 0);
        drop(fec);
        assert_eq!((budget.used(), process.used()), (0, 0));
    }
    #[test]
    fn full_receive_budget_retires_the_oldest_idle_unit_for_a_new_message() {
        let process = crate::receive_memory::ReceiveMemoryBudget::new(1 << 30);
        let message: Vec<u8> = (0..8000u32).map(|i| (i * 7) as u8).collect();
        let probe =
            crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&process, 1 << 24);
        let mut s = FecRecvSlot::default();
        feed_unit(&mut s, 1, &message, 0..1, &probe);
        let charge = probe.used();
        drop(s);
        // Room for exactly three units, all idle and incomplete.
        let budget =
            crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&process, 3 * charge);
        let mut fec: Vec<FecRecvSlot> = (0..4).map(|_| FecRecvSlot::default()).collect();
        let mut plain: Vec<ReassemblySlot> = (0..4).map(|_| ReassemblySlot::new()).collect();
        for i in 0..3 {
            assert!(feed_unit(&mut fec[i], i as u64 + 1, &message, 0..3, &budget).is_none());
            fec[i].last_block_ns = (10 + i as u64) * SEC;
        }
        // A new message is refused by the full budget...
        assert!(feed_unit(&mut fec[3], 4, &message, 0..1, &budget).is_none());
        assert!(fec[3].admission_refused && !fec[3].in_use());
        let now = 12 * SEC + 500_000_000;
        // ...units idle for less than the grace are never taken...
        assert!(retire_idle_for_room(&mut plain, &mut fec, now, 3 * SEC) == false);
        // ...and with the grace passed, the oldest idle unit (1) is retired for it.
        assert!(retire_idle_for_room(&mut plain, &mut fec, now, 2 * SEC));
        assert!(matches!(fec[0].state, FecRecvState::Done));
        assert!(fec[1].in_use() && fec[2].in_use());
        assert_eq!(budget.used(), 2 * charge);
        // The new message's blocks now fit (the refused first block arrives again, as a
        // retransmission or repair would) and it completes.
        let got = feed_unit(&mut fec[3], 4, &message, 0..8, &budget);
        assert!(
            got.as_deref() == Some(&message[..]),
            "new message did not complete"
        );
    }
    #[test]
    fn room_is_made_from_the_least_recently_active_unit_or_root() {
        let now = 1000 * SEC;
        let budget = crate::receive_memory::ReceiveMemoryBudget::new(1 << 20);
        let message: Vec<u8> = vec![3; 8000];
        let mut fec: Vec<FecRecvSlot> = (0..3).map(|_| FecRecvSlot::default()).collect();
        for (i, last) in [500, 600, 1].iter().enumerate() {
            feed_unit(&mut fec[i], i as u64 + 1, &message, 0..2, &budget);
            fec[i].last_block_ns = now - last * SEC;
        }
        let mut plain: Vec<ReassemblySlot> = (0..3).map(|_| ReassemblySlot::new()).collect();
        plain[2].reservation = budget.reserve(100);
        plain[2].last_segment_ns = now - 550 * SEC;
        // Oldest idle first: unit 1 (600 s), then root 2 (550 s), then unit 0 (500 s).
        assert!(retire_idle_for_room(&mut plain, &mut fec, now, 2 * SEC));
        assert!(matches!(fec[1].state, FecRecvState::Done) && fec[0].in_use());
        assert!(retire_idle_for_room(&mut plain, &mut fec, now, 2 * SEC));
        assert!(plain[2].reservation.is_none() && fec[0].in_use());
        assert!(retire_idle_for_room(&mut plain, &mut fec, now, 2 * SEC));
        assert!(matches!(fec[0].state, FecRecvState::Done));
        // The unit active 1 s ago is never taken.
        assert!(!retire_idle_for_room(&mut plain, &mut fec, now, 2 * SEC));
        assert!(fec[2].in_use());
    }
    #[test]
    fn large_encoder_is_built_during_the_source_phase_with_identical_symbols() {
        let message = test_message(600_000, 0);
        let (six, _) = drain_with(Encode::SixX, &[&message], |_| 1200);
        let k = message.len().div_ceil(six.symbols[0].2 as usize) as u32;
        assert!(k as usize > FEC_INLINE_MAX_BLOCKS, "k = {k}");
        assert!(six.symbols.iter().any(|s| s.3 >= k), "no repair symbols planned");
        // 6.x: no encoder until the first repair.
        assert!(six.ready.iter().all(|&r| !r));
        // 7.0.0-B (whole encode at enqueue), one-step slices, a few steps and 400 us slices
        // all put the same symbols, ids and order on the wire.
        for mode in [Encode::Steps(u64::MAX), Encode::Steps(1), Encode::Steps(4), Encode::Slice(400_000)] {
            let (c, _) = drain_with(mode, &[&message], |_| 1200);
            assert_eq!(c.symbols.len(), six.symbols.len(), "{mode:?}");
            assert!(c.symbols == six.symbols, "{mode:?}: symbol streams differ");
            match mode {
                Encode::Steps(u64::MAX) => assert!(c.ready.iter().all(|&r| r)),
                _ => {
                    // Built in slices: before the source phase ends, so the first repair never
                    // waits. Step budgets are deterministic and cannot finish at the first source
                    // symbol; a 400 us time slice may (a k = 509 encode fits in one slice on a
                    // fast machine), so only the step modes check that the build was spread out.
                    if matches!(mode, Encode::Steps(_)) {
                        assert!(!c.ready[0], "{mode:?}: built in one go");
                    }
                    assert!(*c.ready.last().unwrap(), "{mode:?}: not ready by the last source symbol");
                    assert_eq!(c.stalls, 0, "{mode:?}");
                }
            }
            eprintln!("{mode:?}: ready from source symbol {} of {k}, longest service call {:?}",
                c.ready.iter().position(|&r| r).unwrap(), c.max_service);
        }
    }
    #[test]
    fn small_encoder_is_built_whole_at_enqueue() {
        // k <= FEC_INLINE_MAX_BLOCKS: built at enqueue even when the tick's slice is spent.
        let message = test_message(200_000, 5);
        let (six, _) = drain_with(Encode::SixX, &[&message], |_| 1200);
        let (c, _) = drain_with(Encode::Steps(0), &[&message], |_| 1200);
        let k = message.len().div_ceil(c.symbols[0].2 as usize);
        assert!(k <= FEC_INLINE_MAX_BLOCKS, "k = {k}");
        assert!(c.ready.iter().all(|&r| r) && c.stalls == 0);
        assert!(c.symbols == six.symbols, "symbol streams differ");
    }
    #[test]
    fn unit_waits_for_a_late_encoder_and_sends_the_same_symbols() {
        // Starved: one step per tick cannot finish a 2 MiB encode within its source phase, so
        // the unit waits before its first repair and then sends exactly the 6.x stream.
        let message = test_message(2 << 20, 1);
        let (six, _) = drain_with(Encode::SixX, &[&message], |_| 4000);
        let (c, _) = drain_with(Encode::Steps(1), &[&message], |_| 4000);
        assert!(c.stalls > 0, "expected the encoder to be late");
        assert!(c.symbols == six.symbols, "symbol streams differ");
    }
    #[test]
    fn restart_mid_encode_drops_the_job_and_matches_6x() {
        // Payload shrinks after 20 packets: the half-built unit restarts at the new width,
        // dropping its encoder job; the restarted stream equals the 6.x one.
        let message = test_message(900_000, 2);
        let payload = |seq: u64| if seq < 20 { 1200 } else { 1000 };
        let (six, _) = drain_with(Encode::SixX, &[&message], payload);
        for mode in [Encode::Steps(1), Encode::Steps(3), Encode::Slice(400_000)] {
            let (c, q) = drain_with(mode, &[&message], payload);
            let widths: std::collections::BTreeSet<u32> = c.symbols.iter().map(|s| s.2).collect();
            assert!(widths.len() >= 2, "{mode:?}: no restart, widths {widths:?}");
            assert!(c.symbols == six.symbols, "{mode:?}: symbol streams differ");
            drop(q);
        }
        // Cancelled mid-encode by dropping the sender: nothing outlives it.
        let shared = std::sync::Arc::new(());
        {
            DEFER_LARGE_ENCODER.with(|d| d.set(false));
            let mut q = UnreliableSendBuffer::new(1_000_000, 64 << 20, 64 << 20);
            q.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
            assert!(q.submit_messages(vec![message.clone()]).is_empty());
            for seq in 0..5 {
                q.fec_encode_service(crate::wirehair::EncodeBudget::steps(1));
                q.fec_prepare_packet(seq);
                assert!(q.next_fragment(1200, 1200).is_some());
            }
            let f = q.fec_send_slot.as_ref().unwrap();
            assert!(f.encoder.is_building());
            let _keep = shared.clone();
            drop(q);
        }
        assert_eq!(std::sync::Arc::strong_count(&shared), 1);
    }
    #[test]
    fn segment_boundaries_do_not_wait_for_the_next_encoder() {
        // 7 MiB: several 2 MiB segments. Pumped normally (400 us slices), every segment after
        // the first finds its encoder built ahead, nothing ever stalls, and the stream equals
        // the 6.x one.
        let message = test_message(7 << 20, 3);
        let (six, _) = drain_with(Encode::SixX, &[&message], |_| 1200);
        for mode in [Encode::Slice(400_000), Encode::Steps(16)] {
            let (c, q) = drain_with(mode, &[&message], |_| 1200);
            assert!(c.units >= 4, "{mode:?}: {} segments", c.units);
            assert_eq!(c.stalls, 0, "{mode:?}");
            assert_eq!(q.fec_prefetch_misses, 0, "{mode:?}");
            assert_eq!(q.fec_prefetch_hits as usize, c.units - 1, "{mode:?}");
            assert_eq!(c.units_ready_at_start, c.units - 1, "{mode:?}: a segment waited");
            assert!(c.symbols == six.symbols, "{mode:?}: symbol streams differ");
            eprintln!("{mode:?}: {} segments, longest service call {:?}", c.units, c.max_service);
        }
    }
    #[test]
    fn mispredicted_segment_is_rebuilt_not_reused() {
        // The payload changes between segments, so the prefetched next segment (cut for the
        // old width) does not match and is rebuilt; symbols still equal 6.x.
        let message = test_message(5 << 20, 4);
        let (six, _) = drain_with(Encode::SixX, &[&message], |seq| if seq < 2500 { 1200 } else { 1100 });
        let (c, q) = drain_with(Encode::Steps(16), &[&message], |seq| if seq < 2500 { 1200 } else { 1100 });
        assert!(c.symbols == six.symbols, "symbol streams differ");
        eprintln!("prefetch hits {} misses {}", q.fec_prefetch_hits, q.fec_prefetch_misses);
    }
    /// The minimum TU is one constant; every role and FEC bound follows from it.
    #[test]
    fn min_tu_derived_values() {
        let min = crate::mtu_recovery::MIN_TU as usize;
        let tail = crate::target_validation::MAX_TAIL_PLAN_K;
        let derived = (
            MIN_CONNECTED_PAYLOAD,
            FEC_MIN_BLOCK_BYTES,
            ADAPTIVE_MIN_UNIT_LEN,
            ADAPTIVE_EXPOSURE_MIN_CAP,
            ADAPTIVE_PREFIX_CAP,
            FEC_MAX_SOURCE_BLOCKS,
            tail,
        );
        eprintln!("MIN_TU {min}: (payload, block, unit, exposure, prefix, source blocks, tail k) = {derived:?}");
        for max in [64 << 10, 1 << 20, 8 << 20, MAX_JUMBOGRAM_LEN] {
            eprintln!(
                "  max_message {max}: worker dimension {} connection memory limit {:?}",
                receive_worker_capacity_dimension(max, 1),
                receive_connection_memory_limit(max, 1)
            );
        }
        assert_eq!(MIN_CONNECTED_PAYLOAD, min - CONNECTED_HEADER_SIZE - 16);
        assert_eq!(FEC_MIN_BLOCK_BYTES, MIN_CONNECTED_PAYLOAD - STP_SEGMENT_FEC_HEADER_SIZE);
        assert!(MIN_CONNECTED_PAYLOAD > crate::ack::ACK_PAYLOAD_LEN);
        match min {
            175 => assert_eq!(derived, (153, 116, 117, 234, 29696, 18079, 18_354_560)),
            512 => assert_eq!(derived, (490, 453, 454, 908, 115968, 4630, 4_730_140)),
            _ => {}
        }
        // The segment width at the minimum payload is the minimum block, and every unit of
        // the shortest length still yields k >= 2 at that width.
        let w = segment_width(ADAPTIVE_MIN_UNIT_LEN, MIN_CONNECTED_PAYLOAD - STP_SEGMENT_FEC_HEADER_SIZE);
        assert_eq!(w, FEC_MIN_BLOCK_BYTES);
        assert_eq!(ADAPTIVE_MIN_UNIT_LEN.div_ceil(w), 2);
        assert!(wire_fec_layout(ADAPTIVE_MIN_UNIT_LEN, w).is_some());
        assert!(wire_fec_layout(FEC_SEGMENT_BYTES, FEC_MIN_BLOCK_BYTES).is_some());
        assert!(wire_fec_layout(ADAPTIVE_MIN_UNIT_LEN, FEC_MIN_BLOCK_BYTES - 1).is_none());
        let segment = |offset: u32, total: u32| FecSegment { root: 1, offset, total };
        assert!(segment(0, 1000).valid(ADAPTIVE_MIN_UNIT_LEN));
        assert!(!segment(0, 1000).valid(ADAPTIVE_MIN_UNIT_LEN - 1));
    }
    /// Packet class is told by size: an ACK at exactly ACK_PAYLOAD_LEN, any other connected
    /// plaintext from MIN_CONNECTED_PAYLOAD up.
    #[test]
    fn receiver_accepts_the_minimum_plaintext_and_acks() {
        let ack = crate::ack::ACK_PAYLOAD_LEN;
        assert_eq!(ack, 152);
        assert!(connected_payload_admitted(ack));
        assert!(connected_payload_admitted(MIN_CONNECTED_PAYLOAD));
        assert!(connected_payload_admitted(MIN_CONNECTED_PAYLOAD + 1));
        assert!(!connected_payload_admitted(ack - 1));
        if MIN_CONNECTED_PAYLOAD - 1 != ack {
            assert!(!connected_payload_admitted(MIN_CONNECTED_PAYLOAD - 1));
        }
        if MIN_CONNECTED_PAYLOAD > ack + 1 {
            assert!(!connected_payload_admitted(ack + 1));
        }
    }
    /// A message sent at the minimum TU: multi-symbol, with proactive repairs, decodes after
    /// losing as many source symbols as there were repairs.
    #[test]
    fn message_at_the_minimum_tu_decodes_with_repairs() {
        let payload = MIN_CONNECTED_PAYLOAD;
        for len in [3300usize, 64 << 10] {
            let message = test_message(len, len as u32);
            let (d, _) = drain_with(Encode::Steps(u64::MAX), &[&message], |_| payload);
            let (_, mlen, block, _, _) = d.symbols[0];
            assert_eq!(mlen as usize, len);
            let block = block as usize;
            assert!(block >= FEC_MIN_BLOCK_BYTES);
            let layout = wire_fec_layout(len, block).expect("receiver accepts the geometry");
            let k = len.div_ceil(block) as u32;
            assert!(k >= 2);
            let repairs = d.symbols.iter().filter(|s| s.3 >= k).count() as u32;
            assert!(repairs > 0, "len {len}: no proactive repair at k {k}");
            let mut dec = crate::fec::MessageDecoder::with_layout(layout).unwrap();
            let mut done = false;
            for s in d.symbols.iter().filter(|s| s.3 >= repairs) {
                if dec.add(s.3, &s.4).unwrap() == crate::fec::DecodeStatus::Done {
                    done = true;
                    break;
                }
            }
            assert!(done, "len {len}: k {k} repairs {repairs} did not decode");
            assert_eq!(dec.recover().unwrap(), message);
            eprintln!("MIN_TU payload {payload}: len {len} block {block} k {k} repairs {repairs}");
        }
    }
    /// A new connection starts at the minimum TU: below STARTUP_TU it tries STARTUP_TU at
    /// once; at STARTUP_TU it skips that trial and tries the prompt step at once.
    #[test]
    fn startup_from_the_minimum_tu() {
        use crate::mtu_recovery::{Recovery, MIN_TU, STARTUP_TU};
        let now = 5_000_000_000;
        let mut r = Recovery::new_connection(0, ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64);
        r.refresh_startup(MIN_TU, 0, 0, now);
        let (size, due) = r.upward_plan(MIN_TU, 0, 0, now).expect("a startup trial");
        assert!(due <= now);
        assert!(r.geometry_guard_active());
        if MIN_TU < STARTUP_TU {
            assert_eq!(size, STARTUP_TU);
            assert!(r.assessment_unresolved());
            r.upward_issued(size);
            r.upward_finished(size, true);
            r.refresh_startup(STARTUP_TU, now, 0, now);
            let (size, due) = r.upward_plan(STARTUP_TU, now, 0, now).expect("prompt step");
            assert_eq!((size, due <= now), (1452, true));
        } else {
            assert_eq!(size, 1452);
            assert!(!r.assessment_unresolved());
        }
        assert!(r.geometry_guard_active());
        r.upward_issued(1452);
        r.upward_finished(1452, true);
        assert!(!r.geometry_guard_active());
        assert!(!r.assessment_unresolved());
    }
    /// pqIK3 starts at its 448-byte handshake datagram size, Noise IK at MIN_TU. From 448 the
    /// STARTUP_TU trial still goes out at once; a failed trial keeps 448, the small probe stays
    /// MIN_TU, and recovery drops to MIN_TU.
    #[test]
    fn pq_starts_at_handshake_tu_ik_at_minimum() {
        use crate::mtu_recovery::{MIN_TU, STARTUP_TU};
        let now = 5_000_000_000;
        let connected = |magic1| match new_connected_with_startup(None, None, None, magic1, 0, now) {
            ConnectionState::Connected(s) => s,
            _ => unreachable!(),
        };
        let ik = connected(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b);
        assert_eq!(ik.current_tu, MIN_TU);
        assert_eq!(ik.recovery.upward_plan(MIN_TU, 0, 0, now).map(|p| p.0), Some(STARTUP_TU));
        let mut pq = connected(CONNECT_MAGIC1_PQ3);
        assert_eq!(pq.current_tu, PQ_HANDSHAKE_TU);
        assert_eq!(PQ_HANDSHAKE_TU, 448);
        assert!(pq.prepare_upward_probe(now), "startup trial due at once");
        assert_eq!(pq.tu_probe_size, STARTUP_TU);
        assert!(pq.recovery.assessment_unresolved());
        pq.finish_upward_probe(false, now, now + 50_000_000);
        assert!(pq.recovery.assessment_unresolved(), "one lost trial is resent");
        assert!(pq.prepare_upward_probe(now + 50_000_000), "the resend is due at once");
        assert_eq!(pq.tu_probe_size, STARTUP_TU);
        pq.finish_upward_probe(false, now + 50_000_000, now + 100_000_000);
        assert_eq!(pq.current_tu, PQ_HANDSHAKE_TU, "a failed probe keeps the handshake TU");
        assert!(!pq.recovery.assessment_unresolved());
        let first = pq.recovery.probe_size(pq.current_tu);
        pq.recovery.scheduled_probe_sent(now, first, false);
        let second = pq.recovery.probe_size(pq.current_tu);
        let mut probes = [first, second];
        probes.sort();
        assert_eq!(probes, [MIN_TU, PQ_HANDSHAKE_TU]);
        pq.downshift_for_recovery(false, now + 100_000_000);
        assert_eq!(pq.current_tu, MIN_TU, "recovery drops to MIN_TU");
    }
    /// Noise IK connection with its startup trial issued (sent at `now`), for the retry tests.
    fn ik_trial_issued(now: u64) -> ConnectionStateConnected {
        use crate::mtu_recovery::STARTUP_TU;
        let ConnectionState::Connected(mut s) = new_connected_with_startup(
            None,
            None,
            None,
            CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
            0,
            now,
        ) else {
            unreachable!()
        };
        assert!(s.prepare_upward_probe(now));
        assert_eq!(s.tu_probe_size, STARTUP_TU);
        s.last_sent_tu_probe_time_ns = now;
        s
    }
    /// A lost first STARTUP_TU trial is resent at once (inside the 500 ms send-attempt floor),
    /// records no failed-size bound or upward failure, and a promoted resend continues exactly
    /// like a promoted first trial: prompt 1452 with the geometry guard kept.
    #[test]
    fn lost_startup_trial_is_resent_and_succeeds() {
        use crate::mtu_recovery::{Startup, MIN_TU, STARTUP_TU};
        let now = 5_000_000_000;
        let ms = 1_000_000;
        let mut s = ik_trial_issued(now);
        s.finish_upward_probe(false, now, now + 60 * ms);
        assert_eq!(s.current_tu, MIN_TU);
        assert_eq!(s.tu_probe_failed_count, 0, "the first loss is no upward failure");
        assert_eq!(s.recovery.startup_state(), Startup::Retry);
        assert!(s.recovery.assessment_unresolved());
        assert!(s.recovery.geometry_guard_active());
        assert_eq!(s.upward_probe_due(now + 60 * ms), Some(now), "no send-attempt floor");
        assert!(s.prepare_upward_probe(now + 60 * ms));
        assert_eq!(s.tu_probe_size, STARTUP_TU, "the resend is the same size, no bisection");
        assert_eq!(s.recovery.startup_state(), Startup::RetryIssued);
        s.last_sent_tu_probe_time_ns = now + 60 * ms;
        s.finish_upward_probe(true, now + 60 * ms, now + 100 * ms);
        assert_eq!(s.current_tu, STARTUP_TU);
        assert_eq!(s.recovery.startup_state(), Startup::Prompt);
        assert!(!s.recovery.assessment_unresolved());
        assert!(s.recovery.geometry_guard_active());
        assert!(s.prepare_upward_probe(now + 100 * ms), "prompt second trial at once");
        assert_eq!(s.tu_probe_size, 1452);
        assert!(s.recovery.geometry_guard_active());
        s.finish_upward_probe(true, now + 100 * ms, now + 140 * ms);
        assert_eq!(s.current_tu, 1452);
        assert!(!s.recovery.geometry_guard_active());
    }
    /// Both the trial and its one resend lost: the assessment and the geometry guard end, and
    /// only now is the failed-size bound recorded (bisection below 1204 after the floor).
    #[test]
    fn lost_startup_trial_and_resend_end_startup() {
        use crate::mtu_recovery::{Startup, MIN_TU, STARTUP_TU};
        let now = 5_000_000_000;
        let ms = 1_000_000;
        let mut s = ik_trial_issued(now);
        s.finish_upward_probe(false, now, now + 60 * ms);
        assert!(s.prepare_upward_probe(now + 60 * ms));
        s.last_sent_tu_probe_time_ns = now + 60 * ms;
        s.finish_upward_probe(false, now + 60 * ms, now + 120 * ms);
        assert_eq!(s.current_tu, MIN_TU);
        assert_eq!(s.recovery.startup_state(), Startup::Done);
        assert!(!s.recovery.assessment_unresolved());
        assert!(!s.recovery.geometry_guard_active());
        assert_eq!(s.tu_probe_failed_count, 1);
        let plan = s.recovery.upward_plan(MIN_TU, now + 60 * ms, 1, now + 120 * ms);
        assert_eq!(plan, Some(((MIN_TU + STARTUP_TU) / 2, now + 560 * ms)));
        assert!(!s.prepare_upward_probe(now + 120 * ms), "no third prompt attempt");
    }
    /// The 1452 prompt trial after a promoted resend gets no resend of its own.
    #[test]
    fn lost_prompt_trial_is_not_resent() {
        use crate::mtu_recovery::{Startup, STARTUP_TU};
        let now = 5_000_000_000;
        let ms = 1_000_000;
        let mut s = ik_trial_issued(now);
        s.finish_upward_probe(false, now, now + 60 * ms);
        assert!(s.prepare_upward_probe(now + 60 * ms));
        s.last_sent_tu_probe_time_ns = now + 60 * ms;
        s.finish_upward_probe(true, now + 60 * ms, now + 100 * ms);
        assert!(s.prepare_upward_probe(now + 100 * ms));
        assert_eq!(s.tu_probe_size, 1452);
        s.last_sent_tu_probe_time_ns = now + 100 * ms;
        s.finish_upward_probe(false, now + 100 * ms, now + 160 * ms);
        assert_eq!(s.current_tu, STARTUP_TU);
        assert_eq!(s.recovery.startup_state(), Startup::Done);
        assert!(!s.recovery.geometry_guard_active());
        assert_eq!(s.tu_probe_failed_count, 1);
        assert!(!s.prepare_upward_probe(now + 160 * ms), "ordinary floor applies");
        assert!(s.upward_probe_due(now + 160 * ms).unwrap() >= now + 600 * ms);
    }
    /// Outage entry while the resend is pending cancels it like the first trial.
    #[test]
    fn startup_cancel_drops_pending_resend() {
        use crate::mtu_recovery::{Startup, MIN_TU};
        let now = 5_000_000_000;
        let mut s = ik_trial_issued(now);
        s.finish_upward_probe(false, now, now + 60_000_000);
        assert_eq!(s.recovery.startup_state(), Startup::Retry);
        s.recovery.startup_cancel();
        assert!(!s.recovery.assessment_unresolved());
        assert!(!s.recovery.geometry_guard_active());
        let plan = s.recovery.upward_plan(MIN_TU, now, 0, now + 60_000_000);
        assert_eq!(plan.map(|p| p.0), Some(1452), "ordinary coarse search, no bound recorded");
    }
    /// Outage probes alternate MIN_TU and the current TU and are generic recovery records.
    /// A stalled peer loses the large ones and receipts the small ones late; after the
    /// resuming ACK that must not read as a path-MTU blackhole (spec 3.16.2/3.16.3).
    #[test]
    fn outage_probes_are_no_blackhole_evidence_after_resumption() {
        use crate::mtu_recovery::{Recovery, MIN_TU};
        let current = 9216;
        let run = |hook: bool, gap_ms: u64, outage_ms: u64| {
            let mut r = Recovery::new_connection(0, ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64);
            let start = 10_000_000_000u64;
            let mut seq = 1000u64;
            let mut small = Vec::new();
            let mut t = start;
            while t < start + outage_ms * 1_000_000 {
                let bytes = if seq % 2 == 0 { current } else { MIN_TU };
                r.sent(seq, bytes, t, false, true);
                if bytes == MIN_TU {
                    small.push(seq);
                }
                seq += 1;
                t += gap_ms * 1_000_000;
            }
            let now = start + outage_ms * 1_000_000;
            if hook {
                r.outage_resumed(now);
            }
            let mut ready = false;
            for (i, &s) in small.iter().enumerate() {
                ready |= r.acknowledged(s, now + i as u64 * 1000, current);
            }
            ready || r.ready(now + 1_000_000, current)
        };
        let mut unfixed = 0;
        for gap in [100, 250, 500, 1000] {
            for outage in [3_000, 5_000, 10_000, 30_000] {
                unfixed += run(false, gap, outage) as u32;
                assert!(!run(true, gap, outage), "gap {gap} ms outage {outage} ms downshifts");
            }
        }
        eprintln!("without the resumption hook {unfixed} of 16 outages prove a blackhole");
        assert!(unfixed > 0, "the scenario no longer exercises the classifier");
    }
    /// A hostile peer must not grow one plain message's range list without bound: tiny
    /// disjoint fragments past MAX_PLAIN_RANGES are refused, while fragments touching an
    /// existing range (and so not adding one) still land and the message still completes.
    #[test]
    fn plain_reassembly_range_count_is_bounded() {
        let budget = crate::receive_memory::ReceiveMemoryBudget::new(64 << 20);
        let mut slot = ReassemblySlot::new();
        let total = FEC_SEGMENT_BYTES;
        let mut refused = 0usize;
        let t0 = std::time::Instant::now();
        for off in (0..total).step_by(2).rev() {
            if !slot.admit(off, 1, &budget) {
                refused += 1;
                continue;
            }
            assert!(slot.insert(off, &[off as u8], false).0);
        }
        let elapsed = t0.elapsed();
        eprintln!("{} ranges, {refused} refused, {elapsed:?}", slot.received.len());
        assert_eq!(slot.received.len(), MAX_PLAIN_RANGES);
        assert_eq!(refused, (total / 2).saturating_sub(MAX_PLAIN_RANGES));
        // Fill every gap with fragments that touch existing ranges: all are admitted.
        for off in (0..total).rev() {
            assert!(slot.admit(off, 1, &budget), "touching fragment at {off} refused");
            assert!(slot.insert(off, &[off as u8], false).0);
        }
        assert_eq!(slot.received, vec![(0, total as u32)]);
    }
    /// The small reachability/outage probe is MIN_TU bytes, alternating with the current TU.
    #[test]
    fn small_probes_are_the_minimum_tu() {
        use crate::mtu_recovery::{Recovery, MIN_TU};
        let mut r = Recovery::new_connection(0, ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64);
        let first = r.probe_size(1452);
        let second = if first == MIN_TU { 1452 } else { MIN_TU };
        r.scheduled_probe_sent(1_000_000_000, first, false);
        assert_eq!(r.probe_size(1452), second);
        r.scheduled_probe_sent(2_000_000_000, second, false);
        assert_eq!(r.probe_size(1452), first);
        assert!([first, second].contains(&MIN_TU));
    }
    #[test]
    fn magic2_pq_offer_has_64_slots_ik_keeps_32() {
        let ids: Vec<u64> = (1..=65).map(|i| 0x1000 + i).collect();
        // pqIK3: 513 bytes, count 64 accepted, the last slot is the 64th ID.
        let pq = build_pq_magic2_client_block_with_protocols(&ids[..64]);
        assert_eq!(pq.len(), 513);
        assert_eq!(pq[0], 64);
        assert_eq!(load_u64(&pq[505..513]), ids[63]);
        assert_eq!(negotiate_pq_magic2_with_protocols(&pq, &[ids[63]]), Some(ids[63]));
        // Client order wins over server order.
        assert_eq!(negotiate_pq_magic2_with_protocols(&pq, &[ids[40], ids[2]]), Some(ids[2]));
        assert!(validate_application_protocols(&ids[..64]));
        assert!(!validate_application_protocols(&ids[..65]));
        // Count 65 rejected (and 0).
        let mut bad = pq;
        bad[0] = 65;
        assert_eq!(negotiate_pq_magic2_with_protocols(&bad, &ids[..1]), None);
        bad[0] = 0;
        assert_eq!(negotiate_pq_magic2_with_protocols(&bad, &ids[..1]), None);
        // Nonzero unused slot rejected.
        let mut short = build_pq_magic2_client_block_with_protocols(&ids[..33]);
        assert_eq!(negotiate_pq_magic2_with_protocols(&short, &ids[..1]), Some(ids[0]));
        short[1 + 63 * 8] = 1;
        assert_eq!(negotiate_pq_magic2_with_protocols(&short, &ids[..1]), None);
        // Wrong length: a 257-byte (IK / pre-change) offer is not a pqIK3 offer.
        let ik = build_magic2_client_block_with_protocols(&ids[..32]);
        assert_eq!(ik.len(), 257);
        assert_eq!(negotiate_pq_magic2_with_protocols(&ik, &ids[..1]), None);
        assert_eq!(negotiate_magic2_with_protocols(&pq, &ids[..1]), None);
        // IK: count 32 accepted, 33 rejected; nonzero unused slot rejected.
        assert_eq!(negotiate_magic2_with_protocols(&ik, &[ids[31]]), Some(ids[31]));
        let mut ik33 = ik;
        ik33[0] = 33;
        assert_eq!(negotiate_magic2_with_protocols(&ik33, &ids[..1]), None);
        let mut ik_tail = build_magic2_client_block_with_protocols(&ids[..1]);
        ik_tail[256] = 1;
        assert_eq!(negotiate_magic2_with_protocols(&ik_tail, &ids[..1]), None);
        // The IK builder never truncates a 33-ID list.
        assert!(std::panic::catch_unwind(|| build_magic2_client_block_with_protocols(&ids[..33])).is_err());
        assert!(build_magic2_offer::<MAGIC2_BLOCK_SIZE>(&ids[..33]).is_none());
    }
}
#[cfg(test)]
#[path = "pq_fec_tests.rs"]
mod pq_fec_tests;
