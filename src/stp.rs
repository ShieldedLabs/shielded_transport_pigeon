#![allow(unsafe_code)]
#![allow(
    unused_variables,
    unused_mut,
    unused_imports,
    unused_macros,
    unused_assignments
)]
#[cfg(feature = "research_budget_diagnostic")]
use crate::budget_diagnostic as diag;
use crate::{blake3, helpers::noise as snow};
pub use crate::startup::DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND;
use crate::startup::network_charge;
use std::collections::{HashMap, VecDeque};
// magic1 dispatches an entire handshake/address-material interpretation, not just a hash/cipher suite. The current
// implementations below remain hardcoded two-flight Noise IK with raw 32-byte X25519 address keys (or test plaintext).
// A future selector may use address material such as a key hash and a different number/size of flights; it must specify
// resolution, transcript authentication, bounded chunking/reassembly, and immutable flight retransmission. Completion
// must supply authenticated peer identity, transcript binding and directional packet protection satisfying the
// full-nonce/rekey contract below. This is a design boundary, not an implemented handshake trait, PQ scheme or
// discovery. Bit zero of each six-byte selector must be one for ClientHello dispatch.
pub const CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b: u64 = 0xa91a_aca6_f0f9;
pub const CONNECT_MAGIC1_PLAIN_TEXT: u64 = 0x1f34_a6ae_39ab;
pub fn crypto_string_from_connect_magic1(magic: u64) -> Option<&'static str> {
    match magic {
        CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b => {
            Some("Noise_IK_25519_ChaChaPoly_BLAKE2b")
        }
        CONNECT_MAGIC1_PLAIN_TEXT => Some("plaintext"),
        _ => None,
    }
}
pub const PROTOCOL_VERSION: u16 = 6;
pub const MAX_APPLICATION_PROTOCOLS: usize = 32;
pub const MAGIC2_BLOCK_SIZE: usize = 1 + MAX_APPLICATION_PROTOCOLS * 8;
const SERVER_HELLO_PAYLOAD_LEN: usize = 8;
pub const MAGIC2_APP_CROSSLINK: u64 = 0x8944_4182_b302_528e;
/// Cursus application discriminator. Generic STP still defaults to Crosslink.
pub const MAGIC2_APP_CURSUS: u64 = 0xeb4c_b1b1_136a_9855;
const DEFAULT_APPLICATION_PROTOCOLS: &[u64] = &[MAGIC2_APP_CROSSLINK];
/// An application list must have 1..=32 distinct, nonzero IDs. Zero remains the
/// invalid/unnegotiated discriminator; unused wire slots are also zero.
pub fn validate_application_protocols(protocols: &[u64]) -> bool {
    (1..=MAX_APPLICATION_PROTOCOLS).contains(&protocols.len())
        && protocols
            .iter()
            .enumerate()
            .all(|(i, id)| *id != 0 && !protocols[..i].contains(id))
}
/// Build the fixed-size offer in client preference order. Panics on invalid config.
pub fn build_magic2_client_block_with_protocols(protocols: &[u64]) -> [u8; MAGIC2_BLOCK_SIZE] {
    assert!(
        validate_application_protocols(protocols),
        "application_protocols must contain 1..=32 distinct nonzero IDs"
    );
    let mut block = [0u8; MAGIC2_BLOCK_SIZE];
    block[0] = protocols.len() as u8;
    for (slot, id) in block[1..].chunks_exact_mut(8).zip(protocols) {
        store_u64(slot, *id);
    }
    block
}
/// Legacy Crosslink-only offer; pumps use their owned application configuration.
pub fn build_magic2_client_block() -> [u8; MAGIC2_BLOCK_SIZE] {
    build_magic2_client_block_with_protocols(DEFAULT_APPLICATION_PROTOCOLS)
}
/// Choose the first client-offered ID supported locally, never server order.
/// Invalid configuration or malformed offers (including duplicates) are rejected.
pub fn negotiate_magic2_with_protocols(client_block: &[u8], protocols: &[u64]) -> Option<u64> {
    if client_block.len() != MAGIC2_BLOCK_SIZE || !validate_application_protocols(protocols) {
        return None;
    }
    let count = client_block[0] as usize;
    if count == 0 || count > MAX_APPLICATION_PROTOCOLS {
        return None;
    }
    let mut offered = [0u64; MAX_APPLICATION_PROTOCOLS];
    for (i, slot) in client_block[1..].chunks_exact(8).enumerate() {
        offered[i] = load_u64(slot);
        if i >= count && offered[i] != 0 {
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
        CONNECT_MAGIC1_PLAIN_TEXT => Some(CONNECTED_HEADER_SIZE),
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
pub fn new_keypair_from_connect_magic1(magic1: u64) -> Option<IdentityKeyPair> {
    if magic1 == CONNECT_MAGIC1_PLAIN_TEXT {
        let mut ret =
            new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b)?;
        ret.magic1 = CONNECT_MAGIC1_PLAIN_TEXT;
        return Some(ret);
    }
    if let Some(crypto_string) = crypto_string_from_connect_magic1(magic1) {
        let private = crate::helpers::crypto_random().ok()?;
        let public =
            curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*private).to_bytes();
        Some(IdentityKeyPair {
            magic1,
            private: private.to_vec(),
            public: public.to_vec(),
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
    if magic1 == CONNECT_MAGIC1_PLAIN_TEXT {
        let mut ret = new_keypair_from_connect_magic1_with_seed(
            CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
            *seed,
        )?;
        ret.magic1 = CONNECT_MAGIC1_PLAIN_TEXT;
        return Some(ret);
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
        })
    } else {
        None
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
    pub private: Vec<u8>,
    pub public: Vec<u8>,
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
}
impl PackageAllocator {
    fn new() -> Self {
        Self {
            next: std::sync::atomic::AtomicU64::new(0),
            live: std::sync::Mutex::new(0),
        }
    }
    fn load(&self, order: std::sync::atomic::Ordering) -> u64 {
        self.next.load(order)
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
        self.slots.insert(id, index);
        Some(index)
    }
}
#[derive(Debug)]
struct RetentionQuota {
    byte_limit: usize,
    slot_limit: usize,
    used: std::sync::Mutex<(usize, usize)>,
    telemetry: std::sync::Arc<RetentionTelemetry>,
}
#[derive(Debug, Default)]
struct RetentionTelemetry {
    current: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}
impl RetentionQuota {
    fn new(count: usize) -> Self {
        Self {
            byte_limit: FEC_RETAIN_SOURCE_BYTES / count,
            slot_limit: FEC_RETAIN_SLOTS / count,
            used: std::sync::Mutex::new((0, 0)),
            telemetry: Default::default(),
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
        use std::sync::atomic::Ordering::Relaxed;
        let current = self.telemetry.current.fetch_add(bytes, Relaxed) + bytes;
        self.telemetry.peak.fetch_max(current, Relaxed);
        Some(std::sync::Arc::new(RetentionLease {
            quota: self.clone(),
            bytes,
        }))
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
        self.quota
            .telemetry
            .current
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::Relaxed);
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
    cell: Option<std::sync::Arc<crate::pump::port::lockfree::Account>>,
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
    fn admit(&mut self, charge: crate::pump::port::lockfree::Charge) {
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
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic_last: Option<diag::Layout>,
    queued_ledger: QueuedLedger,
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
    exposure: ExposureSnapshot,
    pub fec_record: Option<Vec<crate::fec_adapt::FecMessageInfo>>,
    interleave_width: usize,
    interleave_parked: VecDeque<MessageSendContext>,
    interleave_last_packet: Option<u64>,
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
    slipstream_trace: Option<crate::loss_trace::SlipstreamWriter>,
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
    /// Sealed P4 units forgotten, indexed by `P4Forget`.
    p4_forgets: [u64; 5],
    budget_root: Option<std::sync::Arc<std::sync::Mutex<BudgetRoot>>>,
    budget_sink: std::sync::Arc<std::sync::Mutex<BudgetBaseInfo>>,
    target_root_sequence: u64,
    target_state: crate::target_validation::RiskState,
}
pub struct FecSendSlot {
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic: Option<diag::Layout>,
    segment: Option<FecSegment>,
    root_lease: Option<std::sync::Arc<PackageLease>>,
    plan_ks: Option<PlanKs>,
    retention_lease: Option<std::sync::Arc<RetentionLease>>,
    retain_limit: usize,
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
    p4_acked: Vec<u64>,
    original_send_duration_ns: Option<u64>,
    repair_policy: crate::fec_adapt::RepairPolicy,
    rescue_rounds: u8,
    retained_until_ns: Option<u64>,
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
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic_last_demand: Option<u32>,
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetBaseInfo {
    pub roots: u64,
    pub source_symbols: u64,
    pub repair_limit: u64,
    pub demand_repairs: u64,
    pub planned_repairs: u64,
    pub sources_emitted: u64,
    pub repairs_emitted: u64,
    #[cfg(feature = "research_target_validation")]
    pub postseal_repairs_emitted: u64,
    #[cfg(feature = "research_target_validation")]
    pub postseal_owners_reopened: u64,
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
    #[cfg(feature = "research_target_validation")]
    target_owners: Vec<crate::target_validation::Owner>,
    target_state: crate::target_validation::RiskState,
    target_source_symbols: u64,
}
#[derive(Debug)]
struct BudgetSegment {
    target_plans: Vec<crate::target_validation::Plan>,
    #[cfg(feature = "research_target_validation")]
    target_owner: Option<crate::target_validation::Owner>,
    target_prior_losses: u32,
    target_tail_added: u32,
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic_owner_generation: u64,
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic_original_k: u32,
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic_sources_committed: u64,
    #[cfg(feature = "research_budget_diagnostic")]
    diagnostic_counter_overflow: bool,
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
impl FecSendSlot {
    /// P4 forget condition (a): k + 2 distinct symbols positively acknowledged. A grouped unit
    /// (more than one coding group; none below 2 MiB) needs k_g + 2 of every group g, because
    /// each group decodes on its own.
    fn p4_delivered_enough(&self) -> bool {
        if self.group_lost.len() <= 1 {
            return self.p4_delivered >= self.k.saturating_add(2);
        }
        let Some(layout) = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes)
        else {
            return false;
        };
        (0..layout.groups).all(|g| {
            self.p4_group_delivered.get(g).copied().unwrap_or(0) >= layout.group(g).1 as u32 + 2
        })
    }
    /// Counts the positive receipt of one symbol towards its coding group.
    fn p4_count_delivered(&mut self, ordinal: u32) {
        self.p4_delivered += 1;
        let groups = self.group_lost.len();
        if groups <= 1 {
            return;
        }
        let Some(layout) = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes)
        else {
            return;
        };
        if self.p4_group_delivered.len() < groups {
            self.p4_group_delivered.resize(groups, 0);
        }
        let group = layout.local_id(layout.wire_id(ordinal)).0;
        if let Some(n) = self.p4_group_delivered.get_mut(group) {
            *n += 1;
        }
    }
    fn rescue_plan(&mut self) {
        if !self.repair_policy.feedback()
            || self.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound
        {
            return;
        }
        if self.finalized_symbols < self.next_id {
            return;
        }
        if self.repair_policy != crate::fec_adapt::RepairPolicy::Reliability {
            if self.next_id < self.n || self.rescue_rounds >= 3 {
                return;
            }
        }
        let layout = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes).unwrap();
        let groups = layout.groups as u32;
        let repairs = self.next_id.saturating_sub(self.k);
        let mut deficit = 0;
        for group in 0..layout.groups {
            let k = layout.group(group).1 as u32;
            let sent = k + repairs / groups + u32::from((group as u32) < repairs % groups);
            deficit =
                deficit.max((k + 2).saturating_sub(sent.saturating_sub(self.group_lost[group])));
        }
        let n = self.n.max(self.next_id.saturating_add(deficit * groups));
        self.n = if self.repair_policy == crate::fec_adapt::RepairPolicy::Reliability {
            n
        } else {
            n.min(self.k.saturating_mul(2).saturating_add(2 * groups))
        };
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
    fn progress_info(&self) -> crate::fec_adapt::FecMessageInfo {
        let mut tag = [0u8; 8];
        let l = self.message.len().min(8);
        tag[..l].copy_from_slice(&self.message[..l]);
        crate::fec_adapt::FecMessageInfo {
            tag: u64::from_le_bytes(tag),
            message_len: self.message.len(),
            k: self.k,
            n_planned: self.n_planned,
            n_sent: self.next_id,
            loss_estimate: self.loss_estimate,
            lost_during_send: self.lost,
            package_id: self.package_lease.as_ref().map_or(0, |l| l.id),
            root_id: self
                .segment
                .map_or(self.package_lease.as_ref().map_or(0, |l| l.id), |s| s.root),
            segment_offset: self.segment.map_or(0, |s| s.offset),
            block_bytes: self.block_bytes as u32,
            rescue_rounds: self.rescue_rounds,
            rescue_symbols: self
                .original_symbols
                .map_or(0, |n| self.next_id.saturating_sub(n)),
            during_message_topup: self.repair_accounting.sent_topup,
            tail_repairs: self.repair_accounting.sent_tail,
            peak_retained_source_bytes: 0,
        }
    }
    fn plan_context(&self) -> (u64, usize, bool) {
        let layout = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes).unwrap();
        let total = self
            .segment
            .map_or(self.message.len(), |s| s.total as usize);
        let groups = self.segment.map_or(layout.groups, |s| {
            segment_unit_count(s.total as usize, self.plan_ks.as_ref())
        });
        (
            segment_source_horizon(total, self.block_bytes, self.plan_ks.as_ref()),
            groups,
            self.message.len() > self.retain_limit,
        )
    }
    fn refresh_base_plan(&mut self, a: &crate::fec_adapt::FecAdaptiveState) {
        let layout = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes).unwrap();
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
        #[cfg(feature = "research_budget_diagnostic")]
        if let Some((checkpoint, reason)) = capture {
            diag::demand_finish(
                checkpoint,
                (reason & !4) | if added > 0 { 4 } else { 0 },
                demand,
                old + added,
                segment.diagnostic_owner_generation,
                segment.diagnostic_original_k,
                segment.limit,
                segment.reserved,
                segment.emitted,
                segment.diagnostic_sources_committed,
                segment.diagnostic_counter_overflow,
            );
        }
        segment.reserved += added;
        #[cfg(feature = "research_target_validation")]
        if let Some(owner) = &segment.target_owner {
            owner.lock().unwrap().planned_repairs = segment.reserved;
        }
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
        let mut b = budget.lock().unwrap();
        b.target_tail_added = self.n - old;
        #[cfg(feature = "research_target_validation")]
        if let Some(owner) = &b.target_owner {
            let mut row = owner.lock().unwrap();
            row.tail_risk = tail.risk;
            row.tail_k = tail.k;
            row.tail_added = b.target_tail_added;
        }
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
            #[cfg(feature = "research_target_validation")]
            if let Some(owner) = &segment.target_owner {
                owner.lock().unwrap().known_losses = segment
                    .target_prior_losses
                    .saturating_add(self.group_lost.iter().copied().sum::<u32>());
            }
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
        let layout = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes).unwrap();
        let groups = layout.groups as u32;
        let codecs = self.base_codecs(&layout);
        #[cfg(feature = "research_budget_diagnostic")]
        let capture = self.next_id >= self.k && self.diagnostic.is_some() && diag::active();
        #[cfg(feature = "research_budget_diagnostic")]
        let checkpoint = if capture {
            diag::demand_checkpoint()
        } else {
            0
        };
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
                #[cfg(feature = "research_budget_diagnostic")]
                let mut record = capture.then(|| {
                    let l = self.diagnostic.unwrap();
                    let anchor = self.repair_accounting.data_anchor;
                    let mut c = diag::Demand::default();
                    c.header = diag::DemandHeader {
                        generation: l.generation,
                        package: l.package,
                        root: l.root,
                        codec_index: g as u32,
                        codec_count: codecs as u32,
                        group_count: groups,
                        k: kg,
                        cap_percent: a.repair_cap_percent(),
                        old_planned: planned,
                        d,
                        own_finalized: self.finalized_symbols,
                        assembled: self.next_id,
                        rs,
                        start,
                        ug: own,
                        uc: span,
                        anchor_generation: anchor.map_or(0, |a| a.0),
                        anchor_a: anchor.map_or(0, |a| a.1),
                        flags: u32::from(anchor.is_some()) | if invalid { 2 } else { 0 },
                        segment_offset: self.segment.map_or(0, |s| s.offset),
                        ..Default::default()
                    };
                    c
                });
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
                    #[cfg(feature = "research_budget_diagnostic")]
                    record.as_mut(),
                    #[cfg(not(feature = "research_budget_diagnostic"))]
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
                #[cfg(feature = "research_budget_diagnostic")]
                if let Some(c) = record {
                    diag::demand_push(c);
                }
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
        #[cfg(feature = "research_budget_diagnostic")]
        let diagnostic = if capture {
            let previous = self
                .repair_accounting
                .diagnostic_last_demand
                .replace(demand);
            let reason = u8::from(previous.is_none())
                | if previous.is_some_and(|p| p != demand) {
                    2
                } else {
                    0
                }
                | if demand > planned { 4 } else { 0 };
            Some((checkpoint, reason))
        } else {
            None
        };
        self.budget_plan_inner(
            demand,
            #[cfg(feature = "research_budget_diagnostic")]
            diagnostic,
            #[cfg(not(feature = "research_budget_diagnostic"))]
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
        #[cfg(feature = "research_budget_diagnostic")]
        let before = self.n;
        self.refresh_plan_inner(a);
        #[cfg(feature = "research_budget_diagnostic")]
        if self.n != before {
            if let Some(l) = self.diagnostic {
                diag::layout_event(l, self.n, self.next_id, monotonic_clock_ns(), 1);
            }
        }
    }
    fn refresh_plan_inner(&mut self, a: &crate::fec_adapt::FecAdaptiveState) {
        use crate::fec_adapt::RepairPolicy;
        if a.policy == RepairPolicy::MeanOpen || a.policy == RepairPolicy::MeanTopup {
            return;
        }
        if matches!(
            a.policy,
            RepairPolicy::Streaming | RepairPolicy::MessageBound
        ) {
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
                crate::fec::MessageLayout::new(self.message.len(), self.block_bytes).unwrap();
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
            return;
        }
        let layout = crate::fec::MessageLayout::new(self.message.len(), self.block_bytes).unwrap();
        let groups = layout.groups as u64;
        let sources = self.next_id.min(self.k) as u64;
        let repairs = self.next_id.saturating_sub(self.k) as u64;
        let mut per_group_repairs = 0;
        let (whole_k, target_groups, burst_tail) = self.plan_context();
        for group in 0..layout.groups {
            let k = layout.group(group).1 as u64;
            let source_sent =
                (sources / groups + u64::from((group as u64) < sources % groups)).min(k);
            let repair_sent = repairs / groups + u64::from((group as u64) < repairs % groups);
            let total_repairs = repair_sent
                + a.extra_repair_blocks_needed_for_group_at_tail(
                    k,
                    whole_k,
                    target_groups,
                    source_sent + repair_sent,
                    repair_sent,
                    self.group_lost[group] as u64,
                    burst_tail,
                );
            per_group_repairs = per_group_repairs.max(total_repairs);
        }
        let n = self.k as u64 + per_group_repairs * groups;
        self.n = self.n.max(layout.round_plan(n.min(u32::MAX as u64) as u32));
    }
}
enum FecEncoderState {
    Deferred,
    Ready(crate::fec::MessageEncoder),
    Failed,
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
    fn prefix_k(&self, offset: u32) -> u64 {
        self.fenwick_prefix(self.units.partition_point(|u| u.0 < offset))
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
pub const FEC_MIN_BLOCK_BYTES: usize = 445;
const MIN_CONNECTED_PAYLOAD: usize =
    crate::mtu_recovery::SMALL as usize - CONNECTED_HEADER_SIZE - 16;
pub const FEC_MAX_SOURCE_BLOCKS: usize = FEC_SEGMENT_BYTES.div_ceil(FEC_MIN_BLOCK_BYTES);
fn wire_fec_layout(len: usize, block_bytes: usize) -> Option<crate::fec::MessageLayout> {
    if len > FEC_SEGMENT_BYTES || block_bytes < FEC_MIN_BLOCK_BYTES {
        return None;
    }
    let layout = crate::fec::MessageLayout::new(len, block_bytes)?;
    (layout.k <= FEC_MAX_SOURCE_BLOCKS).then_some(layout)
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
}
impl FecSegment {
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
/// How long a pump with active transfer work sleeps before it checks again.
/// Shorter sleeps on cloud VMs (observed on DigitalOcean below ~200 us) trigger
/// hypervisor stalls of tens of milliseconds; 500 us bounds the added burst to
/// about 15 packets at 30k pps and the added ACK latency to 0.5 ms.
pub(crate) const ACTIVE_RETRY_NS: u64 = 500_000;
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
    has_unsent_data
        || state.packets_waiting_ack_tail < state.active_send_frontier
        || state.outage.since_ns.is_some()
        || (state.ack_timer != u64::MAX && state.active_ack_feedback)
}
fn parked_send_deadline(state: &ConnectionStateConnected, now: u64, cc: &CongestionPolicy) -> u64 {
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
    if state.outage.since_ns.is_some() {
        deadline = deadline.min(state.outage.next_probe_ns);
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
            #[cfg(feature = "research_budget_diagnostic")]
            diagnostic_last: None,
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
            exposure: ExposureSnapshot::default(),
            fec_record: None,
            interleave_width: crate::fec_adapt::research_interleave_width(),
            interleave_parked: VecDeque::new(),
            interleave_last_packet: None,
            slipstream: crate::fec_adapt::research_slipstream(),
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
            slipstream_trace: None,
            slipstream_queue: 0,
            slipstream_payload_len: 0,
            category_bonus_percent: crate::fec_adapt::research_medium_bonus(),
            category_eligible: None,
            category_bonus_messages: 0,
            category_bonus_repairs: 0,
            event_repair_q: crate::fec_adapt::research_p4_event_repair(),
            event_root_latched: false,
            event_repair: EventRepairInfo::default(),
            event_sink: std::sync::Arc::new(EventSink::default()),
            commit_marks: std::collections::BTreeMap::new(),
            p4_lost_tags: std::collections::BTreeMap::new(),
            p4_forget_hold_ns: P4_FORGET_FLOOR_NS,
            p4_now_ns: 0,
            p4_forgets: [0; 5],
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
                    && crate::fec::MessageLayout::new(f.message.len(), f.block_bytes)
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
        self.slipstream_trace_event("evaluate", reason, "", 0, 0, payload_len);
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
            self.slipstream_trace_event("promote", "", "", 0, 0, payload_len);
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
                let header = if f.segment.is_some() {
                    STP_SEGMENT_FEC_HEADER_SIZE
                } else {
                    STP_FEC_FRAGMENT_HEADER_SIZE
                };
                let layout =
                    crate::fec::MessageLayout::new(f.message.len(), f.block_bytes).unwrap();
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
                self.slipstream_trace_event(
                    "start_follower",
                    "",
                    kind,
                    self.logical_root,
                    self.logical_tag,
                    payload_len,
                );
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
    fn slipstream_trace_event(
        &self,
        event: &str,
        decision: &str,
        kind: &str,
        root: u64,
        tag: u64,
        payload_len: usize,
    ) {
        use std::io::Write;
        let Some(trace) = &self.slipstream_trace else {
            return;
        };
        let payload = if payload_len == 0 {
            self.slipstream_payload_len
        } else {
            payload_len
        };
        let (head_root, head_tag, head_len, packets) = if self.slipstream_head {
            (
                self.logical_root,
                self.logical_tag,
                self.logical_len,
                owner_remaining_packets(
                    self.fec_send_slot.as_ref(),
                    self.fec_suspended.as_ref(),
                    &self.fec_retained,
                    self.segmented_send.as_ref(),
                    payload,
                    !self.slipstream_started,
                    self.category_bonus_percent,
                    self.category_eligible == Some(true),
                ),
            )
        } else if let Some(c) = self.interleave_parked.iter().find(|c| c.slipstream_head) {
            (
                c.logical_root,
                c.logical_tag,
                c.logical_len,
                owner_remaining_packets(
                    c.fec_send_slot.as_ref(),
                    c.fec_suspended.as_ref(),
                    &c.fec_retained,
                    c.segmented_send.as_ref(),
                    payload,
                    !c.slipstream_started,
                    self.category_bonus_percent,
                    c.category_eligible == Some(true),
                ),
            )
        } else {
            (0, 0, 0, 0)
        };
        let pps = self.current_bytes_per_second as f64
            / payload_len.max(self.slipstream_payload_len).max(1) as f64;
        let ms = if pps > 0.0 {
            packets as f64 / pps * 1000.0
        } else {
            0.0
        };
        writeln!(trace.lock().unwrap(), "{},{},{event},{head_root},{head_tag},{head_len},{packets},{},{pps},{ms},{decision},{kind},{root},{tag}",
            self.fec_now_ns, self.slipstream_queue, self.fec_rtt_ns).expect("write slipstream trace");
    }
    fn interleave_select(&mut self, payload_len: usize, space: usize) {
        if self.slipstream {
            self.slipstream_select(payload_len, space);
            return;
        }
        if self.interleave_width == 1
            || space != payload_len
            || self.interleave_last_packet == Some(self.next_packet_seq)
            || !self
                .fec_adaptive
                .as_ref()
                .is_some_and(|a| a.policy == crate::fec_adapt::RepairPolicy::MessageBound)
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
                        .and_then(|b| crate::fec::MessageLayout::new(m.len(), b))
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
                    (f.block_bytes + STP_FEC_FRAGMENT_HEADER_SIZE <= payload_len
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
    fn encoder_initialized(f: &mut FecSendSlot) -> bool {
        if matches!(f.encoder, FecEncoderState::Deferred) {
            f.encoder = match crate::fec::encode_message(f.message.clone(), f.block_bytes) {
                Some(encoder) => FecEncoderState::Ready(encoder),
                None => {
                    #[cfg(feature = "research_cohort_observer")]
                    crate::cohort_observe::fec_encoder_failed();
                    FecEncoderState::Failed
                }
            };
        }
        true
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
        if self.partial_send_slot.is_some() {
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
            if lost && f.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound {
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
                        crate::fec::MessageLayout::new(f.message.len(), f.block_bytes).unwrap();
                    for ordinal in first..first + count {
                        let group = layout.local_id(layout.wire_id(ordinal)).0;
                        f.group_lost[group] = f.group_lost[group].saturating_add(1);
                    }
                }
                if suspended
                    || active && self.fec_rescue_package.is_none()
                    || f.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound
                {
                    if let Some(a) = &self.fec_adaptive {
                        f.refresh_plan(a);
                    }
                }
            }
            if !suspended && (!active || self.fec_rescue_package.is_some()) {
                f.rescue_plan();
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
                    if self.p4_sealed {
                        self.p4_forgets[P4Forget::Finalized as usize] += 1;
                    }
                    self.remove_retained(package);
                    self.p4_settle();
                }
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
        (f.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound
            && count != 0
            && seq >= f.first_seq
            && (tag as u32).saturating_add(count) <= f.next_id)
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
    /// a sealed unit, to `sent` plus the cap of this moment.
    fn p4_tag_committed(&mut self, seq: u64, tag: u128, sent: u64) {
        if self.p4_parked(tag, |q| q.p4_tag_committed(seq, tag, sent)) {
            return;
        }
        let (sealed, hold) = (self.p4_sealed, self.p4_forget_hold_ns);
        if let Some(f) = self.p4_slot_mut(seq, tag) {
            f.p4_last_commit_ns = f.p4_last_commit_ns.max(sent);
            if sealed {
                f.p4_expires_ns = f.p4_last_commit_ns.saturating_add(hold);
            }
        }
    }
    /// A positive receipt arrived for a datagram carrying `tag`. Each symbol counts once, whether
    /// the receipt is for the original, its duplicate copy, or a datagram already declared lost.
    fn p4_tag_acked(&mut self, seq: u64, tag: u128) {
        if self.p4_parked(tag, |q| q.p4_tag_acked(seq, tag)) {
            return;
        }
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
        if f.p4_delivered_enough() && self.p4_sealed {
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
    /// Forgets one sealed unit. A repair it was sending is cancelled with it; datagrams already
    /// serialized keep their bytes but find no owner on commit, receipt or loss.
    fn p4_forget_unit(&mut self, package: u64, cause: P4Forget) {
        if self.fec_rescue_package == Some(package) && self.fec_send_slot.is_some() {
            self.fec_send_slot = None;
            self.fec_rescue_package = None;
            self.resume_suspended();
        } else if self.remove_retained(package).is_none() {
            return;
        }
        self.p4_forgets[cause as usize] += 1;
        self.p4_settle();
    }
    fn p4_sealed_packages(&self) -> Vec<u64> {
        let active = self
            .fec_rescue_package
            .filter(|_| self.fec_send_slot.is_some());
        self.fec_retained.keys().copied().chain(active).collect()
    }
    /// Forgets every unit of the sealed root.
    fn p4_forget_sealed(&mut self, cause: P4Forget) {
        if !self.p4_sealed {
            return;
        }
        for package in self.p4_sealed_packages() {
            self.p4_forget_unit(package, cause);
        }
        self.p4_settle();
    }
    /// Forgets sealed units whose cap passed. Each unit's expiry was fixed at the seal or at its
    /// latest accepted send; a later RTT change does not move it, and it keeps running through an
    /// outage.
    fn p4_forget_expired(&mut self, now: u64) {
        self.p4_now_ns = self.p4_now_ns.max(now);
        if !self.p4_sealed {
            return;
        }
        let expired = |f: &FecSendSlot| now >= f.p4_expires_ns;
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
        self.p4_settle();
    }
    fn p4_forget_deadline(&self) -> u64 {
        if !self.p4_sealed {
            return u64::MAX;
        }
        self.fec_retained
            .values()
            .map(|r| &r.slot)
            .chain(
                self.fec_send_slot
                    .as_ref()
                    .filter(|_| self.fec_rescue_package.is_some()),
            )
            .map(|f| f.p4_expires_ns)
            .min()
            .unwrap_or(u64::MAX)
    }
    /// A sealed root with no unit left is fully forgotten.
    fn p4_settle(&mut self) {
        if self.p4_sealed
            && self.fec_retained.is_empty()
            && !(self.fec_rescue_package.is_some() && self.fec_send_slot.is_some())
        {
            self.p4_sealed = false;
            self.rescue_ready.clear();
            self.p4_lost_tags.clear();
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
    fn pop_oldest_retained(&mut self) -> Option<RetainedFecSlot> {
        let package = *self
            .fec_retained
            .iter()
            .min_by_key(|(_, r)| r.expires_ns)?
            .0;
        self.remove_retained(package)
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
        if slot.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound {
            if !(self.p4_open || self.p4_sealed) || matches!(slot.encoder, FecEncoderState::Failed)
            {
                return;
            }
            slot.original_symbols.get_or_insert(slot.next_id);
            self.remove_retained(package);
            if slot.next_id >= slot.n && slot.finalized_symbols >= slot.next_id {
                if self.p4_sealed {
                    self.p4_forgets[P4Forget::Finalized as usize] += 1;
                }
                return;
            }
            if self.p4_sealed && slot.p4_delivered_enough() {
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
            return;
        }
        if !slot.repair_policy.feedback()
            || slot.message.len() > self.retention_quota.byte_limit
            || matches!(slot.encoder, FecEncoderState::Failed)
        {
            return;
        }
        slot.original_symbols.get_or_insert(slot.next_id);
        self.fec_prune_retained();
        self.remove_retained(package);
        if slot.retention_lease.is_none() {
            loop {
                if let Some(lease) = self.retention_quota.acquire(slot.message.len()) {
                    slot.retention_lease = Some(lease);
                    break;
                }
                if self.pop_oldest_retained().is_none() {
                    return;
                }
            }
        }
        let duration = *slot
            .original_send_duration_ns
            .get_or_insert_with(|| self.fec_now_ns.saturating_sub(slot.send_started_ns));
        let hold_ns = self
            .fec_rtt_ns
            .saturating_mul(8)
            .max(2_000_000_000)
            .saturating_add(duration);
        let expires_ns = if slot.repair_policy == crate::fec_adapt::RepairPolicy::Reliability {
            self.fec_now_ns.saturating_add(hold_ns)
        } else {
            *slot
                .retained_until_ns
                .get_or_insert(self.fec_now_ns.saturating_add(hold_ns))
        };
        if self.fec_now_ns >= expires_ns {
            return;
        }
        self.retained_bytes += slot.message.len();
        if slot.next_id > 0 && slot.next_id < slot.n {
            self.rescue_ready.push_back(package);
            self.rescue_ready_count += 1;
        }
        self.retained_next_prune_ns = self
            .retained_next_prune_ns
            .min(expires_ns)
            .max(self.retained_last_prune_ns.saturating_add(1_000_000));
        self.fec_retained.insert(
            package,
            RetainedFecSlot {
                slot,
                package,
                expires_ns,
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
        if !self.message_queue.is_empty() || self.segmented_send.is_some() {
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
        self.fec_suspended.as_ref().is_some_and(|f| f.next_id < f.n) || self.rescue_ready_count != 0
    }
    fn fec_expire_active_rescue(&mut self) {
        if self.fec_rescue_package.is_some()
            && self.fec_send_slot.as_ref().is_some_and(|f| {
                f.repair_policy != crate::fec_adapt::RepairPolicy::Reliability
                    && f.retained_until_ns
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
                self.slipstream_trace_event(
                    "end",
                    "sealed",
                    "",
                    self.logical_root,
                    self.logical_tag,
                    0,
                );
            }
            #[cfg(feature = "research_budget_diagnostic")]
            if let Some(l) = self.diagnostic_last.take() {
                diag::layout_event(l, l.planned, l.assembled, self.fec_now_ns, 4);
            }
            #[cfg(feature = "research_target_validation")]
            if let Some(root) = &self.budget_root {
                for owner in &root.lock().unwrap().target_owners {
                    let mut row = owner.lock().unwrap();
                    row.sealed = true;
                    row.sealed_ns = self.fec_now_ns;
                }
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
                self.fec_retained.clear();
                self.retained_bytes = 0;
                self.rescue_ready.clear();
                self.rescue_ready_count = 0;
                self.p4_lost_tags.clear();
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
            f.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound
                && !matches!(f.encoder, FecEncoderState::Failed)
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
            let layout = crate::fec::MessageLayout::new(f.message.len(), f.block_bytes).unwrap();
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
                #[cfg(feature = "research_target_validation")]
                if let Some(owner) = &segment.target_owner {
                    let mut row = owner.lock().unwrap();
                    row.sources_emitted += m.source as u64;
                    row.repairs_emitted += m.repair as u64;
                }
                #[cfg(feature = "research_budget_diagnostic")]
                {
                    if let Some(next) = segment
                        .diagnostic_sources_committed
                        .checked_add(m.source as u64)
                    {
                        segment.diagnostic_sources_committed = next;
                    } else {
                        segment.diagnostic_counter_overflow = true;
                    }
                }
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
                    self.slipstream_trace_event(
                        "end",
                        "plain",
                        "",
                        self.logical_root,
                        self.logical_tag,
                        0,
                    );
                }
                self.partial_send_slot = None;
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
            let sealing = self.p4_closing
                && self.fec_rescue_package.is_none()
                && f.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound;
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
                finished.rescue_plan();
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
        self.fec_adaptive.is_some()
            && len >= 2 * ADAPTIVE_MIN_UNIT_LEN
            && len > self.adaptive_unit_cap_floor(payload_len)
    }
    fn segmented_class(&self, len: usize, payload_len: usize) -> bool {
        len > FEC_SEGMENT_BYTES || self.may_segment(len, payload_len)
    }
    fn ensure_budget_root(&mut self, root_message: &[u8]) {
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
            target_risk: crate::target_validation::risk_admission(&self.target_state),
            target_draw: crate::target_validation::draw(self.target_root_sequence),
            target_ordinal: self.target_root_sequence,
            target_app_tag: tag,
            #[cfg(feature = "research_target_validation")]
            target_owners: Vec::new(),
            target_state: self.target_state.clone(),
            target_source_symbols: 0,
        })));
    }
    fn start_fec(&mut self, message: std::sync::Arc<Vec<u8>>, block_bytes: usize) {
        self.start_fec_group(message, block_bytes, None, None, None, None);
    }
    fn start_fec_group(
        &mut self,
        message: std::sync::Arc<Vec<u8>>,
        block_bytes: usize,
        segment: Option<FecSegment>,
        root_lease: Option<std::sync::Arc<PackageLease>>,
        plan_ks: Option<PlanKs>,
        restart_budget: Option<std::sync::Arc<std::sync::Mutex<BudgetSegment>>>,
    ) {
        let layout = crate::fec::MessageLayout::new(message.len(), block_bytes).unwrap();
        let k = layout.k as u32;
        // A new root never coexists with sealed owners of an older message.
        self.p4_forget_sealed(P4Forget::Newer);
        let a = self
            .fec_adaptive
            .as_ref()
            .expect("adaptive FEC initialized before coding");
        if a.policy == crate::fec_adapt::RepairPolicy::MessageBound {
            self.p4_open = true;
            self.p4_tail_refreshed = false;
        }
        let total = segment.map_or(message.len(), |s| s.total as usize);
        if let (Some(segment), Some(ks)) = (segment, &plan_ks) {
            ks.lock()
                .unwrap()
                .record(segment.offset, message.len() as u32, k as u64);
        }
        if restart_budget.is_none() {
            self.ensure_budget_root(&message);
        }
        let a = self
            .fec_adaptive
            .as_ref()
            .expect("adaptive FEC initialized before coding");
        let target_plans = if a.target_selector() != 0 {
            let root = match &restart_budget {
                Some(b) => b.lock().unwrap().root.clone(),
                None => self.budget_root.clone().unwrap(),
            };
            let (draw, risk) = {
                let root = root.lock().unwrap();
                (root.target_draw, root.target_risk)
            };
            let (unit_offset, unit_len) = (segment.map_or(0, |s| s.offset), message.len() as u32);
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
            }
            plans
        } else {
            Vec::new()
        };
        let whole_k = segment_source_horizon(total, block_bytes, plan_ks.as_ref());
        let target_groups = segment.map_or(layout.groups, |s| {
            segment_unit_count(s.total as usize, plan_ks.as_ref())
        });
        let repairs = (0..layout.groups)
            .map(|g| {
                a.repair_blocks_for_group_at_tail(
                    layout.group(g).1 as u64,
                    whole_k,
                    target_groups,
                    message.len() > self.retention_quota.byte_limit,
                )
            })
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
        if a.policy == crate::fec_adapt::RepairPolicy::MessageBound
            && self.category_bonus_percent != 0
        {
            if self.category_eligible.is_none() {
                let payload = block_bytes
                    + if segment.is_some() {
                        STP_SEGMENT_FEC_HEADER_SIZE
                    } else {
                        STP_FEC_FRAGMENT_HEADER_SIZE
                    };
                let cap = plan_ks.as_ref().map(|p| p.lock().unwrap().cap);
                let (_, packets) = p4_new_train(total, 0, payload, segment.and(cap));
                self.category_eligible = Some(
                    medium_duration_class(
                        packets,
                        payload,
                        self.current_bytes_per_second,
                        self.fec_rtt_ns,
                    ) == "eligible",
                );
                self.category_bonus_messages += u64::from(self.category_eligible == Some(true));
            }
            if self.category_eligible == Some(true) {
                let prefix_k = segment
                    .zip(plan_ks.as_ref())
                    .map_or(0, |(seg, ks)| ks.lock().unwrap().prefix_k(seg.offset));
                category_bonus = source_bonus(prefix_k + k as u64, self.category_bonus_percent)
                    .saturating_sub(source_bonus(prefix_k, self.category_bonus_percent));
            }
        }
        let n = if category_bonus == 0 {
            n_base
        } else {
            n_base
                .saturating_add(category_bonus)
                .min(k.saturating_mul(2))
        };
        self.category_bonus_repairs += n.saturating_sub(n_base) as u64;
        let encoder = if k as usize <= FEC_INLINE_MAX_BLOCKS {
            match crate::fec::encode_message(message.clone(), block_bytes) {
                Some(e) => FecEncoderState::Ready(e),
                None => {
                    #[cfg(feature = "research_cohort_observer")]
                    crate::cohort_observe::fec_encoder_failed();
                    FecEncoderState::Failed
                }
            }
        } else {
            FecEncoderState::Deferred
        };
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
                            target_risk: crate::target_validation::risk_admission(
                                &self.target_state,
                            ),
                            target_draw: 0,
                            target_ordinal: 0,
                            target_app_tag: [0; 8],
                            #[cfg(feature = "research_target_validation")]
                            target_owners: Vec::new(),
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
                #[cfg(feature = "research_target_validation")]
                let target_owner = if crate::target_validation::active() {
                    let mut r = root.lock().unwrap();
                    let plan = target_plans.first().copied().unwrap_or_default();
                    let owner = crate::target_validation::register(
                        crate::target_validation::OwnerEvidence {
                            root_id: segment.map_or(self.send_package_id, |s| s.root),
                            package_id: self.send_package_id,
                            root_ordinal: r.target_ordinal,
                            app_tag: r.target_app_tag,
                            segment_offset: segment.map_or(0, |s| s.offset),
                            selector: a.target_selector(),
                            k,
                            current_k: k,
                            groups: layout.groups as u32,
                            proactive: n_base - k,
                            lower: plan.lower,
                            upper: plan.upper,
                            w_bits: plan.upper_probability.to_bits(),
                            mix_threshold: plan.mix_threshold,
                            mix_draw: plan.mix_draw,
                            unit_len: message.len() as u32,
                            root_total: total as u32,
                            risk: r.target_risk.risk,
                            p_eff: r.target_risk.p_eff,
                            rate_over_anchor: r.target_risk.rate_over_anchor,
                            queue_delay_us: r.target_risk.queue_delay_us,
                            qd_ref_us: r.target_risk.qd_ref_us,
                            mode: r.target_risk.mode,
                            started_ns: self.fec_now_ns,
                            ..Default::default()
                        },
                    );
                    r.target_owners.push(owner.clone());
                    Some(owner)
                } else {
                    None
                };
                std::sync::Arc::new(std::sync::Mutex::new(BudgetSegment {
                    target_plans: target_plans.clone(),
                    #[cfg(feature = "research_target_validation")]
                    target_owner,
                    target_prior_losses: 0,
                    target_tail_added: 0,
                    #[cfg(feature = "research_budget_diagnostic")]
                    diagnostic_owner_generation: if diag::active() { 0 } else { u64::MAX },
                    #[cfg(feature = "research_budget_diagnostic")]
                    diagnostic_original_k: k,
                    #[cfg(feature = "research_budget_diagnostic")]
                    diagnostic_sources_committed: 0,
                    #[cfg(feature = "research_budget_diagnostic")]
                    diagnostic_counter_overflow: false,
                    root,
                    limit,
                    reserved: 0,
                    emitted: 0,
                }))
            }))
        } else {
            None
        };
        #[cfg(feature = "research_target_validation")]
        if let Some(b) = &budget {
            let b = b.lock().unwrap();
            if let Some(owner) = &b.target_owner {
                let mut row = owner.lock().unwrap();
                if row.current_k != k || row.package_id != self.send_package_id {
                    row.current_k = k;
                    row.restarts += 1;
                }
            }
        }
        self.fec_packet_tags.get_or_insert_with(PacketTags::default);
        self.fec_send_slot = Some(FecSendSlot {
            #[cfg(feature = "research_budget_diagnostic")]
            diagnostic: None,
            segment,
            root_lease,
            plan_ks,
            retention_lease: None,
            retain_limit: self.retention_quota.byte_limit,
            package_lease: self.package_lease.clone(),
            dscp: self.current_dscp,
            finalized_symbols: 0,
            send_started_ns: self.fec_now_ns,
            p4_last_commit_ns: 0,
            p4_expires_ns: u64::MAX,
            p4_delivered: 0,
            p4_group_delivered: Vec::new(),
            p4_acked: Vec::new(),
            original_send_duration_ns: None,
            repair_policy: a.policy,
            rescue_rounds: 0,
            retained_until_ns: None,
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
            first_seq: self.next_packet_seq,
            lost: 0,
            n_planned: n,
            loss_estimate,
        });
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
                #[cfg(feature = "research_target_validation")]
                if let Some(owner) = &f
                    .repair_accounting
                    .budget
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .target_owner
                {
                    let mut row = owner.lock().unwrap();
                    if row.restarts == 0 {
                        row.proactive = count;
                    }
                }
                f.repair_accounting.base_r = count.div_ceil(layout.groups as u32);
                f.n_planned = f.n;
                f.repair_accounting.unbonused_n = f.n;
            }
            #[cfg(feature = "research_budget_diagnostic")]
            if diag::active() {
                let app = f.message.get(..6).filter(|m| m[0] == 0xd5);
                f.diagnostic = Some(diag::layout_start(diag::Layout {
                    package: self.send_package_id,
                    root: segment.map_or(self.send_package_id, |s| s.root),
                    len: f.message.len(),
                    width: f.block_bytes,
                    k: f.k as usize,
                    groups: layout.groups,
                    limit: f
                        .repair_accounting
                        .budget
                        .as_ref()
                        .map(|b| b.lock().unwrap().limit),
                    planned: f.n,
                    phase: app.map(|m| m[1]),
                    app_id: app.map(|m| u32::from_le_bytes(m[2..6].try_into().unwrap())),
                    ns: self.fec_now_ns,
                    ..Default::default()
                }));
                self.diagnostic_last = f.diagnostic;
                if let Some(segment) = &f.repair_accounting.budget {
                    let mut segment = segment.lock().unwrap();
                    if segment.diagnostic_owner_generation == 0 {
                        segment.diagnostic_owner_generation = f.diagnostic.unwrap().generation;
                    }
                }
            }
        }
    }
    fn start_message(&mut self, msg: Vec<u8>, payload_len: usize) -> bool {
        self.package_lease = None;
        if let Some(ids) = self.package_allocator.clone() {
            let Some(lease) = ids.allocate() else {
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
            self.ensure_budget_root(&msg);
            self.adaptive_unit_cap(payload_len, msg.len())
        } else {
            usize::MAX
        };
        if msg.len() > cap {
            self.segmented_send = Some(SegmentedSend {
                plan_ks: UnitPlan::new(cap),
                message: std::sync::Arc::new(msg),
                offset: 0,
                root: self.send_package_id,
                root_lease: self.package_lease.take(),
            });
            return self.start_segment(payload_len);
        }
        match self.fec_block_bytes(msg.len(), payload_len) {
            Some(block_bytes) => self.start_fec(std::sync::Arc::new(msg), block_bytes),
            None => {
                self.partial_send_slot = Some((msg, 0));
            }
        }
        true
    }
    fn start_segment(&mut self, payload_len: usize) -> bool {
        let Some(block_bytes) = payload_len.checked_sub(STP_SEGMENT_FEC_HEADER_SIZE) else {
            return false;
        };
        let source = self.segmented_send.as_ref().unwrap();
        let start = source.offset;
        let cap = self.adaptive_unit_cap(payload_len, source.message.len());
        let end = start + adaptive_unit_len(source.message.len() - start, cap);
        let lease = match self.package_allocator.clone() {
            Some(ids) => {
                let Some(lease) = ids.allocate() else {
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
        let message = std::sync::Arc::new(source.message[start..end].to_vec());
        self.segmented_send.as_mut().unwrap().offset = end;
        if end == segment.total as usize {
            self.segmented_send = None;
        }
        let block_bytes = segment_width(message.len(), block_bytes);
        self.start_fec_group(
            message,
            block_bytes,
            Some(segment),
            root_lease,
            Some(plan_ks),
            None,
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
        if offset == 0 && self.target_dup_no_chop {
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
        self.reclaim_finished_partial();
        self.interleave_select(payload_len, space);
        self.fec_prune_retained();
        let rescue = if self.partial_send_slot.is_none() && self.fec_rescue_package.is_none() {
            self.ready_rescue_package()
        } else {
            None
        };
        let rescue = rescue.filter(|_| {
            if let Some(original) = &mut self.fec_send_slot {
                if original.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound {
                    return true;
                }
                if original.retention_lease.is_none() {
                    original.retention_lease = self.retention_quota.acquire(original.message.len());
                }
                original.retention_lease.is_some()
            } else {
                true
            }
        });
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
                (if f.segment.is_some() {
                    STP_SEGMENT_FEC_HEADER_SIZE
                } else {
                    STP_FEC_FRAGMENT_HEADER_SIZE
                }) + crate::fec::block_len(
                    f.message.len(),
                    f.block_bytes,
                    crate::fec::MessageLayout::new(f.message.len(), f.block_bytes)
                        .unwrap()
                        .wire_id(f.next_id),
                )
            };
            if need > space {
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
                    let block_bytes =
                        segment_width(f.message.len(), payload_len - STP_SEGMENT_FEC_HEADER_SIZE);
                    self.start_fec_group(
                        f.message,
                        block_bytes,
                        f.segment,
                        f.root_lease,
                        f.plan_ks,
                        f.repair_accounting.budget,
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
                    self.start_fec_group(
                        f.message,
                        payload_len - STP_FEC_FRAGMENT_HEADER_SIZE,
                        None,
                        None,
                        None,
                        f.repair_accounting.budget,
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
                        #[cfg(feature = "research_cohort_observer")]
                        if f.next_id < f.n {
                            crate::cohort_observe::fec_repair_skipped((f.n - f.next_id) as u64);
                        }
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
            let id = crate::fec::MessageLayout::new(f.message.len(), f.block_bytes)
                .unwrap()
                .wire_id(f.next_id);
            if let Some(len) = repair_len {
                if f.next_id >= f.n_planned
                    && (f.original_symbols.is_none()
                        || f.repair_policy == crate::fec_adapt::RepairPolicy::MessageBound)
                {
                    if f.repair_accounting.sent_topup < f.repair_accounting.planned_topup {
                        f.repair_accounting.sent_topup += 1;
                    } else {
                        f.repair_accounting.sent_tail += 1;
                    }
                }
                f.next_id += 1;
                #[cfg(feature = "research_budget_diagnostic")]
                if f.next_id >= f.n {
                    if let Some(l) = f.diagnostic {
                        diag::layout_event(l, f.n, f.next_id, self.fec_now_ns, 3);
                    }
                }
                if self.p4_open
                    && f.next_id >= f.n
                    && self.segmented_send.is_none()
                    && self.fec_suspended.is_none()
                    && self.rescue_ready_count == 0
                {
                    self.p4_closing = true;
                }
                if let Some(rec) = &mut self.fec_record {
                    rec.push(f.progress_info());
                }
                self.packet_dscp = Some(dscp);
                return Some(UnreliableFragment::Fec {
                    segment: f.segment,
                    package_id,
                    message_len: f.message.len() as u32,
                    block_bytes: f.block_bytes as u16,
                    block_id: id,
                    data: &f.block_buf[..len],
                });
            }
            f.next_id += 1;
            #[cfg(feature = "research_budget_diagnostic")]
            if let Some(l) = f.diagnostic {
                if f.next_id == f.k {
                    diag::layout_event(l, f.n, f.next_id, self.fec_now_ns, 2);
                }
                if f.next_id >= f.n {
                    diag::layout_event(l, f.n, f.next_id, self.fec_now_ns, 3);
                }
            }
            if f.next_id == f.k {
                if let Some(a) = &self.fec_adaptive {
                    if a.target_selector() != 0 {
                        f.refresh_plan(a);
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
            if f.next_id == 1 || f.next_id == f.k {
                if let Some(rec) = &mut self.fec_record {
                    rec.push(f.progress_info());
                }
            }
            let start = id as usize * f.block_bytes;
            let end = (start + f.block_bytes).min(f.message.len());
            self.packet_dscp = Some(dscp);
            return Some(UnreliableFragment::Fec {
                segment: f.segment,
                package_id,
                message_len: f.message.len() as u32,
                block_bytes: f.block_bytes as u16,
                block_id: id,
                data: &f.message[start..end],
            });
        }
        let (msg, start_byte) = self.partial_send_slot.as_ref().unwrap();
        let whole = *start_byte == 0 && msg.len() + STP_WHOLE_HEADER_SIZE <= space;
        if !whole
            && *start_byte == 0
            && msg.len() <= payload_len.saturating_sub(STP_WHOLE_HEADER_SIZE)
            && self.target_dup_no_chop
        {
            return None;
        }
        let frag_size = space.checked_sub(if whole {
            STP_WHOLE_HEADER_SIZE
        } else {
            STP_FRAGMENT_HEADER_SIZE
        })?;
        let (msg, start_byte) = self.partial_send_slot.as_mut().unwrap();
        let start = *start_byte as usize;
        if frag_size == 0 && !msg.is_empty() {
            return None;
        }
        let ret_size = (msg.len() - start).min(frag_size);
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
    fec_record: Option<Vec<crate::fec_adapt::FecMessageInfo>>,
    total_bytes_per_second: u64,
    target_duplicate: Option<(u64, Dscp, Vec<u8>)>,
    target_dup_pairs: HashMap<u64, [Option<bool>; 2]>,
    target_dup_fallbacks: u64,
}
impl SendQueues {
    pub fn new(count: usize, bounds: (u32, u32, u32)) -> Self {
        assert!((1..=64).contains(&count));
        let ids = std::sync::Arc::new(PackageAllocator::new());
        let telemetry = std::sync::Arc::new(RetentionTelemetry::default());
        let target_state = crate::target_validation::RiskState::default();
        let queues = (0..count)
            .map(|index| {
                let mut q = UnreliableSendBuffer::new(bounds.0, bounds.1, bounds.2);
                q.slipstream_queue = index;
                q.target_state = target_state.clone();
                q.package_allocator = Some(ids.clone());
                let mut quota = RetentionQuota::new(count);
                quota.telemetry = telemetry.clone();
                q.retention_quota = std::sync::Arc::new(quota);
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
            fec_record: None,
            total_bytes_per_second: 0,
            target_duplicate: None,
            target_dup_pairs: HashMap::new(),
            target_dup_fallbacks: 0,
        }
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
        self.target_copy_pending() || self.queues.iter().any(|q| q.has_unsent_data())
    }
    fn set_tu_unresolved(&mut self, unresolved: bool) {
        for q in &mut self.queues {
            q.tu_unresolved = unresolved;
        }
    }
    fn set_startup_geometry_guard(&mut self, active: bool) {
        for q in &mut self.queues {
            q.startup_geometry_guard = active;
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
    fn p4_service(&mut self, now: u64, hold_ns: u64) {
        self.p4_refresh_hold(hold_ns);
        for q in &mut self.queues {
            q.p4_forget_expired(now);
        }
    }
    fn p4_forget_deadline(&self) -> u64 {
        self.queues
            .iter()
            .map(|q| q.p4_forget_deadline())
            .min()
            .unwrap_or(u64::MAX)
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
    }
    fn fec_on_packet_finalized(&mut self, seq: u64, lost: bool) {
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
        // A copy is application data: it fills the TU of the datagram that
        // carries it, including a TU that grew after the original was sent.
        payload[bytes.len()..].fill(0xff);
        payload[0] = (payload[0] & 0x0f) | TARGET_DUP_COPY;
        self.last_dscp = dscp;
        payload.len()
    }
    /// Fills one application-data payload. `payload` is the whole plaintext
    /// capacity of the current effective TU. The result is either 0 (nothing
    /// to send, no datagram) or exactly `payload.len()`: every datagram that
    /// carries application bytes is 0xff-padded to the current TU, so its
    /// size never depends on message lengths. Do not trim the result.
    fn fill_packet(&mut self, payload: &mut [u8]) -> usize {
        let duplicate = crate::target_validation::duplicate_now(&self.target_state);
        self.fill_packet_with_dup(payload, duplicate)
    }
    fn fill_packet_with_dup(&mut self, payload: &mut [u8], _duplicate: bool) -> usize {
        {
            if self.target_copy_pending() {
                return self.take_target_copy(payload);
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
        while cursor + STP_WHOLE_HEADER_SIZE <= payload.len() {
            self.refresh_queue_rates();
            let mut candidate = None;
            let mut best = (true, u8::MAX, u64::MAX);
            for step in 0..count {
                let i = (self.next_queue + step) % count;
                if !self.queue_active[i] || blocked & (1u64 << i) != 0 {
                    continue;
                }
                if let Some(tier) =
                    self.queues[i].fill_tier(payload.len(), payload.len() - cursor, class)
                {
                    let debt = class.is_some()
                        && self.scheduled_bytes[i] > self.service_clock + payload.len() as u64;
                    let key = (debt, tier, self.scheduled_bytes[i]);
                    if key < best {
                        best = key;
                        candidate = Some(i);
                    }
                }
            }
            let Some(i) = candidate else {
                break;
            };
            self.select_packet_owner(i);
            while cursor + STP_WHOLE_HEADER_SIZE <= payload.len() {
                let q = &mut self.queues[i];
                q.next_packet_seq = self.next_packet_seq;
                q.packet_dscp = class;
                q.fec_adaptive = self.fec_adaptive.take();
                q.fec_packet_tags = self.fec_packet_tags.take();
                q.fec_extra_packet_tags = std::mem::take(&mut self.fec_extra_packet_tags);
                q.fec_record = self.fec_record.take();
                let used = q
                    .next_fragment(payload.len(), payload.len() - cursor)
                    .map(|frag| write_fragment(&mut payload[cursor..], frag))
                    .unwrap_or(0);
                self.fec_adaptive = q.fec_adaptive.take();
                self.fec_packet_tags = q.fec_packet_tags.take();
                self.fec_extra_packet_tags = std::mem::take(&mut q.fec_extra_packet_tags);
                self.fec_record = q.fec_record.take();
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
        pad_application_payload(payload, cursor);
        if _duplicate {
            self.plan_target_copy(payload);
        }
        payload.len()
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
            "research flags overlap a frame kind"
        );
        payload[0] |= TARGET_DUP_ORIGINAL;
        self.target_duplicate = Some((self.next_packet_seq, self.last_dscp, payload.to_vec()));
        if fec {
            self.target_dup_pairs
                .insert(self.next_packet_seq, [None, None]);
        }
    }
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
// length, or to the 512-byte wire minimum, reveals message lengths on the wire.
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
    pub my_ip: Ipv6Addr,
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
    pub unreliable_fec: Vec<FecRecvSlot>,
}
impl ConnectionTrackingData {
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
        mut handshake: snow::HandshakeState,
        digest: [u8; 32],
        magic2: u64,
        now: u64,
        budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
        connection_receive_limit: usize,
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
        self.replacement = Some(Box::new(Self {
            replacement: None,
            peer_hello_digest: Some(digest),
            last_hello_work_ns: 0,
            receive_reservation,
            receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(
                budget,
                connection_receive_limit,
            )
            .with_worker_limit(receive_worker_limit(max_message_size, send_queue_count)),
            creation_time_ns: now,
            my_ip: self.my_ip,
            my_transport_identity_keypair: self.my_transport_identity_keypair.clone(),
            two_byte_send_prefix: self.two_byte_send_prefix,
            other_ip: self.other_ip,
            other_port: self.other_port,
            other_transport_identity: self.other_transport_identity.clone(),
            connection_state: ConnectionState::SendingServerHello {
                cipher,
                magic1: live.magic1,
                magic2,
                last_sent_time_ns: 0,
                hello_packet_payload,
            },
            handshake_hash,
            unreliable_send_buffer: SendQueues::new(send_queue_count, send_buffer_params),
            receive_index: ReceiveIndex::default(),
            unreliable_reassembly: ReassemblySlot::new_ring(1024),
            unreliable_fec: FecRecvSlot::new_ring(1024),
        }));
    }
}
// Keep the original ciphertext intact and reconstruct independently for each association.
fn open_live_packet(
    state: &mut ConnectionStateConnected,
    packet: &[u8],
    out: &mut [u8],
    now: u64,
) -> Result<(u64, usize), snow::Error> {
    let wire = load_u32(&packet[2..6]);
    let ack = packet.len() == CONNECTED_HEADER_SIZE + crate::ack::ACK_PAYLOAD_LEN + 16;
    let nonce = state.receive_sequences.compact_candidate(wire, ack);
    let n = state.cipher.as_mut().ok_or(snow::Error::Decrypt)?.open(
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
    pub old: Option<snow::StatelessTransportState>,
    pub current: snow::StatelessTransportState,
    pub new: snow::StatelessTransportState,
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
    pub fn new_from_old_init_only(mut current: snow::StatelessTransportState) -> Self {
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
            // Snow's manual rekey overwrites both stored ChaChaPoly key arrays.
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
    ) -> Result<usize, snow::Error> {
        self.expire_previous(now);
        let space = crate::sequence::is_ack_space(nonce) as usize;
        let counter = nonce & !crate::sequence::ACK_SPACE;
        if counter >= crate::sequence::ACK_SPACE - 1 {
            return Err(snow::Error::Decrypt);
        }
        if phase == self.incoming_epoch & 1 {
            if self.incoming_older_max[space].is_some_and(|floor| counter <= floor) {
                return Err(snow::Error::Decrypt);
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
            return Err(snow::Error::Decrypt);
        }
        let n = self
            .new
            .read_message_with_additional_data(nonce, header, ciphertext, out)?;
        if !self.ratchet_forward_incoming() {
            return Err(snow::Error::Decrypt);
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
/// None closes the connection before actual nonce or epoch exhaustion.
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
    let epoch = if let Some(c) = cipher {
        c.prepare_outgoing(now, nonce)?
    } else {
        0
    };
    store_u16(&mut out[..2], prefix);
    store_u32(
        &mut out[2..6],
        (nonce as u32 & crate::sequence::COUNTER_MASK) | ((epoch & 1) << 31),
    );
    let (header, body) = out.split_at_mut(CONNECTED_HEADER_SIZE);
    let n = if let Some(c) = cipher {
        c.current
            .write_message_with_additional_data(nonce, header, payload, body)
            .ok()?
    } else {
        body.get_mut(..payload.len())?.copy_from_slice(payload);
        payload.len()
    };
    Some(CONNECTED_HEADER_SIZE + n)
}
#[derive(Debug)]
pub enum ConnectionState {
    SendingClientHelloPlaintext {
        last_sent_time_ns: u64,
        hello_packet_payload: Vec<u8>,
    },
    SendingClientHello {
        magic1: u64,
        last_sent_time_ns: u64,
        hello_packet_payload: Vec<u8>,
        handshake: snow::HandshakeState,
    },
    SendingServerHelloPlaintext {
        magic2: u64,
        last_sent_time_ns: u64,
        hello_packet_payload: Vec<u8>,
    },
    SendingServerHello {
        cipher: ConnectionCipherTriplet,
        magic1: u64,
        magic2: u64,
        last_sent_time_ns: u64,
        hello_packet_payload: Vec<u8>,
    },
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
    pub cipher: Option<ConnectionCipherTriplet>,
    pub magic1: u64,
    pub magic2: u64,
    pub send_sequence_number: u64,
    pub send_ack_sequence_number: u64,
    pub receive_sequences: crate::sequence::ReceiveSequences,
    target_dup_receive: Option<Box<crate::sequence::ReceiveSequences>>,
    pub last_sent_data_packet: u64,
    pub last_ack_received_time: u64,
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
    loss_episodes: LossEpisodes,
    local_service: LocalService,
    out_share: OutShare,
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
        target_state: Default::default(),
        cipher,
        magic1,
        magic2,
        send_sequence_number: 0,
        send_ack_sequence_number: crate::sequence::ACK_SPACE,
        receive_sequences: Default::default(),
        target_dup_receive: None,
        last_sent_data_packet: 0,
        last_ack_received_time: timestamp_ns,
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
        RTT_mean: u16::MAX,
        RTT_mean_cursor: 0,
        ack_arrival_times: [0; 16],
        ack_pace_estimate: 0,
        packets_waiting_ack_field: [0; PACKETS_WAITING_ACK_WORDS],
        rand_background_bits: None,
        packets_waiting_ack_tail: 0,
        active_send_frontier: 0,
        application_send_frontier: 0,
        current_tu: crate::mtu_recovery::SMALL,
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
        loss_episodes: LossEpisodes::default(),
        local_service: LocalService::default(),
        out_share: OutShare::default(),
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
    #[cfg(feature = "research_target_validation")]
    pub loss_events_gated: u64,
    #[cfg(feature = "research_target_validation")]
    pub loss_events_cut_queue: u64,
    #[cfg(feature = "research_target_validation")]
    pub loss_events_cut_valve: u64,
    pub slipstream: SlipstreamInfo,
    pub category_bonus_messages: u64,
    pub category_bonus_repairs: u64,
    pub event_repair: EventRepairInfo,
    pub budget_base: BudgetBaseInfo,
    pub rand_bg_packets: u64,
    pub rand_bg_lost: u64,
    pub rand_p_ppm: u64,
    pub rand_p_base_ppm: u64,
    pub dup_datagrams: u64,
    pub dup_bytes: u64,
    pub dup_messages: u64,
    pub dup_fallbacks: u64,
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
    pub max_rtt_loss_ppm: u32,
    pub max_rtt_loss_window_packets: u64,
    pub fec_loss_estimate: f64,
    pub fec_last_loss_sample: f64,
    pub spurious_losses: u64,
    pub tu_probes_lost: u64,
    pub test_dropped: u64,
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
    pub max_loop_gap_ns: u64,
    pub loop_gaps_over_1ms: u64,
    pub loop_gaps_over_10ms: u64,
    pub loop_gaps_over_100ms: u64,
    pub recv_queue_dropped_messages: u64,
}
#[derive(Debug, Clone)]
pub struct TestDropSchedule {
    steps: Vec<(u64, u64)>,
    period_ns: Option<u64>,
}
impl TestDropSchedule {
    pub fn parse(spec: &str) -> Option<TestDropSchedule> {
        let mut steps = Vec::new();
        let mut period_ns = None;
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let secs = |t: &str| {
                t.trim()
                    .trim_end_matches('s')
                    .parse::<f64>()
                    .ok()
                    .map(|x| (x * 1e9) as u64)
            };
            if let Some(p) = part.strip_prefix('@') {
                period_ns = Some(secs(p)?.max(1));
                continue;
            }
            let (t, pct) = part.split_once(':')?;
            let pct: f64 = pct.trim().trim_end_matches('%').parse().ok()?;
            steps.push((secs(t)?, (pct * 10_000.0).round().clamp(0.0, 1e6) as u64));
        }
        if steps.is_empty() {
            return None;
        }
        steps.sort();
        Some(TestDropSchedule { steps, period_ns })
    }
    fn from_env() -> Option<TestDropSchedule> {
        let v = std::env::var("STP_TEST_DROP_SCHEDULE").ok()?;
        Some(Self::parse(&v).unwrap_or_else(|| panic!("bad STP_TEST_DROP_SCHEDULE {v:?}")))
    }
    pub fn ppm_at(&self, t_ns: u64) -> u64 {
        let t = match self.period_ns {
            Some(p) => t_ns % p,
            None => t_ns,
        };
        self.steps
            .iter()
            .take_while(|s| s.0 <= t)
            .last()
            .map_or(0, |s| s.1)
    }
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
        } else {
            self.recovery.upward_finished(self.tu_probe_size, false);
            self.recovery
                .upward_failed(self.current_tu, self.tu_probe_size, now);
            self.tu_probe_failed_count = self.tu_probe_failed_count.saturating_add(1);
        }
        self.refresh_tu_startup(now);
    }
    fn downshift_for_recovery(&mut self, copy_pending: bool, now: u64) {
        if copy_pending {
            self.tu_probe_obsolete = true;
            self.deferred_tu = Some(crate::mtu_recovery::SMALL);
        } else {
            self.promote_tu(crate::mtu_recovery::SMALL, now);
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
        self.last_ack_received_time = now;
        self.outage.pending_since_ns = None;
        self.recovery.acknowledged(sequence, now, self.current_tu)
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
        ConnectionState::SendingClientHelloPlaintext { .. } => "SendingClientHelloPlaintext",
        ConnectionState::SendingClientHello { .. } => "SendingClientHello",
        ConnectionState::SendingServerHelloPlaintext { .. } => "SendingServerHelloPlaintext",
        ConnectionState::SendingServerHello { .. } => "SendingServerHello",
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
    connection_receive_limit: usize,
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
    );
}
fn connect_to_endpoint_with_protocols(
    connections_map: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
    my_connect_keypair: &IdentityKeyPair,
    endpoint: &STPAddress,
    send_buffer_params: (u32, u32, u32),
    send_queue_count: usize,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    connection_receive_limit: usize,
    max_message_size: usize,
    application_protocols: &[u64],
) {
    let magic2_block = build_magic2_client_block_with_protocols(application_protocols);
    let Some(receive_reservation) = budget.reserve(RECEIVE_CONNECTION_BYTES) else {
        return;
    };
    assert!(my_connect_keypair.magic1 == endpoint.magic1);
    let connection_state = if my_connect_keypair.magic1 == CONNECT_MAGIC1_PLAIN_TEXT {
        let mut hello_packet_payload = vec![0u8; 6 + 32 + MAGIC2_BLOCK_SIZE];
        store_u48(&mut hello_packet_payload[0..6], my_connect_keypair.magic1);
        assert_eq!(my_connect_keypair.public.len(), 32);
        hello_packet_payload[6..6 + 32].copy_from_slice(&my_connect_keypair.public[..]);
        hello_packet_payload[6 + 32..6 + 32 + MAGIC2_BLOCK_SIZE].copy_from_slice(&magic2_block);
        ConnectionState::SendingClientHelloPlaintext {
            last_sent_time_ns: 0,
            hello_packet_payload,
        }
    } else {
        let mut hello_packet_payload = vec![0u8; 1024];
        store_u48(&mut hello_packet_payload[0..6], my_connect_keypair.magic1);
        let mut handshake = noise_initiator(
            crypto_string_from_connect_magic1(my_connect_keypair.magic1).unwrap(),
            &hello_packet_payload[0..6],
            &my_connect_keypair.private,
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
                connection_receive_limit,
            )
            .with_worker_limit(receive_worker_limit(max_message_size, send_queue_count)),
            creation_time_ns: monotonic_clock_ns(),
            my_ip: Ipv6Addr::UNSPECIFIED,
            my_transport_identity_keypair: my_connect_keypair.clone(),
            two_byte_send_prefix: load_u16(&my_connect_keypair.public[0..2]) << 1,
            other_ip: endpoint.ip,
            other_port: endpoint.port,
            other_transport_identity: endpoint.key.clone(),
            connection_state,
            handshake_hash: [0u8; 64],
            unreliable_send_buffer: SendQueues::new(send_queue_count, send_buffer_params),
            receive_index: ReceiveIndex::default(),
            unreliable_reassembly: ReassemblySlot::new_ring(1024),
            unreliable_fec: FecRecvSlot::new_ring(1024),
        },
    );
}
const VERBOSE: bool = 0 != (1);
macro_rules! pod { ($($item:item)*) => { $(#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)] $item)* }; }
fn segment_reassembly_peak(total: usize) -> usize {
    total
        + total.div_ceil(2)
        + total.min(FEC_SEGMENT_BYTES)
        + 256
        + total.div_ceil(FEC_SEGMENT_BYTES) * 64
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
    last_segment_ns: u64,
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
            last_segment_ns: 0,
        }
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
        if !segment.valid(layout.len)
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
            && segment.valid(message.len())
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
                let part = parts.pop_next();
                self.buf.extend_from_slice(&part);
                bytes -= part.capacity();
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
    block_id: u32,
    data: &[u8],
    done_tx: &std::sync::mpsc::Sender<FecCompletion>,
    workers: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    wake: Option<std::sync::Arc<NetworkWake>>,
) -> Option<(Vec<u8>, crate::receive_memory::Reservation)> {
    use crate::fec::*;
    if matches!(slot.state, FecRecvState::Done) {
        #[cfg(feature = "research_budget_diagnostic")]
        diag::rx_status(3);
        return None;
    }
    slot.blocks_received = slot.blocks_received.saturating_add(1);
    let layout = MessageLayout::new(message_len, block_bytes)?;
    if !valid_fec_symbol(layout, block_id, data.len()) {
        return None;
    }
    if slot
        .params()
        .is_some_and(|p| p != (message_len, block_bytes))
    {
        #[cfg(feature = "research_budget_diagnostic")]
        diag::rx_status(4);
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
            #[cfg(feature = "research_budget_diagnostic")]
            diag::rx_status(5);
            slot.ingress_dropped += 1;
            return None;
        };
        if worker {
            if !budget.acquire_worker() {
                slot.worker_limit_refused = true;
                slot.admission_refused = true;
                #[cfg(feature = "research_budget_diagnostic")]
                diag::rx_status(5);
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
            slot.state = match MessageDecoder::new(message_len, block_bytes) {
                Some(d) => {
                    slot.reservation = Some(reservation);
                    FecRecvState::Inline(Box::new(d))
                }
                None => {
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(8);
                    FecRecvState::Done
                }
            };
        }
    }
    if let FecRecvState::SourceOnly(source) = &mut slot.state {
        if (block_id as usize) < layout.k {
            let Ok((status, fresh)) = source.insert(block_id, data) else {
                #[cfg(feature = "research_budget_diagnostic")]
                diag::rx_status(14);
                return None;
            };
            #[cfg(feature = "research_budget_diagnostic")]
            diag::rx_status(1);
            #[cfg(feature = "research_budget_diagnostic")]
            if !fresh {
                diag::rx_status(9);
            }
            if fresh {
                slot.last_block_ns = monotonic_clock_ns();
            }
            if status == DecodeStatus::Done {
                #[cfg(feature = "research_budget_diagnostic")]
                diag::rx_status(10);
                let message = std::mem::take(&mut source.output);
                slot.state = FecRecvState::Done;
                return Some((message, slot.reservation.take()?));
            }
            return None;
        }
        if source.native_failed {
            #[cfg(feature = "research_budget_diagnostic")]
            diag::rx_status(15);
            slot.ingress_dropped += 1;
            return None;
        }
        let charge = receive_memory_charge(layout, false, 0)?;
        let Some(native_reservation) = budget.reserve(charge) else {
            slot.admission_refused = true;
            #[cfg(feature = "research_budget_diagnostic")]
            diag::rx_status(5);
            slot.ingress_dropped += 1;
            return None;
        };
        let upgraded = source.decoder().and_then(|mut dec| {
            let status = dec.add(block_id, data)?;
            let message = if status == DecodeStatus::Done {
                #[cfg(feature = "research_budget_diagnostic")]
                diag::rx_status(10);
                Some(dec.recover().ok_or(DecodeError::Failed(-1))?)
            } else {
                None
            };
            Ok((dec, message))
        });
        match upgraded {
            Ok((dec, message)) => {
                #[cfg(feature = "research_budget_diagnostic")]
                diag::rx_status(if message.is_some() { 7 } else { 6 });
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
                #[cfg(feature = "research_budget_diagnostic")]
                diag::rx_status(8);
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
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(6);
                    None
                }
                Err(DecodeError::BadBlock) => {
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(14);
                    None
                }
                Ok(DecodeStatus::Done) => {
                    let m = dec.recover();
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(7);
                    #[cfg(feature = "research_budget_diagnostic")]
                    if m.is_none() {
                        diag::rx_status(8);
                    }
                    slot.state = FecRecvState::Done;
                    let r = slot.reservation.take()?;
                    m.map(|m| (m, r))
                }
                Err(DecodeError::Failed(_)) => {
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(8);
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
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(11);
                    slot.last_block_ns = monotonic_clock_ns();
                    slot.recovery_resume_ns = None;
                }
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(12);
                    slot.ingress_dropped += 1
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    #[cfg(feature = "research_budget_diagnostic")]
                    diag::rx_status(13);
                }
            }
            if let Some(active) = job {
                if let Ok((id, block)) = active.rx.try_recv() {
                    match active.decoder.add(id, &block) {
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
            }
            None
        }
        _ => None,
    }
}
// Largest unreliable message a receiver reassembles; a peer sending a bigger one is disconnected. u32 lengths and
// offsets fit 1 GiB; FEC kind 2 partitions it into bounded Wirehair codecs. Both ends need this limit (and kind 2
// support for messages above 64000 packets).
pub const MAX_JUMBOGRAM_LEN: usize = 1 << 30;
#[derive(Default)]
pub struct NetworkThreadPush {
    #[cfg(feature = "research_budget_diagnostic")]
    pub diagnostic_take: bool,
    pub initiate_connections: Vec<STPAddress>,
    pub wanted_connections: Vec<(STPAddress, [u8; 64])>,
    pub send_unreliable: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
}
#[derive(Default)]
pub struct NetworkThreadPull {
    pub exchange_processing_ns: u64,
    #[cfg(feature = "research_budget_diagnostic")]
    pub diagnostic: Option<diag::Capture>,
    pub current_connections: Vec<(STPAddress, [u8; 64])>,
    pub received_unreliable_messages: VecDeque<(ConnectionKey, Vec<u8>)>,
    pub send_unreliable_rejected: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
    pub send_unreliable_oversized: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
    pub send_unreliable_invalid_queue: Vec<(ConnectionKey, usize, Dscp, Vec<u8>)>,
    pub unreliable_send_free_bytes: Vec<(ConnectionKey, usize, u64)>,
    #[cfg(feature = "research_cohort_observer")]
    pub cohort_observation: Vec<(ConnectionKey, crate::cohort_observe::CohortObservation)>,
    pub connection_stats: Vec<(ConnectionKey, ConnectionStats)>,
    pub fec_messages: Vec<(ConnectionKey, crate::fec_adapt::FecMessageInfo)>,
    pub thread_stats: NetworkThreadStats,
}
pub use crate::pump::Pump;
pub(crate) use crate::pump::port::Endpoint;
use crate::pump::port::lockfree::{ConnectFailure, Control, DisconnectReason, Event as RingEvent};
pub use crate::pump::port::lockfree::{LockfreeEndpoint, RingConfig, SendQueueConfig};
use crate::pump::port::lockfree::{NativeEvent, PeerSend};
use crate::pump::port::{Port, Ready as CoreReady};
type SourceAddresses = (Option<Ipv6Addr>, Option<Ipv6Addr>);
#[cfg(test)]
type TuAckTestPacket = (usize, Ipv6Addr, u16, bool, bool, Dscp, u64);
#[cfg(test)]
type TuAckReceiveHook = Box<dyn FnOnce(
    &mut HashMap<ConnectionKey, ConnectionTrackingData>,
    &mut Option<TuAckTestPacket>,
    &mut [u8],
)>;
#[cfg(test)]
thread_local! {
    // Port-scoped one-shot fixture for a datagram retained across owner calls.
    static TU_ACK_RECEIVE_HOOKS: std::cell::RefCell<HashMap<u16, TuAckReceiveHook>> = Default::default();
    static SOURCE_PROBES: std::cell::RefCell<HashMap<u16, (SourceAddresses, usize)>> = Default::default();
    // Narrow test hook for scheduled-restart expiry, not the protocol clock.
    static REFRESH_CLOCKS: std::cell::RefCell<HashMap<u16, u64>> = Default::default();
    static REFRESH_RELEASES: std::cell::RefCell<HashMap<u16, crate::receive_memory::Reservation>> = Default::default();
    // One-shot: the refresh clock advances to this after the tick's expiry, before receive.
    static REFRESH_RECEIVE_CLOCKS: std::cell::RefCell<HashMap<u16, u64>> = Default::default();
}
fn refresh_clock_ns(_port: u16) -> u64 {
    #[cfg(test)]
    if let Some(now) = REFRESH_CLOCKS.with(|clocks| clocks.borrow().get(&_port).copied()) {
        return now;
    }
    monotonic_clock_ns()
}
fn pump_source_addresses(
    socket: &mut SockHandle,
    port: u16,
    bind_ip: Option<std::net::IpAddr>,
) -> SourceAddresses {
    #[cfg(test)]
    if let Some(pair) = SOURCE_PROBES.with(|probes| {
        probes.borrow_mut().get_mut(&port).map(|(pair, calls)| {
            *calls += 1;
            *pair
        })
    }) {
        return pair;
    }
    let routes = udp_probe_source_addresses(*socket);
    refresh_udp_send_source(socket, bind_ip, routes)
}
#[derive(Default)]
struct LocalAddressRefresh {
    observed: SourceAddresses,
    waiting: HashMap<ConnectionKey, (STPAddress, IdentityKeyPair, u64)>,
    retrying: std::collections::HashSet<ConnectionKey>,
}
impl LocalAddressRefresh {
    #[cfg(test)]
    fn observe(
        &mut self,
        pair: SourceAddresses,
        connections: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
        rings: &mut RingState,
    ) -> bool {
        self.observe_at(pair, connections, rings, monotonic_clock_ns())
    }
    fn observe_at(
        &mut self,
        pair: SourceAddresses,
        connections: &mut HashMap<ConnectionKey, ConnectionTrackingData>,
        rings: &mut RingState,
        now: u64,
    ) -> bool {
        fn latch(stored: &mut Option<Ipv6Addr>, lookup: Option<Ipv6Addr>) -> bool {
            let Some(address) = lookup else {
                return false;
            };
            let changed = stored.is_some_and(|old| old != address);
            *stored = Some(address);
            changed
        }
        // Each family's first successful lookup establishes its own baseline.
        // Failure is unknown, not evidence that the last successful source changed.
        let v4_changed = latch(&mut self.observed.0, pair.0);
        let v6_changed = latch(&mut self.observed.1, pair.1);
        if !v4_changed && !v6_changed {
            return false;
        }
        // Save only live associations and locally requested/restarted attempts. An
        // unsolicited incomplete incoming handshake is not a remembered peer.
        for (peer, old) in connections.drain() {
            if old.is_connected()
                || rings.connects.contains_key(&peer)
                || self.retrying.contains(&peer)
            {
                let address = old.address();
                // Native established peers acquire lifecycle ownership at schedule
                // time, including when resources prevent constructing a handshake.
                if rings.peers.contains_key(&peer) {
                    rings
                        .connects
                        .entry(peer)
                        .or_insert_with(|| address.clone());
                }
                let started = if old.is_connected() {
                    now
                } else {
                    old.creation_time_ns
                };
                self.waiting.insert(
                    peer,
                    (address, old.my_transport_identity_keypair.clone(), started),
                );
            }
            // Dropping old also drops candidates, admitted sends, decoder ingress,
            // receive reservations and all cipher/counter state.
        }
        self.retrying.clear();
        let old_peers: Vec<_> = rings.peers.drain().map(|(peer, _)| peer).collect();
        for peer in old_peers {
            let association = rings.close_peer(peer);
            rings.pending.push_back(NativeEvent {
                event: RingEvent::Disconnected {
                    peer,
                    reason: DisconnectReason::NetworkChanged,
                },
                association,
            });
        }
        // Keep pending outbound requests: changing interfaces retries the same
        // logical connect, it is not a timeout or a cancellation.
        true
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
pub struct PumpConfig {
    pub keypairs: Vec<IdentityKeyPair>,
    pub port: u16,
    pub max_pps: Option<u64>,
    pub send_buffer_params: (u32, u32, u32),
    pub max_message_size: usize,
    pub options: NetworkThreadOptions,
}
pub fn new(config: PumpConfig) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        config.keypairs,
        config.port,
        config.max_pps,
        config.send_buffer_params,
        config.max_message_size,
        config.options,
    )
}
pub fn new_pump(
    keys: Vec<IdentityKeyPair>,
    port: u16,
    max_pps: Option<u64>,
    bounds: (u32, u32, u32),
    maximum: usize,
) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(keys, port, max_pps, bounds, maximum, Default::default())
}
pub fn new_pump_with_options(
    keys: Vec<IdentityKeyPair>,
    port: u16,
    max_pps: Option<u64>,
    bounds: (u32, u32, u32),
    maximum: usize,
    options: NetworkThreadOptions,
) -> (Pump, LockfreeEndpoint) {
    let rings = options.rings;
    let send_queue = options.send_queue.clone();
    let (pump, endpoint) =
        new_reference_pump_with_options(keys, port, max_pps, bounds, maximum, options);
    (pump, endpoint.into_rings(rings, send_queue))
}
pub(crate) fn new_reference_pump(
    my_keypairs: Vec<IdentityKeyPair>,
    my_port: u16,
    max_pps: Option<u64>,
    send_buffer_params: (u32, u32, u32),
    max_message_size: usize,
) -> (Pump, Endpoint) {
    new_reference_pump_with_options(
        my_keypairs,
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
    /// supported set. Must contain 1..=32 distinct nonzero IDs. Defaults to Crosslink.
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
    pub record_fec_messages: bool,
    pub record_loss_episodes: bool,
    pub loss_trace: Option<std::path::PathBuf>,
    #[cfg(feature = "research_budget_diagnostic")]
    pub budget_diagnostic: bool,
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
            record_fec_messages: false,
            record_loss_episodes: false,
            loss_trace: None,
            #[cfg(feature = "research_budget_diagnostic")]
            budget_diagnostic: false,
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
    }
    connection
}
/// `max_message_size` is required local application configuration in both directions, clamped to 1 GiB. Oversized
/// submissions return in `send_unreliable_oversized`. Both applications must configure compatible limits; no
/// negotiation is added. Panics synchronously if its receive cap plus bookkeeping cannot fit the budget.
pub(crate) fn new_reference_pump_with_options(
    my_keypairs: Vec<IdentityKeyPair>,
    my_port: u16,
    max_pps: Option<u64>,
    send_buffer_params: (u32, u32, u32),
    max_message_size: usize,
    options: NetworkThreadOptions,
) -> (Pump, Endpoint) {
    assert!(
        validate_application_protocols(&options.application_protocols),
        "application_protocols must contain 1..=32 distinct nonzero IDs"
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
    let connection_receive_limit =
        receive_connection_memory_limit(max_message_size, send_queue_count)
            .expect("receive cap arithmetic overflow");
    assert!(
        connection_receive_limit
            .checked_add(RECEIVE_CONNECTION_BYTES)
            .is_some_and(|n| n <= receive_memory.limit()),
        "max_message_size={max_message_size} with {send_queue_count} queues requires {connection_receive_limit} receive bytes plus connection bookkeeping; process budget is {}",
        receive_memory.limit()
    );
    crate::fec_adapt::initialize_research_policy().expect("invalid transport research policy");
    let cc = crate::ship::CC;
    socket_setup();
    monotonic_clock_setup();
    let socket =
        setup_and_bind_udp_socket_on(my_port, bind_ip).expect("Failed to bind socket, try again.");
    let inner = Port::new(max_message_size, send_queue_count);
    let record_fec_messages = options.record_fec_messages;
    let record_loss_episodes = options.record_loss_episodes;
    let mut loss_trace = options
        .loss_trace
        .as_deref()
        .map(|p| crate::loss_trace::LossTrace::open(p).expect("open loss trace"));
    let thread_inner = inner.clone();
    #[cfg(feature = "research_budget_diagnostic")]
    let diagnostic_enabled = options.budget_diagnostic;
    {
        let exit = NetworkExit(thread_inner.clone());
        #[cfg(feature = "research_budget_diagnostic")]
        diag::enable(diagnostic_enabled);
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
        let fec_workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut fec_sweep_ns = 0;
        let authenticated_peer_liveness =
            crate::ship::policy_var("STP_TV_ALIVE").as_deref() == Ok("1");
        let test_drop_ppm: u64 = std::env::var("STP_TEST_DROP_PPM")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
            .min(1_000_000);
        let mut test_drop_rng: u64 = monotonic_clock_ns() | 1;
        if test_drop_ppm != 0 {
            println!(
                "STP port {my_port}: STP_TEST_DROP_PPM={test_drop_ppm}: dropping that fraction of outgoing data packets (test only)"
            );
        }
        let test_drop_schedule = TestDropSchedule::from_env();
        if let Some(sch) = &test_drop_schedule {
            println!("STP port {my_port}: STP_TEST_DROP_SCHEDULE: {sch:?} (test only)");
        }
        let test_drop_burst: u64 = std::env::var("STP_TEST_DROP_BURST")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(1)
            .max(1);
        let mut test_drop_burst_left = 0u64;
        let test_drop_t0 = monotonic_clock_ns();
        let mut receive_queue_report_time_ns = 0u64;
        let mut thread_stats = NetworkThreadStats::default();
        let mut last_loop_start_ns = 0u64;
        let mut kernel_drops_read_ns = 0u64;
        let mut cpu_read_ns = 0u64;
        let mut network_cpu = (0u64, 0u64);
        let mut connections_map = HashMap::<ConnectionKey, ConnectionTrackingData>::new();
        let mut out_total = OutTotal::default();
        let mut in_total = ReceiveCap::default();
        let mut ready_peers = HashMap::new();
        let mut ring_state = RingState::default();
        let mut replacement_work = ReplacementRate::default();
        let mut replacement_responses = ReplacementRate::default();
        let mut receive_notified = false;
        let mut ready_used = 0usize;
        let mut receive_round = 0usize;
        let mut receiving = true;
        let mut send_keys = VecDeque::<ConnectionKey>::new();
        let mut fec_sweep_keys = VecDeque::<ConnectionKey>::new();
        let mut fec_sweep_root_index = 0usize;
        let mut active_wait = None::<std::time::Instant>;
        let mut wake_hint = Some(std::time::Instant::now());
        let mut pending_receive = None;
        let mut refresh = LocalAddressRefresh::default();
        let mut service_call = 0u64;
        let run = move |mut budget: crate::pump::Deadline| {
            service_call = service_call.wrapping_add(1);
            let service_entered_ns = monotonic_clock_ns();
            // Exactly one fresh observation per public service call, never per loop
            // iteration. Observation/retirement also happens with an expired budget.
            let pair = pump_source_addresses(&mut socket_owner.0, my_port, bind_ip);
            let socket = socket_owner.0;
            let caller_deadline = budget.instant;
            let _owners = (&exit, &socket_owner);
            if refresh.observe_at(
                pair,
                &mut connections_map,
                &mut ring_state,
                refresh_clock_ns(my_port),
            ) {
                receive_queue.messages.clear();
                receive_queue.reservations.clear();
                receive_queue.bytes = 0;
                // Old jobs can finish against the abandoned channel, never against
                // a fresh association. Their guards retain honest memory accounting.
                (fec_done_tx, fec_done_rx) = std::sync::mpsc::channel();
                pending_receive = None;
                send_keys.clear();
                fec_sweep_keys.clear();
                fec_sweep_root_index = 0;
                fec_sweep_ns = 0;
                active_wait = None;
                wake_hint = Some(std::time::Instant::now());
                receive_round = 0;
                receiving = true;
                receive_notified = false;
                ready_peers.clear();
                ready_used = 0;
                thread_inner.transport_ready();
                if thread_inner.native.get().is_some() {
                    ring_state.flush(&thread_inner);
                }
            }
            #[cfg(test)]
            if let Some(hook) = TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().remove(&my_port)) {
                hook(&mut connections_map, &mut pending_receive, &mut packet_memory_encrypted[..]);
            }
            if !budget.work_allowed {
                return wake_hint;
            }
            #[cfg(feature = "research_budget_diagnostic")]
            diag::enable(diagnostic_enabled);
            loop {
                if let Some(until) = active_wait {
                    std::thread::sleep(
                        until
                            .saturating_duration_since(std::time::Instant::now())
                            .min(
                                caller_deadline
                                    .saturating_duration_since(std::time::Instant::now()),
                            ),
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
                let test_drop_ppm = match &test_drop_schedule {
                    Some(sch) => sch.ppm_at(monotonic_clock_ns().saturating_sub(test_drop_t0)),
                    None => test_drop_ppm,
                };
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
                                match control {
                                    Control::Connect(address) => {
                                        let peer = address.connection_key();
                                        if connections_map.contains_key(&peer)
                                            || refresh.waiting.contains_key(&peer)
                                        {
                                            // The existing association/restart owns its lifecycle
                                            // and timers. Still account for this control admission
                                            // through the shared tail below.
                                        } else if let Some(keypair) =
                                            my_keypairs.iter().find(|kp| {
                                                kp.magic1 == address.magic1
                                                    && kp.public != address.key
                                            })
                                        {
                                            connect_to_endpoint_with_protocols(
                                                &mut connections_map,
                                                keypair,
                                                &address,
                                                send_buffer_params,
                                                send_queue_count,
                                                &receive_memory,
                                                connection_receive_limit,
                                                max_message_size,
                                                &application_protocols,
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
                        if my_keypairs.iter().any(|kp| kp.public == w.key) {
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
                        for keypair in &my_keypairs {
                            if w.magic1 == keypair.magic1 {
                                connect_to_endpoint_with_protocols(
                                    &mut connections_map,
                                    keypair,
                                    w,
                                    send_buffer_params,
                                    send_queue_count,
                                    &receive_memory,
                                    connection_receive_limit,
                                    max_message_size,
                                    &application_protocols,
                                );
                                if connections_map.contains_key(&key) {
                                    refresh.retrying.insert(key);
                                }
                                break;
                            }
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
                    #[cfg(feature = "research_budget_diagnostic")]
                    if req.diagnostic_take {
                        resp.diagnostic = diag::take(current_time_now_ns);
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
                        #[cfg(feature = "research_cohort_observer")]
                        {
                            let test_drop_configured =
                                test_drop_ppm != 0 || test_drop_schedule.is_some();
                            resp.cohort_observation = connections_map
                                .iter()
                                .map(|(key, value)| {
                                    (*key, cohort_observation_of(value, test_drop_configured))
                                })
                                .collect();
                        }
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
                                    }
                                    for q in &value.unreliable_send_buffer.queues {
                                        st.slipstream.merge(q.slipstream_info);
                                        st.category_bonus_messages += q.category_bonus_messages;
                                        st.category_bonus_repairs += q.category_bonus_repairs;
                                        st.event_repair.merge(q.event_info());
                                        st.budget_base.merge(*q.budget_sink.lock().unwrap());
                                    }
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
                        if record_fec_messages {
                            for (key, value) in connections_map.iter_mut() {
                                let peak = value.unreliable_send_buffer.queues[0]
                                    .retention_quota
                                    .telemetry
                                    .peak
                                    .load(std::sync::atomic::Ordering::Relaxed);
                                if let Some(rec) = &mut value.unreliable_send_buffer.fec_record {
                                    resp.fec_messages.extend(rec.drain(..).map(|mut m| {
                                        m.peak_retained_source_bytes = peak as u64;
                                        (*key, m)
                                    }));
                                }
                            }
                        }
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
                        );
                        budget.progressed();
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
                        #[cfg(test)]
                        REFRESH_RELEASES.with(|releases| releases.borrow_mut().remove(&my_port));
                    }
                    #[cfg(test)]
                    if let Some(now) =
                        REFRESH_RECEIVE_CLOCKS.with(|clocks| clocks.borrow_mut().remove(&my_port))
                    {
                        REFRESH_CLOCKS.with(|clocks| clocks.borrow_mut().insert(my_port, now));
                    }
                    let mut should_sleep = true;
                    while receiving && receive_round < MAX_RECV_PACKETS_PER_TICK {
                        if budget.expired() {
                            return Some(std::time::Instant::now());
                        }
                        let packet = if let Some(packet) = pending_receive.take() {
                            packet
                        } else {
                            match udp_recv_with_congestion_and_dscp(
                                socket,
                                &mut packet_memory_encrypted[..],
                            ) {
                                Ok(packet) => {
                                    if budget.sampled(packet.6) {
                                        pending_receive = Some(packet);
                                        return Some(std::time::Instant::now());
                                    }
                                    packet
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
                            if let Some(n) = thread_inner.native.get() {
                                if !n.events.has_space() || !ring_state.pending.is_empty() {
                                    n.counters
                                        .inbound_refused_full
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    continue;
                                }
                            }
                            let magic1 = first_six_bytes;
                            if magic1 == CONNECT_MAGIC1_PLAIN_TEXT {
                                for key_i in 0..my_keypairs.len() {
                                    let my_kp = &my_keypairs[key_i];
                                    if my_kp.magic1 == CONNECT_MAGIC1_PLAIN_TEXT {
                                        if buf_len == 6 + 32 + MAGIC2_BLOCK_SIZE {
                                            let client_key = &packet_memory_encrypted[6..6 + 32];
                                            let magic2_block = &packet_memory_encrypted
                                                [6 + 32..6 + 32 + MAGIC2_BLOCK_SIZE];
                                            let Some(chosen_magic2) =
                                                negotiate_magic2_with_protocols(magic2_block, &application_protocols)
                                            else {
                                                break;
                                            };
                                            let connection_key = ConnectionKey {
                                                ip: other_ip_addr,
                                                port: other_port,
                                                key_15_bits: load_u16(&client_key[0..2]) << 1,
                                            };
                                            if let Some(existing_connection) =
                                                connections_map.get_mut(&connection_key)
                                            {
                                                if &existing_connection
                                                    .my_transport_identity_keypair
                                                    == my_kp
                                                    && existing_connection.other_transport_identity
                                                        == client_key
                                                {
                                                    if let ConnectionState::SendingClientHelloPlaintext { last_sent_time_ns, hello_packet_payload } = &mut existing_connection.connection_state {
                                                    if *client_key < *my_kp.public {
                                                        store_u48(&mut packet_memory_send[0..6], 0xffff_ffff_0000 | (load_u16(&my_kp.public[0..2]) << 1) as u64);
                                                        packet_memory_send[6..6+32].copy_from_slice(&my_kp.public[..]);
                                                        packet_memory_send[6+32..6+32+SERVER_HELLO_PAYLOAD_LEN].copy_from_slice(&chosen_magic2.to_le_bytes());
                                                        let hello_packet_payload = Vec::from(&packet_memory_send[0..6+32+SERVER_HELLO_PAYLOAD_LEN]);
                                                        existing_connection.connection_state = ConnectionState::SendingServerHelloPlaintext { magic2: chosen_magic2, last_sent_time_ns: 0, hello_packet_payload };
                                                    } }
                                                }
                                            } else {
                                                // A scheduled outgoing attempt owns this peer until
                                                // construction; do not admit a competing core.
                                                if refresh.waiting.contains_key(&connection_key) {
                                                    break;
                                                }
                                                let Some(receive_reservation) = receive_memory
                                                    .reserve(RECEIVE_CONNECTION_BYTES)
                                                else {
                                                    break;
                                                };
                                                let client_key = Vec::from(client_key);
                                                store_u48(
                                                    &mut packet_memory_send[0..6],
                                                    0xffff_ffff_0000
                                                        | (load_u16(&my_kp.public[0..2]) << 1)
                                                            as u64,
                                                );
                                                packet_memory_send[6..6 + 32]
                                                    .copy_from_slice(&my_kp.public[..]);
                                                packet_memory_send
                                                    [6 + 32..6 + 32 + SERVER_HELLO_PAYLOAD_LEN]
                                                    .copy_from_slice(&chosen_magic2.to_le_bytes());
                                                let hello_packet_payload = Vec::from(
                                                    &packet_memory_send
                                                        [0..6 + 32 + SERVER_HELLO_PAYLOAD_LEN],
                                                );
                                                connections_map.insert(connection_key,
                                                ConnectionTrackingData {
                                                    replacement: None, peer_hello_digest: None, last_hello_work_ns: 0,
                                                    receive_reservation,
                                                    receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&receive_memory, connection_receive_limit).with_worker_limit(receive_worker_limit(max_message_size, send_queue_count)),
                                                    creation_time_ns: monotonic_clock_ns(), my_ip: Ipv6Addr::UNSPECIFIED,
                                                    my_transport_identity_keypair: my_kp.clone(),
                                                    two_byte_send_prefix: load_u16(&my_kp.public[0..2]) << 1,
                                                    other_ip: other_ip_addr, other_port: other_port,
                                                    other_transport_identity: client_key,
                                                    connection_state: ConnectionState::SendingServerHelloPlaintext { magic2: chosen_magic2, last_sent_time_ns: 0, hello_packet_payload },
                                                    handshake_hash: [0u8; 64],
                                                    unreliable_send_buffer: SendQueues::new(send_queue_count, send_buffer_params),
                                                    receive_index: ReceiveIndex::default(),
                unreliable_reassembly: ReassemblySlot::new_ring(1024),
                                                    unreliable_fec: FecRecvSlot::new_ring(1024), }, );
                                            }
                                        }
                                    }
                                }
                            } else if let Some(crypto_string) =
                                crypto_string_from_connect_magic1(magic1)
                            {
                                for key_i in 0..my_keypairs.len() {
                                    let my_kp = &my_keypairs[key_i];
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
                                        let mut new_handshake = noise_responder(
                                            crypto_string,
                                            &packet_memory_encrypted[0..6],
                                            &my_kp.private,
                                        )
                                        .unwrap();
                                        let read_message_maybe = new_handshake.read_message(
                                            &packet_memory_encrypted[6..buf_len],
                                            &mut packet_memory_recv[..],
                                        );
                                        if let Ok(magic2_block_len) = read_message_maybe {
                                            if let Some(client_key) =
                                                new_handshake.get_remote_static()
                                            {
                                                let Some(chosen_magic2) = negotiate_magic2_with_protocols(
                                                    &packet_memory_recv[..magic2_block_len],
                                                    &application_protocols,
                                                ) else {
                                                    break;
                                                };
                                                let connection_key = ConnectionKey {
                                                    ip: other_ip_addr,
                                                    port: other_port,
                                                    key_15_bits: load_u16(&client_key[0..2]) << 1,
                                                };
                                                if let Some(existing_connection) =
                                                    connections_map.get_mut(&connection_key)
                                                {
                                                    if &existing_connection
                                                        .my_transport_identity_keypair
                                                        == my_kp
                                                        && existing_connection
                                                            .other_transport_identity
                                                            == client_key
                                                    {
                                                        if existing_connection.is_connected() {
                                                            existing_connection
                                                                .prepare_replacement(
                                                                    new_handshake,
                                                                    hello_digest,
                                                                    chosen_magic2,
                                                                    timestamp_ns,
                                                                    &receive_memory,
                                                                    connection_receive_limit,
                                                                    max_message_size,
                                                                    send_queue_count,
                                                                    send_buffer_params,
                                                                );
                                                            break;
                                                        }
                                                        if matches!(
                                                            existing_connection.connection_state,
                                                            ConnectionState::SendingClientHello { .. }
                                                        ) {
                                                            existing_connection.peer_hello_digest =
                                                                Some(hello_digest);
                                                        }
                                                        if let ConnectionState::SendingClientHello { magic1, last_sent_time_ns, hello_packet_payload, handshake } = &mut existing_connection.connection_state {
                                                        if *client_key < *my_kp.public {
                                                            let chosen_magic2_bytes = chosen_magic2.to_le_bytes();
                                                            store_u48(&mut packet_memory_send[0..6], 0xffff_ffff_0000 | (load_u16(&my_kp.public[0..2]) << 1) as u64);
                                                            let handshake_size = new_handshake.write_message(&chosen_magic2_bytes, &mut packet_memory_send[6..]).unwrap();
                                                            let hello_packet_payload = Vec::from(&packet_memory_send[0..6+handshake_size]);
                                                            debug_assert!(new_handshake.is_handshake_finished());
                                                            existing_connection.handshake_hash = get_handshake_hash(&new_handshake);
                                                            let cipher = ConnectionCipherTriplet::new_from_old_init_only(new_handshake.into_stateless_transport_mode().expect("Cannot fail given assert above."));
                                                        existing_connection.connection_state = ConnectionState::SendingServerHello { cipher, magic1: *magic1, magic2: chosen_magic2, last_sent_time_ns: 0, hello_packet_payload };
                                                        } }
                                                    }
                                                } else {
                                                    // Keep waiting/core ownership disjoint even if
                                                    // resources free during this receive batch.
                                                    if refresh.waiting.contains_key(&connection_key)
                                                    {
                                                        break;
                                                    }
                                                    let Some(receive_reservation) = receive_memory
                                                        .reserve(RECEIVE_CONNECTION_BYTES)
                                                    else {
                                                        break;
                                                    };
                                                    let client_key = Vec::from(client_key);
                                                    let chosen_magic2_bytes =
                                                        chosen_magic2.to_le_bytes();
                                                    store_u48(
                                                        &mut packet_memory_send[0..6],
                                                        0xffff_ffff_0000
                                                            | (load_u16(&my_kp.public[0..2]) << 1)
                                                                as u64,
                                                    );
                                                    let handshake_size = new_handshake
                                                        .write_message(
                                                            &chosen_magic2_bytes,
                                                            &mut packet_memory_send[6..],
                                                        )
                                                        .unwrap();
                                                    let hello_packet_payload = Vec::from(
                                                        &packet_memory_send[0..6 + handshake_size],
                                                    );
                                                    debug_assert!(
                                                        new_handshake.is_handshake_finished()
                                                    );
                                                    let handshake_hash =
                                                        get_handshake_hash(&new_handshake);
                                                    let cipher = ConnectionCipherTriplet::new_from_old_init_only(new_handshake.into_stateless_transport_mode().expect("Cannot fail given assert above."));
                                                    connections_map.insert(connection_key,
                                                    ConnectionTrackingData {
                                                        replacement: None, peer_hello_digest: Some(hello_digest), last_hello_work_ns: 0,
                                                        receive_reservation,
                                                        receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&receive_memory, connection_receive_limit).with_worker_limit(receive_worker_limit(max_message_size, send_queue_count)),
                                                        creation_time_ns: monotonic_clock_ns(), my_ip: Ipv6Addr::UNSPECIFIED,
                                                        my_transport_identity_keypair: my_kp.clone(),
                                                        two_byte_send_prefix: load_u16(&my_kp.public[0..2]) << 1,
                                                        other_ip: other_ip_addr, other_port: other_port,
                                                        other_transport_identity: client_key,
                                                        connection_state: ConnectionState::SendingServerHello { cipher, magic1, magic2: chosen_magic2, last_sent_time_ns: 0, hello_packet_payload },
                                                        handshake_hash,
                                                        unreliable_send_buffer: SendQueues::new(send_queue_count, send_buffer_params),
                                                    receive_index: ReceiveIndex::default(),
                unreliable_reassembly: ReassemblySlot::new_ring(1024),
                                                        unreliable_fec: FecRecvSlot::new_ring(1024), }, );
                                                }
                                            }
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
                                            Ok(opened) => preopened = Some(opened),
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
                                    ConnectionState::SendingClientHelloPlaintext {
                                        last_sent_time_ns,
                                        hello_packet_payload,
                                    } => {
                                        if first_six_bytes >> 16 == 0xffff_ffff
                                            && buf_len == 6 + 32 + SERVER_HELLO_PAYLOAD_LEN
                                        {
                                            let server_key = &packet_memory_encrypted[6..6 + 32];
                                            if server_key
                                                == existing_connection.other_transport_identity
                                            {
                                                let server_magic2 = load_u64(
                                                    &packet_memory_encrypted[6 + 32..6 + 32 + 8],
                                                );
                                                if !validate_magic2_with_protocols(server_magic2, &application_protocols) {
                                                    break 'conn;
                                                }
                                                if VERBOSE {
                                                    println!(
                                                        "Connected to new server {:?}",
                                                        server_key
                                                    );
                                                }
                                                existing_connection.connection_state =
                                                    new_connected(
                                                        max_pps,
                                                        None,
                                                        CONNECT_MAGIC1_PLAIN_TEXT,
                                                        server_magic2,
                                                        timestamp_ns,
                                                    );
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
                                    ConnectionState::SendingServerHelloPlaintext {
                                        magic2,
                                        last_sent_time_ns,
                                        hello_packet_payload,
                                    } => {
                                        if VERBOSE {
                                            println!(
                                                "Connected to new client {:?}",
                                                existing_connection.other_transport_identity
                                            );
                                        }
                                        existing_connection.connection_state =
                                            new_connected(
                                                max_pps,
                                                None,
                                                CONNECT_MAGIC1_PLAIN_TEXT,
                                                *magic2,
                                                timestamp_ns,
                                            );
                                    }
                                    ConnectionState::SendingServerHello {
                                        cipher,
                                        magic1,
                                        magic2,
                                        last_sent_time_ns,
                                        hello_packet_payload,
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
                                    let tag_len = if state.cipher.is_some() { 16 } else { 0 };
                                    let wire_is_ack = buf_len
                                        == CONNECTED_HEADER_SIZE
                                            + crate::ack::ACK_PAYLOAD_LEN
                                            + tag_len;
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
                                        if epoch != 0 {
                                            break 'conn;
                                        }
                                        payload = &packet_memory_encrypted
                                            [CONNECTED_HEADER_SIZE..buf_len];
                                    }
                                    #[cfg(feature = "research_budget_diagnostic")]
                                    diag::context(
                                        existing_connection.handshake_hash,
                                        &existing_connection.my_transport_identity_keypair.public,
                                        &existing_connection.other_transport_identity,
                                    );
                                    let is_ack = payload.len() == crate::ack::ACK_PAYLOAD_LEN;
                                    if is_ack != wire_is_ack {
                                        break 'conn;
                                    }
                                    state.receive_sequences.authenticated(nonce);
                                    if !state.receive_sequences.commit(nonce) {
                                        #[cfg(feature = "research_budget_diagnostic")]
                                        if !is_ack {
                                            diag::replay(nonce, timestamp_ns, payload);
                                        }
                                        break 'conn;
                                    }
                                    if !is_ack {
                                        state.rx_tracker.on_packet(nonce, &mut state.stats);
                                    }
                                    if payload.len() < MIN_CONNECTED_PAYLOAD
                                        && payload.len() != crate::ack::ACK_PAYLOAD_LEN
                                    {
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
                                            // Positive admission is unique, but PMTU accounting
                                            // retires the ordinary record. Capture exact send time
                                            // and delivered bytes before that retirement.
                                            let retained = state.recovery.startup_receipt(index);
                                            let probe_sent_ns = state.last_sent_tu_probe_time_ns;
                                            small_recovery_proof |=
                                                state.on_positive_receipt(index, timestamp_ns);
                                            if let Some(t) = &mut loss_trace {
                                                t.outcome(
                                                    'A',
                                                    existing_connection.two_byte_send_prefix,
                                                    index,
                                                    timestamp_ns,
                                                );
                                            }
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diag::feedback(
                                                index,
                                                timestamp_ns,
                                                if receipt.is_pending() { 1 } else { 2 },
                                            );
                                            let sent_ns = retained.map_or_else(|| state.send_time(index), |(time, _)| time);
                                            if receipt.is_pending() {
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
                                            && state.current_tu > crate::mtu_recovery::SMALL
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
                                        state.delivery_growth.acknowledged_samples(
                                            timestamp_ns,
                                            (newly_acked_data, delivery_latency_ns),
                                            (shadow_acked_data, shadow_latency_ns),
                                            state.RTT_mean as u64 * 100_000,
                                            1,
                                            state.delivery_allowance(),
                                        );
                                        state.startup_delivered(timestamp_ns, delivered_network_bytes);
                                        state.loss_undo_check(timestamp_ns, &cc);
                                        if data_ack_progress {
                                            let before = state.congestion_event_time_ns;
                                            let context = loss_trace.as_ref().map(|_| {
                                                cc_trace_context(state, timestamp_ns, &cc, max_pps)
                                            });
                                            let cut =
                                                observe_ack_hole(state, timestamp_ns, &cc, max_pps);
                                            drain_accepted_cc_events(
                                                state,
                                                &mut existing_connection.unreliable_send_buffer,
                                            );
                                            if state.congestion_event_time_ns != before {
                                                if let (Some(t), Some((seq, sent)), Some(context)) =
                                                    (&mut loss_trace, cut, context)
                                                {
                                                    t.cut(
                                                        existing_connection.two_byte_send_prefix,
                                                        seq,
                                                        timestamp_ns,
                                                        sent,
                                                        "early",
                                                        context,
                                                    );
                                                }
                                            }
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
                                    while let Some((frame, consumed)) =
                                        read_frame(remaining_payload)
                                    {
                                        remaining_payload = &remaining_payload[consumed..];
                                        #[cfg(feature = "research_budget_diagnostic")]
                                        let mut diagnostic_arrival =
                                            diag::RxGuard::new(&frame, nonce, timestamp_ns);
                                        if matches!(frame, WireFrame::Unknown) {
                                            continue;
                                        }
                                        if !state.admit_application_frame(
                                            &frame, &existing_connection.receive_index,
                                        )
                                        {
                                            state.stats.rx_stale_identity_frames += 1;
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diagnostic_arrival.outcome(3);
                                            continue;
                                        }
                                        if let WireFrame::Whole(data) = frame {
                                            if data.len() > max_message_size {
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
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diagnostic_arrival.outcome(4);
                                            if message_len > max_message_size
                                                || segment.is_some_and(|s| {
                                                    s.total as usize > max_message_size
                                                })
                                            {
                                                if VERBOSE {
                                                    println!(
                                                        "Error, FEC message exceeds local max_message_size ({max_message_size}) from {connection_key:?}. Disconnecting..."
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
                                            let Some(layout) =
                                                wire_fec_layout(message_len, block_bytes)
                                            else {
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
                                                !s.valid(message_len) || s.root == package_id
                                            }) {
                                                continue;
                                            }
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diagnostic_arrival.outcome(5);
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
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diagnostic_arrival.outcome(4);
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
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diagnostic_arrival.outcome(0);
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
                                            #[cfg(feature = "research_budget_diagnostic")]
                                            diagnostic_arrival.outcome(0);
                                            let worker_refused_before = existing_connection
                                                .unreliable_fec[slot_idx]
                                                .worker_limit_refused;
                                            let refused_before = existing_connection.unreliable_fec
                                                [slot_idx]
                                                .admission_refused;
                                            let dropped_before = existing_connection.unreliable_fec
                                                [slot_idx]
                                                .ingress_dropped;
                                            if let Some((message, mut _reservation)) =
                                                fec_receive_block_waking(
                                                    &mut existing_connection.unreliable_fec
                                                        [slot_idx],
                                                    connection_key,
                                                    package_id,
                                                    message_len,
                                                    block_bytes,
                                                    block_id,
                                                    data,
                                                    &fec_done_tx,
                                                    &fec_workers,
                                                    &existing_connection.receive_budget,
                                                    Some(thread_inner.wake.clone()),
                                                )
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
                                                    existing_connection.unreliable_reassembly
                                                        [root_idx]
                                                        .finish_segment(
                                                            segment,
                                                            message,
                                                            _reservation,
                                                        )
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
                                        if frag_offset + frag_len > max_message_size as u64 {
                                            if VERBOSE {
                                                println!(
                                                    "Error, frag_offset + frag_len ({}) exceeds local max_message_size ({max_message_size}) from {connection_key:?}. Disconnecting...",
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
                    if receiving {
                        receiving = false;
                        receive_round = 0;
                        send_keys.extend(connections_map.keys().copied());
                    }
                    if budget.expired() {
                        return Some(std::time::Instant::now());
                    }
                    while !budget.checkpoint() {
                        let Ok(completion) = fec_done_rx.try_recv() else {
                            break;
                        };
                        budget.progressed();
                        let key = completion.connection_key;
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
                                conn.unreliable_reassembly[root_idx].finish_segment(
                                    segment,
                                    message,
                                    _reservation,
                                )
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
                        fec_sweep_keys.extend(connections_map.keys().copied());
                        fec_sweep_ns = current_time_now_ns;
                    }
                    while let Some(key) = fec_sweep_keys.front().copied() {
                        if budget.sampled(monotonic_clock_ns()) {
                            return Some(std::time::Instant::now());
                        }
                        budget.progressed();
                        if let Some(conn) = connections_map.get_mut(&key) {
                            if let ConnectionState::Connected(c) = &mut conn.connection_state {
                                let grace = if c.outage.since_ns.is_some()
                                    || current_time_now_ns.saturating_sub(c.last_ack_received_time)
                                        >= OUTAGE_ACK_SILENCE_NS
                                {
                                    OUTAGE_TIMEOUT_NS
                                } else {
                                    fec_inactive_grace_ns(c.RTT_mean, false)
                                };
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
                        connection_tracking_data.service_replacement(
                            current_time_now_ns,
                            &mut replacement_responses,
                            |ip, port, flight| {
                                udp_send_with_congestion_and_dscp(
                                    socket,
                                    ip,
                                    port,
                                    flight,
                                    Dscp::Af21,
                                    false,
                                )
                            },
                        );
                        let connection_key = &connection_key;
                        let keep = (|| {
                            match &mut connection_tracking_data.connection_state {
                                ConnectionState::SendingClientHelloPlaintext {
                                    last_sent_time_ns,
                                    hello_packet_payload,
                                } => {
                                    return retry_handshake(
                                        connection_tracking_data.creation_time_ns,
                                        last_sent_time_ns,
                                        current_time_now_ns,
                                        30_000_000_000,
                                        || {
                                            udp_send_with_congestion_and_dscp(
                                                socket,
                                                connection_tracking_data.other_ip,
                                                connection_tracking_data.other_port,
                                                &hello_packet_payload,
                                                Dscp::Af21,
                                                false,
                                            )
                                        },
                                    );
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
                                            udp_send_with_congestion_and_dscp(
                                                socket,
                                                connection_tracking_data.other_ip,
                                                connection_tracking_data.other_port,
                                                &hello_packet_payload,
                                                Dscp::Af21,
                                                false,
                                            )
                                        },
                                    );
                                }
                                ConnectionState::SendingServerHelloPlaintext {
                                    magic2: _,
                                    last_sent_time_ns,
                                    hello_packet_payload,
                                } => {
                                    return retry_handshake(
                                        connection_tracking_data.creation_time_ns,
                                        last_sent_time_ns,
                                        current_time_now_ns,
                                        15_000_000_000,
                                        || {
                                            udp_send_with_congestion_and_dscp(
                                                socket,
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
                                } => {
                                    cipher.expire_previous(current_time_now_ns);
                                    return retry_handshake(
                                        connection_tracking_data.creation_time_ns,
                                        last_sent_time_ns,
                                        current_time_now_ns,
                                        15_000_000_000,
                                        || {
                                            udp_send_with_congestion_and_dscp(
                                                socket,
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
                                    #[cfg(feature = "research_budget_diagnostic")]
                                    diag::context(
                                        connection_tracking_data.handshake_hash,
                                        &connection_tracking_data
                                            .my_transport_identity_keypair
                                            .public,
                                        &connection_tracking_data.other_transport_identity,
                                    );
                                    prepare_connected_send_tick(
                                        state,
                                        &mut connection_tracking_data.unreliable_send_buffer,
                                        current_time_now_ns,
                                    );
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
                                            let sent = udp_send_with_congestion_and_dscp(
                                                socket,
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
                                                loss_trace.as_mut(),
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
                                            loss_trace.as_mut(),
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
                                    {
                                        let probe_size =
                                            state.recovery.probe_size(state.current_tu);
                                        let kind = if probe_size == crate::mtu_recovery::SMALL {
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
                                        let sent = udp_send_with_congestion_and_dscp(
                                            socket,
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
                                            loss_trace.as_mut(),
                                        );
                                    }
                                    if state.outage.since_ns.is_some() {
                                        if !send_outage_probe_if_due(
                                            state,
                                            &mut connection_tracking_data.unreliable_send_buffer,
                                            connection_tracking_data.two_byte_send_prefix,
                                            current_time_now_ns,
                                            &mut packet_memory_send[..],
                                            &mut packet_memory_encrypted[..],
                                            loss_trace.as_mut(),
                                            |packet, dscp| udp_send_with_congestion_and_dscp(
                                                socket,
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
                                                    let before = state.congestion_event_time_ns;
                                                    let context = loss_trace.as_ref().map(|_| {
                                                        cc_trace_context(
                                                            state,
                                                            current_time_now_ns,
                                                            &cc,
                                                            max_pps,
                                                        )
                                                    });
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
                                                    if state.congestion_event_time_ns != before {
                                                        if let (Some(t), Some(context)) =
                                                            (&mut loss_trace, context)
                                                        {
                                                            t.cut(
                                                                connection_tracking_data
                                                                    .two_byte_send_prefix,
                                                                state.packets_waiting_ack_tail,
                                                                current_time_now_ns,
                                                                send_time,
                                                                "timeout",
                                                                context,
                                                            );
                                                        }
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
                                                if let Some(t) = &mut loss_trace {
                                                    t.outcome(
                                                        'L',
                                                        connection_tracking_data
                                                            .two_byte_send_prefix,
                                                        state.packets_waiting_ack_tail,
                                                        current_time_now_ns,
                                                    );
                                                }
                                                #[cfg(feature = "research_budget_diagnostic")]
                                                diag::feedback(
                                                    state.packets_waiting_ack_tail,
                                                    current_time_now_ns,
                                                    3,
                                                );
                                                state.declared_lost_field
                                                    [(bit_index / 64) as usize] |=
                                                    1u64 << (bit_index % 64);
                                            }
                                        }
                                        if record_loss_episodes {
                                            let sent_ns =
                                                state.send_time(state.packets_waiting_ack_tail);
                                            let lost = state.declared_lost_field
                                                [(bit_index / 64) as usize]
                                                & (1u64 << (bit_index % 64))
                                                != 0;
                                            if sent_ns != 0 && sent_ns != u64::MAX {
                                                state.loss_episodes.on_packet(
                                                    sent_ns,
                                                    lost,
                                                    state.RTT_mean as u64 * 100_000,
                                                    &mut state.stats,
                                                );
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
                                    state.stats.cc_rate_upps = allowed_bandwidth_upps;
                                    crate::target_validation::risk_rate(
                                        &state.target_state,
                                        if state.delay_quiets_risk(current_time_now_ns) {
                                            0
                                        } else {
                                            allowed_bandwidth_upps
                                        },
                                        state.congestion_event_rate_upps,
                                        cubic_mode,
                                        if state.RTT_mean == u16::MAX {
                                            0
                                        } else {
                                            state.RTT_mean as u64 * 100_000
                                        },
                                    );
                                    if let Some(t) = &mut loss_trace {
                                        let mut context = cc_trace_context(
                                            state,
                                            current_time_now_ns,
                                            &cc,
                                            max_pps,
                                        );
                                        context.pps = allowed_bandwidth_upps as f64 / 1_000_000.0;
                                        t.set_cc(
                                            connection_tracking_data.two_byte_send_prefix,
                                            context,
                                        );
                                    }
                                    let allowed_packets_in_flight = state
                                        .allowed_flight(current_time_now_ns, allowed_bandwidth_upps);
                                    let time_between_sends_ns =
                                        send_interval_ns(allowed_bandwidth_upps);
                                    let mut packet_send_allowance_now = state.startup.pacing.grant(
                                        allowed_bandwidth_upps,
                                        state.current_tu,
                                        current_time_now_ns,
                                        state.is_app_limited,
                                    );
                                    let pacing_first_sequence = state.send_sequence_number;
                                    let local_drops_before = state.stats.local_send_drops;
                                    state.stats.pacing_commanded_packets +=
                                        packet_send_allowance_now;
                                    state.current_tu = state.current_tu.min(
                                        ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE
                                            as u64,
                                    );
                                    if !connection_tracking_data.unreliable_send_buffer.target_copy_pending() && state.send_sequence_number - state.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1 && state.current_tu != ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64 && state.tu_probe_sequence_number == u64::MAX && state.prepare_upward_probe(current_time_now_ns) {
                            let payload_size = state.tu_probe_size as usize - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
                            let null_bytes = [0xffu8; ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE];
                            let virtual_nonce = state.send_sequence_number;
                            let Some(packet_len) = seal_connected_packet(&mut state.cipher, connection_tracking_data.two_byte_send_prefix,
                                virtual_nonce, &null_bytes[..payload_size], &mut packet_memory_encrypted[..], current_time_now_ns) else { return false; };
                            let send_time_ns = udp_send_with_congestion_and_dscp(socket, connection_tracking_data.other_ip, connection_tracking_data.other_port, &packet_memory_encrypted[0..packet_len], Dscp::BestEffort, false);
                            finish_connected_send(state, &mut connection_tracking_data.unreliable_send_buffer,
                                ConnectedSendKind::MtuProbe, send_time_ns, current_time_now_ns, &packet_memory_encrypted[..packet_len],
                                &[], connection_tracking_data.two_byte_send_prefix, loss_trace.as_mut()); }
                                    let payload_size = state.current_tu as usize - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
                                    if !connection_tracking_data
                                        .unreliable_send_buffer
                                        .target_copy_pending()
                                        && state.send_sequence_number
                                            - state.packets_waiting_ack_tail
                                            < PACKETS_WAITING_ACK_CAPACITY - 1
                                        && state.last_sent_data_packet + 15_000_000_000 / 3
                                            < current_time_now_ns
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
                                        let send_time_ns = udp_send_with_congestion_and_dscp(
                                            socket,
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
                                            loss_trace.as_mut(),
                                        );
                                        packet_send_allowance_now =
                                            packet_send_allowance_now.saturating_sub(1);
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
                                            a.set_base_context(
                                                current_time_now_ns,
                                                allowed_bandwidth_upps,
                                                known.then_some(time_to_considered_dropped),
                                            );
                                        }
                                        buf.set_overhead();
                                        if record_fec_messages && buf.fec_record.is_none() {
                                            buf.fec_record = Some(Vec::new());
                                        }
                                        if let Some(t) = &loss_trace {
                                            for q in &mut buf.queues {
                                                if q.slipstream && q.slipstream_trace.is_none() {
                                                    q.slipstream_trace =
                                                        Some(t.slipstream_writer());
                                                }
                                            }
                                        }
                                    }
                                    let mut unreliable_payload_size = 0;
                                    let mut attempted_fill = false;
                                    drain_accepted_cc_events(
                                        state,
                                        &mut connection_tracking_data.unreliable_send_buffer,
                                    );
                                    while state.current_tu as usize == payload_size + total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap()
                            && !budget.expired() && state.send_sequence_number - state.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1 && packet_send_allowance_now > 0 && state.data_pacing_ready(allowed_packets_in_flight) && {
                            attempted_fill = true;
                            connection_tracking_data.unreliable_send_buffer.fec_prepare_packet(state.send_sequence_number);
                            { unreliable_payload_size = connection_tracking_data.unreliable_send_buffer.fill_packet(&mut packet_memory_send[..payload_size]); }
                            unreliable_payload_size > 0 } {
                            // Every datagram with application data is exactly the current TU.
                            assert_eq!(unreliable_payload_size, payload_size, "application data must fill the current TU");
                            let virtual_nonce = state.send_sequence_number;
                            let Some(packet_len) = seal_connected_packet(&mut state.cipher, connection_tracking_data.two_byte_send_prefix,
                                virtual_nonce, &packet_memory_send[..unreliable_payload_size], &mut packet_memory_encrypted[..], current_time_now_ns) else { return false; };
                            should_sleep = false;
                            let test_drop = if test_drop_burst_left > 0 { test_drop_burst_left -= 1; true } else {
                                test_drop_ppm != 0 && {
                                    test_drop_rng ^= test_drop_rng << 13; test_drop_rng ^= test_drop_rng >> 7; test_drop_rng ^= test_drop_rng << 17;
                                    test_drop_rng % 1_000_000 < test_drop_ppm / test_drop_burst
                                } && { test_drop_burst_left = test_drop_burst - 1; true } };
                            if test_drop { state.stats.test_dropped += 1; }
                            let send_time_ns = if test_drop { SendAttempt { attempted_at_ns: monotonic_clock_ns(), error: None } }
                            else { udp_send_with_congestion_and_dscp(socket, connection_tracking_data.other_ip, connection_tracking_data.other_port, &packet_memory_encrypted[0..packet_len], connection_tracking_data.unreliable_send_buffer.last_dscp, false) };
                            budget.sampled(send_time_ns.attempted_at_ns);
                            budget.progressed();
                            finish_connected_send(state, &mut connection_tracking_data.unreliable_send_buffer,
                                ConnectedSendKind::Data, send_time_ns, current_time_now_ns, &packet_memory_encrypted[..packet_len],
                                &packet_memory_send[..unreliable_payload_size], connection_tracking_data.two_byte_send_prefix,
                                loss_trace.as_mut());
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
                                    state.delay.pass_end(
                                        has_data && state.packets_in_flight >= allowed_packets_in_flight,
                                        has_data,
                                    );
                                    state.out_hold_set(
                                        has_data && out_held,
                                        if has_data { out_want } else { 0 },
                                        current_time_now_ns,
                                    );
                                    let eligible = local_service_has_work(has_data, attempted_fill, unreliable_payload_size)
                                        && state.outage.since_ns.is_none()
                                        && state.send_sequence_number - state.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1
                                        && state.packets_in_flight < allowed_packets_in_flight
                                        && state.stats.local_send_drops == local_drops_before;
                                    let pacing_wait = if packet_send_allowance_now > 0
                                        && state.startup.pacing.ready(state.current_tu) {
                                        0
                                    } else { time_between_sends_ns };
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
                            refresh.retrying.remove(connection_key);
                            connections_map.remove(connection_key);
                            ring_state.disconnected(*connection_key, DisconnectReason::TimedOut);
                        }
                    }
                    receiving = true;
                    budget.progressed();
                    if thread_inner.native.get().is_some() {
                        let gone: Vec<_> = ring_state
                            .peers
                            .keys()
                            .chain(ring_state.connects.keys())
                            .copied()
                            .filter(|k| {
                                !connections_map.contains_key(k) && !refresh.waiting.contains_key(k)
                            })
                            .collect();
                        for peer in gone {
                            ring_state.disconnected(peer, DisconnectReason::TimedOut);
                        }
                        ring_state.flush(&thread_inner);
                    }
                    if thread_inner
                        .ready
                        .enabled
                        .load(std::sync::atomic::Ordering::Acquire)
                    {
                        let mut connected = 0;
                        let mut changed = false;
                        let mut used = 0usize;
                        for (key, conn) in &connections_map {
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
                        for (_, _, started) in refresh.waiting.values() {
                            include(started.saturating_add(30_000_000_000));
                        }
                        let mut active_retry = false;
                        for conn in connections_map.values() {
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
                                    if needs_active_retry(
                                        c,
                                        conn.unreliable_send_buffer.has_unsent_data(),
                                    ) {
                                        active_retry = true;
                                        include(now.saturating_add(ACTIVE_RETRY_NS));
                                    } else {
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
                                    if !conn.unreliable_send_buffer.target_copy_pending()
                                    && c.send_sequence_number - c.packets_waiting_ack_tail < PACKETS_WAITING_ACK_CAPACITY - 1
                                    && c.current_tu != ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE as u64
                                    && c.tu_probe_sequence_number == u64::MAX {
                                    include(c.upward_probe_deadline(now)); }
                                }
                                ConnectionState::SendingClientHelloPlaintext {
                                    last_sent_time_ns,
                                    ..
                                }
                                | ConnectionState::SendingClientHello {
                                    last_sent_time_ns, ..
                                } => {
                                    include(last_sent_time_ns.saturating_add(2_500_000_001));
                                    include(conn.creation_time_ns.saturating_add(30_000_000_001));
                                }
                                ConnectionState::SendingServerHelloPlaintext {
                                    last_sent_time_ns,
                                    ..
                                }
                                | ConnectionState::SendingServerHello {
                                    last_sent_time_ns, ..
                                } => {
                                    include(last_sent_time_ns.saturating_add(2_500_000_001));
                                    include(conn.creation_time_ns.saturating_add(15_000_000_001));
                                }
                            }
                        }
                        wake_hint = Some(
                            std::time::Instant::now()
                                + std::time::Duration::from_nanos(deadline.saturating_sub(now)),
                        );
                        if active_retry {
                            active_wait = Some(
                                std::time::Instant::now()
                                    + std::time::Duration::from_nanos(ACTIVE_RETRY_NS),
                            );
                            wake_hint = active_wait;
                        } else if !thread_inner.has_request() {
                            thread_inner.wake.wait(
                                socket,
                                std::time::Duration::from_nanos(deadline.saturating_sub(now)).min(
                                    caller_deadline
                                        .saturating_duration_since(std::time::Instant::now()),
                                ),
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
pub fn get_handshake_hash(handshake: &snow::HandshakeState) -> [u8; 64] {
    let handshake_hash_slice = handshake.get_handshake_hash();
    assert!(handshake_hash_slice.len() <= 64);
    let mut handshake_hash = [0u8; 64];
    handshake_hash[..handshake_hash_slice.len()].copy_from_slice(handshake_hash_slice);
    handshake_hash
}
use crate::helpers::*;
pub use crate::native_sockets::Dscp;
use crate::native_sockets::*;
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
        self.next_probe_ns = now.saturating_add(self.probe_interval_ns);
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
    trace: Option<&mut crate::loss_trace::LossTrace>,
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
    let mut kind = if probe_size == crate::mtu_recovery::SMALL {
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
        trace,
    );
    true
}

// Finalize probes which can no longer prove resumption without feeding CC loss.
fn drain_outage_until(
    state: &mut ConnectionStateConnected, buf: &mut SendQueues, until: u64,
    now: u64, prefix: u16, mut trace: Option<&mut crate::loss_trace::LossTrace>,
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
                if let Some(t) = trace.as_deref_mut() {
                    t.outcome('L', prefix, seq, now);
                }
                #[cfg(feature = "research_budget_diagnostic")]
                diag::feedback(seq, now, 4);
            } else {
                state.stats.tu_probes_lost += 1;
            }
        }
        state.packets_waiting_ack_field[(bit / 64) as usize] &= !(1 << (bit % 64));
        drain_accepted_cc_events(state, buf);
        state.recovery.packet_finalized(seq, lost);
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
    trace: Option<&mut crate::loss_trace::LossTrace>,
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
    drain_outage_until(state, buf, state.send_sequence_number, now, prefix, trace);
    state.tu_probe_sequence_number = u64::MAX;
    state.recovery.startup_cancel();
    state.ecn_congestion_received = false;
    state.loss_count_in_window = 0;
    state.stats.cc_rate_upps = 0;
    println!(
        "research outage entered at {} ns after {} ms ACK silence",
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
        let policy = buf.fec_adaptive.as_ref().unwrap().policy;
        let mut fresh = crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, now);
        fresh.policy = policy;
        buf.fec_adaptive = Some(fresh);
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
        "research outage resumed after {} ms at {} pps",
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
    buf.p4_service(now, state.p4_forget_hold_ns());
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
            q.fec_send_slot.is_some() || q.fec_suspended.is_some() || !q.fec_retained.is_empty()
        })
        && !state.recovery.assessment_unresolved()
        && !state.recovery.geometry_guard_active()
        && state.deferred_tu.is_none()
        && state.tu_probe_sequence_number == u64::MAX
}
#[cfg(feature = "research_cohort_observer")]
fn cohort_observation_of(
    t: &ConnectionTrackingData,
    test_drop_configured: bool,
) -> crate::cohort_observe::CohortObservation {
    let connected = match &t.connection_state {
        ConnectionState::Connected(c) => Some(c),
        _ => None,
    };
    cohort_observation_parts(
        &t.unreliable_send_buffer,
        connected,
        &t.handshake_hash,
        test_drop_configured,
    )
}
#[cfg(feature = "research_cohort_observer")]
fn cohort_observation_parts(
    buf: &SendQueues,
    connected: Option<&ConnectionStateConnected>,
    handshake_hash: &[u8; 64],
    test_drop_configured: bool,
) -> crate::cohort_observe::CohortObservation {
    use crate::cohort_observe::{
        CohortObservation, QueueObservation, ThreadSendCounters, next_service_seq,
    };
    let queues = buf
        .queues
        .iter()
        .map(|q| QueueObservation {
            queue_bytes_filled: q.queue_bytes_filled as u64,
            message_queue_len: q.message_queue.len() as u64,
            partial_send_slot: q.partial_send_slot.is_some(),
            fec_send_slot: q.fec_send_slot.is_some(),
            fec_suspended: q.fec_suspended.is_some(),
            segmented_send: q.segmented_send.is_some(),
            interleave_parked_len: q.interleave_parked.len() as u64,
            rescue_ready_count: q.rescue_ready_count as u64,
            rescue_ready_len: q.rescue_ready.len() as u64,
            p4_open: q.p4_open,
            p4_closing: q.p4_closing,
            p4_tail_refreshed: q.p4_tail_refreshed,
            fec_rescue_package: q.fec_rescue_package.is_some(),
            fec_retained_len: q.fec_retained.len() as u64,
        })
        .collect();
    let mut o = CohortObservation {
        queues,
        test_drop_configured,
        handshake_prefix: u64::from_le_bytes(handshake_hash[..8].try_into().unwrap()),
        ..Default::default()
    };
    if let Some(c) = connected {
        o.connected = true;
        // Only an intentional whole-packet duplication copy can remain pending.
        o.pending_send = buf.target_copy_pending();
        o.pending_send_kind = buf
            .target_copy_pending()
            .then_some(ConnectedSendKind::Data as u8);
        o.send_sequence_number = c.send_sequence_number;
        o.last_sent_data_packet = c.last_sent_data_packet;
        o.test_dropped = c.stats.test_dropped;
    }
    o.thread = ThreadSendCounters::read();
    o.service_seq = next_service_seq();
    o.observed_ns = monotonic_clock_ns();
    o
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
    trace: Option<&mut crate::loss_trace::LossTrace>,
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
    #[cfg(feature = "research_cohort_observer")]
    crate::cohort_observe::observe_commit(kind as usize, bytes);
    commit_connected_send(
        state,
        buf,
        kind,
        attempt.attempted_at_ns,
        bytes.len(),
        plaintext,
        prefix,
        trace,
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
    mut trace: Option<&mut crate::loss_trace::LossTrace>,
) {
    let startup = &mut state.startup;
    let exempt = startup.pacing.charge(state.current_tu, len as u64, kind == ConnectedSendKind::Data);
    state.stats.network_maintenance_exempt_bytes = state.stats.network_maintenance_exempt_bytes.saturating_add(exempt);
    if kind != ConnectedSendKind::Ack {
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
        #[cfg(feature = "research_budget_diagnostic")]
        diag::tx(seq, sent, plaintext);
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
        drain_outage_until(state, buf, until, sent, prefix, trace.as_deref_mut());
        state.outage.record_probe(seq, sent);
        if kind == ConnectedSendKind::Outage {
            state.recovery.scheduled_probe_sent(sent, len as u64, false);
        }
        state.outage.probe_sent(sent);
    }
    if matches!(kind, ConnectedSendKind::Data | ConnectedSendKind::Outage) {
        if let Some(t) = trace {
            t.sent(prefix, seq, sent, plaintext);
        }
    }
    state.last_sent_data_packet = sent;
    state.packets_in_flight += 1;
    state.stats.packets_sent += 1;
    state.stats.bytes_sent += len as u64;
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
fn cc_trace_context(
    state: &ConnectionStateConnected,
    now: u64,
    cc: &CongestionPolicy,
    max_pps: Option<u64>,
) -> crate::loss_trace::CcContext {
    let rtt_ns = state.RTT_mean as u64 * 100_000;
    let k = curve_k_ns(cc, state.RTT_mean);
    let age = if state.is_app_limited {
        state.app_limit_time_offset
    } else {
        now.saturating_sub(state.congestion_event_time_ns)
    };
    let (rate, mode) = state_rate(state, age, k, cc);
    let capped = |r: u64| {
        state
            .delivery_growth
            .bound(local_rate_limit(r.max(1), max_pps))
    };
    let rate = capped(rate);
    let next = capped(
        state_rate(
            state,
            age.saturating_add(1_000_000),
            k,
            cc,
        )
        .0,
    );
    crate::loss_trace::CcContext {
        pps: rate as f64 / 1_000_000.0,
        slope_ppsps: if state.is_app_limited {
            0.0
        } else {
            next.saturating_sub(rate) as f64 / 1000.0
        },
        rtt_ns,
        feedback_ns: rtt_ns
            .saturating_add((rtt_ns / 16).max(1_000_000))
            .saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000),
        mode: if state.stats.cc_local_service_limited { 'L' } else if state.is_app_limited { 'A' } else { mode },
    }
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
    // Retract synthetic startup credit on the cut that exits startup only.
    // Ordinary-mode cuts must not mistake app-limited evidence for capacity.
    if state.startup_active() {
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
fn push_accepted_cc_event(state: &mut ConnectionStateConnected, e: AcceptedCcEvent) {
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
        }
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
    ) {
        let start = self.fresh.start_ns;
        if self
            .fresh
            .acknowledged(now, fresh.0, fresh.1, rtt_ns, floor, allowance)
        {
            self.receipt_not_before_ns = start;
        }
        self.shadow
            .acknowledged(now, shadow.0, shadow.1, rtt_ns, floor, allowance);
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
    // Retract synthetic startup credit on the cut that exits startup only.
    // Ordinary-mode cuts must not mistake app-limited evidence for capacity.
    if state.startup_active() {
        discovered = discovered.min(state.delivery_growth.ceiling());
    }
    // The send rate can stand above what the path delivered: the anchor is at most the acknowledged rate.
    if let Some(capacity) = state.ack_capacity.capacity_upps() {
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
#[derive(Debug, Default)]
struct LossEpisodeBucket {
    start_ns: u64,
    packets: u64,
    lost: u64,
}
#[derive(Debug, Default)]
struct LossEpisodes {
    buckets: [LossEpisodeBucket; 4],
    initialized: bool,
}
impl LossEpisodes {
    fn on_packet(&mut self, sent_ns: u64, lost: bool, rtt_ns: u64, stats: &mut ConnectionStats) {
        let rtt_ns = rtt_ns.max(100_000);
        if !self.initialized {
            for (i, b) in self.buckets.iter_mut().enumerate() {
                b.start_ns = sent_ns + i as u64 * rtt_ns / 4;
            }
            self.initialized = true;
        }
        for b in &mut self.buckets {
            if sent_ns < b.start_ns {
                continue;
            }
            if sent_ns - b.start_ns >= rtt_ns {
                if b.packets >= 8 {
                    let ppm = (b.lost * 1_000_000 / b.packets) as u32;
                    if ppm > stats.max_rtt_loss_ppm {
                        stats.max_rtt_loss_ppm = ppm;
                        stats.max_rtt_loss_window_packets = b.packets;
                    }
                }
                b.start_ns += ((sent_ns - b.start_ns) / rtt_ns) * rtt_ns;
                b.packets = 0;
                b.lost = 0;
            }
            b.packets += 1;
            b.lost += u64::from(lost);
        }
    }
}

#[cfg(test)]
#[path = "magic2_tests.rs"]
mod magic2_tests;
#[path = "delay_response.rs"]
mod delay_response;
use delay_response::*;
#[path = "regrowth.rs"]
mod regrowth;
use regrowth::*;
#[path = "loss_undo.rs"]
mod loss_undo;
use loss_undo::*;
#[path = "ack_capacity.rs"]
mod ack_capacity;
use ack_capacity::*;
#[path = "local_service.rs"]
mod local_service;
use local_service::*;
#[path = "rate_cap.rs"]
mod rate_cap;
pub use rate_cap::RateLimits;
use rate_cap::*;
#[cfg(test)]
#[path = "rate_cap_tests.rs"]
mod rate_cap_tests;
pub use local_service::{LOCAL_SERVICE_LATE_CALL, LOCAL_SERVICE_WORK};
#[cfg(test)]
#[path = "local_service_tests.rs"]
mod local_service_tests;
#[cfg(test)]
#[path = "local_service_compat_tests.rs"]
mod local_service_compat_tests;
#[cfg(test)]
#[path = "startup_tests.rs"]
mod startup_tests;
#[cfg(test)]
#[path = "replacement_tests.rs"]
mod replacement_tests;
#[cfg(test)]
#[path = "p4_forget_tests.rs"]
mod p4_forget_tests;

#[cfg(test)]
#[path = "send_lane_tests.rs"]
mod send_lane_tests;

#[cfg(test)]
#[path = "worker_originals_integration_tests.rs"]
mod worker_originals_integration_tests;

#[cfg(test)]
mod send_error_tests {
    use super::*;

    fn connected() -> ConnectionStateConnected {
        let ConnectionState::Connected(state) =
            new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, 1)
        else {
            unreachable!()
        };
        state
    }

    fn attempt(time: u64, error: Option<i32>) -> SendAttempt {
        SendAttempt {
            attempted_at_ns: time,
            error,
        }
    }

    fn send(
        state: &mut ConnectionStateConnected,
        buf: &mut SendQueues,
        kind: ConnectedSendKind,
        time: u64,
        error: Option<i32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let nonce = if kind == ConnectedSendKind::Ack {
            state.reserve_ack_nonce().unwrap()
        } else {
            state.send_sequence_number
        };
        let mut bytes = vec![0; payload.len() + 22];
        let len =
            seal_connected_packet(&mut state.cipher, 2, nonce, payload, &mut bytes, time).unwrap();
        bytes.truncate(len);
        finish_connected_send(
            state,
            buf,
            kind,
            attempt(time, error),
            time,
            &bytes,
            payload,
            2,
            None,
        );
        bytes
    }

    const NOISE: u64 = CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b;

    #[test]
    fn idle_tu_blackhole_recovers_without_application_traffic_rtt_matrix() {
        for rtt in [10_000_000, 100_000_000, 500_000_000, 2_000_000_000] {
          for idle_backoff in [false, true] {
            let (mut state, mut buf) = idle_peer();
            state.RTT_mean = (rtt / 100_000) as u16;
            let mut now = 1_000_000_000_000;
            // Reach steady healthy idle at the 5s cap with both estimators warm.
            for seq in 0..64 {
                let size = state.recovery.probe_size(state.current_tu);
                state.recovery.sent(seq, size, now, false, true);
                state.recovery.scheduled_probe_sent(now, size, true);
                state.on_positive_receipt(seq, now + rtt);
                state.loss_timer.observe(rtt);
                now = state.recovery.next_probe.max(now + rtt + 1);
            }
            state.send_sequence_number = 64;
            state.packets_waiting_ack_tail = 64;
            state.recovery.next_probe = now;
            let start = now;
            // (nonce, send time, bytes, acknowledged, finalized)
            let mut packets: Vec<(u64, u64, u64, bool, bool)> = Vec::new();
            let mut downshift = None;
            let mut first_failure = None;
            let mut first_loss = None;
            while now <= start + 60_000_000_000 {
                for p in &mut packets {
                    if p.2 == 512 && !p.3 && now >= p.1 + rtt {
                        p.3 = true;
                        if state.on_positive_receipt(p.0, now) {
                            state.downshift_for_recovery(false, now);
                            downshift = Some(now - start);
                            break;
                        }
                    }
                }
                if downshift.is_some() { break; }
                let timeout = state.loss_timer.timeout_ns(rtt,
                    now.saturating_sub(state.last_ack_received_time), &crate::ship::CC);
                // Same ordered native finalization threshold, no new health age.
                for p in &mut packets {
                    if p.4 { continue; }
                    if p.3 || now.saturating_sub(p.1) >= timeout {
                        if !p.3 { first_loss.get_or_insert(now); }
                        state.recovery.packet_finalized(p.0, !p.3);
                        p.4 = true;
                        state.packets_waiting_ack_tail = p.0 + 1;
                    } else { break; }
                }
                if now >= state.recovery.next_probe {
                    let seq = state.send_sequence_number;
                    let size = state.recovery.probe_size(state.current_tu);
                    let kind = if size == 512 { ConnectedSendKind::Reachability }
                        else { ConnectedSendKind::ReachabilityCurrent };
                    send(&mut state, &mut buf, kind, now, None, &vec![0xff; size as usize - 6]);
                    if size > 512 { first_failure.get_or_insert(now); }
                    if !idle_backoff {
                        state.recovery.scheduled_probe_sent(now, size, false);
                    }
                    packets.push((seq, now, size, false, false));
                }
                now += 1_000_000;
            }
            let elapsed = downshift.expect("no actual downshift");
            println!("idle TU blackhole RTT={}ms backoff={} path={}ms failed_send={}ms loss_decision={}ms",
                rtt / 1_000_000, idle_backoff, elapsed / 1_000_000,
                (start + elapsed - first_failure.unwrap()) / 1_000_000,
                (start + elapsed - first_loss.unwrap()) / 1_000_000);
            assert_eq!(state.current_tu, 512, "RTT {rtt}: no actual downshift");
            assert!(elapsed <= 30_000_000_000);
          }
        }
    }

    fn idle_peer() -> (ConnectionStateConnected, SendQueues) {
        let mut state = connected();
        state.current_tu = 1452;
        state.recovery.startup_cancel();
        (state, SendQueues::new(1, (100_000, 4096, 65536)))
    }

    fn idle_probe(state: &mut ConnectionStateConnected, buf: &mut SendQueues) -> u64 {
        let now = state.recovery.next_probe;
        let size = state.recovery.probe_size(state.current_tu);
        let kind = if size == 512 { ConnectedSendKind::Reachability }
            else { ConnectedSendKind::ReachabilityCurrent };
        send(state, buf, kind, now, None, &vec![0xff; size as usize - 6]);
        state.recovery.next_probe - now
    }

    #[test]
    fn idle_generic_commits_back_off_despite_protocol_flight_and_keepalive_gate() {
        let (mut state, mut buf) = idle_peer();
        for delay in [250_000_000, 500_000_000, 1_000_000_000,
            2_000_000_000, 4_000_000_000, 5_000_000_000, 5_000_000_000]
        {
            assert!(generic_probe_idle(&state, &buf));
            assert_eq!(idle_probe(&mut state, &mut buf), delay);
            // Generic send is processed before the strict >5s keepalive gate.
            assert!(state.recovery.next_probe <= state.last_sent_data_packet + 5_000_000_000);
        }
        assert_eq!(state.application_send_frontier, 0);
        assert!(state.packets_in_flight > 0);
    }

    #[test]
    fn idle_ack_probe_and_keepalive_do_not_reset_but_data_send_does() {
        let (mut state, mut buf) = idle_peer();
        for _ in 0..6 { idle_probe(&mut state, &mut buf); }
        let last = state.last_sent_data_packet;
        send(&mut state, &mut buf, ConnectedSendKind::Ack, last + 1, None, &[]);
        send(&mut state, &mut buf, ConnectedSendKind::Keepalive, last + 2, None, &[0xff; 1446]);
        assert!(generic_probe_idle(&state, &buf));
        assert_eq!(idle_probe(&mut state, &mut buf), 5_000_000_000);
        let last = state.last_sent_data_packet;
        send(&mut state, &mut buf, ConnectedSendKind::Data, last + 1, None, &[1, 0, 0]);
        assert_eq!(state.recovery.next_probe, last + 250_000_000);
        assert_eq!(state.application_send_frontier, state.send_sequence_number);
        assert!(!generic_probe_idle(&state, &buf));
        // Application flight keeps the ordinary cadence, not generic flight.
        assert_eq!(idle_probe(&mut state, &mut buf), 250_000_000);
        state.packets_waiting_ack_tail = state.send_sequence_number;
        assert!(generic_probe_idle(&state, &buf));
        assert_eq!(idle_probe(&mut state, &mut buf), 250_000_000);
    }

    #[test]
    fn idle_receive_recognized_frames_reset_before_message_completion() {
        for kind in 1..=6 {
            let (mut state, mut buf) = idle_peer();
            for _ in 0..6 { idle_probe(&mut state, &mut buf); }
            let last = state.last_sent_data_packet;
            // These are parser-valid kinds, including zero-length whole messages.
            let len = match kind { 1 => 0, 2 | 3 => 12, 4 | 5 => 18, _ => 34 };
            let mut payload = vec![0; 3 + len];
            payload[0] = kind;
            payload[1..3].copy_from_slice(&(len as u16).to_le_bytes());
            let (frame, _) = read_frame(&payload).unwrap();
            let stale = ReceiveIndex { floor: 1, ..Default::default() };
            assert_eq!(state.admit_application_frame(&frame, &stale), kind == 1);
            assert_eq!(state.recovery.next_probe, last + 250_000_000);
            assert_eq!(idle_probe(&mut state, &mut buf), 250_000_000);
        }
        let (mut state, mut buf) = idle_peer();
        for _ in 0..6 { idle_probe(&mut state, &mut buf); }
        assert!(read_frame(&[255; 512]).is_none());
        let (unknown, _) = read_frame(&[42, 0, 0]).unwrap();
        state.observe_application_frame(&unknown);
        assert_eq!(idle_probe(&mut state, &mut buf), 5_000_000_000);
    }

    #[test]
    fn idle_pending_work_size_recovery_and_outage_keep_active_cadence() {
        let (mut state, mut buf) = idle_peer();
        buf.submit_messages(0, vec![b"pending".to_vec()]);
        assert!(!generic_probe_idle(&state, &buf));
        for _ in 0..8 { assert_eq!(idle_probe(&mut state, &mut buf), 250_000_000); }
        let (mut state, mut buf) = idle_peer();
        state.deferred_tu = Some(1204);
        assert!(!generic_probe_idle(&state, &buf));
        state.deferred_tu = None;
        state.tu_probe_sequence_number = 0;
        assert!(!generic_probe_idle(&state, &buf));
        state.tu_probe_sequence_number = u64::MAX;
        state.recovery = crate::mtu_recovery::Recovery::new_connection(1, 9216);
        assert!(!generic_probe_idle(&state, &buf));
        state.recovery.startup_cancel();
        for _ in 0..6 { idle_probe(&mut state, &mut buf); }
        let now = 100_000_000_000;
        enter_outage(&mut state, &mut buf, now, 2, None);
        assert!(!generic_probe_idle(&state, &buf));
        // Even a resume before the first outage probe clears the old idle stage.
        resume_outage(&mut state, &mut buf, &mut [], now + 1, None);
        assert_eq!(state.recovery.next_probe, now + 1 + 250_000_000);
        buf.submit_messages(0, vec![b"pending after resume".to_vec()]);
        prepare_connected_send_tick(&mut state, &mut buf, now + 1);
        state.observe_application_frame(&WireFrame::Whole(b"received after resume"));
        assert_eq!(state.recovery.next_probe, now + 1 + 250_000_000);
        assert_eq!(idle_probe(&mut state, &mut buf), 250_000_000);
        enter_outage(&mut state, &mut buf, now + 1_000_000_000, 2, None);
        assert_eq!(idle_probe(&mut state, &mut buf), 250_000_000);
    }

    #[test]
    fn idle_tolerated_local_drop_consumes_backoff_slot() {
        let (mut state, mut buf) = idle_peer();
        for _ in 0..6 { idle_probe(&mut state, &mut buf); }
        let now = state.recovery.next_probe;
        send(&mut state, &mut buf, ConnectedSendKind::Reachability, now, Some(11), &[0xff; 506]);
        assert_eq!(state.recovery.next_probe, now + 5_000_000_000);
        assert_eq!(state.recovery.probe_size(state.current_tu), state.current_tu);
    }

    #[test]
    fn outage_shared_probe_schedule_and_alternation_for_120_seconds() {
        let base = 1_000_000_000_000;
        let mut state = connected();
        state.current_tu = 1452;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        enter_outage(&mut state, &mut buf, base, 2, None);
        // Identical offsets and sizes in the Brevis connection test.
        let times = [0, 250_000_000, 750_000_000, 1_750_000_000,
            3_750_000_000, 7_650_000_000, 11_550_000_000];
        let mut now = base;
        let mut count = 0;
        while now < base + OUTAGE_TIMEOUT_NS {
            if count < times.len() { assert_eq!(now - base, times[count]); }
            assert!(state.outage.probe_due(now));
            let bytes = state.recovery.probe_size(state.current_tu);
            assert_eq!(bytes, if count % 2 == 0 { 512 } else { 1452 });
            let kind = if bytes == 512 { ConnectedSendKind::Reachability }
                else { ConnectedSendKind::ReachabilityCurrent };
            send(&mut state, &mut buf, kind, now, None, &vec![0xff; bytes as usize - 6]);
            let next = state.outage.next_probe_ns;
            let gap = next - now;
            assert_eq!(gap, (250_000_000u64 << count.min(4)).min(OUTAGE_MAX_PROBE_NS));
            assert!(gap <= 4_000_000_000);
            assert!(!state.outage.probe_due(next - 1));
            if gap > crate::mtu_recovery::PERIOD {
                assert_eq!(state.recovery.next_probe, now + crate::mtu_recovery::PERIOD);
                assert!(!state.outage.probe_due(now + crate::mtu_recovery::PERIOD));
            }
            now = next;
            count += 1;
        }
        assert_eq!(count, 34);
        assert!(OutageState::expired(base + OUTAGE_TIMEOUT_NS, base));
    }

    #[test]
    fn outage_send_path_cadence_be_and_current_tu_alternation() {
        // Exercise the same construction/seal/attempt/commit path used by Pump.
        // Only socket IO is replaced; no helper-level synthetic send() calls.
        for magic in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
            for previous_small in [false, true] {
                let base = 1_000_000_000_000;
                let (mut state, mut peer_cipher) = profile(magic);
                state.current_tu = 1452;
                if previous_small {
                    state.recovery.scheduled_probe_sent(base - 250_000_000, 512, false);
                }
                let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
                enter_outage(&mut state, &mut buf, base, 2, None);
                let mut plain = [0; 9216];
                let mut wire = [0; 9216];
                let mut opened = [0; 9216];
                let offsets = [0, 250_000_000, 750_000_000, 1_750_000_000,
                    3_750_000_000, 7_650_000_000, 11_550_000_000];
                let mut now = base;
                let mut count = 0;
                while now < base + OUTAGE_TIMEOUT_NS {
                    if count < offsets.len() { assert_eq!(now - base, offsets[count]); }
                    // A TU change must affect the very next current-size slot.
                    if count == 5 { state.current_tu = 1204; }
                    let large = (count % 2 == 1) != previous_small;
                    let expected = if large { state.current_tu } else { 512 };
                    let seq = state.send_sequence_number;
                    let mut attempts = 0;
                    assert!(send_outage_probe_if_due(&mut state, &mut buf, 2, now,
                        &mut plain, &mut wire, None, |packet, dscp| {
                            attempts += 1;
                            assert_eq!(dscp, Dscp::BestEffort);
                            assert_eq!(packet.len() as u64, expected);
                            if let Some(cipher) = &mut peer_cipher {
                                let header = load_u32(&packet[2..6]);
                                let len = cipher.open(seq, header >> 31, &packet[..6],
                                    &packet[6..], &mut opened, now).unwrap();
                                assert!(opened[..len].iter().all(|&b| b == 0xff));
                            } else {
                                assert!(packet[6..].iter().all(|&b| b == 0xff));
                            }
                            attempt(now, if count == 2 { Some(101) } else { None })
                        }));
                    assert_eq!(attempts, 1);
                    assert_eq!(state.send_sequence_number, seq + 1);
                    let next = state.outage.next_probe_ns;
                    assert_eq!(next - now, (250_000_000u64 << count.min(4)).min(3_900_000_000));
                    for early in [now + 249_999_999, next - 1] {
                        assert!(send_outage_probe_if_due(&mut state, &mut buf, 2, early,
                            &mut plain, &mut wire, None, |_, _| panic!("early/extra probe")));
                    }
                    now = next;
                    count += 1;
                }
                assert_eq!(count, 34);
                assert_eq!(state.stats.local_send_drops, 1);
            }
        }
    }

    #[test]
    fn outage_send_attempt_clock_and_inclusive_four_second_proof_bound() {
        let base = 1_000_000_000_000;
        let mut state = connected();
        state.RTT_mean = 1000; // 100 ms: the 4 s minimum, not twice RTT, binds
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        enter_outage(&mut state, &mut buf, base, 2, None);
        let seq = state.send_sequence_number;
        let sent = base + 1_000_000; // service/sealing precedes the socket attempt
        let mut plain = [0; 9216];
        let mut wire = [0; 9216];
        assert!(send_outage_probe_if_due(&mut state, &mut buf, 2, base,
            &mut plain, &mut wire, None, |_, _| attempt(sent, None)));
        assert_eq!(state.outage.next_probe_ns, sent + OUTAGE_FIRST_PROBE_NS);
        assert_eq!(state.outage.max_probe_age_ns, 4_000_000_000);
        let mut ack = crate::ack::BitmapAck { highest: seq, receipt_base: seq,
            sample_seq: seq, sample_udp_payload_bytes: 512, delay_us: 0,
            ce_count: 0, bitmap: [0; 15] };
        ack.bitmap[0] = 1;
        assert!(recent_outage_probe_acked(&state, &ack, sent + 4_000_000_000));
        assert!(!recent_outage_probe_acked(&state, &ack, sent + 4_000_000_001));
    }

    #[test]
    fn outage_incoming_only_liveness_reclaims_probes_for_more_than_four_hours() {
        let base = 1_000_000_000_000;
        let mut state = connected();
        state.current_tu = 1452;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        enter_outage(&mut state, &mut buf, base, 2, None);
        let rate = state.congestion_event_rate_upps;
        let mut now = base;
        let mut count = 0;
        while now < base + 15_000_000_000_000 {
            state.last_peer_packet_received_time = now;
            assert!(!state.peer_expired(now, true));
            let bytes = state.recovery.probe_size(state.current_tu);
            let kind = if bytes == 512 { ConnectedSendKind::Reachability }
                else { ConnectedSendKind::ReachabilityCurrent };
            send(&mut state, &mut buf, kind, now, None, &vec![0xff; bytes as usize - 6]);
            let next = state.outage.next_probe_ns;
            assert!(next - now <= 4_000_000_000);
            assert!(state.send_sequence_number - state.packets_waiting_ack_tail <= 33);
            assert_eq!(state.congestion_event_rate_upps, rate);
            now = next;
            count += 1;
        }
        assert!(count > 3600 && state.outage.ignored_losses > 0);
        assert!(state.outage.since_ns.is_some());
        let ack = crate::ack::BitmapAck { highest: 0, receipt_base: 0,
            sample_seq: 0, sample_udp_payload_bytes: 512, delay_us: 0,
            ce_count: 0, bitmap: [1; 15] };
        assert!(!recent_outage_probe_acked(&state, &ack, now));
    }

    #[test]
    fn outage_small_receipt_resumes_and_restores_250ms_clock() {
        let base = 1_000_000_000_000;
        let mut state = connected();
        state.current_tu = 1452;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        enter_outage(&mut state, &mut buf, base, 2, None);
        let seq = state.send_sequence_number;
        send(&mut state, &mut buf, ConnectedSendKind::Reachability, base, None, &[0xff; 506]);
        let mut ack = crate::ack::BitmapAck { highest: seq, receipt_base: seq,
            sample_seq: seq, sample_udp_payload_bytes: 512, delay_us: 0,
            ce_count: 0, bitmap: [0; 15] };
        ack.bitmap[0] = 1;
        let resumed = base + 20_000_000;
        assert!(recent_outage_probe_acked(&state, &ack, resumed));
        resume_outage(&mut state, &mut buf, &mut [], resumed, None);
        assert!(state.outage.since_ns.is_none());
        assert_eq!(state.recovery.next_probe, resumed + crate::mtu_recovery::PERIOD);
        assert_eq!(state.recovery.probe_size(state.current_tu), 1452);
        send(&mut state, &mut buf, ConnectedSendKind::ReachabilityCurrent,
            resumed + crate::mtu_recovery::PERIOD, None, &[0xff; 1446]);
        assert_eq!(state.recovery.next_probe, resumed + 2 * crate::mtu_recovery::PERIOD);
        assert_eq!(state.recovery.probe_size(state.current_tu), 512);
    }

    /// A connected sender in the developer-plaintext or the encrypted profile,
    /// plus (encrypted only) the peer cipher that opens what was put on the wire.
    fn profile(magic1: u64) -> (ConnectionStateConnected, Option<ConnectionCipherTriplet>) {
        if magic1 == CONNECT_MAGIC1_PLAIN_TEXT {
            return (connected(), None);
        }
        let protocol = "Noise_IK_25519_ChaChaPoly_BLAKE2b";
        let (a, b) = ([1; 32], [2; 32]);
        let public_b =
            curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(b).to_bytes();
        let mut initiator = crate::helpers::noise_initiator(protocol, &[], &a, &public_b).unwrap();
        let mut responder = crate::helpers::noise_responder(protocol, &[], &b).unwrap();
        let mut flight = [0; 512];
        let mut opened = [0; 512];
        let n = initiator.write_message(&[], &mut flight).unwrap();
        responder.read_message(&flight[..n], &mut opened).unwrap();
        let n = responder.write_message(&[], &mut flight).unwrap();
        initiator.read_message(&flight[..n], &mut opened).unwrap();
        let cipher = ConnectionCipherTriplet::new_from_old_init_only(
            initiator.into_stateless_transport_mode().unwrap(),
        );
        let ConnectionState::Connected(state) =
            new_connection_state_connected(Some(cipher), magic1, 1, 1)
        else {
            unreachable!()
        };
        let peer = ConnectionCipherTriplet::new_from_old_init_only(
            responder.into_stateless_transport_mode().unwrap(),
        );
        (state, Some(peer))
    }

    fn capacity(state: &ConnectionStateConnected) -> usize {
        state.current_tu as usize
            - total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1)
                .unwrap()
    }

    /// The next application-data datagram, built the way the pump's data loop
    /// builds it: fill_packet is offered the whole plaintext capacity of the
    /// current TU and exactly the length it returns is sealed and sent.
    /// Returns the plaintext and the UDP payload an observer sees.
    fn data_datagram(
        state: &mut ConnectionStateConnected,
        buf: &mut SendQueues,
        peer: &mut Option<ConnectionCipherTriplet>,
        time: u64,
        duplicate: bool,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut payload = vec![0x77; capacity(state)];
        let seq = state.send_sequence_number;
        buf.fec_prepare_packet(seq);
        let used = buf.fill_packet_with_dup(&mut payload, duplicate);
        if used == 0 {
            return None;
        }
        payload.truncate(used);
        let wire = send(state, buf, ConnectedSendKind::Data, time, None, &payload);
        assert_eq!(state.recovery.sent_bytes(seq), Some(wire.len() as u16));
        opens_to(peer, seq, &wire, &payload);
        Some((payload, wire))
    }

    fn opens_to(peer: &mut Option<ConnectionCipherTriplet>, seq: u64, wire: &[u8], payload: &[u8]) {
        let Some(peer) = peer else {
            assert_eq!(&wire[CONNECTED_HEADER_SIZE..], payload);
            return;
        };
        let mut opened = vec![0; wire.len()];
        let n = peer
            .current
            .read_message_with_additional_data(
                seq,
                &wire[..CONNECTED_HEADER_SIZE],
                &wire[CONNECTED_HEADER_SIZE..],
                &mut opened,
            )
            .unwrap();
        assert_eq!(&opened[..n], payload);
    }

    /// Application frames, then nothing but 0xff padding to the end.
    /// Returns (frames, whether any FEC repair block was among them).
    fn frames_then_padding(payload: &[u8]) -> (usize, bool) {
        let (mut p, mut frames, mut repair) = (payload, 0, false);
        while let Some((frame, n)) = read_frame(p) {
            match frame {
                WireFrame::Unknown => panic!("unknown frame"),
                WireFrame::Fec { block_id, message_len, block_bytes, .. } => {
                    repair |= block_id as usize >= message_len.div_ceil(block_bytes);
                }
                _ => {}
            }
            frames += 1;
            p = &p[n..];
        }
        assert!(p.iter().all(|&b| b == 0xff), "padding is not all 0xff");
        (frames, repair)
    }

    // The confidentiality rule this file must never lose again (7e4172f trimmed
    // ordinary DATA to the 512-byte minimum and exposed message lengths): a
    // datagram that carries application bytes is exactly the current TU, in
    // both profiles, for every message length, including the last partial
    // fragment of a message.
    #[test]
    fn application_data_datagrams_are_exactly_the_current_tu() {
        for magic1 in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
            for tu in [512u64, 1204, 1452, 2048, 9216] {
                let (mut probe, _) = profile(magic1);
                probe.current_tu = tu;
                let room = capacity(&probe);
                assert_eq!(room, tu as usize - if magic1 == NOISE { 22 } else { 6 });
                // One byte, lengths on both sides of the old 490/506-byte
                // trim boundary, exact fits, one byte over, and multi-packet.
                for len in [
                    1,
                    24,
                    486,
                    487,
                    488,
                    502,
                    503,
                    504,
                    room - 4,
                    room - 3,
                    room - 2,
                    room,
                    room + 1,
                    3 * room + 17,
                ] {
                    let (mut state, mut peer) = profile(magic1);
                    state.current_tu = tu;
                    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
                    assert!(
                        data_datagram(&mut state, &mut buf, &mut peer, 1, false).is_none(),
                        "no application data, no datagram"
                    );
                    assert!(buf.submit_messages(0, vec![vec![7; len]]).is_empty());
                    let mut sent = 0;
                    while let Some((payload, wire)) =
                        data_datagram(&mut state, &mut buf, &mut peer, 10 + sent, false)
                    {
                        assert_eq!(
                            wire.len() as u64,
                            tu,
                            "magic1={magic1:#x} tu={tu} message={len} datagram={sent}"
                        );
                        assert_eq!(payload.len(), room);
                        assert!(frames_then_padding(&payload).0 > 0);
                        sent += 1;
                        assert!(sent < 64, "message never finished");
                    }
                    assert!(sent >= 1 && !buf.has_unsent_data());
                    assert_eq!(state.stats.bytes_sent, sent * tu);
                }
            }
        }
    }

    // Several short messages share one datagram; the datagram is still one TU.
    #[test]
    fn packed_application_messages_fill_the_current_tu() {
        for magic1 in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
            let (mut state, mut peer) = profile(magic1);
            state.current_tu = 1452;
            let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
            assert!(
                buf.submit_messages(0, vec![vec![1; 3], vec![2; 40], vec![3; 200]])
                    .is_empty()
            );
            let (payload, wire) =
                data_datagram(&mut state, &mut buf, &mut peer, 10, false).unwrap();
            assert_eq!(wire.len(), 1452);
            assert_eq!(frames_then_padding(&payload).0, 3);
            assert!(!buf.has_unsent_data());
        }
    }

    // FEC source and repair frames are application data too.
    #[test]
    fn fec_source_and_repair_datagrams_are_exactly_the_current_tu() {
        for magic1 in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
            for tu in [512u64, 1204] {
                let (mut state, mut peer) = profile(magic1);
                state.current_tu = tu;
                let mut buf = SendQueues::new(1, (1_000_000, 8 << 20, 8 << 20));
                buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(
                    crate::ship::FEC,
                    1,
                ));
                assert!(buf.submit_messages(0, vec![vec![7; 400_011]]).is_empty());
                let (mut sent, mut fec, mut repair) = (0, false, false);
                while let Some((payload, wire)) =
                    data_datagram(&mut state, &mut buf, &mut peer, 10 + sent, false)
                {
                    assert_eq!(wire.len() as u64, tu, "magic1={magic1:#x} datagram={sent}");
                    let mut p = &payload[..];
                    while let Some((frame, n)) = read_frame(p) {
                        fec |= matches!(frame, WireFrame::Fec { .. });
                        p = &p[n..];
                    }
                    repair |= frames_then_padding(&payload).1;
                    sent += 1;
                    assert!(sent < 4096, "message never finished");
                }
                assert!(fec && repair, "tu={tu} sent={sent} fec={fec} repair={repair}");
            }
        }
    }

    // A whole-datagram copy is application data: it is one current TU when it
    // leaves through the data loop, when the TU grew after its original, and
    // when the outage-recovery probe carries it. A deferred shrink applies
    // only after the copy, and the next original then fills the smaller TU.
    #[test]
    fn copies_fill_the_tu_they_are_sent_in_across_growth_outage_and_shrink() {
        for magic1 in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
            let (mut state, mut peer) = profile(magic1);
            state.current_tu = 1452;
            let mut buf = SendQueues::new(1, (100_000, 4096, 65536));

            // Same TU, ordinary data loop.
            assert!(buf.submit_messages(0, vec![vec![7; 24]]).is_empty());
            let (original, wire) =
                data_datagram(&mut state, &mut buf, &mut peer, 10, true).unwrap();
            assert_eq!(wire.len(), 1452);
            assert!(buf.target_copy_pending() && !target_is_copy(&original));
            let (copy, wire) = data_datagram(&mut state, &mut buf, &mut peer, 11, true).unwrap();
            assert_eq!(wire.len(), 1452);
            assert!(target_is_copy(&copy) && !buf.target_copy_pending());
            assert_eq!(&copy[1..], &original[1..]);
            assert_eq!(state.stats.dup_bytes, 1452);

            // The TU grows between the original and its copy.
            assert!(buf.submit_messages(0, vec![vec![8; 24]]).is_empty());
            let (original, wire) =
                data_datagram(&mut state, &mut buf, &mut peer, 20, true).unwrap();
            assert_eq!(wire.len(), 1452);
            state.promote_tu(2048, 21);
            assert_eq!(state.current_tu, 2048);
            let (copy, wire) = data_datagram(&mut state, &mut buf, &mut peer, 22, true).unwrap();
            assert_eq!(wire.len(), 2048);
            assert!(target_is_copy(&copy));
            assert_eq!(&copy[1..original.len()], &original[1..]);
            assert!(copy[original.len()..].iter().all(|&b| b == 0xff));

            // The outage-recovery probe carries the pending copy, after growth.
            assert!(buf.submit_messages(0, vec![vec![9; 24]]).is_empty());
            let (original, wire) =
                data_datagram(&mut state, &mut buf, &mut peer, 30, true).unwrap();
            assert_eq!(wire.len(), 2048);
            state.promote_tu(4096, 31);
            let seq = state.send_sequence_number;
            let mut probe = vec![0xff; capacity(&state)];
            buf.fec_prepare_packet(seq);
            assert_eq!(buf.take_target_copy(&mut probe), probe.len());
            let wire = send(&mut state, &mut buf, ConnectedSendKind::Outage, 32, None, &probe);
            assert_eq!(wire.len(), 4096);
            assert_eq!(state.recovery.sent_bytes(seq), Some(4096));
            opens_to(&mut peer, seq, &wire, &probe);
            assert!(target_is_copy(&probe));
            // A full-TU first-slot copy moves the shared alternator to small.
            assert_eq!(state.recovery.probe_size(state.current_tu), 512);
            assert_eq!(&probe[1..original.len()], &original[1..]);
            assert!(probe[original.len()..].iter().all(|&b| b == 0xff));
            assert_eq!(state.stats.dup_datagrams, 3);
            assert_eq!(state.stats.dup_bytes, 1452 + 2048 + 4096);

            // A shrink waits for the pending copy; both ends of it are full TUs.
            assert!(buf.submit_messages(0, vec![vec![10; 24]]).is_empty());
            let (_, wire) = data_datagram(&mut state, &mut buf, &mut peer, 40, true).unwrap();
            assert_eq!(wire.len(), 4096);
            state.downshift_for_recovery(buf.target_copy_pending(), 41);
            assert_eq!((state.current_tu, state.deferred_tu), (4096, Some(512)));
            let (copy, wire) = data_datagram(&mut state, &mut buf, &mut peer, 42, true).unwrap();
            assert_eq!(wire.len(), 4096);
            assert!(target_is_copy(&copy));
            assert_eq!((state.current_tu, state.deferred_tu), (512, None));
            assert!(buf.submit_messages(0, vec![vec![11; 24]]).is_empty());
            let (_, wire) = data_datagram(&mut state, &mut buf, &mut peer, 50, false).unwrap();
            assert_eq!(wire.len(), 512);
        }
    }

    // Packets without application data keep the size selected for them.
    #[test]
    fn padding_only_packets_keep_their_selected_sizes() {
        let mut state = connected();
        state.current_tu = 2048;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        for (i, (kind, bytes)) in [
            (ConnectedSendKind::MtuProbe, 4096),
            (ConnectedSendKind::ReachabilityCurrent, 2048),
            (ConnectedSendKind::Reachability, 512),
            (ConnectedSendKind::Keepalive, 2048),
            (ConnectedSendKind::Outage, 2048),
        ]
        .into_iter()
        .enumerate()
        {
            let seq = state.send_sequence_number;
            let wire = send(&mut state, &mut buf, kind, 20 + i as u64, None, &vec![0xff; bytes - 6]);
            assert_eq!(wire.len(), bytes);
            assert_eq!(state.recovery.sent_bytes(seq), Some(bytes as u16));
        }
        let wire = send(&mut state, &mut buf, ConnectedSendKind::Ack, 30, None, &[0; 152]);
        assert_eq!(wire.len(), 158);
    }

    #[test]
    fn persistently_failed_handshake_attempts_keep_retry_clock_and_deadline() {
        let created = 3_000_000_000;
        let mut last = 0;
        let mut calls = 0;
        let mut retry = |now, last: &mut u64| {
            retry_handshake(created, last, now, 30_000_000_000, || {
                calls += 1;
                attempt(now, Some(12345))
            })
        };
        assert!(retry(created, &mut last));
        assert_eq!(last, 510_000_000); // First retry remains due after 10 ms.
        for now in created + 1..created + 100 {
            assert!(retry(now, &mut last));
            assert_eq!(last, 510_000_000);
        }
        assert!(retry(created + 10_000_001, &mut last));
        assert_eq!(last, created + 10_000_001);
        assert!(retry(created + 100_000_000, &mut last));
        assert_eq!(last, created + 10_000_001);
        assert!(retry(created + 2_510_000_002, &mut last));
        assert_eq!(last, created + 2_510_000_002);
        assert!(!retry(created + 30_000_000_001, &mut last));
        assert_eq!(calls, 3);
    }

    #[test]
    fn every_packet_kind_consumes_failed_attempts_without_freezing_pacing() {
        let mut state = connected();
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        for (i, kind) in [
            ConnectedSendKind::Data,
            ConnectedSendKind::MtuProbe,
            ConnectedSendKind::Keepalive,
            ConnectedSendKind::Reachability,
            ConnectedSendKind::ReachabilityCurrent,
            ConnectedSendKind::Outage,
        ]
        .into_iter()
        .enumerate()
        {
            let time = (10 + i as u64) * 0x400000;
            // Include a non-whitelisted value; the state transition must not
            // depend on whether an OS error is temporary, path-related or novel.
            send(
                &mut state,
                &mut buf,
                kind,
                time,
                Some(12345 + i as i32),
                &[0xff; 506],
            );
            assert_eq!(state.send_sequence_number, i as u64 + 1);
            assert_eq!(state.send_time(i as u64), time);
            assert_eq!(state.recovery.sent_bytes(i as u64), Some(512));
            assert_eq!(state.stats.local_send_drops, i as u64 + 1);
        }
        send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Ack,
            20_000,
            Some(123),
            &[0; 152],
        );
        assert_eq!(
            state.send_ack_sequence_number,
            crate::sequence::ACK_SPACE + 1
        );
        assert_eq!(state.send_sequence_number, 6);
        assert_eq!(state.stats.ack_packets_sent, 1);
        assert_eq!(state.stats.local_send_drops, 7);
        assert_eq!(state.stats.local_send_drop_bytes, 6 * 512 + 158);
        assert_eq!(state.stats.last_local_send_error, Some(123));
        assert_eq!(state.stats.packets_sent, 5); // MTU probes retain separate accounting.
        assert_eq!(state.tu_probe_sequence_number, 1);
        assert_eq!(state.last_sent_tu_probe_time_ns, 11 * 0x400000);
    }

    #[test]
    fn failed_queued_data_allows_fresh_ack_and_smaller_recovery_probe() {
        let mut state = connected();
        state.current_tu = 1452;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        assert!(buf.submit_messages(0, vec![vec![7; 24]]).is_empty());
        let mut payload = [0; 1446];
        buf.fec_prepare_packet(0);
        let used = buf.fill_packet_with_dup(&mut payload, false);
        assert_eq!(used, payload.len());
        send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Data,
            10,
            Some(55),
            &payload[..used],
        );
        assert!(!buf.has_unsent_data());
        assert_eq!(buf.queues[0].queued_ledger.committed, Some(0));
        assert_eq!(state.send_sequence_number, 1);
        // A failure cannot defer TU promotion or hold immutable ciphertext.
        state.promote_tu(2048, 11);
        assert_eq!(state.current_tu, 2048);
        assert_eq!(state.deferred_tu, None);
        send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Ack,
            12,
            None,
            &[0; 152],
        );
        assert_eq!(
            state.send_ack_sequence_number,
            crate::sequence::ACK_SPACE + 1
        );
        assert_eq!(state.recovery.probe_size(state.current_tu), 512);
        send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Reachability,
            13,
            None,
            &[0xff; 506],
        );
        assert_eq!(state.send_sequence_number, 2);
        assert_eq!(state.recovery.sent_bytes(0), Some(1452));
        assert_eq!(state.recovery.sent_bytes(1), Some(512));
        assert_eq!(state.recovery.next_probe, 13 + crate::mtu_recovery::PERIOD);
        assert_eq!(state.stats.local_send_drops, 1);
    }

    #[test]
    fn failed_large_probes_remain_loss_evidence_while_small_receipts_recover() {
        let mut state = connected();
        state.current_tu = 1452;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        for (time, kind, bytes, error) in [
            (
                1_000_000_000,
                ConnectedSendKind::ReachabilityCurrent,
                1452,
                Some(55),
            ),
            (1_250_000_000, ConnectedSendKind::Reachability, 512, None),
            (
                1_500_000_000,
                ConnectedSendKind::ReachabilityCurrent,
                1452,
                Some(55),
            ),
            (1_750_000_000, ConnectedSendKind::Reachability, 512, None),
        ] {
            let seq = state.send_sequence_number;
            send(
                &mut state,
                &mut buf,
                kind,
                time,
                error,
                &vec![0xff; bytes - 6],
            );
            if error.is_none() {
                assert!(state.take_positive_receipt(seq).is_some());
                state.on_positive_receipt(seq, time + 20_000_000);
            }
        }
        let now = 2_700_000_000;
        assert_eq!(state.send_sequence_number, 4);
        assert_eq!(state.stats.local_send_drops, 2);
        assert!(state.recovery.ready(now, state.current_tu));
        state.downshift_for_recovery(buf.target_copy_pending(), now);
        assert_eq!(state.current_tu, 512);
        assert_eq!(state.deferred_tu, None);
    }

    #[test]
    fn failed_original_and_copy_keep_duplication_order_and_deferred_shrink() {
        let mut state = connected();
        state.current_tu = 1452;
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        assert!(buf.submit_messages(0, vec![vec![7; 24]]).is_empty());
        let mut payload = [0; 1446];
        buf.fec_prepare_packet(0);
        let used = buf.fill_packet_with_dup(&mut payload, true);
        assert_eq!(used, payload.len());
        assert!(buf.target_copy_pending());
        state.downshift_for_recovery(true, 9);
        send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Data,
            10,
            Some(55),
            &payload[..used],
        );
        assert_eq!(state.current_tu, 1452);
        assert_eq!(state.send_sequence_number, 1);
        buf.fec_prepare_packet(1);
        assert_eq!(buf.fill_packet(&mut payload), used);
        assert!(target_is_copy(&payload));
        assert!(!buf.target_copy_pending());
        send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Data,
            11,
            Some(55),
            &payload[..used],
        );
        assert_eq!(state.send_sequence_number, 2);
        assert_eq!(state.current_tu, 512);
        assert_eq!(state.deferred_tu, None);
        assert_eq!(buf.queues[0].queued_ledger.committed, Some(1));
        assert_eq!(state.stats.dup_datagrams, 1);
        assert!(!buf.has_unsent_data());
    }

    #[test]
    fn encrypted_local_drop_never_reuses_nonce_for_different_content() {
        let protocol = "Noise_IK_25519_ChaChaPoly_BLAKE2b";
        let a = [1; 32];
        let b = [2; 32];
        let public_b =
            curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(b).to_bytes();
        let mut initiator = crate::helpers::noise_initiator(protocol, &[], &a, &public_b).unwrap();
        let mut responder = crate::helpers::noise_responder(protocol, &[], &b).unwrap();
        let mut flight = [0; 512];
        let mut opened = [0; 512];
        let n = initiator.write_message(&[], &mut flight).unwrap();
        responder.read_message(&flight[..n], &mut opened).unwrap();
        let n = responder.write_message(&[], &mut flight).unwrap();
        initiator.read_message(&flight[..n], &mut opened).unwrap();
        let mut state = connected();
        state.cipher = Some(ConnectionCipherTriplet::new_from_old_init_only(
            initiator.into_stateless_transport_mode().unwrap(),
        ));
        let mut peer = ConnectionCipherTriplet::new_from_old_init_only(
            responder.into_stateless_transport_mode().unwrap(),
        );
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        let dropped = send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Data,
            10,
            Some(55),
            &[7; 490],
        );
        let delivered = send(
            &mut state,
            &mut buf,
            ConnectedSendKind::Reachability,
            11,
            None,
            &[0xff; 490],
        );
        assert_eq!(state.send_sequence_number, 2);
        assert_ne!(
            &dropped[..CONNECTED_HEADER_SIZE],
            &delivered[..CONNECTED_HEADER_SIZE]
        );
        let n = peer
            .current
            .read_message_with_additional_data(
                1,
                &delivered[..CONNECTED_HEADER_SIZE],
                &delivered[CONNECTED_HEADER_SIZE..],
                &mut opened,
            )
            .unwrap();
        assert_eq!(&opened[..n], &[0xff; 490]);
        assert!(
            peer.current
                .read_message_with_additional_data(
                    0,
                    &delivered[..CONNECTED_HEADER_SIZE],
                    &delivered[CONNECTED_HEADER_SIZE..],
                    &mut opened
                )
                .is_err()
        );
    }

    include!("tu_promotion_tests.rs");
}
