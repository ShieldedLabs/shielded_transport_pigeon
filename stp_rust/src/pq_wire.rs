//! Pre-connection wire layer of the post-quantum handshake (`docs/PQ_HANDSHAKE.md` §3.3, §4, §4.1).
//!
//! Everything here is pure: no sockets, threads or clock reads. Time is injected as monotonic nanoseconds
//! (`now: u64`, the same clock as `monotonic_clock_ns()` in `stp.rs`). State machines take received datagrams
//! as byte slices and hand datagrams to send to a caller-supplied closure; `poll` returns the next wake time.
//!
//! Pieces:
//! - packet constants, encoders and strict decoders/classifiers for the five pre-connection packet kinds;
//! - [`Pacer`]: the three-copy schedule (20 / 0.8 / 0.08 Mbit/s, 10 ms idle before copies 2 and 3) with early stop;
//! - [`InitiatorFlight`]: ClientHello sending with whole-flight retry, plus ServerHello reassembly;
//! - [`Responder`]: the byte-limited ClientHello reassembly table and the ServerHello flights;
//! - [`KeyFetchClient`] / [`KeyFetchServer`]: key discovery, with per-IP and global response rate limits;
//! - [`KeyCache`]: the LRU cache of peer key blobs.
//!
//! Handshake bodies are opaque here; the pqIK3 crypto produces and consumes them, and verifies the
//! KeyFetch blob against the requested `id`.
use crate::helpers::{load_u16, load_u48, store_u16, store_u48};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv6Addr;

// ---------------------------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------------------------

/// First selector of the PQ block. Wire bytes (LE): `89 bb 1d 9a c1 50`.
pub const MAGIC1: u64 = 0x50c1_9a1d_bb89;
/// Every datagram of messages 1–4 is exactly this long.
pub const PQ_DATAGRAM_SIZE: usize = 448;
pub type Datagram = [u8; PQ_DATAGRAM_SIZE];
pub const SELECTOR_LEN: usize = 6;
pub const HS_ID_LEN: usize = 8;
pub type HsId = [u8; HS_ID_LEN];
pub const ID_LEN: usize = 32;
pub type PeerId = [u8; ID_LEN];

/// Selector / reply prefix ‖ hs_id.
pub const HELLO_HEADER_LEN: usize = SELECTOR_LEN + HS_ID_LEN;
pub const HELLO_SLICE_LEN: usize = PQ_DATAGRAM_SIZE - HELLO_HEADER_LEN;
pub const CLIENT_HELLO_BODY_LEN: usize = 12980;
pub const CLIENT_HELLO_FRAGMENTS: usize = 30;
pub const CLIENT_HELLO_PADDED_LEN: usize = CLIENT_HELLO_FRAGMENTS * HELLO_SLICE_LEN;
pub const SERVER_HELLO_BODY_LEN: usize = 11098;
pub const SERVER_HELLO_FRAGMENTS: usize = 26;
pub const SERVER_HELLO_PADDED_LEN: usize = SERVER_HELLO_FRAGMENTS * HELLO_SLICE_LEN;

/// Public key blob (identity) length.
pub const BLOB_LEN: usize = 3457;
pub const KEY_FETCH_FRAGMENTS: usize = 8;
pub const KEY_FETCH_SLICE_LEN: usize = PQ_DATAGRAM_SIZE - SELECTOR_LEN;
pub const KEY_FETCH_LAST_SLICE_LEN: usize =
    BLOB_LEN - (KEY_FETCH_FRAGMENTS - 1) * KEY_FETCH_SLICE_LEN;

/// Selector index `n` in `MAGIC1 + 2n` that marks a KeyFetchRequest.
pub const KEY_FETCH_REQUEST_INDEX: usize = 30;
pub const KEY_FETCH_REQUEST_SELECTOR: u64 = MAGIC1 + 2 * KEY_FETCH_REQUEST_INDEX as u64;
/// Bytes 2..5 of every reply prefix.
pub const REPLY_MARK: [u8; 3] = [0xff; 3];
/// Reply code of ServerHello fragment i is `SERVER_HELLO_CODE_BASE + i`.
pub const SERVER_HELLO_CODE_BASE: u8 = 0x00;
/// Reply code of KeyFetchResponse fragment i is `KEY_FETCH_CODE_BASE + i`.
pub const KEY_FETCH_CODE_BASE: u8 = 0x40;

const _: () = {
    assert!(HELLO_SLICE_LEN == 434);
    assert!(CLIENT_HELLO_PADDED_LEN == 13020);
    assert!(SERVER_HELLO_PADDED_LEN == 11284);
    // The 513-byte (64-slot) offer still fits 30 fragments: 40 bytes of padding.
    assert!(CLIENT_HELLO_BODY_LEN == crate::pq3::MSG1_LEN);
    assert!(CLIENT_HELLO_PADDED_LEN - CLIENT_HELLO_BODY_LEN == 40);
    assert!(CLIENT_HELLO_BODY_LEN <= CLIENT_HELLO_PADDED_LEN);
    assert!(CLIENT_HELLO_BODY_LEN > CLIENT_HELLO_PADDED_LEN - HELLO_SLICE_LEN);
    assert!(SERVER_HELLO_BODY_LEN <= SERVER_HELLO_PADDED_LEN);
    assert!(SERVER_HELLO_BODY_LEN > SERVER_HELLO_PADDED_LEN - HELLO_SLICE_LEN);
    assert!(KEY_FETCH_SLICE_LEN == 442);
    assert!(KEY_FETCH_LAST_SLICE_LEN == 363);
    assert!(MAGIC1 & 1 == 1);
    // The whole block differs from MAGIC1 in byte 0 only.
    assert!(MAGIC1 >> 8 == KEY_FETCH_REQUEST_SELECTOR >> 8);
};

pub const MS: u64 = 1_000_000;
pub const SEC: u64 = 1_000_000_000;
/// Paced rates of copies 1, 2 and 3.
pub const COPY_RATES_BPS: [u64; 3] = [20_000_000, 800_000, 80_000];
/// Idle time before copy 2 and before copy 3, so a shallow bottleneck queue drains what the previous copy left.
pub const COPY_GAP_NS: u64 = 10 * MS;
const fn spacing_ns(rate_bps: u64) -> u64 {
    PQ_DATAGRAM_SIZE as u64 * 8 * SEC / rate_bps
}
/// Datagram spacing of each copy: 0.1792 ms, 4.48 ms, 44.8 ms.
pub const COPY_SPACING_NS: [u64; 3] = [
    spacing_ns(COPY_RATES_BPS[0]),
    spacing_ns(COPY_RATES_BPS[1]),
    spacing_ns(COPY_RATES_BPS[2]),
];
/// Whole three-copy schedule length for a message of `n` datagrams.
pub const fn three_copy_duration_ns(n: usize) -> u64 {
    n as u64 * (COPY_SPACING_NS[0] + COPY_SPACING_NS[1] + COPY_SPACING_NS[2]) + 2 * COPY_GAP_NS
}
/// Initiator resends the whole ClientHello this long after its copy 3 should have ended.
pub const CLIENT_HELLO_RETRY_AFTER_NS: u64 = SEC;
/// KeyFetch fails this long after copy 3 of the response should have ended.
pub const KEY_FETCH_FAIL_AFTER_NS: u64 = SEC;
/// The KeyFetchRequest is resent this often while no response fragment has arrived.
pub const KEY_FETCH_RESEND_NS: u64 = 200 * MS;
/// Reassembly / ServerHello lifetime on the responder.
pub const REASSEMBLY_LIFETIME_NS: u64 = 5 * SEC;
pub const DEFAULT_REASSEMBLY_LIMIT_BYTES: usize = 64 << 20;
/// Bookkeeping charged per reassembly-table entry on top of the fragment / ServerHello bytes it holds.
pub const REASSEMBLY_ENTRY_OVERHEAD_BYTES: usize = 256;
/// Initiator self-migration interval (§3.6). Driven by the caller; listed here with the other pre-connection timings.
pub const SELF_MIGRATION_INTERVAL_NS: u64 = 3600 * SEC;
/// A pacer polled later than this after a datagram's due time re-bases its
/// schedule at `now` instead of bursting to catch up. Small enough that copies 2/3 never double up, large enough
/// that ordinary timer jitter does not stretch copy 1.
pub const PACER_MAX_LATENESS_NS: u64 = 10 * MS;
pub const DEFAULT_KEY_CACHE_SLOTS: usize = 1024;

/// `sender_prefix = low_u16(id) << 1`, as for the existing selector.
pub fn sender_prefix_for(id: &PeerId) -> u16 {
    load_u16(&id[0..2]) << 1
}

// ---------------------------------------------------------------------------------------------------------------
// Selectors, reply prefixes, encoders and decoders
// ---------------------------------------------------------------------------------------------------------------

/// Wire bytes of selector `MAGIC1 + 2n`.
pub fn selector_bytes(n: usize) -> [u8; SELECTOR_LEN] {
    assert!(n <= KEY_FETCH_REQUEST_INDEX);
    let mut out = [0; SELECTOR_LEN];
    store_u48(&mut out, MAGIC1 + 2 * n as u64);
    out
}

/// Wire bytes of reply prefix `sender_prefix[2] ‖ ff ff ff ‖ code`.
pub fn reply_prefix(sender_prefix: u16, code: u8) -> [u8; SELECTOR_LEN] {
    debug_assert!(sender_prefix & 1 == 0);
    let mut out = [0; SELECTOR_LEN];
    store_u16(&mut out[0..2], sender_prefix);
    out[2..5].copy_from_slice(&REPLY_MARK);
    out[5] = code;
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSelector {
    ClientHello(u8),
    KeyFetchRequest,
}

/// Server side: is bytes 0..6 one of the 31 PQ selectors, and which. Looks at the selector only.
pub fn classify_selector(datagram: &[u8]) -> Option<PqSelector> {
    let sel = load_u48(datagram.get(..SELECTOR_LEN)?);
    let off = sel.wrapping_sub(MAGIC1);
    if off & 1 != 0 || off > 2 * KEY_FETCH_REQUEST_INDEX as u64 {
        return None;
    }
    let n = (off / 2) as usize;
    Some(if n == KEY_FETCH_REQUEST_INDEX {
        PqSelector::KeyFetchRequest
    } else {
        PqSelector::ClientHello(n as u8)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqReply {
    ServerHello(u8),
    KeyFetchResponse(u8),
}

/// Client side: is bytes 0..6 a PQ reply prefix; returns the sender prefix and the fragment.
/// Code 0xff (today's IK ServerHello) and unassigned codes are not PQ replies.
pub fn classify_reply(datagram: &[u8]) -> Option<(u16, PqReply)> {
    let head = datagram.get(..SELECTOR_LEN)?;
    if head[0] & 1 != 0 || head[2..5] != REPLY_MARK {
        return None;
    }
    let prefix = load_u16(&head[0..2]);
    let code = head[5];
    let kind = if (SERVER_HELLO_CODE_BASE..SERVER_HELLO_CODE_BASE + SERVER_HELLO_FRAGMENTS as u8)
        .contains(&code)
    {
        PqReply::ServerHello(code - SERVER_HELLO_CODE_BASE)
    } else if (KEY_FETCH_CODE_BASE..KEY_FETCH_CODE_BASE + KEY_FETCH_FRAGMENTS as u8).contains(&code)
    {
        PqReply::KeyFetchResponse(code - KEY_FETCH_CODE_BASE)
    } else {
        return None;
    };
    Some((prefix, kind))
}

fn hello_fragments(
    count: usize,
    head: impl Fn(usize) -> [u8; SELECTOR_LEN],
    hs_id: &HsId,
    body: &[u8],
) -> Box<[Datagram]> {
    (0..count)
        .map(|i| {
            let mut d = [0u8; PQ_DATAGRAM_SIZE];
            d[..SELECTOR_LEN].copy_from_slice(&head(i));
            d[SELECTOR_LEN..HELLO_HEADER_LEN].copy_from_slice(hs_id);
            let start = (i * HELLO_SLICE_LEN).min(body.len());
            let end = ((i + 1) * HELLO_SLICE_LEN).min(body.len());
            d[HELLO_HEADER_LEN..HELLO_HEADER_LEN + end - start].copy_from_slice(&body[start..end]);
            d
        })
        .collect()
}

/// The 30 ClientHello datagrams: `(MAGIC1 + 2i) ‖ hs_id ‖ slice i` of the zero-padded body.
pub fn encode_client_hello(hs_id: &HsId, body: &[u8; CLIENT_HELLO_BODY_LEN]) -> Box<[Datagram]> {
    hello_fragments(CLIENT_HELLO_FRAGMENTS, selector_bytes, hs_id, body)
}

/// The 26 ServerHello datagrams: `sender_prefix ‖ ff ff ff ‖ i ‖ hs_id ‖ slice i` of the zero-padded body.
pub fn encode_server_hello(
    sender_prefix: u16,
    hs_id: &HsId,
    body: &[u8; SERVER_HELLO_BODY_LEN],
) -> Box<[Datagram]> {
    hello_fragments(
        SERVER_HELLO_FRAGMENTS,
        |i| reply_prefix(sender_prefix, SERVER_HELLO_CODE_BASE + i as u8),
        hs_id,
        body,
    )
}

/// `(MAGIC1 + 60) ‖ id ‖ zero padding`.
pub fn encode_key_fetch_request(id: &PeerId) -> Datagram {
    let mut d = [0u8; PQ_DATAGRAM_SIZE];
    d[..SELECTOR_LEN].copy_from_slice(&selector_bytes(KEY_FETCH_REQUEST_INDEX));
    d[SELECTOR_LEN..SELECTOR_LEN + ID_LEN].copy_from_slice(id);
    d
}

/// The 8 KeyFetchResponse datagrams: `sender_prefix ‖ ff ff ff ‖ 0x40+i ‖ slice i`, last one zero-padded.
pub fn encode_key_fetch_response(sender_prefix: u16, blob: &[u8; BLOB_LEN]) -> Box<[Datagram]> {
    (0..KEY_FETCH_FRAGMENTS)
        .map(|i| {
            let mut d = [0u8; PQ_DATAGRAM_SIZE];
            d[..SELECTOR_LEN]
                .copy_from_slice(&reply_prefix(sender_prefix, KEY_FETCH_CODE_BASE + i as u8));
            let s = key_fetch_slice(blob, i);
            d[SELECTOR_LEN..SELECTOR_LEN + s.len()].copy_from_slice(s);
            d
        })
        .collect()
}

fn key_fetch_slice(blob: &[u8], i: usize) -> &[u8] {
    let start = i * KEY_FETCH_SLICE_LEN;
    &blob[start..(start + KEY_FETCH_SLICE_LEN).min(BLOB_LEN)]
}

/// Content length of slice `index` of a body of `body_len` cut into `slice_len` slices (0 for all-padding).
fn slice_content_len(index: usize, slice_len: usize, body_len: usize) -> usize {
    body_len.saturating_sub(index * slice_len).min(slice_len)
}

fn all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHelloFragment<'a> {
    pub index: u8,
    pub hs_id: HsId,
    pub slice: &'a [u8; HELLO_SLICE_LEN],
}

/// Strict: exactly 448 bytes, a ClientHello selector, and zero padding past the body in the last fragment.
pub fn decode_client_hello_fragment(datagram: &[u8]) -> Option<ClientHelloFragment<'_>> {
    if datagram.len() != PQ_DATAGRAM_SIZE {
        return None;
    }
    let Some(PqSelector::ClientHello(index)) = classify_selector(datagram) else {
        return None;
    };
    let slice: &[u8; HELLO_SLICE_LEN] = datagram[HELLO_HEADER_LEN..].try_into().unwrap();
    let content = slice_content_len(index as usize, HELLO_SLICE_LEN, CLIENT_HELLO_BODY_LEN);
    if !all_zero(&slice[content..]) {
        return None;
    }
    Some(ClientHelloFragment {
        index,
        hs_id: datagram[SELECTOR_LEN..HELLO_HEADER_LEN].try_into().unwrap(),
        slice,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerHelloFragment<'a> {
    pub sender_prefix: u16,
    pub index: u8,
    pub hs_id: HsId,
    pub slice: &'a [u8; HELLO_SLICE_LEN],
}

/// Strict: exactly 448 bytes, a ServerHello reply prefix, and zero padding past the body in the last fragment.
pub fn decode_server_hello_fragment(datagram: &[u8]) -> Option<ServerHelloFragment<'_>> {
    if datagram.len() != PQ_DATAGRAM_SIZE {
        return None;
    }
    let Some((sender_prefix, PqReply::ServerHello(index))) = classify_reply(datagram) else {
        return None;
    };
    let slice: &[u8; HELLO_SLICE_LEN] = datagram[HELLO_HEADER_LEN..].try_into().unwrap();
    let content = slice_content_len(index as usize, HELLO_SLICE_LEN, SERVER_HELLO_BODY_LEN);
    if !all_zero(&slice[content..]) {
        return None;
    }
    Some(ServerHelloFragment {
        sender_prefix,
        index,
        hs_id: datagram[SELECTOR_LEN..HELLO_HEADER_LEN].try_into().unwrap(),
        slice,
    })
}

/// Strict: exactly 448 bytes, the KeyFetchRequest selector, all-zero padding after the id.
pub fn decode_key_fetch_request(datagram: &[u8]) -> Option<PeerId> {
    if datagram.len() != PQ_DATAGRAM_SIZE
        || classify_selector(datagram) != Some(PqSelector::KeyFetchRequest)
    {
        return None;
    }
    if !all_zero(&datagram[SELECTOR_LEN + ID_LEN..]) {
        return None;
    }
    Some(
        datagram[SELECTOR_LEN..SELECTOR_LEN + ID_LEN]
            .try_into()
            .unwrap(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFetchFragment<'a> {
    pub sender_prefix: u16,
    pub index: u8,
    /// 442 bytes, or 363 for the last fragment (padding already checked and stripped).
    pub slice: &'a [u8],
}

/// Strict: exactly 448 bytes, a KeyFetchResponse reply code, zero padding after the last slice.
pub fn decode_key_fetch_response_fragment(datagram: &[u8]) -> Option<KeyFetchFragment<'_>> {
    if datagram.len() != PQ_DATAGRAM_SIZE {
        return None;
    }
    let Some((sender_prefix, PqReply::KeyFetchResponse(index))) = classify_reply(datagram) else {
        return None;
    };
    let content = slice_content_len(index as usize, KEY_FETCH_SLICE_LEN, BLOB_LEN);
    let body = &datagram[SELECTOR_LEN..];
    if !all_zero(&body[content..]) {
        return None;
    }
    Some(KeyFetchFragment {
        sender_prefix,
        index,
        slice: &body[..content],
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Three-copy pacer
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacerState {
    /// Datagrams remain; `poll` returns the next due time.
    Running,
    /// All three copies were sent.
    Finished,
    /// Stopped early by the caller.
    Stopped,
}

/// Three whole copies of `n` datagrams, copy k (0..3) paced at `COPY_SPACING_NS[k]`, each copy in index order and
/// starting `COPY_GAP_NS` after the previous copy ends (`start + n·spacing + gap`). Datagram i of a copy is due at
/// `copy_start + i·spacing`.
#[derive(Clone, Debug)]
pub struct Pacer {
    n: u32,
    copy: usize,
    index: u32,
    /// Due time of datagram 0 of the current copy.
    base: u64,
    state: PacerState,
    end: u64,
}

impl Pacer {
    pub fn new(n: usize, now: u64) -> Self {
        assert!(n > 0 && n <= u32::MAX as usize);
        Pacer {
            n: n as u32,
            copy: 0,
            index: 0,
            base: now,
            state: PacerState::Running,
            end: 0,
        }
    }
    /// Start over with copy 1 at `now`.
    pub fn restart(&mut self, now: u64) {
        *self = Pacer::new(self.n as usize, now);
    }
    /// Early stop: no further datagrams.
    pub fn stop(&mut self) {
        self.state = PacerState::Stopped;
    }
    pub fn state(&self) -> PacerState {
        self.state
    }
    pub fn is_done(&self) -> bool {
        matches!(self.state, PacerState::Finished | PacerState::Stopped)
    }
    /// (copy 0..3, index) of the next datagram, if any.
    pub fn position(&self) -> Option<(usize, usize)> {
        (!self.is_done()).then_some((self.copy, self.index as usize))
    }
    pub fn next_due(&self) -> Option<u64> {
        (!self.is_done()).then(|| self.base + self.index as u64 * COPY_SPACING_NS[self.copy])
    }
    /// When copy 3 ends (ended) on the current schedule. Meaningless after `stop`.
    pub fn scheduled_end(&self) -> u64 {
        if self.state == PacerState::Finished {
            return self.end;
        }
        let n = self.n as u64;
        let mut t = self.base + n * COPY_SPACING_NS[self.copy];
        for sp in &COPY_SPACING_NS[self.copy + 1..] {
            t += COPY_GAP_NS + n * sp;
        }
        t
    }
    /// Emit every datagram index due at `now`. Returns the next due time, or None when done.
    pub fn poll(&mut self, now: u64, mut emit: impl FnMut(usize)) -> Option<u64> {
        loop {
            if self.is_done() {
                return None;
            }
            let sp = COPY_SPACING_NS[self.copy];
            let due = self.base + self.index as u64 * sp;
            if due > now {
                return Some(due);
            }
            if now - due > PACER_MAX_LATENESS_NS {
                // now >= due >= index·sp, so this cannot underflow.
                self.base = now - self.index as u64 * sp;
            }
            emit(self.index as usize);
            self.index += 1;
            if self.index == self.n {
                self.base += self.n as u64 * sp;
                self.copy += 1;
                if self.copy < COPY_SPACING_NS.len() {
                    self.base += COPY_GAP_NS;
                }
                self.index = 0;
                if self.copy == COPY_SPACING_NS.len() {
                    self.state = PacerState::Finished;
                    self.end = self.base;
                    return None;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Reassembly of fixed-slice messages (client side: ServerHello, KeyFetchResponse)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentOutcome {
    /// Not a well-formed fragment of this message (wrong kind, prefix or hs_id), or arrived after a final state.
    Ignored,
    /// Already held; nothing changed.
    Duplicate,
    /// New fragment stored; message still incomplete.
    Stored,
    /// This fragment completed the message.
    Complete,
}

#[derive(Clone, Debug)]
struct SliceAssembly {
    buf: Box<[u8]>,
    slice_len: usize,
    count: usize,
    mask: u64,
}

impl SliceAssembly {
    fn new(body_len: usize, slice_len: usize, count: usize) -> Self {
        debug_assert!(count <= 64);
        SliceAssembly {
            buf: vec![0; body_len].into_boxed_slice(),
            slice_len,
            count,
            mask: 0,
        }
    }
    fn is_complete(&self) -> bool {
        self.mask.count_ones() as usize == self.count
    }
    /// `slice` may include trailing padding (verified zero by the decoder); only the body part is kept.
    fn insert(&mut self, index: usize, slice: &[u8]) -> FragmentOutcome {
        if index >= self.count {
            return FragmentOutcome::Ignored;
        }
        if self.mask & (1 << index) != 0 {
            return FragmentOutcome::Duplicate;
        }
        let start = index * self.slice_len;
        let len = slice_content_len(index, self.slice_len, self.buf.len());
        self.buf[start..start + len].copy_from_slice(&slice[..len]);
        self.mask |= 1 << index;
        if self.is_complete() {
            FragmentOutcome::Complete
        } else {
            FragmentOutcome::Stored
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Initiator: ClientHello flight and ServerHello reassembly
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitiatorStatus {
    /// Still sending or waiting; poll again at `wake` (or on a received datagram).
    Sending { wake: u64 },
    /// The complete ServerHello is held (`take_server_hello`); ClientHello sending has stopped.
    Complete,
    /// The connect deadline passed without a complete ServerHello.
    TimedOut,
}

/// One handshake attempt (one `hs_id`) on the initiator.
pub struct InitiatorFlight {
    hs_id: HsId,
    responder_prefix: u16,
    datagrams: Box<[Datagram]>,
    pacer: Pacer,
    deadline: u64,
    attempts: u32,
    assembly: SliceAssembly,
    complete: bool,
    timed_out: bool,
}

impl InitiatorFlight {
    /// `responder_prefix` is `sender_prefix_for(responder id)`; `connect_deadline` bounds the whole attempt,
    /// whole-flight retries included. Sending starts at `now`: call `poll(now, ..)` right away.
    pub fn new(
        hs_id: HsId,
        responder_prefix: u16,
        client_hello_body: &[u8; CLIENT_HELLO_BODY_LEN],
        now: u64,
        connect_deadline: u64,
    ) -> Self {
        InitiatorFlight {
            hs_id,
            responder_prefix,
            datagrams: encode_client_hello(&hs_id, client_hello_body),
            pacer: Pacer::new(CLIENT_HELLO_FRAGMENTS, now),
            deadline: connect_deadline,
            attempts: 1,
            assembly: SliceAssembly::new(
                SERVER_HELLO_BODY_LEN,
                HELLO_SLICE_LEN,
                SERVER_HELLO_FRAGMENTS,
            ),
            complete: false,
            timed_out: false,
        }
    }
    pub fn hs_id(&self) -> &HsId {
        &self.hs_id
    }
    /// Number of whole-flight sends started (1 + retries).
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
    pub fn datagrams(&self) -> &[Datagram] {
        &self.datagrams
    }
    /// Send due ClientHello datagrams; starts a byte-identical whole-flight retry 1 s after copy 3 should have
    /// ended, until the connect deadline.
    pub fn poll(&mut self, now: u64, mut send: impl FnMut(&Datagram)) -> InitiatorStatus {
        if self.complete {
            return InitiatorStatus::Complete;
        }
        if self.timed_out || now >= self.deadline {
            self.pacer.stop();
            self.timed_out = true;
            return InitiatorStatus::TimedOut;
        }
        loop {
            let datagrams = &self.datagrams;
            if let Some(w) = self.pacer.poll(now, |i| send(&datagrams[i])) {
                return InitiatorStatus::Sending {
                    wake: w.min(self.deadline),
                };
            }
            let retry_at = self.pacer.scheduled_end() + CLIENT_HELLO_RETRY_AFTER_NS;
            if now < retry_at {
                return InitiatorStatus::Sending {
                    wake: retry_at.min(self.deadline),
                };
            }
            self.pacer.restart(now);
            self.attempts += 1;
        }
    }
    /// Feed a received datagram that may be a ServerHello fragment for this attempt.
    pub fn on_datagram(&mut self, datagram: &[u8]) -> FragmentOutcome {
        let Some(f) = decode_server_hello_fragment(datagram) else {
            return FragmentOutcome::Ignored;
        };
        if f.hs_id != self.hs_id || f.sender_prefix != self.responder_prefix || self.timed_out {
            return FragmentOutcome::Ignored;
        }
        if self.complete {
            return FragmentOutcome::Duplicate;
        }
        let r = self.assembly.insert(f.index as usize, f.slice);
        if r == FragmentOutcome::Complete {
            self.complete = true;
            self.pacer.stop();
        }
        r
    }
    pub fn is_complete(&self) -> bool {
        self.complete
    }
    /// The reassembled 11098-byte ServerHello body, once complete.
    pub fn server_hello(&self) -> Option<&[u8; SERVER_HELLO_BODY_LEN]> {
        self.complete
            .then(|| (&*self.assembly.buf).try_into().unwrap())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Responder: reassembly table and ServerHello flights
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlightKey {
    pub ip: Ipv6Addr,
    pub port: u16,
    pub hs_id: HsId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponderConfig {
    /// Global byte limit of the table (fragments, ServerHello datagrams and per-entry overhead).
    pub max_bytes: usize,
    /// Entry lifetime: from the first fragment while collecting; from completion once complete.
    pub lifetime_ns: u64,
}

impl Default for ResponderConfig {
    fn default() -> Self {
        ResponderConfig {
            max_bytes: DEFAULT_REASSEMBLY_LIMIT_BYTES,
            lifetime_ns: REASSEMBLY_LIFETIME_NS,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClientHelloEvent {
    /// Not a well-formed ClientHello fragment, an hs_id already rejected or confirmed, or no room in the table.
    Ignored,
    /// New fragment stored.
    Stored,
    /// Already held.
    Duplicate,
    /// The ClientHello is complete: run the handshake crypto, then `start_reply` or `reject`.
    Complete {
        key: FlightKey,
        body: Box<[u8; CLIENT_HELLO_BODY_LEN]>,
    },
    /// A fragment for an hs_id that already has a ServerHello. If the flight had finished and every ClientHello
    /// fragment index arrived again since the flight (re)started, it restarted from copy 1. Call `poll`.
    Answered,
}

enum Stage {
    Collecting {
        slices: [Option<Box<[u8; HELLO_SLICE_LEN]>>; CLIENT_HELLO_FRAGMENTS],
        mask: u32,
    },
    /// Complete, handed to the caller, awaiting `start_reply` / `reject`.
    Processing,
    Replying {
        datagrams: Box<[Datagram]>,
        pacer: Pacer,
        /// ClientHello fragment indices received since the flight (re)started. A restart needs all of them, so
        /// every flight answers a whole ClientHello copy: at most 2.6× amplification (34,944 B per 13,440 B).
        fresh: u32,
    },
    /// Rejected or confirmed: further fragments for this hs_id are ignored until the entry expires.
    Closed,
}

struct Entry {
    order: (u64, u64),
    cost: usize,
    stage: Stage,
}

/// One global table keyed by (source IP, port, hs_id), limited in bytes; oldest entry evicted when full.
pub struct Responder {
    config: ResponderConfig,
    entries: HashMap<FlightKey, Entry>,
    /// (expiry, sequence) → key; the first entry is the oldest.
    order: BTreeMap<(u64, u64), FlightKey>,
    seq: u64,
    bytes: usize,
    active: HashSet<FlightKey>,
}

const SERVER_HELLO_FLIGHT_BYTES: usize = SERVER_HELLO_FRAGMENTS * PQ_DATAGRAM_SIZE;
const ALL_CLIENT_HELLO_FRAGMENTS: u32 = (1 << CLIENT_HELLO_FRAGMENTS) - 1;

impl Responder {
    pub fn new(config: ResponderConfig) -> Self {
        Responder {
            config,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            seq: 0,
            bytes: 0,
            active: HashSet::new(),
        }
    }
    pub fn config(&self) -> &ResponderConfig {
        &self.config
    }
    /// Bytes currently charged against `max_bytes`.
    pub fn bytes_used(&self) -> usize {
        self.bytes
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn contains(&self, key: &FlightKey) -> bool {
        self.entries.contains_key(key)
    }

    fn remove(&mut self, key: &FlightKey) {
        if let Some(e) = self.entries.remove(key) {
            self.order.remove(&e.order);
            self.bytes -= e.cost;
            self.active.remove(key);
        }
    }

    /// Drop entries whose lifetime ended.
    pub fn expire(&mut self, now: u64) {
        while let Some((&(exp, _), &key)) = self.order.first_key_value() {
            if exp > now {
                break;
            }
            self.remove(&key);
        }
    }

    /// Evict oldest entries (never `protect`) until `extra` more bytes fit. False if impossible.
    fn make_room(&mut self, extra: usize, protect: Option<&FlightKey>) -> bool {
        while self.bytes + extra > self.config.max_bytes {
            let victim = self.order.values().find(|k| Some(*k) != protect).copied();
            match victim {
                Some(k) => self.remove(&k),
                None => return false,
            }
        }
        true
    }

    fn set_expiry(&mut self, key: &FlightKey, expires: u64) {
        let seq = self.seq;
        self.seq += 1;
        let e = self.entries.get_mut(key).unwrap();
        self.order.remove(&e.order);
        e.order = (expires, seq);
        self.order.insert(e.order, *key);
    }

    fn charge(&mut self, key: &FlightKey, cost: usize) {
        let e = self.entries.get_mut(key).unwrap();
        self.bytes = self.bytes - e.cost + cost;
        e.cost = cost;
    }

    /// Feed a received datagram from (ip, port) that classified as a ClientHello selector.
    pub fn on_client_hello(
        &mut self,
        now: u64,
        ip: Ipv6Addr,
        port: u16,
        datagram: &[u8],
    ) -> ClientHelloEvent {
        self.expire(now);
        let Some(f) = decode_client_hello_fragment(datagram) else {
            return ClientHelloEvent::Ignored;
        };
        let key = FlightKey {
            ip,
            port,
            hs_id: f.hs_id,
        };
        let index = f.index as usize;
        if !self.entries.contains_key(&key) {
            let cost = REASSEMBLY_ENTRY_OVERHEAD_BYTES + HELLO_SLICE_LEN;
            if !self.make_room(cost, None) {
                return ClientHelloEvent::Ignored;
            }
            self.entries.insert(
                key,
                Entry {
                    order: (0, 0),
                    cost: 0,
                    stage: Stage::Collecting {
                        slices: Default::default(),
                        mask: 0,
                    },
                },
            );
            self.set_expiry(&key, now + self.config.lifetime_ns);
            self.charge(&key, REASSEMBLY_ENTRY_OVERHEAD_BYTES);
        } else if let Stage::Collecting { mask, .. } = &self.entries[&key].stage
            && mask & (1 << index) == 0
            && !self.make_room(HELLO_SLICE_LEN, Some(&key))
        {
            return ClientHelloEvent::Ignored;
        }
        let e = self.entries.get_mut(&key).unwrap();
        match &mut e.stage {
            Stage::Closed => ClientHelloEvent::Ignored,
            Stage::Processing => ClientHelloEvent::Duplicate,
            Stage::Replying { pacer, fresh, .. } => {
                *fresh |= 1 << index;
                if pacer.state() == PacerState::Finished && *fresh == ALL_CLIENT_HELLO_FRAGMENTS {
                    pacer.restart(now);
                    *fresh = 0;
                }
                self.active.insert(key);
                ClientHelloEvent::Answered
            }
            Stage::Collecting { slices, mask } => {
                if *mask & (1 << index) != 0 {
                    return ClientHelloEvent::Duplicate;
                }
                slices[index] = Some(Box::new(*f.slice));
                *mask |= 1 << index;
                let new_cost = e.cost + HELLO_SLICE_LEN;
                if mask.count_ones() as usize != CLIENT_HELLO_FRAGMENTS {
                    self.charge(&key, new_cost);
                    return ClientHelloEvent::Stored;
                }
                let mut body = Box::new([0u8; CLIENT_HELLO_BODY_LEN]);
                for (i, s) in slices.iter().enumerate() {
                    let s = s.as_ref().unwrap();
                    let start = i * HELLO_SLICE_LEN;
                    let len = slice_content_len(i, HELLO_SLICE_LEN, CLIENT_HELLO_BODY_LEN);
                    body[start..start + len].copy_from_slice(&s[..len]);
                }
                e.stage = Stage::Processing;
                self.charge(&key, REASSEMBLY_ENTRY_OVERHEAD_BYTES);
                self.set_expiry(&key, now + self.config.lifetime_ns);
                ClientHelloEvent::Complete { key, body }
            }
        }
    }

    /// Start the ServerHello flight for a completed, valid ClientHello. `sender_prefix` is the responder's own.
    /// False if `key` is not awaiting a reply or the table has no room for the ServerHello.
    pub fn start_reply(
        &mut self,
        now: u64,
        key: &FlightKey,
        sender_prefix: u16,
        server_hello_body: &[u8; SERVER_HELLO_BODY_LEN],
    ) -> bool {
        self.expire(now);
        if !matches!(
            self.entries.get(key),
            Some(Entry {
                stage: Stage::Processing,
                ..
            })
        ) {
            return false;
        }
        if !self.make_room(SERVER_HELLO_FLIGHT_BYTES, Some(key)) {
            return false;
        }
        let e = self.entries.get_mut(key).unwrap();
        e.stage = Stage::Replying {
            datagrams: encode_server_hello(sender_prefix, &key.hs_id, server_hello_body),
            pacer: Pacer::new(SERVER_HELLO_FRAGMENTS, now),
            fresh: 0,
        };
        self.charge(
            key,
            REASSEMBLY_ENTRY_OVERHEAD_BYTES + SERVER_HELLO_FLIGHT_BYTES,
        );
        self.active.insert(*key);
        true
    }

    fn close(&mut self, key: &FlightKey) -> bool {
        let Some(e) = self.entries.get_mut(key) else {
            return false;
        };
        e.stage = Stage::Closed;
        self.charge(key, REASSEMBLY_ENTRY_OVERHEAD_BYTES);
        self.active.remove(key);
        true
    }

    /// The completed ClientHello failed validation: no reply; later fragments of this hs_id are ignored.
    pub fn reject(&mut self, key: &FlightKey) -> bool {
        self.close(key)
    }

    /// The first client message authenticated: stop the ServerHello for good.
    pub fn confirm(&mut self, key: &FlightKey) -> bool {
        self.close(key)
    }

    /// Send due ServerHello datagrams and expire entries.
    /// Returns the next wake time (flight datagram or entry expiry).
    pub fn poll(&mut self, now: u64, mut send: impl FnMut(&FlightKey, &Datagram)) -> Option<u64> {
        self.expire(now);
        let mut wake: Option<u64> = None;
        let entries = &mut self.entries;
        self.active.retain(|key| {
            let Some(Entry {
                stage: Stage::Replying {
                    datagrams, pacer, ..
                },
                ..
            }) = entries.get_mut(key)
            else {
                return false;
            };
            let Some(w) = pacer.poll(now, |i| send(key, &datagrams[i])) else {
                return false;
            };
            wake = Some(wake.map_or(w, |x| x.min(w)));
            true
        });
        if let Some((&(exp, _), _)) = self.order.first_key_value() {
            wake = Some(wake.map_or(exp, |x| x.min(exp)));
        }
        wake
    }
}

// ---------------------------------------------------------------------------------------------------------------
// KeyFetch
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFetchStatus {
    Pending {
        wake: u64,
    },
    /// All 8 fragments held: `blob()`; the caller still verifies it against the id.
    Complete,
    /// Fragments still missing 1 s after copy 3 of the response should have ended.
    Failed,
}

/// Client half of one fetch. The deadline assumes the response schedule starts when the request is sent
/// (`request time + three_copy_duration_ns(8) + 1 s` ≈ 1.42 s): RTT is unknown before a connection, and the 1 s
/// margin covers it.
///
/// The request is resent unchanged every [`KEY_FETCH_RESEND_NS`] while no response fragment has arrived (a lost
/// request, or one the server dropped by its per-IP rate limit, would otherwise fail the fetch); the first fragment
/// stops the resends. The deadline stays measured from the first request.
pub struct KeyFetchClient {
    id: PeerId,
    prefix: u16,
    assembly: SliceAssembly,
    fail_at: u64,
    failed: bool,
    request: Datagram,
    /// When the request is due again; None once a response fragment has arrived.
    resend_at: Option<u64>,
}

impl KeyFetchClient {
    /// Returns the client and the request datagram, to be sent at `now`; `resend_due` yields it again later.
    pub fn start(id: &PeerId, now: u64) -> (Self, Datagram) {
        let request = encode_key_fetch_request(id);
        let c = KeyFetchClient {
            id: *id,
            prefix: sender_prefix_for(id),
            assembly: SliceAssembly::new(BLOB_LEN, KEY_FETCH_SLICE_LEN, KEY_FETCH_FRAGMENTS),
            fail_at: now + three_copy_duration_ns(KEY_FETCH_FRAGMENTS) + KEY_FETCH_FAIL_AFTER_NS,
            failed: false,
            request,
            resend_at: Some(now + KEY_FETCH_RESEND_NS),
        };
        (c, request)
    }
    /// The identical request datagram if a resend is due at `now` (no fragment yet, not failed); the next resend
    /// is then `now + KEY_FETCH_RESEND_NS`.
    pub fn resend_due(&mut self, now: u64) -> Option<&Datagram> {
        match self.resend_at {
            Some(at) if now >= at && !self.failed && now < self.fail_at => {
                self.resend_at = Some(now + KEY_FETCH_RESEND_NS);
                Some(&self.request)
            }
            _ => None,
        }
    }
    pub fn id(&self) -> &PeerId {
        &self.id
    }
    pub fn fail_at(&self) -> u64 {
        self.fail_at
    }
    /// Feed a received datagram that may be a KeyFetchResponse fragment (prefix must be the id's).
    pub fn on_datagram(&mut self, datagram: &[u8]) -> FragmentOutcome {
        let Some(f) = decode_key_fetch_response_fragment(datagram) else {
            return FragmentOutcome::Ignored;
        };
        if f.sender_prefix != self.prefix || self.failed {
            return FragmentOutcome::Ignored;
        }
        self.resend_at = None;
        if self.assembly.is_complete() {
            return FragmentOutcome::Duplicate;
        }
        self.assembly.insert(f.index as usize, f.slice)
    }
    pub fn poll(&mut self, now: u64) -> KeyFetchStatus {
        if self.assembly.is_complete() {
            return KeyFetchStatus::Complete;
        }
        if self.failed || now >= self.fail_at {
            self.failed = true;
            return KeyFetchStatus::Failed;
        }
        let wake = match self.resend_at {
            Some(at) => at.min(self.fail_at),
            None => self.fail_at,
        };
        KeyFetchStatus::Pending { wake }
    }
    pub fn blob(&self) -> Option<&[u8; BLOB_LEN]> {
        self.assembly
            .is_complete()
            .then(|| (&*self.assembly.buf).try_into().unwrap())
    }
}

/// Token bucket in bytes; `capacity` is the burst.
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    rate: u64,
    capacity: u64,
    /// tokens · 1e9 (byte-nanoseconds of credit), so refills lose no fractions.
    scaled: u128,
    last: u64,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: u64, capacity: u64, now: u64) -> Self {
        TokenBucket {
            rate: bytes_per_sec,
            capacity,
            scaled: capacity as u128 * SEC as u128,
            last: now,
        }
    }
    fn refill(&mut self, now: u64) {
        let dt = now.saturating_sub(self.last) as u128;
        self.last = self.last.max(now);
        self.scaled =
            (self.scaled + dt * self.rate as u128).min(self.capacity as u128 * SEC as u128);
    }
    pub fn available(&mut self, now: u64) -> u64 {
        self.refill(now);
        (self.scaled / SEC as u128) as u64
    }
    pub fn is_full(&mut self, now: u64) -> bool {
        self.available(now) >= self.capacity
    }
    pub fn take(&mut self, now: u64, bytes: u64) -> bool {
        if self.available(now) < bytes {
            return false;
        }
        self.scaled -= bytes as u128 * SEC as u128;
        true
    }
}

pub const KEY_FETCH_RESPONSE_FLIGHT_BYTES: u64 =
    (3 * KEY_FETCH_FRAGMENTS * PQ_DATAGRAM_SIZE) as u64;

/// Rate limits on KeyFetchResponse bytes. A request is answered only if both buckets hold a whole response
/// (all three copies, 10752 B); otherwise it gets no reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFetchLimits {
    pub per_ip_bytes_per_sec: u64,
    pub per_ip_burst_bytes: u64,
    pub global_bytes_per_sec: u64,
    pub global_burst_bytes: u64,
    /// Per-IP buckets tracked at once; full (idle) buckets are pruned first, and requests from new IPs are
    /// refused while the table is full of non-idle buckets.
    pub max_tracked_ips: usize,
    /// Response flights in progress at once.
    pub max_flights: usize,
}

impl Default for KeyFetchLimits {
    fn default() -> Self {
        KeyFetchLimits {
            per_ip_bytes_per_sec: 64 << 10,
            per_ip_burst_bytes: 64 << 10,
            global_bytes_per_sec: 4 << 20,
            global_burst_bytes: 4 << 20,
            max_tracked_ips: 65536,
            max_flights: 4096,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFetchRequestOutcome {
    /// Not a well-formed KeyFetchRequest: no reply.
    Malformed,
    /// No local identity with that id: no reply.
    UnknownId,
    /// Over a rate limit: no reply.
    RateLimited,
    /// The three-copy response was scheduled; call `poll`.
    Accepted,
}

struct KeyFetchFlight {
    ip: Ipv6Addr,
    port: u16,
    datagrams: Box<[Datagram]>,
    pacer: Pacer,
}

/// Server half: answers requests for local identities with three whole copies (24 datagrams).
pub struct KeyFetchServer {
    limits: KeyFetchLimits,
    global: TokenBucket,
    per_ip: HashMap<Ipv6Addr, TokenBucket>,
    flights: Vec<KeyFetchFlight>,
}

impl KeyFetchServer {
    pub fn new(limits: KeyFetchLimits, now: u64) -> Self {
        KeyFetchServer {
            global: TokenBucket::new(limits.global_bytes_per_sec, limits.global_burst_bytes, now),
            limits,
            per_ip: HashMap::new(),
            flights: Vec::new(),
        }
    }
    pub fn flights_in_progress(&self) -> usize {
        self.flights.len()
    }
    /// `lookup` returns the local blob for an id this endpoint serves. The response is sent with that id's
    /// sender prefix.
    pub fn on_request<'b>(
        &mut self,
        now: u64,
        ip: Ipv6Addr,
        port: u16,
        datagram: &[u8],
        lookup: impl FnOnce(&PeerId) -> Option<&'b [u8; BLOB_LEN]>,
    ) -> KeyFetchRequestOutcome {
        let Some(id) = decode_key_fetch_request(datagram) else {
            return KeyFetchRequestOutcome::Malformed;
        };
        let Some(blob) = lookup(&id) else {
            return KeyFetchRequestOutcome::UnknownId;
        };
        if self.flights.len() >= self.limits.max_flights {
            return KeyFetchRequestOutcome::RateLimited;
        }
        let cost = KEY_FETCH_RESPONSE_FLIGHT_BYTES;
        if !self.per_ip.contains_key(&ip) && self.per_ip.len() >= self.limits.max_tracked_ips {
            self.per_ip.retain(|_, b| !b.is_full(now));
            if self.per_ip.len() >= self.limits.max_tracked_ips {
                return KeyFetchRequestOutcome::RateLimited;
            }
        }
        let limits = self.limits;
        let bucket = self.per_ip.entry(ip).or_insert_with(|| {
            TokenBucket::new(limits.per_ip_bytes_per_sec, limits.per_ip_burst_bytes, now)
        });
        if bucket.available(now) < cost || self.global.available(now) < cost {
            return KeyFetchRequestOutcome::RateLimited;
        }
        bucket.take(now, cost);
        self.global.take(now, cost);
        self.flights.push(KeyFetchFlight {
            ip,
            port,
            datagrams: encode_key_fetch_response(sender_prefix_for(&id), blob),
            pacer: Pacer::new(KEY_FETCH_FRAGMENTS, now),
        });
        KeyFetchRequestOutcome::Accepted
    }
    /// Send due response datagrams to (ip, port). Returns the next wake time.
    pub fn poll(
        &mut self,
        now: u64,
        mut send: impl FnMut(Ipv6Addr, u16, &Datagram),
    ) -> Option<u64> {
        let mut wake: Option<u64> = None;
        self.flights.retain_mut(|f| {
            let (ip, port, datagrams) = (f.ip, f.port, &f.datagrams);
            match f.pacer.poll(now, |i| send(ip, port, &datagrams[i])) {
                Some(w) => {
                    wake = Some(wake.map_or(w, |x| x.min(w)));
                    true
                }
                None => false,
            }
        });
        wake
    }
}

// ---------------------------------------------------------------------------------------------------------------
// LRU key cache
// ---------------------------------------------------------------------------------------------------------------

/// Peer key blobs by id, least recently used out. Entries are immutable (content-addressed).
pub struct KeyCache {
    slots: usize,
    tick: u64,
    map: HashMap<PeerId, (Box<[u8; BLOB_LEN]>, u64)>,
    order: BTreeMap<u64, PeerId>,
}

impl KeyCache {
    pub fn new(slots: usize) -> Self {
        KeyCache {
            slots,
            tick: 0,
            map: HashMap::new(),
            order: BTreeMap::new(),
        }
    }
    pub fn slots(&self) -> usize {
        self.slots
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn contains(&self, id: &PeerId) -> bool {
        self.map.contains_key(id)
    }
    /// Look up without changing the LRU order.
    pub fn peek(&self, id: &PeerId) -> Option<&[u8; BLOB_LEN]> {
        self.map.get(id).map(|(b, _)| &**b)
    }
    /// Move to newest; false if absent.
    pub fn touch(&mut self, id: &PeerId) -> bool {
        let Some((_, stamp)) = self.map.get_mut(id) else {
            return false;
        };
        self.order.remove(stamp);
        self.tick += 1;
        *stamp = self.tick;
        self.order.insert(self.tick, *id);
        true
    }
    /// Lookup for a connect: a hit moves the entry to newest.
    pub fn get(&mut self, id: &PeerId) -> Option<&[u8; BLOB_LEN]> {
        if !self.touch(id) {
            return None;
        }
        self.map.get(id).map(|(b, _)| &**b)
    }
    /// Insert as newest (an existing entry is only touched: content-addressed blobs never change).
    /// The caller has verified `blob` hashes to `id`. Evicts the least recently used entry when full.
    pub fn put(&mut self, id: &PeerId, blob: &[u8; BLOB_LEN]) {
        if self.slots == 0 || self.touch(id) {
            return;
        }
        while self.map.len() >= self.slots {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            self.map.remove(&old);
        }
        self.tick += 1;
        self.map.insert(*id, (Box::new(*blob), self.tick));
        self.order.insert(self.tick, *id);
    }
    /// Out-of-band key (`preload_peer_key`); same as `put`.
    pub fn preload(&mut self, id: &PeerId, blob: &[u8; BLOB_LEN]) {
        self.put(id, blob)
    }
    pub fn remove(&mut self, id: &PeerId) -> bool {
        match self.map.remove(id) {
            Some((_, stamp)) => {
                self.order.remove(&stamp);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
#[path = "pq_wire_tests.rs"]
mod tests;
