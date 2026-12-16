pub mod lockfree {
    //! Single-owner bounded, isolated send lanes. No library threads are spawned.
    //!
    //! `try_send` moves the Vec allocation only on success; false leaves it untouched. Each association and logical queue
    //! has its own FIFO: a core-credit stall does not block another lane. Accepted sends have no completion event.
    //! Unknown/disconnected peers, invalid queues and oversized sends are consumed, dropped and counted. Full receive
    //! rings drop data, not lifecycle events. Disconnect is local cancellation, not a wire close; a remote peer may
    //! reconnect. Byte limits and `queued_send_bytes` count payload lengths through the last planned send attempt,
    //! excluding spare Vec capacity, FEC allocations and protocol overhead; they are not process-memory limits.
    use crate::port::{Endpoint, Port, Ready};
    use crate::ring::Ring;
    use crate::stp::{ConnectionKey, Dscp, IdentityKeyPair, STPAddress};
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::marker::PhantomData;
    use std::sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    };
    #[derive(Debug, Clone, Copy)]
    pub struct RingConfig {
        pub send: usize,
        pub control: usize,
        pub receive: usize,
    }
    impl Default for RingConfig {
        fn default() -> Self {
            Self {
                send: 128,
                control: 32,
                receive: 128,
            }
        }
    }
    /// Limits for accepted application sends, including work already admitted to the protocol core.
    /// Bytes are payload lengths, not allocation capacities or a process/RSS bound. An explicit cap below
    /// `max_message_size` is valid: a larger payload always returns false, unchanged.
    #[derive(Debug, Clone)]
    pub struct SendQueueConfig {
        /// None derives max(4 MiB, max_message_size) per (association, logical queue).
        pub per_queue_bytes: Option<u64>,
        /// Optional overrides by logical queue index; omitted/None entries inherit the default.
        pub queue_bytes: Vec<Option<u64>>,
        /// None derives max(64 MiB, four times the largest effective per-queue limit).
        pub global_bytes: Option<u64>,
        /// Lazy lanes retained until their association closes, including lanes still owned by the core.
        /// Must be 1..=65536. Receive-only peers do not allocate lanes.
        pub max_active_queues: usize,
        /// Aggregate outstanding messages, including empty messages, lane rings and core work.
        /// Must be 1..=16777216.
        pub max_queued_messages: usize,
    }
    impl Default for SendQueueConfig {
        fn default() -> Self {
            Self {
                per_queue_bytes: None,
                queue_bytes: Vec::new(),
                global_bytes: None,
                max_active_queues: 1024,
                max_queued_messages: 65536,
            }
        }
    }
    #[derive(Debug)]
    pub(crate) struct SendBudget {
        pub limits: Box<[u64]>,
        pub global_limit: u64,
        pub bytes: AtomicU64,
        pub messages: AtomicUsize,
        pub lanes: AtomicUsize,
        pub pending: AtomicUsize,
        pub epoch: AtomicU64,
        pub max_lanes: usize,
        pub max_messages: usize,
        pub ready: Arc<Ready>,
    }
    impl SendBudget {
        pub(crate) fn new(
            config: SendQueueConfig,
            maximum: usize,
            queues: usize,
            ready: Arc<Ready>,
        ) -> Arc<Self> {
            assert!(
                config.queue_bytes.len() <= queues,
                "too many send queue byte overrides"
            );
            assert!((1..=65536).contains(&config.max_active_queues));
            assert!((1..=16777216).contains(&config.max_queued_messages));
            let default = config
                .per_queue_bytes
                .unwrap_or((maximum as u64).max(4 * 1024 * 1024));
            let limits: Box<[_]> = (0..queues)
                .map(|q| {
                    config
                        .queue_bytes
                        .get(q)
                        .copied()
                        .flatten()
                        .unwrap_or(default)
                })
                .collect();
            assert!(default != 0 && default <= u64::MAX / 4);
            assert!(limits.iter().all(|&n| n != 0 && n <= u64::MAX / 4));
            let global_limit = config
                .global_bytes
                .unwrap_or((64 * 1024 * 1024).max(4 * limits.iter().copied().max().unwrap()));
            assert!(global_limit != 0);
            Arc::new(Self {
                limits,
                global_limit,
                bytes: AtomicU64::new(0),
                messages: AtomicUsize::new(0),
                lanes: AtomicUsize::new(0),
                pending: AtomicUsize::new(0),
                epoch: AtomicU64::new(0),
                max_lanes: config.max_active_queues,
                max_messages: config.max_queued_messages,
                ready,
            })
        }
        pub(crate) fn released(&self) {
            self.epoch.fetch_add(1, Ordering::SeqCst);
            self.ready.notify();
        }
    }
    #[derive(Debug)]
    pub(crate) struct Account {
        pub bytes: AtomicU64,
        pub budget: Arc<SendBudget>,
    }
    impl Account {
        pub(crate) fn release(&self, bytes: u64, messages: usize) {
            self.bytes.fetch_sub(bytes, Ordering::Relaxed);
            self.budget.bytes.fetch_sub(bytes, Ordering::Relaxed);
            self.budget.messages.fetch_sub(messages, Ordering::Relaxed);
            self.budget.released();
        }
    }
    impl Drop for Account {
        fn drop(&mut self) {
            self.budget.lanes.fetch_sub(1, Ordering::Relaxed);
            self.budget.released();
        }
    }
    pub(crate) struct SendLane {
        pub ring: Ring<SendMessage>,
        pub account: Arc<Account>,
    }
    pub(crate) struct PeerSend {
        // Bit 0: producer in critical section; bit 1: permanently closed. Close never waits.
        state: AtomicUsize,
        pub queues: Box<[OnceLock<SendLane>]>,
        pub budget: Arc<SendBudget>,
        pub slots: usize,
    }
    impl PeerSend {
        pub(crate) fn new(budget: Arc<SendBudget>, slots: usize) -> Arc<Self> {
            Arc::new(Self {
                state: AtomicUsize::new(0),
                queues: (0..budget.limits.len()).map(|_| OnceLock::new()).collect(),
                budget,
                slots,
            })
        }
        fn enter(&self) -> bool {
            self.state
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        }
        fn leave(&self) {
            if self
                .state
                .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                // close observed an active producer and handed exclusive consumption to us.
                // The pump will never access this association's rings again. Keep bit 0 set
                // until draining completes, then publish the permanently closed state.
                self.drain();
                self.state.store(2, Ordering::SeqCst);
            }
        }
        pub(crate) fn is_closed(&self) -> bool {
            self.state.load(Ordering::Acquire) & 2 != 0
        }
        fn drain(&self) {
            for lane in self.queues.iter().filter_map(OnceLock::get) {
                while let Some(message) = unsafe { lane.ring.pop() } {
                    self.budget.pending.fetch_sub(1, Ordering::Relaxed);
                    drop(message);
                }
            }
            self.budget.released();
        }
        /// Only the pump calls close. It never waits for the producer: an in-progress
        /// producer inherits exclusive drain ownership on leaving its critical section.
        /// The pump must remove this association from its admission scan before consuming again.
        pub(crate) fn close(&self) {
            if self.state.fetch_or(2, Ordering::SeqCst) == 0 {
                self.drain();
            }
        }
    }

    pub(crate) struct NativeEvent {
        pub event: Event,
        pub association: Option<Arc<PeerSend>>,
    }
    impl From<Event> for NativeEvent {
        fn from(event: Event) -> Self {
            Self {
                event,
                association: None,
            }
        }
    }
    pub(crate) struct SendMessage {
        pub class: Dscp,
        pub payload: Vec<u8>,
        pub charge: Charge,
    }
    pub(crate) struct Charge {
        cell: Option<Arc<Account>>,
        bytes: u64,
    }
    impl Charge {
        pub(crate) fn transfer(mut self) -> (Arc<Account>, u64) {
            (self.cell.take().unwrap(), self.bytes)
        }
    }
    impl Drop for Charge {
        fn drop(&mut self) {
            if let Some(cell) = &self.cell {
                cell.release(self.bytes, 1);
            }
        }
    }
    /// Capacity of the listen table: at most this many identities listen at once.
    pub const LISTEN_SLOTS: usize = 64;
    pub enum Control {
        /// Open an association to `address` from the local identity `from` (which need not
        /// be listening). Automatic reconnects of the association reuse `from`.
        Connect {
            from: IdentityKeyPair,
            address: STPAddress,
        },
        /// Disconnects whatever association holds this key when the pump applies
        /// it. Racy: if the association the application meant was replaced (or
        /// restarted into a new one) after it enqueued this, the later one is
        /// disconnected. Prefer `DisconnectAssociation`.
        Disconnect(ConnectionKey),
        /// Replaces all four rate caps; applies to existing connections at once.
        SetRateLimits(crate::stp::RateLimits),
        /// Accept incoming handshakes addressed to an identity. Built only by
        /// [`LockfreeEndpoint::try_listen`], which owns the listen slot bookkeeping.
        Listen(ListenRequest),
        /// Disconnects only the association with this `handshake_hash` (from its
        /// `Connected` event). A no-op when the key's current association is a
        /// different one or none; it does not cancel a pending connect or an
        /// automatic restart (`Disconnect` does).
        DisconnectAssociation {
            peer: ConnectionKey,
            handshake_hash: [u8; 64],
        },
        /// Sets one live association's receive admission maximum to `bytes`
        /// (`1..=max_message_size`). Applied in control order; completes with
        /// exactly one `Event::ReceiveMaximum` echoing `token`, unless the pump
        /// stops first. Applies to messages not yet admitted; a message already
        /// storing content keeps the maximum it was admitted under. A later
        /// association of the key (restart, replacement) starts again from
        /// `NetworkThreadOptions::receive_maximum`.
        SetReceiveMaximum {
            peer: ConnectionKey,
            handshake_hash: [u8; 64],
            bytes: usize,
            token: u64,
        },
    }
    /// Outcome of `Control::SetReceiveMaximum` (same codes as Brevis).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReceiveMaximumResult {
        Applied = 0,
        /// No established association for the key (none, connecting, or restarting).
        UnknownPeer = 1,
        /// The key's established association has a different handshake hash.
        StaleAssociation = 2,
        /// `bytes` was 0 or above `max_message_size`.
        Invalid = 3,
    }
    /// An admitted [`Control::Listen`] record (opaque: use [`LockfreeEndpoint::try_listen`]).
    pub struct ListenRequest {
        pub(crate) slot: usize,
        pub(crate) identity: IdentityKeyPair,
    }
    /// True for an identity the pump can answer handshakes with: a 32-byte public key/id and
    /// a supported connect magic1 (pqIK3 also needs its parsed key triplet).
    pub(crate) fn listenable(identity: &IdentityKeyPair) -> bool {
        use crate::stp::{CONNECT_MAGIC1_PLAIN_TEXT, CONNECT_MAGIC1_PQ3};
        identity.public.len() == 32
            && if identity.magic1 == CONNECT_MAGIC1_PQ3 {
                identity.pq.is_some()
            } else {
                identity.private.len() == 32
                    && (identity.magic1 == CONNECT_MAGIC1_PLAIN_TEXT
                        || crate::stp::crypto_string_from_connect_magic1(identity.magic1).is_some())
            }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DisconnectReason {
        Local,
        TimedOut,
        /// A confirmed fresh handshake replaced this association at the same endpoint.
        Replaced,
        /// A local source-address observation changed; a fresh association is being attempted.
        NetworkChanged,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConnectFailure {
        TimedOut,
        InvalidAddress,
        /// pqIK3 only: the peer's public key blob could not be obtained by KeyFetch
        /// (no complete, id-matching response within the KeyFetch timeout,
        /// docs/PQ_HANDSHAKE.md §4.2). The address's id is wrong, the peer is down,
        /// or the response was lost.
        KeyFetchFailed,
    }
    pub enum Event {
        Connected {
            peer: ConnectionKey,
            address: STPAddress,
            handshake_hash: [u8; 64],
            /// Negotiated application protocol ID, bound to this association.
            magic2: u64,
        },
        ConnectFailed {
            address: STPAddress,
            reason: ConnectFailure,
        },
        Disconnected {
            peer: ConnectionKey,
            reason: DisconnectReason,
        },
        Message {
            peer: ConnectionKey,
            data: Vec<u8>,
        },
        /// Completion of `Control::SetReceiveMaximum`, ordered with the
        /// association's other events: messages after it were admitted under
        /// the new maximum.
        ReceiveMaximum {
            peer: ConnectionKey,
            handshake_hash: [u8; 64],
            bytes: usize,
            token: u64,
            result: ReceiveMaximumResult,
        },
    }
    #[derive(Default)]
    pub(crate) struct Counters {
        pub sent: AtomicU64,
        pub received: AtomicU64,
        pub send_dropped_unknown: AtomicU64,
        pub send_dropped_oversized: AtomicU64,
        pub send_dropped_invalid_queue: AtomicU64,
        pub receive_dropped_full: AtomicU64,
        pub inbound_refused_full: AtomicU64,
        pub hello_queued: AtomicU64,
        pub hello_duplicates: AtomicU64,
        pub hello_backlog_full: AtomicU64,
        pub send_head_blocked: AtomicU64,
        pub network_events: AtomicU64,
        pub network_checks: AtomicU64,
        pub network_teardowns: AtomicU64,
        pub pq_migrations_started: AtomicU64,
        pub pq_migrations: AtomicU64,
        pub pq_migration_failures: AtomicU64,
    }
    #[derive(Default, Debug, Clone, Copy)]
    pub struct Stats {
        pub sent: u64,
        pub received: u64,
        pub send_dropped_unknown: u64,
        pub send_dropped_oversized: u64,
        pub send_dropped_invalid_queue: u64,
        pub receive_dropped_full: u64,
        pub inbound_refused_full: u64,
        /// Noise ClientHellos queued for their handshake (stp's hello backlog).
        pub hello_queued: u64,
        /// Byte-identical copies of a hello still queued or being read, dropped (the queued one answers).
        pub hello_duplicates: u64,
        /// Hellos dropped because the bounded backlog was full (the client resends).
        pub hello_backlog_full: u64,
        pub send_head_blocked: u64,
        /// OS network-change notifications that survived filtering (each schedules a per-peer check).
        pub network_events: u64,
        /// Per-peer network checks that ran.
        pub network_checks: u64,
        /// Associations torn down (Disconnected NetworkChanged, then restarted) by those checks.
        pub network_teardowns: u64,
        /// Self-migration attempts this pump started as initiator (docs/PQ_HANDSHAKE.md §3.6).
        pub pq_migrations_started: u64,
        /// Self-migrations this pump completed as initiator (old association retired, a
        /// fresh one installed). The responder cannot tell a self-migration from a peer
        /// restart, so its replacements are not counted here.
        pub pq_migrations: u64,
        /// Self-migration attempts dropped (the old association continued untouched).
        pub pq_migration_failures: u64,
    }
    pub struct LockfreeEndpoint {
        owner: Endpoint,
        _single_owner: PhantomData<Cell<()>>,
        peers: HashMap<ConnectionKey, Arc<PeerSend>>,
        blocked_epoch: Option<u64>,
        /// Records admitted to the control ring so far: the next record's sequence number.
        /// The pump numbers the records it pops the same way.
        control_seq: u64,
        /// Application view of the listen slots: (magic1, public key/id) per claimed slot.
        listen: Box<[Option<(u64, [u8; 32])>]>,
    }
    #[inline]
    fn admit<T>(inner: &Port, ring: &Ring<T>, full: &AtomicBool, make: impl FnOnce() -> T) -> bool {
        if inner.stop.load(Ordering::Acquire) || inner.exited.load(Ordering::Acquire) {
            return false;
        }
        if !ring.has_space() {
            full.store(true, Ordering::SeqCst);
            if !ring.has_space() {
                return false;
            }
            full.store(false, Ordering::SeqCst);
        }
        full.store(false, Ordering::SeqCst);
        assert!(unsafe { ring.push(make()) }.is_ok());
        inner.wake.notify();
        true
    }
    impl LockfreeEndpoint {
        pub(crate) fn new(owner: Endpoint) -> Self {
            Self {
                owner,
                _single_owner: PhantomData,
                peers: HashMap::new(),
                blocked_epoch: None,
                control_seq: 0,
                listen: vec![None; LISTEN_SLOTS].into_boxed_slice(),
            }
        }
        /// Move a payload into its association/queue FIFO. False preserves its allocation and contents.
        /// Backpressure may be lane slots, lane bytes, aggregate bytes/messages, or active-lane capacity.
        /// Unknown peers (including before consuming Connected), invalid queues and oversized payloads
        /// are consumed and synchronously counted as drops, not buffered for a future association.
        pub fn try_send(
            &mut self,
            peer: ConnectionKey,
            queue: usize,
            class: Dscp,
            payload: &mut Vec<u8>,
        ) -> bool {
            let inner = &self.owner.inner;
            let n = inner.native.get().unwrap();
            self.blocked_epoch = Some(n.budget.epoch.load(Ordering::SeqCst));
            if inner.stop.load(Ordering::Acquire) || inner.exited.load(Ordering::Acquire) {
                return false;
            }
            let drop_counter = if payload.len() > inner.max_payload {
                Some(&n.counters.send_dropped_oversized)
            } else if queue >= inner.send_queues {
                Some(&n.counters.send_dropped_invalid_queue)
            } else if self.peers.get(&peer).is_none_or(|p| p.is_closed()) {
                Some(&n.counters.send_dropped_unknown)
            } else {
                None
            };
            if let Some(counter) = drop_counter {
                counter.fetch_add(1, Ordering::Relaxed);
                drop(std::mem::take(payload));
                self.blocked_epoch = None;
                return true;
            }
            let association = self.peers.get(&peer).unwrap();
            if !association.enter() {
                n.counters
                    .send_dropped_unknown
                    .fetch_add(1, Ordering::Relaxed);
                drop(std::mem::take(payload));
                self.blocked_epoch = None;
                return true;
            }
            struct Producer<'a>(&'a PeerSend);
            impl Drop for Producer<'_> {
                fn drop(&mut self) {
                    self.0.leave();
                }
            }
            let _producer = Producer(association);
            let bytes = payload.len() as u64;
            let budget = &n.budget;
            // The endpoint is the only producer of reservations; the pump only releases them.
            if bytes > budget.limits[queue]
                || bytes
                    > budget
                        .global_limit
                        .saturating_sub(budget.bytes.load(Ordering::Acquire))
                || budget.messages.load(Ordering::Acquire) >= budget.max_messages
            {
                return false;
            }
            if association.queues[queue].get().is_none() {
                if budget.lanes.load(Ordering::Acquire) >= budget.max_lanes {
                    return false;
                }
                budget.lanes.fetch_add(1, Ordering::Relaxed);
                assert!(
                    association.queues[queue]
                        .set(SendLane {
                            ring: Ring::new(association.slots),
                            account: Arc::new(Account {
                                bytes: AtomicU64::new(0),
                                budget: budget.clone()
                            }),
                        })
                        .is_ok()
                );
            }
            let lane = association.queues[queue].get().unwrap();
            if !lane.ring.has_space()
                || bytes
                    > budget.limits[queue].saturating_sub(lane.account.bytes.load(Ordering::Acquire))
            {
                return false;
            }
            lane.account.bytes.fetch_add(bytes, Ordering::Relaxed);
            budget.bytes.fetch_add(bytes, Ordering::Relaxed);
            budget.messages.fetch_add(1, Ordering::Relaxed);
            budget.pending.fetch_add(1, Ordering::Release);
            assert!(
                unsafe {
                    lane.ring.push(SendMessage {
                        class,
                        payload: std::mem::take(payload),
                        charge: Charge {
                            cell: Some(lane.account.clone()),
                            bytes,
                        },
                    })
                }
                .is_ok()
            );
            self.blocked_epoch = None;
            inner.wake.notify();
            true
        }
        pub fn queued_send_bytes(&self, peer: ConnectionKey, queue: usize) -> u64 {
            if self.owner.inner.stop.load(Ordering::Acquire) || self.is_finished() {
                return 0;
            }
            self.peers
                .get(&peer)
                .filter(|p| !p.is_closed())
                .and_then(|p| p.queues.get(queue))
                .and_then(OnceLock::get)
                .map_or(0, |lane| lane.account.bytes.load(Ordering::Relaxed))
        }
        pub fn try_control(&mut self, control: Control) -> bool {
            let inner = &self.owner.inner;
            let n = inner.native.get().unwrap();
            let admitted = admit(inner, &n.control, &n.control_full, || control);
            if admitted {
                self.control_seq += 1;
            }
            admitted
        }
        /// Connect to `address` as the local identity `from` (copied; it does not have to be
        /// listening, and its magic1 must equal the address's). The pump reports the outcome
        /// as Connected or ConnectFailed; connecting to `from`'s own key fails InvalidAddress.
        /// False when the control ring is full or the endpoint is closed.
        pub fn try_connect(&mut self, from: &IdentityKeyPair, address: STPAddress) -> bool {
            self.try_control(Control::Connect {
                from: from.clone(),
                address,
            })
        }
        /// Ask the pump to accept incoming handshakes addressed to `identity` (its secret is
        /// copied into the library). Takes effect when the pump drains the control ring.
        /// Listening again with an identity that already listens reuses its slot. False when
        /// the identity is not listenable, the listen table ([`LISTEN_SLOTS`]) is full, the
        /// control ring is full or the endpoint is closed; the caller may retry.
        pub fn try_listen(&mut self, identity: &IdentityKeyPair) -> bool {
            if !listenable(identity) {
                return false;
            }
            let key = (identity.magic1, <[u8; 32]>::try_from(&identity.public[..]).unwrap());
            let Some(slot) = self
                .listen
                .iter()
                .position(|s| *s == Some(key))
                .or_else(|| self.listen.iter().position(Option::is_none))
            else {
                return false;
            };
            if !self.try_control(Control::Listen(ListenRequest {
                slot,
                identity: identity.clone(),
            })) {
                return false;
            }
            self.listen[slot] = Some(key);
            true
        }
        /// Stop accepting new incoming handshakes for every listening identity with this public
        /// key/id. Cannot fail and takes effect at once, even with a full control ring: the pump
        /// refuses new handshakes for it from now on and ignores every Listen record for it
        /// admitted before this call. A later `try_listen` listens again. Established
        /// associations keep running, but only listening identities answer hellos: from this
        /// call on the peer can no longer replace, re-key or pqIK3-migrate an association of
        /// this identity.
        pub fn stop_listen(&mut self, public: &[u8; 32]) {
            let n = self.owner.inner.native.get().unwrap();
            for (slot, entry) in self.listen.iter_mut().enumerate() {
                if entry.is_some_and(|(_, key)| key == *public) {
                    n.listen_min_seq[slot].store(self.control_seq, Ordering::SeqCst);
                    *entry = None;
                }
            }
            self.owner.inner.wake.notify();
        }
        pub fn try_disconnect(&mut self, peer: ConnectionKey) -> bool {
            self.try_control(Control::Disconnect(peer))
        }
        /// `Control::DisconnectAssociation`: disconnects `peer` only while its
        /// association is the one with `handshake_hash`.
        pub fn try_disconnect_association(
            &mut self,
            peer: ConnectionKey,
            handshake_hash: [u8; 64],
        ) -> bool {
            self.try_control(Control::DisconnectAssociation {
                peer,
                handshake_hash,
            })
        }
        /// `Control::SetReceiveMaximum`. False when the control ring is full.
        pub fn try_set_receive_maximum(
            &mut self,
            peer: ConnectionKey,
            handshake_hash: [u8; 64],
            bytes: usize,
            token: u64,
        ) -> bool {
            self.try_control(Control::SetReceiveMaximum {
                peer,
                handshake_hash,
                bytes,
                token,
            })
        }
        /// Replaces the pump's rate caps at runtime (`None` lifts a cap; a `max_pps`
        /// given at construction keeps bounding each connection's send rate). False
        /// when the control ring is full, like the other control calls.
        pub fn try_set_rate_limits(&mut self, limits: crate::stp::RateLimits) -> bool {
            self.try_control(Control::SetRateLimits(limits))
        }
        pub fn try_recv(&mut self) -> Option<Event> {
            let n = self.owner.inner.native.get().unwrap();
            let envelope = unsafe { n.events.pop() }?;
            self.owner.inner.wake.notify();
            match &envelope.event {
                Event::Connected { peer, .. } => {
                    self.peers
                        .insert(*peer, envelope.association.expect("Connected association"));
                }
                Event::Disconnected { peer, .. } => {
                    if self.peers.get(peer).is_some_and(|current| {
                        envelope
                            .association
                            .as_ref()
                            .is_some_and(|old| Arc::ptr_eq(old, current))
                    }) {
                        self.peers.remove(peer);
                    }
                }
                _ => {}
            }
            Some(envelope.event)
        }
        pub fn stats(&self) -> Stats {
            let c = &self.owner.inner.native.get().unwrap().counters;
            Stats {
                sent: c.sent.load(Ordering::Relaxed),
                received: c.received.load(Ordering::Relaxed),
                send_dropped_unknown: c.send_dropped_unknown.load(Ordering::Relaxed),
                send_dropped_oversized: c.send_dropped_oversized.load(Ordering::Relaxed),
                send_dropped_invalid_queue: c.send_dropped_invalid_queue.load(Ordering::Relaxed),
                receive_dropped_full: c.receive_dropped_full.load(Ordering::Relaxed),
                inbound_refused_full: c.inbound_refused_full.load(Ordering::Relaxed),
                hello_queued: c.hello_queued.load(Ordering::Relaxed),
                hello_duplicates: c.hello_duplicates.load(Ordering::Relaxed),
                hello_backlog_full: c.hello_backlog_full.load(Ordering::Relaxed),
                send_head_blocked: c.send_head_blocked.load(Ordering::Relaxed),
                network_events: c.network_events.load(Ordering::Relaxed),
                network_checks: c.network_checks.load(Ordering::Relaxed),
                network_teardowns: c.network_teardowns.load(Ordering::Relaxed),
                pq_migrations_started: c.pq_migrations_started.load(Ordering::Relaxed),
                pq_migrations: c.pq_migrations.load(Ordering::Relaxed),
                pq_migration_failures: c.pq_migration_failures.load(Ordering::Relaxed),
            }
        }
        pub fn park_until_ready(&mut self) -> bool {
            let ready = &self.owner.inner.ready;
            let mut observed = ready.generation.load(Ordering::SeqCst) as u64;
            let n = self.owner.inner.native.get().unwrap();
            if n.events.has_value()
                || !n.stats_result.load(Ordering::Acquire).is_null()
                || self
                    .blocked_epoch
                    .is_some_and(|epoch| epoch != n.budget.epoch.load(Ordering::SeqCst))
                || (n.control_full.load(Ordering::SeqCst) && n.control.has_space())
            {
                return true;
            }
            if self.is_finished() || self.owner.inner.stop.load(Ordering::Acquire) {
                return false;
            }
            ready.wait(&mut observed);
            n.events.has_value()
                || !(self.is_finished() || self.owner.inner.stop.load(Ordering::Acquire))
        }
        pub fn request_protocol_stats(&self) {
            self.owner
                .inner
                .native
                .get()
                .unwrap()
                .stats_requested
                .store(true, Ordering::Release);
            self.owner.inner.wake.notify();
        }
        pub fn try_protocol_stats(&self) -> Option<crate::stp::NetworkThreadPull> {
            let ptr = self
                .owner
                .inner
                .native
                .get()
                .unwrap()
                .stats_result
                .swap(std::ptr::null_mut(), Ordering::AcqRel);
            if ptr.is_null() {
                None
            } else {
                Some(unsafe { *Box::from_raw(ptr) })
            }
        }
        pub fn readiness(&self) -> Arc<Ready> {
            self.owner.readiness()
        }
        pub fn close(&self) {
            self.owner.close();
        }
        pub fn is_finished(&self) -> bool {
            self.owner.is_finished()
        }
    }
}
pub mod pump {
    //! The [`Pump`] that owns the socket and protocol state.
    //!
    //! This module is also the compatibility path for the layout before `src/pump/` was flattened: the endpoint types
    //! remain re-exported here, and [`pump::port`](port) / [`pump::port::lockfree`](port::lockfree) re-export the
    //! top-level [`crate::port`] and [`crate::lockfree`] modules. New code can use either path; both name the same items.
    pub use crate::lockfree::{
        ConnectFailure, Control, DisconnectReason, Event, LISTEN_SLOTS, ListenRequest,
        LockfreeEndpoint, RingConfig, SendQueueConfig, Stats,
    };
    /// Compatibility path: re-exports [`crate::port`], with [`crate::lockfree`] nested as `port::lockfree`, as before
    /// `src/pump/` was flattened.
    pub mod port {
        pub use crate::port::*;
        /// Compatibility path: re-exports [`crate::lockfree`].
        pub mod lockfree {
            pub use crate::lockfree::*;
        }
    }
    use std::time::{Duration, Instant};
    /// Exclusive socket/protocol owner. Move this value to a thread, or call it in frame slack. Application operations live
    /// on LockfreeEndpoint, never on Pump.
    ///
    /// Protocol clock samples remain at packet boundaries. Traversals with no fresh sample check every eight bookkeeping
    /// units. Native admissions inspect at most 32 lane/control candidates per protocol pass, checking the caller deadline
    /// before each candidate except the first owed scan. Blocked sends stay in their own lane; a persistent round-robin
    /// cursor advances even on empty or blocked lanes. A native Wirehair
    /// encode/decode/recovery call cannot be preempted. OS scheduling and allocator latency are not hard real-time bounded.
    /// Logical messages up to 1 GiB use native codec units no larger than 2 MiB. Explicit protocol telemetry also incurs
    /// work proportional to connections/queues. Dropping Pump closes the UDP socket and publishes endpoint termination.
    ///
    /// Forward progress: a `run_until` call entered before its deadline inspects one pending lane/control candidate and completes
    /// one unit (one received datagram, one data send, one FEC completion/sweep entry, one fresh reconnect handshake,
    /// one connection send step or eight bookkeeping units; an idle pass counts), even if the deadline passes during calibration/preemption. The cooperative
    /// overshoot bound is one admission plus one such unit. An unfinished 150 us active retry quantum is never shortened:
    /// only the owed candidate may be inspected inside it, and the owed unit waits for a call after it ends. Calls entered
    /// at/after their deadline still observe local addresses and schedule connection refresh, but do no protocol work.
    /// Every run call pays for fresh OS route probes; address-change teardown also scales with the old associations.
    pub struct Pump {
        pub(crate) run: Box<dyn FnMut(Deadline) -> Option<Instant> + Send>,
        pub(crate) wakeup: Option<Instant>,
    }
    pub(crate) struct Deadline {
        pub(crate) instant: Instant,
        pub(crate) work_allowed: bool,
        raw_ns: u64,
        now_ns: u64,
        unsampled: u8,
        command_owed: bool,
        unit_owed: bool,
    }
    impl Deadline {
        fn new(instant: Instant, now: Instant, raw_now: u64) -> Self {
            Self {
                instant,
                work_allowed: now < instant,
                raw_ns: raw_now.saturating_add(
                    instant
                        .saturating_duration_since(now)
                        .as_nanos()
                        .min(u64::MAX as u128) as u64,
                ),
                now_ns: raw_now,
                unsampled: 0,
                command_owed: true,
                unit_owed: true,
            }
        }
        pub(crate) fn sampled(&mut self, now_ns: u64) -> bool {
            self.now_ns = self.now_ns.max(now_ns);
            self.unsampled = 0;
            self.expired()
        }
        pub(crate) fn expired(&self) -> bool {
            !self.unit_owed && self.now_ns >= self.raw_ns
        }
        pub(crate) fn checkpoint(&mut self) -> bool {
            self.unsampled += 1;
            if self.unsampled == 8 {
                self.sampled(crate::native_sockets::monotonic_clock_ns());
                self.unit_owed = false;
            }
            self.expired()
        }
        pub(crate) fn progressed(&mut self) {
            self.unit_owed = false;
        }
        pub(crate) fn unit_owed(&self) -> bool {
            self.unit_owed
        }
        pub(crate) fn command_owed(&self) -> bool {
            self.command_owed
        }
        pub(crate) fn admitted(&mut self) {
            self.command_owed = false;
        }
    }
    impl Pump {
        pub fn run_until(&mut self, deadline: Instant) {
            let now = Instant::now();
            let raw_now = crate::native_sockets::monotonic_clock_ns();
            self.wakeup = (self.run)(Deadline::new(deadline, now, raw_now));
        }
        pub fn run_for(&mut self, duration: Duration) {
            self.run_until(Instant::now() + duration);
        }
        pub fn next_wakeup(&self) -> Option<Instant> {
            self.wakeup
        }
    }
}
pub mod port {
    use crate::native_sockets::NetworkWake;
    use crate::stp::{NetworkThreadPull, NetworkThreadPush};
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use crate::lockfree::{
        Control, Counters, Event, LockfreeEndpoint, NativeEvent, PeerSend, RingConfig, SendBudget,
        SendQueueConfig,
    };
    use crate::ring::Ring;
    #[derive(Debug)]
    pub struct Ready {
        pub(crate) generation: AtomicU32,
        waiters: AtomicU32,
        pub(crate) enabled: AtomicBool,
        pub(crate) send_space: AtomicBool,
    }
    impl Default for Ready {
        fn default() -> Self {
            Self {
                generation: AtomicU32::new(1),
                waiters: AtomicU32::new(0),
                enabled: AtomicBool::new(false),
                send_space: AtomicBool::new(false),
            }
        }
    }
    impl Ready {
        pub(crate) fn notify(&self) {
            self.generation.fetch_add(1, Ordering::SeqCst);
            if self.waiters.load(Ordering::SeqCst) != 0 {
                #[cfg(target_os = "linux")]
                crate::platform::sys::futex_wake_all(&self.generation);
            }
        }
        pub fn wait(&self, observed: &mut u64) {
            let wanted = *observed as u32;
            self.waiters.fetch_add(1, Ordering::SeqCst);
            loop {
                let current = self.generation.load(Ordering::SeqCst);
                if current != wanted {
                    *observed = current as u64;
                    break;
                }
                #[cfg(target_os = "linux")]
                crate::platform::sys::futex_wait(&self.generation, wanted);
                #[cfg(not(target_os = "linux"))]
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            self.waiters.fetch_sub(1, Ordering::SeqCst);
        }
    }
    pub(crate) struct NativePort {
        pub budget: Arc<SendBudget>,
        pub send_slots: usize,
        pub control: Ring<Control>,
        /// Per listen slot: the control sequence number at its last `stop_listen`. A Listen
        /// record (or installed listen entry) with a smaller sequence number is void.
        pub listen_min_seq: Box<[AtomicU64]>,
        pub events: Ring<NativeEvent>,
        pub counters: Counters,
        pub control_full: AtomicBool,
        pub stats_requested: AtomicBool,
        stats_active: AtomicBool,
        pub stats_result: AtomicPtr<NetworkThreadPull>,
    }
    impl NativePort {
        pub(crate) fn input_drained(&self, ready: &Ready, control: bool) {
            std::sync::atomic::fence(Ordering::SeqCst);
            assert!(control);
            if self.control_full.load(Ordering::SeqCst) {
                ready.notify();
            }
        }
        pub(crate) fn emit(&self, ready: &Ready, event: Event) -> Result<(), Event> {
            self.emit_association(ready, event, None)
        }
        pub(crate) fn emit_association(
            &self,
            ready: &Ready,
            event: Event,
            association: Option<Arc<PeerSend>>,
        ) -> Result<(), Event> {
            unsafe { self.events.push(NativeEvent { event, association }) }.map_err(|e| e.event)?;
            ready.notify();
            Ok(())
        }
    }
    struct ReferencePort {
        requests: Ring<NetworkThreadPush>,
        responses: Ring<NetworkThreadPull>,
    }
    pub(crate) struct Port {
        reference: OnceLock<ReferencePort>,
        outstanding: AtomicBool,
        app: Mutex<()>,
        pub(crate) exchange: Mutex<()>,
        pub(crate) stop: AtomicBool,
        pub(crate) exited: AtomicBool,
        pub(crate) wake: Arc<NetworkWake>,
        pub(crate) ready: Arc<Ready>,
        pub(crate) native: OnceLock<NativePort>,
        pub(crate) max_payload: usize,
        pub(crate) send_queues: usize,
    }
    impl Port {
        pub(crate) fn new(max_payload: usize, send_queues: usize) -> Arc<Self> {
            Arc::new(Self {
                reference: OnceLock::new(),
                outstanding: AtomicBool::new(false),
                app: Mutex::new(()),
                exchange: Mutex::new(()),
                stop: AtomicBool::new(false),
                exited: AtomicBool::new(false),
                wake: Arc::new(NetworkWake::new().expect("create pump command wakeup")),
                ready: Arc::new(Ready::default()),
                native: OnceLock::new(),
                max_payload,
                send_queues,
            })
        }
        pub(crate) fn is_reference(&self) -> bool {
            self.native.get().is_none()
        }
        pub(crate) fn wants_snapshot(&self) -> bool {
            self.is_reference()
        }
        pub(crate) fn wants_stats(&self) -> bool {
            self.native
                .get()
                .is_none_or(|n| n.stats_active.load(Ordering::Relaxed))
        }
        pub(crate) fn send_space_ready(&self, used: usize, previous: usize) -> bool {
            used < previous && self.ready.send_space.swap(false, Ordering::AcqRel)
        }
        pub(crate) fn transport_ready(&self) {
            self.ready.notify();
        }
        pub(crate) fn take_request(
            &self,
        ) -> Option<(NetworkThreadPush, Option<crate::stp::ConnectionKey>)> {
            if let Some(n) = self.native.get() {
                if n.stats_result.load(Ordering::Acquire).is_null()
                    && n.stats_requested.load(Ordering::Acquire)
                {
                    n.stats_active.store(true, Ordering::Relaxed);
                    n.stats_requested.store(false, Ordering::Release);
                    return Some((NetworkThreadPush::default(), None));
                }
                None
            } else {
                self.reference
                    .get()
                    .and_then(|r| unsafe { r.requests.pop() }.map(|r| (r, None)))
            }
        }
        pub(crate) fn has_request(&self) -> bool {
            if let Some(n) = self.native.get() {
                n.budget.pending.load(Ordering::Acquire) != 0
                    || n.control.has_value()
                    || n.stats_requested.load(Ordering::Acquire)
            } else {
                self.reference.get().is_some_and(|r| r.requests.has_value())
            }
        }
        pub(crate) fn publish(&self, response: NetworkThreadPull) {
            if let Some(n) = self.native.get() {
                let response = Box::into_raw(Box::new(response));
                assert!(
                    n.stats_result
                        .compare_exchange(
                            std::ptr::null_mut(),
                            response,
                            Ordering::Release,
                            Ordering::Relaxed
                        )
                        .is_ok()
                );
                n.stats_active.store(false, Ordering::Release);
            } else {
                assert!(unsafe { self.reference.get().unwrap().responses.push(response) }.is_ok());
            }
            self.ready.notify();
        }
    }
    pub(crate) struct Endpoint {
        pub(crate) inner: Arc<Port>,
    }
    impl Endpoint {
        pub(crate) fn submit(&self, request: NetworkThreadPush) -> Result<(), NetworkThreadPush> {
            let _app = self.inner.app.lock().unwrap();
            if self.inner.outstanding.load(Ordering::Acquire)
                || self.is_finished()
                || self.inner.stop.load(Ordering::Acquire)
            {
                return Err(request);
            }
            self.inner.outstanding.store(true, Ordering::Release);
            let reference = self.inner.reference.get_or_init(|| ReferencePort {
                requests: Ring::new(1),
                responses: Ring::new(1),
            });
            assert!(unsafe { reference.requests.push(request) }.is_ok());
            self.inner.wake.notify();
            Ok(())
        }
        pub(crate) fn try_take(&self) -> Option<NetworkThreadPull> {
            let _app = self.inner.app.lock().unwrap();
            let response = unsafe { self.inner.reference.get()?.responses.pop() }?;
            self.inner.outstanding.store(false, Ordering::Release);
            Some(response)
        }
        pub fn into_rings(self, config: RingConfig, send: SendQueueConfig) -> LockfreeEndpoint {
            assert!(config.send.is_power_of_two() && config.send <= 65536);
            assert!(!self.inner.outstanding.load(Ordering::Acquire));
            assert!(
                self.inner
                    .native
                    .set(NativePort {
                        budget: SendBudget::new(
                            send,
                            self.inner.max_payload,
                            self.inner.send_queues,
                            self.inner.ready.clone()
                        ),
                        send_slots: config.send,
                        control: Ring::new(config.control),
                        listen_min_seq: (0..crate::lockfree::LISTEN_SLOTS)
                            .map(|_| AtomicU64::new(0))
                            .collect(),
                        events: Ring::new(config.receive),
                        counters: Counters::default(),
                        control_full: AtomicBool::new(false),
                        stats_requested: AtomicBool::new(false),
                        stats_active: AtomicBool::new(false),
                        stats_result: AtomicPtr::new(std::ptr::null_mut())
                    })
                    .is_ok()
            );
            self.inner.ready.enabled.store(true, Ordering::Release);
            self.inner.wake.notify();
            LockfreeEndpoint::new(self)
        }
        pub fn close(&self) {
            self.inner.stop.store(true, Ordering::Release);
            self.inner.wake.notify();
            self.inner.ready.notify();
        }
        pub fn is_finished(&self) -> bool {
            self.inner.exited.load(Ordering::Acquire)
        }
        pub fn readiness(&self) -> Arc<Ready> {
            self.inner.ready.enabled.store(true, Ordering::Release);
            self.inner.wake.notify();
            self.inner.ready.clone()
        }
    }
    impl Drop for Endpoint {
        fn drop(&mut self) {
            self.close();
        }
    }
    impl Drop for NativePort {
        fn drop(&mut self) {
            let result = *self.stats_result.get_mut();
            if !result.is_null() {
                unsafe {
                    drop(Box::from_raw(result));
                }
            }
        }
    }
}
pub(crate) mod ring {
    use std::cell::UnsafeCell;
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[repr(align(64))]
    struct Cursor(AtomicUsize);
    pub(crate) struct Ring<T> {
        head: Cursor,
        tail: Cursor,
        slots: Box<[UnsafeCell<MaybeUninit<T>>]>,
        mask: usize,
    }
    // SAFETY: callers must uphold the one-producer/one-consumer contract below.
    unsafe impl<T: Send> Send for Ring<T> {}
    unsafe impl<T: Send> Sync for Ring<T> {}
    impl<T> Ring<T> {
        pub(crate) fn new(capacity: usize) -> Self {
            assert!(capacity.is_power_of_two() && capacity <= 65_536);
            Self {
                head: Cursor(AtomicUsize::new(0)),
                tail: Cursor(AtomicUsize::new(0)),
                slots: (0..capacity)
                    .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
                    .collect(),
                mask: capacity - 1,
            }
        }
        pub(crate) fn has_space(&self) -> bool {
            self.tail
                .0
                .load(Ordering::Acquire)
                .wrapping_sub(self.head.0.load(Ordering::Acquire))
                < self.slots.len()
        }
        pub(crate) fn has_value(&self) -> bool {
            self.tail.0.load(Ordering::Acquire) != self.head.0.load(Ordering::Acquire)
        }
        /// SAFETY: only the unique producer may call push; calls may not overlap.
        pub(crate) unsafe fn push(&self, value: T) -> Result<(), T> {
            let tail = self.tail.0.load(Ordering::Relaxed);
            if tail.wrapping_sub(self.head.0.load(Ordering::Acquire)) == self.slots.len() {
                return Err(value);
            }
            unsafe {
                (*self.slots[tail & self.mask].get()).write(value);
            }
            self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
            Ok(())
        }
        /// SAFETY: only the unique consumer may peek, and must end the borrow before pop.
        pub(crate) unsafe fn peek(&self) -> Option<&T> {
            let head = self.head.0.load(Ordering::Relaxed);
            if head == self.tail.0.load(Ordering::Acquire) {
                return None;
            }
            Some(unsafe { (*self.slots[head & self.mask].get()).assume_init_ref() })
        }
        /// SAFETY: only the unique consumer may call pop; calls may not overlap.
        pub(crate) unsafe fn pop(&self) -> Option<T> {
            let head = self.head.0.load(Ordering::Relaxed);
            if head == self.tail.0.load(Ordering::Acquire) {
                return None;
            }
            let value = unsafe { (*self.slots[head & self.mask].get()).assume_init_read() };
            self.head.0.store(head.wrapping_add(1), Ordering::Release);
            Some(value)
        }
    }
    impl<T> Drop for Ring<T> {
        fn drop(&mut self) {
            while unsafe { self.pop() }.is_some() {}
        }
    }
}
