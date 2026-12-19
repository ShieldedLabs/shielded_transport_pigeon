//! Inbound Noise ClientHellos between the receive loop and their handshake.
//!
//! The receive loop only checks a hello (length, magic, the replacement work gate), digests it and
//! queues it here: microseconds per datagram, so a burst of initiations leaves the kernel socket
//! buffer instead of overflowing it, and data for established connections is never read behind a
//! handshake. Once per service pass the pump runs queued handshakes in two slices each (read the
//! hello: two DH; then accept it and write the ServerHello: key generation and two DH), for a share
//! of the pass equal to the time the rest of the pass took (at least [`MIN_QUANTUM_NS`], at most
//! [`MAX_QUANTUM_NS`]), or for a single slice in every [`MAX_DEFERRED_PASSES`] + 1 passes while the
//! receive batch comes back full (the socket is drained first, so a burst is not lost to kernel
//! buffer overflow, and handshakes still progress under sustained input). Established traffic therefore keeps at least about half the pump during a
//! burst, and handshakes take all of it when there is nothing else to do. The library creates no
//! threads, so this cooperative slicing is the concurrency.
//!
//! Bounded memory: at most [`HELLO_BACKLOG`] hellos (about 400 KiB) wait. A hello offered to a full
//! backlog is dropped and counted (`hello_backlog_full`); the client resends it. A byte-identical
//! copy of a hello that is still waiting or being read is dropped and counted (`hello_duplicates`):
//! the queued one answers it. No hello is dropped while the backlog has room.
use super::*;
use std::collections::HashSet;

/// Most ClientHellos waiting for their handshake.
pub(crate) const HELLO_BACKLOG: usize = 1024;
/// Handshake time per service pass, before it yields to the rest of the pass.
pub(crate) const MIN_QUANTUM_NS: u64 = 250_000;
pub(crate) const MAX_QUANTUM_NS: u64 = 2_000_000;
/// Full receive batches in a row that may defer handshakes before one slice runs regardless.
pub(crate) const MAX_DEFERRED_PASSES: u32 = 3;
const HELLO_LEN: usize = 359;

pub(crate) struct QueuedHello {
    packet: [u8; HELLO_LEN],
    digest: [u8; 32],
    /// Public key of the local identity the hello is tried against; resolved again when it is
    /// read, so an identity that stopped listening meanwhile is not answered with.
    identity: [u8; 32],
    other_ip: std::net::Ipv6Addr,
    other_port: u16,
    destination: PacketDestination,
    timestamp_ns: u64,
}

/// A hello whose first message has been read: the second slice accepts it.
struct ReadHello {
    hello: QueuedHello,
    my_kp: IdentityKeyPair,
    handshake: noise::HandshakeState,
    client_key: [u8; 32],
    chosen_magic2: u64,
}

pub(crate) enum Offer {
    Queued,
    Duplicate,
    Full,
}

#[derive(Default)]
pub(crate) struct HelloBacklog {
    queue: VecDeque<QueuedHello>,
    /// (digest, identity public key) of every hello queued or being read.
    digests: HashSet<([u8; 32], [u8; 32])>,
    read: Option<ReadHello>,
    /// Start of the current service quantum and its length, while one is open.
    quantum: Option<(u64, u64)>,
    /// When the last quantum closed with hellos still waiting: the rest of the pass is measured
    /// from here.
    closed_ns: Option<u64>,
    /// Consecutive passes that skipped handshakes because the receive batch came back full.
    deferred: u32,
}

/// What the pump lends a service quantum.
pub(crate) struct HelloContext<'a> {
    pub listen: &'a ListenTable,
    pub listen_stops: Option<&'a [std::sync::atomic::AtomicU64]>,
    pub application_protocols: &'a [u64],
    pub packet_memory_recv: &'a mut [u8],
    pub packet_memory_send: &'a mut [u8],
    pub connections: &'a mut HashMap<ConnectionKey, ConnectionTrackingData>,
    pub pump_idle: &'a mut PumpIdle,
    pub waiting: &'a HashMap<ConnectionKey, (STPAddress, IdentityKeyPair, u64)>,
    pub receive_memory: &'a std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    pub connection_receive_limit: crate::stp::ReceiveLimit,
    pub max_message_size: usize,
    pub send_queue_count: usize,
    pub send_buffer_params: (u32, u32, u32),
}

impl HelloBacklog {
    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty() && self.read.is_none()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.queue.len() + self.read.is_some() as usize
    }

    /// Queue a 359-byte Noise ClientHello for the local identity with public key `identity`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn offer(
        &mut self,
        packet: &[u8],
        digest: [u8; 32],
        identity: [u8; 32],
        other_ip: std::net::Ipv6Addr,
        other_port: u16,
        destination: PacketDestination,
        timestamp_ns: u64,
    ) -> Offer {
        if self.digests.contains(&(digest, identity)) {
            return Offer::Duplicate;
        }
        if self.queue.len() + self.read.is_some() as usize >= HELLO_BACKLOG {
            return Offer::Full;
        }
        let Ok(packet) = <[u8; HELLO_LEN]>::try_from(packet) else {
            return Offer::Full;
        };
        self.digests.insert((digest, identity));
        self.queue.push_back(QueuedHello {
            packet,
            digest,
            identity,
            other_ip,
            other_port,
            destination,
            timestamp_ns,
        });
        Offer::Queued
    }

    /// Run handshake slices for this pass's quantum: at least one slice, and only one while
    /// `input_waiting` (the receive batch filled, so more datagrams wait in the socket and reading
    /// them first keeps the kernel buffer from overflowing). While input waits, up to
    /// [`MAX_DEFERRED_PASSES`] passes in a row run no slice at all; the next one runs one. False: `budget` expired first; call
    /// again in the next pump call (the quantum stays open). True: the quantum is used up or nothing
    /// waits.
    pub(crate) fn service(
        &mut self,
        budget: &mut crate::pump::Deadline,
        cx: &mut HelloContext<'_>,
        input_waiting: bool,
    ) -> bool {
        if self.quantum.is_none() && input_waiting && self.deferred < MAX_DEFERRED_PASSES {
            self.deferred += 1;
            return true;
        }
        self.deferred = 0;
        let start = monotonic_clock_ns();
        let (opened, length) = *self.quantum.get_or_insert_with(|| {
            // The rest of the pass since the last quantum; nothing to measure after an idle spell.
            let rest = match self.closed_ns {
                Some(closed) => start.saturating_sub(closed),
                None => 0,
            };
            let length = if input_waiting {
                0
            } else {
                rest.clamp(MIN_QUANTUM_NS, MAX_QUANTUM_NS)
            };
            (start, length)
        });
        let mut now = start;
        while !self.is_empty() {
            if budget.sampled(now) {
                return false;
            }
            self.slice(cx);
            budget.progressed();
            now = monotonic_clock_ns();
            if now.saturating_sub(opened) >= length {
                break;
            }
        }
        self.quantum = None;
        self.closed_ns = (!self.is_empty()).then_some(now);
        if self.queue.is_empty() && self.queue.capacity() > 64 {
            self.queue.shrink_to(64);
        }
        true
    }

    /// One slice: read the next queued hello, or accept the one already read.
    fn slice(&mut self, cx: &mut HelloContext<'_>) {
        if let Some(read) = self.read.take() {
            self.digests.remove(&(read.hello.digest, read.hello.identity));
            accept(read, cx);
            return;
        }
        let Some(hello) = self.queue.pop_front() else {
            return;
        };
        let magic1 = load_u48(&hello.packet[0..6]);
        // The identity as the pump would choose it now: only a still-listening identity
        // answers (strict responder rule, handshake_identities).
        let Some(my_kp) = handshake_identities(cx.listen, cx.listen_stops, magic1)
            .into_iter()
            .find(|kp| kp.public[..] == hello.identity[..])
            .cloned() else {
            self.digests.remove(&(hello.digest, hello.identity));
            return;
        };
        let Some(crypto_string) = crypto_string_from_connect_magic1(my_kp.magic1) else {
            self.digests.remove(&(hello.digest, hello.identity));
            return;
        };
        let derived;
        let my_static = match cx.listen.static_key(&my_kp) {
            Some(k) => k,
            None => {
                derived = noise::StaticKey::new(&my_kp.private);
                &derived
            }
        };
        let mut handshake =
            noise_responder_with(crypto_string, &hello.packet[0..6], my_static).unwrap();
        let read = handshake
            .read_message(&hello.packet[6..], cx.packet_memory_recv)
            .ok()
            .and_then(|len| {
                let client_key = <[u8; 32]>::try_from(handshake.get_remote_static()?).ok()?;
                let chosen_magic2 = negotiate_magic2_with_protocols(
                    &cx.packet_memory_recv[..len],
                    cx.application_protocols,
                )?;
                Some((client_key, chosen_magic2))
            });
        match read {
            Some((client_key, chosen_magic2)) => {
                self.read = Some(ReadHello {
                    hello,
                    my_kp,
                    handshake,
                    client_key,
                    chosen_magic2,
                })
            }
            None => {
                self.digests.remove(&(hello.digest, hello.identity));
            }
        }
    }
}

/// Accept a read hello against the pump's current state, as the inline receive path did: replace a
/// connected association, answer a simultaneous open, or create the association and its ServerHello.
fn accept(read: ReadHello, cx: &mut HelloContext<'_>) {
    let ReadHello {
        hello,
        my_kp,
        handshake: mut new_handshake,
        client_key,
        chosen_magic2,
    } = read;
    let my_kp = &my_kp;
    let client_key = &client_key[..];
    let connection_key = ConnectionKey {
        ip: hello.other_ip,
        port: hello.other_port,
        key_15_bits: load_u16(&client_key[0..2]) << 1,
    };
    cx.pump_idle.wake(&connection_key);
    if let Some(existing_connection) = cx.connections.get_mut(&connection_key) {
        if &existing_connection.my_transport_identity_keypair == my_kp
            && existing_connection.other_transport_identity == client_key
        {
            if existing_connection.is_connected() {
                existing_connection.prepare_replacement(
                    new_handshake,
                    hello.digest,
                    chosen_magic2,
                    hello.timestamp_ns,
                    cx.receive_memory,
                    cx.connection_receive_limit,
                    cx.max_message_size,
                    cx.send_queue_count,
                    cx.send_buffer_params,
                );
                return;
            }
            if matches!(
                existing_connection.connection_state,
                ConnectionState::SendingClientHello { .. }
            ) {
                existing_connection.peer_hello_digest = Some(hello.digest);
            }
            if let ConnectionState::SendingClientHello { magic1, .. } =
                &existing_connection.connection_state
                && *client_key < *my_kp.public
            {
                let magic1 = *magic1;
                let hello_packet_payload = server_hello(
                    &mut new_handshake,
                    my_kp,
                    chosen_magic2,
                    cx.packet_memory_send,
                );
                existing_connection.handshake_hash = get_handshake_hash(&new_handshake);
                let cipher = ConnectionCipherTriplet::new_from_old_init_only(
                    new_handshake
                        .into_stateless_transport_mode()
                        .expect("Cannot fail given assert above."),
                );
                existing_connection.connection_state = ConnectionState::SendingServerHello {
                    cipher,
                    magic1,
                    magic2: chosen_magic2,
                    last_sent_time_ns: 0,
                    hello_packet_payload,
                    pq: None,
                };
            }
        }
        return;
    }
    // Keep waiting/core ownership disjoint even if resources free during this pass.
    if cx.waiting.contains_key(&connection_key) {
        return;
    }
    let Some(receive_reservation) = cx.receive_memory.reserve(RECEIVE_CONNECTION_BYTES) else {
        return;
    };
    let hello_packet_payload = server_hello(
        &mut new_handshake,
        my_kp,
        chosen_magic2,
        cx.packet_memory_send,
    );
    let handshake_hash = get_handshake_hash(&new_handshake);
    let cipher = ConnectionCipherTriplet::new_from_old_init_only(
        new_handshake
            .into_stateless_transport_mode()
            .expect("Cannot fail given assert above."),
    );
    cx.connections.insert(
        connection_key,
        ConnectionTrackingData {
            replacement: None,
            peer_hello_digest: Some(hello.digest),
            last_hello_work_ns: 0,
            receive_reservation,
            receive_budget: crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(
                cx.receive_memory,
                cx.connection_receive_limit.for_magic(my_kp.magic1),
            )
            .with_worker_limit(crate::stp::receive_worker_limit_for(
                my_kp.magic1,
                cx.max_message_size,
                cx.send_queue_count,
            )),
            creation_time_ns: monotonic_clock_ns(),
            my_ip: hello.destination.address,
            my_interface: hello.destination.interface,
            my_transport_identity_keypair: my_kp.clone(),
            two_byte_send_prefix: load_u16(&my_kp.public[0..2]) << 1,
            other_ip: hello.other_ip,
            other_port: hello.other_port,
            other_transport_identity: Vec::from(client_key),
            connection_state: ConnectionState::SendingServerHello {
                cipher,
                magic1: my_kp.magic1,
                magic2: chosen_magic2,
                last_sent_time_ns: 0,
                hello_packet_payload,
                pq: None,
            },
            handshake_hash,
            unreliable_send_buffer: SendQueues::new(cx.send_queue_count, cx.send_buffer_params)
                .with_magic1(my_kp.magic1),
            receive_index: ReceiveIndex::default(),
            unreliable_reassembly: ReassemblySlot::new_ring(1024),
            pq_pieces: Default::default(),
            unreliable_fec: FecRecvSlot::new_ring(1024),
        },
    );
}

/// Write the responder's message (the ServerHello) and return the datagram.
fn server_hello(
    handshake: &mut noise::HandshakeState,
    my_kp: &IdentityKeyPair,
    chosen_magic2: u64,
    packet_memory_send: &mut [u8],
) -> Vec<u8> {
    store_u48(
        &mut packet_memory_send[0..6],
        0xffff_ffff_0000 | (load_u16(&my_kp.public[0..2]) << 1) as u64,
    );
    let handshake_size = handshake
        .write_message(&chosen_magic2.to_le_bytes(), &mut packet_memory_send[6..])
        .unwrap();
    debug_assert!(handshake.is_handshake_finished());
    Vec::from(&packet_memory_send[0..6 + handshake_size])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(b: &mut HelloBacklog, digest: u8) -> Offer {
        b.offer(
            &[0u8; HELLO_LEN],
            [digest; 32],
            [0; 32],
            std::net::Ipv6Addr::LOCALHOST,
            1,
            PacketDestination::default(),
            0,
        )
    }

    #[test]
    fn duplicates_dropped_and_bounded() {
        let mut b = HelloBacklog::default();
        assert!(matches!(offer(&mut b, 1), Offer::Queued));
        assert!(matches!(offer(&mut b, 1), Offer::Duplicate));
        let mut queued = 1;
        for i in 0..HELLO_BACKLOG * 2 {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&(i as u64 + 1000).to_le_bytes());
            match b.offer(
                &[0u8; HELLO_LEN],
                digest,
                [0; 32],
                std::net::Ipv6Addr::LOCALHOST,
                1,
                PacketDestination::default(),
                0,
            ) {
                Offer::Queued => queued += 1,
                Offer::Full => {}
                Offer::Duplicate => panic!("distinct hello called duplicate"),
            }
        }
        // Nothing is refused while there is room, and the backlog never exceeds its bound.
        assert_eq!(queued, HELLO_BACKLOG);
        assert_eq!(b.len(), HELLO_BACKLOG);
    }
}
