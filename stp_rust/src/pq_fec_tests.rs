//! PQ FEC wire rules (PROTOCOL.md "PQ FEC"): frame layout, layout/segment validation, receive budgets.
use super::*;
use crate::fec_pq::{UNIT_CAP, MIN_SYMBOL};

fn write_pq(segment: Option<FecSegment>, message_len: u32, block_bytes: u16, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; 2000];
    let n = write_fragment(
        &mut payload,
        UnreliableFragment::Fec { pq: true, segment, package_id: 0x1122_3344_5566_7788, message_len, block_bytes, block_id: 77, data },
    );
    payload.truncate(n);
    payload
}

#[test]
fn pq_frames_round_trip_with_small_headers() {
    let data = vec![9u8; 1408];
    let p = write_pq(None, 5000, 1408, &data);
    assert_eq!(p.len(), STP_PQ_FEC_HEADER_SIZE + 1408);
    assert_eq!(p[0], 4);
    let (f, used) = read_frame_pq(&p).unwrap();
    assert_eq!(used, p.len());
    let WireFrame::Fec { kind, id, block_id, message_len, block_bytes, segment, data: d } = f else { panic!() };
    assert_eq!((kind, id, block_id, message_len, block_bytes, segment), (STP_EXT_KIND_FEC, 0x1122_3344_5566_7788, 77, 5000, 1408, None));
    assert_eq!(d, &data[..]);

    let seg = FecSegment { root: 5, total: (2 * UNIT_CAP + 10) as u32, offset: UNIT_CAP as u32 };
    let p = write_pq(Some(seg), UNIT_CAP as u32, 1408, &data);
    assert_eq!(p.len(), STP_PQ_SEGMENT_FEC_HEADER_SIZE + 1408);
    assert_eq!(p[0], 6);
    let (f, _) = read_frame_pq(&p).unwrap();
    let WireFrame::Fec { message_len, segment, block_bytes, .. } = f else { panic!() };
    assert_eq!((message_len, block_bytes, segment), (UNIT_CAP, 1408, Some(seg)));
    // The last unit's length is derived from the total.
    let last = FecSegment { offset: 2 * UNIT_CAP as u32, ..seg };
    let p10 = write_pq(Some(last), 10, 1408, &data[..10]);
    let (f, _) = read_frame_pq(&p10).unwrap();
    assert!(matches!(f, WireFrame::Fec { message_len: 10, .. }));

    // IK parsing of the same bytes is a different (IK) layout; PQ parsing of IK kind 5 is unknown.
    let mut k5 = p.clone();
    k5[0] = 5;
    assert!(matches!(read_frame_pq(&k5), Some((WireFrame::Unknown, _))));
}

#[test]
fn pq_frames_reject_bad_symbol_codes_and_unit_indexes() {
    let data = vec![1u8; 1408];
    let mut p = write_pq(None, 5000, 1408, &data);
    for code in 0..8u8 {
        // S below 576 is not representable as a valid symbol.
        p[19] = code;
        assert!(matches!(read_frame_pq(&p), Some((WireFrame::Unknown, _))), "code {code}");
    }
    let seg = FecSegment { root: 5, total: (UNIT_CAP + 10) as u32, offset: UNIT_CAP as u32 };
    let mut p = write_pq(Some(seg), 10, 1408, &data[..10]);
    p[28] = 2; // unit index past the total
    assert!(matches!(read_frame_pq(&p), Some((WireFrame::Unknown, _))));
}

#[test]
fn pq_layout_rules() {
    // S must be a multiple of 64 in 576..=16384.
    for s in [512, 575, 600, 1400, 1430, 16448] {
        assert!(wire_fec_layout_pq(100_000, s, None).is_none(), "{s}");
    }
    assert!(wire_fec_layout_pq(100_000, 1408, None).is_some());
    assert!(wire_fec_layout_pq(UNIT_CAP, MIN_SYMBOL, None).is_some());
    // K > 60,000 is impossible: units above 32 MiB are refused at every S.
    assert!(wire_fec_layout_pq(UNIT_CAP + 1, 16384, None).is_none());
    assert!(crate::fec_pq::block_count(60_001 * 576, 576).is_none());
    // K = 1 only as the last unit of a segmented message.
    assert!(wire_fec_layout_pq(1000, 1408, None).is_none());
    let total = (UNIT_CAP + 1000) as u32;
    let last = FecSegment { root: 1, total, offset: UNIT_CAP as u32 };
    assert!(wire_fec_layout_pq(1000, 1408, Some(last)).is_some());
    let first = FecSegment { root: 1, total, offset: 0 };
    assert!(wire_fec_layout_pq(1000, 1408, Some(first)).is_none());
}

#[test]
fn pq_segment_rules() {
    let total = (2 * UNIT_CAP + 5) as u32;
    let s = |offset: usize| FecSegment { root: 1, total, offset: offset as u32 };
    assert!(s(0).valid_pq(UNIT_CAP));
    assert!(s(UNIT_CAP).valid_pq(UNIT_CAP));
    assert!(s(2 * UNIT_CAP).valid_pq(5));
    // A non-last unit shorter than 32 MiB is refused.
    assert!(!s(0).valid_pq(UNIT_CAP - 64));
    assert!(!s(0).valid_pq(2 << 20));
    // Offsets are multiples of the unit cap.
    assert!(!s(1 << 20).valid_pq(UNIT_CAP));
    // A message that fits one unit is never segmented; oversize totals are refused.
    assert!(!FecSegment { root: 1, total: UNIT_CAP as u32, offset: 0 }.valid_pq(UNIT_CAP));
    assert!(!FecSegment { root: 1, total: (MAX_JUMBOGRAM_LEN + UNIT_CAP) as u32, offset: 0 }.valid_pq(UNIT_CAP));
}

#[test]
fn pq_receive_budget_follows_maximum() {
    let small = receive_connection_memory_limit_pq(1 << 20, 1).unwrap();
    let mid = receive_connection_memory_limit_pq(32 << 20, 1).unwrap();
    let big = receive_connection_memory_limit_pq(1 << 30, 1).unwrap();
    eprintln!("PQ per-connection receive cap: 1 MiB max {small}, 32 MiB max {mid}, 1 GiB max {big}");
    eprintln!(
        "IK per-connection receive cap: 1 MiB max {}, 32 MiB max {}, 1 GiB max {}",
        receive_connection_memory_limit(1 << 20, 1).unwrap(),
        receive_connection_memory_limit(32 << 20, 1).unwrap(),
        receive_connection_memory_limit(1 << 30, 1).unwrap()
    );
    // A process with a small maximum does not budget for 32 MiB units.
    assert!(small < 16 << 20, "{small}");
    assert!(mid > small && big > mid);
    assert_eq!(receive_worker_limit_for(CONNECT_MAGIC1_PQ3, 64 << 10, 1), 0);
}

#[test]
fn pq_symbol_loss_for_tu() {
    let tu = |t: usize| pq_pieces_per_symbol(t - 22);
    assert_eq!(tu(1500), 1);
    assert_eq!(tu(1280), 1);
    assert_eq!(tu(649), 1);
    assert_eq!(tu(512), 2);
    assert_eq!(tu(175), 4);
    // n = 1: the loss the repair planner sees is exactly the measured packet loss.
    for p in [0.0, 0.001, 0.05, 0.3] {
        assert_eq!(crate::fec_pq::symbol_loss(p, tu(1280)), p);
    }
    assert!((crate::fec_pq::symbol_loss(0.05, tu(512)) - 0.0975).abs() < 1e-12);
}

/// Sender piece trains at TU 175: each continuation names its predecessor by nonce distance d (gaps from probes
/// allowed), duplication never copies a piece datagram, a train that cannot continue within 15 nonces is
/// abandoned (its symbol counted lost, no stale continuation), and the reassembled symbols decode the message.
/// Deterministic piece loss on the way to the receiver: train 6 loses its first piece, train 10 its third piece (a
/// middle continuation), train 15 its last continuation. Each of those symbols is lost (its other pieces are held,
/// never completed) and later repair symbols replace it.
#[test]
fn pq_sender_piece_trains() {
    use crate::fec_pq::{piece_kind, PieceAssembler, PieceInput, PieceKind};
    let payload_len = 175 - 22;
    // 40 KB: the PQ repair curve plans about 6 repairs here, enough for the 4 symbols lost below (3 dropped
    // pieces and the abandoned train).
    let message: Vec<u8> = (0..40_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let mut sq = SendQueues::new(1, (1_000_000, 64 << 20, 64 << 20)).with_magic1(CONNECT_MAGIC1_PQ3);
    sq.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
    assert!(sq.submit_messages(0, vec![message.clone()]).is_empty());
    let mut rx = PieceAssembler::default();
    let mut dec: Option<crate::fec_pq::Decoder> = None;
    let mut seen = std::collections::HashSet::new();
    let (mut firsts, mut conts, mut gaps) = (0, 0, 0);
    let mut prev_piece: Option<u64> = None;
    let mut abandon_at = None;
    let mut seq = 0u64;
    let mut done = false;
    // (train number counted from 1, piece index) of the pieces the receiver never sees.
    const LOST: [(u32, usize); 2] = [(6, 0), (10, 2)];
    const LOST_LAST_OF: u32 = 15;
    let (mut pos, mut n_cur, mut lost, mut held_of_lost) = (0usize, 0usize, 0u32, [0u32; 3]);
    for step in 0..20_000 {
        // Probes/keepalives take nonces between data packets: a gap of 2 every 3rd packet, and once a gap of
        // 16 (beyond PIECE_MAX_GAP) right after a first piece.
        let skip = if abandon_at == Some(step) { 16 } else if step % 3 == 2 { 2 } else { 1 };
        for _ in 0..skip {
            seq += 1;
            sq.fec_prepare_packet(seq);
        }
        let mut payload = vec![0u8; payload_len];
        let used = sq.fill_packet_with_dup(&mut payload, true);
        if used == 0 {
            break;
        }
        assert_eq!(used, payload_len);
        assert!(seen.insert(payload.clone()), "a datagram was repeated (copied) at seq {seq}");
        match piece_kind(payload[0]) {
            Some(PieceKind::First { n, .. }) => {
                firsts += 1;
                (pos, n_cur) = (0, n);
                assert!(!sq.target_copy_pending(), "a first piece was planned for duplication");
                prev_piece = Some(seq);
                if abandon_at.is_none() && firsts == 3 {
                    abandon_at = Some(step + 1);
                }
            }
            Some(PieceKind::Continuation { gap }) => {
                conts += 1;
                pos += 1;
                assert!(!sq.target_copy_pending());
                let prev = prev_piece.expect("a continuation follows a piece");
                assert_eq!(gap, seq - prev, "d names the predecessor's nonce");
                assert!((1..=15).contains(&gap));
                gaps += (gap > 1) as u32;
                prev_piece = Some(seq);
            }
            None => {
                // A whole frame (the short final source symbol fits one datagram); never a copy of a piece.
                prev_piece = None;
            }
        }
        if abandon_at == Some(step) {
            assert!(piece_kind(payload[0]).is_none_or(|k| !matches!(k, PieceKind::Continuation { .. })), "a stale continuation was sent");
            assert_eq!(sq.piece_trains_abandoned, 1);
        }
        let is_piece = piece_kind(payload[0]).is_some();
        if is_piece && (LOST.contains(&(firsts, pos)) || (firsts == LOST_LAST_OF && pos + 1 == n_cur)) {
            lost += 1;
            continue;
        }
        let frame = match rx.push(seq, &payload) {
            PieceInput::Complete(frame) => frame,
            PieceInput::NotPiece => payload.clone(),
            PieceInput::Held => {
                if let Some(i) = [6, 10, LOST_LAST_OF].iter().position(|&t| is_piece && t == firsts) {
                    held_of_lost[i] += 1;
                }
                continue;
            }
            PieceInput::Dropped => continue,
        };
        assert!(!(is_piece && [6, 10, LOST_LAST_OF].contains(&firsts)), "train {firsts} completed without a piece");
        assert_eq!(frame[0], 4);
        let id = u32::from_le_bytes(frame[11..15].try_into().unwrap());
        let len = u32::from_le_bytes(frame[15..19].try_into().unwrap()) as usize;
        assert_eq!(len, message.len());
        let flen = u16::from_le_bytes(frame[1..3].try_into().unwrap()) as usize + 3;
        let d = dec.get_or_insert_with(|| crate::fec_pq::Decoder::new(len, MIN_SYMBOL).unwrap());
        let _ = d.add(id, &frame[STP_PQ_FEC_HEADER_SIZE..flen]);
        if d.is_done() {
            done = true;
            break;
        }
    }
    eprintln!("pieces: {firsts} first, {conts} continuations, {gaps} with d > 1, abandoned {}", sq.piece_trains_abandoned);
    assert!(firsts > 30 && gaps > 0);
    assert_eq!(sq.piece_trains_abandoned, 1);
    assert_eq!(lost, 3, "the three scheduled pieces were sent and dropped");
    // n = 4 at TU 175 (S = 576): a missing first piece leaves 3 continuations held, a missing third piece leaves
    // pieces 0, 1, 3 held (3 waits on the missing predecessor), a missing last piece leaves 3 held.
    assert_eq!(held_of_lost, [3, 3, 3], "pieces of the damaged trains are held, never completed");
    assert!(done, "the symbols sent decode the message");
    let mut out = vec![0u8; message.len()];
    assert!(dec.unwrap().recover_into(&mut out));
    assert_eq!(out, message);
}

/// Piece trains at the pqIK3 initial TU 448 (payload 426): a symbol frame cannot fit one datagram, so S is the largest
/// multiple of 64 that fits the fewest datagrams able to carry 576 bytes: 2 pieces, S = 768 (406 + 425 bytes of room,
/// rounded down). Piece 0 fills its datagram (406 symbol bytes); the continuation carries the other 362. The
/// assembler joins every whole train; a train missing its first or its last piece holds the other piece and never
/// completes; the joined symbols, decoded with the S their frames carry, decode the message.
#[test]
fn pq_piece_trains_at_the_handshake_tu() {
    use crate::fec_pq::{piece_kind, piece_plan, piece_range, symbol_for_payload, symbol_from_code, PieceAssembler, PieceInput, PieceKind};
    let payload_len = 448 - 22;
    // A single-unit message: kind-4 frames (20-byte header). Segmented messages (29-byte header) split the same way.
    assert_eq!(symbol_for_payload(payload_len, STP_PQ_FEC_HEADER_SIZE), Some((768, 2)));
    assert_eq!(pq_pieces_per_symbol(payload_len), 2);
    let first_room = payload_len - STP_PQ_FEC_HEADER_SIZE;
    assert_eq!(piece_plan(768, first_room, payload_len - 1), Some((2, first_room)));
    assert_eq!(piece_range(2, first_room, 768, 1), (406, 362), "piece 0 is longer than the continuation");
    let message: Vec<u8> = (0..64_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    let k = message.len().div_ceil(768);
    let mut sq = SendQueues::new(1, (1_000_000, 64 << 20, 64 << 20)).with_magic1(CONNECT_MAGIC1_PQ3);
    sq.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
    assert!(sq.submit_messages(0, vec![message.clone()]).is_empty());
    let mut rx = PieceAssembler::default();
    let mut dec: Option<crate::fec_pq::Decoder> = None;
    let (mut firsts, mut conts, mut joined, mut held, mut pos) = (0u32, 0u32, 0u32, 0u32, 0usize);
    let (mut added, mut done) = (0usize, false);
    for seq in 1..20_000u64 {
        sq.fec_prepare_packet(seq);
        let mut payload = vec![0u8; payload_len];
        let used = sq.fill_packet_with_dup(&mut payload, true);
        if used == 0 {
            break;
        }
        match piece_kind(payload[0]) {
            Some(PieceKind::First { n, .. }) => {
                assert_eq!(n, 2, "a 768-byte symbol is 2 pieces at TU 448");
                assert_eq!(used, payload_len, "piece 0 fills its datagram");
                firsts += 1;
                pos = 0;
            }
            Some(PieceKind::Continuation { gap }) => {
                assert_eq!(gap, 1);
                assert!(used >= 1 + 362, "continuation used {used}");
                conts += 1;
                pos += 1;
            }
            None => {}
        }
        // Train 4 loses its first piece, train 7 its last.
        if piece_kind(payload[0]).is_some() && ((firsts, pos) == (4, 0) || (firsts, pos) == (7, 1)) {
            continue;
        }
        let frame = match rx.push(seq, &payload) {
            PieceInput::Complete(frame) => {
                joined += 1;
                frame
            }
            PieceInput::NotPiece => payload.clone(),
            PieceInput::Held => {
                held += 1;
                continue;
            }
            PieceInput::Dropped => continue,
        };
        assert!(![4, 7].contains(&firsts) || piece_kind(payload[0]).is_none(), "damaged train {firsts} completed");
        assert_eq!(frame[0], 4);
        let id = u32::from_le_bytes(frame[11..15].try_into().unwrap());
        let len = u32::from_le_bytes(frame[15..19].try_into().unwrap()) as usize;
        let s = symbol_from_code(frame[19]).expect("valid s_code");
        assert_eq!(s, 768, "the frame carries the actual S");
        let flen = u16::from_le_bytes(frame[1..3].try_into().unwrap()) as usize + 3;
        assert_eq!(flen - STP_PQ_FEC_HEADER_SIZE, crate::fec_pq::Decoder::block_len(len, s, id), "joined frame of id {id}");
        let d = dec.get_or_insert_with(|| crate::fec_pq::Decoder::new(len, s).unwrap());
        let _ = d.add(id, &frame[STP_PQ_FEC_HEADER_SIZE..flen]);
        added += 1;
        if d.is_done() {
            done = true;
            break;
        }
    }
    eprintln!("TU 448: K {k}, {added} symbols added, {firsts} first pieces, {conts} continuations, {joined} joined, {held} held");
    assert!(firsts as usize >= k && conts + 1 >= firsts);
    // A short last source block (64,000 - 83 * 768 = 256 bytes) fits one datagram and travels whole.
    assert!(added >= k && added - joined as usize <= 2, "added {added} joined {joined} K {k}");
    // Every whole train holds its first piece then completes on the continuation; train 7 holds its first
    // piece forever, train 4's lone continuation is dropped or held.
    assert!(held >= joined + 1 && held <= joined + 2, "held {held} joined {joined}");
    assert!(done, "the joined symbols decode the message");
    let mut out = vec![0u8; message.len()];
    assert!(dec.unwrap().recover_into(&mut out));
    assert_eq!(out, message);
}

/// The first unit of a segmented PQ message is copied into its own buffer in steps from the encode service, never in
/// one 32 MiB copy on the send path: the send path returns nothing until the copy is done, every call stays short,
/// and the unit then starts from the finished prefetch (a hit) and sends the message's bytes.
#[test]
fn pq_first_unit_copies_in_steps() {
    let payload_len = 1452 - 22;
    let message: Vec<u8> = (0..UNIT_CAP + 5000).map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3]).collect();
    let mut sq = SendQueues::new(1, (1_000_000, 256 << 20, 256 << 20)).with_magic1(CONNECT_MAGIC1_PQ3);
    sq.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 0));
    assert!(sq.submit_messages(0, vec![message.clone()]).is_empty());
    let (mut waits, mut max_fill, mut max_service) = (0u32, std::time::Duration::ZERO, std::time::Duration::ZERO);
    let mut first = None;
    for seq in 1..10_000u64 {
        let t = std::time::Instant::now();
        sq.queues[0].fec_encode_service(crate::wirehair::EncodeBudget::until(t + std::time::Duration::from_micros(200)));
        max_service = max_service.max(t.elapsed());
        sq.fec_prepare_packet(seq);
        let mut payload = vec![0u8; payload_len];
        let t = std::time::Instant::now();
        let used = sq.fill_packet_with_dup(&mut payload, true);
        max_fill = max_fill.max(t.elapsed());
        if used == 0 {
            // Waiting: the unit's prefetch is still copying, and holds only part of it.
            let p = sq.queues[0].segmented_send.as_ref().unwrap().prefetch.as_ref().unwrap();
            assert!(matches!(&p.state, PrefetchState::Copying(v) if v.len() < UNIT_CAP), "seq {seq}");
            waits += 1;
            continue;
        }
        first = Some(payload[..used].to_vec());
        break;
    }
    let q = &sq.queues[0];
    eprintln!("waits {waits} longest fill {max_fill:?} longest service {max_service:?} hits {} misses {}", q.fec_prefetch_hits, q.fec_prefetch_misses);
    assert!(waits > 0, "the first unit started without waiting for its copy");
    assert_eq!((q.fec_prefetch_hits, q.fec_prefetch_misses), (1, 0));
    let f = q.fec_send_slot.as_ref().expect("the first unit started");
    assert_eq!(f.message.len(), UNIT_CAP);
    assert!(f.message[..] == message[..UNIT_CAP]);
    let first = first.unwrap();
    // The first datagram carries source block 0: the message's first bytes.
    let s = f.block_bytes;
    assert!(first.windows(64).any(|w| w == &message[..64]), "S {s}");
    // No timing assertion (shared machines). The call that starts the unit still runs the unit's target plan
    // (plan_at_unit_admission, about 1 ms at K = 25,000), not a copy.
}
