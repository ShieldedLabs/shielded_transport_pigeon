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
    assert_eq!(tu(175), 5);
    // n = 1: the loss the repair planner sees is exactly the measured packet loss.
    for p in [0.0, 0.001, 0.05, 0.3] {
        assert_eq!(crate::fec_pq::symbol_loss(p, tu(1280)), p);
    }
    assert!((crate::fec_pq::symbol_loss(0.05, tu(512)) - 0.0975).abs() < 1e-12);
}
