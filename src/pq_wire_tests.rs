use super::*;
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

fn ch_body(seed: u64) -> Box<[u8; CLIENT_HELLO_BODY_LEN]> {
    let mut b = Box::new([0u8; CLIENT_HELLO_BODY_LEN]);
    Rng(seed).fill(&mut b[..]);
    b
}
fn sh_body(seed: u64) -> Box<[u8; SERVER_HELLO_BODY_LEN]> {
    let mut b = Box::new([0u8; SERVER_HELLO_BODY_LEN]);
    Rng(seed).fill(&mut b[..]);
    b
}
fn blob(seed: u64) -> Box<[u8; BLOB_LEN]> {
    let mut b = Box::new([0u8; BLOB_LEN]);
    Rng(seed).fill(&mut b[..]);
    b
}
fn id_with_prefix(lo: u8, hi: u8, fill: u8) -> PeerId {
    let mut id = [fill; 32];
    id[0] = lo;
    id[1] = hi;
    id
}

const IP: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const HS: HsId = [1, 2, 3, 4, 5, 6, 7, 8];
const R_PREFIX: u16 = 0x1234 << 1;

// ----- tables -----

#[test]
fn selector_table_matches_catalogue() {
    assert_eq!(selector_bytes(0), [0x89, 0xbb, 0x1d, 0x9a, 0xc1, 0x50]);
    for n in 0..CLIENT_HELLO_FRAGMENTS {
        let s = selector_bytes(n);
        assert_eq!(s, [0x89 + 2 * n as u8, 0xbb, 0x1d, 0x9a, 0xc1, 0x50]);
        assert_eq!(
            classify_selector(&s),
            Some(PqSelector::ClientHello(n as u8))
        );
    }
    assert_eq!(selector_bytes(29)[0], 0xc3);
    let kf = selector_bytes(KEY_FETCH_REQUEST_INDEX);
    assert_eq!(kf, [0xc5, 0xbb, 0x1d, 0x9a, 0xc1, 0x50]);
    assert_eq!(classify_selector(&kf), Some(PqSelector::KeyFetchRequest));
    assert_eq!(KEY_FETCH_REQUEST_SELECTOR, 0x50c1_9a1d_bbc5);
    // Everything else in and around the block is rejected.
    for b0 in 0..=255u8 {
        let d = [b0, 0xbb, 0x1d, 0x9a, 0xc1, 0x50];
        let inside = b0 & 1 == 1 && (0x89..=0xc5).contains(&b0);
        assert_eq!(classify_selector(&d).is_some(), inside, "{b0:#x}");
    }
    assert_eq!(
        classify_selector(&[0x89, 0xbc, 0x1d, 0x9a, 0xc1, 0x50]),
        None
    );
    assert_eq!(
        classify_selector(&[0x89, 0xbb, 0x1d, 0x9a, 0xc1, 0x51]),
        None
    );
    assert_eq!(classify_selector(&[0x89, 0xbb, 0x1d, 0x9a, 0xc1]), None);
    for other in [0xa91a_aca6_f0f9u64, 0x1f34_a6ae_39ab] {
        let mut d = [0u8; 6];
        store_u48(&mut d, other);
        assert_eq!(classify_selector(&d), None);
    }
}

#[test]
fn reply_code_table_matches_catalogue() {
    let sp = 0xbeee; // bit zero clear
    for code in 0..=255u8 {
        let p = reply_prefix(sp, code);
        assert_eq!(&p[..5], &[0xee, 0xbe, 0xff, 0xff, 0xff]);
        let want = match code {
            0x00..=0x19 => Some((sp, PqReply::ServerHello(code))),
            0x40..=0x47 => Some((sp, PqReply::KeyFetchResponse(code - 0x40))),
            _ => None,
        };
        assert_eq!(classify_reply(&p), want, "{code:#x}");
    }
    // Today's IK ServerHello prefix (ff ff ff ff) is not a PQ reply.
    assert_eq!(classify_reply(&[0xee, 0xbe, 0xff, 0xff, 0xff, 0xff]), None);
    // Odd first byte (a selector) or a non-ff mark is not a reply.
    assert_eq!(classify_reply(&[0xef, 0xbe, 0xff, 0xff, 0xff, 0x00]), None);
    assert_eq!(classify_reply(&[0xee, 0xbe, 0xff, 0xfe, 0xff, 0x00]), None);
    assert_eq!(classify_reply(&[0xee, 0xbe, 0xff, 0xff, 0xff]), None);
    // Selectors are never replies and vice versa.
    for n in 0..=KEY_FETCH_REQUEST_INDEX {
        assert_eq!(classify_reply(&selector_bytes(n)), None);
    }
    assert_eq!(sender_prefix_for(&id_with_prefix(0x34, 0x12, 9)), 0x2468);
}

// ----- encoders / decoders -----

#[test]
fn client_hello_round_trip_and_rejects() {
    let body = ch_body(1);
    let ds = encode_client_hello(&HS, &body);
    assert_eq!(ds.len(), 30);
    let mut padded = vec![0u8; CLIENT_HELLO_PADDED_LEN];
    padded[..CLIENT_HELLO_BODY_LEN].copy_from_slice(&body[..]);
    for (i, d) in ds.iter().enumerate() {
        assert_eq!(&d[..6], &selector_bytes(i));
        assert_eq!(&d[6..14], &HS);
        assert_eq!(&d[14..], &padded[i * 434..(i + 1) * 434]);
        let f = decode_client_hello_fragment(d).unwrap();
        assert_eq!((f.index as usize, f.hs_id), (i, HS));
        assert_eq!(&f.slice[..], &d[14..]);
        assert_eq!(decode_server_hello_fragment(d), None);
        assert_eq!(decode_key_fetch_request(d), None);
        assert_eq!(decode_key_fetch_response_fragment(d), None);
        assert_eq!(decode_client_hello_fragment(&d[..447]), None);
        let mut long = d.to_vec();
        long.push(0);
        assert_eq!(decode_client_hello_fragment(&long), None);
    }
    // Last fragment: 138 body bytes, rest padding that must be zero.
    let mut bad = ds[29];
    bad[14 + 138] = 1;
    assert_eq!(decode_client_hello_fragment(&bad), None);
    let mut ok = ds[29];
    ok[14 + 137] ^= 1;
    assert!(decode_client_hello_fragment(&ok).is_some());
    let mut kf = ds[0];
    kf[0] = 0xc5;
    assert_eq!(decode_client_hello_fragment(&kf), None);
}

#[test]
fn server_hello_round_trip_and_rejects() {
    let body = sh_body(2);
    let ds = encode_server_hello(R_PREFIX, &HS, &body);
    assert_eq!(ds.len(), 26);
    let mut padded = vec![0u8; SERVER_HELLO_PADDED_LEN];
    padded[..SERVER_HELLO_BODY_LEN].copy_from_slice(&body[..]);
    for (i, d) in ds.iter().enumerate() {
        assert_eq!(&d[..6], &reply_prefix(R_PREFIX, i as u8));
        assert_eq!(&d[2..6], &[0xff, 0xff, 0xff, i as u8]);
        assert_eq!(&d[14..], &padded[i * 434..(i + 1) * 434]);
        let f = decode_server_hello_fragment(d).unwrap();
        assert_eq!(
            (f.sender_prefix, f.index as usize, f.hs_id),
            (R_PREFIX, i, HS)
        );
        assert_eq!(decode_client_hello_fragment(d), None);
        assert_eq!(decode_key_fetch_response_fragment(d), None);
        assert_eq!(decode_server_hello_fragment(&d[..400]), None);
    }
    let mut bad = ds[25];
    bad[14 + 248] = 7;
    assert_eq!(decode_server_hello_fragment(&bad), None);
    let mut ff = ds[0];
    ff[5] = 0xff;
    assert_eq!(decode_server_hello_fragment(&ff), None);
}

#[test]
fn key_fetch_request_round_trip_and_rejects() {
    let id = id_with_prefix(1, 2, 0xab);
    let d = encode_key_fetch_request(&id);
    assert_eq!(&d[..6], &[0xc5, 0xbb, 0x1d, 0x9a, 0xc1, 0x50]);
    assert_eq!(&d[6..38], &id);
    assert!(d[38..].iter().all(|&b| b == 0));
    assert_eq!(decode_key_fetch_request(&d), Some(id));
    assert_eq!(decode_client_hello_fragment(&d), None);
    let mut bad = d;
    bad[447] = 1;
    assert_eq!(decode_key_fetch_request(&bad), None);
    assert_eq!(decode_key_fetch_request(&d[..38]), None);
    let mut sel = d;
    sel[0] = 0xc3;
    assert_eq!(decode_key_fetch_request(&sel), None);
}

#[test]
fn key_fetch_response_round_trip_and_rejects() {
    let b = blob(3);
    let ds = encode_key_fetch_response(R_PREFIX, &b);
    assert_eq!(ds.len(), 8);
    let mut got = Vec::new();
    for (i, d) in ds.iter().enumerate() {
        assert_eq!(&d[..6], &reply_prefix(R_PREFIX, 0x40 + i as u8));
        let f = decode_key_fetch_response_fragment(d).unwrap();
        assert_eq!((f.sender_prefix, f.index as usize), (R_PREFIX, i));
        assert_eq!(f.slice.len(), if i == 7 { 363 } else { 442 });
        got.extend_from_slice(f.slice);
        assert_eq!(decode_server_hello_fragment(d), None);
    }
    assert_eq!(&got[..], &b[..]);
    assert!(ds[7][6 + 363..].iter().all(|&x| x == 0));
    let mut bad = ds[7];
    bad[6 + 363] = 1;
    assert_eq!(decode_key_fetch_response_fragment(&bad), None);
    assert_eq!(decode_key_fetch_response_fragment(&ds[0][..447]), None);
    let mut code = ds[0];
    code[5] = 0x48;
    assert_eq!(decode_key_fetch_response_fragment(&code), None);
}

// ----- pacer -----

/// Run a pacer from 0 to the end, polling exactly at each wake; returns (time, copy, index) per datagram.
fn run_pacer(n: usize) -> (Vec<(u64, usize, usize)>, u64) {
    let mut p = Pacer::new(n, 0);
    let mut now = 0;
    let mut out = Vec::new();
    loop {
        let pos = p.position();
        let mut copy = pos.map(|x| x.0).unwrap_or(0);
        let w = p.poll(now, None, |i| {
            out.push((now, copy, i));
            if i == n - 1 {
                copy += 1;
            }
        });
        match w {
            Some(w) => now = w,
            None => break,
        }
    }
    assert_eq!(p.state(), PacerState::Finished);
    (out, p.scheduled_end())
}

#[test]
fn pacer_spacing_constants() {
    assert_eq!(COPY_SPACING_NS, [358_400, 3_584_000, 35_840_000]);
}

#[test]
fn pacer_copy_times_client_hello() {
    let (out, end) = run_pacer(30);
    assert_eq!(out.len(), 90);
    for (k, &(_, copy, i)) in out.iter().enumerate() {
        assert_eq!((copy, i), (k / 30, k % 30));
    }
    // Copy k ends where copy k+1 starts.
    assert_eq!(out[30].0, 10_752_000);
    assert_eq!(out[60].0, 118_272_000);
    assert_eq!(end, 1_193_472_000);
    assert_eq!(end, three_copy_duration_ns(30));
    assert_eq!(out[1].0 - out[0].0, 358_400);
    assert_eq!(out[31].0 - out[30].0, 3_584_000);
    assert_eq!(out[61].0 - out[60].0, 35_840_000);
}

#[test]
fn pacer_copy_times_server_hello_and_key_fetch() {
    let (out, end) = run_pacer(26);
    assert_eq!(out.len(), 78);
    assert_eq!(out[26].0, 9_318_400);
    assert_eq!(out[52].0, 102_502_400);
    assert_eq!(end, 1_034_342_400);
    let (out, end) = run_pacer(8);
    assert_eq!(out.len(), 24);
    assert_eq!(out[8].0, 2_867_200);
    assert_eq!(out[16].0, 31_539_200);
    assert_eq!(end, 318_259_200);
}

#[test]
fn pacer_early_stop() {
    let mut p = Pacer::new(30, 0);
    let mut sent = 0;
    let w = p.poll(1_000_000, None, |_| sent += 1);
    assert_eq!(sent, 3); // due at 0, 0.3584, 0.7168 ms
    assert_eq!(w, Some(3 * 358_400));
    p.stop();
    assert_eq!(p.poll(10 * SEC, None, |_| sent += 1), None);
    assert_eq!(sent, 3);
    assert_eq!(p.state(), PacerState::Stopped);
}

#[test]
fn pacer_late_poll_catches_up_but_long_stall_rebases() {
    let mut p = Pacer::new(30, 0);
    let mut sent = Vec::new();
    // 5 ms late: within the catch-up window, burst of everything due.
    p.poll(5_000_000, None, |i| sent.push(i));
    assert_eq!(sent, (0..14).collect::<Vec<_>>());
    // 50 ms later: re-bases at now, one datagram, next one spacing later.
    sent.clear();
    let w = p.poll(55_000_000, None, |i| sent.push(i));
    assert_eq!(sent, vec![14]);
    assert_eq!(w, Some(55_000_000 + 358_400));
}

#[test]
fn pacer_budget_pauses_not_drops() {
    let mut p = Pacer::new(26, 0);
    let mut sent = Vec::new();
    let mut budget = 3 * PQ_DATAGRAM_SIZE as u64 + 100;
    let w = p.poll(10 * MS, Some(&mut budget), |i| sent.push(i));
    assert_eq!(w, None);
    assert_eq!(sent, vec![0, 1, 2]);
    assert_eq!(budget, 100);
    assert_eq!(p.state(), PacerState::Blocked);
    // Still blocked without budget.
    assert_eq!(p.poll(20 * MS, Some(&mut budget), |i| sent.push(i)), None);
    // Budget arrives at 50 ms: the paused datagram goes at once and the schedule follows from there.
    budget += 2 * PQ_DATAGRAM_SIZE as u64;
    let w = p.poll(50 * MS, Some(&mut budget), |i| sent.push(i));
    assert_eq!(sent, vec![0, 1, 2, 3]);
    assert_eq!(w, Some(50 * MS + 358_400));
    let w = p.poll(50 * MS + 358_400, Some(&mut budget), |i| sent.push(i));
    assert_eq!(sent, vec![0, 1, 2, 3, 4]);
    // Budget is short again but datagram 5 is not due yet, so the pacer is merely waiting.
    assert_eq!(w, Some(50 * MS + 2 * 358_400));
    assert_eq!(budget, 100);
    // Nothing is skipped: with unlimited budget the rest of all three copies follows.
    let mut unlimited = u64::MAX;
    let mut now = 60 * MS;
    while let Some(w) = p.poll(now, Some(&mut unlimited), |i| sent.push(i)) {
        now = w;
    }
    assert_eq!(sent.len(), 78);
    for (k, &i) in sent.iter().enumerate() {
        assert_eq!(i, k % 26);
    }
}

// ----- initiator -----

fn run_initiator(f: &mut InitiatorFlight, until: u64) -> (Vec<(u64, Datagram)>, InitiatorStatus) {
    let mut now = 0;
    let mut out = Vec::new();
    loop {
        let st = f.poll(now, |d| out.push((now, *d)));
        match st {
            InitiatorStatus::Sending { wake } if wake <= until => now = wake,
            _ => return (out, st),
        }
    }
}

#[test]
fn initiator_whole_flight_retry_until_deadline() {
    let body = ch_body(4);
    let deadline = 5 * SEC;
    let mut f = InitiatorFlight::new(HS, R_PREFIX, &body, 0, deadline);
    let (out, st) = run_initiator(&mut f, u64::MAX);
    assert_eq!(st, InitiatorStatus::TimedOut);
    let first = &out[..90];
    let retry_at = 1_193_472_000 + SEC;
    assert_eq!(out[90].0, retry_at);
    // Retry is the whole ClientHello again, byte-identical, same schedule.
    for k in 0..90 {
        assert_eq!(out[90 + k].1, first[k].1);
        assert_eq!(out[90 + k].0 - retry_at, first[k].0);
    }
    let retry2 = retry_at + 1_193_472_000 + SEC;
    assert_eq!(out[180].0, retry2);
    assert_eq!(f.attempts(), 3);
    assert!(out.iter().all(|&(t, _)| t < deadline));
    // The third attempt was cut off by the deadline.
    assert!(out.len() < 270);
    assert_eq!(
        f.poll(deadline + 1, |_| panic!()),
        InitiatorStatus::TimedOut
    );
}

#[test]
fn initiator_stops_on_complete_server_hello() {
    let body = ch_body(5);
    let sh = sh_body(6);
    let mut f = InitiatorFlight::new(HS, R_PREFIX, &body, 0, 10 * SEC);
    let (out, _) = run_initiator(&mut f, 50 * MS);
    let n_before = out.len();
    assert!(n_before > 30);
    let ds = encode_server_hello(R_PREFIX, &HS, &sh);
    // Wrong hs_id and wrong prefix are ignored.
    let other = encode_server_hello(R_PREFIX, &[9; 8], &sh);
    assert_eq!(f.on_datagram(&other[0]), FragmentOutcome::Ignored);
    let wrong = encode_server_hello(R_PREFIX + 2, &HS, &sh);
    assert_eq!(f.on_datagram(&wrong[0]), FragmentOutcome::Ignored);
    assert_eq!(f.on_datagram(&ds[0][..447]), FragmentOutcome::Ignored);
    for (i, d) in ds.iter().enumerate().rev() {
        let r = f.on_datagram(d);
        assert_eq!(
            r,
            if i == 0 {
                FragmentOutcome::Complete
            } else {
                FragmentOutcome::Stored
            }
        );
        if i == 13 {
            assert_eq!(f.on_datagram(d), FragmentOutcome::Duplicate);
            // Partial ServerHello does not stop the ClientHello copies.
            let mut more = 0;
            assert!(matches!(
                f.poll(60 * MS, |_| more += 1),
                InitiatorStatus::Sending { .. }
            ));
            assert!(more > 0);
        }
    }
    assert_eq!(
        f.poll(70 * MS, |_| panic!("sent after complete")),
        InitiatorStatus::Complete
    );
    assert_eq!(&f.server_hello().unwrap()[..], &sh[..]);
    assert_eq!(f.on_datagram(&ds[3]), FragmentOutcome::Duplicate);
}

// ----- responder -----

#[test]
fn responder_reassembles_with_loss_and_duplicates() {
    for seed in 1..20u64 {
        let mut rng = Rng(seed * 7919);
        let body = ch_body(seed);
        let ds = encode_client_hello(&HS, &body);
        let mut r = Responder::new(ResponderConfig::default());
        // Three copies with 40% loss plus random duplicates, shuffled within each copy.
        let mut feed = Vec::new();
        for _ in 0..3 {
            let mut copy: Vec<usize> = (0..30).filter(|_| !rng.chance(40)).collect();
            for _ in 0..5 {
                copy.push((rng.next() % 30) as usize);
            }
            for k in (1..copy.len()).rev() {
                copy.swap(k, (rng.next() % (k as u64 + 1)) as usize);
            }
            feed.extend(copy);
        }
        let mut seen = [false; 30];
        let mut completes = 0;
        for (n, &i) in feed.iter().enumerate() {
            let ev = r.on_client_hello(n as u64 * MS, IP, 4000, &ds[i]);
            match ev {
                ClientHelloEvent::Complete {
                    key,
                    body: got,
                    received_bytes,
                } => {
                    completes += 1;
                    assert_eq!(
                        key,
                        FlightKey {
                            ip: IP,
                            port: 4000,
                            hs_id: HS
                        }
                    );
                    assert_eq!(&got[..], &body[..]);
                    assert_eq!(received_bytes, (n as u64 + 1) * 448);
                }
                ClientHelloEvent::Stored => assert!(!seen[i]),
                ClientHelloEvent::Duplicate => assert!(seen[i] || completes == 1),
                e => panic!("{e:?}"),
            }
            seen[i] = true;
        }
        assert_eq!(completes, seen.iter().all(|&s| s) as u32, "seed {seed}");
        let key = FlightKey {
            ip: IP,
            port: 4000,
            hs_id: HS,
        };
        assert_eq!(r.budget(&key).unwrap().0, feed.len() as u64 * 448);
    }
}

#[test]
fn responder_stores_only_arrived_fragments_and_evicts_oldest() {
    let per = REASSEMBLY_ENTRY_OVERHEAD_BYTES + HELLO_SLICE_LEN;
    let mut r = Responder::new(ResponderConfig {
        max_bytes: 3 * per + 100,
        lifetime_ns: 5 * SEC,
    });
    let mk = |hs: u8, i: usize| encode_client_hello(&[hs; 8], &ch_body(hs as u64))[i];
    let key = |hs: u8| FlightKey {
        ip: IP,
        port: 1,
        hs_id: [hs; 8],
    };
    for (t, hs) in [(0, 1u8), (1, 2), (2, 3)] {
        assert_eq!(
            r.on_client_hello(t, IP, 1, &mk(hs, 0)),
            ClientHelloEvent::Stored
        );
    }
    assert_eq!(r.bytes_used(), 3 * per);
    // A fourth entry evicts the oldest (1).
    assert_eq!(
        r.on_client_hello(3, IP, 1, &mk(4, 0)),
        ClientHelloEvent::Stored
    );
    assert!(
        !r.contains(&key(1)) && r.contains(&key(2)) && r.contains(&key(3)) && r.contains(&key(4))
    );
    // Growing entry 2 (now oldest) never evicts itself: the next oldest (3) goes.
    assert_eq!(
        r.on_client_hello(4, IP, 1, &mk(2, 1)),
        ClientHelloEvent::Stored
    );
    assert!(r.contains(&key(2)) && !r.contains(&key(3)) && r.contains(&key(4)));
    assert_eq!(r.bytes_used(), 3 * per + HELLO_SLICE_LEN - per);
    // Duplicates cost nothing.
    let used = r.bytes_used();
    assert_eq!(
        r.on_client_hello(5, IP, 1, &mk(2, 1)),
        ClientHelloEvent::Duplicate
    );
    assert_eq!(r.bytes_used(), used);
    // Different port or IP is a different entry.
    assert_eq!(
        r.on_client_hello(6, IP, 2, &mk(2, 1)),
        ClientHelloEvent::Stored
    );
    assert!(r.contains(&FlightKey {
        ip: IP,
        port: 2,
        hs_id: [2; 8]
    }));
}

#[test]
fn responder_lifetime_expiry() {
    let mut r = Responder::new(ResponderConfig::default());
    let ds = encode_client_hello(&HS, &ch_body(8));
    let key = FlightKey {
        ip: IP,
        port: 1,
        hs_id: HS,
    };
    r.on_client_hello(0, IP, 1, &ds[0]);
    assert_eq!(r.poll(1, |_, _| {}), Some(5 * SEC));
    r.on_client_hello(4 * SEC, IP, 1, &ds[1]);
    r.expire(5 * SEC - 1);
    assert!(r.contains(&key));
    r.expire(5 * SEC);
    assert!(!r.contains(&key));
    assert_eq!(r.bytes_used(), 0);
    // A late fragment starts a fresh entry.
    assert_eq!(
        r.on_client_hello(5 * SEC, IP, 1, &ds[2]),
        ClientHelloEvent::Stored
    );
}

fn complete_client_hello(r: &mut Responder, now: u64, copies: usize) -> FlightKey {
    let ds = encode_client_hello(&HS, &ch_body(9));
    let mut key = None;
    for _ in 0..copies {
        for d in ds.iter() {
            if let ClientHelloEvent::Complete { key: k, .. } = r.on_client_hello(now, IP, 7, d) {
                key = Some(k);
            }
        }
    }
    key.unwrap()
}

fn run_responder(r: &mut Responder, from: u64, until: u64) -> Vec<(u64, Datagram)> {
    let mut now = from;
    let mut out = Vec::new();
    loop {
        let w = r.poll(now, |_, d| out.push((now, *d)));
        match w {
            Some(w) if w <= until => now = w,
            _ => return out,
        }
    }
}

#[test]
fn responder_send_budget_limits_spoofed_single_copy() {
    let mut r = Responder::new(ResponderConfig::default());
    let key = complete_client_hello(&mut r, 0, 1);
    assert_eq!(r.budget(&key), Some((30 * 448, 0)));
    assert!(r.start_reply(0, &key, R_PREFIX, &sh_body(10)));
    let out = run_responder(&mut r, 0, 4 * SEC);
    // 13440 received bytes allow 30 datagrams: copy 1 and 4 of copy 2, then it pauses.
    assert_eq!(out.len(), 30);
    assert_eq!(r.budget(&key), Some((30 * 448, 30 * 448)));
    // One more ClientHello fragment releases exactly one more datagram, at once.
    let ds = encode_client_hello(&HS, &ch_body(9));
    assert_eq!(
        r.on_client_hello(2 * SEC, IP, 7, &ds[0]),
        ClientHelloEvent::Answered
    );
    let more = run_responder(&mut r, 2 * SEC, 4 * SEC);
    assert_eq!(more.len(), 1);
    assert_eq!(more[0].0, 2 * SEC);
    assert_eq!(decode_server_hello_fragment(&more[0].1).unwrap().index, 4);
}

#[test]
fn responder_confirm_stops_and_restart_after_schedule_end() {
    let mut r = Responder::new(ResponderConfig::default());
    let key = complete_client_hello(&mut r, 0, 3);
    let sh = sh_body(11);
    assert!(r.start_reply(0, &key, R_PREFIX, &sh));
    assert!(!r.start_reply(0, &key, R_PREFIX, &sh));
    let out = run_responder(&mut r, 0, 2 * SEC);
    assert_eq!(out.len(), 78);
    assert_eq!(out.last().unwrap().0, 1_034_342_400 - 35_840_000);
    // A late ClientHello fragment restarts the schedule from fragment 0, within the remaining budget.
    let ds = encode_client_hello(&HS, &ch_body(9));
    assert_eq!(
        r.on_client_hello(3 * SEC, IP, 7, &ds[5]),
        ClientHelloEvent::Answered
    );
    let again = run_responder(&mut r, 3 * SEC, 4 * SEC);
    let budget_left = (91 * 448 - 78 * 448) / 448;
    assert_eq!(again.len(), budget_left);
    assert_eq!(again[0].0, 3 * SEC);
    assert_eq!(again[0].1, out[0].1);
    // Confirmation stops it for good.
    assert!(r.confirm(&key));
    assert_eq!(
        r.on_client_hello(3 * SEC + 1, IP, 7, &ds[5]),
        ClientHelloEvent::Ignored
    );
    assert!(run_responder(&mut r, 3 * SEC + 1, 4 * SEC).is_empty());
    // The ServerHello is kept 5 s from completion.
    r.expire(5 * SEC);
    assert!(!r.contains(&key));
}

#[test]
fn responder_reject_ignores_hs_id() {
    let mut r = Responder::new(ResponderConfig::default());
    let key = complete_client_hello(&mut r, 0, 1);
    assert!(r.reject(&key));
    let ds = encode_client_hello(&HS, &ch_body(9));
    assert_eq!(
        r.on_client_hello(1, IP, 7, &ds[0]),
        ClientHelloEvent::Ignored
    );
    assert!(!r.start_reply(1, &key, R_PREFIX, &sh_body(1)));
    assert!(run_responder(&mut r, 1, SEC).is_empty());
}

/// Both sides over a lossy, delayed link; the handshake completes and the responder never exceeds its budget.
#[test]
fn handshake_flight_end_to_end_with_loss() {
    for seed in 1..10u64 {
        let mut rng = Rng(seed * 104729);
        let delay = 50 * MS;
        let ch = ch_body(seed);
        let sh = sh_body(seed + 100);
        let mut init = InitiatorFlight::new(HS, R_PREFIX, &ch, 0, 10 * SEC);
        let mut resp = Responder::new(ResponderConfig::default());
        let mut net: BTreeMap<(u64, u64), (bool, Datagram)> = BTreeMap::new();
        let mut seq = 0u64;
        let mut now = 0;
        let mut init_wake = Some(0);
        let mut resp_wake: Option<u64> = None;
        let mut done_at = None;
        while done_at.is_none() {
            while let Some((&(t, s), _)) = net.first_key_value() {
                if t > now {
                    break;
                }
                let (to_resp, d) = net.remove(&(t, s)).unwrap();
                if to_resp {
                    if let ClientHelloEvent::Complete { key, body, .. } =
                        resp.on_client_hello(now, IP, 9, &d)
                    {
                        assert_eq!(&body[..], &ch[..]);
                        assert!(resp.start_reply(now, &key, R_PREFIX, &sh));
                    }
                    resp_wake = Some(now);
                } else {
                    init.on_datagram(&d);
                    init_wake = Some(now);
                }
            }
            if init_wake.is_some_and(|w| w <= now) {
                let mut sent = Vec::new();
                init_wake = match init.poll(now, |d| sent.push(*d)) {
                    InitiatorStatus::Sending { wake } => Some(wake),
                    InitiatorStatus::Complete => {
                        done_at = Some(now);
                        None
                    }
                    InitiatorStatus::TimedOut => panic!("timed out"),
                };
                for d in sent {
                    if !rng.chance(10) {
                        seq += 1;
                        net.insert((now + delay, seq), (true, d));
                    }
                }
            }
            if resp_wake.is_some_and(|w| w <= now) {
                let mut sent = Vec::new();
                resp_wake = resp.poll(now, |_, d| sent.push(*d));
                for d in sent {
                    if !rng.chance(10) {
                        seq += 1;
                        net.insert((now + delay, seq), (false, d));
                    }
                }
                let key = FlightKey {
                    ip: IP,
                    port: 9,
                    hs_id: HS,
                };
                if let Some((rx, tx)) = resp.budget(&key) {
                    assert!(tx <= rx);
                }
            }
            now = [
                init_wake,
                resp_wake,
                net.first_key_value().map(|(k, _)| k.0),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now);
        }
        assert_eq!(&init.server_hello().unwrap()[..], &sh[..]);
        assert!(done_at.unwrap() < 3 * SEC, "seed {seed}: {:?}", done_at);
    }
}

// ----- KeyFetch -----

#[test]
fn key_fetch_end_to_end_recovers_from_copy_loss() {
    let id = id_with_prefix(0x10, 0x20, 5);
    let b = blob(12);
    let mut server = KeyFetchServer::new(KeyFetchLimits::default(), 0);
    let (mut client, req) = KeyFetchClient::start(&id, 0);
    assert_eq!(req, encode_key_fetch_request(&id));
    let lookup = |q: &PeerId| (*q == id).then_some(&*b);
    assert_eq!(
        server.on_request(0, IP, 5, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    // Copy 1: only fragments 2 and 5 arrive; copy 2: only even ones; copy 3: all.
    let mut now = 0;
    let mut k = 0;
    let mut complete_at = None;
    let mut total = 0;
    loop {
        let mut sent = Vec::new();
        let w = server.poll(now, |ip, port, d| {
            assert_eq!((ip, port), (IP, 5));
            sent.push(*d);
        });
        for d in sent {
            let (copy, i) = (k / 8, k % 8);
            k += 1;
            total += 1;
            let deliver = match copy {
                0 => i == 2 || i == 5,
                1 => i % 2 == 0,
                _ => true,
            };
            if deliver {
                let r = client.on_datagram(&d);
                if r == FragmentOutcome::Complete {
                    complete_at = Some(now);
                }
            }
        }
        match w {
            Some(w) => now = w,
            None => break,
        }
    }
    // The server always sends all three copies.
    assert_eq!(total, 24);
    assert_eq!(server.flights_in_progress(), 0);
    assert_eq!(client.poll(now), KeyFetchStatus::Complete);
    assert_eq!(&client.blob().unwrap()[..], &b[..]);
    // Completed by copy 3 fragment 7 (odd fragments were missing until copy 3).
    assert_eq!(complete_at, Some(31_539_200 + 7 * 35_840_000));
}

#[test]
fn key_fetch_failure_timing_and_foreign_fragments() {
    let id = id_with_prefix(0x10, 0x20, 5);
    let (mut client, _) = KeyFetchClient::start(&id, 1000);
    let fail_at = 1000 + 318_259_200 + SEC;
    assert_eq!(client.fail_at(), fail_at);
    // A response from a different prefix is ignored.
    let other = encode_key_fetch_response(sender_prefix_for(&id) + 2, &blob(1));
    assert_eq!(client.on_datagram(&other[0]), FragmentOutcome::Ignored);
    let good = encode_key_fetch_response(sender_prefix_for(&id), &blob(1));
    assert_eq!(client.on_datagram(&good[0]), FragmentOutcome::Stored);
    assert_eq!(client.on_datagram(&good[0]), FragmentOutcome::Duplicate);
    assert_eq!(
        client.poll(fail_at - 1),
        KeyFetchStatus::Pending { wake: fail_at }
    );
    assert_eq!(client.poll(fail_at), KeyFetchStatus::Failed);
    assert_eq!(client.on_datagram(&good[1]), FragmentOutcome::Ignored);
    assert!(client.blob().is_none());
}

#[test]
fn key_fetch_server_rejects_and_rate_limits() {
    let id = id_with_prefix(0x10, 0x20, 5);
    let b = blob(13);
    let lookup = |q: &PeerId| (*q == id).then_some(&*b);
    let mut s = KeyFetchServer::new(KeyFetchLimits::default(), 0);
    let req = encode_key_fetch_request(&id);
    let mut bad = req;
    bad[100] = 1;
    assert_eq!(
        s.on_request(0, IP, 1, &bad, lookup),
        KeyFetchRequestOutcome::Malformed
    );
    assert_eq!(
        s.on_request(0, IP, 1, &req[..447], lookup),
        KeyFetchRequestOutcome::Malformed
    );
    let unknown = encode_key_fetch_request(&[7; 32]);
    assert_eq!(
        s.on_request(0, IP, 1, &unknown, lookup),
        KeyFetchRequestOutcome::UnknownId
    );
    // Per IP: 64 KiB burst holds 6 whole responses (6 · 10752 = 64512).
    for _ in 0..6 {
        assert_eq!(
            s.on_request(0, IP, 1, &req, lookup),
            KeyFetchRequestOutcome::Accepted
        );
    }
    assert_eq!(
        s.on_request(0, IP, 1, &req, lookup),
        KeyFetchRequestOutcome::RateLimited
    );
    let ip2 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    assert_eq!(
        s.on_request(0, ip2, 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    // 10752 / 65536 s later one more fits.
    let refill = 10752 * SEC / 65536 + 1;
    assert_eq!(
        s.on_request(refill, IP, 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    assert_eq!(
        s.on_request(refill, IP, 1, &req, lookup),
        KeyFetchRequestOutcome::RateLimited
    );
    // Global cap across IPs.
    let limits = KeyFetchLimits {
        global_bytes_per_sec: 20_000,
        global_burst_bytes: 25_000,
        ..Default::default()
    };
    let mut g = KeyFetchServer::new(limits, 0);
    let ip = |n: u16| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
    assert_eq!(
        g.on_request(0, ip(1), 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    assert_eq!(
        g.on_request(0, ip(2), 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    assert_eq!(
        g.on_request(0, ip(3), 1, &req, lookup),
        KeyFetchRequestOutcome::RateLimited
    );
    assert_eq!(
        g.on_request(SEC, ip(3), 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    // Tracked-IP table: full idle buckets are pruned to admit new IPs.
    let limits = KeyFetchLimits {
        max_tracked_ips: 2,
        ..Default::default()
    };
    let mut t = KeyFetchServer::new(limits, 0);
    assert_eq!(
        t.on_request(0, ip(1), 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    assert_eq!(
        t.on_request(0, ip(2), 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
    assert_eq!(
        t.on_request(0, ip(3), 1, &req, lookup),
        KeyFetchRequestOutcome::RateLimited
    );
    assert_eq!(
        t.on_request(SEC, ip(3), 1, &req, lookup),
        KeyFetchRequestOutcome::Accepted
    );
}

// ----- cache -----

#[test]
fn key_cache_lru() {
    let ids: Vec<PeerId> = (0..4u8).map(|n| [n; 32]).collect();
    let blobs: Vec<_> = (0..4u64).map(blob).collect();
    let mut c = KeyCache::new(3);
    for i in 0..3 {
        c.put(&ids[i], &blobs[i]);
    }
    assert_eq!(c.len(), 3);
    // Use 0 (connect lookup) and touch 1 (confirmed incoming): 2 is now least recent.
    assert_eq!(&c.get(&ids[0]).unwrap()[..], &blobs[0][..]);
    assert!(c.touch(&ids[1]));
    // peek does not reorder.
    assert!(c.peek(&ids[2]).is_some());
    c.preload(&ids[3], &blobs[3]);
    assert!(!c.contains(&ids[2]));
    assert!(c.contains(&ids[0]) && c.contains(&ids[1]) && c.contains(&ids[3]));
    // Re-putting an existing id only refreshes it.
    c.put(&ids[0], &blobs[0]);
    c.put(&ids[2], &blobs[2]);
    assert!(!c.contains(&ids[1]));
    assert_eq!(c.len(), 3);
    assert!(c.get(&ids[1]).is_none());
    assert!(!c.touch(&ids[1]));
    assert!(c.remove(&ids[3]));
    assert_eq!(c.len(), 2);
    let mut z = KeyCache::new(0);
    z.put(&ids[0], &blobs[0]);
    assert!(z.is_empty());
}
