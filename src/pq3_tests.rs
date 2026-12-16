use super::*;
use crate::random::ChaCha20Rng;

/// Records every byte drawn from a seeded ChaCha20Rng.
struct Recorder {
    inner: ChaCha20Rng,
    tape: Vec<u8>,
}

impl Recorder {
    fn new(seed: u8) -> Self {
        Self {
            inner: ChaCha20Rng::from_seed([seed; 32]),
            tape: Vec::new(),
        }
    }
}

impl RngCore for Recorder {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.inner.fill_bytes(out);
        self.tape.extend_from_slice(out);
    }
}

/// Replays a fixed byte stream; panics if a handshake draws more.
struct Tape<'a>(&'a [u8]);

impl RngCore for Tape<'_> {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        let (head, rest) = self.0.split_at(out.len());
        out.copy_from_slice(head);
        self.0 = rest;
    }
}

fn identity(seed: u8) -> Arc<IdentityKeyPair> {
    Arc::new(IdentityKeyPair::generate(&mut ChaCha20Rng::from_seed(
        [seed; 32],
    )))
}

fn offer() -> [u8; OFFER_LEN] {
    core::array::from_fn(|i| i as u8)
}

const TEST_CHOICE: [u8; CHOICE_LEN] = *b"choice!!";

struct Run {
    msg1: Box<[u8; MSG1_LEN]>,
    msg2: Box<[u8; MSG2_LEN]>,
    initiator: Established,
    responder: Established,
    initiator_random: Vec<u8>,
    responder_random: Vec<u8>,
}

fn run(i: &Arc<IdentityKeyPair>, r: &Arc<IdentityKeyPair>) -> Run {
    let mut msg1 = Box::new([0; MSG1_LEN]);
    let mut msg2 = Box::new([0; MSG2_LEN]);
    let mut irng = Recorder::new(0xa1);
    let mut rrng = Recorder::new(0xb2);
    let remote = Arc::new(PeerPublicKeys::from_blob(r.public_key_blob()).unwrap());
    let init = Initiator::write_message_1(i.clone(), remote, &offer(), &mut irng, &mut msg1);
    let resp = Responder::read_message_1(r, &msg1[..]).unwrap();
    assert_eq!(resp.peer().id(), i.id());
    assert_eq!(resp.peer().blob(), i.public_key_blob());
    assert_eq!(resp.offer(), &offer());
    let responder = resp.write_message_2(&TEST_CHOICE, &mut rrng, &mut msg2);
    let (initiator, choice) = init.read_message_2(&msg2[..]).map_err(|(_, e)| e).unwrap();
    assert_eq!(choice, TEST_CHOICE);
    Run {
        msg1,
        msg2,
        initiator,
        responder,
        initiator_random: irng.tape,
        responder_random: rrng.tape,
    }
}

/// Encrypts `text` at nonce 0 from `from` and decrypts it with `to`.
fn transport_ct(from: &Established, to: &Established, text: &[u8]) -> Vec<u8> {
    let mut ct = vec![0; text.len() + TAGLEN];
    let n = from
        .transport
        .write_message_with_additional_data(0, b"ad", text, &mut ct)
        .unwrap();
    assert_eq!(n, ct.len());
    let mut pt = vec![0; text.len()];
    to.transport
        .read_message_with_additional_data(0, b"ad", &ct, &mut pt)
        .unwrap();
    assert_eq!(pt, text);
    ct
}

#[test]
fn pq3_sizes() {
    assert_eq!(BLOB_LEN, 3457);
    assert_eq!(MSG1_LEN, 12980);
    assert_eq!(OFFER_LEN, 513);
    assert_eq!(MSG2_LEN, 11098);
    assert_eq!(msg1::BLOB, 32 + 1184 + 2241 + 1088 + 4433);
    assert_eq!(msg2::CHOICE, 32 + 2 * (1088 + 4433));
    assert_eq!(
        u64::from_le_bytes([0x89, 0xbb, 0x1d, 0x9a, 0xc1, 0x50, 0, 0]),
        MAGIC1
    );
}

#[test]
fn pq3_round_trip() {
    let (i, r) = (identity(1), identity(2));
    let run = run(&i, &r);
    assert_eq!(run.initiator.handshake_hash, run.responder.handshake_hash);
    transport_ct(&run.initiator, &run.responder, b"to responder");
    transport_ct(&run.responder, &run.initiator, b"to initiator");

    // The two directions use different keys.
    let a = transport_ct(&run.initiator, &run.responder, b"same");
    let b = transport_ct(&run.responder, &run.initiator, b"same");
    assert_ne!(a, b);

    // After stp's one REKEY per direction both sides still agree.
    let (mut it, mut rt) = (run.initiator, run.responder);
    it.transport.rekey_outgoing();
    it.transport.rekey_incoming();
    rt.transport.rekey_outgoing();
    rt.transport.rekey_incoming();
    let c = transport_ct(&it, &rt, b"same");
    assert_ne!(a, c);
    transport_ct(&rt, &it, b"same");

    // Fresh ephemerals: a second handshake gives other keys and messages.
    let mut msg1 = Box::new([0; MSG1_LEN]);
    let remote = Arc::new(PeerPublicKeys::from_blob(r.public_key_blob()).unwrap());
    let mut os = crate::random::rng();
    let _ = Initiator::write_message_1(i.clone(), remote, &offer(), &mut os, &mut msg1);
    assert_ne!(msg1[..], run.msg1[..]);
}

#[test]
fn pq3_identity() {
    let i = identity(1);
    let blob = i.public_key_blob();
    assert_eq!(
        &blob[..32],
        &MontgomeryPoint::mul_base_clamped(i.to_seed()[..32].try_into().unwrap()).to_bytes()
    );
    let mut input = MAGIC1_BYTES.to_vec();
    input.extend_from_slice(blob);
    assert_eq!(i.id(), &blake3::derive_key("STP PQ3 identity v1", &input));
    assert_eq!(identity_id(blob), *i.id());

    // Same seed, same identity; the seed round-trips.
    let again = IdentityKeyPair::from_seed(&i.to_seed());
    assert_eq!(again.public_key_blob(), blob);
    assert_ne!(identity(3).id(), i.id());

    let parsed = PeerPublicKeys::from_blob(blob).unwrap();
    assert_eq!(parsed.id(), i.id());
    assert!(PeerPublicKeys::from_blob_with_id(blob, i.id()).is_ok());
    let mut other = *i.id();
    other[0] ^= 1;
    assert_eq!(
        PeerPublicKeys::from_blob_with_id(blob, &other).unwrap_err(),
        Error::IdentityMismatch
    );
    assert_eq!(
        PeerPublicKeys::from_blob(&blob[1..]).unwrap_err(),
        Error::Input
    );
    assert_eq!(
        PeerPublicKeys::from_blob(&[0; BLOB_LEN + 1]).unwrap_err(),
        Error::Input
    );

    // An ML-KEM key with a coefficient >= q is rejected (FIPS 203 §7.2).
    let mut bad = *blob;
    bad[32] = 0xff;
    bad[33] |= 0x0f;
    assert_eq!(
        PeerPublicKeys::from_blob(&bad).unwrap_err(),
        Error::MalformedKey
    );
}

#[test]
fn pq3_hmac_matches_rfc2104() {
    let key = [7u8; HASHLEN];
    let data = b"some data";
    let mut padded = [0u8; BLOCKLEN];
    padded[..HASHLEN].copy_from_slice(&key);
    let inner = {
        let mut v: Vec<u8> = padded.iter().map(|b| b ^ 0x36).collect();
        v.extend_from_slice(data);
        blake3::hash(&v)
    };
    let mut v: Vec<u8> = padded.iter().map(|b| b ^ 0x5c).collect();
    v.extend_from_slice(inner.as_bytes());
    let expected = blake3::hash(&v);
    let mut out = [0; HASHLEN];
    hmac(&key, &[&data[..4], &data[4..]], &mut out);
    assert_eq!(&out, expected.as_bytes());
}

/// Regions of message 1 / message 2 to tamper with: first, middle and last byte.
fn regions(offsets: &[(usize, usize)]) -> Vec<usize> {
    offsets
        .iter()
        .flat_map(|&(a, b)| [a, (a + b) / 2, b - 1])
        .collect()
}

#[test]
fn pq3_tampered_message_1_fails() {
    let (i, r) = (identity(1), identity(2));
    let run = run(&i, &r);
    use msg1::*;
    let spans = [
        (E_X25519, E_MLKEM),
        (E_MLKEM, E_HQC),
        (E_HQC, SKEM_L),
        (SKEM_L, SKEM_H),
        (SKEM_H, BLOB),
        (BLOB, OFFER - TAGLEN),
        (OFFER - TAGLEN, OFFER),
        (OFFER, LEN - TAGLEN),
        (LEN - TAGLEN, LEN),
    ];
    for at in regions(&spans) {
        let mut msg = run.msg1.clone();
        msg[at] ^= 0x01;
        let err = Responder::read_message_1(&r, &msg[..]).unwrap_err();
        assert!(
            matches!(err, Error::Decrypt | Error::MalformedKey),
            "byte {at}: {err:?}"
        );
    }
    assert_eq!(
        Responder::read_message_1(&r, &run.msg1[1..]).unwrap_err(),
        Error::Input
    );
    let mut long = run.msg1.to_vec();
    long.push(0);
    assert_eq!(
        Responder::read_message_1(&r, &long).unwrap_err(),
        Error::Input
    );
}

#[test]
fn pq3_tampered_message_2_fails() {
    let (i, r) = (identity(1), identity(2));
    let run = run(&i, &r);
    // Rebuild the initiator state that produced run.msg1 from its recorded tape.
    let start = || {
        let remote = Arc::new(PeerPublicKeys::from_blob(r.public_key_blob()).unwrap());
        let mut out = Box::new([0; MSG1_LEN]);
        let init = Initiator::write_message_1(
            i.clone(),
            remote,
            &offer(),
            &mut Tape(&run.initiator_random),
            &mut out,
        );
        assert_eq!(out, run.msg1);
        init
    };
    use msg2::*;
    let spans = [
        (E_X25519, EKEM_L),
        (EKEM_L, EKEM_H),
        (EKEM_H, SKEM_L),
        (SKEM_L, SKEM_H),
        (SKEM_H, CHOICE),
        (CHOICE, LEN - TAGLEN),
        (LEN - TAGLEN, LEN),
    ];
    let mut init = start();
    for at in regions(&spans) {
        let mut msg = run.msg2.clone();
        msg[at] ^= 0x01;
        let (back, err) = init.read_message_2(&msg[..]).unwrap_err();
        assert_eq!(err, Error::Decrypt, "byte {at}");
        init = back;
    }
    let (back, err) = init.read_message_2(&run.msg2[1..]).unwrap_err();
    assert_eq!(err, Error::Input);
    // A failed read leaves the state as it was: the genuine message still works.
    let (est, choice) = back
        .read_message_2(&run.msg2[..])
        .map_err(|(_, e)| e)
        .unwrap();
    assert_eq!(choice, TEST_CHOICE);
    assert_eq!(est.handshake_hash, run.responder.handshake_hash);
    transport_ct(&est, &run.responder, b"after retries");
}

#[test]
fn pq3_wrong_keys_fail() {
    let (i, r, x) = (identity(1), identity(2), identity(3));
    // The initiator believes R's key is X's: R cannot read message 1.
    let remote = Arc::new(PeerPublicKeys::from_blob(x.public_key_blob()).unwrap());
    let mut msg1 = Box::new([0; MSG1_LEN]);
    let _ = Initiator::write_message_1(
        i.clone(),
        remote,
        &offer(),
        &mut Recorder::new(9),
        &mut msg1,
    );
    assert_eq!(
        Responder::read_message_1(&r, &msg1[..]).unwrap_err(),
        Error::Decrypt
    );
    assert!(Responder::read_message_1(&x, &msg1[..]).is_ok());

    // A message 2 meant for another initiator state fails.
    let run_a = run(&i, &r);
    let remote = Arc::new(PeerPublicKeys::from_blob(r.public_key_blob()).unwrap());
    let other = Initiator::write_message_1(
        i.clone(),
        remote,
        &offer(),
        &mut Recorder::new(10),
        &mut msg1,
    );
    assert_eq!(
        other.read_message_2(&run_a.msg2[..]).unwrap_err().1,
        Error::Decrypt
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const VECTOR_TEXT: &[u8] = b"pq3 test vector";

/// The vector file's contents, from the fixed-seed run.
fn vectors() -> String {
    let (i, r) = (identity(1), identity(2));
    let run = run(&i, &r);
    let i2r = transport_ct(&run.initiator, &run.responder, VECTOR_TEXT);
    let r2i = transport_ct(&run.responder, &run.initiator, VECTOR_TEXT);
    let fields: [(&str, &[u8]); 15] = [
        ("initiator_seed", &i.to_seed()[..]),
        ("responder_seed", &r.to_seed()[..]),
        ("initiator_blob", i.public_key_blob()),
        ("responder_blob", r.public_key_blob()),
        ("initiator_id", i.id()),
        ("responder_id", r.id()),
        ("offer", &offer()),
        ("choice", &TEST_CHOICE),
        ("initiator_random", &run.initiator_random),
        ("responder_random", &run.responder_random),
        ("message_1", &run.msg1[..]),
        ("message_2", &run.msg2[..]),
        ("handshake_hash", &run.handshake_hash()),
        ("transport_i2r_nonce0_ad_ad", &i2r),
        ("transport_r2i_nonce0_ad_ad", &r2i),
    ];
    let mut out = String::from(
        "# pqIK3 test vectors (src/pq3.rs). hex. Regenerate: cargo test pq3_write_vectors -- --ignored\n\
         # *_random: the bytes each side drew from its RNG, in the order documented in src/pq3.rs.\n\
         # transport_*: ChaCha20-Poly1305 of \"pq3 test vector\", nonce 0, AD \"ad\", under the Split()\n\
         # keys before the one REKEY per direction.\n",
    );
    for (name, value) in fields {
        out += &format!("{name} = {}\n", hex(value));
    }
    out
}

impl Run {
    fn handshake_hash(&self) -> [u8; HASHLEN] {
        assert_eq!(self.initiator.handshake_hash, self.responder.handshake_hash);
        self.initiator.handshake_hash
    }
}

const VECTOR_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pq3_vectors.txt");

#[test]
#[ignore]
fn pq3_write_vectors() {
    std::fs::write(VECTOR_FILE, vectors()).unwrap();
}

#[test]
fn pq3_vectors_reproduce() {
    let text = std::fs::read_to_string(VECTOR_FILE).unwrap();
    assert!(
        text == vectors(),
        "tests/pq3_vectors.txt differs from this build's output"
    );

    // Independently of the fixed RNG: replay the recorded inputs.
    let get = |name: &str| {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("{name} = ")))
            .unwrap();
        unhex(&line[name.len() + 3..])
    };
    let i = Arc::new(IdentityKeyPair::from_seed(
        get("initiator_seed")[..].try_into().unwrap(),
    ));
    let r = IdentityKeyPair::from_seed(get("responder_seed")[..].try_into().unwrap());
    assert_eq!(i.id()[..], get("initiator_id")[..]);
    assert_eq!(r.id()[..], get("responder_id")[..]);
    let remote =
        Arc::new(PeerPublicKeys::from_blob_with_id(&get("responder_blob"), r.id()).unwrap());
    let mut msg1 = Box::new([0; MSG1_LEN]);
    let irand = get("initiator_random");
    let mut tape = Tape(&irand);
    let init = Initiator::write_message_1(
        i,
        remote,
        get("offer")[..].try_into().unwrap(),
        &mut tape,
        &mut msg1,
    );
    assert!(tape.0.is_empty());
    assert_eq!(msg1[..], get("message_1")[..]);
    let resp = Responder::read_message_1(&r, &msg1[..]).unwrap();
    let mut msg2 = Box::new([0; MSG2_LEN]);
    let rrand = get("responder_random");
    let mut tape = Tape(&rrand);
    let est_r = resp.write_message_2(get("choice")[..].try_into().unwrap(), &mut tape, &mut msg2);
    assert!(tape.0.is_empty());
    assert_eq!(msg2[..], get("message_2")[..]);
    let (est_i, _) = init.read_message_2(&msg2[..]).map_err(|(_, e)| e).unwrap();
    assert_eq!(est_i.handshake_hash[..], get("handshake_hash")[..]);
    assert_eq!(
        transport_ct(&est_i, &est_r, VECTOR_TEXT),
        get("transport_i2r_nonce0_ad_ad")
    );
    assert_eq!(
        transport_ct(&est_r, &est_i, VECTOR_TEXT),
        get("transport_r2i_nonce0_ad_ad")
    );
}

/// `cargo test --release pq3_timing -- --ignored --nocapture`
#[test]
#[ignore]
fn pq3_timing() {
    use std::time::Instant;
    let (i, r) = (identity(1), identity(2));
    let remote = Arc::new(PeerPublicKeys::from_blob(r.public_key_blob()).unwrap());
    let mut rng = crate::random::rng();
    let mut msg1 = Box::new([0; MSG1_LEN]);
    let mut msg2 = Box::new([0; MSG2_LEN]);
    let rounds = 50;
    let (mut w1, mut r1, mut w2, mut r2) = (0.0, 0.0, 0.0, 0.0);
    for _ in 0..rounds {
        let t = Instant::now();
        let init =
            Initiator::write_message_1(i.clone(), remote.clone(), &offer(), &mut rng, &mut msg1);
        w1 += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let resp = Responder::read_message_1(&r, &msg1[..]).unwrap();
        r1 += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let _ = resp.write_message_2(&TEST_CHOICE, &mut rng, &mut msg2);
        w2 += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let _ = init.read_message_2(&msg2[..]).map_err(|(_, e)| e).unwrap();
        r2 += t.elapsed().as_secs_f64();
    }
    let us = |s: f64| s / rounds as f64 * 1e6;
    let t = Instant::now();
    for _ in 0..rounds {
        let _ = IdentityKeyPair::generate(&mut rng);
    }
    println!(
        "pq3 per handshake (us): write1 {:.0} read1 {:.0} write2 {:.0} read2 {:.0} total {:.0}; identity keygen {:.0}",
        us(w1),
        us(r1),
        us(w2),
        us(r2),
        us(w1 + r1 + w2 + r2),
        us(t.elapsed().as_secs_f64())
    );
}

/// Flag day (docs/PQ_HANDSHAKE.md §3.3): a pre-offer64 ClientHello (257-byte offer,
/// 12724-byte body) is not accepted, neither at its own length nor zero-padded to the
/// current 12980-byte body as the 30-fragment reassembly delivers it.
#[test]
fn pq3_rejects_pre_offer64_client_hello() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/pq3_pre_offer64_hello.txt"
    ))
    .unwrap();
    let get = |name: &str| {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("{name} = ")))
            .unwrap();
        unhex(&line[name.len() + 3..])
    };
    let r = IdentityKeyPair::from_seed(get("responder_seed")[..].try_into().unwrap());
    let old = get("message_1");
    assert_eq!(old.len(), 12724);
    assert_eq!(
        Responder::read_message_1(&r, &old).err(),
        Some(Error::Input)
    );
    let mut padded = old.clone();
    padded.resize(MSG1_LEN, 0);
    assert_eq!(
        Responder::read_message_1(&r, &padded).err(),
        Some(Error::Decrypt)
    );
}
