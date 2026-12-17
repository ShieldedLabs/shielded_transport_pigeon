//! Correctness evidence for `crypto::aead` (ring): RFC 8439 vectors, Project
//! Wycheproof's ChaCha20-Poly1305 vectors, and a randomized differential test
//! against `chacha20poly1305` 0.10.1, the implementation it replaced. Plus an
//! ignored micro-benchmark (`aead_bench`).

use super::aead::{self, KEYLEN, TAGLEN};
use super::rng::ChaCha20Rng;
use crate::random::RngCore;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Checks one vector both ways: seal gives ct and tag, open gives pt.
fn check_valid(key: &[u8], nonce: &[u8], ad: &[u8], pt: &[u8], ct: &[u8], tag: &[u8], what: &str) {
    let key: &[u8; KEYLEN] = key.try_into().unwrap();
    let nonce: [u8; 12] = nonce.try_into().unwrap();
    let tag: &[u8; TAGLEN] = tag.try_into().unwrap();
    let mut buf = pt.to_vec();
    let got = aead::seal_with_nonce(key, nonce, ad, &mut buf);
    assert_eq!(buf, ct, "{what}: ciphertext");
    assert_eq!(&got, tag, "{what}: tag");
    let mut buf = ct.to_vec();
    aead::open_with_nonce(key, nonce, ad, &mut buf, tag).unwrap_or_else(|_| panic!("{what}: open"));
    assert_eq!(buf, pt, "{what}: plaintext");
}

#[test]
fn rfc8439_2_8_2() {
    // §2.8.2 "Example and Test Vector for AEAD_CHACHA20_POLY1305".
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    check_valid(
        &unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        &unhex("070000004041424344454647"),
        &unhex("50515253c0c1c2c3c4c5c6c7"),
        pt,
        &unhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        ),
        &unhex("1ae10b594f09e26a7e902ecbd0600691"),
        "RFC 8439 2.8.2",
    );
}

#[test]
fn rfc8439_a_5() {
    // Appendix A.5 "ChaCha20-Poly1305 AEAD Decryption", extracted verbatim.
    let text = include_str!("../tests/data/rfc8439_a5.txt");
    let field = |name: &str| {
        let line = text.lines().find(|l| l.starts_with(&format!("{name} "))).unwrap();
        unhex(&line[name.len() + 1..])
    };
    let (key, nonce, ad, tag, ct, pt) =
        (field("key"), field("nonce"), field("aad"), field("tag"), field("ct"), field("pt"));
    assert_eq!((ct.len(), pt.len()), (265, 265));
    assert!(pt.starts_with(b"Internet-Drafts are draft documents"));
    check_valid(&key, &nonce, &ad, &pt, &ct, &tag, "RFC 8439 A.5");
    // The same message with one tag bit flipped must not open, and must not
    // leave plaintext behind.
    let mut bad = tag.clone();
    bad[15] ^= 0x80;
    let mut buf = ct.clone();
    let k: &[u8; 32] = key.as_slice().try_into().unwrap();
    let r = aead::open_with_nonce(k, nonce.try_into().unwrap(), &ad, &mut buf, bad.as_slice().try_into().unwrap());
    assert!(r.is_err());
    assert!(buf.iter().all(|&b| b == 0), "plaintext released on tag failure");
}

/// Pulls `"name": "value"` out of one Wycheproof test object.
fn json_str<'a>(obj: &'a str, name: &str) -> &'a str {
    let key = format!("\"{name}\": \"");
    let at = obj.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    &obj[at..at + obj[at..].find('"').unwrap()]
}

#[test]
fn wycheproof() {
    let text = include_str!("../tests/data/wycheproof/chacha20_poly1305_test.json");
    let (mut valid, mut invalid, mut other_nonce) = (0, 0, 0);
    for obj in text.split("\"tcId\": ").skip(1) {
        let obj = &obj[..obj.find('}').unwrap()];
        let id: u32 = obj[..obj.find(',').unwrap()].parse().unwrap();
        let what = format!("Wycheproof tcId {id}");
        let (key, iv, ad) = (unhex(json_str(obj, "key")), unhex(json_str(obj, "iv")), unhex(json_str(obj, "aad")));
        let (msg, ct, tag) = (unhex(json_str(obj, "msg")), unhex(json_str(obj, "ct")), unhex(json_str(obj, "tag")));
        let result = json_str(obj, "result");
        if iv.len() != 12 {
            // STP only ever builds 96-bit nonces; the API cannot express the
            // other sizes, so those groups (all "invalid") do not apply.
            assert_eq!(result, "invalid", "{what}");
            other_nonce += 1;
            continue;
        }
        let key: [u8; 32] = key.try_into().unwrap();
        let tag: [u8; 16] = tag.try_into().unwrap();
        match result {
            "valid" => {
                check_valid(&key, &iv, &ad, &msg, &ct, &tag, &what);
                valid += 1;
            }
            "invalid" => {
                let mut buf = ct.clone();
                let r = aead::open_with_nonce(&key, iv.clone().try_into().unwrap(), &ad, &mut buf, &tag);
                assert!(r.is_err(), "{what}: forged message opened");
                assert!(buf.iter().all(|&b| b == 0), "{what}: plaintext released");
                // The reference agrees.
                let mut buf = ct.clone();
                assert!(
                    ChaCha20Poly1305::new(&key.into())
                        .decrypt_in_place_detached(iv.as_slice().into(), &ad, &mut buf, &tag.into())
                        .is_err()
                );
                invalid += 1;
            }
            other => panic!("{what}: result {other}"),
        }
    }
    assert_eq!(valid + invalid + other_nonce, 325);
    assert_eq!(valid, 256, "every valid vector is a 96-bit-nonce vector");
    eprintln!("wycheproof: {valid} valid, {invalid} invalid 96-bit, {other_nonce} other nonce sizes skipped");
}

fn below(rng: &mut ChaCha20Rng, n: u64) -> usize {
    (rng.next_u64() % n) as usize
}

/// Every length 0..=16384 with random keys, nonces, AD lengths and buffer
/// offsets (unaligned): ring's output must equal chacha20poly1305 0.10.1's,
/// open must invert it, and any single-bit change to ciphertext, tag, AD or
/// nonce must fail with the buffer zeroed.
#[test]
fn differential_against_chacha20poly1305_0_10_1() {
    let seed = [0x5a; 32];
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut backing = vec![0u8; 16384 + 64];
    let mut reference = vec![0u8; 16384];
    let mut ad_backing = vec![0u8; 2048 + 16];
    for len in 0..=16384usize {
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let counter = rng.next_u64();
        let ad_len = match len % 8 {
            0 => below(&mut rng, 2049),
            1 => 6, // the connected-packet header
            _ => below(&mut rng, 65),
        };
        let ad_off = below(&mut rng, 16);
        let ad = &mut ad_backing[ad_off..ad_off + ad_len];
        rng.fill_bytes(ad);
        let ad = &*ad;
        let off = below(&mut rng, 16);
        let buf = &mut backing[off..off + len];
        rng.fill_bytes(buf);
        let pt = buf.to_vec();

        // Reference, with the Noise nonce layout.
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let r = &mut reference[..len];
        r.copy_from_slice(&pt);
        let ref_tag = ChaCha20Poly1305::new(&key.into())
            .encrypt_in_place_detached(&nonce.into(), ad, r)
            .unwrap();

        let tag = aead::seal(&key, counter, ad, buf);
        assert_eq!(buf, r, "ciphertext, len {len} ad {ad_len} off {off}");
        assert_eq!(&tag[..], &ref_tag[..], "tag, len {len} ad {ad_len}");

        aead::open(&key, counter, ad, buf, &tag).unwrap();
        assert_eq!(buf, &pt[..], "round trip, len {len}");

        // Forgeries: one random bit of ciphertext, tag, AD or nonce.
        let ct = r.to_vec();
        for kind in 0..4 {
            let (mut c, mut t, mut a, mut n) = (ct.clone(), tag, ad.to_vec(), counter);
            match kind {
                0 if len > 0 => c[below(&mut rng, len as u64)] ^= 1 << below(&mut rng, 8),
                1 => t[below(&mut rng, 16)] ^= 1 << below(&mut rng, 8),
                2 if ad_len > 0 => a[below(&mut rng, ad_len as u64)] ^= 1 << below(&mut rng, 8),
                3 => n ^= 1 << below(&mut rng, 64),
                _ => continue,
            }
            let b = &mut backing[off..off + len];
            b.copy_from_slice(&c);
            assert!(aead::open(&key, n, &a, b, &t).is_err(), "forgery {kind} opened, len {len}");
            assert!(b.iter().all(|&x| x == 0), "forgery {kind}: plaintext released, len {len}");
        }
    }
}

/// `cargo test --release --lib aead_bench -- --ignored --nocapture`
#[test]
#[ignore]
fn aead_bench() {
    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
    use poly1305::universal_hash::{KeyInit as _, UniversalHash};
    use std::hint::black_box;
    use std::time::Instant;

    fn time(len: usize, mut f: impl FnMut(u64)) -> f64 {
        let iters = ((64 << 20) / (len + 64)).max(2000);
        let mut n = 0u64;
        for _ in 0..iters / 10 {
            f(n);
            n += 1;
        }
        let mut v: Vec<f64> = (0..7)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..iters {
                    f(n);
                    n += 1;
                }
                t.elapsed().as_nanos() as f64 / iters as f64
            })
            .collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[3] / len as f64
    }

    let key = [7u8; 32];
    let ad = [1u8, 2, 3, 4, 5, 6];
    let old = ChaCha20Poly1305::new(&key.into());
    let nonce = |n: u64| {
        let mut b = [0u8; 12];
        b[4..].copy_from_slice(&n.to_le_bytes());
        b
    };
    println!("ns/B, median of 7; AD 6 B; open includes restoring the ciphertext (a memcpy)");
    println!(
        "{:>6} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>7} {:>7}",
        "len", "old seal", "old open", "old chacha", "old poly", "new seal", "new open", "seal x", "open x"
    );
    for len in [64usize, 576, 1232, 1452, 9216] {
        let mut buf = vec![0u8; len];
        let old_seal = time(len, |n| {
            black_box(old.encrypt_in_place_detached(&nonce(n).into(), &ad, &mut buf).unwrap());
        });
        let mut ct = vec![0u8; len];
        let old_tag = old.encrypt_in_place_detached(&nonce(0).into(), &ad, &mut ct).unwrap();
        let old_open = time(len, |_| {
            buf.copy_from_slice(&ct);
            old.decrypt_in_place_detached(&nonce(0).into(), &ad, &mut buf, &old_tag).unwrap();
        });
        let old_chacha = time(len, |n| {
            let mut c = chacha20::ChaCha20::new(&key.into(), &nonce(n).into());
            c.seek(64u64);
            c.apply_keystream(&mut buf);
        });
        let old_poly = time(len, |_| {
            let mut p = poly1305::Poly1305::new(&key.into());
            p.update_padded(&ad);
            p.update_padded(black_box(&buf));
            p.update_padded(&[0u8; 16]);
            black_box(p.finalize());
        });
        let new_seal = time(len, |n| {
            black_box(aead::seal(&key, n, &ad, &mut buf));
        });
        let tag = aead::seal(&key, 0, &ad, &mut ct);
        let new_open = time(len, |_| {
            buf.copy_from_slice(&ct);
            aead::open(&key, 0, &ad, &mut buf, &tag).unwrap();
        });
        println!(
            "{len:>6} {old_seal:>10.3} {old_open:>10.3} {old_chacha:>10.3} {old_poly:>10.3} {new_seal:>10.3} {new_open:>10.3} {:>7.2} {:>7.2}",
            old_seal / new_seal,
            old_open / new_open
        );
    }
}
