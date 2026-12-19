//! Wirehair V3 golden vectors from the C++ reference (catid/wirehair 431f9c4, WHV3K001), plus randomized round trips.
//!
//! The committed subset lives in tests/data/wirehair3. Set `WH3_VECTORS=<dir>` to run another directory of vectors
//! in the same format (files `k{K}_s{S}_seed{seed}_len{len}.txt`); cases whose S is not a multiple of 64 or whose
//! K exceeds 60000 are skipped, since this port rejects them by design.

use shielded_transport_pigeon::wirehair3::{DecodeStatus, Decoder, Descriptor, Encoder};
use std::path::{Path, PathBuf};

fn fnv1a64(b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn message(msgseed: u64, len: usize) -> Vec<u8> {
    let mut st = msgseed | 1;
    (0..len)
        .map(|_| {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        })
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

enum Payload {
    Bytes(Vec<u8>),
    Fnv(u64),
}

struct Vector {
    s: u32,
    seed: u32,
    len: u64,
    msgseed: u64,
    desc: Vec<u8>,
    k: u32,
    final_bytes: u32,
    pkts: Vec<(u32, usize, Payload)>,
    decodes: Vec<(String, usize, Vec<u32>)>,
}

fn parse(path: &Path) -> Vector {
    let text = std::fs::read_to_string(path).unwrap();
    let mut v = Vector {
        s: 0,
        seed: 0,
        len: 0,
        msgseed: 0,
        desc: Vec::new(),
        k: 0,
        final_bytes: 0,
        pkts: Vec::new(),
        decodes: Vec::new(),
    };
    for line in text.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("K") => v.k = it.next().unwrap().parse().unwrap(),
            Some("S") => v.s = it.next().unwrap().parse().unwrap(),
            Some("seed") => v.seed = it.next().unwrap().parse().unwrap(),
            Some("len") => v.len = it.next().unwrap().parse().unwrap(),
            Some("msg_xorshift") => v.msgseed = it.next().unwrap().parse().unwrap(),
            Some("desc") => v.desc = unhex(it.next().unwrap()),
            Some("req") => {
                for kv in it {
                    if let Some(x) = kv.strip_prefix("final_block_bytes=") {
                        v.final_bytes = x.parse().unwrap();
                    }
                }
            }
            Some("pkt") => {
                let id = it.next().unwrap().parse().unwrap();
                let n = it.next().unwrap().parse().unwrap();
                let p = it.next().unwrap();
                let pl = match p.strip_prefix("fnv:") {
                    Some(h) => Payload::Fnv(u64::from_str_radix(h, 16).unwrap()),
                    None => Payload::Bytes(unhex(p)),
                };
                v.pkts.push((id, n, pl));
            }
            Some("decode") => {
                let name = it.next().unwrap().to_string();
                let used = it.next().unwrap().strip_prefix("used=").unwrap().parse().unwrap();
                let ids = it.next().unwrap().strip_prefix("ids=").unwrap();
                let ids = if ids.is_empty() { Vec::new() } else { ids.split(',').map(|x| x.parse().unwrap()).collect() };
                v.decodes.push((name, used, ids));
            }
            _ => {}
        }
    }
    v
}

/// Checks one vector file; returns Err(description) on the first mismatch.
fn check_vector(path: &Path) -> Result<bool, String> {
    let v = parse(path);
    if v.s % 64 != 0 || v.k > 60000 {
        return Ok(false);
    }
    let desc = Descriptor::new(v.len, v.s, v.seed).map_err(|e| format!("descriptor: {e}"))?;
    if desc.serialize().as_slice() != v.desc.as_slice() {
        return Err("descriptor bytes differ".into());
    }
    if Descriptor::validate(&v.desc).map_err(|e| format!("validate: {e}"))? != desc {
        return Err("descriptor parse differs".into());
    }
    if desc.block_count() != v.k || desc.final_block_bytes() != v.final_bytes {
        return Err("K/final mismatch".into());
    }
    let msg = message(v.msgseed, v.len as usize);
    let enc = Encoder::new(desc, &msg).map_err(|e| format!("encoder: {e}"))?;
    let mut buf = vec![0u8; v.s as usize];
    let mut pkts = std::collections::HashMap::new();
    for (id, n, pl) in &v.pkts {
        let len = enc.emit_packet_into(*id, &mut buf).map_err(|e| format!("emit {id}: {e}"))?;
        if len != *n {
            return Err(format!("pkt {id} length {len} != {n}"));
        }
        let ok = match pl {
            Payload::Bytes(b) => b.as_slice() == &buf[..len],
            Payload::Fnv(h) => *h == fnv1a64(&buf[..len]),
        };
        if !ok {
            return Err(format!("pkt {id} bytes differ"));
        }
        pkts.insert(*id, buf[..len].to_vec());
    }
    for (name, used, ids) in &v.decodes {
        let mut dec = Decoder::new(desc, 0).map_err(|e| format!("decoder: {e}"))?;
        let mut got = None;
        for (i, id) in ids.iter().enumerate() {
            let data = match pkts.get(id) {
                Some(d) => d.clone(),
                None => {
                    let n = enc.emit_packet_into(*id, &mut buf).unwrap();
                    buf[..n].to_vec()
                }
            };
            match dec.push_packet(*id, &data).map_err(|e| format!("{name}: push {id}: {e}"))? {
                DecodeStatus::Decoded => {
                    got = Some(i + 1);
                    break;
                }
                DecodeStatus::NeedMore => {}
            }
        }
        if got != Some(*used) {
            return Err(format!("{name}: decoded after {got:?}, reference {used}"));
        }
        let mut out = vec![0u8; v.len as usize];
        dec.recover_into(&mut out).map_err(|e| format!("{name}: recover: {e}"))?;
        if out != msg {
            return Err(format!("{name}: recovered message differs"));
        }
    }
    Ok(true)
}

fn vector_dir() -> PathBuf {
    match std::env::var_os("WH3_VECTORS") {
        Some(d) => PathBuf::from(d),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/wirehair3/golden"),
    }
}

#[test]
fn golden_vectors() {
    let dir = vector_dir();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    files.sort();
    let filter = std::env::var("WH3_FILTER").unwrap_or_default();
    let (mut pass, mut skip, mut fails) = (0, 0, Vec::new());
    for f in &files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        if !name.contains(&filter) {
            continue;
        }
        match check_vector(f) {
            Ok(true) => pass += 1,
            Ok(false) => skip += 1,
            Err(e) => {
                eprintln!("FAIL {name}: {e}");
                fails.push(name);
            }
        }
    }
    eprintln!("wirehair3 vectors: {pass} pass, {} fail, {skip} skipped (S % 64 != 0)", fails.len());
    assert!(pass > 0, "no vectors ran");
    assert!(fails.is_empty(), "failing vectors: {fails:?}");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_round_trips() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for case in 0..60 {
        let k = match case % 4 {
            0 => 2 + rng.below(15),
            1 => 17 + rng.below(240),
            2 => 257 + rng.below(1800),
            _ => 2 + rng.below(64),
        } as u64;
        let s = 64 * (1 + rng.below(6)) as u32;
        let len = (k - 1) * s as u64 + 1 + rng.below(s as u64);
        let seed = rng.next() as u32;
        let desc = Descriptor::new(len, s, seed).unwrap();
        assert_eq!(desc.block_count() as u64, k);
        let msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let enc = Encoder::new(desc, &msg).unwrap();
        let loss = rng.below(60);
        let mut dec = Decoder::new(desc, 64).unwrap();
        let mut buf = vec![0u8; s as usize];
        let mut id = 0u32;
        let mut pushed = 0;
        loop {
            let lose = id < k as u32 && rng.below(100) < loss;
            if !lose {
                let n = enc.emit_packet_into(id, &mut buf).unwrap();
                pushed += 1;
                if dec.push_packet(id, &buf[..n]).unwrap() == DecodeStatus::Decoded {
                    break;
                }
            }
            id += 1;
            assert!(pushed < k as usize + 40, "case {case}: K={k} no decode after {pushed}");
        }
        let mut out = vec![0u8; len as usize];
        dec.recover_into(&mut out).unwrap();
        assert!(out == msg, "case {case}: K={k} S={s} mismatch");
    }
}

// Upstream catid/wirehair 431f9c4 test/vectors/wirehair_v3_reference_vectors.json: golden_boundaries_s64 (K <= 60000)
// and the byte_exact_packet_vectors whose S is a multiple of 64 (this port rejects the others by design).
const UPSTREAM_BOUNDARIES: &[(u32, u32, u64)] = &[(2, 0x20261214, 0xef0c904df61eb60b), (16, 0x20261206, 0x1793c8e47f48b224), (48, 0x20261226, 0xaea3af7768c0bd07), (49, 0x20261227, 0xec488ba365ac2170), (63, 0x20261229, 0xc488855e5ce98fe1), (64, 0x20261256, 0xf1a3933dd69c62b7), (128, 0x20261296, 0x7c7affec9ceabee7), (129, 0x20261297, 0x1ff18b36589de2ee), (256, 0x20261316, 0x8641366496b2d007), (512, 0x20261016, 0x0bffd354a4a6d79f), (513, 0x20261017, 0x9e34af3d40b58fce), (1024, 0x20261616, 0x8f325eadf7124536), (1025, 0x20261617, 0xdc10678288561f40), (2048, 0x20261a16, 0x5483125f4c705477), (4096, 0x20260216, 0x7a9c3796791298c2), (4097, 0x20260217, 0xf232470651d981ab), (16384, 0x20265216, 0x9eb753bafb7e0967), (16385, 0x20265217, 0x77a1b9238cb9e36a), (58368, 0x2026f616, 0x852715defbfbcb14), (58369, 0x2026f617, 0x14b845f7c1839200), (60000, 0x2026f876, 0x8ad75523c508c00e)];

#[allow(clippy::type_complexity)]
const UPSTREAM_BYTE_EXACT: &[(u32, u32, u64, &str, &[(u32, &str)])] = &[
    (63, 64, 4032, "57485633010000003130304b33564857c00f0000000000004000000000000000", &[(63, "0b28779fd8e4d6f283f35e30ac697cf8145dc3b9790f4c0600f450891909a3a23dc580ba8bedcae2c0c5da3259f5d8ebbc74e040c2821f90540c7aaf244f9a09"), (64, "eab9d5c25ce21dd7318da6b1077731a95d9f5c6a47b1e6792ab45d844c08ba9fe3e93efb09526da6fe34f376224c2a8d80e563605c8e32f74a0f4610055dd6d1"), (162, "3fc85e0e1d672b9e7813423bef6aace112d74ca849d3932c1832f5405fbbe99258b8483969c739b72262ea71e575954e07d5ff234ae1cd02d90c81e09f1c6e82")]),
    (64, 64, 4093, "57485633010000003130304b33564857fd0f0000000000004000000000000000", &[(64, "29c483394d9f59915b199393113e9d3cdfbeb834809bd164c96d2de1337902a9386f395ab3b80c8d25b0dcb49722a75275a1a80ed55f210701f18f2312724ccb"), (65, "06388065f84bad4ea7d45c02993c2e834e9db11cd6b9da2cb1460edbc642ec0774bccdb9b6cbbda3525d812ccc59f78f6e9f953053cdb23d714f6ab23e8715c3"), (163, "ef53fec65aec5399946d5570ea33091606cd1010f9f44f3ebe1bf3be51037103e9f869c0e79acf2807d1cbdda074b59ce7b76e117bb0df7069a03a926592464c")]),
];

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let mut z = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

fn upstream_fill_pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x9E3779B97F4A7C15;
    let mut m = vec![0u8; len];
    let mut i = 0;
    while i + 8 <= len {
        m[i..i + 8].copy_from_slice(&splitmix(&mut s).to_le_bytes());
        i += 8;
    }
    while i < len {
        m[i] = ((i as u64 * 73 + seed) & 0xFF) as u8;
        i += 1;
    }
    m
}

fn upstream_digest64(d: &[u8]) -> u64 {
    let mut h = 0x243F6A8885A308D3u64 ^ d.len() as u64;
    for &b in d {
        h ^= b as u64;
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    }
    h ^ (h >> 31)
}

#[test]
fn upstream_golden_boundaries() {
    for &(k, seed, want) in UPSTREAM_BOUNDARIES {
        let msg = upstream_fill_pattern(k as usize * 64, 0xF00D0000 ^ k as u64);
        let desc = Descriptor::new(msg.len() as u64, 64, seed).unwrap();
        let enc = Encoder::new(desc, &msg).unwrap();
        let mut reps = vec![0u8; 256];
        for (r, id) in [k, k + 1, k + 17, u32::MAX].into_iter().enumerate() {
            enc.emit_repair_into(id, &mut reps[r * 64..(r + 1) * 64]).unwrap();
        }
        assert_eq!(upstream_digest64(&reps), want, "K={k}");
    }
}

#[test]
fn upstream_byte_exact_packets() {
    let hex = |s: &str| (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>();
    for &(k, s, mb, dhex, reps) in UPSTREAM_BYTE_EXACT {
        let msg: Vec<u8> = (0..mb as usize).map(|j| ((j as u64 * 131 + k as u64 * 17 + s as u64) & 0xFF) as u8).collect();
        let desc = Descriptor::new(mb, s, 0).unwrap();
        assert_eq!(desc.serialize().to_vec(), hex(dhex), "K={k} descriptor");
        let enc = Encoder::new(desc, &msg).unwrap();
        let mut buf = vec![0u8; s as usize];
        for &(id, h) in reps {
            let n = enc.emit_repair_into(id, &mut buf).unwrap();
            assert_eq!(buf[..n].to_vec(), hex(h), "K={k} repair {id}");
        }
    }
}
