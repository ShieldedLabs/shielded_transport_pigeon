//! Wirehair V3 golden vectors from the C++ reference (catid/wirehair fab0d13), plus randomized round trips.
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
