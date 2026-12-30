//! Wirehair V3 golden vectors from the C++ reference (catid/wirehair e771fd92, WHV3K002), plus randomized round trips.
//!
//! The committed subset lives in tests/data/wirehair3. Set `WH3_VECTORS=<dir>` to run another directory of vectors
//! in the same format (files `k{K}_s{S}_seed{seed}_len{len}.txt`); cases whose S is not a multiple of 64 or whose
//! K exceeds 60000 are skipped, since this port rejects them by design.

use shielded_transport_pigeon::wirehair3::{DecodeStatus, Decoder, Descriptor, Encoder, Error};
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

// Upstream catid/wirehair e771fd92 test/vectors/wirehair_v3_reference_vectors.json: golden_boundaries_s64 (K <= 60000)
// and the byte_exact_packet_vectors whose S is a multiple of 64 (this port rejects the others by design).
const UPSTREAM_BOUNDARIES: &[(u32, u32, u64)] = &[(2, 0x20261214, 0xb60fb29fa9976c31), (16, 0x20261206, 0x8a2c75da3985f271), (48, 0x20261226, 0x35dcbede87dbb424), (49, 0x20261227, 0xf530692b371ad456), (63, 0x20261229, 0x20a7bbe63aa34a52), (64, 0x20261256, 0xf47992b1a0d7865e), (128, 0x20261296, 0xae50bbedd1d84f66), (129, 0x20261297, 0xa2f8c8fceea8345a), (256, 0x20261316, 0x5ecc85e989720dd3), (512, 0x20261016, 0xa7811bbe43752978), (513, 0x20261017, 0x794bb15dd226a22a), (1024, 0x20261616, 0x58b0762b57189da7), (1025, 0x20261617, 0x5364c21425ceb0c5), (2048, 0x20261a16, 0x3954ec0948487fe2), (4096, 0x20260216, 0x9e51d01e44beb50b), (4097, 0x20260217, 0x7e9a6a3d00f0eb0b), (16384, 0x20265216, 0xd600d3e0ca0fac91), (16385, 0x20265217, 0x746db449f94a31ce), (58368, 0x2026f616, 0xbefab6791cfd95bd), (58369, 0x2026f617, 0x07b6ab54a9346edb), (60000, 0x2026f876, 0xdc80b2123c5e0fc7)];

#[allow(clippy::type_complexity)]
const UPSTREAM_BYTE_EXACT: &[(u32, u32, u64, &str, &[(u32, &str)])] = &[
    (63, 64, 4032, "57485633010000003230304b33564857c00f0000000000004000000000000000", &[(63, "8764431ee6a61c36f35968ffb1b29e5a71b6161ec314651b737b5e09bce2da1dfa8391c70a548af9ab214ab3e3b74a35901b5025f8750405bbd0f20f30ee6ff7"), (64, "2481451f18795963c402568a98d0aa0f7f33f728adce70fafc070e94eb065bc938c55f5d05f0c73fb8fca5c2f1fd57edac32d847bb27035376224267082d1602"), (162, "bccc212569313c069026547cee42fa3da4f7eae1ef4c58e3e07ce3c2704c7daa61911f46c9668913da7754e22d7e3edee70a7d6d54dbf113a823637467fa44fb")]),
    (64, 64, 4093, "57485633010000003230304b33564857fd0f0000000000004000000000000000", &[(64, "741548b2c5810cae664249d7879713e7188df33e2d1709a1e1f1a99a22064cb751769bcd64048c248d9b5a1afb291092d42cda6b62a391943b20ad9953d968e6"), (65, "b268bace28fa9652ed33635de29ca1b0302913eb2ba57103597a308998227d005b715682739a63724e4839fc14cf09d89d1c0cc55ac712bc1938d0aa5ffcd3d4"), (163, "21dca9e5820c47ddce9155497f12be5bb9e6be975a653fbca5ca33474e766697f50530b3b3f05b08ecc5147c8a04c3863d94645549d4c91df3c83ac8f7406c8e")]),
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

enum Ids {
    Run(u32, u32),
    List(&'static [u32]),
}

// Upstream mined_decode_recovery_witnesses (K, seed, packet ids): NeedMore until the last id, Decoded on it. Upstream
// records them at S=31; the rank behaviour does not depend on S, so this runs them at S=64 (checked against the
// upstream C++ at S=64 too).
const UPSTREAM_DECODE_WITNESSES: &[(u32, u32, Ids)] = &[
    (3, 33, Ids::Run(60721, 4)),
    (4, 28, Ids::Run(126926, 5)),
    (16, 7, Ids::Run(718631, 17)),
    (64, 89, Ids::Run(506952, 65)),
    (256, 19, Ids::Run(2716636, 257)),
    (63, 1, Ids::List(&[64, 66, 67, 68, 69, 73, 75, 81, 82, 84, 85, 87, 89, 90, 93, 95, 96, 97, 101, 109, 111, 116, 119, 120, 122, 124, 125, 127, 133, 140, 141, 142, 144, 147, 148, 149, 152, 153, 155, 158, 159, 161, 164, 166, 169, 170, 171, 172, 173, 176, 178, 180, 181, 182, 184, 185, 187, 188, 190, 191, 195, 196, 199, 201])),
    (4, 0, Ids::List(&[16141, 26352, 14771, 4, 27882, 5])),
    (16, 0, Ids::List(&[2630, 5230, 8539, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 20507, 29])),
    (64, 0, Ids::List(&[22441, 86503, 46763, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 97411, 125])),
];

// Upstream mined_encoder_bad_seed_witnesses (K, bad seed, retry seed).
const UPSTREAM_BAD_SEEDS: &[(u32, u32, u32)] = &[(16, 1241082, 1241083), (64, 966109, 966110)];

#[test]
fn upstream_decode_witnesses() {
    for (k, seed, ids) in UPSTREAM_DECODE_WITNESSES {
        let ids: Vec<u32> = match ids {
            Ids::Run(a, n) => (*a..a + n).collect(),
            Ids::List(l) => l.to_vec(),
        };
        let msg = message(*k as u64 * 1000003 + 64 * 7 + *seed as u64, *k as usize * 64);
        let desc = Descriptor::new(msg.len() as u64, 64, *seed).unwrap();
        let enc = Encoder::new(desc, &msg).unwrap();
        let mut dec = Decoder::new(desc, 64).unwrap();
        let mut buf = vec![0u8; 64];
        for (i, &id) in ids.iter().enumerate() {
            let n = enc.emit_packet_into(id, &mut buf).unwrap();
            let st = dec.push_packet(id, &buf[..n]).unwrap();
            let want = if i + 1 == ids.len() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore };
            assert_eq!(st, want, "K={k} seed={seed} push {i}");
        }
        let mut out = vec![0u8; msg.len()];
        dec.recover_into(&mut out).unwrap();
        assert!(out == msg, "K={k} seed={seed}");
    }
}

#[test]
fn upstream_bad_seed_witnesses() {
    for &(k, bad, retry) in UPSTREAM_BAD_SEEDS {
        let msg = vec![0x5Au8; k as usize * 64];
        let d = Descriptor::new(msg.len() as u64, 64, bad).unwrap();
        assert!(matches!(Encoder::new(d, &msg), Err(Error::BadSeed)), "K={k} seed {bad}");
        let d = Descriptor::new(msg.len() as u64, 64, retry).unwrap();
        assert!(Encoder::new(d, &msg).is_ok(), "K={k} seed {retry}");
    }
}
