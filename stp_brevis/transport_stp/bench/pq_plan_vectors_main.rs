// The vector grid of pq_plan_vectors.sh; pq_plan_vectors.lbc prints the same lines.
const KS: [u32; 16] = [13, 20, 50, 117, 201, 230, 500, 999, 1000, 1834, 5000, 16000, 31999, 32000, 45000, 60000];
const PS: [f64; 6] = [0.01, 0.02, 0.0375, 0.07, 0.1, 0.15];
const TS: [f64; 4] = [0.002, 1e-4, 2e-6, 1e-9];
const XS: [f64; 9] = [1e-300, 2e-6, 0.002, 0.3, 0.7071, 1.5, 10., 1e10, 5e-324];
const EXTENTS: [(u64, u64); 5] = [(0, 1000), (0, 100000), (5000, 70000), (33554432, 33554432), (0, 1)];
fn main() {
    for &k in &KS { for &p in &PS { for &t in &TS {
        match pq_reserve(k, p, t, 60000) {
            Ok((r, dl, dh)) => println!("R {} {} {} 0 {} {} {}", k, p.to_bits(), t.to_bits(), r, dl.to_bits(), dh.to_bits()),
            Err(_) => println!("R {} {} {} 6 0 0 0", k, p.to_bits(), t.to_bits()),
        }
    }}}
    for &x in &XS { println!("L {} {}", x.to_bits(), ln_det(x).to_bits()); }
    let mut d: u64 = 0x9e3779b97f4a7c15;
    for &k in &KS { for &p in &PS { for &(off, len) in &EXTENTS {
        let e = pq_curve(k, p, off, len);
        let b = pq_blend(k, e, e * 1.7 + 3.);
        d = d.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let r = pq_resolve(k, b, d);
        println!("C {} {} {} {} {} {} {} {} {} {} {} {}", k, p.to_bits(), off, len, e.to_bits(), b.to_bits(), d, r.proactive, r.lower, r.upper, r.upper_probability.to_bits(), r.mix_threshold);
    }}}
}
