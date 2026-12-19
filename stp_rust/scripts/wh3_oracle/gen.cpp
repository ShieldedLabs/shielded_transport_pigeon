// Oracle for STP's Rust port of Wirehair V3: emits vectors from the upstream C library.
#include <wirehair/wirehair_v3.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>
#include <string>

static void* aal(size_t n) { n = (n + 63) & ~size_t(63); if (!n) n = 64; void* p = std::aligned_alloc(64, n); std::memset(p, 0, n); return p; }
static uint64_t fnv(const uint8_t* b, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 0x100000001b3ull; } return h; }
static std::vector<uint8_t> xmsg(uint64_t seed, size_t len) { uint64_t st = seed | 1; std::vector<uint8_t> m(len); for (auto& x : m) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; x = (uint8_t)st; } return m; }
// pq_vectors.txt hash: FNV-1a with offset 1469598103934665603 (a digit short of the standard basis; kept for the format)
static uint64_t fnvpq(const uint8_t* b, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; ++i) { h ^= b[i]; h *= 0x100000001b3ull; } return h; }
static uint64_t dig(const uint8_t* d, size_t len) { uint64_t h = 0x243F6A8885A308D3ULL ^ (uint64_t)len; for (size_t i = 0; i < len; ++i) { h ^= d[i]; h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9ULL; } return h ^ (h >> 31); }
static uint64_t sm(uint64_t& s) { uint64_t z = (s += 0x9E3779B97F4A7C15ULL); z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL; z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL; return z ^ (z >> 31); }
static void fill_pattern(uint8_t* buf, size_t len, uint64_t seed) { uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL; size_t i = 0; for (; i + 8 <= len; i += 8) { uint64_t z = sm(s); std::memcpy(buf + i, &z, 8); } for (; i < len; ++i) buf[i] = (uint8_t)((i * 73u + seed) & 0xFFu); }
#define CK(x) do { WirehairV3Result r_ = (x); if (r_ != WirehairV3_Success) { std::fprintf(stderr, "%s -> %d\n", #x, (int)r_); std::exit(2); } } while (0)

struct Enc { WirehairV3Descriptor d{}; WirehairV3Encoder* e = nullptr; std::vector<uint8_t> msg; uint32_t S; };
static int make_enc(Enc& E, uint64_t len, uint32_t S, uint32_t seed, const std::vector<uint8_t>& msg) {
    E.S = S; E.msg = msg;
    CK(wirehair_v3_descriptor_init(&E.d, 0, len, S, seed));
    WirehairV3Requirements rq{}; CK(wirehair_v3_encoder_requirements(&E.d, nullptr, &rq));
    void* a = aal(rq.arena_bytes);
    return (int)wirehair_v3_encoder_init(&E.d, E.msg.data(), nullptr, a, rq.arena_bytes, &E.e);
}
static uint32_t emit(Enc& E, uint32_t id, uint8_t* out) { uint32_t n = 0; CK(wirehair_v3_encoder_emit_packet(E.e, id, out, E.S, &n)); return n; }
static WirehairV3Decoder* make_dec(Enc& E, uint32_t extra) {
    WirehairV3DecoderOptions o{}; o.struct_bytes = sizeof(o); o.options_version = WIREHAIR_V3_API_VERSION; o.max_extra_repairs = extra;
    WirehairV3Requirements rq{}; CK(wirehair_v3_decoder_requirements(&E.d, &o, &rq));
    void* a = aal(rq.arena_bytes); WirehairV3Decoder* dd = nullptr; CK(wirehair_v3_decoder_init(&E.d, &o, a, rq.arena_bytes, &dd)); return dd;
}

int main(int argc, char** argv) {
    if (argc < 2) return 1;
    std::string mode = argv[1];
    if (mode == "golden") { // golden K S seed len  (K informational)
        uint32_t S = atoi(argv[3]), seed = strtoul(argv[4], 0, 0); uint64_t len = strtoull(argv[5], 0, 0); uint32_t K = atoi(argv[2]);
        uint64_t ms = (uint64_t)K * 1000003 + (uint64_t)S * 7 + seed;
        Enc E; if (make_enc(E, len, S, seed, xmsg(ms, len))) { std::fprintf(stderr, "enc init fail\n"); return 3; }
        uint8_t db[32]; CK(wirehair_v3_descriptor_serialize(&E.d, db, 32));
        std::printf("# wirehair v3 golden vector; upstream catid/wirehair 431f9c4 (WHV3K001); generated with isa=x86 AVX2\nK %u\nS %u\nseed %u\nlen %llu\nmsg_xorshift %llu\ndesc ", K, S, seed, (unsigned long long)len, (unsigned long long)ms);
        for (int i = 0; i < 32; ++i) std::printf("%02x", db[i]);
        uint32_t fin = (uint32_t)(len - (uint64_t)(K - 1) * S);
        std::printf("\nreq message_bytes=%llu block_bytes=%u final_block_bytes=%u block_count=%u\n", (unsigned long long)len, S, fin, K);
        std::vector<uint8_t> b(S);
        std::vector<uint32_t> pids;
        if (K <= 1000) { for (uint32_t id = 0; id < 2 * K + 12; ++id) pids.push_back(id); }
        else { for (uint32_t id = 0; id < 16; ++id) pids.push_back(id); pids.push_back(K - 1); for (uint32_t id = K; id < K + 64; ++id) pids.push_back(id); for (uint32_t id = K + 64; id < 3 * K; id += 997) pids.push_back(id); }
        for (uint32_t id : pids) {
            uint32_t n = emit(E, id, b.data());
            std::printf("pkt %u %u ", id, n);
            if ((uint64_t)S <= 192 && K <= 64) { for (uint32_t i = 0; i < n; ++i) std::printf("%02x", b[i]); }
            else std::printf("fnv:%016llx", (unsigned long long)fnv(b.data(), n));
            std::printf("\n");
        }
        for (uint32_t id : {0xFFFFFFFFu, 1000000u + K}) { uint32_t n = emit(E, id, b.data()); std::printf("pkt %u %u fnv:%016llx\n", id, n, (unsigned long long)fnv(b.data(), n)); }
        struct Sc { const char* name; std::vector<uint32_t> ids; };
        std::vector<Sc> sc;
        { Sc s{"drop0", {}}; for (uint32_t i = 1; i < 3 * K + 40; ++i) s.ids.push_back(i); sc.push_back(s); }
        for (auto [nm, pc] : {std::pair<const char*, int>{"loss10", 10}, {"loss50", 50}}) {
            Sc s{nm, {}}; uint64_t st = 0x9E3779B97F4A7C15ull ^ (uint64_t)pc * 0x1234567ull ^ K;
            for (uint32_t i = 0; i < 4 * K + 80; ++i) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; if ((int)(st % 100) >= pc) s.ids.push_back(i); }
            sc.push_back(s);
        }
        { Sc s{"repairs", {}}; for (uint32_t i = K; i < 3 * K + 40; ++i) s.ids.push_back(i); sc.push_back(s); }
        if (K > 1000) sc.clear(); // large K: decode outcomes are covered by adversarial.txt
        for (auto& s : sc) {
            WirehairV3Decoder* dd = make_dec(E, 0); size_t used = 0; int ok = 0;
            for (size_t i = 0; i < s.ids.size(); ++i) {
                uint32_t n = emit(E, s.ids[i], b.data());
                WirehairV3Result r = wirehair_v3_decoder_push_packet(dd, s.ids[i], b.data(), n);
                if (r == WirehairV3_Success) { used = i + 1; ok = 1; break; }
                if (r != WirehairV3_NeedMore) { std::fprintf(stderr, "push %d\n", (int)r); return 4; }
            }
            if (!ok) { std::fprintf(stderr, "%s: no decode\n", s.name); return 5; }
            std::vector<uint8_t> out(len); uint64_t got = 0; CK(wirehair_v3_decoder_recover(dd, out.data(), len, &got));
            if (out != E.msg) { std::fprintf(stderr, "recover mismatch\n"); return 6; }
            std::printf("decode %s used=%zu ids=", s.name, used);
            for (size_t i = 0; i < used; ++i) std::printf(i ? ",%u" : "%u", s.ids[i]);
            std::printf("\n");
        }
        return 0;
    }
    if (mode == "ids") { // ids K S seed len FILE extra -> "code*count ..."
        uint32_t K = atoi(argv[2]), S = atoi(argv[3]), seed = atoi(argv[4]); uint64_t len = strtoull(argv[5], 0, 0); uint32_t extra = atoi(argv[7]);
        uint64_t ms = (uint64_t)K * 1000003 + (uint64_t)S * 7 + seed;
        Enc E; if (make_enc(E, len, S, seed, xmsg(ms, len))) return 3;
        FILE* f = fopen(argv[6], "r"); std::vector<uint32_t> ids; unsigned x; while (fscanf(f, "%u", &x) == 1) ids.push_back(x); fclose(f);
        WirehairV3Decoder* dd = make_dec(E, extra); std::vector<uint8_t> b(S);
        int last = -1, cnt = 0;
        for (uint32_t id : ids) {
            uint32_t n = emit(E, id, b.data()); int r = (int)wirehair_v3_decoder_push_packet(dd, id, b.data(), n);
            if (r == last) ++cnt; else { if (cnt) std::printf(" %d*%d", last, cnt); last = r; cnt = 1; }
        }
        if (cnt) std::printf(" %d*%d", last, cnt);
        std::printf("\n");
        return 0;
    }
    if (mode == "pq") { // pq K S len id... (seed 0)
        uint32_t K = atoi(argv[2]), S = atoi(argv[3]); uint64_t len = strtoull(argv[4], 0, 0);
        Enc E; int r = make_enc(E, len, S, 0, xmsg((uint64_t)K * 1000003 + (uint64_t)S * 7, len)); if (r) { std::fprintf(stderr, "init %d\n", r); return 3; }
        std::vector<uint8_t> b(S);
        for (int i = 5; i < argc; ++i) { uint32_t id = strtoul(argv[i], 0, 0); uint32_t n = emit(E, id, b.data()); std::printf("%u %u %llu %u %016llx\n", K, S, (unsigned long long)len, id, (unsigned long long)fnvpq(b.data(), n)); }
        return 0;
    }
    if (mode == "boundary") { // boundary K... (upstream golden_boundaries_s64)
        for (int i = 2; i < argc; ++i) {
            uint32_t K = atoi(argv[i]), S = 64; uint64_t mb = (uint64_t)K * S; std::vector<uint8_t> m(mb); fill_pattern(m.data(), mb, 0xF00D0000ULL ^ K);
            Enc E; if (make_enc(E, mb, S, 0x20261216u ^ K, m)) return 3;
            uint8_t reps[256]; uint32_t ids[4] = {K, K + 1, K + 17, 0xFFFFFFFFu};
            for (int r = 0; r < 4; ++r) { uint32_t pl = 0; CK(wirehair_v3_encoder_emit_repair(E.e, ids[r], reps + r * 64, 64, &pl)); }
            std::printf("%u 0x%016llx\n", K, (unsigned long long)dig(reps, 256));
        }
        return 0;
    }
    if (mode == "seedcheck") { // seedcheck lo hi : encoder init with seed 0, S=64
        uint32_t lo = atoi(argv[2]), hi = atoi(argv[3]); int bad = 0;
        for (uint32_t K = lo; K <= hi; ++K) { Enc E; std::vector<uint8_t> m((size_t)K * 64); int r = make_enc(E, (uint64_t)K * 64, 64, 0, m); if (r) { std::printf("K=%u -> %d\n", K, r); ++bad; } }
        std::printf("bad %d\n", bad); return 0;
    }
    return 1;
}
