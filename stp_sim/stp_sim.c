// stp_sim: a network link simulator for STP (and anything else that speaks IP) on one host.
//
// Two private network namespaces, A and B, each with a link device (stpA, stpB) whose other
// end this process reads and writes in a third, middle namespace. Every IP packet A sends out
// of stpA passes through the simulated a->b link (MTU check, bottleneck queue with tail drop,
// serialization at the link rate, propagation delay plus jitter) and is then delivered into
// stpB; b->a is the mirror image. Both ends run real kernel stacks, so TCP congestion control
// and STP share one simulated queue.
//
// No random loss exists here, by design: the only losses are tail drops of a full bottleneck
// queue and oversize packets at the MTU check. README.md documents the CLI and the models.
//
// Cleanup is structural, not best effort: the namespaces and devices are anonymous (held only
// by this process's fds and by the workload processes), and every workload process is the
// init of its own PID namespace with PR_SET_PDEATHSIG=SIGKILL. When this process exits for any
// reason, including SIGKILL, the kernel kills every workload process and then frees the
// namespaces and the devices. Nothing is ever given a name in the host namespace.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t i64;

#define NS_PER_S 1000000000LL
#define MAX_PROCS 64
#define MAX_FLOWS 8192
#define SLOTS_PER_CHUNK 4096
#define RX_BUDGET 64
#define TX_BUDGET 256
#define TCP_PORT_BASE 5201
#define UDP_PORT_BASE 5301

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

static const char *A_IP6 = "fd53:7000::a", *B_IP6 = "fd53:7000::b", *R_IP6 = "fd53:7000::fe";
static const char *A_IP4 = "10.53.0.1", *B_IP4 = "10.53.0.2", *R_IP4 = "10.53.0.254";

static i64 now_ns(void)
{
   struct timespec ts;
   clock_gettime(CLOCK_MONOTONIC, &ts);
   return ts.tv_sec * NS_PER_S + ts.tv_nsec;
}

static void die(const char *fmt, ...)
{
   va_list ap;
   va_start(ap, fmt);
   fprintf(stderr, "stp_sim: ");
   vfprintf(stderr, fmt, ap);
   fprintf(stderr, "\n");
   va_end(ap);
   exit(2);
}

static u64 splitmix(u64 *s)
{
   u64 z = (*s += 0x9E3779B97F4A7C15ull);
   z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
   z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
   return z ^ (z >> 31);
}

static double unit_random(u64 *s) { return (double)(splitmix(s) >> 11) * (1.0 / 9007199254740992.0); }

// ---------------------------------------------------------------------------------------------
// Units

// "20ms", "500us", "1.5s", "100ns"; a bare number is milliseconds.
static int parse_time(const char *s, i64 *out)
{
   char *e;
   double v = strtod(s, &e);
   if (e == s || v < 0) return 0;
   double mul = 1e6;
   if (!*e || !strcmp(e, "ms")) mul = 1e6;
   else if (!strcmp(e, "s")) mul = 1e9;
   else if (!strcmp(e, "us")) mul = 1e3;
   else if (!strcmp(e, "ns")) mul = 1;
   else return 0;
   *out = (i64)(v * mul + 0.5);
   return 1;
}

// "150M", "1.5G", "800k", "64000"; bit/s, decimal prefixes; "bit", "bps", "bit/s" suffixes allowed.
static int parse_rate(const char *s, u64 *out)
{
   char *e;
   double v = strtod(s, &e);
   if (e == s || v < 0) return 0;
   double mul = 1;
   if (*e == 'k' || *e == 'K') mul = 1e3, e++;
   else if (*e == 'M') mul = 1e6, e++;
   else if (*e == 'G') mul = 1e9, e++;
   if (*e && strcmp(e, "bit") && strcmp(e, "bps") && strcmp(e, "bit/s") && strcmp(e, "b")) return 0;
   *out = (u64)(v * mul + 0.5);
   return 1;
}

// Bytes ("64000", "64kB", "1.5MB", "256KiB") or, with a time suffix, a time ("50ms").
static int parse_bytes_or_time(const char *s, u64 *bytes, i64 *t)
{
   char *e;
   double v = strtod(s, &e);
   if (e == s || v < 0) return 0;
   if (!strcmp(e, "ms") || !strcmp(e, "s") || !strcmp(e, "us") || !strcmp(e, "ns")) {
      *bytes = 0;
      return parse_time(s, t);
   }
   double mul;
   if (!*e || !strcmp(e, "B")) mul = 1;
   else if (!strcmp(e, "k") || !strcmp(e, "kB") || !strcmp(e, "K") || !strcmp(e, "KB")) mul = 1e3;
   else if (!strcmp(e, "M") || !strcmp(e, "MB")) mul = 1e6;
   else if (!strcmp(e, "KiB")) mul = 1024;
   else if (!strcmp(e, "MiB")) mul = 1048576;
   else return 0;
   *bytes = (u64)(v * mul + 0.5);
   *t = 0;
   return 1;
}

// ---------------------------------------------------------------------------------------------
// Link configuration

enum { JITTER_UNIFORM, JITTER_SLOW };

typedef struct {
   u64 rate;           // bit/s; 0 = unlimited (no serialization, no queue)
   i64 delay;          // one-way propagation delay, ns
   i64 jitter;         // extra delay in [0, jitter], ns
   int jitter_model;   // JITTER_UNIFORM or JITTER_SLOW
   i64 jitter_period;  // JITTER_SLOW: a new random target every period
   int order;          // -1 = model default, 0 = may reorder, 1 = FIFO
   u64 queue_bytes;    // bottleneck queue limit; with queue_time 0 and queue_set
   i64 queue_time;     // queue limit as time at the rate
   int queue_set;
   int mtu;            // largest IP packet the link carries
   int icmp;           // answer oversize packets with Packet Too Big / Frag Needed
   int overhead;       // per-packet bytes added to serialization (L2 framing)
} Link;

static void link_defaults(Link *l)
{
   memset(l, 0, sizeof *l);
   l->jitter_period = 100 * 1000000LL;
   l->order = -1;
   l->queue_time = 50 * 1000000LL;
   l->mtu = 1500;
   l->icmp = 1;
}

static void parse_link(const char *spec, Link *l)
{
   char buf[1024];
   snprintf(buf, sizeof buf, "%s", spec);
   for (char *save = NULL, *tok = strtok_r(buf, " ,\t\n", &save); tok; tok = strtok_r(NULL, " ,\t\n", &save)) {
      char *eq = strchr(tok, '=');
      if (!eq) die("link option '%s' is not KEY=VALUE", tok);
      *eq = 0;
      const char *k = tok, *v = eq + 1;
      int ok = 1;
      if (!strcmp(k, "rate")) ok = parse_rate(v, &l->rate);
      else if (!strcmp(k, "delay")) ok = parse_time(v, &l->delay);
      else if (!strcmp(k, "jitter")) ok = parse_time(v, &l->jitter);
      else if (!strcmp(k, "jitter_period")) ok = parse_time(v, &l->jitter_period) && l->jitter_period > 0;
      else if (!strcmp(k, "jitter_model")) {
         if (!strcmp(v, "uniform")) l->jitter_model = JITTER_UNIFORM;
         else if (!strcmp(v, "slow")) l->jitter_model = JITTER_SLOW;
         else ok = 0;
      } else if (!strcmp(k, "order")) {
         if (!strcmp(v, "fifo")) l->order = 1;
         else if (!strcmp(v, "reorder")) l->order = 0;
         else ok = 0;
      } else if (!strcmp(k, "queue")) {
         if (!strcmp(v, "inf")) {
            l->queue_set = 2, l->queue_bytes = 0, l->queue_time = 0;
         } else {
            ok = parse_bytes_or_time(v, &l->queue_bytes, &l->queue_time);
            l->queue_set = 1;
         }
      } else if (!strcmp(k, "mtu")) {
         l->mtu = atoi(v);
         ok = l->mtu >= 68 && l->mtu <= 65535;
      } else if (!strcmp(k, "icmp")) {
         l->icmp = atoi(v);
         ok = !strcmp(v, "0") || !strcmp(v, "1");
      } else if (!strcmp(k, "overhead")) {
         l->overhead = atoi(v);
         ok = l->overhead >= 0 && l->overhead < 1000;
      } else die("unknown link option '%s'", k);
      if (!ok) die("bad value '%s' for link option %s", v, k);
   }
}

// ---------------------------------------------------------------------------------------------
// Packet slots: a free-list pool of fixed-size slots, grown in chunks up to a memory cap.

typedef struct {
   u32 len;
   u32 flow;
   u8 data[];
} Slot;

static struct {
   u8 **chunks;
   u32 nchunks, max_chunks;
   u32 *free;
   u32 nfree;
   u32 stride;
} pool;

static Slot *slot_at(u32 i) { return (Slot *)(pool.chunks[i / SLOTS_PER_CHUNK] + (size_t)(i % SLOTS_PER_CHUNK) * pool.stride); }

static int slot_alloc(u32 *out)
{
   if (!pool.nfree) {
      if (pool.nchunks >= pool.max_chunks) return 0;
      u8 *c = malloc((size_t)SLOTS_PER_CHUNK * pool.stride);
      if (!c) return 0;
      pool.chunks[pool.nchunks] = c;
      u32 *nf = realloc(pool.free, sizeof(u32) * (size_t)(pool.nchunks + 1) * SLOTS_PER_CHUNK);
      if (!nf) die("out of memory");
      pool.free = nf;
      for (u32 i = 0; i < SLOTS_PER_CHUNK; i++) pool.free[pool.nfree++] = pool.nchunks * SLOTS_PER_CHUNK + (SLOTS_PER_CHUNK - 1 - i);
      pool.nchunks++;
   }
   *out = pool.free[--pool.nfree];
   return 1;
}

static void slot_release(u32 i) { pool.free[pool.nfree++] = i; }

// ---------------------------------------------------------------------------------------------
// Flows: per direction 5-tuple accounting.

typedef struct {
   u8 dir, proto, ver, frag; // frag: IPv6 fragments (first one has the ports)
   u16 sport, dport;
   u8 src[16], dst[16];
} Flow_Key;

typedef struct {
   Flow_Key k;
   int used;
   u64 pkts, bytes, drops;
   u64 iv_bytes, iv_pkts;
   i64 first, last;
   char label[16];
} Flow;

static Flow flows[MAX_FLOWS];
static int nflows;

static u32 flow_lookup(int dir, const u8 *p, u32 len, i64 now)
{
   Flow_Key k;
   memset(&k, 0, sizeof k);
   k.dir = (u8)dir;
   u32 l4 = 0;
   if (len >= 20 && (p[0] >> 4) == 4) {
      k.ver = 4;
      k.proto = p[9];
      memcpy(k.src, p + 12, 4);
      memcpy(k.dst, p + 16, 4);
      if ((((p[6] & 0x1f) << 8) | p[7]) == 0) l4 = (u32)(p[0] & 15) * 4;
   } else if (len >= 40 && (p[0] >> 4) == 6) {
      k.ver = 6;
      k.proto = p[6];
      memcpy(k.src, p + 8, 16);
      memcpy(k.dst, p + 24, 16);
      l4 = 40;
      if (k.proto == 44 && len >= 48) { // fragment header: account to the inner protocol
         k.proto = p[40];
         k.frag = 1;
         l4 = (p[42] << 8 | (p[43] & 0xf8)) == 0 ? 48 : 0;
      }
   }
   if (l4 && (k.proto == 6 || k.proto == 17) && len >= l4 + 4) {
      k.sport = (u16)(p[l4] << 8 | p[l4 + 1]);
      k.dport = (u16)(p[l4 + 2] << 8 | p[l4 + 3]);
   }
   u64 h = 0xcbf29ce484222325ull;
   const u8 *kb = (const u8 *)&k;
   for (size_t i = 0; i < sizeof k; i++) h = (h ^ kb[i]) * 0x100000001b3ull;
   for (u32 i = (u32)(h % MAX_FLOWS), n = 0; n < MAX_FLOWS; n++, i = (i + 1) % MAX_FLOWS) {
      Flow *f = &flows[i];
      if (f->used && !memcmp(&f->k, &k, sizeof k)) return i;
      if (!f->used) {
         if (nflows >= MAX_FLOWS - 1) break;
         f->used = 1;
         f->k = k;
         f->first = now;
         nflows++;
         return i;
      }
   }
   return 0; // table full: slot 0 collects the rest (practically unreachable)
}

// ---------------------------------------------------------------------------------------------
// Directions

typedef struct {
   i64 t;
   u64 seq;
   u32 slot;
} Ev;

typedef struct {
   Link l;
   const char *name;
   int index;
   // Packet sockets in the middle namespace: in_fd on the sender's link device (its packets
   // are read there; ICMP answers go back through it), out_fd on the receiver's.
   int in_fd, out_fd, in_ifindex, out_ifindex;
   u64 frag_out;        // IPv4 fragments made of oversize packets without DF
   u64 trunc;           // packets larger than the slot (should never happen: offloads are off)
   u64 queue_limit;     // bytes, 0 = unlimited
   i64 link_free;       // when the bottleneck finishes serializing everything accepted so far
   i64 last_arrive;
   u64 rng, seed, seq;
   Ev *heap;
   u32 hn, hcap;
   // statistics
   u64 rx_pkts, rx_bytes, fwd_pkts, fwd_bytes, tail_pkts, tail_bytes, mtu_pkts, icmp_sent, mem_drops, wr_err;
   i64 qmax;            // max backlog seen by an arriving packet, ns
   double qsum;         // sum of backlog seen by arriving packets, ns
   double qarea;        // time integral of the backlog, ns^2
   i64 qlast;
   i64 late_max;
   u64 late_100us;      // packets delivered more than 100 us after their arrival time
   double late_sum;
   i64 iv_qmax;
   u64 iv_bytes, iv_pkts, iv_tail;
} Dir;

static Dir dirs[2];
static i64 t_origin;

static int ev_less(const Ev *a, const Ev *b) { return a->t < b->t || (a->t == b->t && a->seq < b->seq); }

static void heap_push(Dir *d, Ev e)
{
   if (d->hn == d->hcap) {
      d->hcap = d->hcap ? d->hcap * 2 : 4096;
      d->heap = realloc(d->heap, sizeof(Ev) * d->hcap);
      if (!d->heap) die("out of memory");
   }
   u32 i = d->hn++;
   while (i) {
      u32 p = (i - 1) / 2;
      if (!ev_less(&e, &d->heap[p])) break;
      d->heap[i] = d->heap[p];
      i = p;
   }
   d->heap[i] = e;
}

static Ev heap_pop(Dir *d)
{
   Ev top = d->heap[0], e = d->heap[--d->hn];
   u32 i = 0, n = d->hn;
   for (;;) {
      u32 c = 2 * i + 1;
      if (c >= n) break;
      if (c + 1 < n && ev_less(&d->heap[c + 1], &d->heap[c])) c++;
      if (!ev_less(&d->heap[c], &e)) break;
      d->heap[i] = d->heap[c];
      i = c;
   }
   if (n) d->heap[i] = e;
   return top;
}

// Extra delay of a packet that leaves the bottleneck at time t.
//   uniform: independent per packet, uniform in [0, jitter].
//   slow:    a piecewise-linear random walk through knots at multiples of jitter_period, each
//            knot uniform in [0, jitter]; a pure function of (seed, direction, t), so a given
//            seed always produces the same delay trajectory.
static i64 jitter_at(Dir *d, i64 t)
{
   if (d->l.jitter <= 0) return 0;
   if (d->l.jitter_model == JITTER_UNIFORM) return (i64)(unit_random(&d->rng) * (double)d->l.jitter);
   i64 rel = t - t_origin;
   if (rel < 0) rel = 0;
   u64 k = (u64)(rel / d->l.jitter_period);
   double frac = (double)(rel % d->l.jitter_period) / (double)d->l.jitter_period;
   u64 s0 = d->seed ^ (k * 0xD1B54A32D192ED03ull), s1 = d->seed ^ ((k + 1) * 0xD1B54A32D192ED03ull);
   double v0 = unit_random(&s0), v1 = unit_random(&s1);
   return (i64)((v0 + (v1 - v0) * frac) * (double)d->l.jitter);
}

static u16 csum_fold(u32 s)
{
   while (s >> 16) s = (s & 0xffff) + (s >> 16);
   return (u16)~s;
}

static u32 csum_add(u32 s, const u8 *p, u32 n)
{
   for (u32 i = 0; i + 1 < n; i += 2) s += (u32)(p[i] << 8 | p[i + 1]);
   if (n & 1) s += (u32)(p[n - 1] << 8);
   return s;
}

// The link-layer address of an IP packet sent on an L3 (headerless) device: just the device and
// the EtherType the receiving stack dispatches on.
static struct sockaddr_ll ll_to(int ifindex, const u8 *p)
{
   struct sockaddr_ll a;
   memset(&a, 0, sizeof a);
   a.sll_family = AF_PACKET;
   a.sll_ifindex = ifindex;
   a.sll_protocol = htons((p[0] >> 4) == 6 ? ETH_P_IPV6 : ETH_P_IP);
   return a;
}

static int pkt_send(int fd, int ifindex, const u8 *p, u32 n)
{
   struct sockaddr_ll a = ll_to(ifindex, p);
   return sendto(fd, p, n, 0, (struct sockaddr *)&a, sizeof a) == (ssize_t)n;
}

// A router at the MTU bottleneck answers an oversize packet, as a real hop does: ICMPv6 Packet
// Too Big, or ICMPv4 Fragmentation Needed when DF is set (IPv4 without DF is dropped; this
// simulator does not fragment). The answer goes straight back into the sender's namespace.
static void send_too_big(Dir *d, const u8 *p, u32 len)
{
   u8 out[1280];
   u32 n;
   if ((p[0] >> 4) == 6) {
      u32 quote = MIN(len, 1280u - 48u);
      memset(out, 0, 48);
      out[0] = 0x60;
      out[4] = (u8)((8 + quote) >> 8), out[5] = (u8)(8 + quote);
      out[6] = 58, out[7] = 64;
      inet_pton(AF_INET6, R_IP6, out + 8);
      memcpy(out + 24, p + 8, 16);
      out[40] = 2;
      u32 mtu = (u32)d->l.mtu;
      out[44] = (u8)(mtu >> 24), out[45] = (u8)(mtu >> 16), out[46] = (u8)(mtu >> 8), out[47] = (u8)mtu;
      memcpy(out + 48, p, quote);
      n = 48 + quote;
      u8 ph[8] = {0, 0, (u8)((n - 40) >> 8), (u8)(n - 40), 0, 0, 0, 58};
      u32 s = csum_add(0, out + 8, 32);
      s = csum_add(s, ph, 8);
      u16 c = csum_fold(csum_add(s, out + 40, n - 40));
      out[42] = (u8)(c >> 8), out[43] = (u8)c;
   } else if ((p[0] >> 4) == 4 && (p[6] & 0x40)) {
      u32 ihl = (u32)(p[0] & 15) * 4, quote = MIN(len, ihl + 8);
      memset(out, 0, 28);
      n = 28 + quote;
      out[0] = 0x45;
      out[2] = (u8)(n >> 8), out[3] = (u8)n;
      out[8] = 64, out[9] = 1;
      inet_pton(AF_INET, R_IP4, out + 12);
      memcpy(out + 16, p + 12, 4);
      u16 c = csum_fold(csum_add(0, out, 20));
      out[10] = (u8)(c >> 8), out[11] = (u8)c;
      out[20] = 3, out[21] = 4;
      out[26] = (u8)(d->l.mtu >> 8), out[27] = (u8)d->l.mtu;
      memcpy(out + 28, p, quote);
      c = csum_fold(csum_add(0, out + 20, n - 20));
      out[22] = (u8)(c >> 8), out[23] = (u8)c;
   } else return;
   if (pkt_send(d->in_fd, d->in_ifindex, out, n)) d->icmp_sent++;
}

// Integrate the backlog (a sawtooth that drains at slope -1) from qlast to t.
static void queue_integrate(Dir *d, i64 t)
{
   i64 w = d->link_free - d->qlast, dt = t - d->qlast;
   if (w > 0 && dt > 0) d->qarea += w >= dt ? (double)w * dt - 0.5 * (double)dt * dt : 0.5 * (double)w * w;
   if (t > d->qlast) d->qlast = t;
}

// The bottleneck: tail drop when the backlog is full, else serialize behind it at the link
// rate, then propagation delay plus jitter. Takes ownership of slot si.
static void link_admit(Dir *d, u32 si, i64 now)
{
   Slot *s = slot_at(si);
   u32 len = s->len;
   i64 tx_end = now;
   if (d->l.rate) {
      queue_integrate(d, now);
      i64 w = MAX(d->link_free - now, 0);
      double backlog = (double)w * (double)d->l.rate / 8e9;
      if (d->queue_limit && w > 0 && backlog + len > (double)d->queue_limit) {
         d->tail_pkts++, d->tail_bytes += len, d->iv_tail++, flows[s->flow].drops++;
         slot_release(si);
         return;
      }
      if (w > d->qmax) d->qmax = w;
      if (w > d->iv_qmax) d->iv_qmax = w;
      d->qsum += (double)w;
      tx_end = now + w + (i64)((double)(len + (u32)d->l.overhead) * 8e9 / (double)d->l.rate);
      d->link_free = tx_end;
   }
   i64 arrive = tx_end + d->l.delay + jitter_at(d, tx_end);
   if (d->l.order == 1 && arrive < d->last_arrive) arrive = d->last_arrive;
   if (arrive > d->last_arrive) d->last_arrive = arrive;
   heap_push(d, (Ev){arrive, d->seq++, si});
}

// An IPv4 packet without DF that exceeds the MTU is fragmented, as a router does (RFC 791):
// each fragment carries a copy of the header and a multiple of 8 payload bytes.
static void fragment_v4(Dir *d, u32 si, i64 now)
{
   Slot *s = slot_at(si);
   const u8 *p = s->data;
   u32 ihl = (u32)(p[0] & 15) * 4, total = (u32)(p[2] << 8 | p[3]);
   if (total > s->len || total <= ihl || ihl < 20) total = s->len;
   u32 chunk = ((u32)d->l.mtu - ihl) & ~7u;
   u32 off0 = (u32)((p[6] & 0x1f) << 8 | p[7]) * 8;
   int more0 = (p[6] & 0x20) != 0;
   for (u32 at = ihl; at < total; at += chunk) {
      u32 n = MIN(chunk, total - at), fi;
      if (!slot_alloc(&fi)) {
         d->mem_drops++;
         break;
      }
      Slot *f = slot_at(fi);
      memcpy(f->data, p, ihl);
      memcpy(f->data + ihl, p + at, n);
      f->len = ihl + n;
      f->flow = s->flow;
      u32 off = (off0 + at - ihl) / 8;
      int more = more0 || at + n < total;
      f->data[2] = (u8)(f->len >> 8), f->data[3] = (u8)f->len;
      f->data[6] = (u8)((p[6] & 0x80) | (more ? 0x20 : 0) | ((off >> 8) & 0x1f)), f->data[7] = (u8)off;
      f->data[10] = f->data[11] = 0;
      u16 c = csum_fold(csum_add(0, f->data, ihl));
      f->data[10] = (u8)(c >> 8), f->data[11] = (u8)c;
      d->frag_out++;
      link_admit(d, fi, now);
   }
   slot_release(si);
}

// Read up to RX_BUDGET packets from the sender's link device and put them through the link.
static int dir_receive(Dir *d)
{
   u32 si[RX_BUDGET];
   struct mmsghdr m[RX_BUDGET];
   struct iovec iov[RX_BUDGET];
   int k = 0;
   for (; k < RX_BUDGET; k++) {
      if (!slot_alloc(&si[k])) break;
      Slot *s = slot_at(si[k]);
      iov[k] = (struct iovec){s->data, pool.stride - sizeof(Slot)};
      memset(&m[k], 0, sizeof m[k]);
      m[k].msg_hdr.msg_iov = &iov[k];
      m[k].msg_hdr.msg_iovlen = 1;
   }
   if (!k) {
      // Over the memory cap: read and discard, counted, so the socket does not back up silently.
      static u8 tmp[65536];
      int n = 0;
      while (n < RX_BUDGET && recv(d->in_fd, tmp, sizeof tmp, MSG_DONTWAIT) > 0) d->mem_drops++, n++;
      return n;
   }
   int got = recvmmsg(d->in_fd, m, (unsigned)k, MSG_DONTWAIT, NULL);
   if (got < 0) got = 0;
   // One timestamp per batch: the packets of a batch were all waiting in the socket already.
   i64 now = now_ns();
   for (int i = 0; i < got; i++) {
      Slot *s = slot_at(si[i]);
      u32 len = m[i].msg_len;
      if (m[i].msg_hdr.msg_flags & MSG_TRUNC) {
         d->trunc++;
         slot_release(si[i]);
         continue;
      }
      s->len = len;
      s->flow = flow_lookup(d->index, s->data, len, now);
      Flow *f = &flows[s->flow];
      d->rx_pkts++, d->rx_bytes += len;
      if ((int)len > d->l.mtu) {
         if ((s->data[0] >> 4) == 4 && !(s->data[6] & 0x40) && d->l.mtu >= 68) {
            fragment_v4(d, si[i], now);
            continue;
         }
         d->mtu_pkts++, f->drops++;
         if (d->l.icmp) send_too_big(d, s->data, len);
         slot_release(si[i]);
         continue;
      }
      link_admit(d, si[i], now);
   }
   for (int i = got; i < k; i++) slot_release(si[i]);
   return got;
}

// Write every packet whose arrival time has come into the receiver's link device.
static int dir_deliver(Dir *d, i64 now)
{
   struct mmsghdr m[TX_BUDGET];
   struct iovec iov[TX_BUDGET];
   struct sockaddr_ll a[TX_BUDGET];
   Ev e[TX_BUDGET];
   u8 failed[TX_BUDGET];
   int k = 0;
   while (d->hn && d->heap[0].t <= now && k < TX_BUDGET) {
      e[k] = heap_pop(d);
      Slot *s = slot_at(e[k].slot);
      a[k] = ll_to(d->out_ifindex, s->data);
      iov[k] = (struct iovec){s->data, s->len};
      memset(&m[k], 0, sizeof m[k]);
      m[k].msg_hdr.msg_name = &a[k];
      m[k].msg_hdr.msg_namelen = sizeof a[k];
      m[k].msg_hdr.msg_iov = &iov[k];
      m[k].msg_hdr.msg_iovlen = 1;
      failed[k] = 0;
      k++;
   }
   i64 t = now_ns();
   for (int sent = 0; sent < k;) {
      int r = sendmmsg(d->out_fd, m + sent, (unsigned)(k - sent), 0);
      if (r <= 0) failed[sent++] = 1;
      else sent += r;
   }
   for (int i = 0; i < k; i++) {
      Slot *s = slot_at(e[i].slot);
      if (failed[i]) d->wr_err++;
      else {
         Flow *f = &flows[s->flow];
         d->fwd_pkts++, d->fwd_bytes += s->len, d->iv_bytes += s->len, d->iv_pkts++;
         f->pkts++, f->bytes += s->len, f->iv_bytes += s->len, f->iv_pkts++, f->last = t;
         i64 late = t - e[i].t;
         d->late_sum += (double)late;
         if (late > d->late_max) d->late_max = late;
         if (late > 100000) d->late_100us++;
      }
      slot_release(e[i].slot);
   }
   return k;
}

// ---------------------------------------------------------------------------------------------
// Namespaces and link devices
//
// Three private network namespaces: A and B for the workload, and M, the middle, for the
// simulator's packet sockets. A netkit pair (an L3 device pair, built into the kernel since
// 6.7) joins stpA in A to "a" in M, another joins stpB in B to "b" in M. A packet A routes out
// of stpA is received on "a", where this process reads it with an AF_PACKET socket, and is
// later sent out of "b", which hands it to stpB in B. M itself has no addresses, IPv6 disabled
// and forwarding off, so its own stack silently drops its copy of every packet.
//
// (The first design used TUN devices; this host's running kernel has no loadable tun module.
// netkit pairs give the same thing: L3 packets between two real kernel stacks, intercepted in
// userspace.)

static void write_file(const char *path, const char *text)
{
   int fd = open(path, O_WRONLY | O_CLOEXEC);
   if (fd < 0) die("open %s: %s", path, strerror(errno));
   if (write(fd, text, strlen(text)) < 0) die("write %s: %s", path, strerror(errno));
   close(fd);
}

static int if_index(int sock, const char *name)
{
   struct ifreq ifr;
   memset(&ifr, 0, sizeof ifr);
   snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
   if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) die("SIOCGIFINDEX %s: %s", name, strerror(errno));
   return ifr.ifr_ifindex;
}

static void if_flags_up(int sock, const char *name)
{
   struct ifreq ifr;
   memset(&ifr, 0, sizeof ifr);
   snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
   if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) die("SIOCGIFFLAGS %s: %s", name, strerror(errno));
   ifr.ifr_flags |= IFF_UP;
   if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) die("SIOCSIFFLAGS %s: %s", name, strerror(errno));
}

static void nl_put(struct nlmsghdr *nh, int type, const void *data, int len)
{
   struct rtattr *rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
   rta->rta_type = (unsigned short)type;
   rta->rta_len = (unsigned short)RTA_LENGTH(len);
   memcpy(RTA_DATA(rta), data, (size_t)len);
   nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

static struct rtattr *nl_nest(struct nlmsghdr *nh, int type)
{
   struct rtattr *rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
   rta->rta_type = (unsigned short)type;
   rta->rta_len = RTA_LENGTH(0);
   nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
   return rta;
}

static void nl_end(struct nlmsghdr *nh, struct rtattr *rta) { rta->rta_len = (unsigned short)((char *)nh + nh->nlmsg_len - (char *)rta); }

// Create a netkit pair in L3 mode with no BPF programs (both ends pass every packet): the
// primary end, dev, goes into namespace ns; the peer end stays in the current namespace.
static void netkit_create(const char *dev, int ns, const char *peer, int mtu)
{
   struct {
      struct nlmsghdr nh;
      struct ifinfomsg ifi;
      char buf[1024];
   } req;
   memset(&req, 0, sizeof req);
   req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
   req.nh.nlmsg_type = RTM_NEWLINK;
   req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
   req.ifi.ifi_family = AF_UNSPEC;
   u32 v = (u32)ns;
   nl_put(&req.nh, IFLA_IFNAME, dev, (int)strlen(dev) + 1);
   nl_put(&req.nh, IFLA_NET_NS_FD, &v, 4);
   v = (u32)mtu;
   nl_put(&req.nh, IFLA_MTU, &v, 4);
   struct rtattr *info = nl_nest(&req.nh, IFLA_LINKINFO);
   nl_put(&req.nh, IFLA_INFO_KIND, "netkit", 7);
   struct rtattr *data = nl_nest(&req.nh, IFLA_INFO_DATA);
   v = NETKIT_L3;
   nl_put(&req.nh, IFLA_NETKIT_MODE, &v, 4);
   struct rtattr *pi = nl_nest(&req.nh, IFLA_NETKIT_PEER_INFO);
   memset((char *)&req.nh + req.nh.nlmsg_len, 0, sizeof(struct ifinfomsg));
   req.nh.nlmsg_len += NLMSG_ALIGN(sizeof(struct ifinfomsg));
   nl_put(&req.nh, IFLA_IFNAME, peer, (int)strlen(peer) + 1);
   v = (u32)mtu;
   nl_put(&req.nh, IFLA_MTU, &v, 4);
   nl_end(&req.nh, pi);
   nl_end(&req.nh, data);
   nl_end(&req.nh, info);
   int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
   if (s < 0 || send(s, &req, req.nh.nlmsg_len, 0) < 0) die("netlink: %s", strerror(errno));
   char ack[4096];
   ssize_t n = recv(s, ack, sizeof ack, 0);
   struct nlmsghdr *r = (struct nlmsghdr *)ack;
   if (n < (ssize_t)sizeof *r || r->nlmsg_type != NLMSG_ERROR) die("netlink: no answer creating %s", dev);
   int err = ((struct nlmsgerr *)NLMSG_DATA(r))->error;
   if (err) die("creating netkit pair %s/%s: %s (needs CONFIG_NETKIT, Linux 6.7+)", dev, peer, strerror(-err));
   close(s);
}

// Turn off every segmentation and checksum offload of dev, so the stack hands the link
// MTU-sized packets with complete checksums, as a real NIC's wire carries them.
static void offloads_off(int sock, const char *dev)
{
   struct ifreq ifr;
   memset(&ifr, 0, sizeof ifr);
   snprintf(ifr.ifr_name, IFNAMSIZ, "%s", dev);
   struct {
      struct ethtool_sset_info h;
      u32 len;
   } info;
   memset(&info, 0, sizeof info);
   info.h.cmd = ETHTOOL_GSSET_INFO;
   info.h.sset_mask = 1ull << ETH_SS_FEATURES;
   ifr.ifr_data = (void *)&info;
   if (ioctl(sock, SIOCETHTOOL, &ifr) < 0 || !info.h.sset_mask) die("ETHTOOL_GSSET_INFO %s: %s", dev, strerror(errno));
   u32 n = info.len, blocks = (n + 31) / 32;
   struct ethtool_gstrings *names = calloc(1, sizeof *names + (size_t)n * ETH_GSTRING_LEN);
   struct ethtool_sfeatures *sf = calloc(1, sizeof *sf + blocks * sizeof(struct ethtool_set_features_block));
   names->cmd = ETHTOOL_GSTRINGS;
   names->string_set = ETH_SS_FEATURES;
   names->len = n;
   ifr.ifr_data = (void *)names;
   if (ioctl(sock, SIOCETHTOOL, &ifr) < 0) die("ETHTOOL_GSTRINGS %s: %s", dev, strerror(errno));
   sf->cmd = ETHTOOL_SFEATURES;
   sf->size = blocks;
   for (u32 i = 0; i < n; i++) {
      char name[ETH_GSTRING_LEN + 1];
      memcpy(name, names->data + (size_t)i * ETH_GSTRING_LEN, ETH_GSTRING_LEN);
      name[ETH_GSTRING_LEN] = 0;
      if (strstr(name, "segmentation") || strstr(name, "gso") || strstr(name, "checksum") || strstr(name, "scatter-gather"))
         sf->features[i / 32].valid |= 1u << (i % 32);
   }
   ifr.ifr_data = (void *)sf;
   if (ioctl(sock, SIOCETHTOOL, &ifr) < 0) die("ETHTOOL_SFEATURES %s: %s", dev, strerror(errno));
   free(names);
   free(sf);
}

typedef struct {
   struct in6_addr addr;
   u32 prefixlen;
   int ifindex;
} In6_Ifreq;

// In namespace A or B: lo up, the link device configured, up and addressed.
static void end_setup(const char *dev, const char *ip6, const char *ip4)
{
   char path[128];
   // No link-local address and no DAD: the link carries only the workload's packets.
   snprintf(path, sizeof path, "/proc/sys/net/ipv6/conf/%s/addr_gen_mode", dev);
   write_file(path, "1");
   snprintf(path, sizeof path, "/proc/sys/net/ipv6/conf/%s/accept_dad", dev);
   write_file(path, "0");
   // Socket buffer ceilings of a tuned host, so high bandwidth-delay TCP is not window bound.
   write_file("/proc/sys/net/ipv4/tcp_rmem", "4096 131072 67108864");
   write_file("/proc/sys/net/ipv4/tcp_wmem", "4096 65536 67108864");
   int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), sock6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
   if (sock < 0 || sock6 < 0) die("socket: %s", strerror(errno));
   if_flags_up(sock, "lo");
   offloads_off(sock, dev);
   if_flags_up(sock, dev);
   In6_Ifreq r6;
   memset(&r6, 0, sizeof r6);
   inet_pton(AF_INET6, ip6, &r6.addr);
   r6.prefixlen = 64;
   r6.ifindex = if_index(sock, dev);
   if (ioctl(sock6, SIOCSIFADDR, &r6) < 0) die("SIOCSIFADDR v6: %s", strerror(errno));
   struct ifreq ifr;
   memset(&ifr, 0, sizeof ifr);
   snprintf(ifr.ifr_name, IFNAMSIZ, "%s", dev);
   struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
   sin->sin_family = AF_INET;
   inet_pton(AF_INET, ip4, &sin->sin_addr);
   if (ioctl(sock, SIOCSIFADDR, &ifr) < 0) die("SIOCSIFADDR v4: %s", strerror(errno));
   inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
   if (ioctl(sock, SIOCSIFNETMASK, &ifr) < 0) die("SIOCSIFNETMASK: %s", strerror(errno));
   close(sock);
   close(sock6);
}

// In namespace M: bring the peer end up with IPv6 off, and open the packet socket on it.
static int middle_setup(const char *dev, int *ifindex)
{
   char path[128];
   snprintf(path, sizeof path, "/proc/sys/net/ipv6/conf/%s/disable_ipv6", dev);
   write_file(path, "1");
   int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
   if_flags_up(sock, dev);
   *ifindex = if_index(sock, dev);
   close(sock);
   int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
   if (fd < 0) die("AF_PACKET socket: %s", strerror(errno));
   int one = 1, big = 64 << 20;
   if (setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof one) < 0) die("PACKET_IGNORE_OUTGOING: %s", strerror(errno));
   setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
   setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof big);
   struct sockaddr_ll a;
   memset(&a, 0, sizeof a);
   a.sll_family = AF_PACKET;
   a.sll_protocol = htons(ETH_P_ALL);
   a.sll_ifindex = *ifindex;
   if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind AF_PACKET: %s", strerror(errno));
   return fd;
}

// Packets the kernel dropped before this simulator saw them: the packet socket's receive
// buffer overflowing, plus (host-wide) the per-CPU input backlog overflowing. Either being
// nonzero means the simulator, not the simulated link, lost packets.
static u64 socket_drops(int fd)
{
   struct tpacket_stats st;
   socklen_t l = sizeof st;
   if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &st, &l) < 0) return 0;
   return st.tp_drops;
}

static u64 softnet_drops(void)
{
   FILE *f = fopen("/proc/net/softnet_stat", "r");
   if (!f) return 0;
   u64 sum = 0;
   unsigned a, b;
   char line[512];
   while (fgets(line, sizeof line, f))
      if (sscanf(line, "%x %x", &a, &b) == 2) sum += b;
   fclose(f);
   return sum;
}

// ---------------------------------------------------------------------------------------------
// Workload processes

typedef struct {
   char tag[24];
   char *cmd;          // shell command, or NULL for a built-in flow
   char *argv[12];     // built-in flow: arguments to this binary
   int side;           // 0 = A, 1 = B
   int fg;
   pid_t pid;
   int out_fd;
   int running;
   int status;
   i64 t_start, t_end;
   char buf[4096];
   int blen;
} Proc;

static Proc procs[MAX_PROCS];
static int nprocs;
static int ns_fd[3]; // A, B, M
static pid_t main_pid;
static char self_exe[4096];

static Proc *proc_add(int side, int fg, const char *tag)
{
   if (nprocs >= MAX_PROCS) die("too many processes");
   Proc *p = &procs[nprocs++];
   memset(p, 0, sizeof *p);
   p->side = side;
   p->fg = fg;
   p->out_fd = -1;
   snprintf(p->tag, sizeof p->tag, "%s", tag);
   return p;
}

static void proc_spawn(Proc *p)
{
   int pfd[2];
   if (pipe2(pfd, O_CLOEXEC) < 0) die("pipe: %s", strerror(errno));
   fflush(stdout);
   fflush(stderr);
   // A raw clone behaves like fork, with the child as init (pid 1) of a new PID namespace: when
   // it dies, the kernel kills everything it started. PDEATHSIG kills it when we die.
   pid_t pid = (pid_t)syscall(SYS_clone, (unsigned long)(CLONE_NEWPID | SIGCHLD), NULL, NULL, NULL, NULL);
   if (pid < 0) die("clone: %s", strerror(errno));
   if (pid == 0) {
      prctl(PR_SET_PDEATHSIG, SIGKILL);
      char alive[64];
      snprintf(alive, sizeof alive, "/proc/%d", (int)main_pid);
      if (access(alive, F_OK) != 0) _exit(127);
      sigset_t all;
      sigemptyset(&all);
      sigprocmask(SIG_SETMASK, &all, NULL);
      signal(SIGPIPE, SIG_DFL);
      setsid();
      if (setns(ns_fd[p->side], CLONE_NEWNET) < 0) _exit(126);
      int devnull = open("/dev/null", O_RDONLY);
      dup2(devnull, 0);
      dup2(pfd[1], 1);
      dup2(pfd[1], 2);
      const char *me6 = p->side ? B_IP6 : A_IP6, *peer6 = p->side ? A_IP6 : B_IP6;
      const char *me4 = p->side ? B_IP4 : A_IP4, *peer4 = p->side ? A_IP4 : B_IP4;
      setenv("SIM_SIDE", p->side ? "b" : "a", 1);
      setenv("SIM_A_IP", A_IP6, 1);
      setenv("SIM_B_IP", B_IP6, 1);
      setenv("SIM_A_IP4", A_IP4, 1);
      setenv("SIM_B_IP4", B_IP4, 1);
      setenv("SIM_MY_IP", me6, 1);
      setenv("SIM_MY_IP4", me4, 1);
      setenv("SIM_PEER_IP", peer6, 1);
      setenv("SIM_PEER_IP4", peer4, 1);
      setenv("PEER_IP", peer6, 1);
      if (p->cmd) execl("/bin/sh", "sh", "-c", p->cmd, (char *)NULL);
      else execv(self_exe, p->argv);
      _exit(127);
   }
   close(pfd[1]);
   fcntl(pfd[0], F_SETFL, O_NONBLOCK);
   p->pid = pid;
   p->out_fd = pfd[0];
   p->running = 1;
   p->t_start = now_ns();
}

// Relay a process's output line by line, prefixed with its tag. Returns 0 at EOF.
static int proc_pump(Proc *p)
{
   for (;;) {
      ssize_t n = read(p->out_fd, p->buf + p->blen, sizeof p->buf - 1 - (size_t)p->blen);
      if (n < 0 && errno == EAGAIN) return 1;
      if (n <= 0) {
         if (p->blen) printf("[%s] %.*s\n", p->tag, p->blen, p->buf);
         p->blen = 0;
         fflush(stdout);
         return 0;
      }
      p->blen += (int)n;
      int start = 0;
      for (int i = 0; i < p->blen; i++)
         if (p->buf[i] == '\n') {
            printf("[%s] %.*s\n", p->tag, i - start, p->buf + start);
            start = i + 1;
         }
      if (start == 0 && p->blen == (int)sizeof p->buf - 1) {
         printf("[%s] %.*s\n", p->tag, p->blen, p->buf);
         start = p->blen;
      }
      memmove(p->buf, p->buf + start, (size_t)(p->blen - start));
      p->blen -= start;
      fflush(stdout);
   }
}

// ---------------------------------------------------------------------------------------------
// Built-in flows: run as "stp_sim _tcp_src ..." etc. inside a namespace.

static volatile sig_atomic_t tool_stop;
static void on_term(int sig) { (void)sig; tool_stop = 1; }

static void tool_signals(void)
{
   struct sigaction sa;
   memset(&sa, 0, sizeof sa);
   sa.sa_handler = on_term;
   sigaction(SIGTERM, &sa, NULL); // no SA_RESTART: blocking calls return EINTR
   sigaction(SIGINT, &sa, NULL);
}

static int sockaddr_of(const char *ip, int port, struct sockaddr_storage *ss, socklen_t *len)
{
   memset(ss, 0, sizeof *ss);
   struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
   struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
   if (inet_pton(AF_INET6, ip, &s6->sin6_addr) == 1) {
      s6->sin6_family = AF_INET6;
      s6->sin6_port = htons((u16)port);
      *len = sizeof *s6;
      return AF_INET6;
   }
   if (inet_pton(AF_INET, ip, &s4->sin_addr) == 1) {
      s4->sin_family = AF_INET;
      s4->sin_port = htons((u16)port);
      *len = sizeof *s4;
      return AF_INET;
   }
   return -1;
}

static void sleep_until(i64 t)
{
   struct timespec ts = {(time_t)(t / NS_PER_S), (long)(t % NS_PER_S)};
   clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
}

static int listen_on(int type, int port)
{
   int s = socket(AF_INET6, type, 0);
   int one = 1, zero = 0;
   setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
   setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
   struct sockaddr_in6 a;
   memset(&a, 0, sizeof a);
   a.sin6_family = AF_INET6;
   a.sin6_port = htons((u16)port);
   if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) {
      printf("bind port %d: %s\n", port, strerror(errno));
      exit(1);
   }
   return s;
}

// _tcp_sink PORT: accept connections and discard the bytes; report goodput on SIGTERM.
static int tool_tcp_sink(char **av)
{
   tool_signals();
   int ls = listen_on(SOCK_STREAM, atoi(av[0]));
   listen(ls, 8);
   u64 total = 0;
   i64 t_first = 0;
   static u8 buf[1 << 18];
   while (!tool_stop) {
      int c = accept(ls, NULL, NULL);
      if (c < 0) continue;
      while (!tool_stop) {
         ssize_t n = read(c, buf, sizeof buf);
         if (n <= 0) break;
         if (!t_first) t_first = now_ns();
         total += (u64)n;
      }
      close(c);
   }
   double s = t_first ? (double)(now_ns() - t_first) / 1e9 : 0;
   printf("received %llu bytes in %.3f s: goodput %.2f Mbit/s\n", (unsigned long long)total, s, s > 0 ? (double)total * 8 / s / 1e6 : 0);
   return 0;
}

// _tcp_src IP PORT RATE ON_NS OFF_NS CC START_NS: a bulk sender, optionally rate limited (token
// bucket at the application) and on/off (connection held open, idle during off).
static int tool_tcp_src(char **av)
{
   tool_signals();
   const char *ip = av[0];
   int port = atoi(av[1]);
   u64 rate = strtoull(av[2], NULL, 10);
   i64 on = strtoll(av[3], NULL, 10), off = strtoll(av[4], NULL, 10), start = strtoll(av[6], NULL, 10);
   const char *cc = av[5];
   sleep_until(now_ns() + start);
   struct sockaddr_storage ss;
   socklen_t sl;
   int fam = sockaddr_of(ip, port, &ss, &sl);
   if (fam < 0) {
      printf("bad address %s\n", ip);
      return 1;
   }
   int s = -1;
   i64 give_up = now_ns() + 10 * NS_PER_S;
   while (!tool_stop) {
      s = socket(fam, SOCK_STREAM, 0);
      if (*cc && setsockopt(s, IPPROTO_TCP, TCP_CONGESTION, cc, (socklen_t)strlen(cc)) < 0) {
         printf("TCP_CONGESTION %s: %s\n", cc, strerror(errno));
         return 1;
      }
      if (connect(s, (struct sockaddr *)&ss, sl) == 0) break;
      close(s);
      s = -1;
      if (now_ns() > give_up) {
         printf("connect %s port %d: %s\n", ip, port, strerror(errno));
         return 1;
      }
      sleep_until(now_ns() + 50000000);
   }
   char ccname[32] = {0};
   socklen_t cl = sizeof ccname - 1;
   getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, ccname, &cl);
   printf("connected to [%s]:%d, congestion control %s\n", ip, port, ccname);
   static u8 buf[1 << 16];
   u64 sent = 0;
   double tokens = 0;
   i64 t0 = now_ns(), last = t0;
   while (!tool_stop) {
      i64 now = now_ns();
      if (off > 0) {
         i64 ph = (now - t0) % (on + off);
         if (ph >= on) {
            sleep_until(now + (on + off - ph));
            last = now_ns();
            continue;
         }
      }
      size_t chunk = sizeof buf;
      if (rate) {
         tokens += (double)(now - last) * (double)rate / 8e9;
         last = now;
         double cap = MAX((double)rate / 8 / 100, 16384.0);
         if (tokens > cap) tokens = cap;
         if (tokens < 1500) {
            sleep_until(now + (i64)((1500 - tokens) * 8e9 / (double)rate));
            continue;
         }
         chunk = MIN(chunk, (size_t)tokens);
      }
      ssize_t n = write(s, buf, chunk);
      if (n <= 0) break;
      sent += (u64)n;
      if (rate) tokens -= (double)n;
   }
   double secs = (double)(now_ns() - t0) / 1e9;
   printf("sent %llu bytes in %.3f s: %.2f Mbit/s\n", (unsigned long long)sent, secs, secs > 0 ? (double)sent * 8 / secs / 1e6 : 0);
   return 0;
}

// _udp_src IP PORT RATE SIZE START_NS DUR_NS: constant bit rate UDP, RATE counted in IP bytes.
// Each payload carries a sequence number and the CLOCK_MONOTONIC send time (one clock for both
// namespaces), so the sink measures exact one-way delays.
static int tool_udp_src(char **av)
{
   tool_signals();
   int port = atoi(av[1]);
   u64 rate = strtoull(av[2], NULL, 10);
   int size = atoi(av[3]);
   i64 start = strtoll(av[4], NULL, 10), dur = strtoll(av[5], NULL, 10);
   struct sockaddr_storage ss;
   socklen_t sl;
   int fam = sockaddr_of(av[0], port, &ss, &sl);
   if (fam < 0 || size < 16 || !rate) {
      printf("bad udp flow arguments\n");
      return 1;
   }
   int s = socket(fam, SOCK_DGRAM, 0);
   int big = 8 << 20;
   setsockopt(s, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof big);
   if (connect(s, (struct sockaddr *)&ss, sl) < 0) {
      printf("connect: %s\n", strerror(errno));
      return 1;
   }
   int ip_bytes = size + 8 + (fam == AF_INET6 ? 40 : 20);
   double gap = (double)ip_bytes * 8e9 / (double)rate;
   sleep_until(now_ns() + start);
   static u8 bufs[64][65536];
   struct mmsghdr m[64];
   struct iovec iov[64];
   i64 t0 = now_ns(), end = dur > 0 ? t0 + dur : INT64_MAX;
   u64 seq = 0, sent = 0, errs = 0;
   double next = (double)t0;
   while (!tool_stop && (i64)next < end) {
      i64 now = now_ns();
      int k = 0;
      while (k < 64 && next <= (double)now) {
         u64 ts = (u64)(i64)next;
         memcpy(bufs[k], &seq, 8);
         memcpy(bufs[k] + 8, &ts, 8);
         iov[k] = (struct iovec){bufs[k], (size_t)size};
         memset(&m[k], 0, sizeof m[k]);
         m[k].msg_hdr.msg_iov = &iov[k];
         m[k].msg_hdr.msg_iovlen = 1;
         k++, seq++;
         next += gap;
      }
      if (k) {
         int r = sendmmsg(s, m, (unsigned)k, 0);
         if (r > 0) sent += (u64)r;
         if (r < k) errs += (u64)(k - MAX(r, 0));
      } else sleep_until((i64)next);
   }
   printf("sent %llu datagrams of %d bytes (%d IP bytes), %llu send errors\n", (unsigned long long)sent, size, ip_bytes, (unsigned long long)errs);
   return 0;
}

// _udp_sink PORT: one-way delay (min/mean/p50/p99/max), rate, reordering and sequence gaps,
// once a second and in total on SIGTERM.
#define OWD_BIN_NS 20000
#define OWD_BINS 500000
static int tool_udp_sink(char **av)
{
   tool_signals();
   int s = listen_on(SOCK_DGRAM, atoi(av[0]));
   int big = 8 << 20;
   setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
   static u32 hist[OWD_BINS];
   static u8 buf[65536];
   u64 pkts = 0, bytes = 0, reorder = 0, max_seq = 0, ipkts = 0, ibytes = 0;
   i64 owd_min = INT64_MAX, owd_max = 0, t_first = 0, t_last = 0, t_iv = 0;
   double owd_sum = 0;
   i64 iv_min = INT64_MAX, iv_max = 0;
   double iv_sum = 0;
   struct timeval tv = {0, 200000};
   setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
   while (!tool_stop) {
      ssize_t n = recv(s, buf, sizeof buf, 0);
      i64 now = now_ns();
      if (n >= 16) {
         u64 seq, ts;
         memcpy(&seq, buf, 8);
         memcpy(&ts, buf + 8, 8);
         i64 owd = now - (i64)ts;
         if (!t_first) t_first = t_iv = now;
         t_last = now;
         if (pkts && seq < max_seq) reorder++;
         if (seq > max_seq || !pkts) max_seq = seq;
         pkts++, bytes += (u64)n, ipkts++, ibytes += (u64)n;
         owd_sum += (double)owd, iv_sum += (double)owd;
         owd_min = MIN(owd_min, owd), owd_max = MAX(owd_max, owd);
         iv_min = MIN(iv_min, owd), iv_max = MAX(iv_max, owd);
         hist[MIN(MAX(owd, 0) / OWD_BIN_NS, OWD_BINS - 1)]++;
      }
      if (t_iv && now - t_iv >= NS_PER_S) {
         double secs = (double)(now - t_iv) / 1e9;
         printf("%.1fs: %llu pkts %.2f Mbit/s payload, owd min %.3f mean %.3f max %.3f ms\n", (double)(now - t_first) / 1e9, (unsigned long long)ipkts,
                (double)ibytes * 8 / secs / 1e6, ipkts ? (double)iv_min / 1e6 : 0, ipkts ? iv_sum / (double)ipkts / 1e6 : 0, ipkts ? (double)iv_max / 1e6 : 0);
         fflush(stdout);
         t_iv = now, ipkts = ibytes = 0, iv_sum = 0, iv_min = INT64_MAX, iv_max = 0;
      }
   }
   double p[2] = {0, 0}, q[2] = {0.5, 0.99};
   for (int j = 0; j < 2 && pkts; j++) {
      u64 acc = 0, want = (u64)(q[j] * (double)pkts);
      for (int i = 0; i < OWD_BINS; i++) {
         acc += hist[i];
         if (acc > want) {
            p[j] = (double)i * OWD_BIN_NS / 1e6 + OWD_BIN_NS / 2e6;
            break;
         }
      }
   }
   double secs = t_last > t_first ? (double)(t_last - t_first) / 1e9 : 0;
   u64 expect = pkts ? max_seq + 1 : 0;
   printf("total %llu pkts (%llu missing of %llu sent before the last one, %llu reordered), %.2f Mbit/s payload; "
          "owd min %.3f mean %.3f p50 %.2f p99 %.2f max %.3f ms\n",
          (unsigned long long)pkts, (unsigned long long)(expect > pkts ? expect - pkts : 0), (unsigned long long)expect, (unsigned long long)reorder,
          secs > 0 ? (double)bytes * 8 / secs / 1e6 : 0, pkts ? (double)owd_min / 1e6 : 0, pkts ? owd_sum / (double)pkts / 1e6 : 0, p[0], p[1],
          (double)owd_max / 1e6);
   return 0;
}

// ---------------------------------------------------------------------------------------------
// Main

static void usage(void)
{
   fputs("usage: stp_sim [--link SPEC] [--ab SPEC] [--ba SPEC] [--seed N] [--dev-mtu N]\n"
         "               [--a CMD]... [--b CMD]... [--a-bg CMD]... [--b-bg CMD]...\n"
         "               [--tcp FLOW]... [--udp FLOW]... [--time DUR]\n"
         "               [--csv FILE] [--interval DUR] [--max-mem BYTES] [--spin DUR] [--rt PRIO]\n"
         "SPEC: rate=150M delay=20ms jitter=5ms jitter_model=uniform|slow jitter_period=100ms\n"
         "      order=fifo|reorder queue=50ms|64kB mtu=1500 icmp=1 overhead=0\n"
         "FLOW: a2b|b2a [rate=R] [on=DUR off=DUR] [cc=NAME] [start=DUR]   (tcp)\n"
         "      a2b|b2a rate=R [size=BYTES] [start=DUR] [dur=DUR]          (udp)\n"
         "See stp_sim/README.md.\n",
         stderr);
   exit(2);
}

static char *flow_name(const Flow *f, char *out, size_t cap)
{
   char s[64], d[64];
   int fam = f->k.ver == 6 ? AF_INET6 : AF_INET;
   if (!f->k.ver) {
      snprintf(out, cap, "non-ip");
      return out;
   }
   inet_ntop(fam, f->k.src, s, sizeof s);
   inet_ntop(fam, f->k.dst, d, sizeof d);
   const char *proto = f->k.proto == 6 ? "tcp" : f->k.proto == 17 ? "udp" : f->k.proto == 58 ? "icmp6" : f->k.proto == 1 ? "icmp" : "ip";
   if (f->k.frag && !f->k.sport && !f->k.dport) snprintf(out, cap, "%s-frag %s > %s", proto, s, d);
   else if (f->k.proto == 6 || f->k.proto == 17) snprintf(out, cap, "%s%s [%s]:%u > [%s]:%u", proto, f->k.frag ? "-frag" : "", s, f->k.sport, d, f->k.dport);
   else snprintf(out, cap, "%s %s > %s", proto, s, d);
   return out;
}

static void describe_link(const Dir *d)
{
   const Link *l = &d->l;
   printf("[sim] link %s: rate ", d->name);
   if (l->rate) printf("%.3f Mbit/s", (double)l->rate / 1e6);
   else printf("unlimited");
   printf(", delay %.3f ms, jitter %.3f ms (%s, %s", (double)l->delay / 1e6, (double)l->jitter / 1e6, l->jitter_model == JITTER_SLOW ? "slow" : "uniform",
          l->order == 1 ? "fifo" : "reorder");
   if (l->jitter_model == JITTER_SLOW) printf(", period %.1f ms", (double)l->jitter_period / 1e6);
   printf("), queue ");
   if (!l->rate) printf("none");
   else if (d->queue_limit) printf("%llu B = %.3f ms", (unsigned long long)d->queue_limit, (double)d->queue_limit * 8e3 / (double)l->rate);
   else printf("unlimited");
   printf(", mtu %d%s", l->mtu, l->icmp ? "" : " (no ICMP)");
   if (l->overhead) printf(", overhead %d B/pkt", l->overhead);
   printf("\n");
}

int main(int argc, char **argv)
{
   if (argc >= 2 && argv[1][0] == '_') {
      if (!strcmp(argv[1], "_tcp_sink") && argc == 3) return tool_tcp_sink(argv + 2);
      if (!strcmp(argv[1], "_tcp_src") && argc == 9) return tool_tcp_src(argv + 2);
      if (!strcmp(argv[1], "_udp_src") && argc == 8) return tool_udp_src(argv + 2);
      if (!strcmp(argv[1], "_udp_sink") && argc == 3) return tool_udp_sink(argv + 2);
      usage();
   }
   const char *link_spec = "", *ab_spec = "", *ba_spec = "", *csv_path = NULL;
   u64 seed = 1, max_mem = 4ull << 30;
   i64 run_time = 0, interval = 100 * 1000000LL, spin = 50000;
   int rt_prio = 10, dev_mtu = 1500, ntcp = 0, nudp = 0;
   static char argbuf[MAX_PROCS][8][32];
   for (int i = 1; i < argc; i++) {
      const char *o = argv[i];
      if (!strcmp(o, "-h") || !strcmp(o, "--help")) usage();
      if (i + 1 >= argc) die("option %s needs a value", o);
      const char *v = argv[++i];
      if (!strcmp(o, "--link")) link_spec = v;
      else if (!strcmp(o, "--ab")) ab_spec = v;
      else if (!strcmp(o, "--ba")) ba_spec = v;
      else if (!strcmp(o, "--seed")) seed = strtoull(v, NULL, 0);
      else if (!strcmp(o, "--dev-mtu")) dev_mtu = atoi(v);
      else if (!strcmp(o, "--csv")) csv_path = v;
      else if (!strcmp(o, "--time")) {
         if (!parse_time(v, &run_time)) die("bad --time %s", v);
      } else if (!strcmp(o, "--interval")) {
         if (!parse_time(v, &interval) || interval <= 0) die("bad --interval %s", v);
      } else if (!strcmp(o, "--rt")) {
         rt_prio = atoi(v);
         if (rt_prio < 0 || rt_prio > 99) die("bad --rt %s", v);
      } else if (!strcmp(o, "--spin")) {
         if (!parse_time(v, &spin)) die("bad --spin %s", v);
      } else if (!strcmp(o, "--max-mem")) {
         i64 t;
         if (!parse_bytes_or_time(v, &max_mem, &t) || t) die("bad --max-mem %s", v);
      } else if (!strcmp(o, "--a") || !strcmp(o, "--b") || !strcmp(o, "--a-bg") || !strcmp(o, "--b-bg")) {
         int side = o[2] == 'b', fg = !strchr(o + 2, '-');
         int count = 1;
         for (int j = 0; j < nprocs; j++) count += procs[j].cmd && procs[j].side == side;
         char tag[24];
         snprintf(tag, sizeof tag, "%c%d", side ? 'b' : 'a', count);
         proc_add(side, fg, tag)->cmd = (char *)v;
      } else if (!strcmp(o, "--tcp") || !strcmp(o, "--udp")) {
         int udp = o[2] == 'u';
         char spec[512];
         snprintf(spec, sizeof spec, "%s", v);
         int src_side = -1;
         u64 rate = 0;
         i64 on = 0, off = 0, start = udp ? 200000000LL : 0, dur = 0;
         int size = 1200;
         const char *cc = "";
         for (char *save = NULL, *t = strtok_r(spec, " ,", &save); t; t = strtok_r(NULL, " ,", &save)) {
            char *eq = strchr(t, '=');
            int ok = 1;
            if (!strcmp(t, "a2b")) src_side = 0;
            else if (!strcmp(t, "b2a")) src_side = 1;
            else if (!eq) ok = 0;
            else {
               *eq = 0;
               char *val = eq + 1;
               if (!strcmp(t, "rate")) ok = parse_rate(val, &rate);
               else if (!strcmp(t, "on") && !udp) ok = parse_time(val, &on);
               else if (!strcmp(t, "off") && !udp) ok = parse_time(val, &off);
               else if (!strcmp(t, "start")) ok = parse_time(val, &start);
               else if (!strcmp(t, "dur") && udp) ok = parse_time(val, &dur);
               else if (!strcmp(t, "size") && udp) ok = (size = atoi(val)) >= 16 && size <= 65000;
               else if (!strcmp(t, "cc") && !udp) cc = strdup(val);
               else ok = 0;
            }
            if (!ok) die("bad %s flow option '%s'", o, t);
         }
         if (src_side < 0) die("%s needs a direction, a2b or b2a", o);
         if (udp && !rate) die("--udp needs rate=");
         if (off > 0 && on <= 0) die("--tcp off= needs on=");
         int idx = udp ? ++nudp : ++ntcp;
         int port = (udp ? UDP_PORT_BASE : TCP_PORT_BASE) + idx - 1;
         char (*ab)[32] = argbuf[nprocs];
         char tag[24];
         snprintf(tag, sizeof tag, "%s%d.sink", udp ? "udp" : "tcp", idx);
         Proc *sink = proc_add(!src_side, 0, tag);
         snprintf(ab[0], 32, "%d", port);
         sink->argv[0] = self_exe;
         sink->argv[1] = udp ? "_udp_sink" : "_tcp_sink";
         sink->argv[2] = ab[0];
         ab = argbuf[nprocs];
         snprintf(tag, sizeof tag, "%s%d.src", udp ? "udp" : "tcp", idx);
         Proc *src = proc_add(src_side, 0, tag);
         snprintf(ab[0], 32, "%d", port);
         snprintf(ab[1], 32, "%llu", (unsigned long long)rate);
         snprintf(ab[2], 32, "%lld", (long long)(udp ? size : on));
         snprintf(ab[3], 32, "%lld", (long long)(udp ? start : off));
         snprintf(ab[4], 32, "%lld", (long long)(udp ? dur : start));
         src->argv[0] = self_exe;
         src->argv[1] = udp ? "_udp_src" : "_tcp_src";
         src->argv[2] = (char *)(src_side ? A_IP6 : B_IP6);
         src->argv[3] = ab[0];
         src->argv[4] = ab[1];
         src->argv[5] = ab[2];
         src->argv[6] = ab[3];
         if (udp) src->argv[7] = ab[4];
         else {
            src->argv[7] = (char *)cc;
            src->argv[8] = ab[4];
         }
      } else die("unknown option %s (see --help)", o);
   }
   if (geteuid() != 0) die("needs root (network namespaces, netkit devices)");
   ssize_t el = readlink("/proc/self/exe", self_exe, sizeof self_exe - 1);
   if (el <= 0) die("readlink /proc/self/exe: %s", strerror(errno));
   self_exe[el] = 0;
   int nfg = 0;
   for (int i = 0; i < nprocs; i++) nfg += procs[i].fg;
   if (!nfg && !run_time) die("nothing to wait for: give --a/--b commands or --time");

   for (int i = 0; i < 2; i++) {
      Dir *d = &dirs[i];
      link_defaults(&d->l);
      parse_link(link_spec, &d->l);
      parse_link(i ? ba_spec : ab_spec, &d->l);
      if (d->l.order < 0) d->l.order = d->l.jitter_model == JITTER_SLOW;
      d->name = i ? "b->a" : "a->b";
      d->index = i;
      d->seed = seed ^ ((u64)(i + 1) * 0x9E3779B97F4A7C15ull);
      d->rng = d->seed;
      splitmix(&d->rng);
      if (d->l.rate) {
         d->queue_limit = d->l.queue_time ? (u64)((double)d->l.queue_time * (double)d->l.rate / 8e9) : d->l.queue_bytes;
         if (d->l.queue_set == 1 && !d->queue_limit) d->queue_limit = 1; // queue=0: no waiting room
         if (d->l.queue_set == 2) d->queue_limit = 0;                    // queue=inf
      }
      dev_mtu = MAX(dev_mtu, d->l.mtu);
   }
   // Oversize packets must reach the link's MTU check, so the endpoints' device MTU is at least
   // 1500 (an Ethernet NIC) even when the link's MTU is smaller: their stacks then have to
   // discover the path MTU, as on a real path.
   dev_mtu = MAX(dev_mtu, 1500);
   pool.stride = (u32)((sizeof(Slot) + (size_t)dev_mtu + 63) & ~(size_t)63);
   pool.max_chunks = (u32)MAX(1, max_mem / ((u64)pool.stride * SLOTS_PER_CHUNK));
   pool.chunks = calloc(pool.max_chunks, sizeof(u8 *));

   main_pid = getpid();
   prctl(PR_SET_TIMERSLACK, 1UL);
   if (rt_prio) {
      // Real-time priority keeps workload processes from preempting the simulator; children
      // go back to normal scheduling (SCHED_RESET_ON_FORK).
      struct sched_param sp = {.sched_priority = rt_prio};
      if (sched_setscheduler(0, SCHED_FIFO | SCHED_RESET_ON_FORK, &sp) < 0) die("SCHED_FIFO: %s", strerror(errno));
   }
   int root_ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
   if (root_ns < 0) die("open /proc/self/ns/net: %s", strerror(errno));
   for (int side = 0; side < 3; side++) {
      if (unshare(CLONE_NEWNET) < 0) die("unshare(CLONE_NEWNET): %s", strerror(errno));
      ns_fd[side] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
      if (side < 2 && setns(root_ns, CLONE_NEWNET) < 0) die("setns: %s", strerror(errno));
   }
   // Now in M. The packet sockets are created here and stay bound to M after we leave it.
   int pkt_fd[2], pkt_if[2];
   netkit_create("stpA", ns_fd[0], "a", dev_mtu);
   netkit_create("stpB", ns_fd[1], "b", dev_mtu);
   pkt_fd[0] = middle_setup("a", &pkt_if[0]);
   pkt_fd[1] = middle_setup("b", &pkt_if[1]);
   for (int side = 0; side < 2; side++) {
      if (setns(ns_fd[side], CLONE_NEWNET) < 0) die("setns: %s", strerror(errno));
      end_setup(side ? "stpB" : "stpA", side ? B_IP6 : A_IP6, side ? B_IP4 : A_IP4);
   }
   if (setns(root_ns, CLONE_NEWNET) < 0) die("setns: %s", strerror(errno));
   close(root_ns);
   for (int i = 0; i < 2; i++) {
      dirs[i].in_fd = pkt_fd[i], dirs[i].in_ifindex = pkt_if[i];
      dirs[i].out_fd = pkt_fd[!i], dirs[i].out_ifindex = pkt_if[!i];
   }
   u64 softnet0 = softnet_drops();
   describe_link(&dirs[0]);
   describe_link(&dirs[1]);
   printf("[sim] A %s %s (stpA), B %s %s (stpB), device mtu %d, seed %llu\n", A_IP6, A_IP4, B_IP6, B_IP4, dev_mtu, (unsigned long long)seed);

   sigset_t mask;
   sigemptyset(&mask);
   sigaddset(&mask, SIGINT);
   sigaddset(&mask, SIGTERM);
   sigaddset(&mask, SIGHUP);
   sigaddset(&mask, SIGCHLD);
   sigprocmask(SIG_BLOCK, &mask, NULL);
   signal(SIGPIPE, SIG_IGN);
   int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
   int ep = epoll_create1(EPOLL_CLOEXEC);
   struct epoll_event ev = {.events = EPOLLIN};
   ev.data.u64 = 1000;
   epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev);
   for (int i = 0; i < 2; i++) {
      ev.data.u64 = 2000 + (u64)i;
      epoll_ctl(ep, EPOLL_CTL_ADD, pkt_fd[i], &ev);
   }
   FILE *csv = NULL;
   if (csv_path) {
      csv = fopen(csv_path, "w");
      if (!csv) die("open %s: %s", csv_path, strerror(errno));
      fprintf(csv, "t_s,dir,flow,pkts,bytes,mbit_s,taildrops,qmax_ms,qmax_bytes\n");
   }

   t_origin = now_ns();
   for (int i = 0; i < 2; i++) dirs[i].qlast = t_origin;
   for (int i = 0; i < nprocs; i++) {
      Proc *p = &procs[i];
      proc_spawn(p);
      ev.data.u64 = (u64)i;
      epoll_ctl(ep, EPOLL_CTL_ADD, p->out_fd, &ev);
      if (p->cmd) printf("[sim] %s in %s: %s\n", p->tag, p->side ? "B" : "A", p->cmd);
   }
   for (int i = 0; i < 2; i++) dirs[i].qlast = t_origin = now_ns();
   fflush(stdout);

   i64 next_tick = t_origin + interval, deadline = run_time ? t_origin + run_time : INT64_MAX;
   int stopping = 0, fg_left = nfg, interrupted = 0;
   const char *why = "";
   while (!stopping) {
      i64 now = now_ns();
      int work = 0;
      for (int i = 0; i < 2; i++) work += dir_receive(&dirs[i]);
      now = now_ns();
      for (int i = 0; i < 2; i++) work += dir_deliver(&dirs[i], now);
      if (csv && now >= next_tick) {
         double t = (double)(now - t_origin) / 1e9, secs = (double)interval / 1e9;
         for (int i = 0; i < 2; i++) {
            Dir *d = &dirs[i];
            fprintf(csv, "%.3f,%s,all,%llu,%llu,%.3f,%llu,%.3f,%.0f\n", t, d->name, (unsigned long long)d->iv_pkts, (unsigned long long)d->iv_bytes,
                    (double)d->iv_bytes * 8 / secs / 1e6, (unsigned long long)d->iv_tail, (double)d->iv_qmax / 1e6, (double)d->iv_qmax * (double)d->l.rate / 8e9);
            d->iv_pkts = d->iv_bytes = d->iv_tail = 0;
            d->iv_qmax = 0;
         }
         for (int i = 0; i < MAX_FLOWS; i++) {
            Flow *f = &flows[i];
            if (!f->used || !f->iv_bytes) continue;
            char name[160];
            fprintf(csv, "%.3f,%s,%s,%llu,%llu,%.3f,,,\n", t, dirs[f->k.dir].name, flow_name(f, name, sizeof name), (unsigned long long)f->iv_pkts,
                    (unsigned long long)f->iv_bytes, (double)f->iv_bytes * 8 / secs / 1e6);
            f->iv_bytes = f->iv_pkts = 0;
         }
         next_tick += interval;
         if (next_tick < now) next_tick = now + interval;
      }
      if (now >= deadline) {
         why = "time limit";
         break;
      }
      i64 next = MIN(deadline, csv ? next_tick : INT64_MAX);
      for (int i = 0; i < 2; i++)
         if (dirs[i].hn) next = MIN(next, dirs[i].heap[0].t);
      struct timespec ts = {0, 0};
      i64 wait = work ? 0 : next - now_ns();
      // Sleep in epoll until shortly before the next delivery, then spin: the wakeup latency of
      // the kernel's timers (tens of microseconds) would otherwise become delivery error.
      if (wait > spin) {
         wait -= spin;
         ts.tv_sec = (time_t)(wait / NS_PER_S), ts.tv_nsec = (long)(wait % NS_PER_S);
      }
      struct epoll_event evs[64];
      int n = (int)syscall(SYS_epoll_pwait2, ep, evs, 64, next == INT64_MAX && !work ? NULL : &ts, NULL, 0);
      for (int e = 0; e < n; e++) {
         u64 id = evs[e].data.u64;
         if (id < MAX_PROCS) {
            if (!proc_pump(&procs[id])) {
               epoll_ctl(ep, EPOLL_CTL_DEL, procs[id].out_fd, NULL);
               close(procs[id].out_fd);
               procs[id].out_fd = -1;
            }
         } else if (id == 1000) {
            struct signalfd_siginfo si;
            while (read(sfd, &si, sizeof si) == sizeof si) {
               if (si.ssi_signo == SIGCHLD) continue;
               interrupted = (int)si.ssi_signo;
               why = strsignal((int)si.ssi_signo);
               stopping = 1;
            }
            int st;
            pid_t pid;
            while ((pid = waitpid(-1, &st, WNOHANG)) > 0)
               for (int i = 0; i < nprocs; i++) {
                  Proc *p = &procs[i];
                  if (p->pid != pid || !p->running) continue;
                  p->running = 0, p->status = st, p->t_end = now_ns();
                  if (p->out_fd >= 0) proc_pump(p);
                  double s = (double)(p->t_end - p->t_start) / 1e9;
                  if (WIFEXITED(st)) printf("[sim] %s exited %d after %.3f s\n", p->tag, WEXITSTATUS(st), s);
                  else printf("[sim] %s killed by signal %d after %.3f s\n", p->tag, WTERMSIG(st), s);
                  fflush(stdout);
                  if (p->fg && --fg_left == 0 && !stopping) {
                     why = "all foreground commands finished";
                     stopping = 1;
                  }
               }
         }
      }
   }
   i64 t_stop = now_ns();

   // Shutdown: SIGTERM (the built-in flows print totals), a short grace, then SIGKILL. Packets
   // keep flowing during the grace so a closing peer is not cut off mid-handshake.
   for (int i = 0; i < nprocs; i++)
      if (procs[i].running) kill(procs[i].pid, SIGTERM);
   for (i64 end = now_ns() + (interrupted ? 300000000LL : 500000000LL);;) {
      int alive = 0;
      int st;
      pid_t pid;
      while ((pid = waitpid(-1, &st, WNOHANG)) > 0)
         for (int i = 0; i < nprocs; i++)
            if (procs[i].pid == pid) procs[i].running = 0, procs[i].status = st, procs[i].t_end = now_ns();
      for (int i = 0; i < nprocs; i++) {
         alive += procs[i].running;
         if (procs[i].out_fd >= 0 && !proc_pump(&procs[i])) close(procs[i].out_fd), procs[i].out_fd = -1;
      }
      if (!alive || now_ns() > end) break;
      for (int i = 0; i < 2; i++) dir_receive(&dirs[i]);
      for (int i = 0; i < 2; i++) dir_deliver(&dirs[i], now_ns());
      sleep_until(now_ns() + 200000);
   }
   for (int i = 0; i < nprocs; i++)
      if (procs[i].running) {
         kill(procs[i].pid, SIGKILL);
         waitpid(procs[i].pid, &procs[i].status, 0);
         procs[i].running = 0;
         procs[i].t_end = now_ns();
         printf("[sim] %s killed at shutdown\n", procs[i].tag);
      }
   for (int i = 0; i < nprocs; i++)
      if (procs[i].out_fd >= 0) {
         fcntl(procs[i].out_fd, F_SETFL, 0);
         proc_pump(&procs[i]);
         close(procs[i].out_fd);
      }

   // Report
   double wall = (double)(t_stop - t_origin) / 1e9;
   struct rusage ru;
   getrusage(RUSAGE_SELF, &ru);
   double cpu = (double)ru.ru_utime.tv_sec + (double)ru.ru_utime.tv_usec / 1e6 + (double)ru.ru_stime.tv_sec + (double)ru.ru_stime.tv_usec / 1e6;
   printf("\n[sim] stopped: %s after %.3f s; simulator cpu %.2f s (%.0f%% of one core)\n", why, wall, cpu, wall > 0 ? cpu / wall * 100 : 0);
   printf("%-5s %9s %9s %9s %9s %8s %7s %8s %8s %10s %8s %8s %8s %7s\n", "dir", "pkts", "MB", "Mbit/s", "taildrop", "mtudrop", "icmp", "qmax_ms", "qmean_ms",
          "qmax_B", "late_us", "latemax", "late>100", "simdrop");
   u64 backlog_drops = softnet_drops() - softnet0;
   for (int i = 0; i < 2; i++) {
      Dir *d = &dirs[i];
      queue_integrate(d, t_stop);
      u64 simdrop = d->mem_drops + d->wr_err + d->trunc + socket_drops(d->in_fd);
      printf("%-5s %9llu %9.3f %9.3f %9llu %8llu %7llu %8.3f %8.3f %10.0f %8.1f %8.1f %8llu %7llu\n", d->name, (unsigned long long)d->fwd_pkts, (double)d->fwd_bytes / 1e6,
             wall > 0 ? (double)d->fwd_bytes * 8 / wall / 1e6 : 0, (unsigned long long)d->tail_pkts, (unsigned long long)d->mtu_pkts,
             (unsigned long long)d->icmp_sent, (double)d->qmax / 1e6, wall > 0 ? d->qarea / (double)(t_stop - t_origin) / 1e6 : 0,
             (double)d->qmax * (double)d->l.rate / 8e9, d->fwd_pkts ? d->late_sum / (double)d->fwd_pkts / 1e3 : 0, (double)d->late_max / 1e3,
             (unsigned long long)d->late_100us, (unsigned long long)simdrop);
   }
   printf("  qmean = time-averaged bottleneck backlog; late = delivery error of the simulator itself\n"
          "  (mean, max in us; late>100 = packets delivered over 100 us late);\n"
          "  simdrop = packets the simulator lost (socket overflow, memory cap, send errors, oversize): must be 0\n");
   for (int i = 0; i < 2; i++)
      if (dirs[i].frag_out) printf("[sim] %s: fragmented oversize IPv4 packets without DF into %llu fragments\n", dirs[i].name, (unsigned long long)dirs[i].frag_out);
   if (backlog_drops) printf("[sim] WARNING: the kernel's input backlog dropped %llu packets during the run (host-wide count)\n", (unsigned long long)backlog_drops);
   // Flows, largest first.
   static int order[MAX_FLOWS];
   int nf = 0;
   for (int i = 0; i < MAX_FLOWS; i++)
      if (flows[i].used) order[nf++] = i;
   for (int i = 1; i < nf; i++)
      for (int j = i; j > 0 && flows[order[j]].bytes > flows[order[j - 1]].bytes; j--) {
         int t = order[j];
         order[j] = order[j - 1], order[j - 1] = t;
      }
   printf("\n%-5s %-58s %9s %9s %9s %9s %8s %s\n", "dir", "flow (wire bytes incl. IP headers)", "pkts", "MB", "Mbit/s", "share", "drops", "active_s");
   for (int r = 0; r < nf && r < 40; r++) {
      Flow *f = &flows[order[r]];
      char name[160];
      double act = f->last > f->first ? (double)(f->last - f->first) / 1e9 : 0;
      const char *label = "";
      for (int i = 0; i < ntcp + nudp && !*label; i++) {
         int port = i < ntcp ? TCP_PORT_BASE + i : UDP_PORT_BASE + i - ntcp;
         if (f->k.proto == (i < ntcp ? 6 : 17) && (f->k.sport == port || f->k.dport == port)) {
            snprintf(f->label, sizeof f->label, "%s%d", i < ntcp ? "tcp" : "udp", i < ntcp ? i + 1 : i - ntcp + 1);
            label = f->label;
         }
      }
      u64 tot = dirs[f->k.dir].fwd_bytes;
      printf("%-5s %-58s %9llu %9.3f %9.3f %8.1f%% %8llu %.3f %s\n", dirs[f->k.dir].name, flow_name(f, name, sizeof name), (unsigned long long)f->pkts,
             (double)f->bytes / 1e6, act > 0 ? (double)f->bytes * 8 / act / 1e6 : 0, tot ? 100.0 * (double)f->bytes / (double)tot : 0,
             (unsigned long long)f->drops, act, label);
   }
   int bad = 0;
   printf("\nRESULT");
   for (int i = 0; i < nprocs; i++) {
      Proc *p = &procs[i];
      if (!p->fg) continue;
      int code = WIFEXITED(p->status) ? WEXITSTATUS(p->status) : 128 + WTERMSIG(p->status);
      if (code) bad = 1;
      printf(" %s=%d/%.3fs", p->tag, code, (double)(p->t_end - p->t_start) / 1e9);
   }
   for (int i = 0; i < 2; i++)
      printf(" %s=%.3fMbit/%llutail", dirs[i].name, wall > 0 ? (double)dirs[i].fwd_bytes * 8 / wall / 1e6 : 0, (unsigned long long)dirs[i].tail_pkts);
   printf(" wall=%.3fs %s\n", wall, interrupted ? "INTERRUPTED" : bad ? "FAIL" : "PASS");
   if (csv) fclose(csv);
   return interrupted ? 130 : bad;
}
