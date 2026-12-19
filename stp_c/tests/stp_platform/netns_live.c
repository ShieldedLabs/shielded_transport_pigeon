#define _GNU_SOURCE 1
/* netns_live.c -- live Linux test of the netwatch watcher, the path
 * verdict and source pinning, inside a private network namespace (run by
 * netns_live.sh under `unshare -rn`; it never touches the host's network).
 * Each step runs `ip` commands, waits for the watcher (debounce-free: up to
 * 700 ms for a notification, then drains), and compares
 *   - whether the watcher reported a relevant change, and
 *   - the verdict of stp_roam_check_path for a pinned (local, peer) pair,
 *     from the real address table (cx_local_addrs) and route
 *     (cx_route_lookup), exactly as roam.c computes it,
 * with the expected values (Rust netwatch semantics). */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "cx_netwatch.h"
#include "cx_stp.h"
#include "../../core/stp/stp_internal.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static const char *const vname[] = { "intact", "gone", "unusable", "moved", "unreachable" };
enum { ANY = -1 };

static cx_ip ip(const char *s)
{
    cx_ip r;
    uint8_t b[16];
    memset(&r, 0, sizeof r);
    if (inet_pton(AF_INET, s, b) == 1) {
        r.a[10] = r.a[11] = 0xff;
        memcpy(r.a + 12, b, 4);
    } else if (inet_pton(AF_INET6, s, b) == 1) memcpy(r.a, b, 16);
    else { printf("bad ip %s\n", s); exit(2); }
    return r;
}

static void sh(const char *cmd)
{
    if (!*cmd) return;
    int r = system(cmd);
    if (r != 0) printf("  (command failed %d: %s)\n", r, cmd);
}

static bool watch(cx_netwatch *w, int ms)
{
    bool changed = false;
    struct pollfd p = { cx_netwatch_fd(w), POLLIN, 0 };
    while (poll(&p, 1, ms) > 0) {
        changed |= cx_netwatch_poll(w);
        ms = 150;               /* keep draining the burst */
    }
    return changed;
}

static int verdict(const char *local, const char *peer)
{
    cx_local_addr tab[64];
    size_t n = 0;
    bool tab_ok = cx_local_addrs(tab, 64, &n) == CX_OK && n < 64;
    cx_ip l = ip(local), p = ip(peer), src;
    memset(&src, 0, sizeof src);
    cx_err route = cx_route_lookup(&p, 443, &src);
    return stp_roam_check_path(&l, &p, tab, n, tab_ok, route, &src);
}

static void step(cx_netwatch *w, const char *what, const char *cmd, int want_change,
                 const char *local, const char *peer, int want)
{
    sh(cmd);
    bool ch = watch(w, 700);
    int v = verdict(local, peer);
    bool ok = (want_change == ANY || ch == (bool)want_change) && v == want;
    printf("%-4s %-52s change=%d verdict(%s -> %s)=%s\n", ok ? "ok" : "FAIL", what, ch, local, peer, vname[v]);
    checks++;
    if (!ok) {
        fails++;
        printf("     want change=%d verdict=%s\n", want_change, vname[want]);
    }
}

int main(void)
{
    sh("ip link set lo up");
    sh("ip link add d0 type dummy && ip link set d0 up");
    sh("ip addr add 10.9.0.2/24 dev d0 && ip -6 addr add 2001:db8:9::2/64 dev d0 nodad");
    sh("ip route add default via 10.9.0.1 dev d0 && ip -6 route add default via 2001:db8:9::1 dev d0");

    cx_netwatch *w = NULL;
    CHECK(cx_netwatch_open(&w) == CX_OK);
    if (!w) return 1;
    const char *P4 = "198.51.100.7", *P6 = "2001:db8:ff::7";

    step(w, "baseline (primed dumps: nothing new)", "", 0, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "baseline v6", "", 0, "2001:db8:9::2", P6, STP_PATH_INTACT);
    step(w, "second address beside", "ip addr add 10.9.0.3/24 dev d0", 1, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "address lifetime refresh (RTM_NEWADDR again)",
         "ip addr change 10.9.0.3/24 dev d0 valid_lft 300 preferred_lft 300", 0, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "address deprecated (preferred_lft 0)",
         "ip addr change 10.9.0.3/24 dev d0 valid_lft 300 preferred_lft 0", 0, "10.9.0.3", P4, STP_PATH_INTACT);
    step(w, "route with expiry (RA-like) added",
         "ip -6 route add 2001:db8:77::/64 via 2001:db8:9::1 dev d0 expires 300", 1, "2001:db8:9::2", P6, STP_PATH_INTACT);
    step(w, "the same route refreshed (lifetime only)",
         "ip -6 route replace 2001:db8:77::/64 via 2001:db8:9::1 dev d0 expires 200", 0, "2001:db8:9::2", P6, STP_PATH_INTACT);
    step(w, "route cache: a lookup (no change)", "ip route get 198.51.100.9 >/dev/null", 0, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "link down", "ip link set d0 down", 1, "10.9.0.2", P4, STP_PATH_UNUSABLE);
    /* Linux flushes global IPv6 addresses on link down (keep_addr_on_down 0) */
    step(w, "link down (v6: Linux flushed the address)", "", 0, "2001:db8:9::2", P6, STP_PATH_GONE);
    step(w, "link up again + default routes",
         "ip link set d0 up && ip -6 addr add 2001:db8:9::2/64 dev d0 nodad && ip route add default via 10.9.0.1 dev d0 && "
         "ip -6 route add default via 2001:db8:9::1 dev d0",
         1, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "second interface comes up beside", "ip link add d1 type dummy && ip link set d1 up && "
         "ip addr add 10.10.0.2/24 dev d1 && ip -6 addr add 2001:db8:10::2/64 dev d1 nodad",
         1, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "default route moves to d1", "ip route replace default via 10.10.0.1 dev d1", 1, "10.9.0.2", P4, STP_PATH_MOVED);
    step(w, "  same, a connection on d1 is fine", "", 0, "10.10.0.2", P4, STP_PATH_INTACT);
    step(w, "  same, the v6 path did not move", "", 0, "2001:db8:9::2", P6, STP_PATH_INTACT);
    step(w, "default route back to d0", "ip route replace default via 10.9.0.1 dev d0", 1, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "default route deleted", "ip route del default", 1, "10.9.0.2", P4, STP_PATH_UNREACHABLE);
    step(w, "default route back", "ip route add default via 10.9.0.1 dev d0", 1, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "the pinned address removed", "ip addr del 10.9.0.3/24 dev d0", 1, "10.9.0.3", P4, STP_PATH_GONE);
    step(w, "  others unaffected", "", 0, "10.9.0.2", P4, STP_PATH_INTACT);
    step(w, "interface deleted (RTM_DELLINK)", "ip link del d1", 1, "10.10.0.2", P4, STP_PATH_GONE);

    /* IPv6 DAD on a veth pair: tentative, then preferred; then a duplicate */
    sh("ip link add v0 type veth peer name v1 && ip link set v0 up && ip link set v1 up");
    watch(w, 300);
    step(w, "v6 address under DAD (tentative)", "ip -6 addr add 2001:db8:5::2/64 dev v0", 1,
         "2001:db8:5::2", "2001:db8:5::99", STP_PATH_UNUSABLE);
    usleep(2500 * 1000);
    step(w, "DAD done (tentative cleared)", "", 1, "2001:db8:5::2", "2001:db8:5::99", STP_PATH_INTACT);
    sh("ip -6 addr add 2001:db8:6::5/64 dev v1 nodad");
    watch(w, 300);
    /* v1 holds the same address: the copy on v0 fails DAD. The address is
     * still held, usable, on v1 (weak host model): intact. */
    step(w, "duplicate address on v0 (DAD fails)", "ip -6 addr add 2001:db8:6::5/64 dev v0", 1,
         "2001:db8:6::5", "2001:db8:6::99", STP_PATH_INTACT);
    usleep(2500 * 1000);
    {
        cx_nw_addr t[64];
        size_t n = 0;
        bool dad = false;
        cx_ip d = ip("2001:db8:6::5");
        cx_netwatch_addrs(t, 64, &n);
        for (size_t i = 0; i < n && i < 64; i++)
            if (!memcmp(t[i].ip.a, d.a, 16) && (t[i].flags & CX_ADDR_DUPLICATED)) dad = true;
        printf("%-4s %-52s\n", dad ? "ok" : "FAIL", "  the v0 copy is flagged DUPLICATED");
        CHECK(dad);
        /* without the usable copy only the duplicated one is left */
        sh("ip -6 addr del 2001:db8:6::5/64 dev v1");
        watch(w, 300);
        int v = verdict("2001:db8:6::5", "2001:db8:6::99");
        printf("%-4s %-52s %s\n", v == STP_PATH_UNUSABLE ? "ok" : "FAIL", "  only the DAD-failed copy left: unusable", vname[v]);
        CHECK(v == STP_PATH_UNUSABLE);
    }
    watch(w, 300);

    /* cx_stp opens the watcher on its own, and an event marks the
     * association set for a debounced check (net_pending) */
    {
        cx_stp_config cfg;
        memset(&cfg, 0, sizeof cfg);
        cx_stp *s = NULL;
        CHECK(cx_stp_new(&cfg, NULL, NULL, &s) == CX_OK);
        if (s) {
            CHECK(s->nw != NULL);
            CHECK(s->src_period_off);
            sh("ip addr add 10.9.0.44/24 dev d0");
            struct pollfd fds[8];
            size_t n = cx_stp_pollfds(s, fds, 8);
            int r = poll(fds, (nfds_t)n, 700);
            cx_stp_poll(s, fds, n, cx_now());
            printf("%-4s %-52s pollfds=%zu ready=%d net_pending=%d\n", s->net_pending ? "ok" : "FAIL",
                   "cx_stp: watcher fd in pollfds, event -> net_pending", n, r, s->net_pending);
            CHECK(s->net_pending);
            cx_stp_destroy(s);
        }
        cfg.netwatch = -1;
        CHECK(cx_stp_new(&cfg, NULL, NULL, &s) == CX_OK);
        if (s) {
            CHECK(s->nw == NULL && s->cfg.src_period == CX_NETWATCH_FALLBACK);
            printf("%-4s %-52s src_period=%llu ms\n", s->nw == NULL ? "ok" : "FAIL", "cx_stp: netwatch off -> 5 s fallback poll",
                   (unsigned long long)(s->cfg.src_period / 1000000));
            cx_stp_destroy(s);
        }
    }

    /* a pinned source that vanishes: the send fails and is counted */
    {
        sh("ip addr add 10.9.0.4/24 dev d0");
        cx_udp *srv = NULL, *cl = NULL;
        cx_ip any, to = ip("10.9.0.4");
        uint16_t port = 0;
        CHECK(cx_udp_bind(0, &srv) == CX_OK && cx_udp_local(srv, &any, &port) == CX_OK);
        CHECK(cx_udp_open(&to, port, &cl) == CX_OK);
        if (!cl) {                              /* no route to 10.9.0.4: d0 is missing */
            cx_udp_close(srv);
            goto pinned_done;
        }
        cx_udp_send(cl, (const uint8_t *)"hi", 2);
        struct pollfd p = { cx_udp_fd(srv), POLLIN, 0 };
        poll(&p, 1, 1000);
        uint8_t buf[64];
        size_t n;
        cx_udp_meta m;
        CHECK(cx_udp_recv_from(srv, buf, sizeof buf, &n, &m) == CX_OK && m.has_local);
        CHECK(!memcmp(m.local.a, to.a, 16));
        sh("ip addr del 10.9.0.4/24 dev d0");
        uint64_t f0 = cx_udp_source_failures();
        cx_err e = cx_udp_send_from(srv, (const uint8_t *)"x", 1, &m.peer, m.peer_port, &m.local, m.ifindex);
        bool ok = e != CX_OK && cx_udp_source_failures() == f0 + 1;
        printf("%-4s %-52s err=%d failures+%llu\n", ok ? "ok" : "FAIL", "send pinned to a removed address",
               (int)e, (unsigned long long)(cx_udp_source_failures() - f0));
        CHECK(ok);
        cx_udp_close(cl);
        cx_udp_close(srv);
    }
pinned_done:

    cx_netwatch_close(w);
    printf("netns_live: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
