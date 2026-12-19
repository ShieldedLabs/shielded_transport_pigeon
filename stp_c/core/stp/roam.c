/*
 * roam.c -- roaming (spec 3.17) with the STP v7 netwatch semantics: a path
 * check runs every src_period, after network events (cx_stp_network_changed
 * / cx_stp_addresses_changed) debounced to 1 s after the last event and at
 * most 3 s after the first, and at once after a send failed with
 * EADDRNOTAVAIL. Each association's path is judged against its pinned
 * source -- the source of its connected socket (one socket per
 * association, so the kernel pins it; V7-8) -- with the verdicts of the
 * Rust netwatch check_path: the address is gone, its interface is down
 * (unusable), the route to the server now leaves through another interface
 * (moved), or the server is unreachable. Only such broken links are
 * retired with Disconnected(NETWORK_CHANGED) and get a fresh handshake to
 * the same peer with a 30 s deadline from scheduling (equality fails); a
 * new address beside the held one (a fresh temporary IPv6 address, a
 * second network coming up) leaves a link alone. A pending initial connect
 * stays one logical request: its hello is rebuilt on a new socket without
 * an event. Event sources: on Linux, macOS and Windows the OS watcher
 * (cx_netwatch.h: rtnetlink address/route/link events, PF_ROUTE + kernel
 * events, iphlpapi notifications; then src_period 0 means no periodic
 * check, and without a watcher the poll is the Rust 5 s fallback); on
 * Android and iOS the app shell's OS callbacks (ConnectivityManager,
 * NWPathMonitor) through cx_stp_network_changed. A dead
 * path behind an unchanged address is left to the outage redial (3.17.4).
 */
#include <string.h>
#include "stp_internal.h"

static bool observe(cx_stp *s, const stp_link *l, cx_ip *src)
{
    if (s->use_pipe) {
        if (!s->pipe.source) return false;
        return s->pipe.source(s->pipe.ctx, &l->ep.host, l->ep.port, src) == CX_OK;
    }
    return cx_route_source(&l->ep.host, l->ep.port, src) == CX_OK;
}

static void restart(stp_link *l, cx_ns now)
{
    stp_roam_redial_cancel(l);                  /* 3.17.4: a restart replaces a redial */
    stp_assoc *a = l->a;
    if (!a) return;
    if (a->state == STP_A_CONNECTED) {
        stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_NETWORK_CHANGED);
        if (l->closed) return;
        l->restarting = true;
        l->restart_deadline = now + STP_RESTART_DL;
        l->origin = now;
    } else {
        /* still handshaking: one logical request, keep its deadlines */
        stp_retire(a, 0, CX_STP_R_NONE);
        if (l->closed) return;
    }
    if (stp_assoc_start(l, now) != CX_OK && !l->closed) {
        /* no socket now: keep trying until the deadline (stp service) */
        CX_WARN("stp", "link %u: restart could not open a socket", l->id);
    }
}

/* 3.17.4 outage redial. live.c decides when (outage, 10 s without the
 * peer, sends not refused, nothing pending, once per outage); here the
 * route check and the attempt: a fresh handshake (same static key, new
 * ephemeral, new UDP socket so a NAT maps it afresh) BESIDE the old
 * association, which stays and keeps its own 120 s expiry. */
void stp_roam_redial(stp_link *l, cx_ns now)
{
    stp_assoc *a = l->a;
    a->redial_done = true;                      /* at most one per outage */
    cx_ip src;
    if (!observe(l->s, l, &src)) {              /* no source for the peer: not now */
        a->redial_done = false;
        a->redial_at = now + STP_SRC_PERIOD;
        return;
    }
    CX_INFO("stp", "link %u: outage, peer silent %llu ms: redialing", l->id,
            (unsigned long long)((now - a->last_peer) / 1000000));
    if (stp_assoc_start_cand(l, now) != CX_OK)
        CX_WARN("stp", "link %u: redial attempt could not start", l->id);
    else if (l->cand && l->cand->hs_refused)
        stp_roam_redial_refused(l);
}

/* The platform refused the attempt's HELLO (3.17.4 (c) no longer holds):
 * drop the attempt and give the redial back, so that it starts again once
 * sending works and does not spend the outage's one redial, nor retransmit
 * refused HELLOs for 30 s. After stp_live_send_ready the probe goes 2 s
 * first; when sends recover without send_ready, the redial starts alongside
 * the next outage probe that is not refused. */
void stp_roam_redial_refused(stp_link *l)
{
    stp_assoc *a = l->a;
    CX_INFO("stp", "link %u: redial HELLO refused by the platform", l->id);
    stp_roam_redial_cancel(l);
    if (!a || a->state != STP_A_CONNECTED) return;
    a->redial_done = false;
    a->outage_refused = true;
}

/* The old association recovered, ended, or a restart replaces the redial. */
void stp_roam_redial_cancel(stp_link *l)
{
    if (!l->cand) return;
    CX_INFO("stp", "link %u: redial attempt cancelled", l->id);
    stp_retire(l->cand, 0, CX_STP_R_NONE);      /* silent */
}

/* An attempt hit its 30 s deadline: another (same redial) while the old
 * association lives and is still in outage. */
void stp_roam_redial_expired(stp_link *l, cx_ns now)
{
    stp_retire(l->cand, 0, CX_STP_R_NONE);
    stp_assoc *a = l->a;
    if (l->closed || !a || a->state != STP_A_CONNECTED || !a->outage) return;
    cx_ip src;
    if (!observe(l->s, l, &src)) {              /* no route now: retry via live.c */
        CX_INFO("stp", "link %u: redial attempt expired, no route: waiting", l->id);
        a->redial_done = false;                 /* same redial, resumed later */
        a->redial_at = now + STP_SRC_PERIOD;
        return;
    }
    CX_INFO("stp", "link %u: redial attempt expired: another", l->id);
    if (stp_assoc_start_cand(l, now) != CX_OK)
        CX_WARN("stp", "link %u: redial attempt could not start", l->id);
    else if (l->cand && l->cand->hs_refused)
        stp_roam_redial_refused(l);
}

/* An attempt completed: it becomes the link's association and the old one
 * ends as network-changed, so the session resumes (4.6.1). */
void stp_roam_redial_won(stp_link *l)
{
    stp_assoc *old = l->a, *c = l->cand;
    l->cand = NULL;
    l->a = c;
    CX_INFO("stp", "link %u: %s: gen %u replaces gen %u", l->id,
            c->migrated ? "pqIK3 self-migration connected" : "redial connected", c->gen, old ? old->gen : 0);
    /* a pqIK3 self-migration's successor: the old one ends REPLACED */
    if (old) stp_retire(old, CX_STP_EV_DISCONNECTED, c->migrated ? CX_STP_R_REPLACED : CX_STP_R_NETWORK_CHANGED);
    if (!l->closed) stp_roam_baseline(l);
}

void stp_roam_baseline(stp_link *l)
{
    l->src_has = observe(l->s, l, &l->src);
}

static bool ip_eq(const cx_ip *a, const cx_ip *b) { return memcmp(a->a, b->a, 16) == 0; }

static bool ip_unspecified(const cx_ip *ip)
{
    static const uint8_t z[16];
    return !memcmp(ip->a, z, 16) || (cx_ip_is_v4mapped(ip) && !memcmp(ip->a + 12, z, 4));
}

static bool ip_loopback(const cx_ip *ip)
{
    static const uint8_t one[16] = { [15] = 1 };
    return cx_ip_is_v4mapped(ip) ? ip->a[12] == 127 : !memcmp(ip->a, one, 16);
}

static bool ip_link_local(const cx_ip *ip)
{
    return cx_ip_is_v4mapped(ip) ? ip->a[12] == 169 && ip->a[13] == 254
                                 : ip->a[0] == 0xfe && (ip->a[1] & 0xc0) == 0x80;
}

int stp_roam_check_path(const cx_ip *local, const cx_ip *peer, const cx_local_addr *tab,
                        size_t n, bool tab_ok, cx_err route, const cx_ip *route_src)
{
    if (ip_loopback(peer) || ip_loopback(local) || ip_unspecified(local)) return STP_PATH_INTACT;
    const cx_local_addr *held = NULL;
    if (tab_ok) {
        for (size_t i = 0; i < n; i++)          /* prefer a usable copy (weak host model) */
            if (ip_eq(&tab[i].ip, local) && (!held || (!held->usable && tab[i].usable))) held = &tab[i];
        if (!held) return STP_PATH_GONE;
        if (!held->usable) return STP_PATH_UNUSABLE;
    }
    if (ip_link_local(peer)) return STP_PATH_INTACT;
    if (route == CX_E_NOTFOUND) return STP_PATH_UNREACHABLE;
    if (route != CX_OK) return STP_PATH_INTACT;  /* a failed lookup is no evidence */
    if (ip_eq(route_src, local)) return STP_PATH_INTACT;
    if (!tab_ok) return STP_PATH_MOVED;          /* no table: a changed source is all we know */
    uint32_t route_if = 0;
    for (size_t i = 0; i < n; i++) {
        if (ip_eq(&tab[i].ip, peer)) return STP_PATH_INTACT;     /* a local peer: loopback */
        if (!route_if && ip_eq(&tab[i].ip, route_src)) route_if = tab[i].ifindex;
    }
    if (!route_if || route_if == held->ifindex) return STP_PATH_INTACT;
    for (size_t i = 0; i < n; i++)
        if (ip_eq(&tab[i].ip, local) && tab[i].ifindex == route_if) return STP_PATH_INTACT;
    return STP_PATH_MOVED;
}

static const char *const verdict_name[] = {
    "intact", "local address gone", "local address unusable (interface down)",
    "route moved to another interface", "server unreachable",
};

/* The association's pinned source: its connected socket's own address
 * (V7-8), else the baseline observed at its start (pipe, J4T6 relay). */
static bool pinned_source(const cx_stp *s, const stp_link *l, cx_ip *src)
{
    const stp_assoc *a = l->a;
    if (!s->use_pipe && a->udp && !a->via_relay && cx_udp_local(a->udp, src, NULL) == CX_OK) return true;
    if (!l->src_has) return false;
    *src = l->src;
    return true;
}

#define ROAM_ADDRS_MAX 64

void stp_roam_service(cx_stp *s, cx_ns now)
{
    uint64_t fails = s->use_pipe ? 0 : cx_udp_source_failures();
    bool fail = fails != s->src_fail_seen;
    bool due = s->net_pending &&
               (now >= s->net_last + STP_NET_QUIET || now >= s->net_first + STP_NET_CAP);
    if (!fail && !due && now < s->src_next) return;
    if (fail || due) {
        CX_INFO("stp", "path check: %s", fail ? "send refused: source address not available"
                                              : "network changed");
        s->net_pending = false;
    }
    s->src_fail_seen = fails;
    atomic_fetch_add_explicit(&s->ctr.network_checks, 1, memory_order_relaxed);
    s->src_next = s->src_period_off ? STP_NEVER : now + s->cfg.src_period;

    cx_local_addr tab[ROAM_ADDRS_MAX];
    size_t n = 0;
    bool tab_ok = false;
    bool any = false;
    for (stp_link *l = s->links; l; l = l->next) {
        if (l->closed || !l->a) continue;
        cx_ip local;
        if (!pinned_source(s, l, &local)) continue;  /* no pinned source: nothing to judge */
        if (!any) {                                 /* one table for this pass */
            any = true;
            if (s->use_pipe) tab_ok = s->pipe.addrs && s->pipe.addrs(s->pipe.ctx, tab, ROAM_ADDRS_MAX, &n) == CX_OK;
            else tab_ok = cx_local_addrs(tab, ROAM_ADDRS_MAX, &n) == CX_OK;
            if (tab_ok && n == ROAM_ADDRS_MAX) tab_ok = false;  /* truncated: unknown */
        }
        cx_ip rsrc;
        cx_err route;
        if (s->use_pipe) route = s->pipe.source ? s->pipe.source(s->pipe.ctx, &l->ep.host, l->ep.port, &rsrc) : CX_E_IO;
        else route = cx_route_lookup(&l->ep.host, l->ep.port, &rsrc);
        int v = stp_roam_check_path(&local, &l->ep.host, tab, n, tab_ok, route, &rsrc);
        if (v == STP_PATH_INTACT) continue;
        CX_INFO("stp", "link %u: path broken (%s): restarting", l->id, verdict_name[v]);
        atomic_fetch_add_explicit(&s->ctr.network_teardowns, 1, memory_order_relaxed);
        restart(l, now);                        /* the new association takes a new baseline */
    }
}

cx_ns stp_roam_deadline(const cx_stp *s)
{
    if (!s->use_pipe && cx_udp_source_failures() != s->src_fail_seen) return 0;
    cx_ns d = STP_NEVER;
    for (const stp_link *l = s->links; l; l = l->next)
        if (!l->closed && l->a) { d = s->src_next; break; }
    if (s->net_pending) {
        cx_ns e = s->net_last + STP_NET_QUIET, c = s->net_first + STP_NET_CAP;
        if (c < e) e = c;
        if (e < d) d = e;
    }
    return d;
}
