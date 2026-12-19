/*
 * relay.c -- STP over a J4T6 relay (cx_j4t6.h; policy: cx_stp.h j4t6_mode).
 * One relay client per cx_stp, opened when the first association or a
 * relay listener (cx_stp_listen_config.relay) needs it and closed when
 * nothing uses it any more. Each relayed association binds its own inner
 * UDP port; the relay client demultiplexes inbound datagrams into one queue
 * per port. The handshake of a relayed association starts when the relay is
 * BOUND (no ClientHello is lost to a pending BIND); the 30 s attempt expiry
 * still counts from the connect and ends in RELAY_FAILED. When the relay
 * address changes (failover to another relay, a new token after RESERVED)
 * connected associations are retired as NETWORK_CHANGED followed by a fresh
 * association, like a roaming restart (3.17.1).
 */
#include <string.h>
#include "stp_internal.h"

static bool global6(const cx_ip *ip)
{
    return !cx_ip_is_v4mapped(ip) && (ip->a[0] & 0xe0) == 0x20;
}

bool stp_relay_wanted(const cx_stp *s, const stp_link *l)
{
    if (s->use_pipe || s->cfg.j4t6_mode == 0 || !global6(&l->ep.host)) return false;
    if (s->cfg.j4t6_mode == 2) return true;
    /* No IPv6 route, or one only from a ULA or link-local source: a Wi-Fi
     * whose global prefix expired keeps the router's default route and its
     * ULA addresses, and a global peer never answers a ULA source. */
    cx_ip src;
    return cx_route_source(&l->ep.host, l->ep.port, &src) != CX_OK || !global6(&src);
}

cx_err stp_relay_open(cx_stp *s, cx_ns now)
{
    if (s->relay) return CX_OK;
    cx_err e = cx_j4t6_open(s->cfg.j4t6, now, &s->relay);
    if (e != CX_OK) {
        CX_WARN("stp", "j4t6 relay open failed: %s", cx_err_name(e));
        s->relay = NULL;
        return e;
    }
    s->relay_epoch = 0;
    CX_INFO("stp", "j4t6 relay opened");
    return CX_OK;
}

cx_err stp_relay_attach(stp_assoc *a, cx_ns now)
{
    cx_stp *s = a->s;
    if (stp_relay_open(s, now) != CX_OK) return CX_E_UNSUPPORTED;
    uint16_t port = 0;
    cx_err e = cx_j4t6_bind(s->relay, 0, &port);
    if (e != CX_OK) {
        CX_WARN("stp", "j4t6 inner port: %s", cx_err_name(e));
        return CX_E_UNSUPPORTED;
    }
    a->via_relay = true;
    a->relay_port = port;
    a->relay_wait = true;
    a->state = STP_A_HELLO;
    if (cx_j4t6_address(s->relay, NULL)) {
        a->relay_wait = false;
        return stp_hs_begin(a, now);
    }
    return CX_OK;
}

void stp_relay_release(stp_assoc *a)
{
    if (a->via_relay && a->s->relay) cx_j4t6_unbind(a->s->relay, a->relay_port);
    a->via_relay = false;
}

cx_err stp_relay_send(stp_assoc *a, const uint8_t *p, size_t n)
{
    cx_stp *s = a->s;
    if (!s->relay || a->relay_wait) return CX_E_CLOSED;
    const stp_link *l = a->link;
    return cx_j4t6_send_to(s->relay, a->relay_port, &l->ep.host, l->ep.port, p, n, 0);
}

static void restart(stp_link *l, cx_ns now)
{
    stp_assoc *a = l->a;
    stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_NETWORK_CHANGED);
    if (l->closed) return;
    l->restarting = true;
    l->restart_deadline = now + STP_RESTART_DL;
    l->origin = now;
    l->retry_next = now;                        /* link_service restarts */
}

/* Delivers the queued datagrams of every relayed association; starts the
 * handshakes that waited for BOUND. Returns the datagrams delivered. */
static size_t deliver(cx_stp *s, cx_ns now)
{
    size_t got = 0;
    for (stp_link *l = s->links; l; l = l->next) {
        for (;;) {
            stp_assoc *a = l->a;
            if (l->closed || !a || !a->via_relay || !stp_alive(a)) break;
            if (a->relay_wait) {
                a->relay_wait = false;
                if (stp_hs_begin(a, now) != CX_OK) {
                    stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_RELAY_FAILED);
                    break;
                }
            }
            size_t n = 0;
            cx_ip src;
            uint16_t sport = 0;
            cx_err e = cx_j4t6_recv_from(s->relay, a->relay_port, s->rbuf, sizeof s->rbuf,
                                         &n, &src, &sport, NULL);
            if (e == CX_E_TOO_LARGE) continue;
            if (e != CX_OK) break;
            got++;
            if (sport != l->ep.port || memcmp(src.a, l->ep.host.a, 16) != 0) continue;
            stp_input(a, s->rbuf, n, 0, now);  /* tunnelled: no IP ECN */
        }
    }
    return got;
}

void stp_relay_poll(cx_stp *s, cx_ns now)
{
    if (!s->relay) return;
    /* A relay listener's queue is drained by the server pass after this:
     * one bounded read then, so its queue is not overrun in one poll. */
    bool srv = s->srv && stp_srv_relay_port(s);
    for (int round = 0; round < 64; round++) {
        cx_j4t6_service(s->relay, now, srv ? 512 : 1024);
        if (!cx_j4t6_address(s->relay, NULL)) break;
        uint64_t ep = cx_j4t6_epoch(s->relay);
        if (ep != s->relay_epoch) {
            if (s->relay_epoch) {
                CX_WARN("stp", "j4t6 relay address changed: restarting relayed associations");
                for (stp_link *l = s->links; l; l = l->next)
                    if (!l->closed && l->a && l->a->via_relay && stp_alive(l->a) &&
                        l->a->state == STP_A_CONNECTED)
                        restart(l, now);
            }
            s->relay_epoch = ep;
        }
        size_t got = deliver(s, now);
        if (srv || (!got && !cx_j4t6_more(s->relay))) break;
    }
}

void stp_relay_wait_service(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    if (l->restarting && now >= l->restart_deadline) {
        stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_RECONNECT_FAILED);
    } else if (now - l->origin > STP_HS_EXPIRE) {
        cx_j4t6_reason why = cx_j4t6_reason_get(a->s->relay, NULL);
        CX_WARN("stp", "j4t6 relay not bound within 30 s (%s)", cx_j4t6_reason_name(why));
        stp_retire(a, CX_STP_EV_CONNECT_FAILED,
                   l->restarting ? CX_STP_R_RECONNECT_FAILED : CX_STP_R_RELAY_FAILED);
    }
}

cx_ns stp_relay_deadline(const cx_stp *s)
{
    if (!s->relay) return STP_NEVER;
    if (cx_j4t6_more(s->relay)) return 0;       /* datagrams left: poll now */
    cx_ns d = cx_j4t6_next_deadline(s->relay);
    return d < STP_NEVER ? d : STP_NEVER;
}

int stp_relay_fd(const cx_stp *s)
{
    return s->relay ? cx_j4t6_fd(s->relay) : -1;
}

void stp_relay_sweep(cx_stp *s)
{
    if (!s->relay) return;
    if (s->srv && stp_srv_relay_port(s)) return;
    for (const stp_link *l = s->links; l; l = l->next)
        if (!l->closed && (l->restarting || (l->a && l->a->via_relay))) return;
    if (s->zombies) return;                     /* their ports unbind when freed */
    cx_j4t6_close(s->relay);
    s->relay = NULL;
    CX_INFO("stp", "j4t6 relay closed (unused)");
}

bool cx_stp_relay_address(const cx_stp *s, cx_ip *address)
{
    return s && s->relay && cx_j4t6_address(s->relay, address);
}
