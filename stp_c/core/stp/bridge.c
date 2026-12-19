/*
 * bridge.c -- STP over the I4T6 bridge (cx_i4t6.h policy). One bridge per
 * cx_stp, opened when the first association needs it and closed when none
 * uses it any more (its last leased address is kept and reclaimed on the
 * next open). Each bridged association owns one inner UDP port; inbound
 * datagrams are demultiplexed by that port. The handshake of a bridged
 * association starts when the bridge is READY (no ClientHello is lost to a
 * pending allocation); the 30 s attempt expiry still counts from the
 * connect. A failed bridge fails waiting attempts with BRIDGE_FAILED and
 * retires connected associations as NETWORK_CHANGED followed by a fresh
 * association (a new allocation), like a roaming restart (3.17.1).
 */
#include <string.h>
#include "stp_internal.h"

static bool global6(const cx_ip *ip)
{
    return !cx_ip_is_v4mapped(ip) && (ip->a[0] & 0xe0) == 0x20;
}

bool stp_br_wanted(const cx_stp *s, const stp_link *l)
{
    if (s->use_pipe || s->cfg.i4t6_mode == 0 || !global6(&l->ep.host)) return false;
    if (s->cfg.i4t6_mode == 2) return true;
    if (!s->cfg.i4t6) return false;            /* auto without a broker */
    /* No IPv6 route, or one only from a ULA or link-local source: a Wi-Fi
     * whose global prefix expired keeps the router's default route and its
     * ULA addresses, and a global peer never answers a ULA source. */
    cx_ip src;
    return cx_route_source(&l->ep.host, l->ep.port, &src) != CX_OK || !global6(&src);
}

static bool port_used(const cx_stp *s, uint16_t port)
{
    for (const stp_link *l = s->links; l; l = l->next)
        if (l->a && l->a->via_br && l->a->br_port == port) return true;
    return false;
}

cx_err stp_br_attach(stp_assoc *a, cx_ns now)
{
    cx_stp *s = a->s;
    if (!s->cfg.i4t6) return CX_E_UNSUPPORTED;
    if (s->br && cx_i4t6_state_get(s->br, NULL) == CX_I4T6_FAILED) {
        cx_i4t6_close(s->br);
        s->br = NULL;
    }
    if (!s->br) {
        cx_i4t6_config c = *s->cfg.i4t6;
        if (s->br_has_claim) {
            c.have_claim = true;
            memcpy(c.claim, s->br_claim, 16);
        }
        cx_err e = cx_i4t6_open(&c, now, &s->br);
        cx_wipe(&c, sizeof c);
        if (e != CX_OK) {
            CX_WARN("stp", "i4t6 bridge open failed: %s", cx_err_name(e));
            s->br = NULL;
            return CX_E_UNSUPPORTED;
        }
        CX_INFO("stp", "i4t6 bridge opened");
    }
    uint16_t port = 0;
    for (int i = 0; i < 64 && !port; i++) {
        uint8_t r[2];
        if (cx_random(r, 2) != 0) return CX_E_CRYPTO;
        uint16_t p = (uint16_t)(49152 + (((unsigned)r[0] << 8 | r[1]) % 16384));
        if (!port_used(s, p)) port = p;
    }
    if (!port) return CX_E_UNSUPPORTED;
    a->via_br = true;
    a->br_port = port;
    a->br_wait = true;
    a->state = STP_A_HELLO;
    if (cx_i4t6_state_get(s->br, NULL) == CX_I4T6_READY) {
        a->br_wait = false;
        return stp_hs_begin(a, now);
    }
    return CX_OK;
}

cx_err stp_br_send(stp_assoc *a, const uint8_t *p, size_t n)
{
    cx_stp *s = a->s;
    if (!s->br || a->br_wait) return CX_E_CLOSED;
    const stp_link *l = a->link;
    return cx_i4t6_send(s->br, a->br_port, &l->ep.host, l->ep.port, p, n);
}

static void restart_after_failure(stp_link *l, cx_ns now)
{
    stp_assoc *a = l->a;
    if (a->state == STP_A_CONNECTED) {
        stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_NETWORK_CHANGED);
        if (l->closed) return;
        l->restarting = true;
        l->restart_deadline = now + STP_RESTART_DL;
        l->origin = now;
        l->retry_next = now;                    /* link_service restarts */
    } else {
        stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_BRIDGE_FAILED);
    }
}

void stp_br_poll(cx_stp *s, cx_ns now)
{
    if (!s->br) return;
    cx_err why = CX_OK;
    /* The bridge reads at most 256 datagrams per service and its socket
     * batches with recvmmsg: repeat until a round yields nothing, so no
     * datagram waits in a buffer while the fd polls empty. */
    for (int round = 0; round < 64; round++) {
        cx_i4t6_service(s->br, now);
        if (cx_i4t6_state_get(s->br, &why) != CX_I4T6_READY) break;
        if (!s->br_has_claim) {
            memcpy(s->br_claim, cx_i4t6_address(s->br), 16);
            s->br_has_claim = true;
        }
        size_t got = 0;
        for (stp_link *l = s->links; l; l = l->next) {
            for (;;) {
                stp_assoc *a = l->a;
                if (l->closed || !a || !a->via_br || !stp_alive(a)) break;
                if (a->br_wait) {
                    a->br_wait = false;
                    if (stp_hs_begin(a, now) != CX_OK) {
                        stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_BRIDGE_FAILED);
                        break;
                    }
                }
                size_t n = 0;
                cx_ip src;
                uint16_t sport = 0;
                cx_err e = cx_i4t6_recv(s->br, a->br_port, s->rbuf, sizeof s->rbuf,
                                        &n, &src, &sport);
                if (e == CX_E_TOO_LARGE) continue;
                if (e != CX_OK) break;
                got++;
                if (sport != l->ep.port || memcmp(src.a, l->ep.host.a, 16) != 0) continue;
                stp_input(a, s->rbuf, n, 0, now);  /* tunnelled: no IP ECN */
            }
        }
        if (!got) break;
    }
    if (cx_i4t6_state_get(s->br, &why) != CX_I4T6_FAILED) return;
    CX_WARN("stp", "i4t6 bridge failed: %s (broker status %u)", cx_err_name(why),
            cx_i4t6_broker_status(s->br));
    for (stp_link *l = s->links; l; l = l->next)
        if (!l->closed && l->a && l->a->via_br && stp_alive(l->a))
            restart_after_failure(l, now);
    cx_i4t6_close(s->br);
    s->br = NULL;
    /* a rejected/expired claim is not retried: allocate fresh next time */
    s->br_has_claim = false;
}

void stp_br_wait_service(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    if (l->restarting && now >= l->restart_deadline) {
        stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_RECONNECT_FAILED);
    } else if (now - l->origin > STP_HS_EXPIRE) {
        stp_retire(a, CX_STP_EV_CONNECT_FAILED,
                   l->restarting ? CX_STP_R_RECONNECT_FAILED : CX_STP_R_BRIDGE_FAILED);
    }
}

cx_ns stp_br_deadline(const cx_stp *s)
{
    if (!s->br) return STP_NEVER;
    cx_ns d = cx_i4t6_next_deadline(s->br);
    return d ? d : 0;                           /* 0 here: failed, poll now */
}

int stp_br_fd(const cx_stp *s)
{
    return s->br ? cx_i4t6_fd(s->br) : -1;
}

void stp_br_sweep(cx_stp *s)
{
    if (!s->br) return;
    for (const stp_link *l = s->links; l; l = l->next)
        if (!l->closed && (l->restarting || (l->a && l->a->via_br))) return;
    cx_i4t6_close(s->br);
    s->br = NULL;
    CX_INFO("stp", "i4t6 bridge closed (unused)");
}
