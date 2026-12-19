/*
 * live.c -- liveness (spec 3.16): handshake confirmation, generic probe
 * cadence with idle backoff, keepalives, outage detection with the proof
 * ledger, and the 120 s idle close.
 */
#include <string.h>
#include "stp_internal.h"
#include "stp_tx.h"

#define PROBE_ACTIVE   CX_MS(250)
#define KEEPALIVE_GAP  CX_SEC(5)
#define OUTAGE_MIN     CX_SEC(2)
#define OUTAGE_MAX     CX_SEC(10)

/* Probe deadlines are never more than 4 s apart (Rust 1c567ab): the cap
 * is also the minimum keepalive frequency for UDP/NAT state. */
static const cx_ns idle_ladder[] = {
    CX_MS(250), CX_MS(500), CX_MS(1000), CX_MS(2000), CX_MS(4000), CX_MS(4000)
};
/* Rust stp.rs splitmix64 */
static uint64_t splitmix64(uint64_t x)
{
    uint64_t z = x + 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

/* Rust a3d8208 (probe_sent): each gap is jittered to [3/4, 5/4) of the
 * ladder step by a hash of the send time. The exact ladder is commensurate
 * with periodic burst loss (a 50 ms schedule): once one probe hit a burst,
 * every later one did, and the outage never ended. */
static cx_ns outage_gap(cx_ns step, cx_ns now)
{
    uint64_t half = (uint64_t)step / 2;
    if (half == 0) half = 1;
    return step - step / 4 + (cx_ns)(splitmix64((uint64_t)now) % half);
}

static const cx_ns outage_ladder[] = {
    CX_MS(250), CX_MS(500), CX_MS(1000), CX_MS(2000), CX_MS(3900)
};

/* Outage delay (3.16.2): how long data-space traffic may stay outstanding
 * without new positive ACK progress before the association enters outage.
 * min(10 s, max(2 s, 2*S, S+4*V)) with S, V the raw SRTT and its variance
 * (3.13.1); before the first sample min(10 s, max(2 s, 2*H)) with H the
 * handshake round trip (first ClientHello of the attempt to ServerHello). So a long round
 * trip is not taken for an outage while its answers are still on their way,
 * the first flight included. */
cx_ns stp_live_outage_delay(const stp_assoc *a)
{
    cx_ns d = OUTAGE_MIN;
    if (!a->has_rtt) {
        if (a->hs_rtt > OUTAGE_MAX / 2) return OUTAGE_MAX;
        if (2 * a->hs_rtt > d) d = 2 * a->hs_rtt;
        return d;
    }
    if (2 * a->srtt > d) d = 2 * a->srtt;
    if (a->srtt + 4 * a->rttvar > d) d = a->srtt + 4 * a->rttvar;
    return d < OUTAGE_MAX ? d : OUTAGE_MAX;
}

void stp_live_connected(stp_assoc *a, cx_ns now)
{
    a->last_progress = now;
    a->last_peer = now;
    a->last_data_send = now;
    a->confirm_due = true;
    a->idle_stage = 0;
    a->last_generic = now;
    a->probe_next = now + PROBE_ACTIVE;
    a->outage = a->outage_told = false;
    a->outstanding = false;
    a->ledger_n = 0;
}

static void shorten_generic(stp_assoc *a)
{
    a->idle_stage = 0;
    if (a->probe_next > a->last_generic + PROBE_ACTIVE)
        a->probe_next = a->last_generic + PROBE_ACTIVE;
}

void stp_live_data_sent(stp_assoc *a, int role, uint64_t nonce, cx_ns now)
{
    if (role != STP_ROLE_UPWARD) a->last_data_send = now;  /* 3.16 keepalive gap */
    a->confirm_due = false;
    if (!a->outstanding) {
        a->outstanding = true;
        a->outstanding_since = now > a->last_progress ? now : a->last_progress;
    }
    if (role == STP_ROLE_APP) shorten_generic(a);
    if (role == STP_ROLE_PROBE) a->last_generic = now;
    if (role == STP_ROLE_OUTAGE) {
        if (a->ledger_n == STP_LEDGER) {            /* evict the oldest */
            memmove(a->ledger, a->ledger + 1, sizeof a->ledger[0] * (STP_LEDGER - 1));
            a->ledger_n--;
        }
        a->ledger[a->ledger_n].nonce = nonce;
        a->ledger[a->ledger_n].t = now;
        a->ledger[a->ledger_n].pending = true;
        a->ledger_n++;
    }
}

void stp_live_app_activity(stp_assoc *a, cx_ns now)
{
    (void)now;
    shorten_generic(a);
}

void stp_live_progress(stp_assoc *a, uint64_t nonce, cx_ns now)
{
    a->outstanding = a->data_pending > 0;
    a->outstanding_since = now;
    if (!a->outage) return;
    for (int i = 0; i < a->ledger_n; i++) {
        stp_ledger_ent *e = &a->ledger[i];
        if (e->nonce == nonce && e->pending && now - e->t <= a->proof_age) {
            CX_INFO("stp", "link %u: outage over (probe %llu)", a->link->id,
                    (unsigned long long)nonce);
            a->outage = false;
            a->ledger_n = 0;
            /* 3.16.3: resumption keeps the TU. Generic probes sent while the
             * peer was stalled (current-TU lost, MIN_TU receipted late) are
             * outage loss, not path-MTU evidence: restart the blackhole
             * window so only probes after resumption count (Brevis
             * bad891ffd, the_browser 16e6085). Runs before this ACK's
             * tx_pmtu_ack_done (ack.c receipt -> send.c). */
            a->txs->pm.big_progress = now;
            a->idle_stage = 0;
            a->probe_next = now + PROBE_ACTIVE;
            if (a->link->a == a && !a->link->srv) stp_roam_redial_cancel(a->link);   /* 3.17.4: recovered first */
            return;
        }
    }
}

/* 3.16.2: outage deadlines are serviced "when locally able to send". A
 * probe whose transmit the platform refused (Android blocks a background
 * app's network: sendto fails) was never on the path, so when the platform
 * says sending works again (foreground, unblocked network) that slot is
 * re-attempted now instead of waiting up to 3.9 s for the next one. The
 * ladder itself is unchanged; no extra probe reaches the wire. */
void stp_live_send_ready(stp_assoc *a, cx_ns now)
{
    if (a->state == STP_A_HELLO && a->hs_refused) {     /* a refused HELLO goes now */
        a->hs_refused = false;
        if (a->hs_next > now) a->hs_next = now;
        CX_INFO("stp", "link %u: sending possible again: refused hello re-sent", a->link->id);
        return;
    }
    if (a->state != STP_A_CONNECTED || !a->outage || !a->outage_refused) return;
    a->outage_refused = false;
    if (a->outage_next > now) a->outage_next = now;
    /* the re-attempted probe proves in ~1 RTT; give it that before a redial.
     * This head start exists only on this path. If sends recover without a
     * send_ready call, the next outage probe that is not refused clears
     * outage_refused (live.c outage probe) and the redial, if already due,
     * starts alongside that probe, not after it. */
    if (a->redial_at < now + STP_REDIAL_AFTER_READY) a->redial_at = now + STP_REDIAL_AFTER_READY;
    CX_INFO("stp", "link %u: sending possible again: refused outage probe re-attempted", a->link->id);
}

void stp_live_probe_lost(stp_assoc *a, uint64_t nonce)
{
    (void)nonce;
    shorten_generic(a);                 /* loss withdraws idle backoff */
}

static void send_padding(stp_assoc *a, int role, bool alternate, cx_ns now)
{
    uint16_t tu = stp_tx_tu(a);
    size_t size = tu;
    if (alternate) {
        size = a->alt_big ? tu : CX_STP_TU_MIN_SEND;
        a->alt_big = !a->alt_big;
    }
    (void)stp_send_data(a, a->s->tbuf, 0, size, role, NULL, 0, now);
}

void stp_live_service(stp_assoc *a, cx_ns now)
{
    if (a->state != STP_A_CONNECTED) return;
    if (a->outage_told != a->outage) {     /* told here, never from inside an ACK */
        a->outage_told = a->outage;
        cx_stp_event ev = { .kind = a->outage ? CX_STP_EV_OUTAGE : CX_STP_EV_RECOVERED,
                            .link = a->link->id, .generation = a->gen };
        stp_emit(a->s, &ev);
        if (!stp_alive(a)) return;
    }

    cx_ns act = a->last_progress > a->last_peer ? a->last_progress : a->last_peer;
    if (now - act >= STP_IDLE_CLOSE) {
        CX_INFO("stp", "link %u: idle timeout", a->link->id);
        stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_TIMEOUT);
        return;
    }

    if (!a->outage && a->outstanding && now - a->outstanding_since >= stp_live_outage_delay(a)) {
        CX_INFO("stp", "link %u: outage", a->link->id);
        a->outage = true;
        if (a->txs) tx_pmtu_startup_cancel(a);          /* Rust startup_cancel */
        a->outage_step = 0;
        a->outage_next = now;
        a->outage_at = now;
        a->redial_at = now + STP_OUTAGE_REDIAL;
        a->redial_done = false;
        a->ledger_n = 0;
        cx_ns two = a->has_rtt ? 2 * a->srtt : 0;
        a->proof_age = two > CX_SEC(4) ? two : CX_SEC(4);
        a->proof_rtt = a->has_rtt;
    }
    if (a->outage) {
        /* Entered before any RTT sample: the first sample (a receipt of a
         * probe from this outage) stands in for the pre-outage RTT, else a
         * path slower than 4 s could never prove recovery. This is our
         * reading of 3.16.2: proof_age = max(4 s, 2 * pre-outage mean RTT)
         * leaves the case without a pre-outage RTT open. */
        if (!a->proof_rtt && a->has_rtt) {
            a->proof_rtt = true;
            if (2 * a->srtt > a->proof_age) a->proof_age = 2 * a->srtt;
        }
        for (int i = 0; i < a->ledger_n; i++)
            if (now - a->ledger[i].t > a->proof_age) a->ledger[i].pending = false;
        if (now >= a->outage_next) {
            a->xmit_refused = false;
            send_padding(a, STP_ROLE_OUTAGE, true, now);
            if (!stp_alive(a)) return;
            a->outage_refused = a->xmit_refused;    /* platform refused it: see stp_live_send_ready */
            int st = a->outage_step < 4 ? a->outage_step : 4;
            a->outage_next = now + outage_gap(outage_ladder[st], now);
            a->outage_step++;
        }
        return;
    }

    if (a->confirm_due) {
        send_padding(a, STP_ROLE_KEEPALIVE, false, now);
        if (!stp_alive(a)) return;
    }
    if (now >= a->probe_next) {
        send_padding(a, STP_ROLE_PROBE, true, now);
        if (!stp_alive(a)) return;
        if (stp_tx_has_work(a) || stp_app_outstanding(a)) {
            a->idle_stage = 0;
            a->probe_next = now + PROBE_ACTIVE;
        } else {
            a->probe_next = now + idle_ladder[a->idle_stage];
            if (a->idle_stage < 5) a->idle_stage++;
        }
    }
    if (now - a->last_data_send > KEEPALIVE_GAP)
        send_padding(a, STP_ROLE_KEEPALIVE, false, now);
}

/* 3.17.4: a NAT that gave the flow a new port is invisible to source
 * observation, and the association would stay silent until expiry. Redial
 * when (a) in outage, (b) nothing fresh from the peer for 10 s, (c) the
 * platform lets us send (not a refused probe; the route check is in
 * roam.c), (d) no restart or redial pending; once per outage. Relayed
 * (J4T6) associations are not redialed here: the relay owns the IPv4
 * flow the NAT maps. */
static cx_ns redial_time(const stp_assoc *a)
{
    const stp_link *l = a->link;
    if (a->state != STP_A_CONNECTED || !a->outage || a->redial_done || a->outage_refused ||
        a->via_relay || l->restarting || l->cand || l->a != a || l->srv)
        return STP_NEVER;                       /* a responder never redials */
    cx_ns quiet = a->last_peer + STP_OUTAGE_REDIAL;
    return a->redial_at > quiet ? a->redial_at : quiet;
}

bool stp_live_redial_due(const stp_assoc *a, cx_ns now)
{
    return now >= redial_time(a);
}

cx_ns stp_live_deadline(const stp_assoc *a)
{
    if (a->state != STP_A_CONNECTED) return STP_NEVER;
    if (a->outage_told != a->outage) return 0;
    cx_ns act = a->last_progress > a->last_peer ? a->last_progress : a->last_peer;
    cx_ns d = act + STP_IDLE_CLOSE;
    if (a->outage) {
        if (a->outage_next < d) d = a->outage_next;
        cx_ns r = redial_time(a);
        if (r < d) d = r;
        return d;
    }
    if (a->outstanding && a->outstanding_since + stp_live_outage_delay(a) < d)
        d = a->outstanding_since + stp_live_outage_delay(a);
    if (a->confirm_due) return 0;
    if (a->probe_next < d) d = a->probe_next;
    if (a->last_data_send + KEEPALIVE_GAP + 1 < d) d = a->last_data_send + KEEPALIVE_GAP + 1;
    return d;
}
