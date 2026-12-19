/* At TU 175 a receiver ACKs every 50 packets or 10 ms, so below about 5000
 * packets/s its ACKs are timer-driven, one feedback page per ACK in
 * round-robin. Crossing a 960-packet page while the old page still repeated
 * reported the new page only every other ACK: those packets waited about
 * 20 ms, past the sender's loss timeout (about SRTT + 1 ms with SRTT the 10 ms
 * ACK delay), and were judged lost and then acknowledged; the spurious loss
 * events cut the rate and a 3 MB message at 175 bytes crawled. Drive the
 * receiver with 3 MB of 175-byte packets at 1600 packets/s, ACK whenever one
 * is due, and check that every packet is in the first ACK due after its
 * arrival (Rust tests/min_tu.rs min_tu_receipts_wait_at_most_one_ack_delay).
 * The sealed send is wrapped (-Wl,--wrap=stp_seal_send) to read each ACK. */
#include <stdio.h>
#include <string.h>
#include "stp_internal.h"

static const uint8_t *last_pt;
static int sent;

cx_err __wrap_stp_seal_send(stp_assoc *a, int space, const uint8_t *pt, size_t ptlen,
                            cx_ns now, uint64_t *n)
{
    (void)a; (void)space; (void)ptlen; (void)now;
    static uint8_t copy[STP_ACK_PT];
    memcpy(copy, pt, STP_ACK_PT);
    last_pt = copy; sent = 1; *n = 0;
    return CX_OK;
}

static uint64_t rd64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}

#define PACKETS (3000000 / 116 + 1000)
static cx_ns arrived[PACKETS];
static unsigned char reported[PACKETS];
static stp_assoc assoc;

int main(void)
{
    stp_assoc *a = &assoc;
    stp_ack_init(a);
    a->state = STP_A_CONNECTED;
    const cx_ns gap = 625000;
    uint64_t next = 0, low = 0, acks = 0;
    cx_ns now = 0, worst = 0;
    while (low < PACKETS) {
        cx_ns arrival = 1000000000 + (cx_ns)next * gap;
        cx_ns due = stp_ack_deadline(a);
        if (next < PACKETS && arrival < due) {
            now = arrival;
            arrived[next] = now;
            stp_ack_record(a, next, 175, false, now);
            next++;
            continue;
        }
        if (due == STP_NEVER) { printf("FAIL no ACK due with receipts unreported\n"); return 1; }
        now = due;
        sent = 0;
        stp_ack_service(a, now);
        if (!sent) { printf("FAIL no ACK sent when due\n"); return 1; }
        uint64_t base = rd64(last_pt), sample = rd64(last_pt + 8);
        for (uint64_t s = low; s < next; s++) {
            if (reported[s]) continue;
            int in = s == sample;
            if (s >= base && s < base + STP_PAGE) {
                uint64_t w = rd64(last_pt + 32 + 8 * ((s - base) / 64));
                in |= (int)(w >> ((s - base) % 64) & 1);
            }
            if (in) { reported[s] = 1; if (now - arrived[s] > worst) worst = now - arrived[s]; }
        }
        while (low < next && reported[low]) low++;
        if (++acks > 100000) { printf("FAIL ACK count\n"); return 1; }
    }
    printf("%d packets at 175 B, %llu ACKs, worst receipt wait %llu us\n", PACKETS,
           (unsigned long long)acks, (unsigned long long)(worst / 1000));
    if (worst > CX_MS(10) + gap + 2) { printf("FAIL a receipt waited past one ACK delay\n"); return 1; }
    printf("ok stp_ack_feedback\n");
    return 0;
}
