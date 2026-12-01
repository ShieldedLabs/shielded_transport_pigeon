//! P4 "seal, then delay the forget": a sealed owner stays known for late loss top-up until k + 2
//! of it is positively acknowledged, a newer message enters its send FIFO, or the cap passes after
//! its latest committed send.
use super::*;
const T: u64 = 10_000_000_000;
const RTT: u64 = 20_000_000;
const HOLD: u64 = P4_FORGET_FLOOR_NS;

struct Tx {
    buf: SendQueues,
    seq: u64,
    now: u64,
}
impl Tx {
    fn new(queues: usize) -> Self {
        let mut buf = SendQueues::new(queues, (1_000_000, 8 << 20, 8 << 20));
        buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, T));
        Self {
            buf,
            seq: 0,
            now: T,
        }
    }
    fn tick(&mut self, now: u64) {
        self.now = now;
        self.buf.set_time(now, RTT);
        self.buf.p4_service(now, HOLD);
    }
    /// Builds one datagram without handing it to UDP.
    fn build(&mut self) -> Option<u64> {
        if !self.buf.has_unsent_data() {
            return None;
        }
        let mut packet = [0; 1200];
        self.buf.fec_prepare_packet(self.seq);
        if self.buf.fill_packet(&mut packet) == 0 {
            return None;
        }
        self.seq += 1;
        Some(self.seq - 1)
    }
    /// The socket accepted the datagram: the attempt is committed and counts as a send.
    fn commit(&mut self, seq: u64, sent: u64) {
        self.buf.p4_on_data_sent(seq, sent);
        self.buf.fec_on_data_committed(seq, sent);
    }
    /// Builds and commits datagrams until nothing is left to send.
    fn pump(&mut self) -> Vec<u64> {
        let mut sent = Vec::new();
        loop {
            self.tick(self.now);
            let Some(seq) = self.build() else {
                return sent;
            };
            self.commit(seq, self.now);
            sent.push(seq);
        }
    }
    fn send(&mut self, queue: usize, bytes: usize) -> Vec<u64> {
        assert!(
            self.buf
                .submit_messages(queue, vec![vec![7; bytes]])
                .is_empty()
        );
        self.pump()
    }
    fn lose(&mut self, seq: u64) {
        self.buf.fec_on_packet_finalized(seq, true);
    }
    fn q(&self, queue: usize) -> &UnreliableSendBuffer {
        &self.buf.queues[queue]
    }
    fn unit(&self, queue: usize) -> &FecSendSlot {
        let q = self.q(queue);
        assert_eq!(q.fec_retained.len(), 1);
        &q.fec_retained.values().next().unwrap().slot
    }
    fn forgets(&self, queue: usize, cause: P4Forget) -> u64 {
        self.q(queue).p4_forgets[cause as usize]
    }
    fn quota(&self, queue: usize) -> (usize, usize) {
        *self.q(queue).retention_quota.used.lock().unwrap()
    }
    fn forgotten(&self, queue: usize) -> bool {
        let q = self.q(queue);
        !q.p4_sealed
            && !q.p4_open
            && q.fec_retained.is_empty()
            && q.fec_send_slot.is_none()
            && q.fec_rescue_package.is_none()
            && q.rescue_ready_count == 0
            && q.p4_lost_tags.is_empty()
            && !q.has_unsent_data()
    }
}

#[test]
fn p4_late_loss_after_seal_adds_one_repair_each() {
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    let q = tx.q(0);
    assert!(
        q.p4_sealed && !q.p4_open && !q.p4_closing,
        "root seals as before"
    );
    let (k, n) = (tx.unit(0).k, tx.unit(0).n);
    assert_eq!(sent.len() as u32, n);
    assert!(n > k && tx.unit(0).next_id == n);
    assert!(!tx.buf.has_unsent_data());
    for (i, &seq) in sent.iter().take(3).enumerate() {
        tx.lose(seq);
        assert!(tx.buf.has_unsent_data());
        assert_eq!(tx.pump().len(), 1, "one repair per loss");
        assert_eq!(tx.unit(0).n, n + i as u32 + 1);
        assert!(tx.q(0).p4_sealed && !tx.q(0).p4_open);
    }
    // Sealing admits no planned work: only losses extend the unit.
    tx.buf.fec_on_packet_finalized(sent[3], false);
    assert!(!tx.buf.has_unsent_data());
}

#[test]
fn p4_forgets_on_k_plus_two_receipts_then_loss_adds_nothing() {
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    let k = tx.unit(0).k as usize;
    assert!(sent.len() >= k + 3);
    assert_eq!(tx.quota(0), (6000, 1));
    for &seq in &sent[..k + 1] {
        tx.buf.fec_on_packet_acked(seq);
    }
    assert_eq!(tx.unit(0).p4_delivered as usize, k + 1);
    assert!(tx.q(0).p4_sealed, "k + 1 receipts keep the owner");
    tx.buf.fec_on_packet_acked(sent[k + 1]);
    assert!(tx.forgotten(0));
    assert_eq!(tx.forgets(0, P4Forget::Delivered), 1);
    assert_eq!(tx.quota(0), (0, 0));
    tx.lose(sent[k + 2]);
    assert!(tx.pump().is_empty(), "a loss after the forget adds nothing");
    assert!(tx.forgotten(0));
}

#[test]
fn p4_forgets_when_every_sent_symbol_is_finalized_without_deficit() {
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    tx.lose(sent[0]);
    let repair = tx.pump();
    assert_eq!(repair.len(), 1);
    for &seq in sent[1..].iter().chain(&repair) {
        assert!(tx.q(0).p4_sealed);
        tx.buf.fec_on_packet_finalized(seq, false);
    }
    assert!(tx.forgotten(0));
    assert_eq!(tx.forgets(0, P4Forget::Finalized), 1);
    assert_eq!(tx.quota(0), (0, 0));
}

#[test]
fn p4_receipt_for_a_tag_declared_lost_counts_once() {
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    tx.lose(sent[0]);
    assert_eq!(tx.pump().len(), 1, "the declared loss is topped up");
    assert_eq!(tx.unit(0).p4_delivered, 0);
    // The late receipt counts although the tag was finalized as lost, and counts once.
    tx.buf.fec_on_packet_acked(sent[0]);
    assert_eq!(tx.unit(0).p4_delivered, 1);
    tx.buf.fec_on_packet_acked(sent[0]);
    assert_eq!(tx.unit(0).p4_delivered, 1);
    // A receipt counts when it arrives, before and regardless of ordered finalization.
    tx.buf.fec_on_packet_acked(sent[1]);
    assert_eq!(tx.unit(0).p4_delivered, 2);
    tx.buf.fec_on_packet_acked(sent[1]);
    tx.buf.fec_on_packet_finalized(sent[1], false);
    tx.buf.fec_on_packet_acked(sent[1]);
    assert_eq!(tx.unit(0).p4_delivered, 2);
    assert!(tx.q(0).p4_sealed);
    // Spurious losses reach k + 2 like any other receipt.
    let k = tx.unit(0).k as usize;
    for &seq in &sent[2..k + 2] {
        tx.lose(seq);
        tx.buf.fec_on_packet_acked(seq);
    }
    assert_eq!(tx.forgets(0, P4Forget::Delivered), 1);
    assert!(tx.pump().is_empty());
    assert!(tx.forgotten(0));
}

#[test]
fn p4_newer_message_on_the_same_queue_forgets_other_queue_does_not() {
    let mut tx = Tx::new(2);
    let a = tx.send(0, 6000);
    assert!(tx.q(0).p4_sealed);
    let b = tx.send(1, 6000);
    assert!(
        tx.q(0).p4_sealed && tx.q(1).p4_sealed,
        "another queue is another FIFO"
    );
    tx.lose(a[0]);
    assert_eq!(tx.pump().len(), 1);
    // Accepting a newer message forgets at once, before any of it is sent.
    assert!(tx.buf.submit_messages(0, vec![vec![9; 6000]]).is_empty());
    assert_eq!(tx.forgets(0, P4Forget::Newer), 1);
    assert!(tx.q(0).fec_retained.is_empty() && !tx.q(0).p4_sealed);
    tx.lose(a[1]);
    let c = tx.pump();
    assert_eq!(c.len(), a.len(), "the forgotten owner gets no repair");
    assert!(tx.q(0).p4_sealed);
    assert_eq!(tx.forgets(1, P4Forget::Newer), 0);
    tx.lose(b[0]);
    tx.lose(c[0]);
    assert_eq!(
        tx.pump().len(),
        2,
        "the newest owner of each queue is still topped up"
    );
}

#[test]
fn p4_message_submitted_before_the_seal_forgets_at_the_seal() {
    let mut tx = Tx::new(1);
    assert!(
        tx.buf
            .submit_messages(0, vec![vec![7; 6000], vec![8; 6000]])
            .is_empty()
    );
    let sent = tx.pump();
    assert_eq!(
        tx.quota(0),
        (6000, 1),
        "only the newest message is retained"
    );
    let first = tx.unit(0).first_seq;
    assert!(first > sent[0]);
    tx.lose(sent[0]);
    assert!(
        tx.pump().is_empty(),
        "the older message was forgotten when it sealed"
    );
    tx.lose(first);
    assert_eq!(tx.pump().len(), 1);
}

#[test]
fn p4_forgets_at_the_cap_after_the_latest_committed_send() {
    assert_eq!(p4_forget_hold_ns(50_000_000, 20_000_000), 250_000_000);
    assert_eq!(p4_forget_hold_ns(410_000_000, 200_000_000), 820_000_000);
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    assert_eq!(tx.buf.p4_forget_deadline(), T + HOLD);
    tx.tick(T + HOLD - 1);
    assert!(tx.q(0).p4_sealed);
    // A committed top-up moves the cap.
    tx.tick(T + 100_000_000);
    tx.lose(sent[0]);
    assert_eq!(tx.pump().len(), 1);
    assert_eq!(tx.buf.p4_forget_deadline(), T + 100_000_000 + HOLD);
    // The cap keeps running without `set_time`, as it must through an outage.
    tx.buf.p4_service(T + 100_000_000 + HOLD - 1, HOLD);
    assert!(tx.q(0).p4_sealed);
    tx.buf.p4_service(T + 100_000_000 + HOLD, HOLD);
    assert!(tx.forgotten(0));
    assert_eq!(tx.forgets(0, P4Forget::Cap), 1);
    assert_eq!(tx.quota(0), (0, 0));
    assert_eq!(tx.buf.p4_forget_deadline(), u64::MAX);
    tx.lose(sent[1]);
    assert!(tx.pump().is_empty());
}

#[test]
fn p4_cap_is_not_refreshed_by_construction_or_refused_sends() {
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    tx.lose(sent[0]);
    tx.lose(sent[1]);
    tx.tick(T + 200_000_000);
    // Built: construction is not a send.
    let refused = tx.build().unwrap();
    assert_eq!(tx.buf.p4_forget_deadline(), T + HOLD);
    // Refused by the local socket: the attempt is committed as a loss, not as a send.
    tx.buf.fec_on_data_committed(refused, T + 200_000_000);
    assert_eq!(tx.buf.p4_forget_deadline(), T + HOLD);
    tx.tick(T + HOLD - 1);
    assert!(tx.q(0).p4_sealed && tx.buf.has_unsent_data());
    tx.tick(T + HOLD);
    assert!(tx.forgotten(0));
    assert_eq!(tx.forgets(0, P4Forget::Cap), 1);
    // The datagram that was already serialized may still leave; it cannot revive the owner.
    tx.commit(refused, T + HOLD);
    tx.buf.fec_on_packet_acked(refused);
    tx.lose(refused);
    assert!(tx.forgotten(0) && tx.pump().is_empty());
}

#[test]
fn p4_forget_cancels_an_active_and_a_pending_repair() {
    for cause in [P4Forget::Delivered, P4Forget::Cap, P4Forget::Newer] {
        let mut tx = Tx::new(1);
        let sent = tx.send(0, 6000);
        let k = tx.unit(0).k as usize;
        for &seq in &sent[..k + 1] {
            tx.buf.fec_on_packet_acked(seq);
        }
        tx.lose(sent[k + 2]);
        tx.lose(sent[k + 3]);
        // One repair is built and the next is pending: the unit is the active encoder.
        let built = tx.build().unwrap();
        let q = tx.q(0);
        assert!(q.fec_rescue_package.is_some() && q.fec_retained.is_empty());
        assert!(q.fec_send_slot.as_ref().is_some_and(|f| f.next_id < f.n));
        assert_eq!(tx.quota(0), (6000, 1));
        match cause {
            P4Forget::Delivered => tx.buf.fec_on_packet_acked(sent[k + 1]),
            P4Forget::Cap => tx.buf.p4_service(T + HOLD, HOLD),
            _ => assert!(tx.buf.submit_messages(0, vec![vec![9; 100]]).is_empty()),
        }
        assert_eq!(tx.forgets(0, cause), 1, "{cause:?}");
        let q = tx.q(0);
        assert!(q.fec_send_slot.is_none() && q.fec_rescue_package.is_none());
        assert!(q.fec_retained.is_empty() && q.rescue_ready_count == 0 && !q.p4_sealed);
        assert_eq!(
            tx.quota(0),
            (0, 0),
            "the cancelled encoder released its source"
        );
        tx.commit(built, tx.now);
        tx.lose(built);
        if cause != P4Forget::Newer {
            assert!(tx.forgotten(0) && tx.pump().is_empty(), "{cause:?}");
        }
    }
    // Pending only: the loss is planned but no repair was built yet.
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    tx.lose(sent[0]);
    assert!(tx.buf.has_unsent_data() && tx.q(0).rescue_ready_count == 1);
    tx.buf.p4_service(T + HOLD, HOLD);
    assert!(tx.forgotten(0) && tx.pump().is_empty());
}

#[test]
fn p4_quota_is_charged_once_per_retained_source() {
    let mut tx = Tx::new(1);
    let sent = tx.send(0, 6000);
    assert_eq!(tx.quota(0), (6000, 1));
    for &seq in &sent[..4] {
        tx.lose(seq);
        assert!(tx.build().is_some());
        assert_eq!(tx.quota(0), (6000, 1), "retained or encoding, one charge");
        tx.pump();
        assert_eq!(tx.quota(0), (6000, 1));
    }
    // A source that does not fit the quota is forgotten at the seal, as before this change.
    let mut tx = Tx::new(1);
    let limit = tx.q(0).retention_quota.byte_limit;
    let hog = tx.q(0).retention_quota.acquire(limit - 5999).unwrap();
    let sent = tx.send(0, 6000);
    assert!(tx.forgotten(0));
    assert_eq!(tx.forgets(0, P4Forget::Quota), 1);
    tx.lose(sent[0]);
    assert!(tx.pump().is_empty());
    drop(hog);
    assert_eq!(tx.quota(0), (0, 0));
}

#[test]
fn p4_closing_the_connection_frees_retained_owners() {
    let mut tx = Tx::new(2);
    let a = tx.send(0, 6000);
    tx.send(1, 9000);
    tx.lose(a[0]);
    assert!(tx.build().is_some());
    let quotas = [
        tx.q(0).retention_quota.clone(),
        tx.q(1).retention_quota.clone(),
    ];
    assert_eq!(*quotas[0].used.lock().unwrap(), (6000, 1));
    assert_eq!(*quotas[1].used.lock().unwrap(), (9000, 1));
    drop(tx);
    for quota in quotas {
        assert_eq!(*quota.used.lock().unwrap(), (0, 0));
        assert_eq!(std::sync::Arc::strong_count(&quota), 1);
    }
}

#[test]
fn p4_segmented_message_releases_finalized_units_and_completes() {
    let mut tx = Tx::new(1);
    assert!(tx.buf.submit_messages(0, vec![vec![7; 8 << 20]]).is_empty());
    let (mut units, mut held, mut sent) = (std::collections::BTreeSet::new(), 0, Vec::new());
    // Receipts trail the sender by 64 datagrams; every 97th datagram is lost.
    loop {
        tx.tick(tx.now + 100_000);
        let Some(seq) = tx.build() else { break };
        tx.commit(seq, tx.now);
        sent.push(seq);
        if let Some(f) = &tx.q(0).fec_send_slot {
            assert!(f.segment.is_some(), "the message is sent as units");
            units.insert(f.first_seq);
        }
        if let Some(old) = seq.checked_sub(64) {
            if old % 97 != 0 {
                tx.buf.fec_on_packet_acked(old);
            }
            tx.buf.fec_on_packet_finalized(old, old % 97 == 0);
        }
        held = held.max(tx.q(0).fec_retained.len());
        assert_eq!(
            tx.quota(0),
            (0, 0),
            "an open root is not charged, as before"
        );
    }
    assert!(units.len() >= 4, "{} units", units.len());
    assert!(
        held >= 1 && held < units.len(),
        "finalized units leave before the seal: {held}"
    );
    // The last unit already has k + 2 receipts when the root seals: nothing is left to hold.
    assert!(tx.forgotten(0), "{:?}", tx.q(0).p4_forgets);
    assert_eq!(tx.forgets(0, P4Forget::Delivered), 1);
    assert_eq!(tx.quota(0), (0, 0));
    assert!(sent.len() > (8 << 20) / 1200);
}

#[test]
fn p4_duplicate_copy_commit_refreshes_the_cap_and_counts_once() {
    let mut tx = Tx::new(1);
    assert!(tx.buf.submit_messages(0, vec![vec![7; 6000]]).is_empty());
    tx.tick(T);
    assert_eq!(tx.build(), Some(0));
    // The datagram is sent twice, as `plan_target_copy` arranges: the copy takes the next
    // sequence number and carries no tags of its own.
    tx.buf.target_dup_pairs.insert(0, [None, None]);
    let anchor = |tx: &Tx| tx.q(0).fec_send_slot.as_ref().unwrap().p4_last_commit_ns;
    tx.commit(0, T + 1_000_000);
    assert_eq!(anchor(&tx), T + 1_000_000);
    tx.buf.fec_prepare_packet(1);
    assert_eq!(
        anchor(&tx),
        T + 1_000_000,
        "building the copy is not a send"
    );
    tx.commit(1, T + 2_000_000);
    assert_eq!(
        anchor(&tx),
        T + 2_000_000,
        "the committed copy is a send of the unit"
    );
    tx.seq = 2;
    tx.pump();
    // Both copies are declared lost; each is then acknowledged late: one symbol, counted once.
    tx.buf.fec_on_packet_finalized(1, true);
    tx.buf.fec_on_packet_finalized(0, true);
    assert_eq!(tx.pump().len(), 1);
    tx.buf.fec_on_packet_acked(1);
    assert_eq!(tx.unit(0).p4_delivered, 1);
    tx.buf.fec_on_packet_acked(0);
    assert_eq!(tx.unit(0).p4_delivered, 1);
}

#[test]
fn p4_outage_tick_still_honours_the_cap() {
    let ConnectionState::Connected(mut state) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T)
    else {
        unreachable!()
    };
    state.RTT_mean = 200;
    assert_eq!(state.p4_forget_hold_ns(), P4_FORGET_FLOOR_NS);
    state.RTT_mean = 2000;
    state.loss_timer.srtt_ns = 200_000_000;
    assert_eq!(
        state.p4_forget_hold_ns(),
        410_000_000 + 400_000_000 + 10_000_000
    );
    let hold = state.p4_forget_hold_ns();
    let mut tx = Tx::new(1);
    tx.buf.target_state = state.target_state.clone();
    let sent = tx.send(0, 6000);
    state.outage.since_ns = Some(T + 1);
    tx.lose(sent[0]);
    prepare_connected_send_tick(&mut state, &mut tx.buf, T + hold - 1);
    assert!(
        tx.q(0).p4_sealed && tx.q(0).fec_now_ns == T,
        "outage: no set_time"
    );
    prepare_connected_send_tick(&mut state, &mut tx.buf, T + hold);
    assert!(tx.forgotten(0));
    assert_eq!(tx.forgets(0, P4Forget::Cap), 1);
}

/// End-of-message tail: `added = max(0, reserve - repairs still planned but not yet sent)`. With
/// no proactive repair planned (N == K) nothing is pending when the last source symbol goes out,
/// so the whole reserve is added: the final source symbol itself is not a pending repair.
#[test]
fn p4_tail_of_a_block_without_proactive_repair_adds_the_whole_reserve() {
    let mut tx = Tx::new(1);
    // 2000 packets/s at 50 ms: three RTTs of sending cover every source symbol of the message.
    crate::target_validation::risk_rate(&tx.buf.target_state, 2_000_000_000, 0, 'A', 50_000_000);
    assert!(tx.buf.submit_messages(0, vec![vec![7; 60_000]]).is_empty());
    let k = loop {
        tx.tick(T);
        let seq = tx.build().unwrap();
        tx.commit(seq, T);
        let f = tx.buf.queues[0].fec_send_slot.as_mut().unwrap();
        if f.next_id + 1 == f.k {
            // The block has no proactive repair planned.
            f.repair_accounting.base_b.iter_mut().for_each(|b| *b = 0);
            f.n = f.k;
            break f.k;
        }
    };
    let (selector, reserve) = {
        let f = tx.q(0).fec_send_slot.as_ref().unwrap();
        let segment = f.repair_accounting.budget.as_ref().unwrap().lock().unwrap();
        let root = segment.root.lock().unwrap();
        assert!(!root.target_tail_applied);
        let selector = tx.buf.fec_adaptive.as_ref().unwrap().target_selector();
        let plan = crate::target_validation::tail_plan(
            &root.target_state,
            root.target_source_symbols as u32,
            0,
            selector,
            root.target_draw,
            root.target_risk.p_base,
        )
        .unwrap();
        assert_eq!(plan.k, k, "the tail covers the whole message");
        (selector, plan.added)
    };
    assert!(selector != 0 && reserve >= 2, "reserve {reserve}");
    // The final source symbol.
    tx.tick(T);
    let seq = tx.build().unwrap();
    tx.commit(seq, T);
    let f = tx.q(0).fec_send_slot.as_ref().unwrap();
    assert_eq!(
        (f.next_id, f.n),
        (k, k + reserve),
        "N == K: the reserve is added in full"
    );
    assert_eq!(
        tx.pump().len() as u32,
        reserve,
        "exactly the tail reserve is sent as repair"
    );
    assert_eq!(tx.unit(0).n, k + reserve);
}

/// The real commit routine: every attempt is committed, but only one the socket accepted is a
/// send of the unit.
#[test]
fn p4_refused_socket_send_is_committed_without_moving_the_cap() {
    let ConnectionState::Connected(mut state) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T)
    else {
        unreachable!()
    };
    let mut tx = Tx::new(1);
    assert!(tx.buf.submit_messages(0, vec![vec![7; 6000]]).is_empty());
    tx.tick(T);
    const MS: u64 = 1_000_000;
    for (time, error, anchor) in [
        (T + MS, Some(55), T),
        (T + 2 * MS, None, T + 2 * MS),
        (T + 3 * MS, Some(55), T + 2 * MS),
        (T + 4 * MS, None, T + 4 * MS),
    ] {
        let seq = state.send_sequence_number;
        let mut packet = [0; 1200];
        tx.buf.fec_prepare_packet(seq);
        let n = tx.buf.fill_packet(&mut packet);
        assert!(n > 0);
        finish_connected_send(
            &mut state,
            &mut tx.buf,
            ConnectedSendKind::Data,
            SendAttempt {
                attempted_at_ns: time,
                error,
            },
            time,
            &packet[..n],
            &packet[..n],
            2,
            None,
        );
        assert_eq!(
            state.send_sequence_number,
            seq + 1,
            "every attempt is committed"
        );
        let f = tx.q(0).fec_send_slot.as_ref().unwrap();
        assert_eq!(
            f.p4_last_commit_ns, anchor,
            "attempt at {time} error {error:?}"
        );
    }
    assert_eq!(state.stats.local_send_drops, 2);
}
