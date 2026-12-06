pub(crate) const CC: crate::stp::CongestionPolicy = crate::stp::CongestionPolicy {
    beta: 0.8,
    recovery_rtts: 9,
    rate_rp: 0.92,
    rate_pg: 1.02,
    rate_gs: 2.0,
    time_pg: 6.0,
    time_gs: 10.0,
    loss_threshold: 2,
    loss_timeout_rtts: 2.0,
    event_guard_rtts: 0.5,
    initial_rate_upps: 100_000_000,
    max_growth_uppsps: 1_000_000_000.0,
    relative_growth_per_rtt: 0.015,
};
pub(crate) const FEC: crate::fec_adapt::AdaptiveFecConfig = crate::fec_adapt::AdaptiveFecConfig {
    eps: 0.5,
    min_loss: 0.005,
    initial_loss: 0.01,
    max_redundancy: 1.0,
    extra_blocks: 1,
    bucket_ns: 1_000_000_000,
    min_packets: 500,
    slot_ns: 60_000_000_000,
    slots: 10,
    window_ns: 600_000_000_000,
};
pub(crate) const ACK: crate::ack::AckPolicy = crate::ack::AckPolicy {
    every_packets: 8,
    max_delay_us: 10_000,
};
