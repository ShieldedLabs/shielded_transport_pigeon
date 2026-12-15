//! Receive-maximum interop client for the Brevis stp_sink (Cursus magic2).
//!
//!   receive_maximum_interop send ADDRESS [LOCAL_PORT]
//!     sends 800, 1200 (one Whole frame), 600 and 20000 (fragmented) bytes, 1 s
//!     apart; a sink whose receive maximum is 1000 should print 800 and 600 only
//!     and drop the association on the 20000.
//!   receive_maximum_interop recv ADDRESS [LOCAL_PORT]
//!     lowers this side's maximum to 50 after Connected, sends 10 bytes to a
//!     `reply` sink (its ~85-byte reply is over 50: withheld), then raises the
//!     maximum to 1000 (a later message would be admitted; the withheld reply is
//!     not recovered). RM_FIRST=N overrides the 50.
//!
//! ADDRESS is `[ip]:port:magic1:key` (stp_sink prints `cursus:ip:port:magic1:key/`).
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::time::{Duration, Instant};

const CURSUS_STP_MAGIC2: u64 = 0xD664_7F91_5C39_4A7C;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args[1].clone();
    let address = STPAddress::parse(&args[2]).expect("ADDRESS");
    let port = args.get(3).map_or(0, |p| p.parse().unwrap());
    let key =
        new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    let (mut pump, mut ep) = new_pump_with_options(
        vec![key],
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        1 << 20,
        NetworkThreadOptions {
            application_protocols: vec![CURSUS_STP_MAGIC2],
            ..Default::default()
        },
    );
    let start = Instant::now();
    let log = |s: String| println!("{:6} ms {s}", start.elapsed().as_millis());
    let mut step = |pump: &mut Pump, ep: &mut LockfreeEndpoint, d: Duration| {
        let until = Instant::now() + d;
        let mut events = Vec::new();
        while Instant::now() < until {
            pump.run_for(Duration::from_millis(5));
            while let Some(e) = ep.try_recv() {
                events.push(e);
            }
        }
        events
    };
    assert!(ep.try_connect(address));
    let mut hash = None;
    let mut peer = None;
    for e in step(&mut pump, &mut ep, Duration::from_millis(1000)) {
        if let Event::Connected {
            peer: p,
            handshake_hash,
            ..
        } = e
        {
            log(format!("connected {p:?}"));
            (peer, hash) = (Some(p), Some(handshake_hash));
        }
    }
    let (peer, hash) = (peer.expect("not connected"), hash.unwrap());
    let report = |events: Vec<Event>| {
        for e in events {
            match e {
                Event::Message { data, .. } => log(format!(
                    "message len={} {:?}",
                    data.len(),
                    String::from_utf8_lossy(&data)
                )),
                Event::Disconnected { reason, .. } => log(format!("disconnected {reason:?}")),
                Event::ReceiveMaximum { bytes, result, .. } => {
                    log(format!("receive maximum {bytes}: {result:?}"))
                }
                _ => {}
            }
        }
    };
    if mode == "send" {
        for len in [800usize, 1200, 600, 20000] {
            let mut m = vec![b'x'; len];
            assert!(ep.try_send(peer, 0, Dscp::BestEffort, &mut m));
            log(format!("sent {len}"));
            report(step(&mut pump, &mut ep, Duration::from_millis(1000)));
        }
        report(step(&mut pump, &mut ep, Duration::from_secs(12)));
    } else {
        let first = std::env::var("RM_FIRST").map_or(50, |v| v.parse().unwrap());
        assert!(ep.try_set_receive_maximum(peer, hash, first, 1));
        let mut m = vec![b'q'; 10];
        assert!(ep.try_send(peer, 0, Dscp::BestEffort, &mut m));
        log(format!("sent 10, maximum {first}"));
        report(step(&mut pump, &mut ep, Duration::from_secs(2)));
        assert!(ep.try_set_receive_maximum(peer, hash, 1000, 2));
        log("raised to 1000".into());
        report(step(&mut pump, &mut ep, Duration::from_secs(3)));
    }
}
