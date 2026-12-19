# stp_sim: a simulated network link on one host

stp_sim puts two network namespaces, **A** and **B**, on either side of a simulated link and
runs your processes in them. Every IP packet between A and B (UDP, TCP, ICMP) goes through one
simulated bottleneck per direction. That bottleneck has a set rate, queue depth, delay, jitter
and MTU. Both ends run the real kernel stack, so STP, a real TCP bulk flow (with its own
congestion control) and anything else you start all share that one queue.

The only losses are tail drops at a full queue and packets too big for the MTU. There is no
random loss, and no option to add any.

```
./build.sh          # gcc, C11, libc + Linux headers only; needs root to run
./stp_sim --link 'rate=150M delay=20ms jitter=5ms queue=50ms mtu=1500' \
          --b-bg 'interop_bin/rust_peer s 7001 7002 1 60000' \
          --a    'sleep 0.5; interop_bin/rust_peer c 7002 7001 34000000'
```

## How it works

```
 namespace A                     namespace M (private)                     namespace B
 stpA fd53:7000::a  ==netkit==  "a" --AF_PACKET--> [ link a->b ] --AF_PACKET--> "b"  ==netkit==  stpB fd53:7000::b
      10.53.0.1                      <-------------- [ link b->a ] <-----------         10.53.0.2
```

- A and B are fresh network namespaces. Each has `lo` and one L3 device: `stpA` in A, `stpB`
  in B. Their addresses are `fd53:7000::a/64` and `10.53.0.1/24` in A, `fd53:7000::b/64` and
  `10.53.0.2/24` in B.
- Each device is one end of a **netkit** pair: an L3 device pair, built into Linux 6.7 and
  later (`CONFIG_NETKIT`). The other end lives in a third private namespace, M. stp_sim reads
  packets there with AF_PACKET sockets (batched `recvmmsg`), simulates the link and delivers
  them out of the other device (batched `sendmmsg`). M has no addresses, has IPv6 disabled and
  does not forward, so its own stack silently drops its copy of each packet.
- Segmentation and checksum offloads are switched off on stpA and stpB. The link sees packets
  of MTU size with complete checksums, as on a real wire.
- *Why not TUN:* the first design used TUN devices. The kernel running on the development host
  has no loadable `tun` (or `veth`) module, while netkit is built in. netkit gives the same
  thing: L3 packets between two real stacks, intercepted in userspace. It also allows
  batching.
- *Why not tc/netem:* those need kernel modules, and their queues are not shared by flows
  inside the namespaces in a way the tool controls.
- The tool sets the namespaces' `tcp_rmem` and `tcp_wmem` ceilings to 64 MB, like a tuned
  host, so TCP on a long fat link is not limited by its receive window.
- **Cleanup is structural.**
  - Nothing is named in the host. The namespaces and devices are held only by stp_sim's file
    descriptors and by the workload processes.
  - Each workload command is PID 1 of its own PID namespace, with `PR_SET_PDEATHSIG=SIGKILL`.
  - When stp_sim exits in any way (normal end, Ctrl-C or SIGKILL), the kernel kills every
    workload process, including everything a command started in the background. It then
    frees the namespaces and the devices. Nothing is left to clean up later, so a stale run
    cannot interfere with the next one.
- The simulator is one thread. It sleeps in `epoll_pwait2` until 50 µs before the next
  delivery, then spins. By default it runs at SCHED_FIFO priority 10 (`--rt`), so the
  workload cannot preempt it. Children are reset to normal scheduling.

## The link model (per direction)

A packet that A sends to B passes these stages in order:

1. **MTU check.** A packet larger than `mtu` is answered the way a router answers it:
   - IPv6 gets an ICMPv6 Packet Too Big from `fd53:7000::fe`.
   - IPv4 with DF gets an ICMP Fragmentation Needed from `10.53.0.254`.
   - IPv4 without DF is fragmented, and the fragments go on.

   With `icmp=0` the oversize packet is dropped silently (a PMTU black hole). The devices
   themselves always have MTU ≥ 1500, like an Ethernet NIC, so a smaller link MTU must be
   discovered, as on a real path.
2. **Bottleneck queue with tail drop.** `backlog` is the data accepted but not yet serialized:
   `(link_free - now) × rate`. An arriving packet is dropped when `backlog > 0` and
   `backlog + len > queue`. This is the only loss in the simulator. An empty link always
   takes a packet, even one larger than `queue`.
3. **Serialization.** The packet leaves the bottleneck at
   `tx_end = max(now, link_free) + (len + overhead) × 8 / rate`, and `link_free = tx_end`.
   Here `len` is the IP packet length. Both the queueing delay and the rate are exact, not
   sampled.
4. **Propagation delay and jitter.** The packet arrives at `tx_end + delay + j`, with `j` in
   `[0, jitter]`, so `delay` is the floor and `delay + jitter` the ceiling. Jitter comes after
   the bottleneck and does not change the queue.
   - `jitter_model=uniform` (default): `j` is drawn independently per packet. Packets can
     overtake each other (`order=reorder`, the default for this model). Use `order=fifo` to
     keep the order, as on a serial link: a packet then never arrives before the one ahead of
     it.
   - `jitter_model=slow`: `j` follows a piecewise-linear random walk. A new uniform target
     in `[0, jitter]` is set every `jitter_period` (default 100 ms), and the walk interpolates
     linearly between targets. This is a radio link whose latency drifts. It is FIFO by
     default.
   - **Determinism.** The random numbers come from `--seed` (splitmix64). The slow-model delay
     trajectory is a pure function of seed, direction and time. The uniform draws are
     reproducible per packet sequence.

Both directions have their own link. `--link` sets both, and `--ab` / `--ba` override one
direction, for an asymmetric link.

## Options

### Link options: `--link SPEC`, `--ab SPEC`, `--ba SPEC`

SPEC is `key=value` pairs separated by spaces or commas. `--link` is applied first, then
`--ab` (A→B) or `--ba` (B→A) on top.

| key | unit | default | meaning |
|---|---|---|---|
| `rate` | bit/s; suffix `k`, `M`, `G` (decimal); optional `bit`, `bps` | `0` (unlimited: no queue, no serialization) | bottleneck rate |
| `delay` | `ns`, `us`, `ms` or `s`; a bare number is ms | `0` | one-way propagation delay (RTT = delay A→B + delay B→A) |
| `jitter` | time | `0` | extra delay, in `[0, jitter]` |
| `jitter_model` | `uniform` or `slow` | `uniform` | see the model above |
| `jitter_period` | time | `100ms` | slow model: time between random targets |
| `order` | `reorder` or `fifo` | `reorder` for uniform, `fifo` for slow | whether jitter may reorder packets |
| `queue` | a time (`50ms`: that much data at `rate`); bytes (`64000`, `64kB`, `1.5MB`, `256KiB`); `0` (nothing waits behind the packet being sent); or `inf` | `50ms` | bottleneck queue limit |
| `mtu` | bytes (IP packet) | `1500` | largest packet the link carries |
| `icmp` | `1` or `0` | `1` | answer oversize packets (`0` = PMTU black hole) |
| `overhead` | bytes | `0` | per-packet framing added to serialization (for example `38` for Ethernet) |

### Workload options

| option | meaning |
|---|---|
| `--a CMD`, `--b CMD` | Run `sh -c CMD` in A or B. These are **foreground** commands: the run ends when all of them have exited. They are tagged a1, a2, … and b1, b2, … |
| `--a-bg CMD`, `--b-bg CMD` | The same, as a **background** command. It is stopped (SIGTERM, then SIGKILL 0.5 s later) when the run ends. Use these for servers. |
| `--tcp FLOW` | A built-in TCP bulk flow (no iperf needed). FLOW is `a2b` or `b2a`, then optionally `rate=R` (application rate limit, bit/s), `on=T off=T` (send for T, idle for T, connection kept open), `cc=NAME` (TCP_CONGESTION, for example `cubic` or `reno`) and `start=T`. Flow *i* uses port 5200+*i*. The sink reports goodput at the end. |
| `--udp FLOW` | A built-in constant-bit-rate UDP probe: `a2b` or `b2a`, `rate=R` (counted in IP bytes), `size=B` (payload, default 1200), `start=T` (default 200ms), `dur=T`. Flow *i* uses port 5300+*i*. Every datagram carries its send time, so the sink reports exact one-way delay (min, mean, p50, p99, max), reordering and missing packets, once a second and at the end. |
| `--time T` | Stop after T, even if foreground commands still run. Without foreground commands, `--time` is required. |

**Command environment.** Every command gets:

- `SIM_SIDE` (`a` or `b`);
- `SIM_A_IP`, `SIM_B_IP`, `SIM_A_IP4`, `SIM_B_IP4`;
- `SIM_MY_IP` and `SIM_MY_IP4`;
- `SIM_PEER_IP` and `SIM_PEER_IP4`, the other side's addresses;
- `PEER_IP`, the other side's IPv6 address. The Rust and C interop peers read it as their
  server address.

**Command output.** Commands start in the order given, all at once. Use `sleep 0.5;` to start
a client after its server. Each output line appears prefixed with its tag, for example
`[a1] PASS ...`. C programs whose stdout is a pipe buffer their output, so run them under
`stdbuf -oL` to get it live.

### Run and report options

| option | meaning |
|---|---|
| `--seed N` | jitter seed (default 1) |
| `--csv FILE` | Throughput time series. Each `--interval` (default `100ms`) writes one row per direction (`flow=all`, with tail drops and the interval's maximum queue in ms and bytes) and one row per active flow. Columns: `t_s,dir,flow,pkts,bytes,mbit_s,taildrops,qmax_ms,qmax_bytes`. |
| `--interval T` | CSV interval |
| `--dev-mtu N` | MTU of stpA/stpB (default `max(1500, link mtu)`) |
| `--rt PRIO` | SCHED_FIFO priority of the simulator (default 10; `0` = normal scheduling) |
| `--spin T` | busy-poll window before each delivery (default `50us`) |
| `--max-mem BYTES` | cap on queued packet memory (default 4 GiB); overflow is counted as simdrop |

### The report

At the end, stp_sim prints:

- Per direction: packets and MB forwarded, mean Mbit/s over the run, tail drops, MTU drops,
  ICMP answers sent, and the maximum and time-averaged queue (ms) with the maximum in bytes.
- Its own fidelity per direction:
  - `late_us` and `latemax`: how late it delivered packets, mean and maximum;
  - `late>100`: the number of packets delivered more than 100 µs late;
  - `simdrop`: packets the simulator itself lost. This must be 0.
- A per-flow table (5-tuple, per direction): packets, MB, Mbit/s over the flow's active time,
  the flow's share of its direction, and drops. Built-in flows are labelled (tcp1, udp1, …).
  Bytes are wire bytes, including IP headers.
- A line for scripts: `RESULT a1=EXIT/SECONDS ... a->b=MBIT/DROPStail b->a=... wall=S
  PASS|FAIL|INTERRUPTED`.

The exit status is 0 if every foreground command exited 0, 1 if one failed, 130 if the run was
interrupted, and 2 on a setup error.

## The 4-D hypercube

The four axes are bandwidth (`rate`), delay (`delay`), jitter (`jitter`) and queue depth
(`queue`). `hypercube.sh` runs one workload at all 16 corners. You give each axis as
`"LOW HIGH"`; delay is one-way:

```
RATE='20M 150M' DELAY='5ms 40ms' JITTER='0ms 10ms' QUEUE='5ms 100ms' LINK_EXTRA='order=fifo' \
  stp_sim/hypercube.sh --b-bg "$B/rust_peer s 7001 7002 1 60000" \
                       --a "sleep 0.5; $B/rust_peer c 7002 7001 4000000"
```

On the development host, a 4 MB Rust echo over `RATE='20M 150M' DELAY='5ms 20ms'
JITTER='0ms 5ms' QUEUE='5ms 50ms'` passed at all 16 corners in about a minute.

It prints one row per corner: the values, the exit code and time of `a1` (set `TAG` to watch
another command), the verdict, and each direction's mean throughput and tail drops. The logs go
to `$LOGDIR` (default `/tmp/stp_hypercube`).

## Interop peers

The examples use the echo peers in `../interop`, built as in `interop/matrix.sh`; below, `$B`
is their directory. Built by hand, from the repository root:

```
B=/tmp/stpsim/bin; mkdir -p $B
(cd interop/rust_peer && cargo build --release) && cp interop/rust_peer/target/release/stp_matrix_rust_peer $B/rust_peer
c=stp_c/core; gcc -std=c11 -O2 -I$c/include -o $B/c_peer interop/c_echo_peer.c $c/stp/*.c $c/net/j4t6.c \
    $c/net/netwatch.c $c/crypto/*.c $c/base/*.c $c/platform/posix.c -lm -pthread
clb "$PWD/" "$PWD/interop/brevis_echo_peer.lbc" $B/brevis_peer -r --ai --target_linux_nolibc
sh /tmp/eight-tc-2026.12.16.d/8_compiler/8.exe interop/eight_echo_peer.8 -out $B/eight_peer
```


- **Server:** `PEER s MYPORT PEERPORT COUNT TIMEOUT_MS` (Eight: add the bind address `::`).
- **Client:** `PEER c MYPORT PEERPORT SIZES`.
- **Server address:**
  - Rust and C take it from `$PEER_IP`, which stp_sim sets.
  - Brevis takes it as the 6th argument: `c MYPORT PEERPORT SIZES DELAY_MS $PEER_IP`.
  - Eight takes the bind and server addresses as the 6th and 7th arguments:
    `c MYPORT PEERPORT SIZES 0 :: $PEER_IP`.

## Worked examples

Each result below is one run on the development host (12 cores).

`examples.sh` runs all four (`B=<peer dir> ./examples.sh 1 2 3 4`). In all four the link is
`rate=150M delay=20ms jitter=10ms queue=10ms`: 40 ms RTT, uniform jitter that reorders, and a
shallow 187.5 kB queue.

**1. Rust IK echo of 34 MB.**

```
stp_sim --link 'rate=150M delay=20ms jitter=10ms queue=10ms' \
        --b-bg "$B/rust_peer s 7001 7002 1 60000" --a "sleep 0.5; $B/rust_peer c 7002 7001 34000000"
```

- PASS in 18.5 s, at about 18 Mbit/s each way, with 0 tail drops and a maximum queue of
  0.9 ms.
- The link is not the limit. 10 ms of per-packet uniform jitter reorders most packets, and
  STP's congestion response to that reordering keeps it at about 12 % of the link.
- The same transfer for comparison (the floor for 34 MB each way at 150 Mbit/s is about 1.9 s
  plus RTTs):

  | variant | time | throughput | tail drops |
  |---|---|---|---|
  | `order=fifo` (same jitter, no reordering) | 7.7 s | 39 Mbit/s | 885 |
  | `jitter=0` | 6.0 s | 47 Mbit/s | 732 |

**2. The same, sharing the link with a TCP bulk flow.**

```
stp_sim --link '...as 1...' --b-bg "$B/rust_peer s 7001 7002 1 60000" --tcp 'a2b start=0.5s' \
        --a "sleep 0.5; $B/rust_peer c 7002 7001 34000000"
```

- STP: PASS in 20.7 s, 16.9 Mbit/s A→B, 3 tail drops.
- TCP (cubic): 54.8 Mbit/s on the wire, 51.9 Mbit/s goodput, 640 tail drops.
- The A→B direction totals 70 Mbit/s, with a maximum queue of 9.9 ms (full) and a
  time-averaged queue of 0.47 ms. TCP is limited by the same reordering (its dupack
  heuristics) and by tail drops in the 10 ms queue.

**3. Two STP connections.**

```
stp_sim --link '...as 1...' --b-bg "$B/rust_peer s 7001 7002 1 60000" --b-bg "$B/rust_peer s 7003 7004 1 60000" \
        --a "sleep 0.5; $B/rust_peer c 7002 7001 34000000" --a "sleep 0.5; $B/rust_peer c 7004 7003 34000000"
```

- Both PASS, in 18.2 s and 18.2 s.
- The split is fair: 18.4 and 19.2 Mbit/s A→B (48.9 % and 51.1 %), 36 Mbit/s in total, with
  0 tail drops.

**4. C client to Rust server at MTU 1280.**

```
stp_sim --link '...as 1... mtu=1280' --b-bg "$B/rust_peer s 7001 7002 1 60000" --a "sleep 0.5; $B/c_peer c 7002 7001 34000000"
```

- PASS in 22.9 s at about 15 Mbit/s.
- PMTU discovery: each direction sent 6 packets larger than 1280. The link answered each with
  an ICMPv6 Packet Too Big, and both stacks then stayed under 1280.

## Fidelity and the simulator's own ceiling

Each figure below is from one run on the development host (12 cores, with other workloads
running). The probe is `--udp` (exact one-way delay).

**Delay and jitter**, at 100 Mbit/s with `delay=10ms` and a 5 Mbit/s probe:

| link | min | mean | p99 | max | reordered |
|---|---|---|---|---|---|
| `jitter=0` | 10.117 ms | 10.126 ms | 10.15 ms | | |
| `jitter=10ms` (uniform; expected mean 15.1 ms) | | 15.08 ms | | 20.12 ms | 609 of 1503 |
| `jitter=10ms order=fifo` | | 16.12 ms | | | 0 |
| `jitter=10ms jitter_model=slow` | 10.36 ms | 15.7 ms | | 20.8 ms | 0 |

For `jitter=0`, the minimum is the 10 ms delay, plus 0.1 ms to serialize 1248 B, plus 17 µs of
host overhead.

**Rate and tail drop.**

- A 150 Mbit/s probe into a 100 Mbit/s link with `queue=20ms`:
  - delivered at 99.67 Mbit/s on the wire;
  - 32.9 % tail drops (expected 33.3 %);
  - one-way delay p50 of 29.99 ms (10 ms delay plus a full 20 ms queue);
  - no other loss.
- With `queue=50kB`, the maximum queue was 3.9 ms (50 kB at 100 Mbit/s is 4.0 ms).

**TCP.**

| link | wire | goodput |
|---|---|---|
| 150 Mbit/s, 40 ms RTT, 50 ms queue | 146 Mbit/s (97 %) | 140 Mbit/s |
| 1 Gbit/s, 10 ms RTT, 20 ms queue | 984 Mbit/s | 940 Mbit/s |

**MTU.**

- IPv6 and IPv4 with DF: a 1400-byte ping on an `mtu=1280` link gets a Packet Too Big or a
  Frag Needed, and the kernel's PMTU then adapts.
- IPv4 without DF: the packet is fragmented and the echo works.

**The simulator's own ceiling.**

- **UDP at 1 Gbit/s** (MTU-size packets, unlimited link): no simulator loss, mean delivery
  error 1 µs, 40 of 250 000 packets more than 100 µs late.
- **UDP at 2 Gbit/s:** still no loss, but 1 % of packets more than 100 µs late.
- **TCP:** keeps up at 1 Gbit/s; delivery error 10–17 µs mean, 0.6–1.5 % of packets more than
  100 µs late, 1.8 ms at worst.
- **The limit:** with an unlimited link, TCP reaches about 1.8 Gbit/s. There the simulator is
  the bottleneck: its mean lateness rises to about 0.4 ms.
- **Where the CPU goes:** stp_sim pays for the receiving kernel stack inside its `sendmmsg`, so
  TCP costs it more than UDP.
- **Up to which rate the model holds:** watch `late_us`, `late>100` and `simdrop` in the
  report. If they stay small, the link model holds; up to 1 Gbit/s they do.
