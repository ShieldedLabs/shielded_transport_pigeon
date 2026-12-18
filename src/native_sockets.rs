#![allow(unused_unsafe)]
#[allow(unused_imports)]
use crate::platform::sys;
pub use std::net::Ipv6Addr;
#[cfg(not(target_os = "linux"))]
pub(crate) fn refresh_udp_send_source(
    _socket: &mut SockHandle,
    _bind_ip: Option<std::net::IpAddr>,
    _addresses: &[crate::netwatch::LocalAddress],
) -> Option<Ipv6Addr> {
    None
}
/// The local end of a received datagram: the address it was sent to and the interface it arrived on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PacketDestination {
    pub address: Ipv6Addr,
    pub interface: u32,
}
impl Default for PacketDestination {
    fn default() -> Self {
        PacketDestination {
            address: Ipv6Addr::UNSPECIFIED,
            interface: 0,
        }
    }
}
#[derive(Debug)]
pub(crate) struct NetworkWake {
    #[cfg(target_os = "linux")]
    fd: sys::c_int,
    #[cfg(cosmo)]
    tx: sys::c_int,
    /// kqueue with the pump socket (EVFILT_READ, added on each wait: the socket can be
    /// replaced) and an EVFILT_USER event that `notify` triggers.
    #[cfg(target_os = "macos")]
    kq: sys::c_int,
    pending: std::sync::atomic::AtomicBool,
}
#[cfg(target_os = "macos")]
const WAKE_USER_IDENT: usize = 1;
#[cfg(target_os = "macos")]
fn wake_user_event(flags: u16, fflags: u32) -> sys::kevent {
    sys::kevent {
        ident: WAKE_USER_IDENT,
        filter: sys::EVFILT_USER,
        flags,
        fflags,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}
impl NetworkWake {
    pub(crate) fn new() -> std::io::Result<Self> {
        #[cfg(all(target_os = "linux", not(cosmo)))]
        {
            let fd = unsafe { sys::eventfd(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self {
                fd,
                pending: std::sync::atomic::AtomicBool::new(false),
            })
        }
        #[cfg(cosmo)]
        {
            let mut pair = [-1 as sys::c_int; 2];
            let ty = sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC;
            if unsafe { sys::socketpair(sys::AF_UNIX, ty, 0, pair.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self {
                fd: pair[0],
                tx: pair[1],
                pending: std::sync::atomic::AtomicBool::new(false),
            })
        }
        #[cfg(target_os = "macos")]
        {
            let kq = unsafe { sys::kqueue() };
            if kq < 0 {
                return Err(std::io::Error::last_os_error());
            }
            unsafe { sys::fcntl(kq, sys::F_SETFD, sys::FD_CLOEXEC) };
            let add = wake_user_event(sys::EV_ADD | sys::EV_CLEAR, 0);
            if unsafe { sys::kevent(kq, &add, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
                let e = std::io::Error::last_os_error();
                unsafe { sys::close(kq) };
                return Err(e);
            }
            Ok(Self {
                kq,
                pending: std::sync::atomic::AtomicBool::new(false),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(Self {
                pending: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }
    pub(crate) fn notify(&self) {
        if self.pending.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        #[cfg(all(target_os = "linux", not(cosmo)))]
        unsafe {
            let one = 1u64;
            sys::write(self.fd, &one as *const u64 as *const sys::c_void, 8);
        }
        #[cfg(cosmo)]
        unsafe {
            let one = 1u8;
            sys::write(self.tx, &one as *const u8 as *const sys::c_void, 1);
        }
        #[cfg(target_os = "macos")]
        unsafe {
            let trigger = wake_user_event(0, sys::NOTE_TRIGGER);
            sys::kevent(self.kq, &trigger, 1, std::ptr::null_mut(), 0, std::ptr::null());
        }
    }
    pub(crate) fn wait(&self, socket: SockHandle, timeout: std::time::Duration) {
        self.wait_for(socket, timeout, true);
    }
    /// Like `wait`, but with `readable` false a readable socket does not end it: receive
    /// moderation lets a batch of datagrams queue in the kernel and drains them in one pass.
    pub(crate) fn wait_for(&self, socket: SockHandle, timeout: std::time::Duration, readable: bool) {
        #[cfg(target_os = "linux")]
        socket.wait_readable(self.fd, timeout, readable);
        #[cfg(target_os = "macos")]
        socket.wait_readable(self.kq, timeout, readable);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = readable;
        // No readiness wait here (Windows, other Unix): poll at most every 150 us.
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = socket;
            std::thread::park_timeout(timeout.min(std::time::Duration::from_micros(150)));
        }
        self.pending
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}
impl Drop for NetworkWake {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        unsafe {
            sys::close(self.fd);
        }
        #[cfg(cosmo)]
        unsafe {
            sys::close(self.tx);
        }
        #[cfg(target_os = "macos")]
        unsafe {
            sys::close(self.kq);
        }
    }
}
pub const ASSUMED_UDP_PAYLOAD_SIZE_WITH_GUARANTEED_DELIVERY: usize = 1204;
pub const ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE: usize = 9216;
pub type PacketMemory = Box<[u8; ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE]>;
#[allow(unsafe_code)]
pub fn new_packet_memory() -> PacketMemory {
    unsafe {
        Box::<[u8; ASSUMED_BIGGEST_POSSIBLE_UDP_PAYLOAD_ON_EXISTING_HARDWARE]>::new_uninit()
            .assume_init()
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Dscp {
    BestEffort = 0,
    Af11 = 10,
    Af21 = 18,
    Ef = 46,
}
impl Dscp {
    #[inline]
    pub fn from_u8(v: u8) -> Dscp {
        match v & 0b11_1111 {
            0 => Dscp::BestEffort,
            10 => Dscp::Af11,
            18 => Dscp::Af21,
            46 => Dscp::Ef,
            _ => Dscp::BestEffort,
        }
    }
}
/// Result of one UDP send attempt, not a delivery receipt. Connected senders
/// consume the packet even on error; the timestamp feeds normal loss/recovery.
/// Bumped whenever a send fails because its source address is gone. Each endpoint runs its per-peer check as soon as
/// it sees a new value instead of waiting for the watcher's debounce (or for an event it never got).
static SOURCE_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) fn source_failures() -> u64 {
    SOURCE_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
}
/// `invalid` is the platform's "bad argument" error, which some kernels return for a pinned source that vanished;
/// it only counts when a source was pinned.
fn note_source_failure(attempt: &SendAttempt, pinned: bool, not_available: i32, invalid: i32) {
    if let Some(error) = attempt.error {
        if error == not_available || (pinned && error == invalid) {
            SOURCE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub struct SendAttempt {
    pub attempted_at_ns: u64,
    /// None only when the entire datagram was accepted locally. Zero denotes
    /// an unexpected short send; other values are the platform's raw OS error.
    pub error: Option<i32>,
}
impl SendAttempt {
    fn completed(attempted_at_ns: u64, payload: &[u8], result: Result<usize, i32>) -> Self {
        let error = match result {
            Ok(n) if n == payload.len() => None,
            Ok(_) => Some(0),
            Err(error) => Some(error),
        };
        Self {
            attempted_at_ns,
            error,
        }
    }
}
const PROBE_V4: [u8; 4] = [1, 1, 1, 1];
const PROBE_V6: [u8; 16] = [
    0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11,
];
fn usable_probed_v4(addr: Ipv6Addr) -> Option<Ipv6Addr> {
    if addr.is_unspecified() || addr.is_loopback() || addr.is_unicast_link_local() {
        None
    } else {
        Some(addr)
    }
}
fn usable_probed_v6(addr: Ipv6Addr) -> Option<Ipv6Addr> {
    let seg = addr.segments();
    if addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || (seg[4] == 0 && seg[5] == 0 && seg[6] == 0 && seg[7] == 0)
    {
        None
    } else {
        Some(addr)
    }
}
#[inline]
fn tclass_byte(dscp: Dscp, ecn_signal: bool) -> u8 {
    ((dscp as u8) << 2) | if ecn_signal { 0b11 } else { 0b10 }
}
#[inline]
fn decode_tclass(tclass: u8) -> (bool, bool, Dscp) {
    let ecn_bits = tclass & 0b11;
    (ecn_bits == 0b11, ecn_bits != 0, Dscp::from_u8(tclass >> 2))
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unsafe_code)]
mod posix {
    use super::*;
    #[inline]
    pub(super) unsafe fn setsockopt_int(
        fd: sys::c_int,
        level: sys::c_int,
        opt: sys::c_int,
        val: sys::c_int,
    ) -> sys::c_int {
        unsafe {
            sys::setsockopt(
                fd,
                level,
                opt,
                &val as *const _ as *const sys::c_void,
                std::mem::size_of_val(&val) as sys::socklen_t,
            )
        }
    }
    pub(super) fn setup_failed<T>(fd: Option<sys::c_int>, what: std::fmt::Arguments) -> Option<T> {
        let err = std::io::Error::last_os_error();
        eprintln!("{what}: {err}");
        if let Some(fd) = fd {
            unsafe {
                sys::close(fd);
            }
        }
        None
    }
    pub(super) fn set_nonblocking(fd: sys::c_int) -> Result<(), &'static str> {
        unsafe {
            let flags = sys::fcntl(fd, sys::F_GETFL);
            if flags < 0 {
                return Err("fcntl(F_GETFL) failed");
            }
            if sys::fcntl(fd, sys::F_SETFL, flags | sys::O_NONBLOCK) < 0 {
                return Err("fcntl(F_SETFL) failed");
            }
        }
        Ok(())
    }
    #[inline]
    pub(super) fn msghdr(
        name: *mut sys::c_void,
        namelen: sys::socklen_t,
        iov: &mut sys::iovec,
        control: &mut [u8],
    ) -> sys::msghdr {
        let mut msg: sys::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = name;
        msg.msg_namelen = namelen;
        msg.msg_iov = iov as *mut sys::iovec;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut sys::c_void;
        msg.msg_controllen = control.len() as _;
        msg
    }
    #[inline]
    pub(super) fn sockaddr_in6(octets: [u8; 16], port: u16) -> sys::sockaddr_in6 {
        let mut addr: sys::sockaddr_in6 = unsafe { std::mem::zeroed() };
        addr.sin6_family = sys::AF_INET6 as _;
        addr.sin6_port = port.to_be();
        addr.sin6_addr = sys::in6_addr { s6_addr: octets };
        addr
    }
    unsafe fn probe_local<T>(family: sys::c_int, dst: &T, ip: &str) -> Option<T> {
        unsafe {
            let fd = sys::socket(family, sys::SOCK_DGRAM, sys::IPPROTO_UDP);
            if fd < 0 {
                return None;
            }
            let len = std::mem::size_of::<T>() as sys::socklen_t;
            let ret = if sys::connect(fd, dst as *const T as *const sys::sockaddr, len) != 0 {
                None
            } else {
                let mut local: T = std::mem::zeroed();
                let mut local_len = len;
                (sys::getsockname(
                    fd,
                    &mut local as *mut T as *mut sys::sockaddr,
                    &mut local_len,
                ) == 0
                    && local_len == len)
                    .then_some(local)
            };
            // Do not retry close: after EINTR its descriptor may already have been reused.
            if sys::close(fd) != 0 {
                return None;
            }
            ret
        }
    }
    pub(super) fn probe_v4_source() -> Option<Ipv6Addr> {
        let mut dst: sys::sockaddr_in = unsafe { std::mem::zeroed() };
        dst.sin_family = sys::AF_INET as _;
        dst.sin_port = 53u16.to_be();
        dst.sin_addr = sys::in_addr {
            s_addr: u32::from_be_bytes(PROBE_V4),
        };
        let local = unsafe { probe_local(sys::AF_INET, &dst, "ipv4") }?;
        usable_probed_v4(
            std::net::Ipv4Addr::from(u32::from_be(local.sin_addr.s_addr)).to_ipv6_mapped(),
        )
    }
    pub(super) fn probe_v6_source() -> Option<Ipv6Addr> {
        let dst = sockaddr_in6(PROBE_V6, 53);
        let local = unsafe { probe_local(sys::AF_INET6, &dst, "ipv6") }?;
        usable_probed_v6(Ipv6Addr::from(local.sin6_addr.s6_addr))
    }
    #[test]
    fn source_probe_failures_are_absence_not_panics() {
        let dst = sockaddr_in6(PROBE_V6, 53);
        assert!(unsafe { probe_local(-1, &dst, "invalid family") }.is_none());
        // A destination-family mismatch fails after creating the descriptor;
        // exercise that cleanup path repeatedly without sending any payload.
        for _ in 0..64 {
            assert!(unsafe { probe_local(sys::AF_INET, &dst, "family mismatch") }.is_none());
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use super::posix::*;
    use super::*;
    #[inline]
    pub fn socket_setup() {}
    #[inline]
    pub fn monotonic_clock_setup() {}
    #[inline]
    pub fn monotonic_clock_ns() -> u64 {
        unsafe {
            let mut ts: sys::timespec = std::mem::zeroed();
            if sys::clock_gettime(sys::CLOCK_MONOTONIC_RAW, &mut ts) != 0 {
                panic!(
                    "clock_gettime() failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            (ts.tv_sec as u64) * 1_000_000_000u64 + (ts.tv_nsec as u64)
        }
    }
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SockHandle(sys::c_int, Option<Ipv6Addr>);
    impl SockHandle {
        /// `readable` false: only the wake fd or the timeout end the wait (receive moderation).
        pub(crate) fn wait_readable(self, wake: sys::c_int, timeout: std::time::Duration, readable: bool) {
            let mut fds = [
                sys::pollfd {
                    // ppoll ignores a negative descriptor.
                    fd: if readable { self.0 } else { -1 },
                    events: sys::POLLIN,
                    revents: 0,
                },
                sys::pollfd {
                    fd: wake,
                    events: sys::POLLIN,
                    revents: 0,
                },
            ];
            let ts = sys::timespec {
                tv_sec: timeout.as_secs() as _,
                tv_nsec: timeout.subsec_nanos() as _,
            };
            unsafe {
                sys::ppoll(fds.as_mut_ptr(), 2, &ts, std::ptr::null());
                if fds[1].revents & sys::POLLIN != 0 {
                    let mut count = 0u64;
                    sys::read(wake, &mut count as *mut u64 as *mut sys::c_void, 8);
                }
            }
        }
        /// Caller must own the socket and never use any copy after this call.
        pub(crate) unsafe fn close(self) {
            unsafe {
                sys::close(self.0);
            }
        }
    }
    pub fn udp_socket_kernel_rx_drops(sock: SockHandle) -> Option<u64> {
        const SO_MEMINFO: sys::c_int = 55;
        const SK_MEMINFO_VARS: usize = 9;
        let mut mi = [0u32; SK_MEMINFO_VARS];
        let mut len = std::mem::size_of_val(&mi) as sys::socklen_t;
        let r = unsafe {
            sys::getsockopt(
                sock.0,
                sys::SOL_SOCKET,
                SO_MEMINFO,
                mi.as_mut_ptr() as *mut sys::c_void,
                &mut len,
            )
        };
        if r == 0 && len as usize >= SK_MEMINFO_VARS * 4 {
            return Some(mi[8] as u64);
        }
        let file = std::mem::ManuallyDrop::new(unsafe {
            <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(sock.0)
        });
        let Ok(st) = file.metadata() else { return None };
        let inode = std::os::unix::fs::MetadataExt::ino(&st).to_string();
        for f in ["/proc/net/udp6", "/proc/net/udp"] {
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 13 && cols[9] == inode {
                    return cols[12].parse().ok();
                }
            }
        }
        None
    }
    #[inline]
    fn first_usable_ipv6() -> Option<Ipv6Addr> {
        unsafe {
            let mut ifap: *mut sys::ifaddrs = std::ptr::null_mut();
            if sys::getifaddrs(&mut ifap) != 0 {
                return None;
            }
            let mut index = 0;
            let mut first_is_loopback = false;
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == sys::AF_INET6 {
                    index += 1;
                    let sin6 = &*(ifa.ifa_addr as *const sys::sockaddr_in6);
                    let addr = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if addr.is_loopback() {
                        cur = (*cur).ifa_next;
                        if index == 1 {
                            first_is_loopback = true;
                        }
                        continue;
                    }
                    if addr.is_multicast() {
                        cur = (*cur).ifa_next;
                        continue;
                    }
                    if (addr.segments()[0] & 0xffc0) == 0xfe80 {
                        cur = (*cur).ifa_next;
                        continue;
                    }
                    let seg = addr.segments();
                    if seg[4] == 0 && seg[5] == 0 && seg[6] == 0 && seg[7] == 0 {
                        cur = (*cur).ifa_next;
                        continue;
                    }
                    sys::freeifaddrs(ifap);
                    if index == 2 && first_is_loopback {
                        return None;
                    }
                    return Some(addr);
                }
                cur = (*cur).ifa_next;
            }
            sys::freeifaddrs(ifap);
            None
        }
    }
    fn set_pmtu_probe(fd: sys::c_int) -> Option<()> {
        let probe: &[(sys::c_int, sys::c_int, sys::c_int, &str)] = &[
            (
                sys::IPPROTO_IP,
                sys::IP_MTU_DISCOVER,
                sys::IP_PMTUDISC_PROBE,
                "IP_MTU_DISCOVER=IP_PMTUDISC_PROBE",
            ),
            (
                sys::IPPROTO_IPV6,
                sys::IPV6_MTU_DISCOVER,
                sys::IPV6_PMTUDISC_PROBE,
                "IPV6_MTU_DISCOVER=IPV6_PMTUDISC_PROBE",
            ),
        ];
        #[cfg(cosmo)]
        let probe: &[(sys::c_int, sys::c_int, sys::c_int, &str)] = if sys::host() == sys::Host::Xnu
        {
            &[(sys::IPPROTO_IPV6, sys::IPV6_DONTFRAG, 1, "IPV6_DONTFRAG=1")]
        } else {
            probe
        };
        for &(level, option, value, name) in probe {
            if unsafe { setsockopt_int(fd, level, option, value) } != 0 {
                return setup_failed(Some(fd), format_args!("Failed to set {name}"));
            }
        }
        Some(())
    }
    #[inline]
    fn linux_host() -> bool {
        #[cfg(cosmo)]
        return sys::host() == sys::Host::Linux;
        #[cfg(not(cosmo))]
        return true;
    }
    #[inline]
    pub fn setup_and_bind_udp_socket(port: u16) -> Option<SockHandle> {
        setup_and_bind_udp_socket_on(port, None)
    }
    pub fn setup_and_bind_udp_socket_on(
        port: u16,
        bind_ip: Option<std::net::IpAddr>,
    ) -> Option<SockHandle> {
        let bind_addr: Ipv6Addr = match bind_ip {
            None => Ipv6Addr::UNSPECIFIED,
            Some(std::net::IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
            Some(std::net::IpAddr::V6(v6)) => v6,
        };
        let fd = unsafe { sys::socket(sys::AF_INET6, sys::SOCK_DGRAM, sys::IPPROTO_UDP) };
        if fd < 0 {
            return setup_failed(None, format_args!("socket() failed"));
        }
        unsafe {
            // Ephemeral (port 0) binds must stay exclusive: with SO_REUSEPORT the
            // kernel may hand the same ephemeral port to two live sockets.
            // Explicit nonzero ports keep the shared-bind contract.
            let share = port != 0;
            if share
                && linux_host()
                && setsockopt_int(fd, sys::SOL_SOCKET, sys::SO_REUSEADDR, 1) != 0
            {
                return setup_failed(Some(fd), format_args!("Failed to enable SO_REUSEADDR"));
            }
            if share
                && linux_host()
                && setsockopt_int(fd, sys::SOL_SOCKET, sys::SO_REUSEPORT, 1) != 0
            {
                return setup_failed(Some(fd), format_args!("Failed to enable SO_REUSEPORT"));
            }
            let want: sys::c_int = 16 << 20;
            for (force, plain, name) in [
                (sys::SO_RCVBUFFORCE, sys::SO_RCVBUF, "SO_RCVBUF"),
                (sys::SO_SNDBUFFORCE, sys::SO_SNDBUF, "SO_SNDBUF"),
            ] {
                if setsockopt_int(fd, sys::SOL_SOCKET, force, want) != 0
                    && setsockopt_int(fd, sys::SOL_SOCKET, plain, want) != 0
                {
                    eprintln!("Failed to set {name}: {}", std::io::Error::last_os_error());
                }
                let mut got: sys::c_int = 0;
                let mut got_len = std::mem::size_of_val(&got) as sys::socklen_t;
                sys::getsockopt(
                    fd,
                    sys::SOL_SOCKET,
                    plain,
                    &mut got as *mut _ as *mut sys::c_void,
                    &mut got_len,
                );
                if (got as i64) < want as i64 {
                    eprintln!(
                        "{name} is {got} bytes (wanted {want}); raise net.core.{}mem_max for more",
                        if plain == sys::SO_RCVBUF { "r" } else { "w" }
                    );
                }
            }
        }
        if let Err(what) = set_nonblocking(fd) {
            return setup_failed(Some(fd), format_args!("{what}"));
        }
        if unsafe { setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_V6ONLY, 0) } != 0 {
            return setup_failed(Some(fd), format_args!("Failed to disable IPV6_V6ONLY"));
        }
        let known_good_ipv6_address = if bind_ip.is_none() && linux_host() {
            first_usable_ipv6()
        } else {
            None
        };
        let addr = sockaddr_in6(bind_addr.octets(), port);
        if unsafe {
            sys::bind(
                fd,
                &addr as *const _ as *const sys::sockaddr,
                std::mem::size_of::<sys::sockaddr_in6>() as sys::socklen_t,
            )
        } != 0
        {
            return setup_failed(
                Some(fd),
                format_args!("bind([{}]:{}) failed", bind_addr, port),
            );
        }
        unsafe {
            if setsockopt_int(fd, sys::IPPROTO_IP, sys::IP_RECVTOS, 1) != 0 {
                eprintln!(
                    "Failed to Enable IPv4 TOS, error: {}",
                    std::io::Error::last_os_error()
                );
            }
            if setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_RECVTCLASS, 1) != 0 {
                eprintln!(
                    "Failed to Enable IPv6 TOS, error: {}",
                    std::io::Error::last_os_error()
                );
            }
            if setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_RECVPKTINFO, 1) != 0 {
                eprintln!(
                    "Failed to Enable IPv6 PKTINFO, error: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        set_pmtu_probe(fd)?;
        Some(SockHandle(fd, known_good_ipv6_address))
    }
    #[inline]
    pub fn udp_send_with_congestion_and_dscp(
        udp_socket: SockHandle,
        dst_ip6: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
        dscp: Dscp,
        ecn_signal: bool,
    ) -> SendAttempt {
        let source = PacketDestination::default();
        udp_send_from(udp_socket, source, dst_ip6, dst_port, payload, dscp, ecn_signal)
    }
    /// Send from `source` (IPV6_PKTINFO, or IP_PKTINFO for IPv4) when it is specified and of the destination's
    /// family; otherwise from the endpoint's IPv6 pin or the kernel's choice, like
    /// `udp_send_with_congestion_and_dscp`. The interface is only used for link-local sources.
    #[inline]
    pub fn udp_send_from(
        udp_socket: SockHandle,
        source: PacketDestination,
        dst_ip6: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
        dscp: Dscp,
        ecn_signal: bool,
    ) -> SendAttempt {
        let fd = udp_socket.0;
        let explicit = !source.address.is_unspecified()
            && source.address.to_ipv4_mapped().is_some() == dst_ip6.to_ipv4_mapped().is_some()
            && linux_host();
        let pin = if explicit { Some(source.address) } else { udp_socket.1 };
        let mut iov = sys::iovec {
            iov_base: payload.as_ptr() as *mut sys::c_void,
            iov_len: payload.len(),
        };
        let is_v4 = dst_ip6.to_ipv4_mapped().is_some();
        #[cfg(cosmo)]
        let is_v4 = is_v4 && sys::host() != sys::Host::Xnu;
        let sin6 = sockaddr_in6(dst_ip6.octets(), dst_port);
        let mut name_buf = vec![0u8; std::mem::size_of::<sys::sockaddr_in6>()];
        unsafe {
            std::ptr::copy_nonoverlapping(
                &sin6 as *const _ as *const u8,
                name_buf.as_mut_ptr(),
                name_buf.len(),
            )
        };
        let name_len = name_buf.len() as sys::socklen_t;
        let mut cbuf = [0u8; 256];
        let mut msg = msghdr(
            name_buf.as_mut_ptr() as *mut sys::c_void,
            name_len,
            &mut iov,
            &mut cbuf,
        );
        let tclass_byte = tclass_byte(dscp, ecn_signal);
        unsafe {
            let cmsg = sys::CMSG_FIRSTHDR(&msg as *const _ as *mut _);
            if cmsg.is_null() {
                panic!("CMSG_FIRSTHDR returned null");
            }
            let val: sys::c_int = tclass_byte as sys::c_int;
            (*cmsg).cmsg_level = if is_v4 {
                sys::IPPROTO_IP
            } else {
                sys::IPPROTO_IPV6
            };
            (*cmsg).cmsg_type = if is_v4 { sys::IP_TOS } else { sys::IPV6_TCLASS };
            (*cmsg).cmsg_len = sys::CMSG_LEN(std::mem::size_of::<sys::c_int>() as _) as _;
            let data = sys::CMSG_DATA(cmsg) as *mut sys::c_int;
            *data = val;
            let mut used = sys::CMSG_SPACE(std::mem::size_of::<sys::c_int>() as _) as usize;
            if is_v4 && explicit {
                // struct in_pktinfo { int ipi_ifindex; in_addr ipi_spec_dst; in_addr ipi_addr; }: ipi_spec_dst
                // is the source.
                let cmsg2 = sys::CMSG_NXTHDR(&msg as *const _ as *mut _, cmsg);
                if cmsg2.is_null() {
                    panic!("CMSG_NXTHDR returned null");
                }
                (*cmsg2).cmsg_level = sys::IPPROTO_IP;
                (*cmsg2).cmsg_type = sys::IP_PKTINFO;
                (*cmsg2).cmsg_len = sys::CMSG_LEN(12) as _;
                let info = sys::CMSG_DATA(cmsg2);
                std::ptr::write_bytes(info, 0, 12);
                let v4 = source.address.to_ipv4_mapped().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
                std::ptr::copy_nonoverlapping(v4.octets().as_ptr(), info.add(4), 4);
                used += sys::CMSG_SPACE(12) as usize;
            }
            if !is_v4 {
                if let Some(ip6) = pin {
                    let cmsg2 = sys::CMSG_NXTHDR(&msg as *const _ as *mut _, cmsg);
                    if cmsg2.is_null() {
                        panic!("CMSG_NXTHDR returned null");
                    }
                    (*cmsg2).cmsg_level = sys::IPPROTO_IPV6;
                    (*cmsg2).cmsg_type = sys::IPV6_PKTINFO;
                    (*cmsg2).cmsg_len =
                        sys::CMSG_LEN(std::mem::size_of::<sys::in6_pktinfo>() as _) as _;
                    let pkt6 = sys::CMSG_DATA(cmsg2) as *mut sys::in6_pktinfo;
                    std::ptr::write_bytes(
                        pkt6 as *mut u8,
                        0,
                        std::mem::size_of::<sys::in6_pktinfo>(),
                    );
                    (*pkt6).ipi6_ifindex = if explicit && ip6.is_unicast_link_local() {
                        source.interface
                    } else {
                        0
                    };
                    (*pkt6).ipi6_addr = sys::in6_addr {
                        s6_addr: ip6.octets(),
                    };
                    used += sys::CMSG_SPACE(std::mem::size_of::<sys::in6_pktinfo>() as _) as usize;
                }
            }
            msg.msg_controllen = used as _;
            #[cfg(cosmo)]
            if sys::host() == sys::Host::Windows {
                for (level, option) in [
                    (sys::IPPROTO_IP, sys::IP_TOS),
                    (sys::IPPROTO_IPV6, sys::IPV6_TCLASS),
                ] {
                    let _ = setsockopt_int(fd, level, option, tclass_byte as sys::c_int);
                }
                msg.msg_control = core::ptr::null_mut();
                msg.msg_controllen = 0;
            }
            let timestamp_ns = monotonic_clock_ns();
            let n = sys::sendmsg(fd, &msg as *const _ as *mut _, 0);
            let attempt = SendAttempt::completed(
                timestamp_ns,
                payload,
                if n < 0 {
                    Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
                } else {
                    Ok(n as usize)
                },
            );
            // Linux refuses a pinned source that is no longer assigned with EINVAL.
            note_source_failure(&attempt, explicit || (!is_v4 && pin.is_some()), sys::EADDRNOTAVAIL, sys::EINVAL);
            attempt
        }
    }
    #[inline]
    pub fn udp_recv_with_congestion_and_dscp(
        udp_socket: SockHandle,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, Ipv6Addr, u16, bool, bool, Dscp, u64)> {
        udp_recv_with_destination(udp_socket, buf, &mut PacketDestination::default())
    }
    /// Like `udp_recv_with_congestion_and_dscp`, and also reports the local address and interface the datagram
    /// arrived on (IPV6_PKTINFO; IPv4 arrivals are IPv4-mapped). Left unchanged when the kernel did not say.
    pub fn udp_recv_with_destination(
        udp_socket: SockHandle,
        buf: &mut [u8],
        destination: &mut PacketDestination,
    ) -> std::io::Result<(usize, Ipv6Addr, u16, bool, bool, Dscp, u64)> {
        let fd = udp_socket.0;
        let mut iov = sys::iovec {
            iov_base: buf.as_mut_ptr() as *mut sys::c_void,
            iov_len: buf.len(),
        };
        let mut addr_storage: sys::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut cbuf = [0u8; 128];
        let addr_len = std::mem::size_of::<sys::sockaddr_storage>() as sys::socklen_t;
        let mut msg = msghdr(
            (&mut addr_storage as *mut _) as *mut sys::c_void,
            addr_len,
            &mut iov,
            &mut cbuf,
        );
        let n = unsafe { sys::recvmsg(fd, &mut msg as *mut sys::msghdr, 0) };
        let timestamp_ns = monotonic_clock_ns();
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (msg.msg_flags & sys::MSG_TRUNC) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP datagram truncated (buffer too small)",
            ));
        }
        let (src_ip6, src_port) = if (addr_storage.ss_family as i32) == sys::AF_INET {
            let sin: &sys::sockaddr_in =
                unsafe { &*(&addr_storage as *const _ as *const sys::sockaddr_in) };
            let ip4 = std::net::Ipv4Addr::from(sin.sin_addr.s_addr);
            let port = u16::from_be(sin.sin_port);
            (ip4.to_ipv6_mapped(), port)
        } else if (addr_storage.ss_family as i32) == sys::AF_INET6 {
            let sin6: &sys::sockaddr_in6 =
                unsafe { &*(&addr_storage as *const _ as *const sys::sockaddr_in6) };
            let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            (ip6, port)
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown sockaddr family",
            ));
        };
        let mut congested = false;
        let mut ecn_enabled = false;
        let mut dscp = Dscp::BestEffort;
        unsafe {
            let mut cmsg_ptr = sys::CMSG_FIRSTHDR(&msg as *const _);
            while !cmsg_ptr.is_null() {
                let cmsg = &*cmsg_ptr;
                let tclass_opt = if cmsg.cmsg_level == sys::IPPROTO_IP
                    && cmsg.cmsg_type == sys::IP_TOS
                {
                    Some(*(sys::CMSG_DATA(cmsg_ptr) as *const u8))
                } else if cmsg.cmsg_level == sys::IPPROTO_IPV6 && cmsg.cmsg_type == sys::IPV6_TCLASS
                {
                    Some(*(sys::CMSG_DATA(cmsg_ptr) as *const sys::c_int) as u8)
                } else {
                    None
                };
                if let Some(tclass) = tclass_opt {
                    (congested, ecn_enabled, dscp) = decode_tclass(tclass);
                } else if cmsg.cmsg_level == sys::IPPROTO_IPV6 && cmsg.cmsg_type == sys::IPV6_PKTINFO {
                    let info = (sys::CMSG_DATA(cmsg_ptr) as *const sys::in6_pktinfo).read_unaligned();
                    destination.address = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    destination.interface = info.ipi6_ifindex as u32;
                }
                cmsg_ptr = sys::CMSG_NXTHDR(&msg as *const _, cmsg_ptr);
            }
        }
        Ok((
            n as usize,
            src_ip6,
            src_port,
            congested,
            ecn_enabled,
            dscp,
            timestamp_ns,
        ))
    }
    #[inline]
    pub fn udp_probe_source_addresses(
        _udp_socket: SockHandle,
    ) -> (Option<Ipv6Addr>, Option<Ipv6Addr>) {
        // Observe today's routes, never the startup send-source workaround cache.
        (probe_v4_source(), probe_v6_source())
    }
    /// Whether `udp_send_from` sends from the requested source.
    pub(crate) fn udp_pins_source(_socket: SockHandle) -> bool {
        linux_host()
    }
    /// Keep the endpoint's IPv6 send-source pin for as long as its address is assigned and usable; only then pick
    /// a new one. A newer (temporary) address appearing, or the pinned one being deprecated, does not move it.
    /// Returns the pin. An explicitly bound endpoint is never overridden or rebound.
    pub(crate) fn refresh_udp_send_source(
        socket: &mut SockHandle,
        bind_ip: Option<std::net::IpAddr>,
        addresses: &[crate::netwatch::LocalAddress],
    ) -> Option<Ipv6Addr> {
        use crate::netwatch::{ADDRESS_DUPLICATED, ADDRESS_INTERFACE_DOWN, ADDRESS_TENTATIVE};
        if bind_ip.is_some() || !linux_host() {
            return None;
        }
        let usable = |pin: Ipv6Addr| {
            addresses.iter().any(|a| {
                a.address == pin && a.flags & (ADDRESS_TENTATIVE | ADDRESS_DUPLICATED | ADDRESS_INTERFACE_DOWN) == 0
            })
        };
        if !socket.1.is_some_and(usable) {
            socket.1 = first_usable_ipv6();
        }
        socket.1
    }
}
#[cfg(not(target_os = "linux"))]
pub fn setup_and_bind_udp_socket_on(
    port: u16,
    bind_ip: Option<std::net::IpAddr>,
) -> Option<SockHandle> {
    if let Some(ip) = bind_ip {
        eprintln!("binding a specific address ({ip}) is only supported on Linux");
        return None;
    }
    setup_and_bind_udp_socket(port)
}
#[cfg(not(target_os = "linux"))]
pub fn udp_socket_kernel_rx_drops(_sock: SockHandle) -> Option<u64> {
    None
}
#[cfg(target_os = "windows")]
pub use windows::*;
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
mod windows {
    use super::*;
    use crate::platform::sys::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::null_mut;
    const CMSG_IP_ECN: i32 = 50;
    const CMSG_IPV6_ECN: i32 = 50;
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct SockAddrInRaw {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct SockAddrIn6Raw {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }
    type WsaSendMsgFn = unsafe extern "system" fn(
        s: SOCKET,
        lpMsg: *mut WSAMSG,
        dwFlags: u32,
        lpNumberOfBytesSent: *mut u32,
        lpOverlapped: *mut OVERLAPPED,
        lpCompletionRoutine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    ) -> i32;
    type WsaRecvMsgFn = unsafe extern "system" fn(
        s: SOCKET,
        lpMsg: *mut WSAMSG,
        lpdwNumberOfBytesRecvd: *mut u32,
        lpOverlapped: *mut OVERLAPPED,
        lpCompletionRoutine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    ) -> i32;
    #[inline]
    fn wsa_last_error() -> std::io::Error {
        unsafe { std::io::Error::from_raw_os_error(WSAGetLastError()) }
    }
    #[inline]
    fn setsockopt_val<T: Copy>(sock: SOCKET, level: i32, optname: i32, val: T) -> i32 {
        unsafe {
            setsockopt(
                sock,
                level,
                optname,
                &val as *const T as *const u8,
                size_of::<T>() as i32,
            )
        }
    }
    #[inline]
    fn cmsg_align(n: usize) -> usize {
        let a = size_of::<usize>() - 1;
        (n + a) & !a
    }
    #[inline]
    fn cmsg_hdr_aligned_len() -> usize {
        cmsg_align(size_of::<CMSGHDR>())
    }
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn QueryPerformanceCounter(counter: *mut i64) -> i32;
        fn QueryPerformanceFrequency(frequency: *mut i64) -> i32;
    }
    static mut QPC_INV_FREQ_SCALE: u128 = 0;
    #[inline]
    pub fn socket_setup() {
        unsafe {
            #[link(name = "winmm")]
            unsafe extern "system" {
                fn timeBeginPeriod(uPeriod: u32) -> u32;
                fn timeEndPeriod(uPeriod: u32) -> u32;
            }
            timeBeginPeriod(1);
            let mut data: WSADATA = zeroed();
            let ver: u16 = 0x0202;
            let rc = WSAStartup(ver, &mut data as *mut _);
            if rc != 0 {
                panic!(
                    "WSAStartup failed: {}",
                    std::io::Error::from_raw_os_error(rc)
                );
            }
        }
    }
    #[inline]
    pub fn monotonic_clock_setup() {
        unsafe {
            let mut freq: u128 = 0;
            QueryPerformanceFrequency(&mut freq as *mut _ as *mut i64);
            QPC_INV_FREQ_SCALE = ((1_000_000_000u128 << 64) / freq);
        }
    }
    #[inline]
    pub fn monotonic_clock_ns() -> u64 {
        unsafe {
            let mut counter: u128 = 0;
            QueryPerformanceCounter(&mut counter as *mut _ as *mut i64);
            ((counter * QPC_INV_FREQ_SCALE) >> 64) as u64
        }
    }
    /// The socket, WSARecvMsg, and WSASendMsg when Windows provides it (without it sends are never pinned).
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SockHandle(SOCKET, WsaRecvMsgFn, Option<WsaSendMsgFn>);
    impl SockHandle {
        /// Caller must own the socket and never use any copy after this call.
        pub(crate) unsafe fn close(self) {
            unsafe {
                closesocket(self.0);
            }
        }
    }
    /// Whether `udp_send_from` sends from the requested source.
    pub(crate) fn udp_pins_source(socket: SockHandle) -> bool {
        socket.2.is_some()
    }
    fn get_wsasendmsg(sock: SOCKET) -> Option<WsaSendMsgFn> {
        let mut bytes: u32 = 0;
        let mut sendmsg: Option<WsaSendMsgFn> = None;
        let mut guid = WSAID_WSASENDMSG;
        let rc = unsafe {
            WSAIoctl(
                sock,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                &mut guid as *mut _ as *mut c_void,
                size_of::<GUID>() as u32,
                &mut sendmsg as *mut _ as *mut c_void,
                size_of::<Option<WsaSendMsgFn>>() as u32,
                &mut bytes as *mut u32,
                null_mut(),
                None,
            )
        };
        if rc == SOCKET_ERROR { None } else { sendmsg }
    }
    #[inline]
    fn get_wsarecvmsg(sock: SOCKET) -> WsaRecvMsgFn {
        unsafe {
            let mut bytes: u32 = 0;
            let mut recvmsg_opt: LPFN_WSARECVMSG = None;
            let mut guid = WSAID_WSARECVMSG;
            let rc = WSAIoctl(
                sock,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                &mut guid as *mut _ as *mut c_void,
                size_of::<GUID>() as u32,
                &mut recvmsg_opt as *mut _ as *mut c_void,
                size_of::<LPFN_WSARECVMSG>() as u32,
                &mut bytes as *mut u32,
                null_mut(),
                None,
            );
            if rc == SOCKET_ERROR {
                panic!(
                    "WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER/WSARecvMsg) failed: {}",
                    wsa_last_error()
                );
            }
            recvmsg_opt.expect("WSARecvMsg extension pointer was null")
        }
    }
    #[inline]
    pub fn setup_and_bind_udp_socket(port: u16) -> Option<SockHandle> {
        let sock = unsafe { socket(AF_INET6 as i32, SOCK_DGRAM as i32, IPPROTO_UDP as i32) };
        if sock == INVALID_SOCKET {
            eprintln!(
                "socket(AF_INET6, SOCK_DGRAM, UDP) failed: {}",
                wsa_last_error()
            );
            return None;
        }
        use std::os::windows::io::{FromRawSocket, IntoRawSocket, OwnedSocket};
        let owned = unsafe { OwnedSocket::from_raw_socket(sock as _) };
        unsafe {
            let mut nonblocking: u32 = 1;
            if ioctlsocket(sock, FIONBIO as i32, &mut nonblocking as *mut u32) == SOCKET_ERROR {
                eprintln!("ioctlsocket(FIONBIO) failed: {}", wsa_last_error());
                return None;
            }
        }
        if setsockopt_val(sock, IPPROTO_IPV6 as i32, IPV6_V6ONLY as i32, 0u32) == SOCKET_ERROR {
            eprintln!("setsockopt(IPV6_V6ONLY=0) failed: {}", wsa_last_error());
            return None;
        }
        let addr = SockAddrIn6Raw {
            sin6_family: AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        let rc = unsafe {
            bind(
                sock,
                &addr as *const _ as *const SOCKADDR,
                size_of::<SockAddrIn6Raw>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            eprintln!("bind([::]:{}) failed: {}", port, wsa_last_error());
            return None;
        }
        let rc_v4_tos = setsockopt_val(sock, IPPROTO_IP as i32, IP_RECVTOS as i32, 1u32);
        if rc_v4_tos == SOCKET_ERROR {
            let e = unsafe { WSAGetLastError() };
            if e != WSAEINVAL {
                eprintln!(
                    "setsockopt(IP_RECVTOS=1) failed: {}",
                    std::io::Error::from_raw_os_error(e)
                );
                return None;
            }
        }
        if setsockopt_val(sock, IPPROTO_IPV6 as i32, IPV6_RECVTCLASS as i32, 1u32) == SOCKET_ERROR {
            eprintln!("setsockopt(IPV6_RECVTCLASS=1) failed: {}", wsa_last_error());
            return None;
        }
        // The local address each datagram arrived on pins the association's source (see stp.rs). Without it
        // associations simply stay unpinned, so a failure here is not fatal.
        setsockopt_val(sock, IPPROTO_IPV6 as i32, IPV6_PKTINFO, 1u32);
        setsockopt_val(sock, IPPROTO_IP as i32, IP_PKTINFO, 1u32);
        for (level, option, name) in [
            (IPPROTO_IP, IP_MTU_DISCOVER, "IP_MTU_DISCOVER"),
            (IPPROTO_IPV6, IPV6_MTU_DISCOVER, "IPV6_MTU_DISCOVER"),
        ] {
            if setsockopt_val(sock, level, option, IP_PMTUDISC_PROBE as u32) == SOCKET_ERROR {
                eprintln!(
                    "setsockopt({name}=IP_PMTUDISC_PROBE) failed: {}",
                    wsa_last_error()
                );
                return None;
            }
        }
        let recvmsg = get_wsarecvmsg(sock);
        let sendmsg = get_wsasendmsg(sock);
        Some(SockHandle(owned.into_raw_socket() as SOCKET, recvmsg, sendmsg))
    }
    #[inline]
    pub fn udp_send_with_congestion_and_dscp(
        udp_socket: SockHandle,
        dst_ip6: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
        dscp: Dscp,
        ecn_signal: bool,
    ) -> SendAttempt {
        let source = PacketDestination::default();
        udp_send_from(udp_socket, source, dst_ip6, dst_port, payload, dscp, ecn_signal)
    }
    /// Send from `source` when it is specified and of the destination's family: WSASendMsg with one IN6_PKTINFO, or
    /// IN_PKTINFO for an IPv4-mapped destination. Otherwise sendto, and the stack chooses. The interface is only used
    /// for link-local sources.
    #[inline]
    pub fn udp_send_from(
        udp_socket: SockHandle,
        source: PacketDestination,
        dst_ip6: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
        dscp: Dscp,
        ecn_signal: bool,
    ) -> SendAttempt {
        let sock = udp_socket.0;
        let is_v4 = dst_ip6.to_ipv4_mapped().is_some();
        let explicit = !source.address.is_unspecified() && source.address.to_ipv4_mapped().is_some() == is_v4;
        let sendmsg = if explicit { udp_socket.2 } else { None };
        let tclass_i32 = tclass_byte(dscp, ecn_signal) as i32;
        for &(proto, opt) in &[
            (IPPROTO_IP as i32, IP_TOS as i32),
            (IPPROTO_IPV6 as i32, IPV6_TCLASS as i32),
        ] {
            let _ = setsockopt_val(sock, proto, opt, tclass_i32);
        }
        let dst = SockAddrIn6Raw {
            sin6_family: AF_INET6 as u16,
            sin6_port: dst_port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: dst_ip6.octets(),
            sin6_scope_id: 0,
        };
        let timestamp_ns;
        let n = if let Some(sendmsg) = sendmsg {
            // One control message, 8-aligned like WSA_CMSG_SPACE: the header, then IN6_PKTINFO
            // { IN6_ADDR ipi6_addr; ULONG ipi6_ifindex; } or IN_PKTINFO { IN_ADDR ipi_addr; ULONG ipi_ifindex; }.
            let mut control = [0u64; 6];
            let header = cmsg_hdr_aligned_len();
            let info_len = if is_v4 { 8 } else { 20 };
            let bytes = unsafe { std::slice::from_raw_parts_mut(control.as_mut_ptr() as *mut u8, 48) };
            let cmsg = CMSGHDR {
                cmsg_len: header + info_len,
                cmsg_level: if is_v4 { IPPROTO_IP as i32 } else { IPPROTO_IPV6 as i32 },
                cmsg_type: if is_v4 { IP_PKTINFO } else { IPV6_PKTINFO },
            };
            unsafe { std::ptr::write_unaligned(bytes.as_mut_ptr() as *mut CMSGHDR, cmsg) };
            let interface = if source.address.is_unicast_link_local() { source.interface } else { 0 };
            match source.address.to_ipv4_mapped() {
                Some(v4) if is_v4 => {
                    bytes[header..header + 4].copy_from_slice(&v4.octets());
                    bytes[header + 4..header + 8].copy_from_slice(&interface.to_ne_bytes());
                }
                _ => {
                    bytes[header..header + 16].copy_from_slice(&source.address.octets());
                    bytes[header + 16..header + 20].copy_from_slice(&interface.to_ne_bytes());
                }
            }
            let mut data_wsa = WSABUF {
                len: payload.len() as u32,
                buf: payload.as_ptr() as *mut u8,
            };
            let mut msg = WSAMSG {
                name: &dst as *const _ as *mut SOCKADDR,
                namelen: size_of::<SockAddrIn6Raw>() as i32,
                lpBuffers: &mut data_wsa,
                dwBufferCount: 1,
                Control: WSABUF {
                    len: (header + cmsg_align(info_len)) as u32,
                    buf: bytes.as_mut_ptr(),
                },
                dwFlags: 0,
            };
            let mut sent: u32 = 0;
            timestamp_ns = monotonic_clock_ns();
            let rc = unsafe { sendmsg(sock, &mut msg, 0, &mut sent, null_mut(), None) };
            if rc == SOCKET_ERROR { SOCKET_ERROR } else { sent as i32 }
        } else {
            timestamp_ns = monotonic_clock_ns();
            unsafe {
                sendto(
                    sock,
                    payload.as_ptr() as *const u8,
                    payload.len() as i32,
                    0,
                    &dst as *const _ as *const SOCKADDR,
                    size_of::<SockAddrIn6Raw>() as i32,
                )
            }
        };
        let attempt = SendAttempt::completed(
            timestamp_ns,
            payload,
            if n == SOCKET_ERROR {
                Err(unsafe { WSAGetLastError() })
            } else {
                Ok(n as usize)
            },
        );
        note_source_failure(&attempt, sendmsg.is_some(), WSAEADDRNOTAVAIL, WSAEINVAL);
        attempt
    }
    #[inline]
    pub fn udp_recv_with_congestion_and_dscp(
        udp_socket: SockHandle,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, Ipv6Addr, u16, bool, bool, Dscp, u64)> {
        udp_recv_with_destination(udp_socket, buf, &mut PacketDestination::default())
    }
    /// Like `udp_recv_with_congestion_and_dscp`, and also reports the local address and interface the datagram
    /// arrived on (IP_PKTINFO/IPV6_PKTINFO; IPv4 arrivals are IPv4-mapped). Left unchanged when Windows did not say.
    pub fn udp_recv_with_destination(
        udp_socket: SockHandle,
        buf: &mut [u8],
        destination: &mut PacketDestination,
    ) -> std::io::Result<(usize, Ipv6Addr, u16, bool, bool, Dscp, u64)> {
        let sock = udp_socket.0;
        let mut data_wsa = WSABUF {
            len: buf.len() as u32,
            buf: buf.as_mut_ptr() as *mut u8,
        };
        let mut name_storage = [0u8; 128];
        let mut control = [0u8; 256];
        let mut msg = WSAMSG {
            name: name_storage.as_mut_ptr() as *mut SOCKADDR,
            namelen: name_storage.len() as i32,
            lpBuffers: &mut data_wsa as *mut WSABUF,
            dwBufferCount: 1,
            Control: WSABUF {
                len: control.len() as u32,
                buf: control.as_mut_ptr() as *mut u8,
            },
            dwFlags: 0,
        };
        let mut nbytes: u32 = 0;
        let rc = unsafe {
            (udp_socket.1)(
                sock,
                &mut msg as *mut WSAMSG,
                &mut nbytes as *mut u32,
                null_mut(),
                None,
            )
        };
        let timestamp_ns = monotonic_clock_ns();
        if rc == SOCKET_ERROR {
            let e = unsafe { WSAGetLastError() };
            if e == WSAEMSGSIZE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "UDP datagram truncated (buffer too small)",
                ));
            }
            return Err(std::io::Error::from_raw_os_error(e));
        }
        if (msg.dwFlags & (MSG_TRUNC as u32)) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP datagram truncated (buffer too small)",
            ));
        }
        let family = u16::from_ne_bytes([name_storage[0], name_storage[1]]) as i32;
        let (src_ip6, src_port) = if family == AF_INET6 as i32 {
            if (msg.namelen as usize) < size_of::<SockAddrIn6Raw>() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "short sockaddr_in6",
                ));
            }
            let sin6 = unsafe { &*(name_storage.as_ptr() as *const SockAddrIn6Raw) };
            (Ipv6Addr::from(sin6.sin6_addr), u16::from_be(sin6.sin6_port))
        } else if family == AF_INET as i32 {
            if (msg.namelen as usize) < size_of::<SockAddrInRaw>() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "short sockaddr_in",
                ));
            }
            let sin = unsafe { &*(name_storage.as_ptr() as *const SockAddrInRaw) };
            let ip4 = std::net::Ipv4Addr::new(
                sin.sin_addr[0],
                sin.sin_addr[1],
                sin.sin_addr[2],
                sin.sin_addr[3],
            );
            (ip4.to_ipv6_mapped(), u16::from_be(sin.sin_port))
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown sockaddr family: {}", family),
            ));
        };
        let mut congested = false;
        let mut ecn_enabled = false;
        let mut dscp = Dscp::BestEffort;
        let ctl_len = msg.Control.len as usize;
        let hdr_aligned = cmsg_hdr_aligned_len();
        let mut off = 0usize;
        while off + size_of::<CMSGHDR>() <= ctl_len {
            let hdr = unsafe { &*(control.as_ptr().add(off) as *const CMSGHDR) };
            let cmsg_len = hdr.cmsg_len as usize;
            if cmsg_len < hdr_aligned {
                break;
            }
            if off + cmsg_len > ctl_len {
                break;
            }
            let data_off = off + hdr_aligned;
            let data_len = cmsg_len - hdr_aligned;
            let level = hdr.cmsg_level;
            let ty = hdr.cmsg_type;
            if (level == IPPROTO_IP as i32 && ty == IP_TOS as i32)
                || (level == IPPROTO_IPV6 as i32 && ty == IPV6_TCLASS as i32)
            {
                let tclass: u8 = if data_len >= 1 { control[data_off] } else { 0 };
                (congested, ecn_enabled, dscp) = decode_tclass(tclass);
            } else if (level == IPPROTO_IP as i32 && ty == CMSG_IP_ECN)
                || (level == IPPROTO_IPV6 as i32 && ty == CMSG_IPV6_ECN)
            {
                if data_len >= size_of::<i32>() {
                    let ecn_val = unsafe { *(control.as_ptr().add(data_off) as *const i32) } as u8;
                    (congested, ecn_enabled, dscp) = decode_tclass(ecn_val & 0b11);
                }
            } else if level == IPPROTO_IPV6 as i32 && ty == IPV6_PKTINFO && data_len >= 20 {
                // IN6_PKTINFO { IN6_ADDR ipi6_addr; ULONG ipi6_ifindex; }
                let d = &control[data_off..data_off + 20];
                destination.address = Ipv6Addr::from(<[u8; 16]>::try_from(&d[..16]).unwrap());
                destination.interface = u32::from_ne_bytes(d[16..20].try_into().unwrap());
            } else if level == IPPROTO_IP as i32 && ty == IP_PKTINFO && data_len >= 8 {
                // IN_PKTINFO { IN_ADDR ipi_addr; ULONG ipi_ifindex; }
                let d = &control[data_off..data_off + 8];
                destination.address = std::net::Ipv4Addr::new(d[0], d[1], d[2], d[3]).to_ipv6_mapped();
                destination.interface = u32::from_ne_bytes(d[4..8].try_into().unwrap());
            }
            let step = cmsg_align(cmsg_len);
            if step == 0 {
                break;
            }
            off = off.saturating_add(step);
        }
        Ok((
            nbytes as usize,
            src_ip6,
            src_port,
            congested,
            ecn_enabled,
            dscp,
            timestamp_ns,
        ))
    }
    unsafe fn probe_local<T: Copy>(family: u16, dst: &T, ip: &str) -> Option<T> {
        unsafe {
            let probe_sock = socket(family as i32, SOCK_DGRAM as i32, IPPROTO_UDP as i32);
            if probe_sock == INVALID_SOCKET {
                return None;
            }
            let ret = if connect(
                probe_sock,
                dst as *const T as *const SOCKADDR,
                size_of::<T>() as i32,
            ) == SOCKET_ERROR
            {
                None
            } else {
                let mut local: T = zeroed();
                let mut local_len = size_of::<T>() as i32;
                (getsockname(
                    probe_sock,
                    &mut local as *mut T as *mut SOCKADDR,
                    &mut local_len as *mut _,
                ) != SOCKET_ERROR
                    && local_len == size_of::<T>() as i32)
                    .then_some(local)
            };
            if closesocket(probe_sock) == SOCKET_ERROR {
                return None;
            }
            ret
        }
    }
    #[inline]
    pub fn udp_probe_source_addresses(
        _udp_socket: SockHandle,
    ) -> (Option<Ipv6Addr>, Option<Ipv6Addr>) {
        let ipv4 = SockAddrInRaw {
            sin_family: AF_INET as u16,
            sin_port: 53u16.to_be(),
            sin_addr: PROBE_V4,
            sin_zero: [0; 8],
        };
        let ipv4 = unsafe { probe_local(AF_INET as u16, &ipv4, "ipv4") }.and_then(|local| {
            usable_probed_v4(std::net::Ipv4Addr::from(local.sin_addr).to_ipv6_mapped())
        });
        let ipv6 = SockAddrIn6Raw {
            sin6_family: AF_INET6 as u16,
            sin6_port: 53u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: PROBE_V6,
            sin6_scope_id: 0,
        };
        let ipv6 = unsafe { probe_local(AF_INET6 as u16, &ipv6, "ipv6") }
            .and_then(|local| usable_probed_v6(Ipv6Addr::from(local.sin6_addr)));
        (ipv4, ipv6)
    }
}
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos {
    use super::posix::*;
    use super::*;
    #[inline]
    pub fn socket_setup() {}
    #[inline]
    pub fn monotonic_clock_setup() {}
    #[inline]
    pub fn monotonic_clock_ns() -> u64 {
        unsafe {
            let time = sys::mach_absolute_time();
            let mut info = std::mem::zeroed::<sys::mach_timebase_info>();
            sys::mach_timebase_info(&mut info);
            time * info.numer as u64 / info.denom as u64
        }
    }
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SockHandle(sys::c_int);
    impl SockHandle {
        /// Caller must own the socket and never use any copy after this call.
        pub(crate) unsafe fn close(self) {
            unsafe {
                sys::close(self.0);
            }
        }
        /// Blocks until this socket is readable, the wake event fires or `timeout` passes.
        /// The socket is (re-)added on every call: closing a socket drops its kqueue
        /// registration, and a replacement can reuse the descriptor number.
        /// `readable` false keeps the socket registered but disabled, so only the wake event or the
        /// timeout end the wait (receive moderation); the next readable wait enables it again.
        pub(crate) fn wait_readable(self, kq: sys::c_int, timeout: std::time::Duration, readable: bool) {
            let add = sys::kevent {
                ident: self.0 as usize,
                filter: sys::EVFILT_READ,
                flags: sys::EV_ADD | if readable { sys::EV_ENABLE } else { sys::EV_DISABLE },
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let ts = sys::timespec {
                tv_sec: timeout.as_secs() as i64,
                tv_nsec: timeout.subsec_nanos() as i64,
            };
            let mut out = [add; 2];
            unsafe {
                sys::kevent(kq, &add, 1, out.as_mut_ptr(), 2, &ts);
            }
        }
    }
    /// Whether `udp_send_from` sends from the requested source.
    pub(crate) fn udp_pins_source(_socket: SockHandle) -> bool {
        true
    }
    #[inline]
    pub fn setup_and_bind_udp_socket(port: u16) -> Option<SockHandle> {
        let fd = unsafe { sys::socket(sys::AF_INET6, sys::SOCK_DGRAM, sys::IPPROTO_UDP) };
        if fd < 0 {
            return setup_failed(None, format_args!("socket() failed"));
        }
        if let Err(what) = set_nonblocking(fd) {
            return setup_failed(Some(fd), format_args!("{what}"));
        }
        if unsafe { setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_V6ONLY, 0) } != 0 {
            return setup_failed(Some(fd), format_args!("Failed to disable IPV6_V6ONLY"));
        }
        let addr = sockaddr_in6([0; 16], port);
        if unsafe {
            sys::bind(
                fd,
                &addr as *const _ as *const sys::sockaddr,
                std::mem::size_of::<sys::sockaddr_in6>() as sys::socklen_t,
            )
        } != 0
        {
            return setup_failed(Some(fd), format_args!("bind([::]:{}) failed", port));
        }
        unsafe {
            if setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_RECVTCLASS, 1) != 0 {
                return setup_failed(Some(fd), format_args!("Failed to enable IPV6_RECVTCLASS"));
            }
            if setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_RECVPKTINFO, 1) != 0 {
                return setup_failed(Some(fd), format_args!("Failed to enable IPV6_RECVPKTINFO"));
            }
            if setsockopt_int(fd, sys::IPPROTO_IPV6, sys::IPV6_DONTFRAG, 1) != 0 {
                return setup_failed(
                    Some(fd),
                    format_args!("Failed to set IPV6_DONTFRAG (required PMTU probing policy)"),
                );
            }
            // The default UDP send buffer is net.inet.udp.maxdgram (9216). A datagram that does not fit
            // fails with EAGAIN every time, which the send path takes as backpressure, so a connection whose
            // TU reaches 8192 never sends again. Buffers above kern.ipc.maxsockbuf are refused: halve until one fits.
            for (opt, name) in [(sys::SO_RCVBUF, "SO_RCVBUF"), (sys::SO_SNDBUF, "SO_SNDBUF")] {
                let mut want: sys::c_int = 16 << 20;
                while want >= 64 << 10 && setsockopt_int(fd, sys::SOL_SOCKET, opt, want) != 0 {
                    want /= 2;
                }
                if want < 64 << 10 {
                    eprintln!(
                        "Failed to raise {name}: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
        }
        Some(SockHandle(fd))
    }
    #[inline]
    pub fn udp_send_with_congestion_and_dscp(
        udp_socket: SockHandle,
        dst_ip6: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
        dscp: Dscp,
        ecn_signal: bool,
    ) -> SendAttempt {
        let source = PacketDestination::default();
        udp_send_from(udp_socket, source, dst_ip6, dst_port, payload, dscp, ecn_signal)
    }
    /// Send from `source` when it is specified and of the destination's family: IPV6_PKTINFO, or IP_PKTINFO for an
    /// IPv4-mapped destination (xnu hands those to the IPv4 output path, which reads IPPROTO_IP options only;
    /// bsd/netinet6/udp6_usrreq.c, bsd/netinet/udp_usrreq.c udp_check_pktinfo). Otherwise the kernel chooses, like
    /// `udp_send_with_congestion_and_dscp`. The interface is only used for link-local sources.
    #[inline]
    pub fn udp_send_from(
        udp_socket: SockHandle,
        source: PacketDestination,
        dst_ip6: Ipv6Addr,
        dst_port: u16,
        payload: &[u8],
        dscp: Dscp,
        ecn_signal: bool,
    ) -> SendAttempt {
        const SO_NET_SERVICE_TYPE: sys::c_int = 0x1116;
        const NET_SERVICE_TYPE_BE: sys::c_int = 0;
        const NET_SERVICE_TYPE_BK: sys::c_int = 1;
        const NET_SERVICE_TYPE_SIG: sys::c_int = 2;
        const NET_SERVICE_TYPE_VO: sys::c_int = 4;
        let fd = udp_socket.0;
        unsafe {
            let svc: sys::c_int = match dscp {
                Dscp::BestEffort => NET_SERVICE_TYPE_BK,
                Dscp::Af11 => NET_SERVICE_TYPE_BE,
                Dscp::Af21 => NET_SERVICE_TYPE_SIG,
                Dscp::Ef => NET_SERVICE_TYPE_VO,
            };
            let _ = setsockopt_int(fd, sys::SOL_SOCKET, SO_NET_SERVICE_TYPE, svc);
        }
        let is_v4 = dst_ip6.to_ipv4_mapped().is_some();
        let explicit = !source.address.is_unspecified() && source.address.to_ipv4_mapped().is_some() == is_v4;
        let mut sin6 = sockaddr_in6(dst_ip6.octets(), dst_port);
        let mut iov = sys::iovec {
            iov_base: payload.as_ptr() as *mut sys::c_void,
            iov_len: payload.len(),
        };
        let mut cbuf = [0u8; 128];
        let sin6_len = std::mem::size_of::<sys::sockaddr_in6>() as sys::socklen_t;
        let mut msg = msghdr(
            (&mut sin6 as *mut sys::sockaddr_in6).cast::<sys::c_void>(),
            sin6_len,
            &mut iov,
            &mut cbuf,
        );
        let tclass_byte = tclass_byte(dscp, ecn_signal);
        unsafe {
            let cmsg = sys::CMSG_FIRSTHDR(&msg as *const _ as *mut _);
            if cmsg.is_null() {
                panic!("CMSG_FIRSTHDR returned null");
            }
            (*cmsg).cmsg_level = sys::IPPROTO_IPV6;
            (*cmsg).cmsg_type = sys::IPV6_TCLASS;
            (*cmsg).cmsg_len = sys::CMSG_LEN(std::mem::size_of::<sys::c_int>() as _) as _;
            let data = sys::CMSG_DATA(cmsg).cast::<sys::c_int>();
            *data = tclass_byte as sys::c_int;
            let mut used = sys::CMSG_SPACE(std::mem::size_of::<sys::c_int>() as _) as usize;
            if explicit {
                // msg_controllen must cover the next header for CMSG_NXTHDR to return it.
                msg.msg_controllen = cbuf.len() as _;
                let cmsg2 = sys::CMSG_NXTHDR(&msg as *const _ as *mut _, cmsg);
                if cmsg2.is_null() {
                    panic!("CMSG_NXTHDR returned null");
                }
                if let Some(v4) = source.address.to_ipv4_mapped() {
                    // struct in_pktinfo { u_int ipi_ifindex; in_addr ipi_spec_dst; in_addr ipi_addr; }
                    (*cmsg2).cmsg_level = sys::IPPROTO_IP;
                    (*cmsg2).cmsg_type = sys::IP_PKTINFO;
                    (*cmsg2).cmsg_len = sys::CMSG_LEN(12) as _;
                    let info = sys::CMSG_DATA(cmsg2);
                    std::ptr::write_bytes(info, 0, 12);
                    std::ptr::copy_nonoverlapping(v4.octets().as_ptr(), info.add(4), 4);
                    used += sys::CMSG_SPACE(12) as usize;
                } else {
                    (*cmsg2).cmsg_level = sys::IPPROTO_IPV6;
                    (*cmsg2).cmsg_type = sys::IPV6_PKTINFO;
                    (*cmsg2).cmsg_len = sys::CMSG_LEN(std::mem::size_of::<sys::in6_pktinfo>() as _) as _;
                    let info = sys::CMSG_DATA(cmsg2) as *mut sys::in6_pktinfo;
                    std::ptr::write_bytes(info as *mut u8, 0, std::mem::size_of::<sys::in6_pktinfo>());
                    (*info).ipi6_addr = sys::in6_addr {
                        s6_addr: source.address.octets(),
                    };
                    (*info).ipi6_ifindex = if source.address.is_unicast_link_local() {
                        source.interface as _
                    } else {
                        0
                    };
                    used += sys::CMSG_SPACE(std::mem::size_of::<sys::in6_pktinfo>() as _) as usize;
                }
            }
            msg.msg_controllen = used as _;
            let timestamp_ns = monotonic_clock_ns();
            let n = sys::sendmsg(fd, &msg as *const _ as *mut _, 0);
            let attempt = SendAttempt::completed(
                timestamp_ns,
                payload,
                if n < 0 {
                    Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
                } else {
                    Ok(n as usize)
                },
            );
            note_source_failure(&attempt, explicit, sys::EADDRNOTAVAIL, sys::EINVAL);
            attempt
        }
    }
    #[inline]
    pub fn udp_recv_with_congestion_and_dscp(
        udp_socket: SockHandle,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, Ipv6Addr, u16, bool, bool, Dscp, u64)> {
        udp_recv_with_destination(udp_socket, buf, &mut PacketDestination::default())
    }
    /// Like `udp_recv_with_congestion_and_dscp`, and also reports the local address and interface the datagram
    /// arrived on (IPV6_PKTINFO; IPv4 arrivals are IPv4-mapped). Left unchanged when the kernel did not say.
    pub fn udp_recv_with_destination(
        udp_socket: SockHandle,
        buf: &mut [u8],
        destination: &mut PacketDestination,
    ) -> std::io::Result<(usize, Ipv6Addr, u16, bool, bool, Dscp, u64)> {
        let fd = udp_socket.0;
        let mut iov = sys::iovec {
            iov_base: buf.as_mut_ptr() as *mut sys::c_void,
            iov_len: buf.len(),
        };
        let mut addr_storage: sys::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut cbuf = [0u8; 128];
        let addr_len = std::mem::size_of::<sys::sockaddr_storage>() as sys::socklen_t;
        let mut msg = msghdr(
            (&mut addr_storage as *mut _) as *mut sys::c_void,
            addr_len,
            &mut iov,
            &mut cbuf,
        );
        let n = unsafe { sys::recvmsg(fd, &mut msg as *mut sys::msghdr, 0) };
        let timestamp_ns = monotonic_clock_ns();
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (msg.msg_flags & sys::MSG_TRUNC) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP datagram truncated (buffer too small)",
            ));
        }
        let (src_ip6, src_port) = if (addr_storage.ss_family as i32) == sys::AF_INET {
            let sin: &sys::sockaddr_in =
                unsafe { &*(&addr_storage as *const _ as *const sys::sockaddr_in) };
            let ip4 = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            (ip4.to_ipv6_mapped(), port)
        } else if (addr_storage.ss_family as i32) == sys::AF_INET6 {
            let sin6: &sys::sockaddr_in6 =
                unsafe { &*(&addr_storage as *const _ as *const sys::sockaddr_in6) };
            let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            (ip6, port)
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown sockaddr family",
            ));
        };
        let mut congested = false;
        let mut ecn_enabled = false;
        let mut dscp = Dscp::BestEffort;
        unsafe {
            let mut cmsg_ptr = sys::CMSG_FIRSTHDR(&msg as *const _ as *mut _);
            while !cmsg_ptr.is_null() {
                let cmsg = &*cmsg_ptr;
                if cmsg.cmsg_level == sys::IPPROTO_IPV6 && cmsg.cmsg_type == sys::IPV6_TCLASS {
                    let data = sys::CMSG_DATA(cmsg_ptr) as *const sys::c_int;
                    (congested, ecn_enabled, dscp) = decode_tclass((*data as u32 & 0xFF) as u8);
                } else if cmsg.cmsg_level == sys::IPPROTO_IPV6 && cmsg.cmsg_type == sys::IPV6_PKTINFO {
                    // IPv4 arrivals on this dual-stack socket also come as IPV6_PKTINFO, IPv4-mapped
                    // (xnu bsd/netinet6/ip6_input.c, ip6_savecontrol_v4).
                    let info = (sys::CMSG_DATA(cmsg_ptr) as *const sys::in6_pktinfo).read_unaligned();
                    destination.address = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    destination.interface = info.ipi6_ifindex as u32;
                }
                cmsg_ptr = sys::CMSG_NXTHDR(&msg as *const _ as *mut _, cmsg_ptr);
            }
        }
        Ok((
            n as usize,
            src_ip6,
            src_port,
            congested,
            ecn_enabled,
            dscp,
            timestamp_ns,
        ))
    }
    #[inline]
    pub fn udp_probe_source_addresses(
        _udp_socket: SockHandle,
    ) -> (Option<Ipv6Addr>, Option<Ipv6Addr>) {
        (probe_v4_source(), probe_v6_source())
    }
}
pub(crate) mod platform {
    #![allow(unsafe_code)]
    #[cfg(cosmo)]
    pub(crate) mod cosmo {
        //! Cosmopolitan (APE) build: `cfg(cosmo)` on an `os = "linux"` musl target.
        //!
        //! Contract with cosmo-compat (the shim cargo-cosmo links into every cosmo binary; STP has no Cargo dependency on it):
        //! STP speaks Linux numbering and Linux struct layouts through the plain libc names, and cosmo-compat translates to the
        //! running host at the libc boundary, including errno back to Linux values. So every type, constant and declaration is
        //! the Linux one. What is added here is what Linux does not have: the host the APE landed on (for capability decisions
        //! only; host-numbered values must never be passed into a wrapped call, where they would be translated a second time),
        //! a portable wake pair instead of eventfd (not in libcosmo), and entropy through cosmo's portable getrandom.
        #![allow(non_camel_case_types, non_upper_case_globals, dead_code)]
        pub use super::linux::*;
        pub const SOCK_STREAM: c_int = 1;
        pub const SOCK_NONBLOCK: c_int = O_NONBLOCK;
        pub const SOCK_CLOEXEC: c_int = O_CLOEXEC;
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Host {
            Linux,
            Windows,
            Xnu,
            Other(c_int),
        }
        const HOSTLINUX: c_int = 1;
        const HOSTWINDOWS: c_int = 4;
        const HOSTXNU: c_int = 8;
        unsafe extern "C" {
            static __hostos: c_int;
            pub fn socketpair(domain: c_int, ty: c_int, protocol: c_int, sv: *mut c_int) -> c_int;
            fn getrandom(buf: *mut c_void, len: size_t, flags: c_uint) -> ssize_t;
            fn cosmo_futex_wait(
                word: *mut c_int,
                expected: c_int,
                pshared: c_char,
                clock: c_int,
                abstime: *const timespec,
            ) -> c_int;
            fn cosmo_futex_wake(word: *mut c_int, count: c_int, pshared: c_char) -> c_int;
        }
        #[inline]
        pub fn futex_wait(word: &core::sync::atomic::AtomicU32, expected: u32) {
            unsafe {
                cosmo_futex_wait(
                    word.as_ptr().cast(),
                    expected as c_int,
                    0,
                    0,
                    core::ptr::null(),
                );
            }
        }
        #[inline]
        pub fn futex_wake_all(word: &core::sync::atomic::AtomicU32) {
            unsafe {
                cosmo_futex_wake(word.as_ptr().cast(), i32::MAX, 0);
            }
        }
        pub fn host() -> Host {
            match unsafe { core::ptr::read_volatile(&raw const __hostos) } {
                HOSTLINUX => Host::Linux,
                HOSTWINDOWS => Host::Windows,
                HOSTXNU => Host::Xnu,
                other => Host::Other(other),
            }
        }
        pub fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
            let mut rest = &mut buf[..];
            while !rest.is_empty() {
                let n = unsafe { getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return Err(err);
                }
                if n == 0 || n as usize > rest.len() {
                    return Err(std::io::Error::other(
                        "getrandom returned an impossible length",
                    ));
                }
                rest = &mut rest[n as usize..];
            }
            Ok(())
        }
        pub fn thread_cpu_time_us() -> Option<(u64, u64)> {
            if host() != Host::Linux {
                return None;
            }
            let mut ru: rusage = unsafe { core::mem::zeroed() };
            if unsafe { getrusage(RUSAGE_THREAD, &mut ru) } != 0 {
                return None;
            }
            let us = |t: timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
            Some((us(ru.ru_utime), us(ru.ru_stime)))
        }
    }
    #[cfg(any(cosmo, target_os = "linux"))]
    pub(crate) mod linux {
        #![allow(
            non_camel_case_types,
            non_upper_case_globals,
            non_snake_case,
            dead_code
        )]
        #[cfg(not(all(
            target_pointer_width = "64",
            target_endian = "little",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            ),
        )))]
        compile_error!(
            "STP's in-crate Linux ABI bindings cover 64-bit little-endian x86_64/aarch64/riscv64/loongarch64 only"
        );
        pub use core::ffi::c_void;
        pub type c_char = i8;
        pub type c_int = i32;
        pub type c_uint = u32;
        pub type c_long = i64;
        pub type c_short = i16;
        pub type size_t = usize;
        pub type ssize_t = isize;
        pub type socklen_t = u32;
        pub type sa_family_t = u16;
        pub type nfds_t = u64;
        pub type clockid_t = c_int;
        pub type time_t = i64;
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct sockaddr {
            pub sa_family: sa_family_t,
            pub sa_data: [c_char; 14],
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct in_addr {
            pub s_addr: u32,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct sockaddr_in {
            pub sin_family: sa_family_t,
            pub sin_port: u16,
            pub sin_addr: in_addr,
            pub sin_zero: [u8; 8],
        }
        #[repr(C, align(4))]
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct in6_addr {
            pub s6_addr: [u8; 16],
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct sockaddr_in6 {
            pub sin6_family: sa_family_t,
            pub sin6_port: u16,
            pub sin6_flowinfo: u32,
            pub sin6_addr: in6_addr,
            pub sin6_scope_id: u32,
        }
        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct sockaddr_storage {
            pub ss_family: sa_family_t,
            __ss_padding: [u8; 118],
            __ss_align: u64,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct iovec {
            pub iov_base: *mut c_void,
            pub iov_len: size_t,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct msghdr {
            pub msg_name: *mut c_void,
            pub msg_namelen: socklen_t,
            pub msg_iov: *mut iovec,
            pub msg_iovlen: size_t,
            pub msg_control: *mut c_void,
            pub msg_controllen: size_t,
            pub msg_flags: c_int,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct cmsghdr {
            pub cmsg_len: size_t,
            pub cmsg_level: c_int,
            pub cmsg_type: c_int,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct in6_pktinfo {
            pub ipi6_addr: in6_addr,
            pub ipi6_ifindex: c_uint,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct pollfd {
            pub fd: c_int,
            pub events: c_short,
            pub revents: c_short,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct timespec {
            pub tv_sec: time_t,
            pub tv_nsec: c_long,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct ifaddrs {
            pub ifa_next: *mut ifaddrs,
            pub ifa_name: *mut c_char,
            pub ifa_flags: c_uint,
            pub ifa_addr: *mut sockaddr,
            pub ifa_netmask: *mut sockaddr,
            pub ifa_ifu: *mut sockaddr,
            pub ifa_data: *mut c_void,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct timeval {
            pub tv_sec: time_t,
            pub tv_usec: i64,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct rusage {
            pub ru_utime: timeval,
            pub ru_stime: timeval,
            pub ru_maxrss: c_long,
            pub ru_ixrss: c_long,
            pub ru_idrss: c_long,
            pub ru_isrss: c_long,
            pub ru_minflt: c_long,
            pub ru_majflt: c_long,
            pub ru_nswap: c_long,
            pub ru_inblock: c_long,
            pub ru_oublock: c_long,
            pub ru_msgsnd: c_long,
            pub ru_msgrcv: c_long,
            pub ru_nsignals: c_long,
            pub ru_nvcsw: c_long,
            pub ru_nivcsw: c_long,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct rlimit {
            pub rlim_cur: u64,
            pub rlim_max: u64,
        }
        pub const AF_UNIX: c_int = 1;
        pub const AF_INET: c_int = 2;
        pub const AF_INET6: c_int = 10;
        pub const SOCK_DGRAM: c_int = 2;
        pub const IPPROTO_IP: c_int = 0;
        pub const IPPROTO_UDP: c_int = 17;
        pub const IPPROTO_IPV6: c_int = 41;
        pub const SOL_SOCKET: c_int = 1;
        pub const SO_REUSEADDR: c_int = 2;
        pub const SO_SNDBUF: c_int = 7;
        pub const SO_RCVBUF: c_int = 8;
        pub const SO_REUSEPORT: c_int = 15;
        pub const SO_SNDBUFFORCE: c_int = 32;
        pub const SO_RCVBUFFORCE: c_int = 33;
        pub const SO_MEMINFO: c_int = 55;
        pub const SK_MEMINFO_VARS: usize = 9;
        pub const SK_MEMINFO_DROPS: usize = 8;
        pub const IP_TOS: c_int = 1;
        pub const IP_MTU_DISCOVER: c_int = 10;
        pub const IP_RECVTOS: c_int = 13;
        pub const IP_PMTUDISC_PROBE: c_int = 3;
        pub const IPV6_MTU_DISCOVER: c_int = 23;
        pub const IPV6_V6ONLY: c_int = 26;
        pub const IPV6_RECVPKTINFO: c_int = 49;
        pub const IPV6_PKTINFO: c_int = 50;
        pub const IP_PKTINFO: c_int = 8;
        pub const IPV6_RECVTCLASS: c_int = 66;
        pub const IPV6_TCLASS: c_int = 67;
        pub const IPV6_DONTFRAG: c_int = 62;
        pub const IPV6_PMTUDISC_PROBE: c_int = 3;
        pub const F_GETFD: c_int = 1;
        pub const F_GETFL: c_int = 3;
        pub const F_SETFL: c_int = 4;
        pub const F_DUPFD_CLOEXEC: c_int = 1030;
        pub const O_NONBLOCK: c_int = 0o4000;
        pub const O_CLOEXEC: c_int = 0o2000000;
        pub const EFD_NONBLOCK: c_int = O_NONBLOCK;
        pub const EFD_CLOEXEC: c_int = O_CLOEXEC;
        pub const POLLIN: c_short = 0x1;
        pub const MSG_TRUNC: c_int = 0x20;
        pub const CLOCK_MONOTONIC_RAW: clockid_t = 4;
        pub const RLIMIT_NOFILE: c_int = 7;
        pub const RUSAGE_SELF: c_int = 0;
        pub const RUSAGE_THREAD: c_int = 1;
        pub const FUTEX_WAIT: c_int = 0;
        pub const FUTEX_WAKE: c_int = 1;
        pub const FUTEX_PRIVATE_FLAG: c_int = 128;
        #[cfg(target_arch = "x86_64")]
        pub const SYS_futex: c_long = 202;
        #[cfg(not(target_arch = "x86_64"))]
        pub const SYS_futex: c_long = 98;
        #[cfg(target_arch = "x86_64")]
        pub const SYS_getrandom: c_long = 318;
        #[cfg(not(target_arch = "x86_64"))]
        pub const SYS_getrandom: c_long = 278;
        pub const EPERM: c_int = 1;
        pub const EINTR: c_int = 4;
        pub const EBADF: c_int = 9;
        pub const EAGAIN: c_int = 11;
        pub const EWOULDBLOCK: c_int = EAGAIN;
        pub const EINVAL: c_int = 22;
        pub const ENOSYS: c_int = 38;
        pub const EMSGSIZE: c_int = 90;
        pub const ENOPROTOOPT: c_int = 92;
        pub const EAFNOSUPPORT: c_int = 97;
        pub const EADDRNOTAVAIL: c_int = 99;
        pub const ENETDOWN: c_int = 100;
        pub const ENETUNREACH: c_int = 101;
        pub const ENOBUFS: c_int = 105;
        pub const ECONNREFUSED: c_int = 111;
        pub const EHOSTDOWN: c_int = 112;
        pub const EHOSTUNREACH: c_int = 113;
        unsafe extern "C" {
            pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
            pub fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: socklen_t,
            ) -> c_int;
            pub fn getsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *mut c_void,
                len: *mut socklen_t,
            ) -> c_int;
            pub fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
            pub fn connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
            pub fn getsockname(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t) -> c_int;
            pub fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t;
            pub fn recvmsg(fd: c_int, msg: *mut msghdr, flags: c_int) -> ssize_t;
            pub fn close(fd: c_int) -> c_int;
            pub fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t;
            pub fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t;
            pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
            pub fn poll(fds: *mut pollfd, nfds: nfds_t, timeout_ms: c_int) -> c_int;
            pub fn ppoll(
                fds: *mut pollfd,
                nfds: nfds_t,
                timeout: *const timespec,
                sigmask: *const c_void,
            ) -> c_int;
            pub fn eventfd(initval: c_uint, flags: c_int) -> c_int;
            pub fn clock_gettime(clock: clockid_t, ts: *mut timespec) -> c_int;
            pub fn syscall(number: c_long, ...) -> c_long;
            pub fn getifaddrs(ifap: *mut *mut ifaddrs) -> c_int;
            pub fn freeifaddrs(ifa: *mut ifaddrs);
            pub fn getrlimit(resource: c_int, rlim: *mut rlimit) -> c_int;
            pub fn getrusage(who: c_int, usage: *mut rusage) -> c_int;
        }
        #[cfg(not(cosmo))]
        #[inline]
        pub fn futex_wait(word: &core::sync::atomic::AtomicU32, expected: u32) {
            unsafe {
                syscall(
                    SYS_futex,
                    word.as_ptr(),
                    FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                    expected,
                    core::ptr::null::<timespec>(),
                );
            }
        }
        #[cfg(not(cosmo))]
        #[inline]
        pub fn futex_wake_all(word: &core::sync::atomic::AtomicU32) {
            unsafe {
                syscall(
                    SYS_futex,
                    word.as_ptr(),
                    FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
                    i32::MAX,
                );
            }
        }
        #[cfg(not(cosmo))]
        pub fn thread_cpu_time_us() -> Option<(u64, u64)> {
            let mut ru: rusage = unsafe { core::mem::zeroed() };
            if unsafe { getrusage(RUSAGE_THREAD, &mut ru) } != 0 {
                return None;
            }
            let us = |t: timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
            Some((us(ru.ru_utime), us(ru.ru_stime)))
        }
        const CMSG_ALIGN_TO: usize = core::mem::size_of::<usize>();
        #[inline]
        pub const fn CMSG_ALIGN(len: usize) -> usize {
            (len + CMSG_ALIGN_TO - 1) & !(CMSG_ALIGN_TO - 1)
        }
        #[inline]
        pub const fn CMSG_SPACE(len: u32) -> u32 {
            (CMSG_ALIGN(len as usize) + CMSG_ALIGN(core::mem::size_of::<cmsghdr>())) as u32
        }
        #[inline]
        pub const fn CMSG_LEN(len: u32) -> u32 {
            (CMSG_ALIGN(core::mem::size_of::<cmsghdr>()) + len as usize) as u32
        }
        /// # Safety
        /// `cmsg` must point at a header inside a control buffer.
        #[inline]
        pub unsafe fn CMSG_DATA(cmsg: *const cmsghdr) -> *mut u8 {
            unsafe { (cmsg as *mut u8).add(CMSG_ALIGN(core::mem::size_of::<cmsghdr>())) }
        }
        /// # Safety
        /// `msg` must point at a valid msghdr.
        #[inline]
        pub unsafe fn CMSG_FIRSTHDR(msg: *const msghdr) -> *mut cmsghdr {
            let msg = unsafe { &*msg };
            if msg.msg_controllen >= core::mem::size_of::<cmsghdr>() {
                msg.msg_control as *mut cmsghdr
            } else {
                core::ptr::null_mut()
            }
        }
        /// # Safety
        /// `msg` must point at a valid msghdr and `cmsg` at a header inside its control buffer.
        #[inline]
        pub unsafe fn CMSG_NXTHDR(msg: *const msghdr, cmsg: *const cmsghdr) -> *mut cmsghdr {
            let hdr = core::mem::size_of::<cmsghdr>();
            let msg = unsafe { &*msg };
            let len = unsafe { (*cmsg).cmsg_len };
            if len < hdr {
                return core::ptr::null_mut();
            }
            let end = (msg.msg_control as usize).saturating_add(msg.msg_controllen);
            let next = (cmsg as usize).saturating_add(CMSG_ALIGN(len));
            if next.saturating_add(hdr) > end {
                return core::ptr::null_mut();
            }
            let next_len = unsafe { (*(next as *const cmsghdr)).cmsg_len };
            if next.saturating_add(CMSG_ALIGN(next_len)) > end {
                return core::ptr::null_mut();
            }
            next as *mut cmsghdr
        }
        #[cfg(not(cosmo))]
        pub fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
            fill_random_with(buf, |rest| {
                let n = unsafe { syscall(SYS_getrandom, rest.as_mut_ptr(), rest.len(), 0 as c_uint) };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            })
        }
        #[cfg(not(cosmo))]
        pub(super) fn fill_random_with(
            buf: &mut [u8],
            mut read: impl FnMut(&mut [u8]) -> std::io::Result<usize>,
        ) -> std::io::Result<()> {
            let mut rest = &mut buf[..];
            while !rest.is_empty() {
                let n = match read(rest) {
                    Ok(n) => n,
                    Err(err) if err.raw_os_error() == Some(EINTR) => continue,
                    Err(err) => return Err(err),
                };
                if n == 0 || n > rest.len() {
                    return Err(std::io::Error::other(
                        "getrandom returned an impossible length",
                    ));
                }
                rest = &mut rest[n..];
            }
            Ok(())
        }
    }
    #[cfg(cosmo)]
    pub(crate) use cosmo as sys;
    #[cfg(all(not(cosmo), target_os = "linux"))]
    pub(crate) use linux as sys;
    #[cfg(all(not(cosmo), target_os = "macos"))]
    pub(crate) mod macos {
        #![allow(
            non_camel_case_types,
            non_upper_case_globals,
            non_snake_case,
            dead_code
        )]
        #[cfg(not(all(
            target_pointer_width = "64",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        compile_error!("STP's in-crate Darwin ABI bindings cover 64-bit x86_64/aarch64 macOS only");
        pub use core::ffi::c_void;
        pub type c_char = i8;
        pub type c_int = i32;
        pub type c_uint = u32;
        pub type size_t = usize;
        pub type ssize_t = isize;
        pub type socklen_t = u32;
        pub type sa_family_t = u8;
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct sockaddr {
            pub sa_len: u8,
            pub sa_family: sa_family_t,
            pub sa_data: [c_char; 14],
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct in_addr {
            pub s_addr: u32,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct sockaddr_in {
            pub sin_len: u8,
            pub sin_family: sa_family_t,
            pub sin_port: u16,
            pub sin_addr: in_addr,
            pub sin_zero: [c_char; 8],
        }
        #[repr(C, align(4))]
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct in6_addr {
            pub s6_addr: [u8; 16],
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct sockaddr_in6 {
            pub sin6_len: u8,
            pub sin6_family: sa_family_t,
            pub sin6_port: u16,
            pub sin6_flowinfo: u32,
            pub sin6_addr: in6_addr,
            pub sin6_scope_id: u32,
        }
        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct sockaddr_storage {
            pub ss_len: u8,
            pub ss_family: sa_family_t,
            __ss_pad1: [u8; 6],
            __ss_align: i64,
            __ss_pad2: [u8; 112],
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct iovec {
            pub iov_base: *mut c_void,
            pub iov_len: size_t,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct msghdr {
            pub msg_name: *mut c_void,
            pub msg_namelen: socklen_t,
            pub msg_iov: *mut iovec,
            pub msg_iovlen: c_int,
            pub msg_control: *mut c_void,
            pub msg_controllen: socklen_t,
            pub msg_flags: c_int,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct cmsghdr {
            pub cmsg_len: socklen_t,
            pub cmsg_level: c_int,
            pub cmsg_type: c_int,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct in6_pktinfo {
            pub ipi6_addr: in6_addr,
            pub ipi6_ifindex: c_uint,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct timeval {
            pub tv_sec: i64,
            pub tv_usec: i32,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct rusage {
            pub ru_utime: timeval,
            pub ru_stime: timeval,
            pub ru_maxrss: i64,
            pub ru_ixrss: i64,
            pub ru_idrss: i64,
            pub ru_isrss: i64,
            pub ru_minflt: i64,
            pub ru_majflt: i64,
            pub ru_nswap: i64,
            pub ru_inblock: i64,
            pub ru_oublock: i64,
            pub ru_msgsnd: i64,
            pub ru_msgrcv: i64,
            pub ru_nsignals: i64,
            pub ru_nvcsw: i64,
            pub ru_nivcsw: i64,
        }
        pub const RUSAGE_SELF: c_int = 0;
        #[repr(C)]
        #[derive(Copy, Clone, Debug, Default)]
        pub struct mach_timebase_info {
            pub numer: u32,
            pub denom: u32,
        }
        pub const AF_INET: c_int = 2;
        pub const AF_INET6: c_int = 30;
        pub const SOCK_DGRAM: c_int = 2;
        pub const IPPROTO_IP: c_int = 0;
        pub const IPPROTO_UDP: c_int = 17;
        pub const IPPROTO_IPV6: c_int = 41;
        pub const SOL_SOCKET: c_int = 0xffff;
        pub const SO_SNDBUF: c_int = 0x1001;
        pub const SO_RCVBUF: c_int = 0x1002;
        pub const IP_TOS: c_int = 3;
        pub const IPV6_V6ONLY: c_int = 27;
        pub const IPV6_RECVTCLASS: c_int = 35;
        pub const IPV6_TCLASS: c_int = 36;
        pub const IPV6_PKTINFO: c_int = 46;
        pub const IP_PKTINFO: c_int = 26;
        pub const IPV6_RECVPKTINFO: c_int = 61;
        pub const IPV6_DONTFRAG: c_int = 62;
        pub const F_GETFL: c_int = 3;
        pub const F_SETFL: c_int = 4;
        pub const O_NONBLOCK: c_int = 0x4;
        pub const MSG_TRUNC: c_int = 0x10;
        pub const EINTR: c_int = 4;
        pub const EBADF: c_int = 9;
        pub const EINVAL: c_int = 22;
        pub const EAGAIN: c_int = 35;
        pub const EWOULDBLOCK: c_int = EAGAIN;
        pub const EMSGSIZE: c_int = 40;
        pub const ENOPROTOOPT: c_int = 42;
        pub const EAFNOSUPPORT: c_int = 47;
        pub const EADDRNOTAVAIL: c_int = 49;
        pub const ENETDOWN: c_int = 50;
        pub const ENETUNREACH: c_int = 51;
        pub const ENOBUFS: c_int = 55;
        pub const ECONNREFUSED: c_int = 61;
        pub const EHOSTDOWN: c_int = 64;
        pub const EHOSTUNREACH: c_int = 65;
        pub const GETENTROPY_MAX: usize = 256;
        unsafe extern "C" {
            pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
            pub fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: socklen_t,
            ) -> c_int;
            pub fn getsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *mut c_void,
                len: *mut socklen_t,
            ) -> c_int;
            pub fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
            pub fn connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
            pub fn getsockname(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t) -> c_int;
            pub fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t;
            pub fn recvmsg(fd: c_int, msg: *mut msghdr, flags: c_int) -> ssize_t;
            pub fn close(fd: c_int) -> c_int;
            pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
            pub fn getentropy(buf: *mut c_void, len: size_t) -> c_int;
            pub fn getrusage(who: c_int, usage: *mut rusage) -> c_int;
            pub fn mach_absolute_time() -> u64;
            pub fn mach_timebase_info(info: *mut mach_timebase_info) -> c_int;
            pub fn kqueue() -> c_int;
            pub fn kevent(
                kq: c_int,
                changes: *const kevent,
                nchanges: c_int,
                events: *mut kevent,
                nevents: c_int,
                timeout: *const timespec,
            ) -> c_int;
        }
        /// `struct kevent` (sys/event.h).
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct kevent {
            pub ident: usize,
            pub filter: i16,
            pub flags: u16,
            pub fflags: u32,
            pub data: isize,
            pub udata: *mut c_void,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct timespec {
            pub tv_sec: i64,
            pub tv_nsec: i64,
        }
        pub const EVFILT_READ: i16 = -1;
        pub const EVFILT_USER: i16 = -10;
        pub const EV_ADD: u16 = 0x1;
        pub const EV_ENABLE: u16 = 0x4;
        pub const EV_DISABLE: u16 = 0x8;
        pub const EV_CLEAR: u16 = 0x20;
        pub const NOTE_TRIGGER: u32 = 0x0100_0000;
        pub const F_SETFD: c_int = 2;
        pub const FD_CLOEXEC: c_int = 1;
        #[inline]
        pub const fn CMSG_ALIGN(len: usize) -> usize {
            (len + 3) & !3
        }
        #[inline]
        pub const fn CMSG_SPACE(len: u32) -> u32 {
            (CMSG_ALIGN(core::mem::size_of::<cmsghdr>()) + CMSG_ALIGN(len as usize)) as u32
        }
        #[inline]
        pub const fn CMSG_LEN(len: u32) -> u32 {
            (CMSG_ALIGN(core::mem::size_of::<cmsghdr>()) + len as usize) as u32
        }
        /// # Safety
        /// `cmsg` must point at a header inside a control buffer.
        #[inline]
        pub unsafe fn CMSG_DATA(cmsg: *const cmsghdr) -> *mut u8 {
            unsafe { (cmsg as *mut u8).add(CMSG_ALIGN(core::mem::size_of::<cmsghdr>())) }
        }
        /// # Safety
        /// `msg` must point at a valid msghdr.
        #[inline]
        pub unsafe fn CMSG_FIRSTHDR(msg: *const msghdr) -> *mut cmsghdr {
            let msg = unsafe { &*msg };
            if msg.msg_controllen as usize >= core::mem::size_of::<cmsghdr>() {
                msg.msg_control as *mut cmsghdr
            } else {
                core::ptr::null_mut()
            }
        }
        /// # Safety
        /// `msg` must point at a valid msghdr and `cmsg` be null or a header inside its control buffer.
        #[inline]
        pub unsafe fn CMSG_NXTHDR(msg: *const msghdr, cmsg: *const cmsghdr) -> *mut cmsghdr {
            if cmsg.is_null() {
                return unsafe { CMSG_FIRSTHDR(msg) };
            }
            let msg = unsafe { &*msg };
            let step = CMSG_ALIGN(unsafe { (*cmsg).cmsg_len } as usize);
            let end = (msg.msg_control as usize).saturating_add(msg.msg_controllen as usize);
            let next = (cmsg as usize).saturating_add(step);
            if next.saturating_add(CMSG_ALIGN(core::mem::size_of::<cmsghdr>())) > end {
                core::ptr::null_mut()
            } else {
                next as *mut cmsghdr
            }
        }
        pub fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
            for chunk in buf.chunks_mut(GETENTROPY_MAX) {
                loop {
                    if unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) } == 0 {
                        break;
                    }
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(EINTR) {
                        return Err(err);
                    }
                }
            }
            Ok(())
        }
        const _: () = {
            use core::mem::{align_of, offset_of, size_of};
            assert!(
                size_of::<sockaddr>() == 16
                    && size_of::<sockaddr_in>() == 16
                    && size_of::<sockaddr_in6>() == 28
                    && size_of::<sockaddr_storage>() == 128
            );
            assert!(
                offset_of!(sockaddr_in6, sin6_family) == 1
                    && offset_of!(sockaddr_in6, sin6_port) == 2
                    && offset_of!(sockaddr_in6, sin6_addr) == 8
                    && offset_of!(sockaddr_in6, sin6_scope_id) == 24
            );
            assert!(
                offset_of!(sockaddr_in, sin_addr) == 4
                    && offset_of!(sockaddr_storage, ss_family) == 1
                    && align_of::<sockaddr_storage>() == 8
            );
            assert!(
                size_of::<msghdr>() == 48
                    && offset_of!(msghdr, msg_iov) == 16
                    && offset_of!(msghdr, msg_iovlen) == 24
            );
            assert!(
                offset_of!(msghdr, msg_control) == 32
                    && offset_of!(msghdr, msg_controllen) == 40
                    && offset_of!(msghdr, msg_flags) == 44
            );
            assert!(
                size_of::<cmsghdr>() == 12
                    && size_of::<in6_pktinfo>() == 20
                    && size_of::<mach_timebase_info>() == 8
            );
            assert!(
                size_of::<timeval>() == 16
                    && size_of::<rusage>() == 144
                    && offset_of!(rusage, ru_maxrss) == 32
            );
            assert!(
                CMSG_LEN(4) == 16 && CMSG_SPACE(4) == 16 && CMSG_SPACE(20) == 32 && CMSG_SPACE(1) == 16
            );
        };
    }
    #[cfg(all(not(cosmo), target_os = "macos"))]
    pub(crate) use macos as sys;
    #[cfg(all(not(cosmo), windows))]
    pub(crate) mod windows {
        #![allow(
            non_camel_case_types,
            non_upper_case_globals,
            non_snake_case,
            dead_code,
            clippy::upper_case_acronyms
        )]
        pub use core::ffi::c_void;
        pub type SOCKET = usize;
        pub type ADDRESS_FAMILY = u16;
        pub type HANDLE = *mut c_void;
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct SOCKADDR {
            pub sa_family: ADDRESS_FAMILY,
            pub sa_data: [i8; 14],
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct WSABUF {
            pub len: u32,
            pub buf: *mut u8,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct WSAMSG {
            pub name: *mut SOCKADDR,
            pub namelen: i32,
            pub lpBuffers: *mut WSABUF,
            pub dwBufferCount: u32,
            pub Control: WSABUF,
            pub dwFlags: u32,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct CMSGHDR {
            pub cmsg_len: usize,
            pub cmsg_level: i32,
            pub cmsg_type: i32,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct GUID {
            pub data1: u32,
            pub data2: u16,
            pub data3: u16,
            pub data4: [u8; 8],
        }
        #[cfg(target_pointer_width = "64")]
        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct WSADATA {
            pub wVersion: u16,
            pub wHighVersion: u16,
            pub iMaxSockets: u16,
            pub iMaxUdpDg: u16,
            pub lpVendorInfo: *mut u8,
            pub szDescription: [u8; 257],
            pub szSystemStatus: [u8; 129],
        }
        #[cfg(target_pointer_width = "32")]
        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct WSADATA {
            pub wVersion: u16,
            pub wHighVersion: u16,
            pub szDescription: [u8; 257],
            pub szSystemStatus: [u8; 129],
            pub iMaxSockets: u16,
            pub iMaxUdpDg: u16,
            pub lpVendorInfo: *mut u8,
        }
        #[repr(C)]
        #[derive(Copy, Clone, Debug)]
        pub struct OVERLAPPED {
            pub Internal: usize,
            pub InternalHigh: usize,
            pub Offset: u32,
            pub OffsetHigh: u32,
            pub hEvent: HANDLE,
        }
        pub type LPWSAOVERLAPPED_COMPLETION_ROUTINE = Option<
            unsafe extern "system" fn(
                dwError: u32,
                cbTransferred: u32,
                lpOverlapped: *mut OVERLAPPED,
                dwFlags: u32,
            ),
        >;
        pub type LPFN_WSARECVMSG = Option<
            unsafe extern "system" fn(
                s: SOCKET,
                lpMsg: *mut WSAMSG,
                lpdwNumberOfBytesRecvd: *mut u32,
                lpOverlapped: *mut OVERLAPPED,
                lpCompletionRoutine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
            ) -> i32,
        >;
        pub const WSAID_WSARECVMSG: GUID = GUID {
            data1: 0xf689d7c8,
            data2: 0x6f1f,
            data3: 0x436b,
            data4: [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
        };
        pub const WSAID_WSASENDMSG: GUID = GUID {
            data1: 0xa441e712,
            data2: 0x754f,
            data3: 0x43ca,
            data4: [0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d],
        };
        pub const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
        pub const FIONBIO: i32 = 0x8004_667Eu32 as i32;
        pub const INVALID_SOCKET: SOCKET = !0;
        pub const SOCKET_ERROR: i32 = -1;
        pub const AF_INET: ADDRESS_FAMILY = 2;
        pub const AF_INET6: ADDRESS_FAMILY = 23;
        pub const SOCK_DGRAM: i32 = 2;
        pub const IPPROTO_IP: i32 = 0;
        pub const IPPROTO_UDP: i32 = 17;
        pub const IPPROTO_IPV6: i32 = 41;
        pub const IP_TOS: i32 = 3;
        pub const IP_RECVTOS: i32 = 40;
        pub const IP_ECN: i32 = 50;
        pub const IP_MTU_DISCOVER: i32 = 71;
        pub const IPV6_V6ONLY: i32 = 27;
        pub const IPV6_TCLASS: i32 = 39;
        pub const IP_PKTINFO: i32 = 19;
        pub const IPV6_PKTINFO: i32 = 19;
        pub const IPV6_RECVTCLASS: i32 = 40;
        pub const IPV6_ECN: i32 = 50;
        pub const IPV6_MTU_DISCOVER: i32 = 71;
        pub const IP_PMTUDISC_PROBE: i32 = 3;
        pub const MSG_TRUNC: i32 = 0x0100;
        pub const WSAEINVAL: i32 = 10022;
        pub const WSAEWOULDBLOCK: i32 = 10035;
        pub const WSAEMSGSIZE: i32 = 10040;
        pub const WSAENOPROTOOPT: i32 = 10042;
        pub const WSAEAFNOSUPPORT: i32 = 10047;
        pub const WSAEADDRNOTAVAIL: i32 = 10049;
        pub const WSAENETDOWN: i32 = 10050;
        pub const WSAENETUNREACH: i32 = 10051;
        pub const WSAECONNRESET: i32 = 10054;
        pub const WSAENOBUFS: i32 = 10055;
        pub const WSAECONNREFUSED: i32 = 10061;
        pub const WSAEHOSTDOWN: i32 = 10064;
        pub const WSAEHOSTUNREACH: i32 = 10065;
        pub const EMSGSIZE: i32 = WSAEMSGSIZE;
        pub const ENETUNREACH: i32 = WSAENETUNREACH;
        pub const EHOSTUNREACH: i32 = WSAEHOSTUNREACH;
        pub const ENETDOWN: i32 = WSAENETDOWN;
        pub const ECONNREFUSED: i32 = WSAECONNREFUSED;
        pub const EHOSTDOWN: i32 = WSAEHOSTDOWN;
        pub const EAFNOSUPPORT: i32 = WSAEAFNOSUPPORT;
        pub const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            pub fn WSAStartup(wVersionRequested: u16, lpWSAData: *mut WSADATA) -> i32;
            pub fn WSAGetLastError() -> i32;
            pub fn socket(af: i32, ty: i32, protocol: i32) -> SOCKET;
            pub fn closesocket(s: SOCKET) -> i32;
            pub fn ioctlsocket(s: SOCKET, cmd: i32, argp: *mut u32) -> i32;
            pub fn setsockopt(s: SOCKET, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
            pub fn bind(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32;
            pub fn connect(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32;
            pub fn getsockname(s: SOCKET, name: *mut SOCKADDR, namelen: *mut i32) -> i32;
            pub fn sendto(
                s: SOCKET,
                buf: *const u8,
                len: i32,
                flags: i32,
                to: *const SOCKADDR,
                tolen: i32,
            ) -> i32;
            pub fn WSAIoctl(
                s: SOCKET,
                dwIoControlCode: u32,
                lpvInBuffer: *const c_void,
                cbInBuffer: u32,
                lpvOutBuffer: *mut c_void,
                cbOutBuffer: u32,
                lpcbBytesReturned: *mut u32,
                lpOverlapped: *mut OVERLAPPED,
                lpCompletionRoutine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
            ) -> i32;
        }
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            pub fn BCryptGenRandom(
                hAlgorithm: *mut c_void,
                pbBuffer: *mut u8,
                cbBuffer: u32,
                dwFlags: u32,
            ) -> i32;
        }
        pub fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
            for chunk in buf.chunks_mut(u32::MAX as usize) {
                let status = unsafe {
                    BCryptGenRandom(
                        core::ptr::null_mut(),
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                    )
                };
                if status != 0 {
                    return Err(std::io::Error::other(format!(
                        "BCryptGenRandom failed: NTSTATUS {:#010x}",
                        status as u32
                    )));
                }
            }
            Ok(())
        }
        const _: () = {
            use core::mem::{offset_of, size_of};
            assert!(size_of::<SOCKADDR>() == 16 && size_of::<GUID>() == 16);
            #[cfg(target_pointer_width = "64")]
            {
                assert!(size_of::<WSABUF>() == 16 && offset_of!(WSABUF, buf) == 8);
                assert!(
                    size_of::<WSAMSG>() == 56
                        && offset_of!(WSAMSG, Control) == 32
                        && offset_of!(WSAMSG, dwFlags) == 48
                );
                assert!(size_of::<CMSGHDR>() == 16 && offset_of!(CMSGHDR, cmsg_level) == 8);
                assert!(
                    size_of::<WSADATA>() == 408
                        && offset_of!(WSADATA, lpVendorInfo) == 8
                        && offset_of!(WSADATA, szDescription) == 16
                );
                assert!(size_of::<OVERLAPPED>() == 32 && offset_of!(OVERLAPPED, hEvent) == 24);
            }
            #[cfg(target_pointer_width = "32")]
            {
                assert!(
                    size_of::<WSABUF>() == 8 && size_of::<WSAMSG>() == 28 && size_of::<CMSGHDR>() == 12
                );
                assert!(size_of::<WSADATA>() == 400 && offset_of!(WSADATA, lpVendorInfo) == 396);
                assert!(size_of::<OVERLAPPED>() == 20);
            }
        };
    }
    #[cfg(all(not(cosmo), windows))]
    pub(crate) use windows as sys;
    /// Fill all of `buf` from the operating system's CSPRNG, or fail.
    ///
    /// Never succeeds partially: on error the buffer is zeroed and must not be used. EINTR and short reads are retried
    /// internally. Supported: Linux (getrandom(2), failing closed if unavailable or blocked), macOS (getentropy), Windows
    /// (BCryptGenRandom, system-preferred RNG), Cosmopolitan (cosmo getrandom), and other Unix via /dev/urandom.
    pub(crate) fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
        #[cfg(any(cosmo, target_os = "linux", target_os = "macos", windows))]
        let fill = sys::fill_random;
        #[cfg(all(unix, not(any(cosmo, target_os = "linux", target_os = "macos"))))]
        let fill = read_urandom;
        fill_random_using(buf, fill)
    }
    fn fill_random_using(
        buf: &mut [u8],
        fill: impl FnOnce(&mut [u8]) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let result = fill(buf);
        if result.is_err() {
            buf.fill(0);
        }
        result
    }
    #[cfg(all(unix, not(any(cosmo, target_os = "linux", target_os = "macos"))))]
    fn read_urandom(buf: &mut [u8]) -> std::io::Result<()> {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(buf)
    }
}
