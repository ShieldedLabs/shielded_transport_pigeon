//! Network-change detection: a cheap, non-blocking OS watcher (`NetWatch`) that says "something address or route
//! related may have changed", and the per-peer ground truth (`PathQuery` + `check_path`) that decides whether one
//! association's local source address is still usable for reaching its peer.
//!
//! The watcher never decides anything by itself. It only triggers the per-peer check, and it filters the
//! repeating no-op updates operating systems send (IPv6 router advertisements re-announce addresses and routes
//! with fresh lifetimes, Wi-Fi drivers re-announce links) so an idle machine does no work.
use std::net::Ipv6Addr;

/// The address is still running duplicate address detection; the kernel will not send from it yet.
pub const ADDRESS_TENTATIVE: u32 = 1;
/// Duplicate address detection failed; the address must not be used.
pub const ADDRESS_DUPLICATED: u32 = 2;
/// Past its preferred lifetime but still valid. Existing flows keep using it; this is not a change.
pub const ADDRESS_DEPRECATED: u32 = 4;
/// An IPv6 temporary (privacy) address.
pub const ADDRESS_TEMPORARY: u32 = 8;
/// The interface holding the address is administratively or operationally down.
pub const ADDRESS_INTERFACE_DOWN: u32 = 16;

/// One address assigned to this machine. IPv4 addresses are IPv4-mapped, like every address in the crate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LocalAddress {
    pub address: Ipv6Addr,
    pub interface: u32,
    pub flags: u32,
}

/// The kernel's route to one peer: the interface it leaves by and the source address the kernel would pick.
/// `local` is set when the peer is one of this machine's own addresses (the route goes through loopback).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub interface: u32,
    pub source: Ipv6Addr,
    pub local: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RouteAnswer {
    Route(Route),
    /// The kernel says there is no route (no default route, unreachable or blackhole route).
    Unreachable,
    /// The lookup itself failed. A failed lookup is never evidence of a change.
    Unknown,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PathVerdict {
    Intact,
    /// The association's local address is no longer assigned (removed, or its valid lifetime ran out).
    AddressGone,
    /// The address is tentative or DAD-failed/duplicated, or its interface is down.
    AddressUnusable,
    /// The route to the peer now leaves through a different interface than the one holding the address.
    InterfaceMoved,
    /// There is no route to the peer any more.
    Unreachable,
}

impl PathVerdict {
    pub fn broken(self) -> bool {
        self != PathVerdict::Intact
    }
}

pub fn is_loopback(address: Ipv6Addr) -> bool {
    if address.is_loopback() {
        return true;
    }
    matches!(address.to_ipv4_mapped(), Some(v4) if v4.is_loopback())
}

pub fn is_link_local(address: Ipv6Addr) -> bool {
    if address.is_unicast_link_local() {
        return true;
    }
    matches!(address.to_ipv4_mapped(), Some(v4) if v4.is_link_local())
}

pub fn find_address(addresses: &[LocalAddress], address: Ipv6Addr, interface: u32) -> Option<LocalAddress> {
    // Link-local addresses are only unique per interface; everything else is unique machine-wide, and the
    // interface a packet arrived on need not be the one holding the address (weak host model).
    let scoped = is_link_local(address) && interface != 0;
    addresses
        .iter()
        .copied()
        .find(|a| a.address == address && (!scoped || a.interface == interface))
}

/// The per-peer ground truth. `local`/`local_interface` is the association's pinned source (and the interface
/// its packets arrived on, 0 if unknown); `route` is the kernel's current route to `peer`. A deprecated address,
/// or a newer preferred (temporary) address appearing next to it, leaves the association intact.
pub fn check_path(
    local: Ipv6Addr,
    local_interface: u32,
    peer: Ipv6Addr,
    addresses: &[LocalAddress],
    route: RouteAnswer,
) -> PathVerdict {
    if is_loopback(peer) || is_loopback(local) || local.is_unspecified() {
        return PathVerdict::Intact;
    }
    let Some(held) = find_address(addresses, local, local_interface) else {
        return PathVerdict::AddressGone;
    };
    if held.flags & (ADDRESS_TENTATIVE | ADDRESS_DUPLICATED | ADDRESS_INTERFACE_DOWN) != 0 {
        return PathVerdict::AddressUnusable;
    }
    if is_link_local(peer) {
        return PathVerdict::Intact;
    }
    match route {
        RouteAnswer::Unknown => PathVerdict::Intact,
        RouteAnswer::Unreachable => PathVerdict::Unreachable,
        RouteAnswer::Route(route) => {
            // A peer that is one of our own addresses is reached through loopback whatever interface holds
            // either address, so only the address itself matters.
            let local_peer = route.local || addresses.iter().any(|a| a.address == peer);
            if local_peer || route.interface == 0 || route.interface == held.interface {
                return PathVerdict::Intact;
            }
            // The weak host model lets the same address exist on several interfaces; any copy on the
            // route's interface is fine.
            if addresses
                .iter()
                .any(|a| a.address == local && a.interface == route.interface)
            {
                return PathVerdict::Intact;
            }
            PathVerdict::InterfaceMoved
        }
    }
}

/// Pick the source address the OS would now use towards `peer`, for an association whose pinned source gave way.
/// Returns UNSPECIFIED when the kernel should choose (unknown route, or a peer on loopback).
pub fn replacement_source(route: RouteAnswer) -> Ipv6Addr {
    match route {
        RouteAnswer::Route(route) if !route.local => route.source,
        _ => Ipv6Addr::UNSPECIFIED,
    }
}

/// Watches the OS for address, link and route changes. `poll` drains everything pending, never blocks, and costs
/// one system call (Linux, macOS) or one atomic swap (Windows) when nothing happened.
pub struct NetWatch {
    os: os::Watch,
}

impl NetWatch {
    /// `None` when the platform has no watcher or it could not be opened; callers then re-check on a timer.
    pub fn open() -> Option<NetWatch> {
        Some(NetWatch {
            os: os::Watch::open()?,
        })
    }

    /// True when something address/route related may have changed since the last poll (including lost events).
    pub fn poll(&mut self) -> bool {
        self.os.poll()
    }
}

/// Answers the per-peer check's questions: the address table and the route to one peer. Only used after the
/// watcher fired (or on the fallback timer), so its cost does not matter while the network is quiet.
pub struct PathQuery {
    os: os::Query,
}

impl PathQuery {
    pub fn open() -> Option<PathQuery> {
        Some(PathQuery {
            os: os::Query::open()?,
        })
    }

    /// Replace `out` with the current address table. False (and `out` untouched) when the table could not be read.
    pub fn addresses(&mut self, out: &mut Vec<LocalAddress>) -> bool {
        self.os.addresses(out)
    }

    /// The route to `peer`. `scope` is the interface for a link-local peer, 0 otherwise.
    pub fn route(&mut self, peer: Ipv6Addr, scope: u32) -> RouteAnswer {
        self.os.route(peer, scope)
    }
}

/// Remembers the last state seen for each object a change stream reports on, so that re-announcements that do not
/// change anything the per-peer check looks at are dropped. Keys and states are hashes of the identifying and the
/// relevant bytes of each message.
#[derive(Default)]
#[allow(dead_code)]
pub(crate) struct Seen {
    states: std::collections::HashMap<u64, u64>,
}

#[allow(dead_code)]
impl Seen {
    /// Record a "new/changed" report; true if it changed something.
    fn update(&mut self, key: u64, state: u64) -> bool {
        self.states.insert(key, state) != Some(state)
    }

    /// Record a "deleted" report; true if the object was known (an unknown deletion is still reported as a change
    /// by callers that cannot prime their table).
    fn remove(&mut self, key: u64) -> bool {
        self.states.remove(&key).is_some()
    }
}

#[allow(dead_code)]
fn hash_bytes(seed: u64, bytes: &[u8]) -> u64 {
    // FNV-1a: tiny, no dependency, good enough to tell a handful of addresses and routes apart.
    let mut h = seed ^ 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[allow(dead_code)]
fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

#[allow(dead_code)]
fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

#[allow(dead_code)]
fn read_v6(buf: &[u8], at: usize) -> Option<Ipv6Addr> {
    let b: [u8; 16] = buf.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(b))
}

#[allow(dead_code)]
fn read_v4_mapped(buf: &[u8], at: usize) -> Option<Ipv6Addr> {
    let b: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
    Some(std::net::Ipv4Addr::from(b).to_ipv6_mapped())
}

/// Linux rtnetlink message parsing. Plain functions over byte slices so they are unit-tested on every host.
#[allow(dead_code)]
pub(crate) mod netlink {
    use super::*;

    pub const NLMSG_ERROR: u16 = 2;
    pub const NLMSG_DONE: u16 = 3;
    pub const RTM_NEWLINK: u16 = 16;
    pub const RTM_DELLINK: u16 = 17;
    pub const RTM_GETLINK: u16 = 18;
    pub const RTM_NEWADDR: u16 = 20;
    pub const RTM_DELADDR: u16 = 21;
    pub const RTM_GETADDR: u16 = 22;
    pub const RTM_NEWROUTE: u16 = 24;
    pub const RTM_DELROUTE: u16 = 25;
    pub const RTM_GETROUTE: u16 = 26;
    pub const NLM_F_REQUEST: u16 = 1;
    pub const NLM_F_DUMP: u16 = 0x300;
    pub const RTMGRP_LINK: u32 = 0x1;
    pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    pub const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    pub const RTMGRP_IPV6_ROUTE: u32 = 0x400;
    pub const IFA_ADDRESS: u16 = 1;
    pub const IFA_LOCAL: u16 = 2;
    pub const IFA_FLAGS: u16 = 8;
    pub const IFA_F_TEMPORARY: u32 = 0x01;
    pub const IFA_F_DADFAILED: u32 = 0x08;
    pub const IFA_F_DEPRECATED: u32 = 0x20;
    pub const IFA_F_TENTATIVE: u32 = 0x40;
    pub const IFF_UP: u32 = 0x1;
    pub const IFF_RUNNING: u32 = 0x40;
    pub const IFF_LOWER_UP: u32 = 0x10000;
    pub const RTA_DST: u16 = 1;
    pub const RTA_OIF: u16 = 4;
    pub const RTA_GATEWAY: u16 = 5;
    pub const RTA_PRIORITY: u16 = 6;
    pub const RTA_PREFSRC: u16 = 7;
    pub const RTA_TABLE: u16 = 15;
    pub const RTN_UNICAST: u8 = 1;
    pub const RTN_LOCAL: u8 = 2;
    pub const RTM_F_CLONED: u32 = 0x200;
    pub const AF_INET: u8 = 2;
    pub const AF_INET6: u8 = 10;
    pub const HEADER: usize = 16;

    pub fn align(n: usize) -> usize {
        (n + 3) & !3
    }

    /// Split a datagram into (type, flags, seq, payload) messages.
    pub fn messages(buf: &[u8]) -> impl Iterator<Item = (u16, u16, u32, &[u8])> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let len = read_u32(buf, at)? as usize;
            if len < HEADER || at + len > buf.len() {
                return None;
            }
            let ty = read_u16(buf, at + 4)?;
            let flags = read_u16(buf, at + 6)?;
            let seq = read_u32(buf, at + 8)?;
            let payload = &buf[at + HEADER..at + len];
            at += align(len);
            Some((ty, flags, seq, payload))
        })
    }

    /// Iterate (type, value) route attributes that follow a fixed header of `skip` bytes.
    pub fn attributes(payload: &[u8], skip: usize) -> impl Iterator<Item = (u16, &[u8])> {
        let mut at = align(skip);
        std::iter::from_fn(move || {
            let len = read_u16(payload, at)? as usize;
            if len < 4 || at + len > payload.len() {
                return None;
            }
            let ty = read_u16(payload, at + 2)? & 0x3fff;
            let value = &payload[at + 4..at + len];
            at += align(len);
            Some((ty, value))
        })
    }

    fn address_from(family: u8, value: &[u8]) -> Option<Ipv6Addr> {
        match family {
            AF_INET => read_v4_mapped(value, 0),
            AF_INET6 => read_v6(value, 0),
            _ => None,
        }
    }

    /// Parse an RTM_NEWADDR/RTM_DELADDR payload (ifaddrmsg + attributes).
    pub fn parse_address(payload: &[u8]) -> Option<LocalAddress> {
        let family = *payload.first()?;
        let header_flags = *payload.get(2)? as u32;
        let interface = read_u32(payload, 4)?;
        let mut address = None;
        let mut local = None;
        let mut flags = header_flags;
        for (ty, value) in attributes(payload, 8) {
            match ty {
                IFA_ADDRESS => address = address_from(family, value),
                IFA_LOCAL => local = address_from(family, value),
                // The 8-bit header field cannot carry newer flags; IFA_FLAGS has all 32 bits when present.
                IFA_FLAGS => flags = read_u32(value, 0).unwrap_or(flags),
                _ => {}
            }
        }
        // IPv4 point-to-point links put the peer in IFA_ADDRESS and our own address in IFA_LOCAL.
        let address = local.or(address)?;
        let mut mapped = 0;
        if flags & IFA_F_TENTATIVE != 0 {
            mapped |= ADDRESS_TENTATIVE;
        }
        if flags & IFA_F_DADFAILED != 0 {
            mapped |= ADDRESS_DUPLICATED;
        }
        if flags & IFA_F_DEPRECATED != 0 {
            mapped |= ADDRESS_DEPRECATED;
        }
        if flags & IFA_F_TEMPORARY != 0 {
            mapped |= ADDRESS_TEMPORARY;
        }
        Some(LocalAddress {
            address,
            interface,
            flags: mapped,
        })
    }

    /// Parse an RTM_NEWLINK/RTM_DELLINK payload (ifinfomsg): (interface, usable).
    pub fn parse_link(payload: &[u8]) -> Option<(u32, bool)> {
        let interface = read_u32(payload, 4)?;
        let flags = read_u32(payload, 8)?;
        Some((interface, flags & IFF_UP != 0 && flags & (IFF_RUNNING | IFF_LOWER_UP) != 0))
    }

    /// Parse the reply to an RTM_GETROUTE request for one destination.
    pub fn parse_route_reply(payload: &[u8]) -> RouteAnswer {
        let (Some(&ty), Some(family)) = (payload.get(7), payload.first()) else {
            return RouteAnswer::Unknown;
        };
        if ty != RTN_UNICAST && ty != RTN_LOCAL {
            return RouteAnswer::Unreachable;
        }
        let mut route = Route {
            interface: 0,
            source: Ipv6Addr::UNSPECIFIED,
            local: ty == RTN_LOCAL,
        };
        for (attr, value) in attributes(payload, 12) {
            match attr {
                RTA_OIF => route.interface = read_u32(value, 0).unwrap_or(0),
                RTA_PREFSRC => {
                    route.source = address_from(*family, value).unwrap_or(Ipv6Addr::UNSPECIFIED)
                }
                _ => {}
            }
        }
        RouteAnswer::Route(route)
    }

    /// Feed one multicast message to the dedupe table; true if the per-peer check should run.
    /// Router advertisements re-send RTM_NEWADDR and RTM_NEWROUTE with only lifetimes changed and some drivers
    /// re-send RTM_NEWLINK for wireless events; those compare equal here and are dropped.
    pub fn observe(seen: &mut Seen, ty: u16, payload: &[u8]) -> bool {
        match ty {
            RTM_NEWADDR | RTM_DELADDR => {
                let Some(a) = parse_address(payload) else {
                    return true;
                };
                let mut key = [0u8; 20];
                key[..16].copy_from_slice(&a.address.octets());
                key[16..].copy_from_slice(&a.interface.to_ne_bytes());
                let key = hash_bytes(1, &key);
                if ty == RTM_DELADDR {
                    return seen.remove(key);
                }
                // Deprecation and lifetimes do not affect the check; tentative/DAD-failed do.
                seen.update(key, (a.flags & (ADDRESS_TENTATIVE | ADDRESS_DUPLICATED)) as u64)
            }
            RTM_NEWLINK | RTM_DELLINK => {
                let Some((interface, usable)) = parse_link(payload) else {
                    return true;
                };
                let key = hash_bytes(2, &interface.to_ne_bytes());
                if ty == RTM_DELLINK {
                    return seen.remove(key);
                }
                seen.update(key, usable as u64)
            }
            RTM_NEWROUTE | RTM_DELROUTE => {
                let Some(head) = payload.get(..12) else {
                    return true;
                };
                if read_u32(head, 8).unwrap_or(0) & RTM_F_CLONED != 0 {
                    return false;
                }
                // Identity: family, prefix length, table, type and the attributes that select where it goes.
                // Lifetimes (RTA_CACHEINFO, RTA_EXPIRES) are left out on purpose.
                let mut h = hash_bytes(3, &[head[0], head[1], head[4], head[7]]);
                for (attr, value) in attributes(payload, 12) {
                    if matches!(attr, RTA_DST | RTA_OIF | RTA_GATEWAY | RTA_PRIORITY | RTA_PREFSRC | RTA_TABLE) {
                        h = hash_bytes(h ^ attr as u64, value);
                    }
                }
                if ty == RTM_DELROUTE {
                    return seen.remove(h);
                }
                seen.update(h, 0)
            }
            _ => false,
        }
    }
}

/// macOS PF_ROUTE and kernel-event message parsing, from Apple's xnu headers
/// (<https://github.com/apple-oss-distributions/xnu>): bsd/net/route.h, bsd/net/if.h, bsd/sys/kern_event.h,
/// bsd/net/net_kev.h, bsd/net/if_var.h, bsd/netinet6/in6_var.h, bsd/netinet/in_var.h.
#[allow(dead_code)]
pub(crate) mod darwin {
    use super::*;

    pub const RTM_ADD: u8 = 0x1;
    pub const RTM_DELETE: u8 = 0x2;
    pub const RTM_CHANGE: u8 = 0x3;
    pub const RTM_NEWADDR: u8 = 0xc;
    pub const RTM_DELADDR: u8 = 0xd;
    pub const RTM_IFINFO: u8 = 0xe;
    pub const RTF_LLINFO: u32 = 0x400;
    pub const RTF_WASCLONED: u32 = 0x20000;
    pub const RTA_IFA: u32 = 0x20;
    pub const IFF_UP: u32 = 0x1;
    pub const IFF_RUNNING: u32 = 0x40;
    pub const AF_INET: u8 = 2;
    pub const AF_INET6: u8 = 30;
    // struct ifa_msghdr: u16 len, u8 version, u8 type, i32 addrs, i32 flags, u16 index, (pad), i32 metric.
    pub const IFA_MSGHDR: usize = 20;
    // kern_event_msg: total_size, vendor_code, kev_class, kev_subclass, id, event_code, then event_data.
    pub const KEV_HEADER: usize = 24;
    pub const KEV_VENDOR_APPLE: u32 = 1;
    pub const KEV_NETWORK_CLASS: u32 = 1;
    pub const KEV_INET_SUBCLASS: u32 = 1;
    pub const KEV_DL_SUBCLASS: u32 = 2;
    pub const KEV_INET6_SUBCLASS: u32 = 6;
    pub const KEV_ND6_SUBCLASS: u32 = 7;
    pub const KEV_INET_NEW_ADDR: u32 = 1;
    pub const KEV_INET_CHANGED_ADDR: u32 = 2;
    pub const KEV_INET_ADDR_DELETED: u32 = 3;
    pub const KEV_DL_IF_DETACHED: u32 = 11;
    pub const KEV_DL_LINK_OFF: u32 = 12;
    pub const KEV_DL_LINK_ON: u32 = 13;
    pub const KEV_INET6_NEW_USER_ADDR: u32 = 1;
    pub const KEV_INET6_CHANGED_ADDR: u32 = 2;
    pub const KEV_INET6_ADDR_DELETED: u32 = 3;
    pub const KEV_INET6_NEW_LL_ADDR: u32 = 4;
    pub const KEV_INET6_NEW_RTADV_ADDR: u32 = 5;
    pub const KEV_ND6_DAD_FAILURE: u32 = 4;
    pub const IN6_IFF_TENTATIVE: u32 = 0x2;
    pub const IN6_IFF_DUPLICATED: u32 = 0x4;
    pub const IN6_IFF_DEPRECATED: u32 = 0x10;
    pub const IN6_IFF_TEMPORARY: u32 = 0x80;
    // Offsets inside event_data. net_event_data is { u32 if_family; u32 if_unit; char if_name[16] } = 24 bytes.
    // kev_in6_data: ia_addr (sockaddr_in6, address at +8) at 24, ..., ia_plen at 136, ia6_flags at 140.
    // kev_in_data: ia_addr (in_addr) at 24.
    pub const KEV_IN6_ADDRESS: usize = 24 + 8;
    pub const KEV_IN6_FLAGS: usize = 140;
    pub const KEV_IN_ADDRESS: usize = 24;

    pub fn flags_from_in6(flags: u32) -> u32 {
        let mut mapped = 0;
        if flags & IN6_IFF_TENTATIVE != 0 {
            mapped |= ADDRESS_TENTATIVE;
        }
        if flags & IN6_IFF_DUPLICATED != 0 {
            mapped |= ADDRESS_DUPLICATED;
        }
        if flags & IN6_IFF_DEPRECATED != 0 {
            mapped |= ADDRESS_DEPRECATED;
        }
        if flags & IN6_IFF_TEMPORARY != 0 {
            mapped |= ADDRESS_TEMPORARY;
        }
        mapped
    }

    /// Split a routing-socket read into messages (each starts with u16 msglen, u8 version, u8 type).
    pub fn route_messages(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let len = read_u16(buf, at)? as usize;
            if len < 4 || at + len > buf.len() {
                return None;
            }
            let m = &buf[at..at + len];
            at += len;
            Some(m)
        })
    }

    /// The RTA_IFA sockaddr of an RTM_NEWADDR/RTM_DELADDR message.
    pub fn ifa_address(m: &[u8]) -> Option<Ipv6Addr> {
        let addrs = read_u32(m, 4)?;
        let mut at = IFA_MSGHDR;
        for bit in 0..8 {
            if addrs & (1 << bit) == 0 {
                continue;
            }
            let len = *m.get(at)? as usize;
            if 1 << bit == RTA_IFA {
                return match *m.get(at + 1)? {
                    AF_INET => read_v4_mapped(m, at + 4),
                    AF_INET6 => read_v6(m, at + 8),
                    _ => None,
                };
            }
            // xnu rounds every sockaddr up to a multiple of 4 bytes; an empty one still takes 4.
            at += if len == 0 { 4 } else { (len + 3) & !3 };
        }
        None
    }

    /// Feed one routing-socket message to the dedupe table; true if the per-peer check should run.
    /// RTM_MISS, RTM_LOSING, RTM_GET, RTM_RESOLVE and the like are not changes (Tailscale had a re-STUN loop from
    /// treating RTM_MISS as one), and neither are host routes the kernel clones for ARP/ND.
    pub fn observe_route(seen: &mut Seen, m: &[u8]) -> bool {
        let Some(&ty) = m.get(3) else {
            return false;
        };
        match ty {
            RTM_ADD | RTM_DELETE | RTM_CHANGE => {
                let flags = read_u32(m, 8).unwrap_or(0);
                flags & (RTF_LLINFO | RTF_WASCLONED) == 0
            }
            RTM_NEWADDR | RTM_DELADDR => {
                let index = read_u16(m, 16).unwrap_or(0) as u32;
                let Some(address) = ifa_address(m) else {
                    return true;
                };
                let mut key = [0u8; 20];
                key[..16].copy_from_slice(&address.octets());
                key[16..].copy_from_slice(&index.to_ne_bytes());
                let key = hash_bytes(4, &key);
                if ty == RTM_DELADDR {
                    seen.remove(key);
                    return true;
                }
                seen.update(key, 0)
            }
            RTM_IFINFO => {
                // struct if_msghdr: u16 len, u8 version, u8 type, i32 addrs, i32 flags, u16 index.
                let flags = read_u32(m, 8).unwrap_or(0);
                let index = read_u16(m, 12).unwrap_or(0) as u32;
                let usable = flags & IFF_UP != 0 && flags & IFF_RUNNING != 0;
                seen.update(hash_bytes(5, &index.to_ne_bytes()), usable as u64)
            }
            _ => false,
        }
    }

    /// Split a kernel-event socket read into messages (each starts with u32 total_size).
    pub fn kev_messages(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let len = read_u32(buf, at)? as usize;
            if len < KEV_HEADER || at + len > buf.len() {
                return None;
            }
            let m = &buf[at..at + len];
            at += len;
            Some(m)
        })
    }

    /// Feed one kernel event to the dedupe table; true if the per-peer check should run.
    pub fn observe_kev(seen: &mut Seen, m: &[u8]) -> bool {
        let field = |i: usize| read_u32(m, 4 + 4 * i).unwrap_or(0);
        if field(0) != KEV_VENDOR_APPLE || field(1) != KEV_NETWORK_CLASS {
            return false;
        }
        let (subclass, code) = (field(2), field(4));
        let data = &m[KEV_HEADER..];
        match (subclass, code) {
            (
                KEV_INET6_SUBCLASS,
                KEV_INET6_NEW_USER_ADDR
                | KEV_INET6_CHANGED_ADDR
                | KEV_INET6_ADDR_DELETED
                | KEV_INET6_NEW_LL_ADDR
                | KEV_INET6_NEW_RTADV_ADDR,
            ) => {
                let Some(address) = read_v6(data, KEV_IN6_ADDRESS) else {
                    return true;
                };
                let key = hash_bytes(6, &address.octets());
                if code == KEV_INET6_ADDR_DELETED {
                    seen.remove(key);
                    return true;
                }
                let flags = flags_from_in6(read_u32(data, KEV_IN6_FLAGS).unwrap_or(0));
                seen.update(key, (flags & (ADDRESS_TENTATIVE | ADDRESS_DUPLICATED)) as u64)
            }
            (KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR | KEV_INET_CHANGED_ADDR | KEV_INET_ADDR_DELETED) => {
                let Some(address) = read_v4_mapped(data, KEV_IN_ADDRESS) else {
                    return true;
                };
                let key = hash_bytes(6, &address.octets());
                if code == KEV_INET_ADDR_DELETED {
                    seen.remove(key);
                    return true;
                }
                seen.update(key, 0)
            }
            (KEV_DL_SUBCLASS, KEV_DL_LINK_OFF | KEV_DL_LINK_ON | KEV_DL_IF_DETACHED) => true,
            (KEV_ND6_SUBCLASS, KEV_ND6_DAD_FAILURE) => true,
            _ => false,
        }
    }
}

#[cfg(all(target_os = "linux", not(cosmo)))]
mod os {
    pub use super::linux::{Query, Watch};
}

#[cfg(cosmo)]
mod os {
    // cosmo-compat speaks Linux numbering, so the netlink backend works when the binary landed on Linux. On other
    // hosts there is no watcher (callers re-check on a timer) and no route query (the check cannot run, so nothing
    // is torn down on its evidence).
    pub struct Watch(super::linux::Watch);
    pub struct Query(super::linux::Query);
    fn linux_host() -> bool {
        crate::platform::sys::host() == crate::platform::sys::Host::Linux
    }
    impl Watch {
        pub fn open() -> Option<Watch> {
            if !linux_host() {
                return None;
            }
            Some(Watch(super::linux::Watch::open()?))
        }
        pub fn poll(&mut self) -> bool {
            self.0.poll()
        }
    }
    impl Query {
        pub fn open() -> Option<Query> {
            if !linux_host() {
                return None;
            }
            Some(Query(super::linux::Query::open()?))
        }
        pub fn addresses(&mut self, out: &mut Vec<super::LocalAddress>) -> bool {
            self.0.addresses(out)
        }
        pub fn route(&mut self, peer: super::Ipv6Addr, scope: u32) -> super::RouteAnswer {
            self.0.route(peer, scope)
        }
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::darwin::*;
    use super::*;
    use std::ffi::c_void;

    const PF_ROUTE: i32 = 17;
    const PF_SYSTEM: i32 = 32;
    const SOCK_RAW: i32 = 3;
    const SOCK_DGRAM: i32 = 2;
    const SYSPROTO_EVENT: i32 = 1;
    const AF_LINK: u8 = 18;
    const F_SETFL: i32 = 4;
    const O_NONBLOCK: i32 = 0x4;
    const MSG_DONTWAIT: i32 = 0x80;
    const EINTR: i32 = 4;
    const ENOBUFS: i32 = 55;
    const EADDRNOTAVAIL: i32 = 49;
    const ENETUNREACH: i32 = 51;
    const EHOSTUNREACH: i32 = 65;
    const EVFILT_READ: i16 = -1;
    const EV_ADD: u16 = 0x1;
    // bsd/sys/kern_event.h: SIOCSKEVFILT = _IOW('e', 2, struct kev_request) with a 12-byte kev_request.
    const SIOCSKEVFILT: u64 = 0x8000_0000 | (12 << 16) | ((b'e' as u64) << 8) | 2;
    // bsd/netinet6/in6_var.h: SIOCGIFAFLAG_IN6 = _IOWR('i', 73, struct in6_ifreq); sizeof(in6_ifreq) is 288
    // (16-byte name + a union whose largest member is struct icmp6_ifstat, 34 u_quad_t).
    const SIOCGIFAFLAG_IN6: u64 = 0xc000_0000 | (288 << 16) | ((b'i' as u64) << 8) | 73;
    const BUFFER: usize = 16 * 1024;

    #[repr(C)]
    struct KeventEntry {
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: isize,
        udata: *mut c_void,
    }

    #[repr(C)]
    struct timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    #[repr(C)]
    struct ifaddrs {
        ifa_next: *mut ifaddrs,
        ifa_name: *const i8,
        ifa_flags: u32,
        ifa_addr: *const u8,
        ifa_netmask: *const u8,
        ifa_dstaddr: *const u8,
        ifa_data: *mut c_void,
    }

    use crate::platform::sys::{close, connect, fcntl, getsockname, socket};

    unsafe extern "C" {
        fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn kqueue() -> i32;
        #[link_name = "kevent"]
        fn kevent_call(
            kq: i32,
            changes: *const KeventEntry,
            nchanges: i32,
            events: *mut KeventEntry,
            nevents: i32,
            timeout: *const timespec,
        ) -> i32;
        fn getifaddrs(ifap: *mut *mut ifaddrs) -> i32;
        fn freeifaddrs(ifa: *mut ifaddrs);
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn read_event(ident: i32) -> KeventEntry {
        KeventEntry {
            ident: ident as usize,
            filter: EVFILT_READ,
            flags: EV_ADD,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        }
    }

    /// PF_ROUTE for routes, addresses and interface flags, plus a PF_SYSTEM kernel-event socket for the IPv6
    /// address flags (temporary, deprecated, tentative, duplicated) and link on/off, both in one kqueue.
    pub struct Watch {
        kq: i32,
        route: i32,
        kev: i32,
        buf: Vec<u8>,
        seen: Seen,
    }

    impl Watch {
        pub fn open() -> Option<Watch> {
            let mut watch = Watch {
                kq: -1,
                route: unsafe { socket(PF_ROUTE, SOCK_RAW, 0) },
                kev: unsafe { socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT) },
                buf: vec![0u8; BUFFER],
                seen: Seen::default(),
            };
            if watch.route < 0 || watch.kev < 0 {
                return None;
            }
            let filter: [u32; 3] = [KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, 0];
            if unsafe { ioctl(watch.kev, SIOCSKEVFILT, filter.as_ptr()) } != 0 {
                return None;
            }
            for fd in [watch.route, watch.kev] {
                if unsafe { fcntl(fd, F_SETFL, O_NONBLOCK) } != 0 {
                    return None;
                }
            }
            watch.kq = unsafe { kqueue() };
            if watch.kq < 0 {
                return None;
            }
            let changes = [read_event(watch.route), read_event(watch.kev)];
            let r = unsafe { kevent_call(watch.kq, changes.as_ptr(), 2, std::ptr::null_mut(), 0, std::ptr::null()) };
            if r < 0 {
                return None;
            }
            Some(watch)
        }

        pub fn poll(&mut self) -> bool {
            let mut events = [read_event(0), read_event(0)];
            let zero = timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let n = unsafe { kevent_call(self.kq, std::ptr::null(), 0, events.as_mut_ptr(), 2, &zero) };
            let mut changed = false;
            for event in events.iter().take(n.max(0) as usize) {
                changed |= self.drain(event.ident as i32);
            }
            changed
        }

        fn drain(&mut self, fd: i32) -> bool {
            let mut changed = false;
            loop {
                let n = unsafe { recv(fd, self.buf.as_mut_ptr().cast(), self.buf.len(), MSG_DONTWAIT) };
                if n < 0 {
                    match errno() {
                        EINTR => continue,
                        ENOBUFS => {
                            changed = true;
                            continue;
                        }
                        _ => return changed,
                    }
                }
                if n == 0 {
                    return changed;
                }
                let buf = &self.buf[..n as usize];
                if fd == self.route {
                    for m in route_messages(buf) {
                        changed |= observe_route(&mut self.seen, m);
                    }
                } else {
                    for m in kev_messages(buf) {
                        changed |= observe_kev(&mut self.seen, m);
                    }
                }
            }
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            for fd in [self.kq, self.route, self.kev] {
                if fd >= 0 {
                    unsafe { close(fd) };
                }
            }
        }
    }

    /// Route source via connect+getsockname on a throwaway UDP socket (BSD refuses to re-connect a connected UDP
    /// socket, and it only runs after an event); addresses via getifaddrs, IPv6 flags via SIOCGIFAFLAG_IN6.
    pub struct Query {
        ioctl_fd: i32,
        table: Vec<LocalAddress>,
    }

    fn sockaddr_for(peer: Ipv6Addr, scope: u32) -> ([u8; 28], u32) {
        let mut sa = [0u8; 28];
        // The port only has to be non-zero for connect; nothing is sent.
        let port = 9u16.to_be_bytes();
        match peer.to_ipv4_mapped() {
            Some(v4) => {
                sa[0] = 16;
                sa[1] = AF_INET;
                sa[2..4].copy_from_slice(&port);
                sa[4..8].copy_from_slice(&v4.octets());
                (sa, 16)
            }
            None => {
                sa[0] = 28;
                sa[1] = AF_INET6;
                sa[2..4].copy_from_slice(&port);
                sa[8..24].copy_from_slice(&peer.octets());
                sa[24..28].copy_from_slice(&scope.to_ne_bytes());
                (sa, 28)
            }
        }
    }

    /// The address in a sockaddr_in/sockaddr_in6, with the KAME scope embedded in link-local addresses removed.
    unsafe fn address_of(sa: *const u8) -> Option<(Ipv6Addr, u8)> {
        if sa.is_null() {
            return None;
        }
        let family = unsafe { *sa.add(1) };
        let bytes = unsafe { std::slice::from_raw_parts(sa, 28.min(*sa as usize).max(8)) };
        match family {
            AF_INET => Some((read_v4_mapped(bytes, 4)?, family)),
            AF_INET6 => {
                let mut b: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
                if b[0] == 0xfe && b[1] & 0xc0 == 0x80 {
                    b[2] = 0;
                    b[3] = 0;
                }
                Some((Ipv6Addr::from(b), family))
            }
            _ => None,
        }
    }

    impl Query {
        pub fn open() -> Option<Query> {
            let fd = unsafe { socket(AF_INET6 as i32, SOCK_DGRAM, 0) };
            if fd < 0 {
                return None;
            }
            Some(Query {
                ioctl_fd: fd,
                table: Vec::new(),
            })
        }

        pub fn addresses(&mut self, out: &mut Vec<LocalAddress>) -> bool {
            let mut ifap: *mut ifaddrs = std::ptr::null_mut();
            if unsafe { getifaddrs(&mut ifap) } != 0 {
                return false;
            }
            let mut indexes: Vec<(&std::ffi::CStr, u32)> = Vec::new();
            let mut table = Vec::new();
            unsafe {
                let mut cur = ifap;
                while !cur.is_null() {
                    let ifa = &*cur;
                    if !ifa.ifa_addr.is_null() && *ifa.ifa_addr.add(1) == AF_LINK {
                        // struct sockaddr_dl: u8 len, u8 family, u16 index.
                        let index = u16::from_ne_bytes([*ifa.ifa_addr.add(2), *ifa.ifa_addr.add(3)]);
                        indexes.push((std::ffi::CStr::from_ptr(ifa.ifa_name), index as u32));
                    }
                    cur = ifa.ifa_next;
                }
                let mut cur = ifap;
                while !cur.is_null() {
                    let ifa = &*cur;
                    cur = ifa.ifa_next;
                    let Some((address, family)) = address_of(ifa.ifa_addr) else {
                        continue;
                    };
                    let name = std::ffi::CStr::from_ptr(ifa.ifa_name);
                    let interface = indexes.iter().find(|(n, _)| *n == name).map(|&(_, i)| i).unwrap_or(0);
                    let mut flags = 0;
                    if ifa.ifa_flags & IFF_UP == 0 || ifa.ifa_flags & IFF_RUNNING == 0 {
                        flags |= ADDRESS_INTERFACE_DOWN;
                    }
                    if family == AF_INET6 {
                        let mut req = [0u8; 288];
                        let name = name.to_bytes();
                        let n = name.len().min(15);
                        req[..n].copy_from_slice(&name[..n]);
                        req[16..44].copy_from_slice(std::slice::from_raw_parts(ifa.ifa_addr, 28));
                        if ioctl(self.ioctl_fd, SIOCGIFAFLAG_IN6, req.as_mut_ptr()) == 0 {
                            flags |= flags_from_in6(read_u32(&req, 16).unwrap_or(0));
                        }
                    }
                    table.push(LocalAddress {
                        address,
                        interface,
                        flags,
                    });
                }
                freeifaddrs(ifap);
            }
            self.table = table.clone();
            *out = table;
            true
        }

        pub fn route(&mut self, peer: Ipv6Addr, scope: u32) -> RouteAnswer {
            let (sa, len) = sockaddr_for(peer, scope);
            let family = if len == 16 { AF_INET } else { AF_INET6 };
            let fd = unsafe { socket(family as i32, SOCK_DGRAM, 0) };
            if fd < 0 {
                return RouteAnswer::Unknown;
            }
            let answer = if unsafe { connect(fd, sa.as_ptr().cast(), len) } != 0 {
                match errno() {
                    ENETUNREACH | EHOSTUNREACH | EADDRNOTAVAIL => RouteAnswer::Unreachable,
                    _ => RouteAnswer::Unknown,
                }
            } else {
                let mut local = [0u8; 28];
                let mut local_len = 28u32;
                if unsafe { getsockname(fd, local.as_mut_ptr().cast(), &mut local_len) } != 0 {
                    RouteAnswer::Unknown
                } else {
                    match unsafe { address_of(local.as_ptr()) } {
                        Some((source, _)) => {
                            // The route's interface is the one holding the source the kernel picked for it.
                            let interface = self
                                .table
                                .iter()
                                .find(|a| a.address == source)
                                .map(|a| a.interface)
                                .unwrap_or(0);
                            RouteAnswer::Route(Route {
                                interface,
                                source,
                                local: self.table.iter().any(|a| a.address == peer),
                            })
                        }
                        None => RouteAnswer::Unknown,
                    }
                }
            };
            unsafe { close(fd) };
            answer
        }
    }

    impl Drop for Query {
        fn drop(&mut self) {
            unsafe { close(self.ioctl_fd) };
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};

    type Handle = *mut c_void;
    type ChangeCallback = unsafe extern "system" fn(context: *mut c_void, row: *mut c_void, kind: u32);

    const AF_UNSPEC: u16 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const NO_ERROR: u32 = 0;
    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_NETWORK_UNREACHABLE: u32 = 1231;
    const ERROR_HOST_UNREACHABLE: u32 = 1232;
    // MIB_UNICASTIPADDRESS_ROW (netioapi.h), 80 bytes: Address (SOCKADDR_INET, 28) at 0, InterfaceLuid at 32,
    // InterfaceIndex at 40, PrefixOrigin at 44, SuffixOrigin at 48, ValidLifetime at 52, PreferredLifetime at 56,
    // OnLinkPrefixLength at 60, SkipAsSource at 61, DadState at 64, ScopeId at 68, CreationTimeStamp at 72.
    const UNICAST_ROW: usize = 80;
    const UNICAST_INTERFACE: usize = 40;
    const UNICAST_SUFFIX_ORIGIN: usize = 48;
    const UNICAST_DAD_STATE: usize = 64;
    // MIB_UNICASTIPADDRESS_TABLE: ULONG NumEntries, then the rows aligned to 8.
    const TABLE_ROWS: usize = 8;
    // NL_DAD_STATE and NL_SUFFIX_ORIGIN values.
    const DAD_INVALID: u32 = 0;
    const DAD_TENTATIVE: u32 = 1;
    const DAD_DUPLICATE: u32 = 2;
    const DAD_DEPRECATED: u32 = 3;
    const SUFFIX_RANDOM: u32 = 4;
    // MIB_IPFORWARD_ROW2 is 104 bytes; InterfaceIndex at 8, Loopback (BOOLEAN) at 92.
    const FORWARD_INTERFACE: usize = 8;
    const FORWARD_LOOPBACK: usize = 92;

    #[repr(C, align(8))]
    struct SockaddrInet([u8; 28]);

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn NotifyUnicastIpAddressChange(
            family: u16,
            callback: ChangeCallback,
            context: *const c_void,
            initial: u8,
            handle: *mut Handle,
        ) -> u32;
        fn NotifyRouteChange2(
            family: u16,
            callback: ChangeCallback,
            context: *const c_void,
            initial: u8,
            handle: *mut Handle,
        ) -> u32;
        fn CancelMibChangeNotify2(handle: Handle) -> u32;
        fn GetUnicastIpAddressTable(family: u16, table: *mut *mut u8) -> u32;
        fn FreeMibTable(memory: *mut c_void);
        fn GetBestRoute2(
            luid: *const u64,
            interface: u32,
            source: *const SockaddrInet,
            destination: *const SockaddrInet,
            sort_options: u32,
            best_route: *mut u8,
            best_source: *mut SockaddrInet,
        ) -> u32;
    }

    /// Runs on an OS thread-pool thread (not ours). It only raises the flag; all work happens in `poll`.
    unsafe extern "system" fn changed(context: *mut c_void, _row: *mut c_void, _kind: u32) {
        let flag = unsafe { &*(context as *const AtomicBool) };
        flag.store(true, Ordering::Release);
    }

    pub struct Watch {
        // Boxed so its address, handed to the OS as the callback context, stays put when the Watch moves.
        flag: Box<AtomicBool>,
        address: Handle,
        route: Handle,
    }

    // The handles are only used by Drop; the flag is atomic.
    unsafe impl Send for Watch {}

    impl Watch {
        pub fn open() -> Option<Watch> {
            let mut watch = Watch {
                flag: Box::new(AtomicBool::new(false)),
                address: std::ptr::null_mut(),
                route: std::ptr::null_mut(),
            };
            let context = (&*watch.flag as *const AtomicBool).cast();
            let r = unsafe { NotifyUnicastIpAddressChange(AF_UNSPEC, changed, context, 0, &mut watch.address) };
            if r != NO_ERROR {
                return None;
            }
            let r = unsafe { NotifyRouteChange2(AF_UNSPEC, changed, context, 0, &mut watch.route) };
            if r != NO_ERROR {
                return None;
            }
            Some(watch)
        }

        pub fn poll(&mut self) -> bool {
            self.flag.swap(false, Ordering::AcqRel)
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            // CancelMibChangeNotify2 waits for running callbacks, so the flag outlives every one of them. It must
            // never be called from inside a callback.
            for handle in [self.address, self.route] {
                if !handle.is_null() {
                    unsafe { CancelMibChangeNotify2(handle) };
                }
            }
        }
    }

    pub fn flags_from_row(dad_state: u32, suffix_origin: u32) -> u32 {
        let mut flags = match dad_state {
            DAD_INVALID | DAD_TENTATIVE => ADDRESS_TENTATIVE,
            DAD_DUPLICATE => ADDRESS_DUPLICATED,
            DAD_DEPRECATED => ADDRESS_DEPRECATED,
            _ => 0,
        };
        if suffix_origin == SUFFIX_RANDOM {
            flags |= ADDRESS_TEMPORARY;
        }
        flags
    }

    fn address_of(sa: &[u8]) -> Option<Ipv6Addr> {
        match read_u16(sa, 0)? {
            AF_INET => read_v4_mapped(sa, 4),
            AF_INET6 => read_v6(sa, 8),
            _ => None,
        }
    }

    pub struct Query {
        table: Vec<LocalAddress>,
    }

    impl Query {
        pub fn open() -> Option<Query> {
            Some(Query { table: Vec::new() })
        }

        pub fn addresses(&mut self, out: &mut Vec<LocalAddress>) -> bool {
            let mut raw: *mut u8 = std::ptr::null_mut();
            if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut raw) } != NO_ERROR || raw.is_null() {
                return false;
            }
            let count = unsafe { (raw as *const u32).read() } as usize;
            let rows = unsafe { std::slice::from_raw_parts(raw.add(TABLE_ROWS), count * UNICAST_ROW) };
            let mut table = Vec::with_capacity(count);
            for row in rows.chunks_exact(UNICAST_ROW) {
                let Some(address) = address_of(row) else {
                    continue;
                };
                table.push(LocalAddress {
                    address,
                    interface: read_u32(row, UNICAST_INTERFACE).unwrap_or(0),
                    flags: flags_from_row(
                        read_u32(row, UNICAST_DAD_STATE).unwrap_or(0),
                        read_u32(row, UNICAST_SUFFIX_ORIGIN).unwrap_or(0),
                    ),
                });
            }
            unsafe { FreeMibTable(raw.cast()) };
            self.table = table.clone();
            *out = table;
            true
        }

        pub fn route(&mut self, peer: Ipv6Addr, scope: u32) -> RouteAnswer {
            let mut destination = SockaddrInet([0u8; 28]);
            match peer.to_ipv4_mapped() {
                Some(v4) => {
                    destination.0[..2].copy_from_slice(&AF_INET.to_ne_bytes());
                    destination.0[4..8].copy_from_slice(&v4.octets());
                }
                None => {
                    destination.0[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
                    destination.0[8..24].copy_from_slice(&peer.octets());
                    destination.0[24..28].copy_from_slice(&scope.to_ne_bytes());
                }
            }
            let mut row = [0u64; 13];
            let mut source = SockaddrInet([0u8; 28]);
            let r = unsafe {
                GetBestRoute2(
                    std::ptr::null(),
                    scope,
                    std::ptr::null(),
                    &destination,
                    0,
                    row.as_mut_ptr().cast(),
                    &mut source,
                )
            };
            match r {
                NO_ERROR => {}
                ERROR_NOT_FOUND | ERROR_NETWORK_UNREACHABLE | ERROR_HOST_UNREACHABLE => {
                    return RouteAnswer::Unreachable;
                }
                _ => return RouteAnswer::Unknown,
            }
            let bytes: &[u8] = unsafe { std::slice::from_raw_parts(row.as_ptr().cast(), 104) };
            let Some(source) = address_of(&source.0) else {
                return RouteAnswer::Unknown;
            };
            RouteAnswer::Route(Route {
                interface: read_u32(bytes, FORWARD_INTERFACE).unwrap_or(0),
                source,
                local: bytes[FORWARD_LOOPBACK] != 0 || self.table.iter().any(|a| a.address == peer),
            })
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn row_flags() {
            use super::*;
            assert_eq!(flags_from_row(4, SUFFIX_RANDOM), ADDRESS_TEMPORARY);
            assert_eq!(flags_from_row(DAD_DEPRECATED, 0), ADDRESS_DEPRECATED);
            assert_eq!(flags_from_row(DAD_DUPLICATE, 0), ADDRESS_DUPLICATED);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod os {
    pub struct Watch;
    pub struct Query;
    impl Watch {
        pub fn open() -> Option<Watch> {
            None
        }
        pub fn poll(&mut self) -> bool {
            false
        }
    }
    impl Query {
        pub fn open() -> Option<Query> {
            None
        }
        pub fn addresses(&mut self, _out: &mut Vec<super::LocalAddress>) -> bool {
            false
        }
        pub fn route(&mut self, _peer: super::Ipv6Addr, _scope: u32) -> super::RouteAnswer {
            super::RouteAnswer::Unknown
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::netlink::*;
    use super::*;
    use std::ffi::c_void;

    const AF_NETLINK: i32 = 16;
    const SOCK_RAW: i32 = 3;
    const SOCK_NONBLOCK: i32 = 0o4000;
    const SOCK_CLOEXEC: i32 = 0o2000000;
    const NETLINK_ROUTE: i32 = 0;
    const MSG_DONTWAIT: i32 = 0x40;
    const SOL_SOCKET: i32 = 1;
    const SO_RCVTIMEO: i32 = 20;
    const EINTR: i32 = 4;
    const ENOBUFS: i32 = 105;
    const ENETUNREACH: i32 = 101;
    const EHOSTUNREACH: i32 = 113;
    const BUFFER: usize = 32 * 1024;

    #[repr(C)]
    struct sockaddr_nl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    #[repr(C)]
    struct timeval {
        tv_sec: i64,
        tv_usec: i64,
    }

    use crate::platform::sys::{bind, close, setsockopt, socket};

    unsafe extern "C" {
        fn sendto(fd: i32, buf: *const c_void, len: usize, flags: i32, addr: *const c_void, alen: u32) -> isize;
        fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn open_socket(flags: i32, groups: u32) -> Option<i32> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | flags, NETLINK_ROUTE) };
        if fd < 0 {
            return None;
        }
        let addr = sockaddr_nl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: groups,
        };
        let r = unsafe {
            bind(
                fd,
                (&raw const addr).cast(),
                std::mem::size_of::<sockaddr_nl>() as u32,
            )
        };
        if r != 0 {
            unsafe { close(fd) };
            return None;
        }
        Some(fd)
    }

    pub struct Watch {
        fd: i32,
        buf: Vec<u8>,
        seen: Seen,
    }

    impl Watch {
        pub fn open() -> Option<Watch> {
            let groups =
                RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
            let fd = open_socket(SOCK_NONBLOCK, groups)?;
            let mut watch = Watch {
                fd,
                buf: vec![0u8; BUFFER],
                seen: Seen::default(),
            };
            // Subscribe first, then prime the dedupe table from dumps: a change that races the dumps is either in
            // the dump already (its event is then a no-op) or not (its event is a hit). Nothing is missed.
            if let Some(mut query) = Query::open() {
                for ty in [RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE] {
                    let seen = &mut watch.seen;
                    query.dump(ty, |ty, payload| {
                        observe(seen, ty, payload);
                    });
                }
            }
            Some(watch)
        }

        pub fn poll(&mut self) -> bool {
            let mut changed = false;
            loop {
                let n = unsafe { recv(self.fd, self.buf.as_mut_ptr().cast(), self.buf.len(), MSG_DONTWAIT) };
                if n < 0 {
                    match errno() {
                        EINTR => continue,
                        // The socket buffer overflowed and events were lost: re-check everything.
                        ENOBUFS => {
                            changed = true;
                            continue;
                        }
                        _ => return changed,
                    }
                }
                if n == 0 {
                    return changed;
                }
                for (ty, _, _, payload) in messages(&self.buf[..n as usize]) {
                    changed |= observe(&mut self.seen, ty, payload);
                }
            }
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            unsafe { close(self.fd) };
        }
    }

    /// A blocking, unsubscribed netlink socket for requests (address dump, route lookup).
    pub struct Query {
        fd: i32,
        seq: u32,
        buf: Vec<u8>,
    }

    impl Query {
        pub fn open() -> Option<Query> {
            let fd = open_socket(0, 0)?;
            // The kernel answers synchronously; the timeout only guards against a reply that never comes.
            let timeout = timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    (&raw const timeout).cast(),
                    std::mem::size_of::<timeval>() as u32,
                )
            };
            Some(Query {
                fd,
                seq: 0,
                buf: vec![0u8; BUFFER],
            })
        }

        fn send(&mut self, ty: u16, flags: u16, body: &[u8]) -> Option<u32> {
            self.seq = self.seq.wrapping_add(1);
            let len = HEADER + body.len();
            let mut msg = Vec::with_capacity(len);
            msg.extend_from_slice(&(len as u32).to_ne_bytes());
            msg.extend_from_slice(&ty.to_ne_bytes());
            msg.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
            msg.extend_from_slice(&self.seq.to_ne_bytes());
            msg.extend_from_slice(&0u32.to_ne_bytes());
            msg.extend_from_slice(body);
            let kernel = sockaddr_nl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let n = unsafe {
                sendto(
                    self.fd,
                    msg.as_ptr().cast(),
                    msg.len(),
                    0,
                    (&raw const kernel).cast(),
                    std::mem::size_of::<sockaddr_nl>() as u32,
                )
            };
            (n == msg.len() as isize).then_some(self.seq)
        }

        /// Run a dump request, calling `each` for every reply message. False if the dump did not complete.
        pub fn dump(&mut self, ty: u16, mut each: impl FnMut(u16, &[u8])) -> bool {
            // A zeroed family header of the size the kernel expects for this type (ifinfomsg, ifaddrmsg, rtmsg):
            // AF_UNSPEC, no filters.
            let body = [0u8; 16];
            let size = match ty {
                RTM_GETLINK => 16,
                RTM_GETADDR => 8,
                _ => 12,
            };
            let Some(seq) = self.send(ty, NLM_F_DUMP, &body[..size]) else {
                return false;
            };
            loop {
                let n = unsafe { recv(self.fd, self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                if n < 0 {
                    if errno() == EINTR {
                        continue;
                    }
                    return false;
                }
                let buf = &self.buf[..n as usize];
                for (rty, _, rseq, payload) in messages(buf) {
                    if rseq != seq {
                        continue;
                    }
                    match rty {
                        NLMSG_DONE => return true,
                        NLMSG_ERROR => return false,
                        _ => each(rty, payload),
                    }
                }
            }
        }

        pub fn addresses(&mut self, out: &mut Vec<LocalAddress>) -> bool {
            let mut links: Vec<(u32, bool)> = Vec::new();
            if !self.dump(RTM_GETLINK, |ty, payload| {
                if ty == RTM_NEWLINK {
                    if let Some(link) = parse_link(payload) {
                        links.push(link);
                    }
                }
            }) {
                return false;
            }
            let mut table = Vec::new();
            if !self.dump(RTM_GETADDR, |ty, payload| {
                if ty == RTM_NEWADDR {
                    if let Some(a) = parse_address(payload) {
                        table.push(a);
                    }
                }
            }) {
                return false;
            }
            for a in &mut table {
                if links.iter().any(|&(i, up)| i == a.interface && !up) {
                    a.flags |= ADDRESS_INTERFACE_DOWN;
                }
            }
            *out = table;
            true
        }

        pub fn route(&mut self, peer: Ipv6Addr, scope: u32) -> RouteAnswer {
            // struct rtmsg { family, dst_len, src_len, tos, table, protocol, scope, type, u32 flags } + RTA_DST.
            let mut body = Vec::with_capacity(40);
            let (family, dst): (u8, Vec<u8>) = match peer.to_ipv4_mapped() {
                Some(v4) => (AF_INET, v4.octets().to_vec()),
                None => (AF_INET6, peer.octets().to_vec()),
            };
            body.extend_from_slice(&[family, (dst.len() * 8) as u8, 0, 0, 0, 0, 0, 0]);
            body.extend_from_slice(&0u32.to_ne_bytes());
            body.extend_from_slice(&((4 + dst.len()) as u16).to_ne_bytes());
            body.extend_from_slice(&RTA_DST.to_ne_bytes());
            body.extend_from_slice(&dst);
            if scope != 0 {
                body.extend_from_slice(&8u16.to_ne_bytes());
                body.extend_from_slice(&RTA_OIF.to_ne_bytes());
                body.extend_from_slice(&scope.to_ne_bytes());
            }
            let Some(seq) = self.send(RTM_GETROUTE, 0, &body) else {
                return RouteAnswer::Unknown;
            };
            loop {
                let n = unsafe { recv(self.fd, self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                if n < 0 {
                    if errno() == EINTR {
                        continue;
                    }
                    return RouteAnswer::Unknown;
                }
                for (ty, _, rseq, payload) in messages(&self.buf[..n as usize]) {
                    if rseq != seq {
                        continue;
                    }
                    if ty == NLMSG_ERROR {
                        let code = -(read_u32(payload, 0).unwrap_or(0) as i32);
                        return match code {
                            ENETUNREACH | EHOSTUNREACH => RouteAnswer::Unreachable,
                            _ => RouteAnswer::Unknown,
                        };
                    }
                    if ty == RTM_NEWROUTE {
                        return parse_route_reply(payload);
                    }
                }
            }
        }
    }

    impl Drop for Query {
        fn drop(&mut self) {
            unsafe { close(self.fd) };
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    fn nlmsg(ty: u16, payload: &[u8]) -> Vec<u8> {
        let len = netlink::HEADER + payload.len();
        let mut m = Vec::new();
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&0u16.to_ne_bytes());
        m.extend_from_slice(&7u32.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(payload);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    }

    fn rta(ty: u16, value: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        a.extend_from_slice(&ty.to_ne_bytes());
        a.extend_from_slice(value);
        while a.len() % 4 != 0 {
            a.push(0);
        }
        a
    }

    fn ifaddr(family: u8, interface: u32, flags: u32, address: &[u8]) -> Vec<u8> {
        let mut p = vec![family, 64, 0, 0];
        p.extend_from_slice(&interface.to_ne_bytes());
        p.extend(rta(netlink::IFA_ADDRESS, address));
        p.extend(rta(netlink::IFA_FLAGS, &flags.to_ne_bytes()));
        p
    }

    const A: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    const B: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    const PEER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 9);

    #[test]
    fn netlink_address_parse_and_dedupe() {
        let new = ifaddr(netlink::AF_INET6, 3, netlink::IFA_F_TEMPORARY, &A.octets());
        let a = netlink::parse_address(&new).unwrap();
        assert_eq!(a.address, A);
        assert_eq!(a.interface, 3);
        assert_eq!(a.flags, ADDRESS_TEMPORARY);
        let buf = [nlmsg(netlink::RTM_NEWADDR, &new), nlmsg(netlink::RTM_NEWADDR, &new)].concat();
        let mut seen = Seen::default();
        let hits: Vec<bool> = netlink::messages(&buf)
            .map(|(ty, _, _, p)| netlink::observe(&mut seen, ty, p))
            .collect();
        // The second copy is a router-advertisement style refresh: dropped.
        assert_eq!(hits, [true, false]);
        let deprecated = ifaddr(netlink::AF_INET6, 3, netlink::IFA_F_DEPRECATED, &A.octets());
        assert!(!netlink::observe(&mut seen, netlink::RTM_NEWADDR, &deprecated));
        let dadfailed = ifaddr(netlink::AF_INET6, 3, netlink::IFA_F_DADFAILED, &A.octets());
        assert!(netlink::observe(&mut seen, netlink::RTM_NEWADDR, &dadfailed));
        assert_eq!(netlink::parse_address(&dadfailed).unwrap().flags, ADDRESS_DUPLICATED);
        assert!(netlink::observe(&mut seen, netlink::RTM_DELADDR, &dadfailed));
        assert!(!netlink::observe(&mut seen, netlink::RTM_DELADDR, &dadfailed));
    }

    #[test]
    fn netlink_ipv4_prefers_ifa_local() {
        let mut p = vec![netlink::AF_INET, 32, 0x40, 0];
        p.extend_from_slice(&5u32.to_ne_bytes());
        p.extend(rta(netlink::IFA_ADDRESS, &[10, 0, 0, 2]));
        p.extend(rta(netlink::IFA_LOCAL, &[10, 0, 0, 1]));
        let a = netlink::parse_address(&p).unwrap();
        assert_eq!(a.address, std::net::Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        // No IFA_FLAGS attribute: the 8-bit header flags (0x40 = tentative) are used.
        assert_eq!(a.flags, ADDRESS_TENTATIVE);
    }

    #[test]
    fn netlink_link_and_route() {
        let link = |flags: u32| {
            let mut p = vec![0u8, 0, 1, 0];
            p.extend_from_slice(&4u32.to_ne_bytes());
            p.extend_from_slice(&flags.to_ne_bytes());
            p.extend_from_slice(&0u32.to_ne_bytes());
            p
        };
        let up = link(netlink::IFF_UP | netlink::IFF_RUNNING | netlink::IFF_LOWER_UP);
        let mut seen = Seen::default();
        assert!(netlink::observe(&mut seen, netlink::RTM_NEWLINK, &up));
        assert!(!netlink::observe(&mut seen, netlink::RTM_NEWLINK, &up));
        assert!(netlink::observe(&mut seen, netlink::RTM_NEWLINK, &link(netlink::IFF_UP)));
        assert_eq!(netlink::parse_link(&link(netlink::IFF_UP)), Some((4, false)));

        let route = |expires: u32| {
            let mut p = vec![netlink::AF_INET6, 0, 0, 0, 254, 9, 0, netlink::RTN_UNICAST];
            p.extend_from_slice(&0u32.to_ne_bytes());
            p.extend(rta(netlink::RTA_OIF, &2u32.to_ne_bytes()));
            p.extend(rta(netlink::RTA_GATEWAY, &B.octets()));
            p.extend(rta(netlink::RTA_PREFSRC, &A.octets()));
            p.extend(rta(23, &expires.to_ne_bytes()));
            p
        };
        assert!(netlink::observe(&mut seen, netlink::RTM_NEWROUTE, &route(1800)));
        // Only the expiry changed (RA refresh): no-op.
        assert!(!netlink::observe(&mut seen, netlink::RTM_NEWROUTE, &route(1700)));
        assert!(netlink::observe(&mut seen, netlink::RTM_DELROUTE, &route(1700)));
        assert_eq!(
            netlink::parse_route_reply(&route(0)),
            RouteAnswer::Route(Route {
                interface: 2,
                source: A,
                local: false
            })
        );
        let mut unreachable = route(0);
        unreachable[7] = 7;
        assert_eq!(netlink::parse_route_reply(&unreachable), RouteAnswer::Unreachable);
    }

    fn kev(subclass: u32, code: u32, data: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((darwin::KEV_HEADER + data.len()) as u32).to_ne_bytes());
        for v in [darwin::KEV_VENDOR_APPLE, darwin::KEV_NETWORK_CLASS, subclass, 1, code] {
            m.extend_from_slice(&v.to_ne_bytes());
        }
        m.extend_from_slice(data);
        m
    }

    fn kev_in6(address: Ipv6Addr, flags: u32) -> Vec<u8> {
        // sizeof(struct kev_in6_data) on LP64: 24 + 4*28 + 4 + 4 + 32 (lifetime) + 6 (mac) + pad = 184.
        let mut d = vec![0u8; 184];
        d[darwin::KEV_IN6_ADDRESS..darwin::KEV_IN6_ADDRESS + 16].copy_from_slice(&address.octets());
        d[darwin::KEV_IN6_FLAGS..darwin::KEV_IN6_FLAGS + 4].copy_from_slice(&flags.to_ne_bytes());
        d
    }

    #[test]
    fn darwin_kernel_events() {
        let mut seen = Seen::default();
        let added = kev(
            darwin::KEV_INET6_SUBCLASS,
            darwin::KEV_INET6_NEW_RTADV_ADDR,
            &kev_in6(A, darwin::IN6_IFF_TEMPORARY | darwin::IN6_IFF_TENTATIVE),
        );
        let ready = kev(
            darwin::KEV_INET6_SUBCLASS,
            darwin::KEV_INET6_CHANGED_ADDR,
            &kev_in6(A, darwin::IN6_IFF_TEMPORARY),
        );
        let deprecated = kev(
            darwin::KEV_INET6_SUBCLASS,
            darwin::KEV_INET6_CHANGED_ADDR,
            &kev_in6(A, darwin::IN6_IFF_TEMPORARY | darwin::IN6_IFF_DEPRECATED),
        );
        let buf = [added.clone(), ready, deprecated].concat();
        let hits: Vec<bool> = darwin::kev_messages(&buf)
            .map(|m| darwin::observe_kev(&mut seen, m))
            .collect();
        assert_eq!(hits, [true, true, false]);
        let deleted = kev(darwin::KEV_INET6_SUBCLASS, darwin::KEV_INET6_ADDR_DELETED, &kev_in6(A, 0));
        assert!(darwin::observe_kev(&mut seen, &deleted));
        let link_on = kev(darwin::KEV_DL_SUBCLASS, darwin::KEV_DL_LINK_ON, &[0u8; 24]);
        assert!(darwin::observe_kev(&mut seen, &link_on));
        let other = kev(darwin::KEV_ND6_SUBCLASS, 1, &[0u8; 24]);
        assert!(!darwin::observe_kev(&mut seen, &other));
        assert_eq!(
            darwin::flags_from_in6(darwin::IN6_IFF_DUPLICATED | darwin::IN6_IFF_DEPRECATED),
            ADDRESS_DUPLICATED | ADDRESS_DEPRECATED
        );
    }

    fn rtmsg(ty: u8, flags: u32) -> Vec<u8> {
        let mut m = vec![0u8; 92];
        m[..2].copy_from_slice(&92u16.to_ne_bytes());
        m[2] = 5;
        m[3] = ty;
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m
    }

    fn ifam(ty: u8, index: u16, address: Ipv6Addr) -> Vec<u8> {
        let mut m = vec![0u8; darwin::IFA_MSGHDR];
        m[2] = 5;
        m[3] = ty;
        // RTA_NETMASK (an empty, 0-length sockaddr) then RTA_IFA.
        m[4..8].copy_from_slice(&(0x4u32 | darwin::RTA_IFA).to_ne_bytes());
        m[16..18].copy_from_slice(&index.to_ne_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        let mut sin6 = vec![0u8; 28];
        sin6[0] = 28;
        sin6[1] = darwin::AF_INET6;
        sin6[8..24].copy_from_slice(&address.octets());
        m.extend_from_slice(&sin6);
        let len = m.len() as u16;
        m[..2].copy_from_slice(&len.to_ne_bytes());
        m
    }

    #[test]
    fn darwin_route_messages() {
        let mut seen = Seen::default();
        let buf = [
            rtmsg(7, 0),                     // RTM_MISS
            rtmsg(4, 0),                     // RTM_GET
            rtmsg(0xb, 0),                   // RTM_RESOLVE
            rtmsg(darwin::RTM_ADD, darwin::RTF_WASCLONED | 4),
            rtmsg(darwin::RTM_ADD, darwin::RTF_LLINFO),
            rtmsg(darwin::RTM_DELETE, 0x803),
        ]
        .concat();
        let hits: Vec<bool> = darwin::route_messages(&buf)
            .map(|m| darwin::observe_route(&mut seen, m))
            .collect();
        assert_eq!(hits, [false, false, false, false, false, true]);
        let new = ifam(darwin::RTM_NEWADDR, 4, A);
        assert_eq!(darwin::ifa_address(&new), Some(A));
        assert!(darwin::observe_route(&mut seen, &new));
        assert!(!darwin::observe_route(&mut seen, &new));
        assert!(darwin::observe_route(&mut seen, &ifam(darwin::RTM_DELADDR, 4, A)));
    }

    fn address(address: Ipv6Addr, interface: u32, flags: u32) -> LocalAddress {
        LocalAddress {
            address,
            interface,
            flags,
        }
    }

    fn via(interface: u32, source: Ipv6Addr) -> RouteAnswer {
        RouteAnswer::Route(Route {
            interface,
            source,
            local: false,
        })
    }

    #[test]
    fn check_path_verdicts() {
        let table = [
            address(A, 2, ADDRESS_DEPRECATED | ADDRESS_TEMPORARY),
            address(B, 2, ADDRESS_TEMPORARY),
        ];
        // A deprecated address with a newer preferred one next to it: intact, even though the kernel now
        // prefers B as the route source.
        assert_eq!(check_path(A, 2, PEER, &table, via(2, B)), PathVerdict::Intact);
        assert_eq!(check_path(A, 2, PEER, &table[1..], via(2, B)), PathVerdict::AddressGone);
        assert_eq!(check_path(A, 2, PEER, &table, via(7, B)), PathVerdict::InterfaceMoved);
        assert_eq!(check_path(A, 2, PEER, &table, RouteAnswer::Unreachable), PathVerdict::Unreachable);
        assert_eq!(check_path(A, 2, PEER, &table, RouteAnswer::Unknown), PathVerdict::Intact);
        let dad = [address(A, 2, ADDRESS_DUPLICATED)];
        assert_eq!(check_path(A, 2, PEER, &dad, via(2, A)), PathVerdict::AddressUnusable);
        let down = [address(A, 2, ADDRESS_INTERFACE_DOWN)];
        assert_eq!(check_path(A, 2, PEER, &down, via(2, A)), PathVerdict::AddressUnusable);
        // Loopback peers are never checked.
        assert_eq!(check_path(A, 2, Ipv6Addr::LOCALHOST, &[], RouteAnswer::Unreachable), PathVerdict::Intact);
        // A peer that is one of our own addresses goes through loopback.
        let own = [address(A, 2, 0), address(PEER, 3, 0)];
        assert_eq!(check_path(A, 2, PEER, &own, via(1, PEER)), PathVerdict::Intact);
        // Link-local peers only care about the address on their interface.
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let ll_peer: Ipv6Addr = "fe80::2".parse().unwrap();
        let ll_table = [address(ll, 4, 0)];
        assert_eq!(check_path(ll, 4, ll_peer, &ll_table, RouteAnswer::Unreachable), PathVerdict::Intact);
        assert_eq!(check_path(ll, 5, ll_peer, &ll_table, RouteAnswer::Unknown), PathVerdict::AddressGone);
        assert_eq!(replacement_source(via(2, B)), B);
    }

    #[cfg(all(target_os = "linux", not(cosmo)))]
    #[test]
    fn linux_query_live() {
        let mut query = PathQuery::open().expect("netlink request socket");
        let mut table = Vec::new();
        assert!(query.addresses(&mut table));
        assert!(table.iter().any(|a| a.address == Ipv6Addr::LOCALHOST || a.address.to_ipv4_mapped().is_some()));
        let loopback = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        match query.route(loopback, 0) {
            RouteAnswer::Route(route) => assert!(route.local),
            other => panic!("route to 127.0.0.1: {other:?}"),
        }
        let mut watch = NetWatch::open().expect("netlink watch socket");
        // Primed from dumps: an idle machine reports nothing.
        assert!(!watch.poll());
    }
}
