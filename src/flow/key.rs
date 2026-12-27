use serde::Serialize;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

impl fmt::Display for FlowProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowProtocol::Tcp => write!(f, "tcp"),
            FlowProtocol::Udp => write!(f, "udp"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    AtoB,
    BtoA,
}

impl fmt::Display for FlowDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowDirection::AtoB => write!(f, "a_to_b"),
            FlowDirection::BtoA => write!(f, "b_to_a"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct FlowKey {
    pub protocol: FlowProtocol,
    pub a: Endpoint,
    pub b: Endpoint,
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} <-> {}", self.protocol, self.a, self.b)
    }
}

impl FlowKey {
    pub fn new(protocol: FlowProtocol, src: Endpoint, dst: Endpoint) -> (Self, FlowDirection) {
        let (a, b, direction) = if (src.ip, src.port) <= (dst.ip, dst.port) {
            (src, dst, FlowDirection::AtoB)
        } else {
            (dst, src, FlowDirection::BtoA)
        };
        (FlowKey { protocol, a, b }, direction)
    }
}

// Packed keys hash the IP protocol byte, while public keys hash the enum discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
struct PackedProtocol(FlowProtocol);

impl Hash for PackedProtocol {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u8(match self.0 {
            FlowProtocol::Tcp => 6,
            FlowProtocol::Udp => 17,
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub(crate) struct PackedFlowKey<A> {
    a_ip: A,
    b_ip: A,
    a_port: u16,
    b_port: u16,
    proto: PackedProtocol,
    _pad: [u8; 3],
}

pub(crate) type FlowKeyV4 = PackedFlowKey<u32>;
pub(crate) type FlowKeyV6 = PackedFlowKey<[u8; 16]>;

impl<A: Ord> PackedFlowKey<A> {
    fn from_ordered(protocol: FlowProtocol, a: (A, u16), b: (A, u16)) -> Self {
        Self {
            a_ip: a.0,
            b_ip: b.0,
            a_port: a.1,
            b_port: b.1,
            proto: PackedProtocol(protocol),
            _pad: [0; 3],
        }
    }

    #[inline]
    fn from_endpoints(
        protocol: FlowProtocol,
        src: (A, u16),
        dst: (A, u16),
    ) -> (Self, FlowDirection) {
        if src <= dst {
            (Self::from_ordered(protocol, src, dst), FlowDirection::AtoB)
        } else {
            (Self::from_ordered(protocol, dst, src), FlowDirection::BtoA)
        }
    }

    fn expand(self, ip: impl Fn(A) -> IpAddr) -> FlowKey {
        FlowKey {
            protocol: self.proto.0,
            a: Endpoint {
                ip: ip(self.a_ip),
                port: self.a_port,
            },
            b: Endpoint {
                ip: ip(self.b_ip),
                port: self.b_port,
            },
        }
    }
}

impl FlowKeyV4 {
    #[inline]
    pub(crate) fn new(
        protocol: FlowProtocol,
        src: std::net::Ipv4Addr,
        src_port: u16,
        dst: std::net::Ipv4Addr,
        dst_port: u16,
    ) -> (Self, FlowDirection) {
        Self::from_endpoints(protocol, (src.into(), src_port), (dst.into(), dst_port))
    }

    pub(crate) fn to_flow_key(self) -> FlowKey {
        self.expand(|ip| IpAddr::V4(ip.into()))
    }
}

impl FlowKeyV6 {
    #[inline]
    pub(crate) fn new(
        protocol: FlowProtocol,
        src: std::net::Ipv6Addr,
        src_port: u16,
        dst: std::net::Ipv6Addr,
        dst_port: u16,
    ) -> (Self, FlowDirection) {
        Self::from_endpoints(protocol, (src.octets(), src_port), (dst.octets(), dst_port))
    }

    pub(crate) fn to_flow_key(self) -> FlowKey {
        self.expand(|ip| IpAddr::V6(ip.into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CompactFlowKey {
    V4(FlowKeyV4),
    V6(FlowKeyV6),
}

impl CompactFlowKey {
    #[inline]
    pub(crate) fn from_flow_key(key: &FlowKey) -> Option<Self> {
        match (key.a.ip, key.b.ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => Some(Self::V4(FlowKeyV4::from_ordered(
                key.protocol,
                (a.into(), key.a.port),
                (b.into(), key.b.port),
            ))),
            (IpAddr::V6(a), IpAddr::V6(b)) => Some(Self::V6(FlowKeyV6::from_ordered(
                key.protocol,
                (a.octets(), key.a.port),
                (b.octets(), key.b.port),
            ))),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn to_flow_key(self) -> FlowKey {
        match self {
            CompactFlowKey::V4(key) => key.to_flow_key(),
            CompactFlowKey::V6(key) => key.to_flow_key(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn compact_keys_fit_flow_table_and_eviction_clock() {
        assert_eq!(size_of::<FlowKeyV4>(), 16);
        assert_eq!(size_of::<FlowKeyV6>(), 40);
        assert!(size_of::<Option<CompactFlowKey>>() <= 44);
    }

    #[test]
    fn compact_protocol_round_trips_and_hashes_as_ip_number() {
        let hasher = ahash::RandomState::new();
        let v4 = Ipv4Addr::LOCALHOST;
        let v6 = Ipv6Addr::LOCALHOST;
        for (protocol, number) in [(FlowProtocol::Tcp, 6u8), (FlowProtocol::Udp, 17u8)] {
            let (v4_key, v4_dir) = FlowKeyV4::new(protocol, v4, 443, v4, 80);
            let (v6_key, v6_dir) = FlowKeyV6::new(protocol, v6, 443, v6, 80);
            assert_eq!(v4_dir, FlowDirection::BtoA);
            assert_eq!(v6_dir, FlowDirection::BtoA);
            for key in [CompactFlowKey::V4(v4_key), CompactFlowKey::V6(v6_key)] {
                let full = key.to_flow_key();
                assert_eq!(full.protocol, protocol);
                assert_eq!(CompactFlowKey::from_flow_key(&full), Some(key));
            }

            let v4_ip = u32::from(v4);
            let v6_ip = v6.octets();
            let legacy_v4 = (v4_ip, v4_ip, 80u16, 443u16, number, [0u8; 3]);
            let legacy_v6 = (v6_ip, v6_ip, 80u16, 443u16, number, [0u8; 3]);
            assert_eq!(hasher.hash_one(v4_key), hasher.hash_one(legacy_v4));
            assert_eq!(hasher.hash_one(v6_key), hasher.hash_one(legacy_v6));
        }
    }
}
