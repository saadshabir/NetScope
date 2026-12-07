use serde::Serialize;
use std::fmt;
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

impl FlowProtocol {
    #[inline]
    fn as_u8(self) -> u8 {
        match self {
            FlowProtocol::Tcp => 6,
            FlowProtocol::Udp => 17,
        }
    }

    #[inline]
    fn from_u8_compact(value: u8) -> Self {
        match value {
            6 => FlowProtocol::Tcp,
            17 => FlowProtocol::Udp,
            other => Self::unexpected_compact_proto(other),
        }
    }

    #[cold]
    #[inline(never)]
    fn unexpected_compact_proto(value: u8) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};

        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                proto = value,
                "unexpected IP protocol number in compact flow key; defaulting to tcp"
            );
        }

        debug_assert!(
            false,
            "unexpected IP protocol number in compact flow key: {}",
            value
        );
        FlowProtocol::Tcp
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub(crate) struct PackedFlowKey<A> {
    a_ip: A,
    b_ip: A,
    a_port: u16,
    b_port: u16,
    proto: u8,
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
            proto: protocol.as_u8(),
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
            protocol: FlowProtocol::from_u8_compact(self.proto),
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn sample_v4_compact_key() -> FlowKeyV4 {
        let key = FlowKey {
            protocol: FlowProtocol::Udp,
            a: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                port: 12345,
            },
            b: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)),
                port: 443,
            },
        };
        match CompactFlowKey::from_flow_key(&key) {
            Some(CompactFlowKey::V4(key)) => key,
            _ => panic!("expected IPv4 key"),
        }
    }

    fn sample_v6_compact_key() -> FlowKeyV6 {
        let key = FlowKey {
            protocol: FlowProtocol::Udp,
            a: Endpoint {
                ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6)),
                port: 5353,
            },
            b: Endpoint {
                ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 8, 7, 6, 5, 4)),
                port: 443,
            },
        };
        match CompactFlowKey::from_flow_key(&key) {
            Some(CompactFlowKey::V6(key)) => key,
            _ => panic!("expected IPv6 key"),
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn invalid_compact_proto_is_detected_in_debug() {
        let mut key_v4 = sample_v4_compact_key();
        key_v4.proto = 1;
        let v4_panicked = std::panic::catch_unwind(|| key_v4.to_flow_key()).is_err();
        assert!(
            v4_panicked,
            "v4 invalid proto should trigger debug assertion"
        );

        let mut key_v6 = sample_v6_compact_key();
        key_v6.proto = 1;
        let v6_panicked = std::panic::catch_unwind(|| key_v6.to_flow_key()).is_err();
        assert!(
            v6_panicked,
            "v6 invalid proto should trigger debug assertion"
        );
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn invalid_compact_proto_falls_back_to_tcp_in_release() {
        let mut key_v4 = sample_v4_compact_key();
        key_v4.proto = 1;
        assert_eq!(key_v4.to_flow_key().protocol, FlowProtocol::Tcp);

        let mut key_v6 = sample_v6_compact_key();
        key_v6.proto = 1;
        assert_eq!(key_v6.to_flow_key().protocol, FlowProtocol::Tcp);
    }
}
