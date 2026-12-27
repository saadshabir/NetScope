use crate::protocol::{NetworkHeader, ParsedPacket, TransportHeader};
use std::net::IpAddr;

mod application;
mod export;
mod key;
mod model;
mod scale;
mod tcp;
mod tracker;

pub use application::DnsFlowStats;
pub use export::{ExpiredFlowCsvSink, write_flow_csv, write_flow_json};
pub(crate) use key::{CompactFlowKey, FlowKeyV4, FlowKeyV6};
pub use key::{Endpoint, FlowDirection, FlowKey, FlowProtocol};
pub use model::{
    ExpiredFlowEvent, ExpiredFlowReason, FlowDelta, FlowEntry, FlowSnapshot, TcpState,
};
pub use tracker::{FlowTracker, FlowTrackerStats};

pub(crate) use model::update_tcp_state_fields;
pub(crate) use scale::ScaleFlowEntry;
pub(crate) use tcp::{SeqStatus, TcpFlags, TcpSeqTracker, tcp_sequence_len};

/// Build a canonical flow key from a parsed packet.
///
/// Returns `None` for packets that are not trackable flows (non-IP,
/// non-initial fragments, or unsupported transport protocols).
pub fn flow_key_from_packet(packet: &ParsedPacket<'_>) -> Option<FlowKey> {
    let (protocol, src, dst) = packet_endpoints(packet)?;
    Some(FlowKey::new(protocol, src, dst).0)
}

pub(crate) fn packet_endpoints(
    packet: &ParsedPacket<'_>,
) -> Option<(FlowProtocol, Endpoint, Endpoint)> {
    let (src, dst) = match packet.network.as_ref()? {
        NetworkHeader::Ipv4(h) if h.fragment_offset() == 0 => {
            (IpAddr::V4(h.src_addr()), IpAddr::V4(h.dst_addr()))
        }
        NetworkHeader::Ipv6(h) if !h.is_non_initial_fragment() => {
            (IpAddr::V6(h.src_addr()), IpAddr::V6(h.dst_addr()))
        }
        _ => return None,
    };
    let (protocol, src_port, dst_port) = match packet.transport.as_ref()? {
        TransportHeader::Tcp(h) => (FlowProtocol::Tcp, h.src_port(), h.dst_port()),
        TransportHeader::Udp(h) => (FlowProtocol::Udp, h.src_port(), h.dst_port()),
        _ => return None,
    };
    Some((
        protocol,
        Endpoint {
            ip: src,
            port: src_port,
        },
        Endpoint {
            ip: dst,
            port: dst_port,
        },
    ))
}

pub(crate) fn flow_compact_key_from_packet(packet: &ParsedPacket<'_>) -> Option<CompactFlowKey> {
    flow_key_from_packet(packet).and_then(|key| CompactFlowKey::from_flow_key(&key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{LinkType, parse_packet_with_linktype};
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn clock_test_frame(ipv6: bool, port: u16, reverse: bool) -> Vec<u8> {
        let (src_port, dst_port) = if reverse { (80, port) } else { (port, 80) };
        if !ipv6 {
            let (src, dst) = if reverse {
                ([10, 0, 0, 2], [10, 0, 0, 1])
            } else {
                ([10, 0, 0, 1], [10, 0, 0, 2])
            };
            return make_tcp_ethernet_frame(src, dst, src_port, dst_port, 1, 0, 0x10, &[]);
        }
        let a = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        let b = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();
        let (src, dst) = if reverse { (b, a) } else { (a, b) };
        let mut frame = vec![0; 74];
        frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        frame[14] = 0x60;
        frame[18..20].copy_from_slice(&20u16.to_be_bytes());
        frame[20] = 6;
        frame[21] = 64;
        frame[22..38].copy_from_slice(&src);
        frame[38..54].copy_from_slice(&dst);
        frame[54..56].copy_from_slice(&src_port.to_be_bytes());
        frame[56..58].copy_from_slice(&dst_port.to_be_bytes());
        frame[66] = 0x50;
        frame[67] = 0x10;
        frame
    }

    #[test]
    fn exact_top_reports_keep_cli_and_dashboard_deltas_independent() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(0.0, 100, deep, deep, deep);
            for port in 1..=20 {
                let frame = clock_test_frame(port % 2 == 0, port, false);
                let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                tracker.observe(1.0, port as u64 * 100, &packet);
            }
            assert!(tracker.top_flows_by_delta(0).is_empty());
            assert!(tracker.top_flows_with_snapshot(0).is_empty());
            let cli = tracker.top_flows_by_delta(3);
            let web = tracker.top_flows_with_snapshot(3);
            assert_eq!(
                cli.iter().map(|flow| flow.delta_bytes).collect::<Vec<_>>(),
                [2000, 1900, 1800]
            );
            assert_eq!(
                web.iter()
                    .map(|(flow, _)| flow.delta_bytes)
                    .collect::<Vec<_>>(),
                [2000, 1900, 1800]
            );
            for (flow, snapshot) in &web {
                assert_eq!(flow.delta_bytes, snapshot.bytes_total);
            }
            assert!(tracker.top_flows_by_delta(1).is_empty());
            assert!(tracker.top_flows_with_snapshot(1).is_empty());
        }
    }

    #[test]
    fn capacity_respects_disabled_and_strict_timeouts_between_sweeps() {
        for deep in [false, true] {
            for (timeout, arrival, reason) in [
                (0.0, 12.0, ExpiredFlowReason::Eviction),
                (1.0, 11.0, ExpiredFlowReason::Eviction),
                (1.0, 11.001, ExpiredFlowReason::Timeout),
            ] {
                let mut tracker = FlowTracker::new(timeout, 2, deep, deep, deep);
                let mut events = Vec::new();
                for (ts, port) in [(10.0, 21), (10.25, 22), (arrival, 23)] {
                    let frame = clock_test_frame(true, port, false);
                    let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                    tracker.observe_collect(ts, 74, &packet, &mut events);
                }
                assert_eq!(tracker.len(), 2);
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].flow.endpoint_a.port, 21);
                assert_eq!(events[0].reason, reason);
            }
        }
    }

    #[test]
    fn ordered_capacity_evictions_do_not_rescan_the_table() {
        const LIMIT: u16 = 512;
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(1.0, usize::from(LIMIT), deep, deep, deep);
            let mut events = Vec::new();
            for i in 0..4 * LIMIT {
                let frame = clock_test_frame(false, i + 1, false);
                let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                // The oldest retained flow is exactly one second old at each eviction.
                let ts = 10.0 + f64::from(i) / f64::from(LIMIT);
                tracker.observe_collect(ts, 54, &packet, &mut events);
                tracker.maybe_expire_collect(ts, &mut events);
                assert!(tracker.len() <= usize::from(LIMIT));
            }
            assert_eq!(events.len(), usize::from(3 * LIMIT));
            for (i, event) in events.iter().enumerate() {
                assert_eq!(event.reason, ExpiredFlowReason::Eviction);
                assert_eq!(usize::from(event.flow.endpoint_a.port), i + 1);
            }
            assert_eq!(tracker.full_scans, 0);
        }
    }

    #[test]
    fn staggered_timeouts_behind_a_refreshed_head_do_not_rescan_the_table() {
        const LIMIT: u16 = 512;
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(1.0, usize::from(LIMIT), deep, deep, deep);
            let mut events = Vec::new();
            let mut observe = |port, ts| {
                let frame = clock_test_frame(true, port, false);
                let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                tracker.observe_collect(ts, 74, &packet, &mut events);
                tracker.maybe_expire_collect(ts, &mut events);
                assert!(tracker.len() <= usize::from(LIMIT));
            };
            let step = 0.5 / f64::from(LIMIT);
            for i in 0..LIMIT {
                observe(i + 1, 10.0 + f64::from(i) * step);
            }
            observe(1, 10.75);
            for i in 1..LIMIT {
                observe(LIMIT + i, 11.0 + f64::from(i) * step + step / 2.0);
            }
            assert_eq!(events.len(), usize::from(LIMIT - 1));
            for (i, event) in events.iter().enumerate() {
                assert_eq!(event.reason, ExpiredFlowReason::Timeout);
                assert_eq!(usize::from(event.flow.endpoint_a.port), i + 2);
            }
            assert_eq!(tracker.len(), usize::from(LIMIT));
            assert!(
                tracker
                    .snapshot()
                    .iter()
                    .any(|f| f.endpoint_a.port == 1 && f.packets_total == 2)
            );
            // One table sweep, one clock compaction and one index build.
            assert!(tracker.full_scans <= 3, "{} full scans", tracker.full_scans);
        }
    }

    #[test]
    fn indexed_timeouts_recheck_refreshed_and_reused_slots_before_removal() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(1.0, 6, deep, deep, deep);
            let mut events = Vec::new();
            for (port, ts) in [
                (1, 10.0),
                (2, 10.125),
                (3, 10.25),
                (4, 10.375),
                (5, 10.5),
                (6, 10.625),
                (1, 10.875), // Leave the clock unordered when port 2 expires.
                (7, 11.2),
                (3, 11.3),   // Replace a timed-out tuple in its old slot.
                (4, 11.35),  // Refresh before its original deadline.
                (8, 11.6),   // Only port 5 is due.
                (9, 11.625), // Rotate past the empty slots and evict the head.
            ] {
                let frame = clock_test_frame(port % 2 == 0, port, false);
                let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                tracker.observe_collect(ts, frame.len() as u64, &packet, &mut events);
                assert!(tracker.len() <= 6);
            }
            use ExpiredFlowReason::{Eviction, Timeout};
            assert_eq!(
                events
                    .iter()
                    .map(|e| (e.flow.endpoint_a.port, e.reason))
                    .collect::<Vec<_>>(),
                [(2, Timeout), (3, Timeout), (5, Timeout), (1, Eviction)]
            );
            assert_eq!(tracker.expire_at(11.75, Some(&mut events)), 1);
            assert_eq!(events[4].flow.endpoint_a.port, 6);
            assert_eq!(tracker.expire_at(13.0, None), 5);
            assert!(tracker.is_empty());
        }
    }

    #[test]
    fn reused_tuple_expires_between_periodic_sweeps() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(1.0, 1, deep, deep, deep);
            let frame = clock_test_frame(true, 443, false);
            let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
            let mut events = Vec::new();
            tracker.observe_collect(10.0, 100, &packet, &mut events);
            assert_eq!(tracker.maybe_expire(11.0), 0);
            tracker.observe_collect(11.25, 40, &packet, &mut events);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].reason, ExpiredFlowReason::Timeout);
            assert_eq!(events[0].flow.bytes_total, 100);
            assert_eq!(
                tracker.stats(),
                FlowTrackerStats {
                    created: 2,
                    expired: 1,
                    evicted: 0
                }
            );
            assert_eq!(tracker.snapshot()[0].bytes_total, 40);
        }
    }

    #[test]
    fn candidate_reports_skip_bytes_from_earlier_intervals() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(60.0, 10, deep, deep, deep);
            let frames = [
                clock_test_frame(false, 1, false),
                clock_test_frame(true, 2, false),
            ];
            let packets = frames
                .each_ref()
                .map(|f| parse_packet_with_linktype(f, LinkType::Ethernet).unwrap());
            let keys = packets.each_ref().map(|p| flow_key_from_packet(p).unwrap());
            tracker.observe(1.0, 900, &packets[0]);
            tracker.observe(1.0, 600, &packets[1]);
            tracker.top_flows_with_snapshot_for_keys(&keys[..1], 1);
            tracker.observe(2.0, 50, &packets[1]);
            let ranked = tracker.top_flows_with_snapshot_for_keys(&keys, 2);
            assert_eq!(ranked.len(), 1);
            assert_eq!(ranked[0].0.delta_bytes, 50);
            assert_eq!(ranked[0].1.bytes_total, 650);
        }
    }

    #[test]
    fn truncated_ipv6_tcp_uses_wire_payload_after_extensions() {
        let mut frame = clock_test_frame(true, 443, false);
        frame[20] = 60; // destination options, then TCP
        frame.splice(54..54, [6, 0, 0, 0, 0, 0, 0, 0]);
        frame[18..20].copy_from_slice(&128u16.to_be_bytes());
        for captured_payload in [0, 10, 100] {
            frame.resize(82 + captured_payload, 0);
            let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
            let Some(TransportHeader::Tcp(tcp)) = &packet.transport else {
                panic!("expected TCP")
            };
            assert_eq!(tcp_sequence_len(tcp, packet.network.as_ref()), 100);
        }
    }

    #[test]
    fn clock_eviction_preserves_reobserved_flows_and_recovers_after_expiry() {
        for deep in [false, true] {
            for ipv6 in [false, true] {
                let mut tracker = FlowTracker::new(60.0, 3, deep, deep, deep);
                let mut events = Vec::new();
                // Filling the clock gives each flow one chance. The fourth
                // insertion clears those references and evicts the first.
                for (port, reverse) in [
                    (1001, false),
                    (1002, false),
                    (1003, false),
                    (1004, false),
                    (1002, true),
                    (1005, false),
                ] {
                    let frame = clock_test_frame(ipv6, port, reverse);
                    let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                    tracker.observe_collect(1.0, frame.len() as u64, &parsed, &mut events);
                    assert!(tracker.len() <= 3);
                }
                assert_eq!(tracker.stats().created, 5);
                assert_eq!(tracker.stats().evicted, 2);
                let evicted: Vec<_> = events
                    .iter()
                    .map(|event| event.flow.endpoint_a.port)
                    .collect();
                assert_eq!(evicted, [1001, 1003]);
                let retained = tracker
                    .snapshot()
                    .into_iter()
                    .find(|flow| flow.endpoint_a.port == 1002)
                    .unwrap();
                assert_eq!(retained.packets_a_to_b, 1);
                assert_eq!(retained.packets_b_to_a, 1);

                events.clear();
                assert_eq!(tracker.maybe_expire_collect(120.0, &mut events), 3);
                assert_eq!(events.len(), 3);
                assert!(
                    events
                        .iter()
                        .all(|event| event.reason == ExpiredFlowReason::Timeout)
                );
                assert_eq!(tracker.stats().expired, 3);
                // Reusing a previously expired key must start a fresh clock
                // entry; later capacity pressure must still evict one flow.
                for port in 1002..=1005 {
                    let frame = clock_test_frame(ipv6, port, false);
                    let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                    tracker.observe(121.0, frame.len() as u64, &parsed);
                }
                assert_eq!(tracker.len(), 3);
                assert_eq!(tracker.stats().created, 9);
                assert_eq!(tracker.stats().evicted, 3);
            }
        }
    }

    #[test]
    fn scattered_timeouts_preserve_refreshed_flows_and_clock_order() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(10.0, 512, deep, deep, deep);
            let mut events = Vec::new();
            let mut observe = |tracker: &mut FlowTracker, port: u16, ts| {
                let frame = clock_test_frame(port.is_multiple_of(2), port, false);
                let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                tracker.observe_collect(ts, frame.len() as u64, &parsed, &mut events);
            };
            for port in 1000..1512 {
                // Insert older timestamps after newer ones within the eviction clock.
                observe(
                    &mut tracker,
                    port,
                    if port.is_multiple_of(2) { 2.0 } else { 1.0 },
                );
            }
            for port in (1000..1512).step_by(7) {
                observe(&mut tracker, port, 10.0);
            }
            assert_eq!(tracker.expire_at(20.0, None), 512 - 74);
            assert_eq!(tracker.len(), 74);
            // Refill and force a full second-chance rotation after expiry.
            for port in 2000..=2438 {
                observe(&mut tracker, port, 20.0);
            }
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].reason, ExpiredFlowReason::Eviction);
            assert_eq!(events[0].flow.endpoint_a.port, 1000);
            assert_eq!(tracker.expire_at(20.5, Some(&mut events)), 73);
            assert!(events[1..].iter().all(|e| e.flow.packets_total == 2));
            assert_eq!(tracker.len(), 439);
        }
    }

    #[test]
    fn late_arrivals_expire_even_behind_a_recent_clock_head() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(10.0, 512, deep, deep, deep);
            for port in 1000..1100 {
                let frame = clock_test_frame(false, port, false);
                let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                tracker.observe(if port == 1000 { 1.0 } else { 12.0 }, 54, &parsed);
            }
            assert_eq!(tracker.expire_at(12.0, None), 1);
            let late = clock_test_frame(true, 1100, false);
            tracker.observe(
                2.0,
                74,
                &parse_packet_with_linktype(&late, LinkType::Ethernet).unwrap(),
            );
            assert_eq!(tracker.expire_at(12.0, None), 0); // exactly at the timeout
            let mut events = Vec::new();
            assert_eq!(tracker.expire_at(12.125, Some(&mut events)), 1);
            assert_eq!(events[0].flow.endpoint_a.port, 1100);
            assert_eq!(tracker.len(), 99);
            // Refresh the front without moving it in eviction order. Expiry
            // must still reach the older flows now sitting behind it.
            let head = clock_test_frame(false, 1001, false);
            tracker.observe(
                20.0,
                54,
                &parse_packet_with_linktype(&head, LinkType::Ethernet).unwrap(),
            );
            assert_eq!(tracker.expire_at(22.125, None), 98);
            assert_eq!(tracker.snapshot()[0].endpoint_a.port, 1001);
        }
    }

    #[test]
    fn unlimited_flow_admission_counts_each_bidirectional_flow_once() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(60.0, 0, deep, deep, deep);
            for ipv6 in [false, true] {
                for (port, reverse) in [(1001, false), (1001, true), (1002, false)] {
                    let frame = clock_test_frame(ipv6, port, reverse);
                    let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                    tracker.observe(1.0, frame.len() as u64, &parsed);
                }
            }
            assert_eq!(tracker.len(), 4);
            assert_eq!(tracker.stats().created, 4);
            assert_eq!(tracker.stats().evicted, 0);
            assert_eq!(tracker.maybe_expire(120.0), 4);
            assert_eq!(tracker.stats().expired, 4);
        }
    }

    #[test]
    fn expiry_bound_accounts_for_old_insertions_and_the_timeout_boundary() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(60.0, 0, deep, deep, deep);
            let recent = clock_test_frame(false, 1001, false);
            let old = clock_test_frame(true, 1002, false);
            tracker.observe(
                100.0,
                54,
                &parse_packet_with_linktype(&recent, LinkType::Ethernet).unwrap(),
            );
            assert_eq!(tracker.maybe_expire(101.0), 0);
            tracker.observe(
                1.0,
                74,
                &parse_packet_with_linktype(&old, LinkType::Ethernet).unwrap(),
            );
            assert_eq!(tracker.maybe_expire(102.0), 1);
            assert_eq!(tracker.snapshot()[0].endpoint_a.port, 1001);
            assert_eq!(tracker.maybe_expire(160.0), 0);
            // Checks are still throttled to one per capture-time second.
            assert_eq!(tracker.maybe_expire(161.0), 1);
            assert!(tracker.is_empty());
        }
    }

    #[test]
    fn flow_budget_holds_for_constant_and_backward_timestamps() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(120.0, 2, deep, deep, deep);
            let mut evictions = Vec::new();
            for port in 1..=100u16 {
                let frame =
                    make_tcp_ethernet_frame([10, 0, 0, 1], [10, 0, 0, 2], port, 80, 1, 0, 2, &[]);
                let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                let ts = if port < 50 {
                    100.0
                } else {
                    100.0 - port as f64
                };
                tracker.observe_collect(ts, frame.len() as u64, &parsed, &mut evictions);
                assert!(tracker.len() <= 2);
            }
            assert_eq!(tracker.stats().created, 100);
            assert_eq!(tracker.stats().evicted, 98);
            assert_eq!(evictions.len(), 98);
            assert!(
                evictions
                    .iter()
                    .all(|event| event.reason == ExpiredFlowReason::Eviction)
            );
            assert_eq!(tracker.maybe_expire(1000.0), 2);
            // New inserts after timeout cleanup must have a consistent clock.
            observe_tcp_segment(
                &mut tracker,
                1001.0,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                200,
                80,
                1,
                0,
                2,
                &[],
            );
            assert_eq!(tracker.len(), 1);
        }
    }

    #[test]
    fn full_and_scale_flows_preserve_early_and_long_range_times() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(5_000_030.0, 100, deep, deep, deep);
            for (ts, port) in [
                (100.25, 1000),
                (90.0, 1001),
                (80.5, 1001),
                (5_000_100.125, 1001),
            ] {
                observe_tcp_segment(
                    &mut tracker,
                    ts,
                    [10, 0, 0, 1],
                    [10, 0, 0, 2],
                    port,
                    80,
                    1,
                    0,
                    2,
                    &[],
                );
            }
            let flow = tracker
                .snapshot()
                .into_iter()
                .find(|flow| flow.endpoint_a.port == 1001)
                .unwrap();
            assert_eq!(flow.first_seen, 80.5);
            assert_eq!(flow.last_seen, 5_000_100.125);
            assert_eq!(flow.duration_secs, 5_000_019.625);
            assert_eq!(tracker.maybe_expire(5_000_131.0), 1);
            assert_eq!(tracker.len(), 1);
        }
    }

    #[test]
    fn fin_retransmissions_are_idempotent_in_both_flow_stores() {
        for deep in [false, true] {
            let mut tracker = FlowTracker::new(120.0, 100, deep, deep, deep);
            for ts in [1.0, 1.1, 1.2] {
                observe_tcp_segment(
                    &mut tracker,
                    ts,
                    [10, 0, 0, 1],
                    [10, 0, 0, 2],
                    40000,
                    80,
                    1,
                    0,
                    0x11,
                    &[],
                );
                assert_eq!(tracker.snapshot()[0].tcp_state, Some(TcpState::FinWait));
            }
            for ts in [1.3, 1.4] {
                observe_tcp_segment(
                    &mut tracker,
                    ts,
                    [10, 0, 0, 2],
                    [10, 0, 0, 1],
                    80,
                    40000,
                    1,
                    0,
                    0x11,
                    &[],
                );
                assert_eq!(tracker.snapshot()[0].tcp_state, Some(TcpState::Closed));
            }
            observe_tcp_segment(
                &mut tracker,
                1.5,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                40000,
                80,
                1,
                0,
                0x14,
                &[],
            );
            observe_tcp_segment(
                &mut tracker,
                1.6,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                40000,
                80,
                1,
                0,
                0x11,
                &[],
            );
            assert_eq!(tracker.snapshot()[0].tcp_state, Some(TcpState::Reset));
        }
    }

    fn make_ethernet_arp_frame() -> Vec<u8> {
        let mut frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // src
            0x08, 0x06, // EtherType = ARP
        ];

        frame.extend_from_slice(&1u16.to_be_bytes()); // htype = Ethernet
        frame.extend_from_slice(&0x0800u16.to_be_bytes()); // ptype = IPv4
        frame.push(6); // hlen
        frame.push(4); // plen
        frame.extend_from_slice(&1u16.to_be_bytes()); // op = request
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // sha
        frame.extend_from_slice(&[192, 168, 1, 10]); // spa
        frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // tha
        frame.extend_from_slice(&[192, 168, 1, 1]); // tpa
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn make_tcp_ethernet_frame(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = vec![
            0x02, 0, 0, 0, 0, 1, // destination MAC
            0x02, 0, 0, 0, 0, 2, // source MAC
            0x08, 0x00, // IPv4
            0x45, 0, // version, IHL, DSCP
            0, 0, // total length, filled below
            0, 1, 0, 0, // identification, flags/fragment offset
            64, 6, 0, 0, // TTL, TCP, checksum
            src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3],
        ];
        let ip_length = (20 + 20 + payload.len()) as u16;
        frame[16..18].copy_from_slice(&ip_length.to_be_bytes());
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&ack.to_be_bytes());
        frame.extend_from_slice(&[0x50, flags]); // data offset and flags
        frame.extend_from_slice(&4096u16.to_be_bytes()); // window
        frame.extend_from_slice(&[0, 0, 0, 0]); // checksum and urgent pointer
        frame.extend_from_slice(payload);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_tcp_segment(
        tracker: &mut FlowTracker,
        ts: f64,
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) {
        let frame = make_tcp_ethernet_frame(src, dst, src_port, dst_port, seq, ack, flags, payload);
        let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet)
            .expect("test TCP segment should parse");
        tracker.observe(ts, frame.len() as u64, &parsed);
    }

    #[test]
    fn flow_key_is_directionless() {
        let a = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            port: 1234,
        };
        let b = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            port: 80,
        };
        let (key_ab, dir_ab) = FlowKey::new(FlowProtocol::Tcp, a, b);
        let (key_ba, dir_ba) = FlowKey::new(FlowProtocol::Tcp, b, a);
        assert_eq!(key_ab, key_ba);
        assert_ne!(dir_ab, dir_ba);
    }

    #[test]
    fn flow_key_orders_ipv4_before_ipv6() {
        let v4 = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            port: 443,
        };
        let v6 = Endpoint {
            ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 443,
        };
        let (key, dir) = FlowKey::new(FlowProtocol::Udp, v6, v4);
        assert_eq!(key.a, v4);
        assert_eq!(key.b, v6);
        assert_eq!(dir, FlowDirection::BtoA);
    }

    #[test]
    fn flow_key_from_packet_returns_none_for_arp() {
        let frame = make_ethernet_arp_frame();
        let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
        assert!(flow_key_from_packet(&parsed).is_none());
    }

    #[test]
    fn observe_ignores_arp_packets() {
        let frame = make_ethernet_arp_frame();
        let parsed = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
        let mut tracker = FlowTracker::new(60.0, 1024, false, false, false);

        tracker.observe(1.0, frame.len() as u64, &parsed);

        assert!(tracker.is_empty());
    }

    #[test]
    fn compact_v4_key_matches_canonical_flow_key() {
        let a_ip = Ipv4Addr::new(10, 1, 2, 3);
        let b_ip = Ipv4Addr::new(10, 9, 8, 7);
        let a_port = 44444;
        let b_port = 443;

        let (compact_ab, dir_ab) = FlowKeyV4::new(FlowProtocol::Tcp, a_ip, a_port, b_ip, b_port);
        let (compact_ba, dir_ba) = FlowKeyV4::new(FlowProtocol::Tcp, b_ip, b_port, a_ip, a_port);
        assert_eq!(compact_ab, compact_ba);
        assert_ne!(dir_ab, dir_ba);

        let a = Endpoint {
            ip: IpAddr::V4(a_ip),
            port: a_port,
        };
        let b = Endpoint {
            ip: IpAddr::V4(b_ip),
            port: b_port,
        };
        let (full, _) = FlowKey::new(FlowProtocol::Tcp, a, b);
        assert_eq!(compact_ab.to_flow_key(), full);
    }

    #[test]
    fn compact_v6_key_matches_canonical_flow_key() {
        let a_ip = Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6);
        let b_ip = Ipv6Addr::new(0x2001, 0xdb8, 9, 8, 7, 6, 5, 4);
        let a_port = 5353;
        let b_port = 443;

        let (compact_ab, dir_ab) = FlowKeyV6::new(FlowProtocol::Udp, a_ip, a_port, b_ip, b_port);
        let (compact_ba, dir_ba) = FlowKeyV6::new(FlowProtocol::Udp, b_ip, b_port, a_ip, a_port);
        assert_eq!(compact_ab, compact_ba);
        assert_ne!(dir_ab, dir_ba);

        let a = Endpoint {
            ip: IpAddr::V6(a_ip),
            port: a_port,
        };
        let b = Endpoint {
            ip: IpAddr::V6(b_ip),
            port: b_port,
        };
        let (full, _) = FlowKey::new(FlowProtocol::Udp, a, b);
        assert_eq!(compact_ab.to_flow_key(), full);
    }

    #[test]
    fn flow_tracker_uses_scale_store_when_deep_tcp_features_disabled() {
        let tracker = FlowTracker::new(60.0, 1000, false, false, false);
        assert!(tracker.is_scale_mode());

        let tracker_full = FlowTracker::new(60.0, 1000, true, false, false);
        assert!(!tracker_full.is_scale_mode());
    }

    #[test]
    fn one_slot_budget_evicts_on_insertion_and_times_out_the_survivor() {
        for deep in [false, true] {
            for first_ipv6 in [false, true] {
                let mut tracker = FlowTracker::new(1.0, 1, deep, deep, deep);
                let mut events = Vec::new();
                for (ipv6, port) in [(first_ipv6, 1001), (!first_ipv6, 1002)] {
                    let frame = clock_test_frame(ipv6, port, false);
                    let packet = parse_packet_with_linktype(&frame, LinkType::Ethernet).unwrap();
                    tracker.observe_collect(1.0, frame.len() as u64, &packet, &mut events);
                    assert_eq!(tracker.len(), 1);
                }
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].reason, ExpiredFlowReason::Eviction);
                assert_eq!(events[0].flow.endpoint_a.port, 1001);
                assert_eq!(tracker.maybe_expire_collect(3.0, &mut events), 1);
                assert!(tracker.is_empty());
                assert_eq!(events.len(), 2);
                assert_eq!(events[1].reason, ExpiredFlowReason::Timeout);
                assert_eq!(events[1].flow.endpoint_a.port, 1002);
                assert_eq!(tracker.stats().created, 2);
                assert_eq!(tracker.stats().expired, 1);
                assert_eq!(tracker.stats().evicted, 1);
            }
        }
    }

    #[test]
    fn scale_flow_entry_tracks_compact_state_and_deltas() {
        assert_eq!(std::mem::size_of::<ScaleFlowEntry>(), 64);
        let mut entry = ScaleFlowEntry::new(1.0, FlowProtocol::Tcp);
        entry.observe(
            2.0,
            FlowDirection::AtoB,
            128,
            Some(TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
            }),
        );

        let total = entry.total_bytes();
        assert_eq!(entry.stats_delta(), 128);
        assert_eq!(entry.interval_bytes(0), 128);
        assert_eq!(entry.tcp_state(), Some(TcpState::SynSent));
        assert_eq!(entry.client(), Some(FlowDirection::AtoB));
        assert_eq!(entry.first_seen(), 1.0);
        assert_eq!(entry.last_seen(), 2.0);

        entry.mark_stats_reported();
        entry.begin_web_interval(1);

        assert_eq!(entry.total_bytes(), total);
        assert_eq!(entry.stats_delta(), 0);
        assert_eq!(entry.interval_bytes(1), 0);
    }

    #[test]
    fn tcp_state_basic_transitions() {
        let mut entry = FlowEntry::new(0.0, FlowProtocol::Tcp);
        entry.update_tcp_state(
            TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
            },
            FlowDirection::AtoB,
        );
        assert_eq!(entry.tcp_state, Some(TcpState::SynSent));
        entry.update_tcp_state(
            TcpFlags {
                syn: true,
                ack: true,
                fin: false,
                rst: false,
            },
            FlowDirection::BtoA,
        );
        assert_eq!(entry.tcp_state, Some(TcpState::SynAck));
        entry.update_tcp_state(
            TcpFlags {
                syn: false,
                ack: true,
                fin: false,
                rst: false,
            },
            FlowDirection::AtoB,
        );
        assert_eq!(entry.tcp_state, Some(TcpState::Established));
    }

    #[test]
    fn tcp_seq_tracker_detects_retransmission() {
        let mut tracker = TcpSeqTracker {
            max_seq_end: Some(200),
            last_ack: Some(200),
            in_flight: VecDeque::new(),
        };

        let status = tracker.on_segment(150, tracker.last_ack);
        assert_eq!(status, SeqStatus::Retransmission);
    }

    #[test]
    fn tcp_seq_tracker_rtt_sample() {
        let mut tracker = TcpSeqTracker::new();
        tracker.push_sample(1100, 1.0);
        let mut samples = Vec::new();
        tracker.on_ack(1.05, 1100, |rtt| samples.push(rtt));
        assert_eq!(samples.len(), 1);
        assert!(samples[0] >= 50.0);
    }

    #[test]
    fn cumulative_ack_preserves_minimum_rtt_with_backward_timestamps() {
        use FlowDirection::{AtoB, BtoA};

        let mut entry = FlowEntry::new(0.0, FlowProtocol::Tcp);
        entry.observe_tcp(0.0, AtoB, 1, None, 1, true, true, true);
        entry.observe_tcp(0.5, BtoA, 1, Some(2), 0, true, true, true);

        // Sequence numbers advance while capture time goes backwards.
        // The cumulative ACK yields 100 ms then 300 ms after the initial 500 ms.
        entry.observe_tcp(1.9, AtoB, 2, None, 1, true, true, true);
        entry.observe_tcp(1.7, AtoB, 3, None, 1, true, true, true);
        entry.observe_tcp(2.0, BtoA, 1, Some(4), 0, true, true, true);
        assert_eq!(entry.rtt_samples, 3);
        assert!((entry.rtt_min_ms.unwrap() - 100.0).abs() < 1e-6);
        assert!((entry.rtt_last_ms.unwrap() - 300.0).abs() < 1e-6);
        assert!((entry.rtt_ewma_ms.unwrap() - 431.25).abs() < 1e-6);

        entry.observe_tcp(2.1, AtoB, 4, None, 1, true, true, true);
        entry.observe_tcp(2.6, BtoA, 1, Some(5), 0, true, true, true);
        assert!((entry.rtt_min_ms.unwrap() - 100.0).abs() < 1e-6);
    }

    #[test]
    fn flow_direction_tcp_state_sequence_observations_and_timestamp_gap_are_consistent() {
        let client = [10, 0, 0, 1];
        let server = [10, 0, 0, 2];
        let mut tracker = FlowTracker::new(5.0, 1024, true, true, true);

        observe_tcp_segment(
            &mut tracker,
            1.0,
            client,
            server,
            40000,
            443,
            100,
            0,
            0x02,
            &[],
        ); // SYN
        observe_tcp_segment(
            &mut tracker,
            1.1,
            server,
            client,
            443,
            40000,
            500,
            101,
            0x12,
            &[],
        ); // SYN-ACK
        observe_tcp_segment(
            &mut tracker,
            1.2,
            client,
            server,
            40000,
            443,
            101,
            501,
            0x10,
            &[],
        ); // ACK

        let mut snapshot = tracker
            .snapshot()
            .pop()
            .expect("handshake creates one flow");
        assert_eq!(snapshot.tcp_state, Some(TcpState::Established));
        assert_eq!(snapshot.client, Some(FlowDirection::AtoB));
        assert_eq!((snapshot.packets_a_to_b, snapshot.packets_b_to_a), (2, 1));

        observe_tcp_segment(
            &mut tracker,
            1.3,
            client,
            server,
            40000,
            443,
            101,
            501,
            0x18,
            b"0123456789",
        );
        observe_tcp_segment(
            &mut tracker,
            1.4,
            server,
            client,
            443,
            40000,
            501,
            111,
            0x10,
            &[],
        );
        observe_tcp_segment(
            &mut tracker,
            1.5,
            client,
            server,
            40000,
            443,
            101,
            501,
            0x18,
            b"0123456789",
        ); // retransmission
        observe_tcp_segment(
            &mut tracker,
            1.6,
            client,
            server,
            40000,
            443,
            121,
            501,
            0x18,
            b"abcdefghij",
        ); // advance
        observe_tcp_segment(
            &mut tracker,
            1.7,
            client,
            server,
            40000,
            443,
            111,
            501,
            0x18,
            b"abcdefghij",
        ); // out of order

        snapshot = tracker
            .snapshot()
            .pop()
            .expect("packets retain the canonical flow");
        assert_eq!((snapshot.packets_a_to_b, snapshot.packets_b_to_a), (6, 2));
        assert_eq!(snapshot.retransmissions, 1);
        assert_eq!(snapshot.out_of_order, 1);
        assert_eq!(snapshot.rtt_samples, 3);
        assert!(
            (snapshot
                .rtt_last_ms
                .expect("ACKs should produce RTT samples")
                - 100.0)
                .abs()
                < 1e-6
        );
        assert_eq!(snapshot.tcp_state, Some(TcpState::Established));

        observe_tcp_segment(
            &mut tracker,
            2.0,
            client,
            server,
            40000,
            443,
            131,
            501,
            0x11,
            &[],
        ); // FIN
        assert_eq!(tracker.snapshot()[0].tcp_state, Some(TcpState::FinWait));
        observe_tcp_segment(
            &mut tracker,
            2.1,
            server,
            client,
            443,
            40000,
            502,
            131,
            0x11,
            &[],
        ); // peer FIN
        assert_eq!(tracker.snapshot()[0].tcp_state, Some(TcpState::Closed));
        observe_tcp_segment(
            &mut tracker,
            2.2,
            server,
            client,
            443,
            40000,
            503,
            131,
            0x04,
            &[],
        ); // RST
        assert_eq!(tracker.snapshot()[0].tcp_state, Some(TcpState::Reset));
        assert_eq!(tracker.snapshot()[0].first_seen, 1.0);
        assert_eq!(tracker.snapshot()[0].last_seen, 2.2);

        assert_eq!(tracker.maybe_expire(8.0), 1);
        assert!(
            tracker.is_empty(),
            "timestamp gap expires the inactive flow"
        );
    }
}
