use ahash::{AHashMap, AHashSet};
use std::cmp::Ordering;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
#[cfg(test)]
use std::net::IpAddr;

use crate::protocol::{NetworkHeader, ParsedPacket, TransportHeader};

#[cfg(test)]
use super::Endpoint;
use super::application::ApplicationFlows;
use super::{
    CompactFlowKey, ExpiredFlowEvent, ExpiredFlowReason, FlowDelta, FlowEntry, FlowKey, FlowKeyV4,
    FlowKeyV6, FlowProtocol, FlowSnapshot, ScaleFlowEntry, TcpFlags, tcp_sequence_len,
};

// Keep only exact top-N candidates while scanning the retained table.
// Equal-byte ties remain unspecified, as with the previous unstable selection.
struct TopCandidate<K> {
    key: K,
    bytes: u64,
}
impl<K> PartialEq for TopCandidate<K> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<K> Eq for TopCandidate<K> {}
impl<K> PartialOrd for TopCandidate<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<K> Ord for TopCandidate<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes)
    }
}
fn exact_top<K>(entries: impl Iterator<Item = (K, u64)>, n: usize) -> Vec<(K, u64)> {
    if n == 0 {
        return Vec::new();
    }
    let mut heap = BinaryHeap::new();
    for (key, bytes) in entries {
        if bytes == 0 {
            continue;
        }
        if heap.len() < n {
            heap.push(Reverse(TopCandidate { key, bytes }));
        } else if let Some(mut smallest) = heap.peek_mut()
            && bytes > smallest.0.bytes
        {
            *smallest = Reverse(TopCandidate { key, bytes });
        }
    }
    heap.into_sorted_vec()
        .into_iter()
        .map(|Reverse(entry)| (entry.key, entry.bytes))
        .collect()
}

#[derive(Debug)]
enum FlowStore {
    Full(AHashMap<FlowKey, FlowEntry>),
    Scale {
        flows_v4: AHashMap<FlowKeyV4, ScaleFlowEntry>,
        flows_v6: AHashMap<FlowKeyV6, ScaleFlowEntry>,
    },
}

#[derive(Debug, Clone, Copy)]
enum ParsedFlowIps {
    V4(std::net::Ipv4Addr, std::net::Ipv4Addr),
    V6(std::net::Ipv6Addr, std::net::Ipv6Addr),
}

#[derive(Debug)]
pub struct FlowTracker {
    store: FlowStore,
    application: ApplicationFlows,
    timeout_secs: f64,
    max_flows: usize,
    last_prune: f64,
    web_interval: u32,
    // Lower bound on retained last-seen times. Observations can only move an
    // existing flow forward; new flows can lower this bound. A sweep refreshes
    // it, allowing subsequent active-only expiry checks to avoid a table scan.
    oldest_last_seen: f64,
    eviction_clock: VecDeque<CompactFlowKey>,
    // After a sweep finds the clock in last-seen order, the head gives the
    // next expiry. The tail timestamp lets new arrivals preserve that proof.
    ordered_tail_ts: Option<f64>,
    track_rtt: bool,
    track_retrans: bool,
    track_out_of_order: bool,
    stats: FlowTrackerStats,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowTrackerStats {
    pub created: u64,
    pub expired: u64,
    pub evicted: u64,
}

impl FlowTracker {
    pub fn new(
        timeout_secs: f64,
        max_flows: usize,
        track_rtt: bool,
        track_retrans: bool,
        track_out_of_order: bool,
    ) -> Self {
        // Pre-size the map to avoid rehash churn on the hot path.
        // Add 25% headroom so inserts near `max_flows` do not trigger a resize.
        let initial_capacity = if max_flows > 0 {
            max_flows + max_flows / 4
        } else {
            0
        };
        let scale_mode = !track_rtt && !track_retrans && !track_out_of_order;
        let store = if scale_mode {
            FlowStore::Scale {
                flows_v4: AHashMap::with_capacity(initial_capacity),
                flows_v6: AHashMap::new(),
            }
        } else {
            FlowStore::Full(AHashMap::with_capacity(initial_capacity))
        };

        FlowTracker {
            store,
            application: ApplicationFlows::new(),
            timeout_secs,
            max_flows,
            last_prune: 0.0,
            web_interval: 0,
            oldest_last_seen: f64::INFINITY,
            eviction_clock: VecDeque::new(),
            ordered_tail_ts: None,
            track_rtt,
            track_retrans,
            track_out_of_order,
            stats: FlowTrackerStats::default(),
        }
    }

    pub fn stats(&self) -> FlowTrackerStats {
        self.stats
    }

    pub fn len(&self) -> usize {
        match &self.store {
            FlowStore::Full(flows) => flows.len(),
            FlowStore::Scale {
                flows_v4, flows_v6, ..
            } => flows_v4.len() + flows_v6.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_scale_mode(&self) -> bool {
        matches!(self.store, FlowStore::Scale { .. })
    }

    /// Insert synthetic IPv4 flows directly into the table for focused tests.
    #[cfg(test)]
    pub fn insert_synthetic_ipv4_flows(&mut self, count: usize) {
        #[inline]
        fn ip_from_index(prefix_a: u8, prefix_b: u8, idx: u32) -> std::net::Ipv4Addr {
            std::net::Ipv4Addr::new(
                prefix_a,
                prefix_b,
                ((idx >> 8) & 0xFF) as u8,
                (idx & 0xFF) as u8,
            )
        }

        let previous_len = self.len();
        match &mut self.store {
            FlowStore::Scale { flows_v4, .. } => {
                for i in 0..count as u32 {
                    let src_ip = ip_from_index(10, ((i >> 16) & 0xFF) as u8, i);
                    let dst_ip = ip_from_index(172, 16, i);
                    let src_port = 1024 + (i % 48_000) as u16;
                    let dst_port = 80;
                    let (key, _dir) =
                        FlowKeyV4::new(FlowProtocol::Tcp, src_ip, src_port, dst_ip, dst_port);

                    flows_v4
                        .entry(key)
                        .or_insert_with(|| ScaleFlowEntry::new(0.0, FlowProtocol::Tcp));
                }
            }
            FlowStore::Full(flows) => {
                for i in 0..count as u32 {
                    let src = Endpoint {
                        ip: IpAddr::V4(ip_from_index(10, ((i >> 16) & 0xFF) as u8, i)),
                        port: 1024 + (i % 48_000) as u16,
                    };
                    let dst = Endpoint {
                        ip: IpAddr::V4(ip_from_index(172, 16, i)),
                        port: 80,
                    };
                    let (key, _dir) = FlowKey::new(FlowProtocol::Tcp, src, dst);
                    flows
                        .entry(key)
                        .or_insert_with(|| FlowEntry::new(0.0, FlowProtocol::Tcp));
                }
            }
        }

        self.stats.created = self
            .stats
            .created
            .saturating_add(self.len().saturating_sub(previous_len) as u64);
        if self.len() > previous_len {
            self.oldest_last_seen = self.oldest_last_seen.min(0.0);
        }
    }

    /// Age pending DNS queries without changing flow timestamps or firing a flow checkpoint.
    pub fn advance_dns_time(&mut self, watermark: f64) {
        self.application.advance(watermark);
    }

    #[inline]
    pub fn observe(&mut self, ts: f64, wire_len: u64, packet: &ParsedPacket<'_>) {
        self.observe_inner(ts, wire_len, packet, None);
    }

    /// Observe a packet and collect replaced or evicted flows immediately.
    pub fn observe_collect(
        &mut self,
        ts: f64,
        wire_len: u64,
        packet: &ParsedPacket<'_>,
        out: &mut Vec<ExpiredFlowEvent>,
    ) {
        self.observe_inner(ts, wire_len, packet, Some(out));
    }

    fn observe_inner(
        &mut self,
        ts: f64,
        wire_len: u64,
        packet: &ParsedPacket<'_>,
        mut out: Option<&mut Vec<ExpiredFlowEvent>>,
    ) {
        self.application.advance(ts);
        let (ips, skip_flow) = match &packet.network {
            Some(NetworkHeader::Ipv4(hdr)) => {
                let skip = hdr.fragment_offset() != 0;
                (ParsedFlowIps::V4(hdr.src_addr(), hdr.dst_addr()), skip)
            }
            Some(NetworkHeader::Ipv6(hdr)) => (
                ParsedFlowIps::V6(hdr.src_addr(), hdr.dst_addr()),
                hdr.is_non_initial_fragment(),
            ),
            Some(NetworkHeader::Arp(_)) => return,
            None => return,
        };

        if skip_flow {
            return;
        }

        let (src_port, dst_port, protocol, flags, seq, ack, seq_len) = match &packet.transport {
            Some(TransportHeader::Tcp(hdr)) => (
                hdr.src_port(),
                hdr.dst_port(),
                FlowProtocol::Tcp,
                Some(TcpFlags::from_tcp(hdr)),
                Some(hdr.sequence_number()),
                if hdr.ack() {
                    Some(hdr.ack_number())
                } else {
                    None
                },
                Some(tcp_sequence_len(hdr, packet.network.as_ref())),
            ),
            Some(TransportHeader::Udp(hdr)) => (
                hdr.src_port(),
                hdr.dst_port(),
                FlowProtocol::Udp,
                None,
                None,
                None,
                None,
            ),
            _ => return,
        };

        let (compact_key, direction) = match ips {
            ParsedFlowIps::V4(src, dst) => {
                let (key, direction) = FlowKeyV4::new(protocol, src, src_port, dst, dst_port);
                (CompactFlowKey::V4(key), direction)
            }
            ParsedFlowIps::V6(src, dst) => {
                let (key, direction) = FlowKeyV6::new(protocol, src, src_port, dst, dst_port);
                (CompactFlowKey::V6(key), direction)
            }
        };
        let reused = self.timeout_secs > 0.0
            && ts - self.oldest_last_seen > self.timeout_secs
            && self
                .last_seen(compact_key)
                .is_some_and(|last| ts - last > self.timeout_secs);
        if reused {
            self.remove_flow(
                compact_key,
                ts,
                ExpiredFlowReason::Timeout,
                out.as_deref_mut(),
            );
        }
        // A new tuple at capacity needs room before insertion.
        if self.max_flows > 0
            && self.len() >= self.max_flows
            && self.last_seen(compact_key).is_none()
        {
            while self.len() >= self.max_flows {
                self.evict_one(ts, out.as_deref_mut());
            }
        }
        self.application.observe(compact_key, direction, ts, packet);
        let mut is_new = false;
        match &mut self.store {
            FlowStore::Full(flows) => {
                let entry = flows.entry(compact_key.to_flow_key()).or_insert_with(|| {
                    is_new = true;
                    FlowEntry::new(ts, protocol)
                });
                entry.begin_web_interval(self.web_interval);
                entry.observe(ts, direction, wire_len, flags);
                if protocol == FlowProtocol::Tcp
                    && let (Some(seq), Some(seq_len)) = (seq, seq_len)
                    && (self.track_rtt || self.track_retrans || self.track_out_of_order)
                {
                    entry.observe_tcp(
                        ts,
                        direction,
                        seq,
                        ack,
                        seq_len,
                        self.track_rtt,
                        self.track_retrans,
                        self.track_out_of_order,
                    );
                }
            }
            FlowStore::Scale { flows_v4, flows_v6 } => match compact_key {
                CompactFlowKey::V4(key) => {
                    let entry = flows_v4.entry(key).or_insert_with(|| {
                        is_new = true;
                        ScaleFlowEntry::new(ts, protocol)
                    });
                    entry.begin_web_interval(self.web_interval);
                    entry.observe(ts, direction, wire_len, flags);
                }
                CompactFlowKey::V6(key) => {
                    // Defer the configured reservation until IPv6 is observed,
                    // retaining the same growth policy for IPv6 bursts.
                    if flows_v6.capacity() == 0 && self.max_flows > 0 {
                        flows_v6.reserve((self.max_flows + self.max_flows / 4) / 8);
                    }
                    let entry = flows_v6.entry(key).or_insert_with(|| {
                        is_new = true;
                        ScaleFlowEntry::new(ts, protocol)
                    });
                    entry.begin_web_interval(self.web_interval);
                    entry.observe(ts, direction, wire_len, flags);
                }
            },
        }

        if is_new {
            self.stats.created = self.stats.created.saturating_add(1);
            self.oldest_last_seen = if ts.is_nan() {
                f64::NEG_INFINITY
            } else {
                self.oldest_last_seen.min(ts)
            };
            // A replacement inherits the old tuple's slot in the eviction clock.
            if self.max_flows > 0 && !reused {
                self.eviction_clock.push_back(compact_key);
            }
        }
        if let Some(tail) = self.ordered_tail_ts {
            // A refresh elsewhere in the queue, tuple replacement, or late
            // arrival may invalidate the order. A later sweep can recover it.
            self.ordered_tail_ts = if is_new && !reused {
                (ts >= tail).then_some(ts)
            } else if self.eviction_clock.back() == Some(&compact_key) {
                Some(tail.max(ts))
            } else {
                None
            };
        }
    }

    fn last_seen(&self, key: CompactFlowKey) -> Option<f64> {
        match (&self.store, key) {
            (FlowStore::Full(flows), key) => flows.get(&key.to_flow_key()).map(|e| e.last_seen),
            (FlowStore::Scale { flows_v4, .. }, CompactFlowKey::V4(key)) => {
                flows_v4.get(&key).map(ScaleFlowEntry::last_seen)
            }
            (FlowStore::Scale { flows_v6, .. }, CompactFlowKey::V6(key)) => {
                flows_v6.get(&key).map(ScaleFlowEntry::last_seen)
            }
        }
    }

    // A bounded second-chance clock keeps recently used flows without sorting
    // the entire table for every insert. Each reference buys one extra pass.
    fn evict_one(&mut self, ts: f64, out: Option<&mut Vec<ExpiredFlowEvent>>) {
        self.ordered_tail_ts = None;
        loop {
            let key = self
                .eviction_clock
                .pop_front()
                .expect("nonempty bounded flow clock");
            let referenced = match (&mut self.store, key) {
                (FlowStore::Full(flows), key) => flows
                    .get_mut(&key.to_flow_key())
                    .map(|entry| std::mem::take(&mut entry.referenced)),
                (FlowStore::Scale { flows_v4, .. }, CompactFlowKey::V4(key)) => flows_v4
                    .get_mut(&key)
                    .map(|entry| std::mem::take(&mut entry.referenced)),
                (FlowStore::Scale { flows_v6, .. }, CompactFlowKey::V6(key)) => flows_v6
                    .get_mut(&key)
                    .map(|entry| std::mem::take(&mut entry.referenced)),
            };
            match referenced {
                Some(true) => {
                    self.eviction_clock.push_back(key);
                    continue;
                }
                None => continue,
                Some(false) => {}
            }

            self.remove_flow(key, ts, ExpiredFlowReason::Eviction, out);
            return;
        }
    }

    fn remove_flow(
        &mut self,
        key: CompactFlowKey,
        ts: f64,
        reason: ExpiredFlowReason,
        out: Option<&mut Vec<ExpiredFlowEvent>>,
    ) {
        let collect = out.is_some();
        let mut flow = match (&mut self.store, key) {
            (FlowStore::Full(flows), _) => {
                let full_key = key.to_flow_key();
                let entry = flows.remove(&full_key).expect("tracked flow");
                collect.then(|| FlowSnapshot::from_entry(&full_key, &entry))
            }
            (FlowStore::Scale { flows_v4, .. }, CompactFlowKey::V4(k)) => {
                let entry = flows_v4.remove(&k).expect("tracked flow");
                collect.then(|| FlowSnapshot::from_scale_entry(&key.to_flow_key(), &entry))
            }
            (FlowStore::Scale { flows_v6, .. }, CompactFlowKey::V6(k)) => {
                let entry = flows_v6.remove(&k).expect("tracked flow");
                collect.then(|| FlowSnapshot::from_scale_entry(&key.to_flow_key(), &entry))
            }
        };
        self.application.remove(key, flow.as_mut());
        match reason {
            ExpiredFlowReason::Timeout => self.stats.expired = self.stats.expired.saturating_add(1),
            ExpiredFlowReason::Eviction => {
                self.stats.evicted = self.stats.evicted.saturating_add(1)
            }
        }
        if let (Some(out), Some(flow)) = (out, flow) {
            out.push(ExpiredFlowEvent { ts, reason, flow });
        }
    }

    pub fn maybe_expire(&mut self, now: f64) -> usize {
        self.maybe_expire_inner(now, None)
    }

    pub fn maybe_expire_collect(&mut self, now: f64, out: &mut Vec<ExpiredFlowEvent>) -> usize {
        self.maybe_expire_inner(now, Some(out))
    }

    fn maybe_expire_inner(&mut self, now: f64, out: Option<&mut Vec<ExpiredFlowEvent>>) -> usize {
        self.application.advance(now);
        if now < self.last_prune {
            self.last_prune = now;
            return 0;
        }
        if now - self.last_prune < 1.0 {
            return 0;
        }
        self.expire_at(now, out)
    }

    /// Sweep at an ordered capture-time checkpoint, including the final frame.
    pub fn expire_at(&mut self, now: f64, mut out: Option<&mut Vec<ExpiredFlowEvent>>) -> usize {
        self.application.advance(now);
        self.last_prune = now;
        if (self.timeout_secs <= 0.0 || now - self.oldest_last_seen <= self.timeout_secs)
            && (self.max_flows == 0 || self.len() <= self.max_flows)
        {
            return 0;
        }

        let len = self.eviction_clock.len();
        if len > 0 && len == self.len() && len <= self.max_flows {
            let sparse = len < self.max_flows / 32;
            // For a large ordered clock, sample its midpoint. When at least
            // half the table is due, sequential hash-table retain is cheaper.
            if self.ordered_tail_ts.is_some()
                && (sparse
                    || len < 256
                    || self
                        .last_seen(self.eviction_clock[len / 2])
                        .is_some_and(|mid| now - mid <= self.timeout_secs))
            {
                while let Some(&key) = self.eviction_clock.front() {
                    let ts = self.last_seen(key).expect("tracked clock entry");
                    if now - ts > self.timeout_secs {
                        self.eviction_clock.pop_front();
                        self.remove_flow(key, now, ExpiredFlowReason::Timeout, out.as_deref_mut());
                    } else {
                        self.oldest_last_seen = ts;
                        return len - self.eviction_clock.len();
                    }
                }
                self.oldest_last_seen = f64::INFINITY;
                self.ordered_tail_ts = Some(f64::NEG_INFINITY);
                return len;
            }
            if sparse {
                // Even an unordered short clock is cheaper to visit than an
                // almost empty preallocated hash table.
                self.retain_clock(|tracker, key| {
                    let ts = tracker.last_seen(key).expect("tracked clock entry");
                    if now - ts > tracker.timeout_secs {
                        tracker.remove_flow(
                            key,
                            now,
                            ExpiredFlowReason::Timeout,
                            out.as_deref_mut(),
                        );
                        None
                    } else {
                        Some(ts)
                    }
                });
                return len - self.eviction_clock.len();
            }
        }

        let collect = out.is_some();
        let (stats_expired, stats_evicted) = (&mut self.stats.expired, &mut self.stats.evicted);
        let mut record_expired =
            |key, reason: ExpiredFlowReason, mut flow: Option<FlowSnapshot>| {
                self.application.remove(key, flow.as_mut());
                match reason {
                    ExpiredFlowReason::Timeout => {
                        *stats_expired = stats_expired.saturating_add(1);
                    }
                    ExpiredFlowReason::Eviction => {
                        *stats_evicted = stats_evicted.saturating_add(1);
                    }
                }
                if let (Some(buf), Some(flow)) = (out.as_mut(), flow) {
                    (**buf).push(ExpiredFlowEvent {
                        ts: now,
                        reason,
                        flow,
                    });
                }
            };

        let mut removed = 0;
        let mut oldest_last_seen = f64::INFINITY;
        match &mut self.store {
            FlowStore::Full(flows) => {
                if self.timeout_secs > 0.0 {
                    flows.retain(|key, entry| {
                        if now - entry.last_seen > self.timeout_secs {
                            removed += 1;
                            record_expired(
                                CompactFlowKey::from_flow_key(key).expect("tracked flow key"),
                                ExpiredFlowReason::Timeout,
                                collect.then(|| FlowSnapshot::from_entry(key, entry)),
                            );
                            false
                        } else {
                            oldest_last_seen = if entry.last_seen.is_nan() {
                                f64::NEG_INFINITY
                            } else {
                                oldest_last_seen.min(entry.last_seen)
                            };
                            true
                        }
                    });
                }

                if self.max_flows > 0 && flows.len() > self.max_flows {
                    let mut entries: Vec<(FlowKey, f64)> = flows
                        .iter()
                        .map(|(key, entry)| (key.clone(), entry.last_seen))
                        .collect();
                    entries.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(Ordering::Equal));
                    let excess = flows.len() - self.max_flows;
                    for (key, _) in entries.into_iter().take(excess) {
                        if let Some(entry) = flows.remove(&key) {
                            removed += 1;
                            record_expired(
                                CompactFlowKey::from_flow_key(&key).expect("tracked flow key"),
                                ExpiredFlowReason::Eviction,
                                collect.then(|| FlowSnapshot::from_entry(&key, &entry)),
                            );
                        }
                    }
                }
            }
            FlowStore::Scale { flows_v4, flows_v6 } => {
                if self.timeout_secs > 0.0 {
                    flows_v4.retain(|key, entry| {
                        if now - entry.last_seen() > self.timeout_secs {
                            removed += 1;
                            record_expired(
                                CompactFlowKey::V4(*key),
                                ExpiredFlowReason::Timeout,
                                collect.then(|| {
                                    FlowSnapshot::from_scale_entry(
                                        &CompactFlowKey::V4(*key).to_flow_key(),
                                        entry,
                                    )
                                }),
                            );
                            false
                        } else {
                            let last_seen = entry.last_seen();
                            oldest_last_seen = if last_seen.is_nan() {
                                f64::NEG_INFINITY
                            } else {
                                oldest_last_seen.min(last_seen)
                            };
                            true
                        }
                    });
                    flows_v6.retain(|key, entry| {
                        if now - entry.last_seen() > self.timeout_secs {
                            removed += 1;
                            record_expired(
                                CompactFlowKey::V6(*key),
                                ExpiredFlowReason::Timeout,
                                collect.then(|| {
                                    FlowSnapshot::from_scale_entry(
                                        &CompactFlowKey::V6(*key).to_flow_key(),
                                        entry,
                                    )
                                }),
                            );
                            false
                        } else {
                            let last_seen = entry.last_seen();
                            oldest_last_seen = if last_seen.is_nan() {
                                f64::NEG_INFINITY
                            } else {
                                oldest_last_seen.min(last_seen)
                            };
                            true
                        }
                    });
                }

                let total_len = flows_v4.len() + flows_v6.len();
                if self.max_flows > 0 && total_len > self.max_flows {
                    let mut entries: Vec<(CompactFlowKey, f64)> = Vec::with_capacity(total_len);
                    entries.extend(
                        flows_v4
                            .iter()
                            .map(|(key, entry)| (CompactFlowKey::V4(*key), entry.last_seen())),
                    );
                    entries.extend(
                        flows_v6
                            .iter()
                            .map(|(key, entry)| (CompactFlowKey::V6(*key), entry.last_seen())),
                    );
                    entries.sort_unstable_by(|a, b| a.1.total_cmp(&b.1));
                    let excess = total_len - self.max_flows;
                    for (key, _) in entries.into_iter().take(excess) {
                        match key {
                            CompactFlowKey::V4(v4) => {
                                if let Some(entry) = flows_v4.remove(&v4) {
                                    removed += 1;
                                    let flow_key = CompactFlowKey::V4(v4).to_flow_key();
                                    record_expired(
                                        CompactFlowKey::V4(v4),
                                        ExpiredFlowReason::Eviction,
                                        collect.then(|| {
                                            FlowSnapshot::from_scale_entry(&flow_key, &entry)
                                        }),
                                    );
                                }
                            }
                            CompactFlowKey::V6(v6) => {
                                if let Some(entry) = flows_v6.remove(&v6) {
                                    removed += 1;
                                    let flow_key = CompactFlowKey::V6(v6).to_flow_key();
                                    record_expired(
                                        CompactFlowKey::V6(v6),
                                        ExpiredFlowReason::Eviction,
                                        collect.then(|| {
                                            FlowSnapshot::from_scale_entry(&flow_key, &entry)
                                        }),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        if self.timeout_secs > 0.0 {
            self.oldest_last_seen = oldest_last_seen;
        }
        if removed > 0 && self.max_flows > 0 {
            self.retain_clock(|tracker, key| tracker.last_seen(key));
        }
        removed
    }

    fn retain_clock(&mut self, mut keep: impl FnMut(&mut Self, CompactFlowKey) -> Option<f64>) {
        let mut clock = std::mem::take(&mut self.eviction_clock);
        let mut tail = Some(f64::NEG_INFINITY);
        let mut oldest = f64::INFINITY;
        clock.retain(|&key| {
            if let Some(ts) = keep(self, key) {
                tail = tail.filter(|&prev| ts >= prev).map(|_| ts);
                oldest = if ts.is_nan() {
                    f64::NEG_INFINITY
                } else {
                    oldest.min(ts)
                };
                true
            } else {
                false
            }
        });
        if clock.len() == self.len() {
            self.ordered_tail_ts = tail;
            self.oldest_last_seen = oldest;
        } else {
            self.ordered_tail_ts = None;
        }
        self.eviction_clock = clock;
    }

    pub fn top_flows_by_delta(&mut self, n: usize) -> Vec<FlowDelta> {
        if n == 0 {
            return Vec::new();
        }
        match &mut self.store {
            FlowStore::Full(flows) => exact_top(
                flows.iter_mut().map(|(key, entry)| {
                    let total = entry.total_bytes();
                    let delta = total.saturating_sub(entry.last_report_bytes_stats);
                    entry.last_report_bytes_stats = total;
                    (key, delta)
                }),
                n,
            )
            .into_iter()
            .map(|(key, delta_bytes)| FlowDelta {
                key: key.clone(),
                delta_bytes,
            })
            .collect(),
            FlowStore::Scale { flows_v4, flows_v6 } => {
                let entries = flows_v4
                    .iter_mut()
                    .map(|(key, e)| (CompactFlowKey::V4(*key), e))
                    .chain(
                        flows_v6
                            .iter_mut()
                            .map(|(key, e)| (CompactFlowKey::V6(*key), e)),
                    );
                exact_top(
                    entries.map(|(key, e)| {
                        let delta = e.stats_delta();
                        e.mark_stats_reported();
                        (key, delta)
                    }),
                    n,
                )
                .into_iter()
                .map(|(key, delta_bytes)| FlowDelta {
                    key: key.to_flow_key(),
                    delta_bytes,
                })
                .collect()
            }
        }
    }

    /// Rank and snapshot active flows over the dashboard's reporting interval.
    pub fn top_flows_with_snapshot(&mut self, n: usize) -> Vec<(FlowDelta, FlowSnapshot)> {
        if n == 0 {
            return Vec::new();
        }
        let interval = self.web_interval;
        let ranked = match &self.store {
            FlowStore::Full(flows) => exact_top(
                flows
                    .iter()
                    .map(|(key, e)| (key, e.interval_bytes(interval))),
                n,
            )
            .into_iter()
            .map(|(key, bytes)| {
                (
                    CompactFlowKey::from_flow_key(key).expect("tracked flow"),
                    bytes,
                )
            })
            .collect(),
            FlowStore::Scale { flows_v4, flows_v6 } => exact_top(
                flows_v4
                    .iter()
                    .map(|(k, e)| (CompactFlowKey::V4(*k), e.interval_bytes(interval)))
                    .chain(
                        flows_v6
                            .iter()
                            .map(|(k, e)| (CompactFlowKey::V6(*k), e.interval_bytes(interval))),
                    ),
                n,
            ),
        };
        self.finish_web_interval(ranked)
    }

    pub fn snapshot(&self) -> Vec<FlowSnapshot> {
        let mut flows: Vec<FlowSnapshot> = match &self.store {
            FlowStore::Full(table) => table
                .iter()
                .map(|(key, entry)| {
                    let compact = CompactFlowKey::from_flow_key(key).expect("tracked flow key");
                    self.application
                        .enrich(compact, FlowSnapshot::from_entry(key, entry))
                })
                .collect(),
            FlowStore::Scale {
                flows_v4, flows_v6, ..
            } => {
                let mut out = Vec::with_capacity(flows_v4.len() + flows_v6.len());
                out.extend(flows_v4.iter().map(|(key, entry)| {
                    let key = CompactFlowKey::V4(*key);
                    self.application.enrich(
                        key,
                        FlowSnapshot::from_scale_entry(&key.to_flow_key(), entry),
                    )
                }));
                out.extend(flows_v6.iter().map(|(key, entry)| {
                    let key = CompactFlowKey::V6(*key);
                    self.application.enrich(
                        key,
                        FlowSnapshot::from_scale_entry(&key.to_flow_key(), entry),
                    )
                }));
                out
            }
        };
        flows.sort_by(|a, b| b.bytes_total.cmp(&a.bytes_total));
        flows
    }

    /// Build exact web deltas + snapshots for a specific set of candidate keys.
    ///
    /// This keeps the web-path cost proportional to the candidate set size
    /// rather than the full flow table, while preserving exact displayed rates.
    pub fn top_flows_with_snapshot_for_keys(
        &mut self,
        keys: &[FlowKey],
        n: usize,
    ) -> Vec<(FlowDelta, FlowSnapshot)> {
        let compact_keys: Vec<CompactFlowKey> = keys
            .iter()
            .filter_map(CompactFlowKey::from_flow_key)
            .collect();
        self.top_flows_with_snapshot_for_compact_keys(&compact_keys, n)
    }

    pub(crate) fn top_flows_with_snapshot_for_compact_keys(
        &mut self,
        keys: &[CompactFlowKey],
        n: usize,
    ) -> Vec<(FlowDelta, FlowSnapshot)> {
        if n == 0 {
            return Vec::new();
        }

        let mut seen = AHashSet::with_capacity(keys.len());
        let ranked = exact_top(
            keys.iter()
                .filter(|key| seen.insert(**key))
                .filter_map(|key| {
                    let bytes = match (&self.store, key) {
                        (FlowStore::Full(flows), key) => flows
                            .get(&key.to_flow_key())?
                            .interval_bytes(self.web_interval),
                        (FlowStore::Scale { flows_v4, .. }, CompactFlowKey::V4(k)) => {
                            flows_v4.get(k)?.interval_bytes(self.web_interval)
                        }
                        (FlowStore::Scale { flows_v6, .. }, CompactFlowKey::V6(k)) => {
                            flows_v6.get(k)?.interval_bytes(self.web_interval)
                        }
                    };
                    Some((*key, bytes))
                }),
            n,
        );
        self.finish_web_interval(ranked)
    }

    fn finish_web_interval(
        &mut self,
        ranked: Vec<(CompactFlowKey, u64)>,
    ) -> Vec<(FlowDelta, FlowSnapshot)> {
        let result = ranked
            .into_iter()
            .map(|(key, delta_bytes)| {
                let flow_key = key.to_flow_key();
                let snapshot = match (&self.store, key) {
                    (FlowStore::Full(flows), _) => {
                        FlowSnapshot::from_entry(&flow_key, &flows[&flow_key])
                    }
                    (FlowStore::Scale { flows_v4, .. }, CompactFlowKey::V4(k)) => {
                        FlowSnapshot::from_scale_entry(&flow_key, &flows_v4[&k])
                    }
                    (FlowStore::Scale { flows_v6, .. }, CompactFlowKey::V6(k)) => {
                        FlowSnapshot::from_scale_entry(&flow_key, &flows_v6[&k])
                    }
                };
                (
                    FlowDelta {
                        key: flow_key,
                        delta_bytes,
                    },
                    self.application.enrich(key, snapshot),
                )
            })
            .collect();

        self.web_interval = self.web_interval.wrapping_add(1);
        if self.web_interval == 0 {
            // Reset every baseline before recycling interval numbers.
            match &mut self.store {
                FlowStore::Full(flows) => flows.values_mut().for_each(|e| e.reset_web_interval(0)),
                FlowStore::Scale { flows_v4, flows_v6 } => flows_v4
                    .values_mut()
                    .chain(flows_v6.values_mut())
                    .for_each(|e| e.reset_web_interval(0)),
            }
        }
        result
    }
}
