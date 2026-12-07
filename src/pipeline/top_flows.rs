use ahash::AHashMap;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::flow::CompactFlowKey;

// Heap entries are lower bounds on the current counters. Hits update only the
// map. A miss repairs stale minima before replacing the actual smallest flow.
#[derive(Debug)]
struct Minimum {
    key: CompactFlowKey,
    bytes: u64,
}

impl PartialEq for Minimum {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for Minimum {}
impl PartialOrd for Minimum {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Minimum {
    fn cmp(&self, other: &Self) -> Ordering {
        other.bytes.cmp(&self.bytes)
    }
}

/// Streaming heavy-hitters tracker for per-tick top-flow estimation.
///
/// This uses a compact SpaceSaving-style counter set with fixed capacity so
/// updates are bounded and do not scale with total active flows.
#[derive(Debug)]
pub struct SpaceSavingTopFlows {
    capacity: usize,
    counters: AHashMap<CompactFlowKey, u64>,
    minima: BinaryHeap<Minimum>,
}

impl SpaceSavingTopFlows {
    pub fn new(top_n: usize) -> Self {
        let capacity = if top_n == 0 {
            0
        } else {
            top_n.saturating_mul(4).max(16)
        };

        SpaceSavingTopFlows {
            capacity,
            counters: AHashMap::with_capacity(capacity),
            minima: BinaryHeap::new(),
        }
    }

    /// Record observed bytes for a flow in the current tick window.
    pub(crate) fn observe(&mut self, key: &CompactFlowKey, bytes: u64) {
        if self.capacity == 0 || bytes == 0 {
            return;
        }

        if let Some(counter) = self.counters.get_mut(key) {
            *counter = counter.saturating_add(bytes);
            return;
        }

        if self.counters.len() < self.capacity {
            self.counters.insert(*key, bytes);
            return;
        }

        if self.minima.is_empty() {
            self.minima.extend(
                self.counters
                    .iter()
                    .map(|(&key, &bytes)| Minimum { key, bytes }),
            );
        }
        loop {
            let mut min = self.minima.peek_mut().expect("full counter set");
            let current = self.counters[&min.key];
            if current != min.bytes {
                min.bytes = current;
                continue;
            }
            let estimate = current.saturating_add(bytes);
            self.counters.remove(&min.key);
            self.counters.insert(*key, estimate);
            *min = Minimum {
                key: *key,
                bytes: estimate,
            };
            break;
        }
    }

    /// Return top-N candidate flow keys and byte counts, then clear state.
    pub(crate) fn take_top(&mut self, n: usize) -> Vec<(CompactFlowKey, u64)> {
        self.minima.clear();
        if n == 0 {
            self.counters.clear();
            return Vec::new();
        }

        let mut top: Vec<(CompactFlowKey, u64)> = self.counters.drain().collect();

        if n < top.len() {
            top.select_nth_unstable_by(n, |a, b| b.1.cmp(&a.1));
            top.truncate(n);
        }
        top.sort_unstable_by(|a, b| b.1.cmp(&a.1));
        top
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{CompactFlowKey, Endpoint, FlowKey, FlowProtocol};
    use std::net::{IpAddr, Ipv4Addr};

    fn key(a: u8, b: u8, src_port: u16, dst_port: u16) -> CompactFlowKey {
        let src = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, a)),
            port: src_port,
        };
        let dst = Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, b)),
            port: dst_port,
        };
        let (k, _) = FlowKey::new(FlowProtocol::Tcp, src, dst);
        CompactFlowKey::from_flow_key(&k).unwrap()
    }

    #[test]
    fn tracks_dominant_flow() {
        let mut hh = SpaceSavingTopFlows::new(2);
        let hot = key(1, 2, 12345, 443);
        for _ in 0..100 {
            hh.observe(&hot, 1500);
        }
        for i in 3..20 {
            let cold = key(i, i + 1, 1000 + i as u16, 80);
            hh.observe(&cold, 64);
        }

        let top = hh.take_top(1);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].0, hot);
    }

    #[test]
    fn replacement_repairs_stale_minima_and_resets_the_window() {
        let mut hh = SpaceSavingTopFlows::new(1); // 16 counters
        let flow = |port| key(1, 2, port, 443);
        for port in 1..=16 {
            hh.observe(&flow(port), u64::from(port));
        }
        hh.observe(&flow(17), 30); // replaces 1 with 31, building the heap
        for port in 2..=6 {
            hh.observe(&flow(port), 100);
        }
        hh.observe(&flow(18), 1); // 7 is the true minimum, despite five stale roots
        hh.observe(&flow(2), u64::MAX);
        assert_eq!(hh.counters.len(), 16);
        assert!(!hh.counters.contains_key(&flow(7)));
        assert_eq!(hh.counters[&flow(17)], 31);
        assert_eq!(hh.counters[&flow(18)], 8);
        assert_eq!(hh.take_top(2), [(flow(2), u64::MAX), (flow(6), 106)]);

        for port in 1..=17 {
            hh.observe(&flow(port), 1);
        }
        assert!(hh.take_top(0).is_empty());
        hh.observe(&flow(1), 5);
        assert_eq!(hh.take_top(1), [(flow(1), 5)]);
    }

    #[test]
    fn clears_after_snapshot() {
        let mut hh = SpaceSavingTopFlows::new(3);
        let flow = key(1, 2, 1111, 2222);
        hh.observe(&flow, 100);
        assert_eq!(hh.take_top(3).len(), 1);
        assert!(hh.take_top(3).is_empty());
    }
}
