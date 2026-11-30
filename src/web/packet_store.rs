//! Fixed-size packet store for on-demand detail lookups in the web dashboard.

use super::messages::StoredPacket;

use std::collections::BTreeMap;

/// Retain the newest sampled packet IDs, even when shards deliver them out of order.
#[derive(Debug)]
pub struct PacketStore {
    packets: BTreeMap<u64, StoredPacket>,
    capacity: usize,
}

impl PacketStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            packets: BTreeMap::new(),
            capacity,
        }
    }

    pub fn push(&mut self, packet: StoredPacket) {
        if self.capacity > 0 {
            self.packets.insert(packet.id, packet);
            if self.packets.len() > self.capacity {
                self.packets.pop_first();
            }
        }
    }

    pub fn get(&self, id: u64) -> Option<&StoredPacket> {
        self.packets.get(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(id: u64) -> StoredPacket {
        StoredPacket {
            id,
            ts: id as f64,
            layers: Vec::new(),
            hex_dump: String::new(),
        }
    }

    #[test]
    fn sparse_ids_use_one_slot_per_sample() {
        let mut store = PacketStore::new(3);
        for id in [100, 700, 400, 10, 900] {
            store.push(pkt(id));
        }
        for id in [400, 700, 900] {
            assert!(store.get(id).is_some());
        }
        assert!(store.get(100).is_none());
    }

    #[test]
    fn stores_out_of_order_ids() {
        let mut store = PacketStore::new(4);
        store.push(pkt(3));
        store.push(pkt(1));
        store.push(pkt(2));

        assert!(store.get(1).is_some());
        assert!(store.get(2).is_some());
        assert!(store.get(3).is_some());
    }

    #[test]
    fn evicts_lowest_ids_when_capacity_exceeded() {
        let mut store = PacketStore::new(2);
        store.push(pkt(10));
        store.push(pkt(8));
        store.push(pkt(9));

        assert!(store.get(8).is_none());
        assert!(store.get(9).is_some());
        assert!(store.get(10).is_some());
    }

    #[test]
    fn ignores_packets_outside_active_window() {
        let mut store = PacketStore::new(3);
        store.push(pkt(10));
        store.push(pkt(11));
        store.push(pkt(12));
        store.push(pkt(13));

        // Outside window [11, 13], should be ignored.
        store.push(pkt(7));

        assert!(store.get(10).is_none());
        assert!(store.get(11).is_some());
        assert!(store.get(12).is_some());
        assert!(store.get(13).is_some());
        assert!(store.get(7).is_none());
    }

    #[test]
    fn duplicate_id_replaces_existing_packet() {
        let mut store = PacketStore::new(2);
        let mut first = pkt(42);
        first.hex_dump = "old".into();
        store.push(first);

        let mut updated = pkt(42);
        updated.hex_dump = "new".into();
        store.push(updated);
        store.push(pkt(43));

        assert_eq!(store.get(42).map(|p| p.hex_dump.as_str()), Some("new"));
        assert!(store.get(43).is_some());
    }
}
