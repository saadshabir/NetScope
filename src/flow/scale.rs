use super::{FlowDirection, FlowProtocol, TcpFlags, TcpState, update_tcp_state_fields};

#[derive(Debug, Clone)]
#[repr(C)]
pub(crate) struct ScaleFlowEntry {
    pub(crate) bytes_a_to_b: u64,
    pub(crate) bytes_b_to_a: u64,
    stats_report_total: u64,
    web_report_total: u64,
    first_seen_ts: f64,
    last_seen_ts: f64,
    pub(crate) packets_a_to_b: u32,
    pub(crate) packets_b_to_a: u32,
    fin_seen: u8,
    tcp_state: Option<TcpState>,
    client: Option<FlowDirection>,
    pub(crate) referenced: bool,
    web_interval: u32,
}

impl ScaleFlowEntry {
    pub(crate) fn new(ts: f64, protocol: FlowProtocol) -> Self {
        let tcp_state = match protocol {
            FlowProtocol::Tcp => Some(TcpState::Unknown),
            FlowProtocol::Udp => None,
        };
        ScaleFlowEntry {
            bytes_a_to_b: 0,
            bytes_b_to_a: 0,
            stats_report_total: 0,
            web_report_total: 0,
            first_seen_ts: ts,
            last_seen_ts: ts,
            packets_a_to_b: 0,
            packets_b_to_a: 0,
            fin_seen: 0,
            tcp_state,
            client: None,
            referenced: false,
            web_interval: 0,
        }
    }

    pub(crate) fn reset_web_interval(&mut self, interval: u32) {
        self.web_interval = interval;
        self.web_report_total = self.total_bytes();
    }

    pub(crate) fn begin_web_interval(&mut self, interval: u32) {
        if self.web_interval != interval {
            self.reset_web_interval(interval);
        }
    }

    pub(crate) fn interval_bytes(&self, interval: u32) -> u64 {
        if self.web_interval == interval {
            self.total_bytes().saturating_sub(self.web_report_total)
        } else {
            0
        }
    }

    #[inline]
    pub(crate) fn observe(
        &mut self,
        ts: f64,
        direction: FlowDirection,
        bytes: u64,
        flags: Option<TcpFlags>,
    ) {
        self.referenced = true;
        self.first_seen_ts = self.first_seen_ts.min(ts);
        self.last_seen_ts = self.last_seen_ts.max(ts);
        match direction {
            FlowDirection::AtoB => {
                self.packets_a_to_b = self.packets_a_to_b.saturating_add(1);
                self.bytes_a_to_b = self.bytes_a_to_b.saturating_add(bytes);
            }
            FlowDirection::BtoA => {
                self.packets_b_to_a = self.packets_b_to_a.saturating_add(1);
                self.bytes_b_to_a = self.bytes_b_to_a.saturating_add(bytes);
            }
        }
        if let Some(flags) = flags {
            update_tcp_state_fields(
                &mut self.tcp_state,
                &mut self.client,
                &mut self.fin_seen,
                flags,
                direction,
            );
        }
    }

    #[inline]
    pub(crate) fn total_bytes(&self) -> u64 {
        self.bytes_a_to_b + self.bytes_b_to_a
    }

    #[inline]
    pub(crate) fn total_packets(&self) -> u64 {
        self.packets_a_to_b as u64 + self.packets_b_to_a as u64
    }

    #[inline]
    pub(crate) fn stats_delta(&self) -> u64 {
        self.total_bytes().saturating_sub(self.stats_report_total)
    }

    #[inline]
    pub(crate) fn mark_stats_reported(&mut self) {
        self.stats_report_total = self.total_bytes();
    }

    #[inline]
    pub(crate) fn first_seen(&self) -> f64 {
        self.first_seen_ts
    }

    #[inline]
    pub(crate) fn last_seen(&self) -> f64 {
        self.last_seen_ts
    }

    #[inline]
    pub(crate) fn tcp_state(&self) -> Option<TcpState> {
        self.tcp_state
    }

    #[inline]
    pub(crate) fn client(&self) -> Option<FlowDirection> {
        self.client
    }
}
