//! NetScope library crate — re-exports modules for benchmarks and tests.

pub mod analysis;
pub mod capture;
pub mod config;
pub mod display;
pub mod flow;
pub mod jsonl;
pub mod metrics;
pub mod output_file;
pub mod packet_format;
pub mod pipeline;
pub mod protocol;
pub mod run_summary;
pub mod sinks;
#[cfg(feature = "dashboard")]
pub mod web;

#[cfg(feature = "dashboard")]
pub use web::packet_data::build_packet_data;

// ---------------------------------------------------------------------------
// Shared helper functions used by both the binary (main.rs) and the pipeline
// workers. Placed here so they're accessible from the library crate.
// ---------------------------------------------------------------------------

/// Extract anomaly-relevant fields from a parsed packet and feed them to the
/// anomaly detector.
pub fn maybe_analyze_anomaly(
    detector: &mut analysis::anomaly::AnomalyDetector,
    ts: f64,
    packet: &protocol::ParsedPacket<'_>,
) -> Result<Vec<analysis::anomaly::Alert>, std::io::Error> {
    detector.advance_time(ts);
    let Some((proto, src, dst)) = flow::packet_endpoints(packet) else {
        return Ok(Vec::new());
    };
    let (tcp_syn, tcp_ack) = match &packet.transport {
        Some(protocol::TransportHeader::Tcp(hdr)) => (hdr.syn(), hdr.ack()),
        _ => (false, false),
    };
    detector.observe(ts, proto, src, dst, tcp_syn, tcp_ack)
}
