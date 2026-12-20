use super::{emit_capture_ready, read_and_save_packet};
use crate::capture_source::{CaptureRead, CaptureSource, packet_timestamp};
use crate::pcap_rotation::{RotatingSavefile, flush_savefile};
use crate::runtime_config::RuntimeConfig;

use netscope::run_summary::RunAccounting;
use netscope::{analysis, display, flow, maybe_analyze_anomaly, protocol, sinks};
#[cfg(feature = "dashboard")]
use netscope::{build_packet_data, metrics, web};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[derive(Debug, Default)]
struct InlineKernelStats {
    dropped_total: u64,
    if_dropped_total: u64,
    dropped_interval_stats: u64,
    if_dropped_interval_stats: u64,
    #[cfg(feature = "dashboard")]
    dropped_interval_web: u64,
    #[cfg(feature = "dashboard")]
    if_dropped_interval_web: u64,
    initialized: bool,
}

impl InlineKernelStats {
    fn update_totals(&mut self, dropped_total: u64, if_dropped_total: u64) {
        let dropped_delta = if self.initialized {
            dropped_total.saturating_sub(self.dropped_total)
        } else {
            0
        };
        let if_dropped_delta = if self.initialized {
            if_dropped_total.saturating_sub(self.if_dropped_total)
        } else {
            0
        };
        self.dropped_total = dropped_total;
        self.if_dropped_total = if_dropped_total;
        self.dropped_interval_stats = self.dropped_interval_stats.saturating_add(dropped_delta);
        self.if_dropped_interval_stats = self
            .if_dropped_interval_stats
            .saturating_add(if_dropped_delta);
        #[cfg(feature = "dashboard")]
        {
            self.dropped_interval_web = self.dropped_interval_web.saturating_add(dropped_delta);
            self.if_dropped_interval_web = self
                .if_dropped_interval_web
                .saturating_add(if_dropped_delta);
        }
        self.initialized = true;
    }

    fn take_stats_interval(&mut self) -> (u64, u64) {
        let dropped = self.dropped_interval_stats;
        let if_dropped = self.if_dropped_interval_stats;
        self.dropped_interval_stats = 0;
        self.if_dropped_interval_stats = 0;
        (dropped, if_dropped)
    }

    #[cfg(feature = "dashboard")]
    fn take_web_interval(&mut self) -> (u64, u64) {
        let dropped = self.dropped_interval_web;
        let if_dropped = self.if_dropped_interval_web;
        self.dropped_interval_web = 0;
        self.if_dropped_interval_web = 0;
        (dropped, if_dropped)
    }
}

#[cfg(feature = "dashboard")]
struct InlineWebTicks {
    last: Instant,
    bytes: u64,
    packets: u64,
    frame_seq: u64,
    alerts_sent: u64,
}

#[cfg(feature = "dashboard")]
impl InlineWebTicks {
    fn tick(
        &mut self,
        now: Instant,
        config: &RuntimeConfig,
        accounting: &RunAccounting,
        flow_tracker: &mut flow::FlowTracker,
        kernel_stats: &mut InlineKernelStats,
    ) -> web::messages::StatsTick {
        let interval = now.duration_since(self.last);
        let elapsed = interval.as_secs_f64().max(0.001);
        let web_tick_bytes = accounting.input_wire_bytes - self.bytes;
        let web_tick_packets = accounting.frames_read - self.packets;
        let mbps = web_tick_bytes as f64 * 8.0 / elapsed / 1_000_000.0;
        let pps = web_tick_packets as f64 / elapsed;
        let active_flows = flow_tracker.len();

        let top_deltas = flow_tracker.top_flows_with_snapshot(config.web.top_n);
        let top_flows: Vec<web::messages::FlowInfo> = top_deltas
            .iter()
            .map(|(delta, snap)| {
                web::messages::FlowInfo::from_snapshot_delta(snap, delta.delta_bytes, elapsed)
            })
            .collect();
        let (kernel_drops, kernel_if_drops) = kernel_stats.take_web_interval();
        let available = kernel_stats.initialized;
        let kernel_drops_total = available.then_some(kernel_stats.dropped_total);
        let kernel_if_drops_total = available.then_some(kernel_stats.if_dropped_total);

        metrics::observe_tick(
            web_tick_bytes,
            web_tick_packets,
            active_flows,
            None,
            kernel_drops_total,
            kernel_if_drops_total,
        );

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let tick = web::messages::StatsTick {
            ts: timestamp.as_secs_f64(),
            frame_seq: self.frame_seq,
            server_ts: timestamp.as_millis() as u64,
            interval_ms: (interval.as_millis() as u64).max(1),
            bytes: web_tick_bytes,
            packets: web_tick_packets,
            mbps,
            pps,
            active_flows,
            alerts_total: config
                .analysis
                .anomalies
                .has_enabled_detector()
                .then_some(accounting.alerts_emitted),
            dispatch_drops: None,
            dispatch_drops_total: None,
            kernel_drops: available.then_some(kernel_drops),
            kernel_drops_total,
            kernel_if_drops: available.then_some(kernel_if_drops),
            kernel_if_drops_total,
            top_flows,
        };

        self.frame_seq = self.frame_seq.wrapping_add(1);
        self.last = now;
        self.bytes = accounting.input_wire_bytes;
        self.packets = accounting.frames_read;
        tick
    }
}

#[inline]
fn unix_secs_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn flush_expired_flows(
    sinks: &mut sinks::ExpiredFlowSinks,
    events: &mut Vec<flow::ExpiredFlowEvent>,
) -> Result<(), std::io::Error> {
    if events.is_empty() {
        return Ok(());
    }
    let drained = std::mem::take(events);
    sinks.write_events(&drained)
}

fn flush_expired_flows_accounted(
    output_sinks: &mut sinks::OutputSinks,
    events: &mut Vec<flow::ExpiredFlowEvent>,
    accounting: &mut RunAccounting,
) -> Result<(), Box<dyn std::error::Error>> {
    match flush_expired_flows(&mut output_sinks.expired_flows, events) {
        Ok(()) => Ok(()),
        Err(err) => {
            accounting.output_errors.extend(output_sinks.take_errors());
            accounting.output_errors.push(err.to_string());
            Err(Box::new(err))
        }
    }
}

fn sync_flow_accounting(accounting: &mut RunAccounting, tracker: &flow::FlowTracker) {
    let stats = tracker.stats();
    accounting.flows_created = stats.created;
    accounting.flows_expired = stats.expired;
    accounting.flows_evicted = stats.evicted;
}

/// Run capture and analysis on the calling thread.
pub(super) fn run_capture_inline(
    config: &RuntimeConfig,
    running: &Arc<AtomicBool>,
    link_type: protocol::LinkType,
    cap: &mut CaptureSource,
    mut savefile: Option<&mut RotatingSavefile>,
    #[cfg(feature = "dashboard")] web_handle: Option<&web::server::WebHandle>,
    accounting: &mut RunAccounting,
) -> Result<(), Box<dyn std::error::Error>> {
    println!();

    let mut flow_tracker = flow::FlowTracker::new(
        config.flow.timeout_secs,
        config.flow.max_flows,
        config.analysis.rtt,
        config.analysis.retrans,
        config.analysis.out_of_order,
    );
    let mut output_sinks = sinks::OutputSinks::open(
        config.analysis.alerts_jsonl.as_deref(),
        config.output.expired_flows_jsonl.as_deref(),
        config.output.expired_flows_csv.as_deref(),
    );
    let emit_expired_flows = output_sinks.emit_expired_flows();
    let mut anomaly_detector =
        analysis::anomaly::AnomalyDetector::new(config.analysis.anomalies.clone());
    let mut expired_flow_events: Vec<flow::ExpiredFlowEvent> = Vec::new();
    let mut last_expire_check_ts: f64 = 0.0;
    let offline = cap.mode() == crate::capture_source::CaptureMode::Offline;
    let mut capture_watermark: Option<f64> = None;

    let mut stats_last = Instant::now();
    let mut stats_last_bytes = accounting.input_wire_bytes;
    let mut stats_last_packets = accounting.frames_read;
    let mut kernel_stats = InlineKernelStats::default();
    let mut live_stats_poll_last = cap.start_live_stats_poll();

    #[cfg(feature = "dashboard")]
    let mut web_ticks = InlineWebTicks {
        last: Instant::now(),
        bytes: accounting.input_wire_bytes,
        packets: accounting.frames_read,
        frame_seq: 0,
        alerts_sent: 0,
    };
    // Reserve one slot before sampling starts so a full queue cannot crowd
    // out the final alert total. Packet processing still never waits for web I/O.
    #[cfg(feature = "dashboard")]
    let final_tick = web_handle
        .filter(|_| config.analysis.anomalies.has_enabled_detector())
        .and_then(|handle| handle.event_tx.try_reserve().ok());

    emit_capture_ready(config, None);

    let mut boundary_packet = None;
    let capture_result = (|| -> Result<(), Box<dyn std::error::Error>> {
        while running.load(Ordering::SeqCst) {
            // Check packet count limit
            if config.run.count > 0 && accounting.frames_read >= config.run.count {
                break;
            }

            // Read next packet
            let packet = match read_and_save_packet(
                cap,
                &mut savefile,
                &mut boundary_packet,
                accounting,
                |_| {},
            )? {
                CaptureRead::Packet(packet) => Some(packet),
                CaptureRead::Idle => None,
                CaptureRead::Eof => break,
            };

            if let Some(packet) = packet {
                let wire_len = packet.header.len as u64;
                let packet_count = accounting.frames_read;

                let timestamp = packet_timestamp(&packet);
                capture_watermark =
                    Some(capture_watermark.map_or(timestamp, |ts| ts.max(timestamp)));
                let raw_data = packet.data;

                let result = protocol::parse_packet_with_linktype(raw_data, link_type);
                accounting.record_packet_parse(&result);
                match result {
                    Ok(parsed) => {
                        if !config.output.quiet
                            && let Some(err) = parsed.transport_parse_error.as_ref()
                        {
                            tracing::debug!(error = %err, "malformed transport header on packet #{}", packet_count);
                        }
                        if config.analysis.anomalies.enabled {
                            let alerts =
                                maybe_analyze_anomaly(&mut anomaly_detector, timestamp, &parsed)?;
                            accounting.alerts_emitted = accounting
                                .alerts_emitted
                                .saturating_add(alerts.len() as u64);
                            for alert in &alerts {
                                if let Err(err) = output_sinks.write_alert(alert) {
                                    accounting.output_errors.extend(output_sinks.take_errors());
                                    accounting.output_errors.push(err.to_string());
                                    return Err(Box::new(err));
                                }
                                println!("[alert] {}", alert.description);
                                // Forward alerts to web dashboard
                                #[cfg(feature = "dashboard")]
                                if let Some(handle) = web_handle
                                    && handle
                                        .event_tx
                                        .try_send(web::messages::CaptureEvent::Alert(
                                            web::messages::AlertMsg::from(alert),
                                        ))
                                        .is_err()
                                {
                                    tracing::trace!("web event channel full, dropping alert");
                                }
                            }
                        }
                        if emit_expired_flows {
                            flow_tracker.observe_collect(
                                timestamp,
                                wire_len,
                                &parsed,
                                &mut expired_flow_events,
                            );
                            flush_expired_flows_accounted(
                                &mut output_sinks,
                                &mut expired_flow_events,
                                accounting,
                            )?;
                        } else {
                            flow_tracker.observe(timestamp, wire_len, &parsed);
                        }

                        // Send packet samples to web dashboard.
                        #[cfg(feature = "dashboard")]
                        if let Some(handle) = web_handle
                            && config.web.sample_rate > 0
                            && packet_count.is_multiple_of(config.web.sample_rate)
                        {
                            let (sample, stored) = build_packet_data(
                                packet_count,
                                timestamp,
                                raw_data,
                                &parsed,
                                config.web.payload_bytes,
                            );
                            if handle
                                .event_tx
                                .try_send(web::messages::CaptureEvent::Packet(sample, stored))
                                .is_err()
                            {
                                tracing::trace!("web event channel full, dropping packet sample");
                            }
                        }

                        if config.packet_detail {
                            display::print_packet_fields(
                                packet_count,
                                timestamp,
                                &parsed,
                                config.output.hex_dump.then_some(raw_data),
                            );
                        } else if !config.output.quiet {
                            display::print_packet_summary(packet_count, timestamp, &parsed);
                        }
                    }
                    Err(e) => {
                        if offline {
                            flow_tracker.advance_dns_time(timestamp);
                        }
                        anomaly_detector.advance_time(timestamp);
                        if !config.output.quiet {
                            display::print_parse_error(packet_count, timestamp, raw_data.len(), &e);
                            tracing::debug!(error = %e, "parse error on packet #{}", packet_count);
                        }
                    }
                }

                let watermark = capture_watermark.unwrap_or(timestamp);
                if (watermark - last_expire_check_ts) >= 1.0 {
                    last_expire_check_ts = watermark;
                    if emit_expired_flows {
                        flow_tracker.maybe_expire_collect(watermark, &mut expired_flow_events);
                        flush_expired_flows_accounted(
                            &mut output_sinks,
                            &mut expired_flow_events,
                            accounting,
                        )?;
                    } else {
                        flow_tracker.maybe_expire(watermark);
                    }
                }
            } else {
                let now_ts = unix_secs_now();
                if now_ts < last_expire_check_ts {
                    last_expire_check_ts = now_ts;
                } else if (now_ts - last_expire_check_ts) >= 1.0 {
                    last_expire_check_ts = now_ts;
                    if emit_expired_flows {
                        flow_tracker.maybe_expire_collect(now_ts, &mut expired_flow_events);
                        flush_expired_flows_accounted(
                            &mut output_sinks,
                            &mut expired_flow_events,
                            accounting,
                        )?;
                    } else {
                        flow_tracker.maybe_expire(now_ts);
                    }
                }
            }

            if let Some((dropped_total, if_dropped_total)) =
                cap.poll_live_pcap_stats(&mut live_stats_poll_last)
            {
                kernel_stats.update_totals(dropped_total, if_dropped_total);
            }

            // Stats printing
            if config.stats.enabled
                && let now = Instant::now()
                && now.duration_since(stats_last).as_millis() as u64 >= config.stats.interval_ms
            {
                let elapsed = now.duration_since(stats_last).as_secs_f64().max(0.001);
                let stats_bytes = accounting.input_wire_bytes - stats_last_bytes;
                let stats_packets = accounting.frames_read - stats_last_packets;
                let mbps = stats_bytes as f64 * 8.0 / elapsed / 1_000_000.0;
                let pps = stats_packets as f64 / elapsed;
                let active_flows = flow_tracker.len();
                let (kernel_drops, kernel_if_drops) = kernel_stats.take_stats_interval();
                println!(
                    "[stats] {:.2} Mbps | {:.0} pps | {} flows | kdrop={} (total={}) ifdrop={} (total={})",
                    mbps,
                    pps,
                    active_flows,
                    super::drop_count(kernel_stats.initialized.then_some(kernel_drops)),
                    super::drop_count(
                        kernel_stats
                            .initialized
                            .then_some(kernel_stats.dropped_total)
                    ),
                    super::drop_count(kernel_stats.initialized.then_some(kernel_if_drops)),
                    super::drop_count(
                        kernel_stats
                            .initialized
                            .then_some(kernel_stats.if_dropped_total)
                    )
                );

                if config.stats.top_flows > 0 {
                    let top = flow_tracker.top_flows_by_delta(config.stats.top_flows as usize);
                    for (rank, entry) in top.iter().enumerate() {
                        let mbps = entry.delta_bytes as f64 * 8.0 / elapsed / 1_000_000.0;
                        println!("  {}. {} {:.2} Mbps", rank + 1, entry.key, mbps);
                    }
                }

                stats_last = now;
                stats_last_bytes = accounting.input_wire_bytes;
                stats_last_packets = accounting.frames_read;
            }

            #[cfg(feature = "dashboard")]
            if let Some(handle) = web_handle
                && let now = Instant::now()
                && now.duration_since(web_ticks.last).as_millis() >= config.web.tick_ms as u128
            {
                let tick = web_ticks.tick(
                    now,
                    config,
                    accounting,
                    &mut flow_tracker,
                    &mut kernel_stats,
                );
                metrics::set_anomaly_saturation(anomaly_detector.saturation());
                if handle
                    .event_tx
                    .try_send(web::messages::CaptureEvent::Tick(tick))
                    .is_ok()
                {
                    web_ticks.alerts_sent = accounting.alerts_emitted;
                } else {
                    tracing::trace!("web event channel full, dropping stats tick");
                }
            }
        }
        Ok(())
    })();

    let export_flows =
        super::should_export_flows(&config.output, savefile.as_deref(), capture_result.is_ok());
    let mut final_error = capture_result.err().map(|err| err.to_string());
    if offline && let Some(now) = capture_watermark {
        flow_tracker.expire_at(now, emit_expired_flows.then_some(&mut expired_flow_events));
    }
    if let Err(err) =
        flush_expired_flows_accounted(&mut output_sinks, &mut expired_flow_events, accounting)
    {
        final_error.get_or_insert_with(|| err.to_string());
    }
    sync_flow_accounting(accounting, &flow_tracker);
    accounting.anomaly_saturation = anomaly_detector.saturation();
    #[cfg(feature = "dashboard")]
    if web_handle.is_some() {
        metrics::set_anomaly_saturation(accounting.anomaly_saturation);
    }
    #[cfg(feature = "dashboard")]
    if let Some(slot) = final_tick
        && web_ticks.alerts_sent != accounting.alerts_emitted
    {
        let tick = web_ticks.tick(
            Instant::now(),
            config,
            accounting,
            &mut flow_tracker,
            &mut kernel_stats,
        );
        slot.send(web::messages::CaptureEvent::Tick(tick));
    }
    accounting.output_errors.extend(output_sinks.take_errors());

    if let Err(err) = flush_savefile(&mut savefile) {
        tracing::error!(error = %err, "pcap flush error");
        accounting
            .output_errors
            .push(format!("pcap flush error: {err}"));
        final_error.get_or_insert_with(|| err.to_string());
    }

    if export_flows {
        super::export_flows(&config.output, &flow_tracker.snapshot(), accounting);
    }

    if let Some(err) = final_error {
        return Err(std::io::Error::other(err).into());
    }
    Ok(())
}
