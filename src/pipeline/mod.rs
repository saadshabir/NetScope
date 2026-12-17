//! Sharded capture pipeline.
//!
//! The pipeline splits packet processing across N worker threads ("shards").
//! Each worker owns its own `FlowTracker`, so the packet-processing hot path
//! is lock-free. Anomaly detection is restricted to inline mode because
//! per-worker thresholds would not represent global traffic.
//!
//! Architecture:
//!
//! ```text
//! pcap capture (main thread)
//!   |
//!   |-- extract 5-tuple hash → shard = hash % N
//!   |
//!   +--[crossbeam channel]--→ Worker 0  (parse, flow)
//!   +--[crossbeam channel]--→ Worker 1
//!   ...
//!   +--[crossbeam channel]--→ Worker N-1
//!
//! Workers --[mpsc]--→ Aggregator thread
//!   |                     |
//!   |                     +--→ CLI stats
//!   |                     +--→ Web dashboard events
//! ```

pub mod aggregator;
pub mod pool;
pub mod router;
pub mod top_flows;
pub mod worker;

use crate::config::{AnalysisConfig, FlowConfig, StatsConfig, WebConfig};
use crate::protocol::LinkType;
use crate::sinks;
#[cfg(feature = "dashboard")]
use crate::web;
use crossbeam_channel::{Sender, bounded};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

pub use aggregator::AggregatorHandle;
pub use pool::{PacketBufPool, PacketBufReturner};
pub use worker::WorkerEvent;

#[derive(Debug)]
pub struct PipelineStats {
    dispatch_drops_total: AtomicU64,
    dispatch_drops_interval: AtomicU64,
}

#[derive(Debug)]
pub struct KernelPcapStats {
    initialized: AtomicBool,
    dropped_total: AtomicU64,
    if_dropped_total: AtomicU64,
}

impl Default for KernelPcapStats {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelPcapStats {
    pub fn new() -> Self {
        KernelPcapStats {
            initialized: AtomicBool::new(false),
            dropped_total: AtomicU64::new(0),
            if_dropped_total: AtomicU64::new(0),
        }
    }

    pub fn update_totals(&self, dropped_total: u64, if_dropped_total: u64) {
        // Store the monotonic totals from pcap. The aggregator computes per-tick
        // deltas from these totals to avoid interval races.
        self.dropped_total.store(dropped_total, Ordering::SeqCst);
        self.if_dropped_total
            .store(if_dropped_total, Ordering::SeqCst);
        self.initialized.store(true, Ordering::SeqCst);
    }

    pub fn initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::SeqCst)
    }

    pub fn if_dropped_total(&self) -> u64 {
        self.if_dropped_total.load(Ordering::SeqCst)
    }
}

impl Default for PipelineStats {
    fn default() -> Self {
        Self::new()
    }
}

impl PipelineStats {
    pub fn new() -> Self {
        PipelineStats {
            dispatch_drops_total: AtomicU64::new(0),
            dispatch_drops_interval: AtomicU64::new(0),
        }
    }

    pub fn record_dispatch_drop(&self) {
        self.dispatch_drops_total.fetch_add(1, Ordering::Relaxed);
        self.dispatch_drops_interval.fetch_add(1, Ordering::Relaxed);
    }

    pub fn take_dispatch_drops_interval(&self) -> u64 {
        self.dispatch_drops_interval.swap(0, Ordering::Relaxed)
    }

    pub fn dispatch_drops_total(&self) -> u64 {
        self.dispatch_drops_total.load(Ordering::Relaxed)
    }
}

/// An owned packet buffer sent from the capture thread to a worker.
#[derive(Debug)]
pub struct OwnedPacket {
    /// Monotonic capture-wide packet index.
    pub id: u64,
    /// pcap timestamp as seconds since epoch.
    pub ts: f64,
    /// Maximum offline timestamp through this frame, or the packet timestamp live.
    /// Snapshot at enqueue time so a busy reader cannot age earlier DNS queries.
    pub dns_watermark: f64,
    /// Wire length (from pcap header).
    pub wire_len: u64,
    /// Owned copy of packet bytes.
    pub data: Vec<u8>,
}

/// Capture-time checkpoints share the packet FIFO so they cannot overtake earlier frames.
#[derive(Debug)]
pub enum WorkerInput {
    Packet(OwnedPacket),
    AdvanceTime(f64),
    Shutdown,
}

/// Configuration for the pipeline.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Offline sources expire flows using a capture-time watermark.
    pub offline: bool,
    /// Number of worker shards (0 = auto-detect from CPU count).
    pub num_workers: usize,
    /// Capacity of each capture → worker channel.
    pub channel_capacity: usize,
    /// Capacity for the packet buffer pool.
    pub buffer_pool_capacity: usize,
    /// Buffer size for packet byte storage.
    pub packet_buf_size: usize,
    /// Flow tracker settings.
    pub flow: FlowConfig,
    /// Analysis settings.
    pub analysis: AnalysisConfig,
    /// CLI stats settings (for top-N truncation).
    pub stats: StatsConfig,
    /// Web dashboard settings (for sampling decisions).
    pub web: WebConfig,
    /// Number of heavy-hitter candidates to track per worker tick.
    pub heavy_hitter_top_n: usize,
    /// Collect final retained flows for JSON/CSV export. Run accounting and
    /// dashboard ticks do not require a full shutdown snapshot.
    pub collect_final_flows: bool,
    /// Alert JSONL path. No records are produced in pipeline mode because
    /// anomaly detection is rejected before capture starts.
    pub alerts_jsonl: Option<PathBuf>,
    /// Pipeline expired-flow JSONL file sink path.
    pub expired_flows_jsonl: Option<PathBuf>,
    /// Pipeline expired-flow CSV file sink path.
    pub expired_flows_csv: Option<PathBuf>,
    /// Shared kernel/libpcap drop counters.
    pub kernel_stats: Arc<KernelPcapStats>,
    /// Capture datalink type (applies to all packets in this run).
    pub link_type: LinkType,
}

/// Handle returned by [`spawn`] — the capture thread uses this to dispatch
/// packets and retrieve the aggregator.
pub struct PipelineHandle {
    /// Per-shard senders. The capture thread picks `senders[shard]`.
    pub senders: Vec<Sender<WorkerInput>>,
    /// The aggregator collects merged results from all workers.
    pub aggregator: AggregatorHandle,
    /// Shared pool for packet byte buffers.
    pub buffer_pool: PacketBufPool,
    /// Shared counters for pipeline drop statistics.
    pub stats: Arc<PipelineStats>,
    /// Shared kernel/libpcap drop statistics.
    pub kernel_stats: Arc<KernelPcapStats>,
    /// Worker join handles (for clean shutdown).
    worker_handles: Vec<thread::JoinHandle<()>>,
    /// Aggregator join handle.
    aggregator_handle: Option<thread::JoinHandle<()>>,
}

impl PipelineHandle {
    /// Number of worker shards.
    pub fn num_workers(&self) -> usize {
        self.senders.len()
    }

    /// Drain work queued before shutdown and join the threads, even if a
    /// producer still holds a sender. Producers should finish dispatching first.
    /// The `aggregator` handle remains valid after this call for reading
    /// final snapshots.
    pub fn shutdown(&mut self) -> std::io::Result<()> {
        for sender in self.senders.drain(..) {
            // A disconnected worker is already stopped. Its join result and
            // final accounting below determine whether it finished successfully.
            let _ = sender.send(WorkerInput::Shutdown);
        }
        let mut errors = Vec::new();
        for (shard, handle) in self.worker_handles.drain(..).enumerate() {
            if handle.join().is_err() {
                errors.push(format!("worker {shard} panicked"));
            }
        }
        if let Some(handle) = self.aggregator_handle.take()
            && handle.join().is_err()
        {
            errors.push("aggregator panicked".to_owned());
        }
        let missing = self.aggregator.missing_shards();
        if !missing.is_empty() {
            errors.push(format!(
                "missing shutdown accounting from workers {missing:?}"
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::other(errors.join("; ")))
        }
    }
}

/// Wake the capture loop on a thread panic, including on an idle live capture.
struct StopCaptureOnPanic(Arc<AtomicBool>);

impl Drop for StopCaptureOnPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(false, Ordering::SeqCst);
        }
    }
}

/// Spawn the sharded pipeline.
///
/// Returns a `PipelineHandle` the caller uses to dispatch packets (via
/// `senders`) and to read aggregated results (via `aggregator`).
pub fn spawn(
    config: PipelineConfig,
    running: Arc<AtomicBool>,
    #[cfg(feature = "dashboard")] web_handle: Option<&web::server::WebHandle>,
) -> Result<PipelineHandle, std::io::Error> {
    #[cfg(not(feature = "dashboard"))]
    if config.web.enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "dashboard support is unavailable; rebuild with the dashboard feature",
        ));
    }
    if config.analysis.anomalies.has_enabled_detector() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "pipeline mode does not support anomaly detection because thresholds would be evaluated per worker",
        ));
    }

    let num_workers =
        resolve_num_workers_for_flow_budget(config.num_workers, config.flow.max_flows);

    tracing::info!(num_workers, "starting sharded pipeline");

    let output_sinks = sinks::OutputSinks::open(
        config.alerts_jsonl.as_deref(),
        config.expired_flows_jsonl.as_deref(),
        config.expired_flows_csv.as_deref(),
    );

    // Aggregator channel: all workers send events here.
    let (agg_tx, agg_rx) = bounded::<WorkerEvent>(config.channel_capacity);

    // Spawn workers.
    let mut senders = Vec::with_capacity(num_workers);
    let mut worker_handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(num_workers);
    let buffer_pool = PacketBufPool::new(config.buffer_pool_capacity, config.packet_buf_size);
    let buffer_returner = buffer_pool.returner();
    let stats = Arc::new(PipelineStats::new());
    let kernel_stats = config.kernel_stats.clone();
    let emit_expired_flows = output_sinks.emit_expired_flows();

    for shard_id in 0..num_workers {
        let (pkt_tx, pkt_rx) = bounded::<WorkerInput>(config.channel_capacity);
        senders.push(pkt_tx);

        let agg_tx = agg_tx.clone();
        let worker_guard = StopCaptureOnPanic(running.clone());
        let mut flow_cfg = config.flow.clone();
        flow_cfg.max_flows = flow_limit_for_shard(config.flow.max_flows, num_workers, shard_id);
        let analysis_cfg = config.analysis.clone();
        let web_cfg = config.web.clone();
        let heavy_hitter_top_n = config.heavy_hitter_top_n;
        let collect_final_flows = config.collect_final_flows;
        let buffer_returner = buffer_returner.clone();
        let link_type = config.link_type;
        let offline = config.offline;

        let handle = match thread::Builder::new()
            .name(format!("ns-worker-{}", shard_id))
            .spawn(move || {
                let _guard = worker_guard;
                let mut w = worker::Worker::new(
                    shard_id,
                    link_type,
                    worker::WorkerConfigBundle {
                        offline,
                        flow_cfg,
                        analysis_cfg,
                        web_cfg,
                        heavy_hitter_top_n,
                        collect_final_flows,
                        emit_expired_flows,
                    },
                    buffer_returner,
                );
                w.run(pkt_rx, agg_tx);
            }) {
            Ok(handle) => handle,
            Err(err) => {
                drop(agg_rx);
                running.store(false, Ordering::SeqCst);
                senders.clear();
                for h in worker_handles.drain(..) {
                    let _ = h.join();
                }
                return Err(std::io::Error::new(
                    err.kind(),
                    format!("failed to spawn worker thread {}: {}", shard_id, err),
                ));
            }
        };

        worker_handles.push(handle);
    }

    // Drop the aggregator sender held by this thread so the aggregator can
    // detect when all workers are done.
    drop(agg_tx);

    // Spawn aggregator.
    #[cfg(feature = "dashboard")]
    let web_event_tx = web_handle.map(|h| h.event_tx.clone());
    let agg_handle = aggregator::AggregatorHandle::new(num_workers);
    let agg_handle_clone = agg_handle.clone();
    let stats_top_n = if config.stats.enabled {
        config.stats.top_flows as usize
    } else {
        0
    };
    let web_top_n = if config.web.enabled {
        config.web.top_n
    } else {
        0
    };
    let max_top_n = stats_top_n.max(web_top_n);
    // Use a small deadline slightly above the configured tick to avoid
    // gating merged frames on idle shards. Previously this was a 2x multiplier
    // which caused merged frame cadence to be artificially low (e.g. ~26fps
    // for a 33ms tick). Use tick_ms + 5ms as a pragmatic deadline.
    let tick_deadline_ms = config.web.tick_ms.saturating_add(5).max(1);
    let stats_clone = stats.clone();
    let kernel_stats_clone = kernel_stats.clone();
    let running_for_aggregator = running.clone();

    let aggregator_thread =
        match thread::Builder::new()
            .name("ns-aggregator".into())
            .spawn(move || {
                let _guard = StopCaptureOnPanic(running_for_aggregator.clone());
                let run_cfg = aggregator::AggregatorRunConfig {
                    #[cfg(feature = "dashboard")]
                    web_event_tx,
                    max_top_n,
                    #[cfg(feature = "dashboard")]
                    web_top_n,
                    stats: stats_clone,
                    kernel_stats: kernel_stats_clone,
                    tick_deadline_ms,
                    output_sinks,
                    running: running_for_aggregator,
                };
                aggregator::run(agg_rx, agg_handle_clone, run_cfg);
            }) {
            Ok(handle) => handle,
            Err(err) => {
                running.store(false, Ordering::SeqCst);
                senders.clear();
                for h in worker_handles.drain(..) {
                    let _ = h.join();
                }
                return Err(std::io::Error::new(
                    err.kind(),
                    format!("failed to spawn aggregator thread: {}", err),
                ));
            }
        };

    Ok(PipelineHandle {
        senders,
        aggregator: agg_handle,
        buffer_pool,
        stats,
        kernel_stats,
        worker_handles,
        aggregator_handle: Some(aggregator_thread),
    })
}

/// Divide the configured total flow budget across shards. A skewed workload can
/// evict flows on a busy shard while another shard has unused quota; the sum
/// of shard quotas never exceeds the configured limit.
fn flow_limit_for_shard(total: usize, workers: usize, shard: usize) -> usize {
    if total == 0 || workers == 0 {
        return 0;
    }
    let base = total / workers;
    let remainder = total % workers;
    base + if shard < remainder { 1 } else { 0 }
}

fn resolve_num_workers_for_flow_budget(configured: usize, max_flows: usize) -> usize {
    let workers = resolve_num_workers(configured);
    if max_flows == 0 {
        workers
    } else {
        workers.min(max_flows).max(1)
    }
}

pub fn resolve_num_workers(configured: usize) -> usize {
    if configured == 0 {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        (cpus / 2).clamp(1, 8)
    } else {
        configured.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::{KernelPcapStats, flow_limit_for_shard, resolve_num_workers_for_flow_budget};

    #[test]
    fn shutdown_drains_queued_frames_with_a_sender_clone_still_alive() {
        use super::*;
        let config = PipelineConfig {
            offline: true,
            num_workers: 1,
            channel_capacity: 1,
            buffer_pool_capacity: 1,
            packet_buf_size: 64,
            flow: FlowConfig {
                timeout_secs: 1.0,
                max_flows: 1,
            },
            analysis: AnalysisConfig::default(),
            stats: StatsConfig::default(),
            web: WebConfig::default(),
            heavy_hitter_top_n: 0,
            collect_final_flows: false,
            alerts_jsonl: None,
            expired_flows_jsonl: None,
            expired_flows_csv: None,
            kernel_stats: Arc::new(KernelPcapStats::new()),
            link_type: LinkType::Ethernet,
        };
        let running = Arc::new(AtomicBool::new(true));
        let mut handle = spawn(
            config,
            running.clone(),
            #[cfg(feature = "dashboard")]
            None,
        )
        .unwrap();
        let producer = handle.senders[0].clone();
        producer
            .send(WorkerInput::Packet(OwnedPacket {
                id: 1,
                ts: 1.0,
                dns_watermark: 1.0,
                wire_len: 0,
                data: Vec::new(),
            }))
            .unwrap();
        running.store(false, Ordering::SeqCst);
        let (tx, rx) = bounded(1);
        let thread = thread::spawn(move || {
            handle.shutdown().unwrap();
            tx.send(handle.aggregator.worker_stats().processed_frames)
                .unwrap();
        });
        let completed = rx.recv_timeout(std::time::Duration::from_secs(3));
        drop(producer);
        thread.join().unwrap();
        assert_eq!(completed.unwrap(), 1);
    }

    #[test]
    fn shutdown_reports_panics_and_missing_accounting() {
        use super::*;
        let running = Arc::new(AtomicBool::new(true));
        let guard = StopCaptureOnPanic(running.clone());
        let mut handle = PipelineHandle {
            senders: vec![],
            aggregator: AggregatorHandle::new(2),
            buffer_pool: PacketBufPool::new(1, 64),
            stats: Arc::new(PipelineStats::new()),
            kernel_stats: Arc::new(KernelPcapStats::new()),
            worker_handles: vec![
                thread::spawn(|| {}),
                thread::spawn(move || {
                    let _guard = guard;
                    panic!("test worker panic");
                }),
            ],
            aggregator_handle: Some(thread::spawn(|| panic!("test aggregator panic"))),
        };
        let error = handle.shutdown().unwrap_err().to_string();
        assert!(error.contains("worker 1 panicked"));
        assert!(error.contains("aggregator panicked"));
        assert!(error.contains("missing shutdown accounting from workers [0, 1]"));
        assert!(!running.load(Ordering::SeqCst));
    }

    #[test]
    fn flow_budget_is_partitioned_without_exceeding_the_global_limit() {
        let limits: Vec<_> = (0..3)
            .map(|shard| flow_limit_for_shard(8, 3, shard))
            .collect();
        assert_eq!(limits, [3, 3, 2]);
        assert_eq!(limits.iter().sum::<usize>(), 8);
        assert_eq!(flow_limit_for_shard(0, 4, 0), 0);
    }

    #[test]
    fn worker_count_is_reduced_when_the_flow_budget_cannot_give_each_worker_a_slot() {
        assert_eq!(resolve_num_workers_for_flow_budget(4, 2), 2);
        assert_eq!(resolve_num_workers_for_flow_budget(4, 1), 1);
        assert_eq!(resolve_num_workers_for_flow_budget(4, 0), 4);
    }

    #[test]
    fn kernel_stats_tracks_initialized_and_totals() {
        let stats = KernelPcapStats::new();
        assert!(!stats.initialized());
        assert_eq!(stats.dropped_total(), 0);
        assert_eq!(stats.if_dropped_total(), 0);

        stats.update_totals(10, 3);
        assert!(stats.initialized());
        assert_eq!(stats.dropped_total(), 10);
        assert_eq!(stats.if_dropped_total(), 3);

        stats.update_totals(15, 5);
        assert!(stats.initialized());
        assert_eq!(stats.dropped_total(), 15);
        assert_eq!(stats.if_dropped_total(), 5);
    }
}
