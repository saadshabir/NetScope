# Performance

This page documents NetScope's offline benchmark system, optimization measurements, and Linux live-loss measurements. Raw offline benchmark artifacts are excluded from version control; the older published bundles were removed. The live report retains compact run evidence, with large PCAPs kept locally. Criterion measurements remain useful for isolated parser, flow, and routing regressions, but they do not represent PCAP replay throughput.

- [Historical results](#results)
- [Recreating workloads](#recreating-workloads)
- [Running the offline suite](#running-the-offline-suite)
- [Live capture and packet loss](#live-capture-and-packet-loss)
- [Tuning](#tuning)

## Results

### 2026-12-27 offline DNS expiry

When 4,096 queries were pending and individual slots began to expire, admitting another query could require scanning the entire table. The [bounded expiry heap](design.md#decode-and-tracking-scope) reduced median replay time from 189.46 to 20.27 ms on that trace. The burst and flow-eviction cases were slightly slower, with overlapping ranges.

| Synthetic DNS trace | Baseline median [range], ms | With expiry heap median [range], ms |
| --- | ---: | ---: |
| 20,480 unanswered queries, 1 ms apart | 189.46 [173.95–201.23] | 20.27 [18.60–29.99] |
| Same spacing with late packets and replies to some queries | 126.34 [117.28–163.12] | 22.62 [20.07–30.58] |
| 20,480 unanswered queries, 2 ms apart | 20.81 [19.19–24.85] | 20.33 [18.43–25.36] |
| 50,000 queries, 1 ms apart, each answered after 500 µs | 44.39 [40.49–58.86] | 44.16 [36.15–50.69] |
| Five bursts of 4,096 unanswered queries, 300 µs apart within each burst, 7 s between starts | 21.12 [19.60–25.36] | 21.69 [19.53–23.18] |
| First trace with `--max-flows 4500` | 17.21 [16.73–20.02] | 18.17 [17.67–19.19] |

These custom Ethernet PCAPs used UDP A queries for `www.example.net` from `192.0.2.1` to `192.0.2.2:53`. Query index `i` started at zero and supplied the transaction ID and source port `12000 + (i % 8192)`. In the second trace, timestamps for indices divisible by 17 were 4,300 µs earlier, preserving file order. Queries at indices divisible by 13 received replies 500 µs after their recorded timestamps.

The comparison used default-feature release builds of `90df1a7` and the revised code on macOS 27.3.1 with Rust 1.93.1. One warm-up pair preceded nine measured pairs per trace, alternating which binary ran first. Timings cover the whole process running inline with `--quiet --no-stats --read-pcap <trace>` and stdout discarded. Separate verification runs matched on summaries excluding elapsed time and on sorted retained and removed flow records. These short local replays measure neither live capture nor pipeline throughput.

### 2026-12-05 offline flow expiry and reporting

The expiry comparison replays 70,000 distinct flows, one new flow per capture-second. With a four-hour timeout, the table retains 14,401 flows at steady state and one flow expires at each subsequent checkpoint. Both builds processed every frame and expired 55,599 flows. In a baseline CPU profile of the first 34,000 frames, 750 of 752 main-thread samples were in flow expiry. The bounded tracker now checks the front of its eviction queue when it has established that flows are ordered by last-seen time. Late arrivals and updates can invalidate that order. Sparse unordered queues are scanned directly, and large batches of expired flows can still use a sequential table sweep.

The pipeline keeps a minimum heap for its SpaceSaving counters once they fill. Packet summary formatting writes protocol fields into one string, and inline statistics use differences between cumulative packet and byte counts at each tick.

The baseline was commit `3df99fba267a28c6a6de0f44ffbaf78d994edd62`. The optimized build used that commit plus the [measured source patch](benchmarks/offline-flow-expiry-2026-12-05.patch).

The table gives median whole-command wall time on an Apple M4 running macOS 27.2.1 and Rust 1.93.1. The two release builds alternated order over one warm-up pair and seven measured pairs per workload. All runs used the default full flow analysis and 100,000-flow limit, wrote a final summary JSON and sent stdout to `/dev/null`.

| Workload | Baseline median [range], ms | Optimized median [range], ms | Speedup |
| --- | ---: | ---: | ---: |
| 70k spaced flows, four-hour timeout | 11,090.4 [11,053.3–11,120.1] | 32.9 [32.3–35.0] | 336.59× |
| 70k spaced flows, default 60-second timeout | 715.9 [713.0–719.9] | 29.5 [28.8–29.7] | 24.27× |
| 100k distinct flows, pipeline top 1,000 | 572.8 [566.6–575.9] | 50.4 [49.5–52.9] | 11.37× |
| 100k distinct flows, pipeline top 10 | 57.3 [55.9–59.5] | 49.2 [48.2–50.0] | 1.16× |
| 250k mixed packets, CLI packet summaries | 547.4 [545.6–551.6] | 377.6 [373.6–382.5] | 1.45× |
| 1M mixed packets, quiet | 253.8 [229.3–257.6] | 250.0 [231.1–282.8] | 1.02× |
| 1M steady-flow packets, quiet | 103.4 [102.9–104.0] | 104.4 [103.3–104.9] | 0.99× |
| 1M distinct flows, capacity eviction | 420.4 [413.1–439.5] | 424.7 [415.9–433.0] | 0.99× |
| 1M distinct flows, bulk expiry | 345.4 [336.2–349.1] | 338.7 [336.5–346.9] | 1.02× |

The pipeline rows use the first 100,000 packets of the standard one-million-packet high-cardinality trace with one worker and stats enabled. The printed mixed row uses the first 250,000 packets of the standard one-million-packet mixed trace. The burst-expiry control uses the same one million high-cardinality frames in ten bursts of 100,000, with burst starts 61 capture-seconds apart. The summaries matched across builds after excluding elapsed time. All pipeline runs reported zero dispatch drops and worker failures. Live capture throughput and loss require separate measurements.

To reproduce the comparison, build the baseline with `cargo build --locked --release` and save its binary. In a clean checkout of the same commit, apply the patch linked above with `git apply /path/to/offline-flow-expiry-2026-12-05.patch`. Run the following commands from the patched checkout, then replay the same PCAP with the saved baseline binary. The generated PCAP SHA-256 is `79240828ec1fef5aeb47d297c8e9507d59df21b3cb173e9337e55224ae47f753`. Set the timeout to `60` to reproduce the default-timeout row.

```sh
python3 scripts/perf/workloads.py --output-dir tmp/perf/spaced-70k \
  --workload high-cardinality --counts 70000 --spacing-us 1000000
cargo build --locked --release
target/release/netscope --read-pcap tmp/perf/spaced-70k/high-cardinality-70000.pcap \
  --count 70000 --quiet --flow-timeout-s 14400 \
  --summary-json tmp/perf/spaced-70k/summary.json > /dev/null
```

### 2026-11-27 anomaly detector cleanup

The SYN flood and port scan detectors expire stale entries on each 30-second capture-time sweep. Each event and cooldown map now shrinks after three consecutive sweeps where its pre-expiration entry count is at most a quarter of its post-expiration capacity. A refill resets that map's count when it crosses the threshold.

The release-mode harness feeds the public anomaly detector 600 batches of 4,096 distinct synthetic TCP SYN observations per run. Batches are 60 capture seconds apart in the burst workload and 600 capture seconds apart in the long-idle workload. Between batches, the harness advances the watermark every 30 seconds. Each run checks that both detectors emit 2,457,600 alerts and report zero saturation.

On an Apple M4 with macOS 27.2.1 and Rust 1.93.1, each workload had a warm-up pair and seven measured pairs with alternating run order. A second set of long-idle trials repeated the comparison after a candidate peak RSS outlier. The table includes all 14 measured long-idle pairs.

| Workload | CPU seconds before, median [range] | CPU seconds after, median [range] | Peak RSS MiB before, median [range] | Peak RSS MiB after, median [range] |
| --- | ---: | ---: | ---: | ---: |
| Burst | 1.247 [1.228–1.263] | 1.115 [1.099–1.161] | 13.91 [13.88–14.39] | 13.70 [13.70–13.72] |
| Long idle | 1.240 [1.228–1.264] | 1.243 [1.222–1.326] | 13.89 [13.88–14.16] | 13.88 [13.88–19.50] |

Burst median CPU fell 10.6%. Long-idle medians were similar, with one candidate run at 19.50 MiB peak RSS. The other 13 measured candidate long-idle runs peaked at 13.91 MiB or lower. CPU includes user and system time for the whole harness process, and peak RSS includes allocator retention.

To reproduce on macOS or Linux, run from the repo root with Python 3.9+, the pinned Rust toolchain, and libpcap installed. The build script forwards the native library paths reported by Cargo. The Linux workload reads peak RSS from `VmHWM` in `/proc/self/status`. On macOS the driver collects it with `wait4`. [Workload harness](../scripts/perf/anomaly-cleanup/workload.rs), [build script](../scripts/perf/anomaly-cleanup/build.py), [measurement driver](../scripts/perf/anomaly-cleanup/measure.py)

```sh
set -e
mkdir -p tmp/perf
run_dir=$(mktemp -d "$PWD/tmp/perf/anomaly-cleanup.XXXXXX")
mkdir "$run_dir/baseline"
git archive c2f6fe3fcac95c7a22eaec799c408ca3a1688647 |
  tar -x -C "$run_dir/baseline"

python3 scripts/perf/anomaly-cleanup/build.py "$run_dir"
python3 scripts/perf/anomaly-cleanup/measure.py "$run_dir" burst
python3 scripts/perf/anomaly-cleanup/measure.py "$run_dir" idle

mkdir "$run_dir/idle-repeat"
ln -s ../before "$run_dir/idle-repeat/before"
ln -s ../after "$run_dir/idle-repeat/after"
python3 scripts/perf/anomaly-cleanup/measure.py "$run_dir/idle-repeat" idle
```

The driver writes each run to `results-burst.jsonl` or `results-idle.jsonl` in the run directory.

### 2026-11-20 JSON flow export

Buffering batches the small writes from the pretty JSON serializer. An explicit flush returns errors from writing the final buffered bytes. [Rust `BufWriter` documentation](https://doc.rust-lang.org/std/io/struct.BufWriter.html)

A release-mode harness called `write_flow_json` from baseline `d15a990` and the buffered build. Both exported the same ordered snapshots from the synthetic high-cardinality workload to a regular APFS file. One warm-up pair preceded seven measured pairs at each size, reversing the variant order each time. The timer started after snapshot creation and covered opening or truncating the file, serialization, and writing to the OS. Runs used an Apple M4 with macOS 27.2.1 and Rust 1.93.1 inside the workspace sandbox.

| Retained flows | JSON size (MiB) | Unbuffered median [range] | Buffered median [range] |
| ---: | ---: | ---: | ---: |
| 25,000 | 16.1 | 8.19 s [8.01–12.85 s] | 17.2 ms [17.0–27.8 ms] |
| 100,000 | 64.5 | 33.69 s [33.04–33.97 s] | 68.8 ms [65.7–71.9 ms] |

For each flow count, the output size and SHA-256 matched across all runs. The [benchmark harness and reproduction instructions](../scripts/perf/flow-json-export/README.md) show how to regenerate the per-run results.

### 2026-10-10 build and reporting pass

The [optimization plan](optimization-plan.md) ships a first phase: narrower dependency features, an optional dashboard enabled by default, fewer inline clock reads when stats are disabled, deferred scale-mode IPv6 reservation, and bounded exact top-N reporting. The headless command is `cargo build --locked --release --no-default-features`. A headless dashboard request fails before capture or output files are opened.

On the same Apple M4/macOS host, the fresh audit baseline was commit `0ffcb38`. Build-footprint measurements below use `5e478c4`, after the feature boundary and test isolation fix, before the packet-loop/reporting changes. Counts are unique resolved normal packages including NetScope on this platform, not the lockfile count or development dependencies.

| Build | Release bytes | MiB | Normal packages |
| --- | ---: | ---: | ---: |
| Audit baseline | 8,624,496 | 8.22 | 150 |
| Dashboard enabled | 8,601,936 | 8.20 | 141 |
| Headless | 2,613,472 | 2.49 | 65 |

After the reporting change (`133d735`), final release builds measured 8,488,464 bytes (8.10 MiB) with the dashboard and 2,611,088 bytes (2.49 MiB) headless. Binary sizes are specific to this host and toolchain.

The headless normal graph excludes Tokio, Axum, and Rustls. Separate sequential clean release builds with cached dependencies took 35.41 seconds for the dashboard and 16.59 seconds for headless. These are single build observations; they do not establish a repeatable build-time speedup. The automatic worker policy still uses half the estimated available CPUs, clamped to 1–8. The two CPU APIs agreed on this host; container/affinity behavior has not been exercised on Linux.

For the isolated inline clock change (`4ab995c`), baseline and candidate binaries alternated over five-million-packet traces, with one warm-up and five measured repetitions each. Stats, dashboard, and exports were disabled.

| Inline workload | CPU seconds / million packets before median [range] | After median [range] |
| --- | ---: | ---: |
| Steady flow | 0.128 [0.112–0.142] | 0.106 [0.096–0.110] |
| Mixed | 0.174 [0.172–0.208] | 0.154 [0.154–0.180] |
| Analysis heavy | 0.192 [0.190–0.202] | 0.192 [0.188–0.200] |

Peak RSS stayed approximately 8.1, 18.3, and 96.9 MiB respectively. Packet accounting reconciled without dispatch drops or worker failures. Throughput ranges were too variable for a general throughput claim; the analysis-heavy case showed essentially unchanged CPU cost.

Exact top-N selection (`133d735`, compared with `b80b2c6`) retains at most N candidates during each table scan and clones only selected full-mode keys. A focused harness populated 100,000 retained flows from the checksummed high-cardinality trace, then timed 1,000 rounds of CLI top-10 and dashboard top-10 snapshot reporting. Both APIs kept independent delta watermarks. Each storage mode used one warm-up and five measured runs with alternating binaries.

| Storage | Reporting seconds before median [range] | After median [range] | Whole-process peak RSS MiB before → after (median) |
| --- | ---: | ---: | ---: |
| Scale | 2.076 [2.061–2.229] | 0.523 [0.508–0.825] | 443.22 → 94.69 |
| Full | 4.927 [4.735–5.862] | 0.656 [0.535–0.959] | 503.12 → 152.84 |

These are repeated reporting costs, not packet replay throughput or isolated flow-storage size. The reporting timer excludes setup; process RSS includes the input buffer, table population, and allocator behavior across repeated reports. The harness, binary/workload hashes, raw readings, and candidate source snapshot are saved locally in `tmp/perf/heap-report-comparison`.

Worker batching at 32 and 64 packets was rejected because CPU changes were inconsistent across workloads and worker counts. Capping initial flow allocation reduced memory for tiny traces but increased one-million-packet burst peak RSS from 35.34 to 55.38 MiB in inline scale mode and 93.44 to 159.03 MiB in inline full mode. The original IPv4 preallocation remains. IPv6 reservation is deferred until first use, then uses the original reservation size; the IPv6 expiry/churn comparison did not establish a CPU improvement.

Default/headless export and accounting checks covered 80 combinations of storage mode, worker count, retention, and export settings. For bounded pipeline runs, random flow-to-worker hashing can change which flows survive each worker's quota across processes; those cases compare accounting, retention bounds, and lifecycle reconciliation rather than requiring identical retained flow IDs. These observations are offline measurements and do not establish Linux live-capture loss bounds. Local raw measurements and exact source snapshots are retained under ignored `tmp/perf/optimization-*`, `tmp/perf/inline-clock-5m`, and the focused comparison directories.

Final local validation passed formatting, locked offline Clippy with warnings denied, 193 default-build Rust tests, 170 headless Rust tests, both release builds, all four synthetic fixtures, and seven Python benchmark/live-classification tests. A final clean-source offline/dashboard suite passed all 72 runs across 12 scenarios, including local WebSocket delivery; its raw results are in `tmp/perf/optimization-final/offline`. Linux-only live shutdown tests were not run on macOS.

### 2026-10-08 optimization pass

This pass reduces flow bookkeeping and expiry scans, grows pooled packet buffers on demand, and collects full shutdown snapshots only for requested exports. The same checksummed one-million-packet high-cardinality trace was replayed on an Apple M4 with unlimited scale-mode flow storage and exports, stats, and dashboard disabled. Original and optimized binaries alternated within each repetition: one warm-up and seven measured runs per binary and worker count.

| Workers | Before packets/s median [range] | After packets/s median [range] | Peak RSS MiB before → after (median) |
| --- | ---: | ---: | ---: |
| 2 | 4,172,555 [4,121,598–4,231,286] | 5,400,804 [5,335,073–5,485,181] | 653.36 → 348.66 |
| 4 | 4,155,383 [4,126,331–4,404,437] | 5,473,383 [5,352,320–5,679,895] | 577.53 → 365.86 |

All frames reconciled with zero dispatch drops or worker failures. All 183 Rust tests passed, and eight comparisons across full/scale storage and four workloads produced identical retained exports and accounting. These are local offline observations; they do not establish live-capture throughput or loss bounds. Wider full-suite timing ranges remain provisional.

Baseline code is commit `99fb924`; optimized code is `dc4181c`. Use the [offline runner](#running-the-offline-suite) with `--packets 1000000` to repeat the workload. The original raw measurements, source snapshots, and comparison scripts have been removed; rerun the suite to collect evidence for a new comparison.

### Earlier measurements

The September benchmark bundles and profiling output have been removed because they included local filesystem paths. Generate fresh runs with the commands below. The [10,000-packet smoke manifests](benchmarks/workloads-10k-smoke/) record the expected SHA-256 hashes for the generated PCAPs.

## Recreating workloads

`scripts/perf/workloads.py` streams deterministic synthetic classic-PCAP records to disk and writes a sidecar manifest with the seed, SHA-256, count, byte totals, packet-size distribution, protocol mix, distinct flow cardinality, and timestamp spacing. Version 2 generates valid IPv4, TCP, UDP, and ICMP checksums. It supports `steady-flow`, `high-cardinality`, `mixed`, and `analysis-heavy` traffic. The steady-flow trace starts midstream with ACK packets; it does not model a TCP handshake.

Generate the four 10,000-packet smoke traces from the repository root.

```bash
python3 scripts/perf/workloads.py \
  --output-dir tmp/perf/workloads-10k \
  --workload all \
  --counts 10000
```

Run `python3 scripts/perf/test_workloads.py` to regenerate the smoke traces in a temporary directory and verify their SHA-256 hashes and manifests against the tracked references. CI runs the same check.

Generate larger high-cardinality inputs when profiling or checking scale:

```bash
python3 scripts/perf/workloads.py \
  --output-dir tmp/perf/high-cardinality \
  --workload high-cardinality \
  --counts 100000,1000000,5000000
```

The runner creates its input traces in a temporary directory and records their manifest and hash in `results.json`; it removes the large PCAPs after each suite.

## Running the offline suite

The release runner builds with `cargo build --locked --release`, records the source commit, dirty state and source fingerprint, and saves the exact tracked patch and untracked files in `source-snapshot/`. It refuses to publish if source files change during the build or measurement. Each scenario gets a warm-up and at least five measured repetitions. A record includes the command, copied config, stdout, stderr, exit code, final summary, resource readings, and validation result. `scripts/perf/result.schema.json` documents the versioned JSON envelope. To rebuild a dirty-tree run, start from its recorded commit in a clean checkout and follow the saved `source-snapshot/README.md`.

Run all four workload families inline and the three pipeline-supported families with explicit worker counts. `analysis-heavy` enables anomaly detection, which is supported only in inline mode:

```bash
python3 scripts/perf/run_offline.py \
  --output-dir tmp/perf/offline-100k \
  --packets 100000 \
  --repetitions 5 \
  --warmups 1 \
  --workers 2,4
```

Measure the dashboard in a separate high-cardinality pipeline scenario with a local WebSocket client:

```bash
python3 scripts/perf/run_offline.py \
  --output-dir tmp/perf/dashboard-1m \
  --packets 100000 \
  --repetitions 5 \
  --warmups 1 \
  --workers 2,4 \
  --dashboard \
  --dashboard-packets 1000000
```

The runner reports medians and min–max ranges for packet throughput, decimal Mbps, process CPU, CPU seconds per million packets, and peak RSS. Timing begins at process launch and includes PCAP open/read, processing, summary output, and shutdown; it excludes compilation and trace generation. CPU and memory measurements are collected outside NetScope's packet-processing path. macOS uses `/usr/bin/time -l`; Linux uses `/usr/bin/time` and `perf` adapters. The Linux adapter is implemented but has not been exercised on this macOS host.

On Linux, the environment record uses the CPU model or hardware name when available. Power source lists the supply types exposed by sysfs. A system with both a battery and a mains adapter can list both, regardless of which is supplying power.

To collect a separate CPU profile without mixing profiler overhead into timed repetitions:

```bash
python3 scripts/perf/profile_offline.py \
  --output-dir tmp/perf/profile-high-cardinality-5m \
  --workload high-cardinality \
  --packets 5000000 \
  --mode pipeline \
  --workers 4 \
  --duration-seconds 1
```

When a pooled throughput range exceeds 10% of its median, repeat selected scenario IDs with the same saved binary and regenerated PCAP hashes. Supplemental batches collect their own host, power state, and load readings:

```bash
python3 scripts/perf/repeat_scenarios.py \
  --baseline tmp/perf/offline-100k \
  --output-dir tmp/perf/offline-100k-repeat \
  --scenario-id high-cardinality-pipeline-w4-n100000 \
  --repetitions 5 \
  --warmups 1
```

If the saved binary has moved, add `--binary <PATH>` to the repeat command. Its SHA-256 must match the recorded binary; otherwise run a new suite.

The benchmark scripts are separate from the live-capture/drop validation. A PCAP run cannot measure kernel or interface loss.

## Live capture and packet loss

Run [the Linux live benchmark](../scripts/perf/live_capture.py) as your normal user in an isolated network namespace. Install `iproute2`, `tcpreplay`, GNU `/usr/bin/time`, Rust/Cargo and util-linux with `/usr/bin/setpriv`. The runner uses cached `sudo` authorization to start the capture and replay commands under your UID, GID and supplementary groups with only `CAP_NET_RAW`. The summary and captured PCAP belong to you and retain [mode `0600`](reference.md#output-behavior). Running as root skips this identity change.

The runner checks this setup before building. The capability bounding set must allow `CAP_NET_RAW`. Use Python 3.11 or later with terminal-bound `sudo` credentials. Older Python versions create a separate session and may lose access to the cached authorization.

The runner creates one deterministic, finite `steady-flow` trace, sets up capture on the receiver end of a named `veth` pair, and runs each offered rate three times. The sender transmits only after NetScope emits `NETSCOPE_READY`. The event includes the selected interface, BPF filter, snaplen, requested capture buffer, promiscuous/immediate modes, worker count, and per-worker queue capacity.

Create the isolated pair. The runner builds the release binary with `cargo build --locked --release` and saves the exact source inputs and build output before measuring:

```bash
sudo -v
sudo scripts/perf/live-veth.sh up
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0
sudo sysctl -w net.ipv4.conf.veth-ns-rx.forwarding=0
test "$(cat /proc/sys/net/ipv4/conf/veth-ns-rx/forwarding)" = 0
```

Use a benchmark namespace with IPv4 forwarding disabled. The runner verifies both the namespace and receiver settings at startup and records them again before each replay. A veth pair without addresses can still forward received traffic through an existing route. Save this setting and before/after counters for all interfaces to verify that the workload stays within the pair. The [container rerun recipe](benchmarks/live-capture/linux-orbstack-2026-11-07/README.md) disables namespace-wide IPv4 forwarding at container creation.

Run the default matrix (at least five seconds of offered traffic per rate, five rates, three repetitions; one million packets is the per-run minimum):

```bash
python3 scripts/perf/live_capture.py \
  --output-dir "tmp/perf/live-capture/$(date +%Y%m%d-%H%M%S)"
```

The default run retains the generated trace and every captured PCAP, about 3.2 GB of packet data before logs and JSON. Lower the rate list or `--duration-seconds` when less storage is available; each setting change belongs in the saved run record.

The runner verifies the veth kind, UP state, reciprocal peer indexes, names, and fixed MAC addresses before running. The BPF filter is fixed to the generated trace; a preflight scan rejects a trace if any packet fails to match. Each trial has a finite `tcpreplay --limit`, scales its replay timeout to the requested rate, and gives NetScope up to 15 seconds to finish capture and worker shutdown after replay; process groups receive SIGINT and escalate to TERM/KILL if needed. A rate trial contributes to the bracket only when `tcpreplay` exits successfully, reports the full requested packet count, and achieves at least 99.5% of the requested rate. The report labels the bracket by requested rate and lists each achieved rate, so it does not claim an exact achieved rate. Larger rate shortfalls or incomplete replays remain inconclusive for sender/capture reconciliation unless separate drop counters or captured-versus-processed accounting prove a drop. The readiness event confirms the buffer size requested from libpcap; the OS does not provide a portable readback of the actual allocated capture buffer. The veth pair adds no IP addresses or routes. When finished, remove only this named pair:

```bash
sudo scripts/perf/live-veth.sh status
sudo scripts/perf/live-veth.sh down
```

Each suite saves `source.json`, a reconstructible `source-snapshot/` (including dirty tracked and untracked files), and release-build logs alongside the trace and results. The runner rejects a source change during the build and marks the suite invalid if the source or binary changes during measurement. Each run retains full NetScope and tcpreplay output, exact commands and config, the versioned NetScope summary, GNU time CPU/RSS output, veth counters before and after, and a captured PCAP. The runner compares the captured TCP sequence identifiers with the generated trace, then creates `suite.json` and `report.md`. PCAP writing is enabled for that reconciliation, so its disk I/O is part of the measured configuration. The report keeps `tcpreplay` send-path counts, NetScope frames read and worker-processed frames, libpcap kernel/interface drops, veth RX/TX drops, dispatch drops, wall time, CPU, and RSS as separate fields. Missing counters are unknown, not zero.

The tested requested rates form a bracket, not an exact maximum. The report names the highest qualified target with zero observed loss in every repetition and the first qualified target where any repetition showed loss. A loss observation from an under-rate or incomplete replay remains in the raw record but does not set a target-rate bracket endpoint. If no qualified loss appears, the report says no onset was established. Incomplete matrix coverage is shown separately. To narrow an observed bracket, rerun with additional rates between its endpoints and retain the same trace, host, settings, and repetition count. Review raw records as well as the generated summary.

The veth runner is Linux-only. macOS does not provide an equivalent isolated sender/receiver pair through `lo0`; do not use loopback replay to make a loss claim. A manual macOS trial is appropriate only with a second host connected over a dedicated, otherwise unused point-to-point link. Start NetScope on the receiver and wait for `NETSCOPE_READY` before starting finite `tcpreplay` on the sender. Save both command outputs, the NetScope summary, interface-counter readings, and the trace hash. Report unavailable drop counters as unavailable; the Linux runner's automated rate bracketing does not apply to that manual setup.

The November 7, 2026 [Linux live-capture report](benchmarks/live-capture/report.md) publishes 30 trials on an Apple M4 using a veth pair in OrbStack's Linux VM. The final snapshot also shows 72,001,692 packets transmitted on the container's `eth0`, consistent with forwarding the workload beyond the pair; these runs do not establish isolated-veth performance. All 72 million sent packets were captured; workers processed 71,999,108 frames, with 892 dispatch drops in one qualified 300,000 packets/s trial. All three 400,000 packets/s trials qualified with zero observed loss, but the non-monotonic results establish no single loss threshold. Targets of 500,000–1,000,000 packets/s were sender-limited. The report includes every achieved rate, counter, CPU/RSS reading, environment, and compact raw run evidence; its findings apply to that virtualized, single-flow, PCAP-recording configuration with additional network work. The corrected procedure has not been used to rerun either matrix.

## Tuning

Change one setting at a time and retain the run summary's `effective_config` alongside the measurement. Worker count, TCP analysis, flow retention, packet sampling, and output files all affect the work being measured. See [output behavior](reference.md#output-behavior) before lowering retention limits.

### Reducing kernel drops

- Use a BPF filter (`-f "..."`) to reduce traffic entering the capture pipeline.
- Reduce `--snaplen` when only headers are needed.
- Increase `capture.buffer_size_mb` for bursty live traffic.
- Consider `capture.immediate_mode = true` where libpcap supports it.
- Use `--pipeline` to parallelize processing, then measure under a controlled live setup.

### Reducing live dispatch drops

- Increase `pipeline.channel_capacity`; larger queues use more memory.
- Add workers with `--workers N`.
- Reduce the live packet rate entering the application with a BPF filter.
- Offline PCAP processing applies backpressure and does not drop input frames silently.

### Reducing dashboard load

- Increase `sample_rate`; set it to `0` to disable live packet samples.
- Reduce `top_n` or increase `tick_ms` to reduce dashboard work.
- Reduce `payload_bytes` to limit packet hex dumps.
- Use `?perf=1` for frontend diagnostics, while keeping in mind that this is separate from the offline runner's server-to-client frame probe.

### Reducing memory use

- Lower `flow.max_flows` (CLI: `--max-flows`) to reduce retained flows. Pipeline divides the budget among workers and enforces it before admitting new flows. `0` means unlimited.
- Reduce `flow.timeout_secs` to expire flows sooner; `0` disables timeout removal. Removed flows require an expired-flow sink if they must remain in the investigation record.
- Lower `packet_buffer` to retain fewer dashboard packets.
- For large flow-count runs, disable deep TCP analysis (`analysis.rtt = false`, `analysis.retrans = false`, `analysis.out_of_order = false`) to use scale-mode flow storage.
- Pipeline packet buffers start at at most 2 KiB and grow for larger captured frames. Requested final JSON/CSV exports still require materializing retained flow snapshots at shutdown; runs without those exports skip that work.

The historical peak-RSS measurements above came from whole-process runs over deterministic PCAP workloads. They include parsing and the configured flow workload; they should not be read as isolated per-flow storage cost. Use high-cardinality manifests when comparing memory behavior, and retain the host and raw-run records for new measurements.
