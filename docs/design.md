# Design

NetScope reads a PCAP or a live libpcap source, parses supported headers, updates bidirectional TCP/UDP flows, and emits summaries and optional views. Inline processing is the default. Worker sharding is an opt-in live/throughput path with explicit limits.

## Processing modes

```mermaid
flowchart LR
    SRC[PCAP or libpcap] --> CAP[Capture reader]
    CAP --> INLINE[Inline parser and flow table]
    CAP --> ROUTE[Canonical flow tuple router]
    ROUTE --> QUEUES[Bounded worker queues]
    QUEUES --> WORKERS[Worker-owned parser and flow tables]
    WORKERS --> AGG[Aggregator]
    INLINE --> OUT[Summary and exports]
    AGG --> OUT
    INLINE --> WEB[Optional dashboard and metrics]
    AGG --> WEB
```

Inline mode owns one flow table and one global anomaly detector. Pipeline mode routes both directions of a flow to the same worker, then merges the last shutdown report from each worker. If a worker reports twice, the later counts and flow snapshot replace the earlier ones together. Offline reads block when queues fill, so file input is processed with backpressure. Live capture dispatch remains nonblocking; queue-full frames are counted as application dispatch drops. A capture PCAP is written before pipeline dispatch and can therefore contain frames absent from worker-side flows. Workers wait for space in the bounded aggregator queue when publishing expired flows or shutdown accounting. They drop a dashboard sample and its detail together when the queue is full.

`flow.max_flows` is a total pipeline budget split among workers. A busy shard may evict flows while another has spare quota, and capacity is enforced before every new-flow insertion. A bounded second-chance clock evicts flows when a shard fills. Reusing a tuple after its inactivity timeout starts a new flow. If the budget is below the requested worker count, NetScope reduces the active worker count so each shard receives a positive quota.

Offline capture uses the latest timestamp seen anywhere in the input. The reader queues expiry checks in packet order for every shard at one-second capture-time intervals and once more at the final timestamp. Flow timestamps retain the earliest and latest observations, including out-of-order packets and captures spanning more than 50 days. Live workers also expire idle flows against wall time. To disable timeout removal in either mode, use `--flow-timeout-s 0`; the flow budget still applies.

Pipeline mode rejects enabled anomaly detection before opening the source. The router hashes the full canonical flow tuple, so sources targeting one destination may reach different shards; per-worker thresholds would change the detector's meaning.

## Decode and tracking scope

| Input layer | Recognized data | Flow or payload behavior |
| --- | --- | --- |
| Ethernet, Linux SLL v1/v2, NULL/LOOP loopback, raw IP | Link type and supported inner network headers; Ethernet and Linux SLL v1/v2 support 802.1Q/802.1ad tags, retaining up to four tags. SLL2 includes the interface index. | Other link types are reported unsupported. |
| ARP | Address and operation fields. | Decoded, but no flow is created. |
| IPv4 / IPv6 | Address, lengths, and network fields; IPv6 walks at most 16 common extension headers. | Non-initial fragments are skipped. There is no fragment reassembly. |
| TCP / UDP | Transport header fields and ports. | Bidirectional flows with directional counts. Malformed supported headers are classified separately. |
| ICMP / ICMPv6 | Type/code and echo identifier/sequence when present. | Decoded, but no flow is created. |
| DNS | UDP involving port 53, with packet-level question and response decoding. | Standard queries are correlated with replies to report latency, NXDOMAIN, SERVFAIL, and unanswered queries. DNS-over-TCP and encrypted DNS are outside this scope. |
| TLS | Best-effort SNI from a complete ClientHello in one TCP payload. | The first visible SNI is retained on the flow. Split ClientHello messages can be missed and ECH can conceal SNI. |

DNS uses the UDP flow, reverse direction, transaction ID, and case-insensitive question name, type, and class to match replies. An error reply with an empty question section can match a unique pending transaction by flow, direction, and ID. Identical queries are coalesced while pending, with latency measured from the first observed query. A reply must have a timestamp at or after that query. [RFC 5452, section 9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1), [RFC 4343, section 2](https://www.rfc-editor.org/rfc/rfc4343.html#section-2).

Pending DNS transactions are eligible for matching for five seconds and are limited to 32 per flow and 4,096 per tracker. Inline mode has one tracker and pipeline mode has one per worker. The tracker uses a monotonic watermark for expiry and releases pending records on flow removal. Queries beyond either capacity limit are counted separately, even when the flow limit is disabled. DNS and TLS metadata are allocated only for flows with relevant observations, including in scale mode.

When a sweep starts at capacity and leaves more than half the queries pending, the tracker builds a min-heap of timestamps and flow keys. This lets it check just the flows due for expiry as slots open. Replies and evictions can leave stale entries, so the tracker checks the current queries for each key before removing anything. It falls back to scans when pruning leaves at most 2,048 queries or a new entry would exceed 8,192 heap entries. See the [DNS replay comparison](performance.md#2026-12-27-offline-dns-expiry).

TCP state, client direction, RTT, retransmission, and out-of-order fields are inferred from captured packets. They do not reconstruct a TCP byte stream. Capture-file support is limited by libpcap plus the link types above; classic PCAP is the checked-in and reproducible baseline. PCAPNG support is broader but has only a minimal single-interface Ethernet verification in the current evidence.

The final run summary distinguishes frames read, packets parsed, network and transport headers recognized, parse errors, malformed transports, unsupported packets, flows, alerts, worker accounting, and drop sources. Unavailable counters are `null`, not zero. See [Reference](reference.md) for output contracts.

## Anomaly semantics

The two detectors are configurable heuristics, not signature-based intrusion detection:

- **SYN flood:** counts initial TCP SYN observations in a sliding time window and requires both the configured SYN count and unique-source threshold for a target.
- **Port scan:** counts distinct destination ports and hosts observed from a source within its configured window; either positive unique-target threshold can fire the alert. Setting one threshold to zero disables that criterion.

SYN counts update incrementally; repeated SYNs with the same timestamp and source share one counted record. Scan targets keep only their latest timestamp. Each detector admits at most 4,096 keys and 65,536 records, with at most 4,096 timestamp/source records per SYN target or 4,096 distinct values per scan dimension. Full per-key windows discard their oldest evidence; global saturation blocks new records or keys until expiry frees space. Saturation can miss alerts. The [run summary](reference.md#run-summary-fields) reports evidence discarded at each limit.

Each detector has a per-key cooldown. Expired observations and cooldowns are pruned even when a key becomes inactive. Out-of-order capture timestamps use a monotonic event-time watermark so state does not move backward. A benign scanner, inventory check, or traffic burst may meet a threshold; a PCAP alone cannot establish intent, service impact, or whether a handshake completed.

## Dashboard and security

The optional dashboard runs in a dedicated server thread and consumes inline updates or aggregated pipeline frames. It offers `/`, `/ws`, `/api/health`, and `/metrics`. The server shares each serialized frame across subscribers and caches the latest frame for new or lagging clients. Packet sampling spans the capture, and the detail store keeps the newest sampled IDs up to its configured capacity. `sample_rate = 0` disables packet samples without disabling stats or alerts. Chart.js is vendored so the dashboard works offline. Keep its license alongside the asset.

The server defaults to `127.0.0.1`. Host headers and browser origins must match configured dashboard endpoints, preventing foreign-origin WebSocket upgrades and DNS rebinding. Loopback names and the configured bind address are trusted by default; wildcard binds require explicit `web.allowed_origins` for remote hostnames or addresses. Native clients may omit Origin but still need a trusted Host. For remote access, enable TLS and authentication as shown in [Reference](reference.md#remote-dashboard). Basic auth covers every dashboard endpoint, including `/metrics` and the WebSocket handshake; without TLS, credentials travel over cleartext HTTP.

## Development checks

[CI](../.github/workflows/ci.yml) runs formatting, fixture verification, Python tests and the Node dashboard tests once. The Node tests exercise the embedded script with a simulated clock and WebSocket.

```sh
cargo fmt -- --check
python3 scripts/generate_examples.py --check
python3 -m unittest discover -s scripts/perf
node --test scripts/smoke/dashboard.test.cjs
```

The optional [Chrome tests](../scripts/smoke/dashboard.browser.test.cjs) check keyboard focus, packet eviction and reconnects with synthetic WebSocket messages. The browser keeps the most recent 500 displayed packet rows and accepts a previously seen ID again after its row leaves the table or the connection resets.

CI uses separate Cargo caches for the default and headless builds. Both run Clippy, tests, a release build and the workflow's rootless offline smoke check. Run the smoke check after each build because both write the same executable.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release

cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo test --locked --no-default-features
cargo build --locked --release --no-default-features
```

Add coverage for observable behavior or a concrete regression risk. Keep long performance runs and privileged live replay outside ordinary CI.

The [fuzz targets](../fuzz/README.md) exercise packet decoding, DNS compression, TLS ClientHello lengths, and shard routing.
