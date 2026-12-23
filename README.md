# NetScope

NetScope is a Rust CLI that reads PCAP files or captures traffic from a live interface. It groups TCP and UDP packets into bidirectional flows so you can see who exchanged traffic, how many bytes went each way, and how long DNS replies took. Inspect individual packets in the terminal, follow top flows in the local dashboard, or export the results for analysis.

## Analyze a sample PCAP

Build from the repository root with the [pinned Rust toolchain](rust-toolchain.toml) and libpcap 1.5.0 or newer with development headers. See [setup for Linux and macOS](docs/quickstart.md#build-requirements). The bundled captures are synthetic and need no elevated privileges.

```sh
cargo build --locked --release
out=$(mktemp -d)
./target/release/netscope --read-pcap examples/pcaps/normal.pcap \
  --summary-json "$out/summary.json" --export-json "$out/flows.json"
cat "$out/flows.json"
```

The summary reports **8 frames and 2 flows**. Both start at `192.0.2.10`. The packet numbers in the terminal map to the two records in `flows.json`.

| Packets | Exchange | What the flow tells you |
| --- | --- | --- |
| 1–6 | TCP to `203.0.113.10:443` | The client sent 293 bytes and received 157, including headers. The flow’s `tls_sni` field shows `api.example.test` from packet 4. |
| 7–8 | UDP to `203.0.113.53:53` | The reply to the query for `www.example.test` arrived 250 ms later (`dns.response_latency_avg_ms`). |

DNS latency comes from the capture timestamps, so replay speed has no effect on it. NetScope matches DNS over UDP port 53 and records the first visible TLS server name when a complete ClientHello fits in one TCP packet. It does not reassemble TCP streams.

## Try an alert

```sh
./target/release/netscope --read-pcap examples/pcaps/port-scan.pcap \
  --config examples/anomaly-demo.toml --quiet
```

Expect one port-scan alert. The source `192.0.2.50` probes 16 ports, and the [demo configuration](examples/anomaly-demo.toml) triggers on the fourth distinct port within 10 seconds. These thresholds are deliberately low. See the [sample investigations](examples/README.md) for a SYN flood, malformed packets, and Linux cooked captures.

## Live capture

List interfaces, then replace `eth0` with your interface. Live capture requires permission to read it, typically through `sudo` or Linux `CAP_NET_RAW`.

```sh
sudo ./target/release/netscope --list-interfaces
sudo ./target/release/netscope --interface eth0 --filter 'tcp port 443' --quiet --stats
```

The BPF filter selects TCP traffic on port 443. `--quiet` hides packet lines, hex dumps, and individual parse errors while keeping alerts, periodic stats, and the final summary visible. Press **Ctrl-C** to stop capture and write final exports.

### Local dashboard

Add `--web` to the capture command and open [127.0.0.1:8080](http://127.0.0.1:8080) while capture is running. Inspect sampled packets, track throughput, and check top flows for TLS names. With `--anomalies` enabled, the alert total covers the entire capture. **Recent Alerts** shows only events received during the current browser connection.

The default build includes the dashboard and [Prometheus metrics](docs/reference.md#dashboard-endpoints). For remote access, [configure TLS and authentication](docs/reference.md#remote-dashboard). For a headless build, use `cargo build --locked --release --no-default-features`.

## Choose what to save

| To keep | Use |
| --- | --- |
| Flows still in memory at shutdown | `--export-json` or `--export-csv` |
| Flows removed by timeout or eviction | `--expired-flows-jsonl` or `--expired-flows-csv` alongside a final export |
| Port-scan and SYN-flood alerts | `--anomalies` with `--alerts-jsonl` in the default inline mode |
| Frames that pass the capture filter | `--write-pcap` with optional rotation via `--write-pcap-rotate-mb` and `--write-pcap-max-files` |
| Final packet, flow, alert, error, and drop counts | `--summary-json` |

For parallel processing, `--pipeline` sends both directions of each flow to the same worker. Anomaly detection must be off. When a worker queue fills, offline reads wait for space and live capture counts the dropped frames in `dispatch_drops`. The [run summary](docs/reference.md#run-summary-fields) reports kernel and interface drops separately. A `null` counter means the measurement was unavailable.

## Documentation

- [Quickstart](docs/quickstart.md) covers installation, capture permissions, and troubleshooting.
- [Reference](docs/reference.md) explains CLI options, [TOML configuration](netscope.example.toml), and output fields.
- [Design](docs/design.md) covers protocol support, flow expiry, worker queues, and development checks.
- [Performance](docs/performance.md) reports offline benchmarks and measured packet loss during Linux live capture.
- [Tool comparison](docs/comparison.md) examines the same PCAP with NetScope, tcpdump, TShark, Zeek, and Suricata.
- [Changelog](CHANGELOG.md) lists release history and unreleased changes.

## License

NetScope uses the [MIT license](LICENSE). The embedded dashboard includes Chart.js under its [vendored license](web/static/vendor/chartjs/LICENSE.md).
