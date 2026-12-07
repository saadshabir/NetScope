# NetScope

NetScope is a Rust CLI for investigating network traffic from a PCAP file or a live interface. It groups TCP and UDP packets into bidirectional flows so you can see which endpoints exchanged traffic, how many bytes went each way, and how long a DNS reply took. For TLS traffic, it records the first visible server name when a ClientHello fits in one packet.

## Analyze a sample PCAP

From the repository root, use the pinned Rust toolchain and libpcap 1.5.0 or newer with development headers. The bundled capture is synthetic and can be read without elevated privileges. [Build requirements for Linux and macOS](docs/quickstart.md#build-requirements).

```sh
cargo build --locked --release
out=$(mktemp -d)
./target/release/netscope --read-pcap examples/pcaps/normal.pcap \
  --summary-json "$out/summary.json" --export-json "$out/flows.json"
```

The packet output shows a TLS ClientHello for `api.example.test` and a DNS query for `www.example.test`. The summary records eight frames. Open `"$out/flows.json"` to see how those packets fit together, or pretty-print it with `python3 -m json.tool "$out/flows.json"`.

| Flow | Packets | What to look for in the flow export |
| --- | ---: | --- |
| TCP | 6 | `tls_sni` is `"api.example.test"`. |
| UDP | 2 | `dns.matched_responses` is `1` and `dns.response_latency_avg_ms` is `250.0`. |

For a trace that triggers an alert, try the [port-scan investigation](examples/README.md#port-scan-heuristic). The [full sample guide](examples/README.md) also covers SYN floods, malformed packets, and Linux cooked captures.

## Live capture

List interfaces, then replace `eth0` with the one you want to inspect. This example applies a BPF filter, suppresses per-packet output, and prints periodic statistics. Live capture requires interface permissions, typically through `sudo` or Linux `CAP_NET_RAW`.

```sh
sudo ./target/release/netscope --list-interfaces
sudo ./target/release/netscope --interface eth0 --filter 'tcp port 443' --quiet --stats
```

Add `--web` to inspect sampled packets and top flows at `http://127.0.0.1:8080` during capture. Press Ctrl-C to stop capture and write any requested final exports. The default build includes the dashboard. For a headless binary, build with `cargo build --locked --release --no-default-features`. [Dashboard endpoints, metrics, and access settings](docs/reference.md#dashboard-endpoints).

## Processing and output

- **Flow history.** `--export-json` and `--export-csv` write the flows still in memory at shutdown. To keep flows that time out or are evicted during capture, add `--expired-flows-jsonl` or `--expired-flows-csv`.
- **Packet recording.** `--write-pcap` saves frames that pass the capture filter. Set both `--write-pcap-rotate-mb` and `--write-pcap-max-files` to rotate files by size and retain a fixed number of segments.
- **Anomaly detection.** The default inline mode supports configurable port-scan and SYN-flood heuristics. Enable detection with `--anomalies` and save alerts with `--alerts-jsonl`.
- **Parallel processing.** `--pipeline` distributes flows across workers and keeps both directions of each flow together. It requires anomaly detection to be disabled. Offline reads wait when worker queues fill. Live capture counts frames dropped at dispatch in the run summary.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Quickstart](docs/quickstart.md) | Setup, capture permissions, and troubleshooting |
| [Reference](docs/reference.md) and [example configuration](netscope.example.toml) | CLI and TOML settings, export fields, and run-summary counters |
| [Design](docs/design.md) | Protocol coverage, DNS matching, flow expiry, and worker queues |
| [Performance](docs/performance.md) | Reproducible offline benchmarks and measured packet loss during Linux live capture |
| [Tool comparison](docs/comparison.md) | Commands for investigating the same PCAP with NetScope, tcpdump, TShark, Zeek, and Suricata |
| [Changelog](CHANGELOG.md) | Release history |

## License

NetScope uses the [MIT license](LICENSE). The embedded dashboard includes Chart.js under its [vendored license](web/static/vendor/chartjs/LICENSE.md).
