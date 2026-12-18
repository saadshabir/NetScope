use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const REPO_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const MANIFEST: &str = include_str!("../examples/pcaps/manifest.json");

struct TempRunDir(PathBuf);

impl TempRunDir {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "netscope-investigation-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&path).expect("temporary run directory should be created");
        TempRunDir(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempRunDir {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0) {
            eprintln!("warning: failed to remove {}: {err}", self.0.display());
        }
    }
}

struct RunOutput {
    _temp_dir: TempRunDir,
    stdout: String,
    summary: Value,
    flows: Vec<Value>,
    alerts: Vec<Value>,
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(REPO_ROOT).join("examples/pcaps").join(name)
}

fn manifest_fixture(name: &str) -> Value {
    let manifest: Value = serde_json::from_str(MANIFEST).expect("fixture manifest should parse");
    manifest["fixtures"]
        .as_array()
        .expect("manifest fixture list should be an array")
        .iter()
        .find(|fixture| fixture["file"] == name)
        .unwrap_or_else(|| panic!("fixture {name} should be listed in the manifest"))
        .clone()
}

fn run_fixture(name: &str, pipeline: bool, show_packets: bool) -> RunOutput {
    run_fixture_with_options(name, pipeline, show_packets, false)
}

fn run_fixture_with_options(
    name: &str,
    pipeline: bool,
    show_packets: bool,
    disable_anomalies: bool,
) -> RunOutput {
    let mode = if pipeline { "pipeline" } else { "inline" };
    let temp_dir = TempRunDir::new(&format!("{name}-{mode}"));
    let summary_path = temp_dir.file("summary.json");
    let flow_path = temp_dir.file("flows.json");
    let alert_path = temp_dir.file("alerts.jsonl");
    let config_path = Path::new(REPO_ROOT).join("examples/anomaly-demo.toml");

    let mut command = Command::new(env!("CARGO_BIN_EXE_netscope"));
    command
        .arg("--read-pcap")
        .arg(fixture_path(name))
        .arg("--config")
        .arg(config_path)
        .arg("--summary-json")
        .arg(&summary_path)
        .arg("--export-json")
        .arg(&flow_path)
        .arg("--alerts-jsonl")
        .arg(&alert_path);
    if show_packets {
        command.args(["--no-quiet", "-vv"]);
    } else {
        command.arg("--quiet");
    }
    if disable_anomalies {
        command.arg("--no-anomalies");
    }
    if pipeline {
        command.arg("--pipeline").arg("--workers").arg("2");
    }

    let output: Output = command.output().expect("netscope should run");
    assert!(
        output.status.success(),
        "{name} {mode} run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(
        &std::fs::read(&summary_path).expect("summary JSON should be written"),
    )
    .expect("summary JSON should parse");
    let flows: Vec<Value> =
        serde_json::from_slice(&std::fs::read(&flow_path).expect("flow export should be written"))
            .expect("flow export should parse");
    let alerts = std::fs::read_to_string(&alert_path)
        .expect("alert JSONL output should be written")
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("alert JSONL record should parse"))
        .collect();

    RunOutput {
        _temp_dir: temp_dir,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        summary,
        flows,
        alerts,
    }
}

fn assert_pipeline_anomalies_rejected(name: &str) {
    let config_path = Path::new(REPO_ROOT).join("examples/anomaly-demo.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
        .arg("--read-pcap")
        .arg(fixture_path(name))
        .arg("--config")
        .arg(config_path)
        .arg("--pipeline")
        .arg("--workers")
        .arg("2")
        .arg("--quiet")
        .output()
        .expect("netscope should reject unsupported pipeline/anomaly configuration");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("pipeline mode does not support anomaly detection"));
    assert!(
        output.stdout.is_empty(),
        "capture must not start before rejection"
    );
}

fn assert_accounting(name: &str, run: &RunOutput, pipeline: bool) {
    let fixture = manifest_fixture(name);
    assert_eq!(
        run.summary["frames_read"].as_u64(),
        fixture["packet_count"].as_u64(),
        "frame count should match the checked-in manifest for {name}"
    );
    assert_eq!(
        run.summary["input_wire_bytes"].as_u64(),
        fixture["wire_bytes"].as_u64(),
        "input byte count should match the checked-in manifest for {name}"
    );
    assert_eq!(
        run.summary["packets_parsed"].as_u64(),
        fixture["packet_count"].as_u64(),
        "parsed packet count should match the checked-in manifest for {name}"
    );
    for field in [
        "packets_with_network_header",
        "packets_with_transport_header",
        "packet_parse_errors",
        "transport_parse_errors",
        "unsupported_packets",
        "malformed_or_unsupported_packets",
    ] {
        assert_eq!(
            run.summary[field].as_u64(),
            fixture["expected_packet_accounting"][field].as_u64(),
            "{field} should match the checked-in manifest for {name}"
        );
    }
    assert_eq!(
        run.summary["malformed_or_unsupported_packets"].as_u64(),
        Some(
            run.summary["packet_parse_errors"].as_u64().unwrap()
                + run.summary["transport_parse_errors"].as_u64().unwrap()
                + run.summary["unsupported_packets"].as_u64().unwrap()
        ),
        "the compatibility aggregate should reconcile with the detailed counters"
    );
    assert_eq!(run.summary["status"], "success");
    assert_eq!(
        run.summary["alerts_emitted"].as_u64(),
        Some(run.alerts.len() as u64)
    );
    assert_eq!(
        run.summary["anomaly_saturation"],
        serde_json::to_value(netscope::analysis::anomaly::AnomalySaturation::default()).unwrap()
    );

    if pipeline {
        let frames_read = run.summary["frames_read"].as_u64().unwrap();
        let dispatched = run.summary["dispatched_frames"].as_u64().unwrap();
        let drops = run.summary["dispatch_drops"].as_u64().unwrap();
        let processed = run.summary["worker_processed_frames"].as_u64().unwrap();
        let failures = run.summary["worker_failures"].as_u64().unwrap();
        assert_eq!(
            frames_read,
            dispatched + drops,
            "pipeline dispatch should reconcile"
        );
        assert_eq!(
            dispatched,
            processed + failures,
            "worker completion should reconcile"
        );
        assert_eq!(drops, 0, "offline fixture dispatch must not drop frames");
        assert_eq!(failures, 0, "offline fixture workers must not fail");
        assert_eq!(run.summary["worker_count"].as_u64(), Some(2));
    } else {
        assert!(run.summary["dispatched_frames"].is_null());
        assert!(run.summary["dispatch_drops"].is_null());
    }
}

#[test]
fn run_summary_reports_anomaly_evidence_discards() {
    let temp_dir = TempRunDir::new("anomaly-saturation");
    let pcap_path = temp_dir.file("saturation.pcap");
    let config_path = temp_dir.file("config.toml");
    let summary_path = temp_dir.file("summary.json");

    let mut fixture = pcap::Capture::from_file(fixture_path("port-scan.pcap")).unwrap();
    let mut capture = fixture.savefile(&pcap_path).unwrap();
    let packet = fixture.next_packet().unwrap();
    let mut frame = packet.data.to_vec();
    for port in 1..=4099u16 {
        // Vary the TCP destination port on the fixture's Ethernet + IPv4 SYN.
        frame[36..38].copy_from_slice(&port.to_be_bytes());
        capture.write(&pcap::Packet::new(packet.header, &frame));
    }
    capture.flush().unwrap();
    drop(capture);

    std::fs::write(
        &config_path,
        "[analysis.anomalies.port_scan]\nunique_ports_threshold = 4097\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
        .arg("--read-pcap")
        .arg(&pcap_path)
        .arg("--config")
        .arg(&config_path)
        .arg("--summary-json")
        .arg(&summary_path)
        .args(["--anomalies", "--quiet"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("Anomaly evidence discards: 3 SYN flood, 3 port scan")
    );
    let summary: Value = serde_json::from_slice(&std::fs::read(summary_path).unwrap()).unwrap();
    assert_eq!(summary["alerts_emitted"], 0);
    assert_eq!(
        summary["anomaly_saturation"],
        serde_json::json!({
            "syn_flood": {
                "key_limit_rejections": 3,
                "cooldown_key_limit_rejections": 0,
                "record_limit_rejections": 0,
                "per_key_record_evictions": 0,
            },
            "port_scan": {
                "key_limit_rejections": 0,
                "cooldown_key_limit_rejections": 0,
                "record_limit_rejections": 0,
                "per_key_record_evictions": 3,
            },
        })
    );
}

fn flow_facts(flows: &[Value]) -> Vec<String> {
    let mut facts: Vec<String> = flows
        .iter()
        .map(|flow| {
            serde_json::json!({
                "protocol": flow["protocol"],
                "endpoint_a": flow["endpoint_a"],
                "endpoint_b": flow["endpoint_b"],
                "packets_a_to_b": flow["packets_a_to_b"],
                "packets_b_to_a": flow["packets_b_to_a"],
                "bytes_a_to_b": flow["bytes_a_to_b"],
                "bytes_b_to_a": flow["bytes_b_to_a"],
                "packets_total": flow["packets_total"],
                "bytes_total": flow["bytes_total"],
                "dns": flow["dns"],
                "tls_sni": flow["tls_sni"],
            })
            .to_string()
        })
        .collect();
    facts.sort();
    facts
}

fn assert_alert_count(run: &RunOutput, kind: &str, count: usize) {
    assert_eq!(run.alerts.len(), count);
    assert!(run.alerts.iter().all(|alert| alert["kind"] == kind));
}

#[test]
fn normal_and_protocol_edge_fixtures_reconcile_and_match_across_modes() {
    let normal_inline = run_fixture("normal.pcap", false, true);
    let normal_pipeline = run_fixture_with_options("normal.pcap", true, true, true);
    assert_accounting("normal.pcap", &normal_inline, false);
    assert_accounting("normal.pcap", &normal_pipeline, true);
    assert_alert_count(&normal_inline, "port_scan", 0);
    assert_alert_count(&normal_pipeline, "port_scan", 0);
    assert_eq!(normal_inline.flows.len(), 2);
    assert_eq!(
        flow_facts(&normal_inline.flows),
        flow_facts(&normal_pipeline.flows)
    );
    let tcp = normal_inline
        .flows
        .iter()
        .find(|flow| flow["protocol"] == "tcp")
        .expect("normal fixture should produce a TCP flow");
    let udp = normal_inline
        .flows
        .iter()
        .find(|flow| flow["protocol"] == "udp")
        .expect("normal fixture should produce a UDP flow");
    assert_eq!(tcp["packets_total"], 6);
    assert_eq!(tcp["packets_a_to_b"], 4);
    assert_eq!(tcp["packets_b_to_a"], 2);
    assert_eq!(udp["packets_total"], 2);
    assert_eq!(udp["packets_a_to_b"], 1);
    assert_eq!(udp["packets_b_to_a"], 1);
    assert_eq!(tcp["tls_sni"], "api.example.test");
    assert_eq!(udp["dns"]["queries"], 1);
    assert_eq!(udp["dns"]["matched_responses"], 1);
    assert_eq!(udp["dns"]["unanswered_queries"], 0);
    assert_eq!(udp["dns"]["response_latency_avg_ms"], 250.0);
    assert!(
        normal_inline
            .stdout
            .contains("TLS ClientHello sni=api.example.test")
    );
    assert!(
        normal_inline
            .stdout
            .contains("DNS id=0x4242 Q A www.example.test")
    );

    let edges_inline = run_fixture("protocol-edges.pcap", false, true);
    let edges_pipeline = run_fixture_with_options("protocol-edges.pcap", true, false, true);
    assert_accounting("protocol-edges.pcap", &edges_inline, false);
    assert_accounting("protocol-edges.pcap", &edges_pipeline, true);
    assert_eq!(
        flow_facts(&edges_inline.flows),
        flow_facts(&edges_pipeline.flows)
    );
    assert!(edges_inline.stdout.contains("IPv6:"));
    assert!(edges_inline.stdout.contains("VLAN:100/200"));
    assert!(edges_inline.stdout.contains("ICMP "));
    assert!(edges_inline.stdout.contains("ICMPv6 "));
    assert!(edges_inline.stdout.contains("Malformed transport: 1"));
    assert!(edges_inline.stdout.contains("Unsupported packets:  1"));
    assert!(edges_inline.stdout.contains("Packet parse errors: 0"));
    assert!(!edges_inline.stdout.contains("Success rate:"));
    assert!(edges_inline.stdout.contains("malformed transport:"));
    assert!(edges_inline.stdout.contains("unsupported protocol payload"));
}

#[test]
fn linux_sll2_fixture_reconciles_and_preserves_bidirectional_flows_across_modes() {
    let inline = run_fixture_with_options("linux-sll2.pcap", false, true, true);
    let pipeline = run_fixture_with_options("linux-sll2.pcap", true, false, true);
    assert_accounting("linux-sll2.pcap", &inline, false);
    assert_accounting("linux-sll2.pcap", &pipeline, true);
    assert_eq!(inline.flows.len(), 3);
    assert_eq!(flow_facts(&inline.flows), flow_facts(&pipeline.flows));
    for flow in &inline.flows {
        assert_eq!(flow["packets_a_to_b"], 1);
        assert_eq!(flow["packets_b_to_a"], 1);
        assert_eq!(flow["packets_total"], 2);
    }
    assert!(inline.stdout.contains("Linux SLL2"));
    assert!(inline.stdout.contains("Interface:   16909060"));
    assert!(inline.stdout.contains("Packet Type: outgoing (4)"));
    assert!(inline.stdout.contains("VLAN:100/200"));
    assert!(inline.stdout.contains("IPv6:"));
}

#[test]
fn anomaly_fixtures_emit_versioned_inline_alerts_and_reject_pipeline_mode() {
    let scan_inline = run_fixture("port-scan.pcap", false, false);
    assert_accounting("port-scan.pcap", &scan_inline, false);
    assert_alert_count(&scan_inline, "port_scan", 1);
    assert_pipeline_anomalies_rejected("port-scan.pcap");
    assert!(
        scan_inline.alerts[0]["description"]
            .as_str()
            .unwrap()
            .contains("4 ports")
    );
    assert_eq!(scan_inline.alerts[0]["schema_version"], 1);
    assert!(scan_inline.alerts[0]["ts"].as_f64().is_some());
    assert_eq!(scan_inline.alerts[0]["kind"], "port_scan");
    assert_eq!(scan_inline.alerts[0]["source_ip"], "192.0.2.50");
    assert!(scan_inline.alerts[0]["target_ip"].is_null());
    assert_eq!(scan_inline.alerts[0]["window_secs"], 10.0);
    assert_eq!(scan_inline.alerts[0]["thresholds"]["unique_ports"], 4);
    assert_eq!(scan_inline.alerts[0]["observed"]["unique_ports"], 4);

    let flood_inline = run_fixture("syn-flood.pcap", false, false);
    assert_accounting("syn-flood.pcap", &flood_inline, false);
    assert_alert_count(&flood_inline, "syn_flood", 1);
    assert_pipeline_anomalies_rejected("syn-flood.pcap");
    assert!(
        flood_inline.alerts[0]["description"]
            .as_str()
            .unwrap()
            .contains("8 syns, 8 sources")
    );
    assert_eq!(flood_inline.alerts[0]["schema_version"], 1);
    assert_eq!(flood_inline.alerts[0]["kind"], "syn_flood");
    assert!(flood_inline.alerts[0]["source_ip"].is_null());
    assert_eq!(flood_inline.alerts[0]["target_ip"], "203.0.113.200");
    assert_eq!(flood_inline.alerts[0]["target_port"], 443);
    assert_eq!(flood_inline.alerts[0]["window_secs"], 5.0);
    assert_eq!(flood_inline.alerts[0]["thresholds"]["syn_count"], 8);
    assert_eq!(flood_inline.alerts[0]["observed"]["unique_sources"], 8);
}

#[test]
fn expired_flow_csv_reopens_known_layouts_and_rejects_unknown_headers() {
    let temp_dir = TempRunDir::new("expired-flow-csv");
    let summary_path = temp_dir.file("summary.json");
    let append_expired_flow = |path: &Path| {
        Command::new(env!("CARGO_BIN_EXE_netscope"))
            .arg("--read-pcap")
            .arg(fixture_path("normal.pcap"))
            .args(["--quiet", "--no-anomalies", "--max-flows", "1"])
            .arg("--expired-flows-csv")
            .arg(path)
            .arg("--summary-json")
            .arg(&summary_path)
            .output()
            .expect("netscope should run")
    };

    let fresh_path = temp_dir.file("fresh.csv");
    assert!(append_expired_flow(&fresh_path).status.success());
    let fresh = std::fs::read_to_string(&fresh_path).unwrap();
    let current_header = fresh.lines().next().unwrap();
    let (legacy_header, _) = current_header.split_once(",tls_sni,").unwrap();

    for (label, header, columns) in [
        ("current", format!("{current_header}\n"), 35),
        ("bom", format!("\u{feff}{current_header}\r\n"), 35),
        ("legacy", format!("{legacy_header}\n"), 25),
    ] {
        let path = temp_dir.file(&format!("{label}.csv"));
        std::fs::write(&path, &header).unwrap();
        let output = append_expired_flow(&path);
        assert!(output.status.success(), "{label}: {:?}", output.stderr);
        let csv = std::fs::read_to_string(&path).unwrap();
        let row = csv.strip_prefix(&header).unwrap();
        assert_eq!(row.lines().count(), 1);
        assert_eq!(row.trim_end().split(',').count(), columns, "{label}");
    }

    let unknown = temp_dir.file("unknown.csv");
    let original = "ts,reason,unknown\n1,timeout,existing\n";
    std::fs::write(&unknown, original).unwrap();
    assert!(!append_expired_flow(&unknown).status.success());
    assert_eq!(std::fs::read_to_string(&unknown).unwrap(), original);
    let summary: Value = serde_json::from_slice(&std::fs::read(summary_path).unwrap()).unwrap();
    assert!(
        summary["output_errors"][0]
            .as_str()
            .unwrap()
            .contains("unrecognized expired-flow CSV header")
    );
}

#[test]
fn non_transport_frames_advance_the_anomaly_window() {
    let fixture = std::fs::read(fixture_path("port-scan.pcap")).expect("fixture should exist");
    let mut records = Vec::new();
    let mut offset = 24; // classic PCAP global header
    for _ in 0..4 {
        let captured_len =
            u32::from_le_bytes(fixture[offset + 8..offset + 12].try_into().unwrap()) as usize;
        let end = offset + 16 + captured_len;
        records.push(&fixture[offset..end]);
        offset = end;
    }
    let first_second = u32::from_le_bytes(records[0][..4].try_into().unwrap());
    let temp_dir = TempRunDir::new("anomaly-watermark");

    for (label, malformed) in [("unsupported", false), ("malformed", true)] {
        let mut future_record = records[0].to_vec();
        future_record[..4].copy_from_slice(&(first_second + 100).to_le_bytes());
        if malformed {
            future_record[8..12].copy_from_slice(&10u32.to_le_bytes());
            future_record.truncate(16 + 10); // incomplete Ethernet header
        } else {
            future_record[28..30].copy_from_slice(&0x9999u16.to_be_bytes());
        }

        let mut pcap = fixture[..24].to_vec();
        for record in records.iter().take(3) {
            pcap.extend_from_slice(record);
        }
        pcap.extend_from_slice(&future_record);
        pcap.extend_from_slice(records[3]); // older fourth SYN would cross the threshold

        let pcap_path = temp_dir.file(&format!("{label}.pcap"));
        let alert_path = temp_dir.file(&format!("{label}-alerts.jsonl"));
        let summary_path = temp_dir.file(&format!("{label}-summary.json"));
        std::fs::write(&pcap_path, pcap).expect("test PCAP should be written");
        let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
            .arg("--read-pcap")
            .arg(&pcap_path)
            .arg("--config")
            .arg(Path::new(REPO_ROOT).join("examples/anomaly-demo.toml"))
            .arg("--quiet")
            .arg("--alerts-jsonl")
            .arg(&alert_path)
            .arg("--summary-json")
            .arg(&summary_path)
            .output()
            .expect("netscope should run the timestamp regression fixture");
        assert!(
            output.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&alert_path).unwrap(),
            "",
            "{label} frame should expire older scan observations"
        );

        let summary: Value =
            serde_json::from_slice(&std::fs::read(&summary_path).unwrap()).unwrap();
        assert_eq!(summary["frames_read"], 5);
        assert_eq!(summary["alerts_emitted"], 0);
        assert_eq!(summary["packet_parse_errors"], u64::from(malformed));
        assert_eq!(summary["unsupported_packets"], u64::from(!malformed));
    }
}

#[test]
fn capacity_reclaims_idle_flows_before_evicting_active_ones() {
    let dir = TempRunDir::new("flow-capacity");
    let mut fixture = pcap::Capture::from_file(fixture_path("port-scan.pcap")).unwrap();
    let mut capture = fixture.savefile(dir.file("input.pcap")).unwrap();
    let packets: Vec<_> = (0..3)
        .map(|_| {
            let p = fixture.next_packet().unwrap();
            (*p.header, p.data.to_vec())
        })
        .collect();
    // Refresh port 21 at the front of the clock. Only port 22 is idle when 23 arrives.
    for (index, micros) in [(0, 0), (1, 500_000), (0, 800_000), (2, 1_600_000)] {
        let (header, data) = &packets[index];
        let mut header = *header;
        header.ts.tv_sec += micros / 1_000_000;
        header.ts.tv_usec = (micros % 1_000_000) as _;
        capture.write(&pcap::Packet::new(&header, data));
    }
    drop(capture);

    for config in [
        "",
        "[analysis]\nrtt=false\nretrans=false\nout_of_order=false\n[pipeline]\nchannel_capacity=1\n",
    ] {
        std::fs::write(dir.file("config.toml"), config).unwrap();
        for args in [&[][..], &["--pipeline", "--workers", "1"]] {
            for limit in ["2", "3", "0"] {
                let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
                    .current_dir(&dir.0)
                    .args([
                        "--read-pcap",
                        "input.pcap",
                        "--quiet",
                        "--config",
                        "config.toml",
                        "--flow-timeout-s",
                        "1",
                        "--max-flows",
                        limit,
                        "--export-json",
                        "flows.json",
                        "--summary-json",
                        "summary.json",
                        "--expired-flows-jsonl",
                        "expired.jsonl",
                    ])
                    .args(args)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let read = |name| std::fs::read(dir.file(name)).unwrap();
                let summary: Value = serde_json::from_slice(&read("summary.json")).unwrap();
                assert_eq!(summary["flows_created"], 3);
                assert_eq!(summary["flows_expired"], 1);
                assert_eq!(summary["flows_evicted"], 0);
                let mut flows: Vec<Value> = serde_json::from_slice(&read("flows.json")).unwrap();
                flows.sort_by_key(|f| f["endpoint_b"]["port"].as_u64());
                assert_eq!(flows.len(), 2);
                assert_eq!(flows[0]["endpoint_b"]["port"], 21);
                assert_eq!(flows[0]["packets_total"], 2);
                assert_eq!(flows[1]["endpoint_b"]["port"], 23);
                assert_eq!(flows[1]["packets_total"], 1);
                // A single JSON value also rules out extra removal records.
                let removed: Value = serde_json::from_slice(&read("expired.jsonl")).unwrap();
                assert_eq!(removed["endpoint_b"]["port"], 22);
                assert_eq!(removed["reason"], "timeout");
                std::fs::remove_file(dir.file("expired.jsonl")).unwrap();
            }
        }
    }
}

#[test]
fn capture_time_checkpoints_expire_idle_shards_in_input_order() {
    let dir = TempRunDir::new("ordered-flow-expiry");
    let input = dir.file("input.pcap");
    let mut fixture = pcap::Capture::from_file(fixture_path("port-scan.pcap")).unwrap();
    let mut capture = fixture.savefile(&input).unwrap();
    let packet = fixture.next_packet().unwrap();
    let mut frame = packet.data.to_vec();
    let mut header = *packet.header;
    let mut write = |sec, usec, port: u16| {
        header.ts.tv_sec = sec;
        header.ts.tv_usec = usec;
        frame[36..38].copy_from_slice(&port.to_be_bytes());
        capture.write(&pcap::Packet::new(&header, &frame));
    };
    for port in 1..=32 {
        write(1, 0, port);
    }
    // At the exact timeout all original tuples are still active.
    write(61, 0, 33);
    // Reuse one old tuple, then deliver older frames for the other expired tuples.
    write(121, 0, 1);
    for port in 2..=32 {
        write(2, 0, port);
    }
    // The last half-second crosses port 33's timeout without a periodic sweep.
    write(121, 500_000, 1);
    capture.flush().unwrap();
    drop(capture);
    std::fs::write(
        dir.file("config.toml"),
        "[pipeline]\nchannel_capacity = 1\n",
    )
    .unwrap();

    for args in [
        &[][..],
        &["--pipeline", "--workers", "1"],
        &["--pipeline", "--workers", "4"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
            .current_dir(&dir.0)
            .args([
                "--read-pcap",
                "input.pcap",
                "--quiet",
                "--config",
                "config.toml",
                "--export-json",
                "flows.json",
                "--summary-json",
                "summary.json",
                "--expired-flows-jsonl",
                "expired.jsonl",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let read_json = |name| -> Value {
            serde_json::from_slice(&std::fs::read(dir.file(name)).unwrap()).unwrap()
        };
        let summary = read_json("summary.json");
        assert_eq!(summary["flows_created"], 65);
        assert_eq!(summary["flows_expired"], 64);
        assert_eq!(summary["flows_evicted"], 0);
        let flows = read_json("flows.json");
        assert_eq!(flows.as_array().unwrap().len(), 1);
        assert_eq!(flows[0]["packets_total"], 2);
        let expired = std::fs::read_to_string(dir.file("expired.jsonl")).unwrap();
        assert_eq!(expired.lines().count(), 64);
        std::fs::remove_file(dir.file("expired.jsonl")).unwrap();
    }
}

#[test]
fn failed_json_export_still_writes_requested_csv() {
    let dir = TempRunDir::new("export-errors");
    for args in [&[][..], &["--pipeline", "--workers", "2"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
            .current_dir(&dir.0)
            .arg("--read-pcap")
            .arg(fixture_path("normal.pcap"))
            .args([
                "--quiet",
                "--export-json",
                "missing/flows.json",
                "--export-csv",
                "flows.csv",
                "--summary-json",
                "summary.json",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let summary: Value =
            serde_json::from_slice(&std::fs::read(dir.file("summary.json")).unwrap()).unwrap();
        assert_eq!(summary["status"], "failed");
        assert!(
            summary["output_errors"][0]
                .as_str()
                .unwrap()
                .contains("flow JSON export")
        );
        assert!(
            std::fs::read_to_string(dir.file("flows.csv"))
                .unwrap()
                .lines()
                .count()
                > 1
        );
        std::fs::remove_file(dir.file("flows.csv")).unwrap();
    }
}

#[test]
fn terminal_packet_output_matches_effective_settings() {
    let dir = TempRunDir::new("packet-output");
    let summary = dir.file("summary.json");
    for workers in ["0", "2"] {
        for verbosity in ["", "-v", "-vv"] {
            for quiet in ["--quiet", "--no-quiet"] {
                for hex in ["", "--no-hex-dump", "--hex-dump"] {
                    let flags = ["--workers", workers, verbosity, quiet, hex];
                    let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
                        .arg("--read-pcap")
                        .arg(fixture_path("normal.pcap"))
                        .args(["--filter", "udp port 53", "--summary-json"])
                        .arg(&summary)
                        .args(flags.iter().filter(|arg| !arg.is_empty()))
                        .output()
                        .unwrap();
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    assert!(output.status.success(), "{flags:?} {stderr}");
                    let report: Value =
                        serde_json::from_slice(&std::fs::read(&summary).unwrap()).unwrap();
                    let settings = &report["effective_config"]["output"];
                    let packets = workers == "0" && quiet == "--no-quiet";
                    let detail = packets && (verbosity == "-vv" || hex == "--hex-dump");
                    let bytes = detail && hex != "--no-hex-dump";
                    assert_eq!(settings["quiet"], !packets, "{flags:?}");
                    assert_eq!(settings["hex_dump"], bytes, "{flags:?}");
                    assert_eq!(
                        stdout.lines().filter(|line| line.starts_with('#')).count(),
                        if packets { 2 } else { 0 },
                        "{flags:?}"
                    );
                    assert_eq!(stdout.contains("www.example.test"), packets, "{flags:?}");
                    assert_eq!(stdout.contains("  Link:"), detail, "{flags:?}");
                    assert_eq!(
                        stdout.matches("Hex Dump (").count(),
                        if bytes { 2 } else { 0 },
                        "{flags:?}"
                    );
                    assert_eq!(stdout.contains("    0000  "), bytes, "{flags:?}");
                    assert!(stdout.contains("Capture complete"), "{flags:?}");
                    if workers == "2" && (quiet == "--no-quiet" || hex == "--hex-dump") {
                        assert!(stderr.contains("summary-only"), "{flags:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn malformed_frames_advance_dns_time_between_checkpoints() {
    let dir = TempRunDir::new("dns-watermark");
    let mut fixture = pcap::Capture::from_file(fixture_path("normal.pcap")).unwrap();
    let mut capture = fixture.savefile(dir.file("input.pcap")).unwrap();
    for _ in 0..6 {
        fixture.next_packet().unwrap();
    }
    let mut write = |sec, usec, packet: &pcap::Packet<'_>, data: &[u8]| {
        let mut header = *packet.header;
        header.ts.tv_sec = sec;
        header.ts.tv_usec = usec;
        header.caplen = data.len() as u32;
        capture.write(&pcap::Packet::new(&header, data));
    };
    let query = fixture.next_packet().unwrap();
    write(100, 0, &query, query.data);
    // The first truncated frame triggers a checkpoint. The next crosses the
    // query deadline only 200 ms later, before another checkpoint is due.
    write(104, 900_000, &query, &query.data[..1]);
    write(105, 100_000, &query, &query.data[..1]);
    let reply = fixture.next_packet().unwrap();
    write(100, 250_000, &reply, reply.data);
    drop(capture);

    for args in [&[][..], &["--pipeline", "--workers", "2"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_netscope"))
            .current_dir(&dir.0)
            .args([
                "--read-pcap",
                "input.pcap",
                "--quiet",
                "--export-json",
                "flows.json",
                "--summary-json",
                "summary.json",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let read_json = |name| -> Value {
            serde_json::from_slice(&std::fs::read(dir.file(name)).unwrap()).unwrap()
        };
        assert_eq!(read_json("summary.json")["packet_parse_errors"], 2);
        let flows = read_json("flows.json");
        assert_eq!(flows[0]["duration_secs"], 0.25);
        assert_eq!(flows[0]["dns"]["unanswered_queries"], 1);
        assert_eq!(flows[0]["dns"]["matched_responses"], 0);
    }
}
