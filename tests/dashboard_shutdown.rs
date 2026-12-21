#![cfg(feature = "dashboard")]

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio_tungstenite::tungstenite::client;

#[test]
fn final_partial_interval_publishes_the_alert_and_capture_total_before_exit() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_netscope"))
        .args(["--config", "examples/anomaly-demo.toml", "--read-pcap", "-"])
        .args(["--quiet", "--web", "--web-port", &addr.port().to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let pcap = include_bytes!("../examples/pcaps/port-scan.pcap");
    // Open the dashboard with only the classic PCAP header available.
    input.write_all(&pcap[..24]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match TcpStream::connect(addr) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline && child.try_wait().unwrap().is_none() => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("dashboard failed to start: {err}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (mut socket, _) = client(format!("ws://{addr}/ws"), stream).unwrap();
    let mut read = || {
        let message = socket
            .read()
            .expect("dashboard closed before sending the frame");
        serde_json::from_str::<serde_json::Value>(message.to_text().unwrap()).unwrap()
    };
    let hello = read();
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["sample_rate"], 1);

    // The first SYN triggers a regular tick. The remaining SYNs trigger
    // one alert and EOF before another one-second tick is due.
    std::thread::sleep(Duration::from_millis(1050));
    let first_end = 24 + 16 + u32::from_le_bytes(pcap[32..36].try_into().unwrap()) as usize;
    input.write_all(&pcap[24..first_end]).unwrap();
    let first = read();
    assert_eq!(first["tick"]["alerts_total"], 0);
    input.write_all(&pcap[first_end..]).unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let last = read();
    assert_eq!(last["type"], "frame");
    assert_eq!(last["frame_seq"], 1);
    assert_eq!(last["tick"]["alerts_total"], 1);
    assert_eq!(last["tick"]["packets"], 15);
    assert_eq!(last["alerts"].as_array().unwrap().len(), 1);
    assert_eq!(last["alerts"][0]["kind"], "port_scan");
}
