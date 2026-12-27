use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::{Command, Output};

pub fn run_netscope(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_netscope"))
        .args(args)
        .output()
        .expect("failed to run netscope binary")
}

pub fn rotation_command(
    input: impl AsRef<Path>,
    base: impl AsRef<Path>,
    max_files: u32,
) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_netscope"));
    cmd.arg("--read-pcap")
        .arg(input.as_ref())
        .arg("--write-pcap")
        .arg(base.as_ref())
        .args(["--write-pcap-rotate-mb", "1", "--write-pcap-max-files"])
        .arg(max_files.to_string());
    cmd
}

// Classic little-endian PCAP with one second between successive frames.
pub fn write_pcap(path: &Path, linktype: u32, packet: &[u8], packet_count: u32, ts_usec: u32) {
    let mut file = BufWriter::new(File::create(path).expect("failed to create input pcap"));
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    header.extend_from_slice(&2u16.to_le_bytes()); // major
    header.extend_from_slice(&4u16.to_le_bytes()); // minor
    header.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    header.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    header.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    header.extend_from_slice(&linktype.to_le_bytes());
    file.write_all(&header)
        .expect("failed to write pcap header");

    let len = u32::try_from(packet.len()).unwrap();
    for ts_sec in 1..=packet_count {
        for field in [ts_sec, ts_usec, len, len] {
            file.write_all(&field.to_le_bytes())
                .expect("failed to write record header");
        }
        file.write_all(packet)
            .expect("failed to write packet payload");
    }
    file.flush().expect("failed to flush input pcap");
}
