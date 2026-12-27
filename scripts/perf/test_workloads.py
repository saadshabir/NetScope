"""Verify benchmark packet checksums and reproducibility of the smoke PCAPs."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import struct
import tempfile
import unittest
from pathlib import Path

from workloads import BASE_TIMESTAMP, ROOT, _make_packet, _payload, generate_workload


def checksum_valid(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


class WorkloadChecksumTests(unittest.TestCase):
    def test_payload_wraps_at_byte_boundaries(self) -> None:
        for ident in (0, 1, 255, 256, 65535, 65536):
            for length in (0, 1, 255, 256, 257, 1472):
                with self.subTest(ident=ident, length=length):
                    expected = bytes((ident + offset) & 0xFF for offset in range(length))
                    self.assertEqual(_payload(ident, length), expected)

    def test_generated_protocol_checksums(self) -> None:
        seen: set[int] = set()
        for workload, count in (("steady-flow", 1), ("high-cardinality", 1), ("analysis-heavy", 1), ("mixed", 300)):
            rng = random.Random(123)
            for index in range(count):
                frame, _, _ = _make_packet(workload, index, count, rng)
                ip = frame[14:]
                header_len = (ip[0] & 0x0F) * 4
                self.assertTrue(checksum_valid(ip[:header_len]))
                segment = ip[header_len:]
                protocol = ip[9]
                if protocol == 1:
                    self.assertTrue(checksum_valid(segment))
                else:
                    pseudo_header = (
                        ipaddress.IPv4Address(ip[12:16]).packed
                        + ipaddress.IPv4Address(ip[16:20]).packed
                        + struct.pack("!BBH", 0, protocol, len(segment))
                    )
                    self.assertTrue(checksum_valid(pseudo_header + segment))
                seen.add(protocol)
        self.assertEqual(seen, {1, 6, 17})


class SmokeWorkloadTests(unittest.TestCase):
    def test_custom_spacing_changes_only_record_times(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            default = Path(directory) / "default.pcap"
            spaced = Path(directory) / "spaced.pcap"
            generate_workload("high-cardinality", 3, default)
            manifest = generate_workload("high-cardinality", 3, spaced, spacing_us=1_250_000)
            self.assertEqual(manifest["timestamp_spacing_microseconds"], 1_250_000)
            before, after = default.read_bytes(), spaced.read_bytes()
            offset = 24
            for i in range(3):
                seconds, micros, length, _ = struct.unpack_from("<IIII", after, offset)
                self.assertEqual((seconds - manifest["timestamp_start_unix_seconds"], micros),
                                 divmod(i * 1_250_000, 1_000_000))
                end = offset + 16 + length
                self.assertEqual(before[offset + 8:end], after[offset + 8:end])
                offset = end

    def test_spacing_respects_signed_pcap_seconds(self) -> None:
        rollover_spacing_us = (2**31 - BASE_TIMESTAMP) * 1_000_000
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "boundary.pcap"
            manifest = generate_workload("steady-flow", 2, trace, spacing_us=rollover_spacing_us - 1)
            self.assertEqual(manifest["timestamp_end_unix_seconds"], 2_147_483_647.999999)
            with self.assertRaises(ValueError):
                generate_workload("steady-flow", 2, trace, spacing_us=rollover_spacing_us)

    def test_smoke_workloads_match_tracked_manifests(self) -> None:
        reference_dir = ROOT / "docs" / "benchmarks" / "workloads-10k-smoke"
        packet_count = 10_000
        with tempfile.TemporaryDirectory() as directory:
            for workload in ("steady-flow", "high-cardinality", "mixed", "analysis-heavy"):
                with self.subTest(workload=workload):
                    trace = Path(directory) / f"{workload}-{packet_count}.pcap"
                    manifest_name = f"{trace.name}.manifest.json"
                    expected = json.loads((reference_dir / manifest_name).read_text())
                    generate_workload(workload, packet_count, trace)
                    self.assertEqual(
                        hashlib.sha256(trace.read_bytes()).hexdigest(),
                        expected["pcap_sha256"],
                    )
                    self.assertEqual(
                        json.loads(trace.with_name(manifest_name).read_text()),
                        expected,
                    )


if __name__ == "__main__":
    unittest.main()
