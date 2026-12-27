"""Guard the live runner's rate and input-reconciliation decisions."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import Mock, patch

from live_capture import (
    check_linux_environment,
    classify_run,
    packet_command_prefix,
    parse_args,
    parse_time_output,
    pcap_records_and_tcp_sequences,
    process_group_options,
    run_one,
    verify_forwarding_disabled,
    write_report,
)
from run_offline import time_adapter
from workloads import generate_workload


def complete_record(rate: float, *, captured: int = 100) -> dict:
    return {
        "target_rate_pps": 100_000,
        "repetition": 1,
        "tcpreplay": {
            "reported_packet_count": 100,
            "reported_packets_per_second": rate,
            "failed_packets": 0,
        },
        "tcpreplay_exit_code": 0,
        "netscope_exit_code": 0,
        "netscope_summary": {
            "status": "success" if captured == 100 else "interrupted",
            "frames_read": captured,
            "worker_processed_frames": captured,
            "kernel_drops": 0,
            "interface_drops": 0,
            "dispatch_drops": 0,
            "worker_failures": 0,
        },
        "interface_counter_deltas": {"capture_rx_dropped": 0, "sender_tx_dropped": 0},
        "identifier_reconciliation": {
            "pcap_records": captured,
            "tcp_sequence_count": captured,
            "missing_sequence_ids": 100 - captured,
            "unexpected_sequence_packets": 0,
            "duplicate_sequence_ids": 0,
        },
    }


class LinuxEnvironmentTests(unittest.TestCase):
    def test_time_file_reports_missing_readings_and_retains_raw_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "netscope.time.txt"
            self.assertEqual(parse_time_output(path), {
                "user_cpu_seconds": None, "system_cpu_seconds": None,
                "peak_rss_bytes": None, "wall_seconds_reported_by_time": None,
            })
            raw = ("User time (seconds): 0.05\nSystem time (seconds): 0.02\n"
                   "Elapsed (wall clock) time (h:mm:ss or m:ss): 1:02.30\n"
                   "Maximum resident set size (kbytes): 123\n")
            path.write_text(raw)
            self.assertEqual(parse_time_output(path), {
                "user_cpu_seconds": 0.05, "system_cpu_seconds": 0.02,
                "peak_rss_bytes": 123 * 1024, "wall_seconds_reported_by_time": 62.3, "raw": raw,
            })

    def test_non_root_commands_drop_identity_before_opening_outputs(self) -> None:
        with patch("live_capture.os.geteuid", return_value=1001), \
             patch("live_capture.os.getegid", return_value=1002), \
             patch("live_capture.os.getgroups", return_value=[1002, 44]), \
             patch("live_capture.shutil.which", return_value="/usr/bin/sudo"), \
             patch("live_capture.Path.is_file", return_value=True), \
             patch("live_capture.subprocess.run", return_value=Mock(returncode=0)) as probe:
            prefix = packet_command_prefix()
        self.assertEqual(prefix, [
            "sudo", "-n", "/usr/bin/setpriv",
            "--reuid=1001", "--regid=1002", "--groups=1002,44",
            "--bounding-set=-all,+net_raw", "--inh-caps=-all,+net_raw",
            "--ambient-caps=-all,+net_raw", "--no-new-privs", "--",
        ])
        self.assertEqual(probe.call_args.args[0], [*prefix, "/usr/bin/true"])

        def finished_process(output: bytes) -> Mock:
            process = Mock(stdout=io.BytesIO(output))
            process.poll.return_value = process.wait.return_value = 0
            return process

        replay = finished_process(b"Successful packets: 100\nRated: 100000 pps\n")
        capture = finished_process(b"")
        stats = {"available": True, "rx": {"dropped": 0}, "tx": {"dropped": 0}}
        with tempfile.TemporaryDirectory() as directory, \
             patch("live_capture.sys.argv", ["live_capture.py", "--output-dir", directory]), \
             patch("live_capture.interface_stats", return_value=stats), \
             patch("live_capture.verify_forwarding_disabled", return_value={}), \
             patch("live_capture.subprocess.Popen", side_effect=[capture, replay]) as launch, \
             patch("live_capture.wait_for_ready", return_value={}) as ready:
            output = Path(directory)
            trace = output / "trace.pcap"
            manifest = generate_workload("steady-flow", 100, trace)

            def write_outputs(*_args: object) -> dict:
                command = launch.call_args.args[0]
                summary = Path(command[command.index("--summary-json") + 1])
                pcap = Path(command[command.index("--write-pcap") + 1])
                summary.touch(mode=0o600)
                pcap.touch(mode=0o600)
                summary.write_text(json.dumps(complete_record(100_000)["netscope_summary"]))
                pcap.write_bytes(trace.read_bytes())
                return {}

            ready.side_effect = write_outputs
            result = run_one(
                output_dir=output, run_id="trial", target_rate=100_000, repetition=1,
                packet_count=100, args=parse_args(), privilege_prefix=prefix,
                binary=output / "netscope", trace=trace, trace_hash=manifest["pcap_sha256"],
            )
        self.assertEqual(result["classification"], "zero_observed_loss")
        self.assertEqual(result["captured_pcap"]["sha256"], manifest["pcap_sha256"])
        self.assertEqual(result["identifier_reconciliation"]["unique_valid_sequence_ids"], 100)
        self.assertEqual(launch.call_count, 2)
        for call, command in zip(launch.call_args_list, ("/usr/bin/time", "tcpreplay")):
            self.assertEqual(call.args[0][:len(prefix) + 1], [*prefix, command])
            for key, value in process_group_options().items():
                self.assertEqual(call.kwargs[key], value)
                self.assertEqual(probe.call_args.kwargs[key], value)

    def test_failed_capability_probe_never_falls_back_to_root(self) -> None:
        with patch("live_capture.os.geteuid", return_value=1001), \
             patch("live_capture.os.getgroups", return_value=[]), \
             patch("live_capture.shutil.which", return_value="/usr/bin/sudo"), \
             patch("live_capture.Path.is_file", return_value=True), \
             patch("live_capture.subprocess.run", return_value=Mock(returncode=1)) as probe:
            with self.assertRaisesRegex(RuntimeError, "CAP_NET_RAW"):
                packet_command_prefix()
        probe.assert_called_once()
        self.assertIn("--clear-groups", probe.call_args.args[0])

    def test_both_runners_accept_ubuntu_gnu_time_version(self) -> None:
        states = {
            "tx": {"available": True, "flags": ["UP"], "kind": "veth", "ifindex": 1, "iflink": 2, "address": "02:00:00:00:00:02"},
            "rx": {"available": True, "flags": ["UP"], "kind": "veth", "ifindex": 2, "iflink": 1, "address": "02:00:00:00:00:01"},
        }
        for version in ("GNU time 1.9", "time (GNU Time) UNKNOWN"):
            with self.subTest(version=version), \
                 patch("run_offline.sys.platform", "linux"), \
                 patch("run_offline.Path.is_file", return_value=True), \
                 patch("run_offline.command_output", return_value=version):
                self.assertEqual(time_adapter(), (["/usr/bin/time", "-v", "-o"], "linux-gnu-time-v"))
            with self.subTest(version=version), \
                 patch("live_capture.platform.system", return_value="Linux"), \
                 patch("live_capture.shutil.which", side_effect=lambda name: name), \
                 patch("live_capture.Path.is_file", return_value=True), \
                 patch("live_capture.command_output", return_value=version), \
                 patch("live_capture.Path.read_text", return_value="0\n"), \
                 patch("live_capture.os.geteuid", return_value=0), \
                 patch("live_capture.interface_stats", side_effect=lambda name: states[name]):
                self.assertEqual(check_linux_environment(Namespace(tx_interface="tx", capture_interface="rx")), [])

    def test_forwarding_checks_fail_closed(self) -> None:
        for values in (["1"], ["0", "1"], ["0", ""], [OSError("missing")]):
            with self.subTest(values=values), patch.object(Path, "read_text", side_effect=values):
                with self.assertRaisesRegex(RuntimeError, "forwarding"):
                    verify_forwarding_disabled("rx")

    def test_linux_timer_rejects_non_gnu_time(self) -> None:
        with patch("run_offline.sys.platform", "linux"), \
             patch("run_offline.Path.is_file", return_value=True), \
             patch("run_offline.command_output", return_value="BSD time"):
            with self.assertRaisesRegex(RuntimeError, "no supported"):
                time_adapter()
        with patch("live_capture.platform.system", return_value="Linux"), \
             patch("live_capture.shutil.which", side_effect=lambda name: name), \
             patch("live_capture.Path.is_file", return_value=True), \
             patch("live_capture.command_output", return_value="BSD time"):
            with self.assertRaisesRegex(RuntimeError, "GNU /usr/bin/time"):
                check_linux_environment(Namespace(tx_interface="tx", capture_interface="rx"))


class LiveCaptureDecisionTests(unittest.TestCase):
    def test_small_tcpreplay_rate_shortfall_still_qualifies(self) -> None:
        record = complete_record(99_999.69)
        result, reasons = classify_run(record, 100, 100_000)
        self.assertEqual((result, reasons), ("zero_observed_loss", []))
        self.assertTrue(record["requested_rate_qualified"])

    def test_material_rate_shortfall_without_loss_is_inconclusive(self) -> None:
        record = complete_record(99_000)
        result, reasons = classify_run(record, 100, 100_000)
        self.assertEqual(result, "inconclusive")
        self.assertFalse(record["requested_rate_qualified"])
        self.assertTrue(any("below the 99.5% minimum" in reason for reason in reasons))

    def test_under_rate_loss_does_not_set_requested_rate_bracket(self) -> None:
        record = complete_record(99_000, captured=99)
        record["netscope_summary"]["kernel_drops"] = 1
        record["classification"], _ = classify_run(record, 100, 100_000)
        self.assertEqual(record["classification"], "loss_observed")
        self.assertFalse(record["requested_rate_qualified"])
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.md"
            write_report(
                report_path,
                {"status": "complete", "rates_pps": [100_000], "repetitions": 1, "runs": [record]},
            )
            report = report_path.read_text()
        self.assertIn("loss observed below or without a verified target rate", report)
        self.assertIn("No rate could be classified from the saved runs", report)

    def test_trace_preflight_detects_packet_excluded_by_fixed_filter(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "steady-flow.pcap"
            generate_workload("steady-flow", 4, trace)
            self.assertEqual(pcap_records_and_tcp_sequences(trace, 4)["live_filter_match_count"], 4)
            data = bytearray(trace.read_bytes())
            first_tcp_destination_port = 24 + 16 + 14 + 20 + 2
            data[first_tcp_destination_port : first_tcp_destination_port + 2] = b"\x00\x50"
            trace.write_bytes(data)
            self.assertEqual(pcap_records_and_tcp_sequences(trace, 4)["live_filter_match_count"], 3)


if __name__ == "__main__":
    unittest.main()
