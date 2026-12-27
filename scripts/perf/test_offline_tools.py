"""Offline benchmark metadata, repetition handling and profiler cleanup."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import profile_offline
import repeat_scenarios
import run_offline


@patch.object(sys, "platform", "linux")
class LinuxMetadataTests(unittest.TestCase):
    def test_cpu_model_skips_logical_processor_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cpuinfo = Path(directory) / "cpuinfo"
            cpuinfo.write_text("processor\t: 0\nmodel\t: 85\nmodel name\t: Example CPU\n")
            self.assertEqual(run_offline._cpu_model(cpuinfo), "Example CPU")
            cpuinfo.write_text("processor : 0\nprocessor : 1\nHardware : Example SoC\n")
            self.assertEqual(run_offline._cpu_model(cpuinfo), "Example SoC")
            cpuinfo.write_text("Processor : ARMv7 Processor rev 5\nprocessor : 0\n")
            self.assertEqual(run_offline._cpu_model(cpuinfo), "ARMv7 Processor rev 5")
            cpuinfo.write_text("processor : 0\nprocessor : 1\n")
            with patch("run_offline.platform.processor", return_value=""):
                self.assertIsNone(run_offline._cpu_model(cpuinfo))

    def test_power_supply_types_and_governor(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertIsNone(run_offline._power_state(root)["source"])
            for name, kind in (("AC", "Mains"), ("BAT0", "Battery"), ("BAT1", "Battery")):
                supply = root / "class/power_supply" / name
                supply.mkdir(parents=True)
                (supply / "type").write_text(kind + "\n")
            governor = root / "devices/system/cpu/cpu0/cpufreq/scaling_governor"
            governor.parent.mkdir(parents=True)
            governor.write_text("powersave\n")
            state = run_offline._power_state(root)
            self.assertEqual(state["source"], "Battery, Mains")
            self.assertEqual(state["cpu_governor"], "powersave")


class OfflineRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def fake_build(self, module):
        source = {"commit": "test", "source_tree_sha256": "test", "dirty": False}
        return patch.multiple(
            module, git_source_state=Mock(return_value=source),
            save_source_snapshot=Mock(return_value={}), build_release=Mock(return_value=Path(__file__)),
        )

    def test_resource_adapters_preserve_rss_units(self) -> None:
        mac = " 1.20 real  0.35 user  0.05 sys\n 2048  maximum resident set size\n"
        linux = "User time (seconds): 0.35\nSystem time (seconds): 0.05\nMaximum resident set size (kbytes): 2\n"
        for text, adapter in ((mac, "macos-bsd-time-l"), (linux, "linux-gnu-time-v")):
            with self.subTest(adapter=adapter):
                readings = run_offline.parse_time_output(text, adapter)
                self.assertEqual(readings["peak_rss_bytes"], 2048)
                self.assertEqual(readings["user_cpu_seconds"], 0.35)
                self.assertEqual(readings["system_cpu_seconds"], 0.05)

    def test_dashboard_repetitions_and_supplemental_batch(self) -> None:
        def fake_task(task, *, phase, repetition, config_path, port, manifest, output_root, **kwargs):
            if task["dashboard"]:
                self.assertIn(f"port = {port}\n", config_path.read_text())
            else:
                self.assertIsNone(port)
            return {
                "run_id": f"{task['scenario_id']}-{phase}-{repetition}",
                "scenario_id": task["scenario_id"], "phase": phase, "repetition": repetition,
                "mode": task["mode"], "requested_workers": task["workers"], "workload": manifest,
                "dashboard_enabled": task["dashboard"], "anomaly_detection_enabled": task["anomalies"],
                "config_path": str(config_path.relative_to(output_root)),
                "metrics": {"packet_throughput_per_second": 1, "peak_rss_mib": 1},
                "run_summary": {"flows_created": 0 if phase == "warmup" else 1},
            }

        # The first repeat can get the same ephemeral port as the saved config.
        ports = Mock(side_effect=[4321] * 8 + list(range(4322, 4328)))
        mocks = dict(
            _run_task=fake_task, collect_environment=Mock(return_value={}), write_report=Mock(),
            reserve_local_port=ports, time_adapter=Mock(return_value=([], "test")),
        )
        baseline, batch = self.root / "baseline", self.root / "batch"
        args = ["run", "--output-dir", str(baseline), "--dashboard", "--warmups", "2",
                "--packets", "1", "--dashboard-packets", "2"]
        with self.fake_build(run_offline), patch.object(sys, "argv", args), patch("builtins.print"), \
             patch.multiple(run_offline, WORKLOADS=["high-cardinality"], command_output=Mock(return_value="test"), **mocks):
            self.assertEqual(run_offline.main(), 0)
        self.assertEqual(ports.call_count, 7)
        scenario = "high-cardinality-dashboard-websocket-pipeline-w4-n2"
        rows = json.loads((baseline / "results.json").read_text())["records"]
        rows = [row for row in rows if row["scenario_id"] == scenario]
        self.assertEqual([row["repetition"] for row in rows], [1, 2, 1, 2, 3, 4, 5])

        args = ["repeat", "--baseline", str(baseline), "--output-dir", str(batch),
                "--scenario-id", scenario, "--warmups", "2"]
        with patch.object(sys, "argv", args), patch("builtins.print"), patch.multiple(repeat_scenarios, **mocks):
            self.assertEqual(repeat_scenarios.main(), 0)
        self.assertEqual(ports.call_count, 14)
        rows = json.loads((batch / "repeat-records.json").read_text())["records"]
        self.assertEqual([row["repetition"] for row in rows], list(range(6, 13)))
        self.assertEqual([row["phase"] for row in rows], ["warmup"] * 2 + ["measured"] * 5)

    def test_profiler_failure_or_capture_timeout_kills_and_reaps_capture(self) -> None:
        for platform, name, error in (
            ("linux", "launch", FileNotFoundError()),
            ("darwin", "profiler", subprocess.TimeoutExpired("sample", 1)),
            ("linux", "capture", subprocess.TimeoutExpired("netscope", 1)),
        ):
            args = ["profile", "--output-dir", str(self.root / name), "--packets", "1"]
            app = Mock(pid=123, poll=Mock(return_value=None))
            run = Mock(side_effect=error)
            if name == "capture":
                run = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
                app.wait.side_effect = [error, -9]
            with self.subTest(name=name), self.fake_build(profile_offline), patch.multiple(sys, argv=args, platform=platform), \
                 patch.multiple(subprocess, Popen=Mock(return_value=app), run=run):
                with self.assertRaises(type(error)):
                    profile_offline.main()
                self.assertEqual(app.method_calls[-2:], [call.kill(), call.wait()])


if __name__ == "__main__":
    unittest.main()
