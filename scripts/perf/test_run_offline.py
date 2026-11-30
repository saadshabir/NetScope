"""Check cleanup of the timed program beneath the resource wrapper."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from run_offline import run_process, time_adapter


@unittest.skipUnless(os.name == "posix", "the supported resource timers run on POSIX")
class OfflineProcessTests(unittest.TestCase):
    def test_detached_child_holding_partial_output_cannot_extend_deadline(self) -> None:
        adapter, name = time_adapter()
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            # Closing the timer's process group cannot close this child's pipes.
            # Let it exit as soon as the test finishes, with a fallback for failures.
            child = (
                "import os, pathlib, sys, time\n"
                "directory = pathlib.Path(sys.argv[1])\n"
                "os.write(1, b'partial line')\n"
                "end = time.monotonic() + 5\n"
                "while directory.exists() and time.monotonic() < end: time.sleep(0.01)"
            )
            command = [
                sys.executable, "-c",
                "import subprocess, sys; subprocess.Popen(sys.argv[1:], start_new_session=True)",
                sys.executable, "-c", child, str(out),
            ]
            started = time.monotonic()
            with self.assertRaisesRegex(TimeoutError, "benchmark output remained open"):
                run_process(command, out, adapter, name, timeout=0.6, dashboard_port=1)
            self.assertLess(time.monotonic() - started, 2.5)
            self.assertEqual((out / "stdout.txt").read_bytes(), b"partial line")

    def test_timeout_and_probe_failure_stop_measured_children(self) -> None:
        adapter, name = time_adapter()
        for dashboard in (False, True):
            with self.subTest(dashboard=dashboard), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                started, finished = out / "started", out / "finished"
                command = [
                    sys.executable, "-c",
                    "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); "
                    "print('Web dashboard:', flush=True); time.sleep(1); pathlib.Path(sys.argv[2]).touch()",
                    str(started), str(finished),
                ]
                with patch("run_offline._dashboard_connect", side_effect=ConnectionError("probe failed")), \
                     self.assertRaises(ConnectionError if dashboard else TimeoutError):
                    run_process(command, out, adapter, name, timeout=0.6, dashboard_port=1 if dashboard else None)
                self.assertTrue(started.exists())
                time.sleep(1.1)
                self.assertFalse(finished.exists())


if __name__ == "__main__":
    unittest.main()
