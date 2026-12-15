import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.process_inspector import (
    DiagnosticSummary,
    ProcessInfo,
    ProcessInspector,
    ProcessInspectorError,
    ProcessNotFoundError,
)


class ProcessInspectorTests(unittest.TestCase):
    def test_reads_proc_status(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "42" / "status"
            status.parent.mkdir()
            status.write_text("Name:\ttest-worker\nState:\tS (sleeping)\nPid:\t42\nPPid:\t7\nVmRSS:\t1200 kB\nVmSize:\t5000 kB\n")
            inspector = ProcessInspector(directory)
            self.assertEqual(inspector.inspect(42), ProcessInfo(42, 7, "test-worker", "S (sleeping)", 1200, 5000))

    def test_missing_pid_is_meaningful(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ProcessNotFoundError):
                ProcessInspector(directory).inspect(99999)

    def test_invalid_pid_is_rejected(self):
        with self.assertRaises(ProcessInspectorError):
            ProcessInspector("/missing-proc").inspect("abc")

    def test_disappearing_process_is_skipped_during_listing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "1").mkdir()
            (root / "1" / "status").write_text("Name:\tinit\nState:\tS\nPid:\t1\nPPid:\t0\n")
            (root / "2").mkdir()  # no status file: simulates an exited process
            records = ProcessInspector(root).list_processes()
            self.assertEqual([record.pid for record in records], [1])

    def test_zombie_state_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "8" / "status"
            status.parent.mkdir()
            status.write_text("Name:\tzombie\nState:\tZ (zombie)\nPid:\t8\nPPid:\t1\n")
            self.assertEqual(ProcessInspector(directory).inspect(8).state, "Z (zombie)")

    def test_diagnostics_detect_zombie_and_missing_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "8" / "status"
            status.parent.mkdir()
            status.write_text("Name:\tzombie\nState:\tZ (zombie)\nPid:\t8\nPPid:\t99\n")
            inspector = ProcessInspector(directory)
            result = inspector.diagnose(inspector.inspect(8))
            self.assertEqual(result, DiagnosticSummary(8, True, False, 99, False, [
                "zombie process: waiting for its parent to reap it",
                "parent process is no longer available",
            ]))

    def test_permission_error_is_meaningful(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "8" / "status"
            status.parent.mkdir()
            with patch.object(Path, "open", side_effect=PermissionError):
                with self.assertRaisesRegex(ProcessInspectorError, "Permission denied"):
                    ProcessInspector(directory).inspect(8)

    @patch("src.process_inspector.platform.system", return_value="Darwin")
    @patch("src.process_inspector.subprocess.run")
    def test_macos_ps_fallback(self, run, _system):
        run.return_value.stdout = " 12   1 S  0.0 1200 5000 launchd\n"
        run.return_value.returncode = 0
        result = ProcessInspector("/not-proc").inspect(12)
        self.assertEqual(result, ProcessInfo(12, 1, "launchd", "S", 1200, 5000, 0.0))


if __name__ == "__main__":
    unittest.main()
