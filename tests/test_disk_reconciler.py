import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.disk_reconciler import (
    DirectoryUsageCollector,
    DiskUsageCollector,
    OpenFileInspector,
    OpenFileRecord,
    ProcessCorrelator,
    ReconciliationEngine,
    ReconciliationError,
)
from src.process_inspector import ProcessInfo


class DiskReconcilerTests(unittest.TestCase):
    @patch("src.disk_reconciler.subprocess.run")
    def test_collects_df_usage(self, run):
        run.return_value.stdout = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 1000 900 100 90% /data\n"
        result = DiskUsageCollector().collect("/data")
        self.assertEqual((result.total_bytes, result.used_bytes, result.available_bytes), (1024000, 921600, 102400))

    @patch("src.disk_reconciler.subprocess.run")
    def test_collects_du_usage(self, run):
        run.return_value.stdout = "512\t/data\n"
        result = DirectoryUsageCollector().collect("/data")
        self.assertEqual(result.used_bytes, 512 * 1024)

    @patch("src.disk_reconciler.subprocess.run", side_effect=FileNotFoundError)
    def test_missing_lsof_is_reported(self, _run):
        with self.assertRaisesRegex(ReconciliationError, "lsof is unavailable"):
            OpenFileInspector().inspect()

    @patch("src.disk_reconciler.subprocess.run")
    def test_empty_lsof_output(self, run):
        run.return_value.stdout = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
        self.assertEqual(OpenFileInspector().inspect(), [])

    @patch("src.disk_reconciler.subprocess.run")
    def test_malformed_lsof_lines_are_ignored(self, run):
        run.return_value.stdout = "not enough fields\nCOMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
        self.assertEqual(OpenFileInspector().inspect(), [])

    @patch("src.disk_reconciler.subprocess.run", side_effect=PermissionError)
    def test_permission_denied_is_reported(self, _run):
        with self.assertRaisesRegex(ReconciliationError, "permission denied"):
            OpenFileInspector().inspect()

    @patch("src.disk_reconciler.subprocess.run")
    def test_deleted_open_file_is_detected_with_size(self, run):
        run.return_value.stdout = (
            "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
            "worker 123 app 4w REG 1,2 4096 99 /var/log/app.log (deleted)\n"
        )
        result = OpenFileInspector().inspect("/var/log")
        self.assertEqual(result, [OpenFileRecord(123, "worker", "4w", "/var/log/app.log", 4096, True)])

    def test_process_correlation_handles_process_disappearing(self):
        class Gone:
            def inspect(self, _pid):
                from src.process_inspector import ProcessNotFoundError
                raise ProcessNotFoundError("gone")

        result = ProcessCorrelator(Gone()).correlate([OpenFileRecord(123, "worker", "4w", "/x", 1, True)])
        self.assertIsNone(result[0].process)
        self.assertEqual(result[0].process_error, "gone")

    def test_engine_reconciles_without_attributing_everything_to_deleted_files(self):
        class Disk:
            def collect(self, path):
                return SimpleNamespace(source="df", path=path, total_bytes=1000, used_bytes=900, available_bytes=100)
        class Directory:
            def collect(self, path):
                return SimpleNamespace(source="du", path=path, total_bytes=None, used_bytes=500, available_bytes=None)
        class Detector:
            def detect(self, path):
                return []
        class Correlator:
            def correlate(self, records):
                return []
        report = ReconciliationEngine(Disk(), Directory(), Detector(), Correlator()).inspect("/data")
        self.assertEqual(report.discrepancy_bytes, 400)
        self.assertIn("not proof", report.warnings[0])

    @patch("src.disk_reconciler.subprocess.run")
    def test_engine_reports_lsof_failure_without_crashing(self, run):
        def command(args, **kwargs):
            if args[0] == "df":
                return SimpleNamespace(stdout="Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 1000 900 100 90% /data\n")
            if args[0] == "du":
                return SimpleNamespace(stdout="500\t/data\n")
            raise FileNotFoundError
        run.side_effect = command
        report = ReconciliationEngine().inspect("/data")
        self.assertTrue(any("lsof is unavailable" in error for error in report.errors))


if __name__ == "__main__":
    unittest.main()
