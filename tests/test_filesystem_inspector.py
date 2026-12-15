import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.filesystem_inspector import FilesystemInspector, FilesystemInspectorError


class FilesystemInspectorTests(unittest.TestCase):
    def test_normal_directory_reports_disk_inode_and_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "data.txt"
            file_path.write_text("hello")
            report = FilesystemInspector().inspect(directory)
            self.assertGreater(report.disk.total_bytes, 0)
            self.assertIsNotNone(report.inodes.total)
            self.assertTrue(any(item.path == str(file_path) for item in report.files))

    def test_empty_directory_is_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            report = FilesystemInspector().inspect(directory)
            self.assertEqual(report.files, [])
            self.assertEqual(report.hard_link_groups, {})

    def test_missing_directory_is_clear(self):
        with self.assertRaisesRegex(FilesystemInspectorError, "does not exist"):
            FilesystemInspector().inspect("/path/that/does/not/exist")

    def test_broken_symlink_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / "missing-link"
            try:
                link.symlink_to("missing-target")
            except (NotImplementedError, OSError):
                self.skipTest("symbolic links are unavailable")
            report = FilesystemInspector().inspect(directory)
            metadata = next(item for item in report.files if item.path == str(link))
            self.assertEqual(metadata.kind, "symbolic_link")
            self.assertTrue(metadata.symlink_broken)
            self.assertIn("broken symbolic link", " ".join(report.warnings))

    def test_hard_links_share_an_inode_group(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first"
            second = Path(directory) / "second"
            first.write_text("same inode")
            os.link(first, second)
            report = FilesystemInspector().inspect(directory)
            self.assertEqual(len(report.hard_link_groups), 1)
            paths = next(iter(report.hard_link_groups.values()))
            self.assertEqual(set(paths), {str(first), str(second)})

    @patch("src.filesystem_inspector.shutil.disk_usage", return_value=SimpleNamespace(total=100, used=50, free=50))
    @patch("src.filesystem_inspector.os.statvfs", side_effect=OSError("not supported"))
    def test_inode_information_can_be_unavailable(self, _statvfs, _disk_usage):
        with tempfile.TemporaryDirectory() as directory:
            report = FilesystemInspector().inspect(directory)
            self.assertIsNone(report.inodes.total)
            self.assertTrue(any("inode information unavailable" in error for error in report.errors))

    @patch("src.filesystem_inspector.shutil.disk_usage", side_effect=OSError("denied"))
    def test_disk_usage_failure_is_reported(self, _disk_usage):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(FilesystemInspectorError, "disk usage"):
                FilesystemInspector().inspect(directory)

    def test_file_disappearing_during_scan_is_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("src.filesystem_inspector.os.scandir", side_effect=FileNotFoundError):
                report = FilesystemInspector().inspect(directory)
            self.assertEqual(report.files, [])


if __name__ == "__main__":
    unittest.main()
