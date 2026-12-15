import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.permission_auditor import FilesystemScanner, PermissionAuditError, PermissionAuditor


class PermissionAuditorTests(unittest.TestCase):
    def audit_file(self, mode):
        directory = tempfile.TemporaryDirectory()
        path = Path(directory.name) / "sample"
        path.write_text("data")
        path.chmod(mode)
        return directory, PermissionAuditor().audit(directory.name)

    def test_normal_file_permissions_are_reported(self):
        holder, report = self.audit_file(0o644)
        self.addCleanup(holder.cleanup)
        metadata = next(item for item in report.findings if item.path.endswith("sample"))
        self.assertEqual(metadata.permissions, "0644")

    def test_executable_permissions(self):
        holder, report = self.audit_file(0o755)
        self.addCleanup(holder.cleanup)
        self.assertTrue(any(item.permissions == "0755" and item.category == "world-readable" for item in report.findings))

    def test_world_writable_file_is_high(self):
        holder, report = self.audit_file(0o666)
        self.addCleanup(holder.cleanup)
        self.assertTrue(any(item.category == "world-writable" and item.severity == "HIGH" for item in report.findings))

    def test_suid_and_sgid_bits_are_detected(self):
        holder, report = self.audit_file(0o6755)
        self.addCleanup(holder.cleanup)
        categories = {item.category for item in report.findings}
        self.assertIn("suid", categories)
        self.assertIn("sgid", categories)

    def test_missing_directory_is_clear(self):
        with self.assertRaisesRegex(PermissionAuditError, "does not exist"):
            PermissionAuditor().audit("/path/that/does/not/exist")

    def test_permission_denied_directory_is_recorded(self):
        directory = tempfile.mkdtemp()
        try:
            with patch("src.permission_auditor.os.scandir", side_effect=PermissionError):
                report = PermissionAuditor().audit(directory)
            self.assertEqual(report.inaccessible_paths, [directory])
        finally:
            shutil.rmtree(directory)

    def test_broken_symlink_is_safe_and_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / "broken"
            try:
                link.symlink_to("missing")
            except (NotImplementedError, OSError):
                self.skipTest("symbolic links are unavailable")
            metadata, _, _ = FilesystemScanner().scan(directory)
            item = next(item for item in metadata if item.path == str(link))
            self.assertTrue(item.symlink_broken)
            self.assertEqual(item.kind, "symbolic_link")

    def test_unknown_uid_and_gid_fall_back_to_numbers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            path.write_text("data")
            with patch("src.permission_auditor.pwd.getpwuid", side_effect=KeyError), patch("src.permission_auditor.grp.getgrgid", side_effect=KeyError):
                metadata, _, _ = FilesystemScanner().scan(directory)
            item = next(item for item in metadata if item.path == str(path))
            self.assertEqual(item.owner, str(os.stat(path).st_uid))
            self.assertEqual(item.group, str(os.stat(path).st_gid))

    def test_disappearing_tree_is_handled(self):
        directory = tempfile.mkdtemp()
        try:
            with patch("src.permission_auditor.os.scandir", side_effect=FileNotFoundError):
                report = PermissionAuditor().audit(directory)
            self.assertTrue(any("disappeared" in error for error in report.errors))
        finally:
            shutil.rmtree(directory)

    def test_expected_ownership_rules_create_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            path.write_text("data")
            info = os.stat(path)
            report = PermissionAuditor({info.st_uid + 1}, {info.st_gid + 1}).audit(directory)
            categories = {item.category for item in report.findings}
            self.assertIn("unexpected-owner", categories)
            self.assertIn("unexpected-group", categories)


if __name__ == "__main__":
    unittest.main()
