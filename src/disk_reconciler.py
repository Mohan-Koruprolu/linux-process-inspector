"""Reconcile filesystem usage and find deleted files held by processes."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

from .process_inspector import ProcessInfo, ProcessInspector, ProcessInspectorError

LOGGER = logging.getLogger(__name__)


class ReconciliationError(Exception):
    """A user-facing reconciliation error."""


@dataclass(frozen=True)
class UsageMeasurement:
    source: str
    path: str
    total_bytes: Optional[int]
    used_bytes: Optional[int]
    available_bytes: Optional[int]
    error: Optional[str] = None


@dataclass(frozen=True)
class OpenFileRecord:
    pid: int
    command: str
    fd: str
    path: str
    size_bytes: Optional[int]
    deleted: bool


@dataclass(frozen=True)
class CorrelatedOpenFile:
    file: OpenFileRecord
    process: Optional[ProcessInfo]
    process_error: Optional[str] = None


@dataclass(frozen=True)
class ReconciliationReport:
    path: str
    filesystem_usage: UsageMeasurement
    directory_usage: UsageMeasurement
    discrepancy_bytes: Optional[int]
    discrepancy_percent_of_filesystem: Optional[float]
    deleted_open_files: list[OpenFileRecord]
    correlated_files: list[CorrelatedOpenFile]
    warnings: list[str]
    errors: list[str]


def _parse_size(value: str) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class DiskUsageCollector:
    """Collect filesystem-level usage from ``df`` with a portable fallback."""

    def collect(self, path: str | os.PathLike[str]) -> UsageMeasurement:
        target = str(path)
        try:
            result = subprocess.run(["df", "-P", "-k", target], check=True, capture_output=True, text=True)
            lines = result.stdout.splitlines()
            fields = lines[-1].split() if len(lines) >= 2 else []
            if len(fields) < 5:
                raise ReconciliationError("df returned malformed output")
            total_kb, used_kb, available_kb = map(int, fields[1:4])
            return UsageMeasurement("df", target, total_kb * 1024, used_kb * 1024, available_kb * 1024)
        except FileNotFoundError:
            try:
                usage = shutil.disk_usage(target)
                return UsageMeasurement("shutil.disk_usage", target, usage.total, usage.used, usage.free)
            except OSError as exc:
                raise ReconciliationError(f"df is unavailable and disk usage could not be collected: {exc}") from exc
        except PermissionError as exc:
            raise ReconciliationError(f"permission denied collecting filesystem usage for {target}") from exc
        except (ValueError, subprocess.CalledProcessError, OSError, ReconciliationError) as exc:
            raise ReconciliationError(f"unable to collect filesystem usage for {target}: {exc}") from exc


class DirectoryUsageCollector:
    """Collect directory-level usage independently using ``du``."""

    def collect(self, path: str | os.PathLike[str]) -> UsageMeasurement:
        target = str(path)
        try:
            result = subprocess.run(["du", "-sk", target], check=True, capture_output=True, text=True)
            fields = result.stdout.splitlines()[-1].split(None, 1)
            if len(fields) != 2:
                raise ReconciliationError("du returned malformed output")
            size_kb = int(fields[0])
            return UsageMeasurement("du", target, None, size_kb * 1024, None)
        except FileNotFoundError as exc:
            raise ReconciliationError("du is unavailable; directory usage cannot be collected") from exc
        except PermissionError as exc:
            raise ReconciliationError(f"permission denied collecting directory usage for {target}") from exc
        except (ValueError, IndexError, subprocess.CalledProcessError, OSError, ReconciliationError) as exc:
            raise ReconciliationError(f"unable to collect directory usage for {target}: {exc}") from exc


class OpenFileInspector:
    """Read deleted-open-file records from lsof where available."""

    def inspect(self, path: Optional[str | os.PathLike[str]] = None) -> list[OpenFileRecord]:
        command = ["lsof", "-nP", "+L1"]
        try:
            result = subprocess.run(command, check=True, capture_output=True, text=True)
        except FileNotFoundError as exc:
            raise ReconciliationError("lsof is unavailable; deleted-file inspection is not supported") from exc
        except PermissionError as exc:
            raise ReconciliationError("permission denied while inspecting open files with lsof") from exc
        except subprocess.CalledProcessError as exc:
            raise ReconciliationError(f"lsof failed: {exc}") from exc
        records: list[OpenFileRecord] = []
        for line in result.stdout.splitlines():
            parsed = self._parse_line(line)
            if parsed is None or not parsed.deleted:
                continue
            if path is None or parsed.path.startswith(str(path)):
                records.append(parsed)
        return records

    @staticmethod
    def _parse_line(line: str) -> Optional[OpenFileRecord]:
        if not line.strip() or line.startswith("COMMAND"):
            return None
        fields = line.split(None, 8)
        if len(fields) < 9:
            LOGGER.debug("Ignoring malformed lsof line: %s", line)
            return None
        command, pid, _user, fd, _type, _device, size, _node, name = fields
        try:
            pid_number = int(pid)
        except ValueError:
            return None
        deleted = name.endswith(" (deleted)")
        path = name[:-10] if deleted else name
        return OpenFileRecord(pid_number, command, fd, path, _parse_size(size), deleted)


class DeletedFileDetector:
    """Find deleted files without changing processes or filesystem state."""

    def __init__(self, inspector: Optional[OpenFileInspector] = None) -> None:
        self.inspector = inspector or OpenFileInspector()

    def detect(self, path: Optional[str | os.PathLike[str]] = None) -> list[OpenFileRecord]:
        return self.inspector.inspect(path)


class ProcessCorrelator:
    """Attach existing ProcessInfo records to open-file records."""

    def __init__(self, process_inspector: Optional[ProcessInspector] = None) -> None:
        self.process_inspector = process_inspector or ProcessInspector()

    def correlate(self, records: Iterable[OpenFileRecord]) -> list[CorrelatedOpenFile]:
        correlated: list[CorrelatedOpenFile] = []
        for record in records:
            try:
                process = self.process_inspector.inspect(record.pid)
                correlated.append(CorrelatedOpenFile(record, process))
            except ProcessInspectorError as exc:
                correlated.append(CorrelatedOpenFile(record, None, str(exc)))
        return correlated


class ReconciliationEngine:
    """Combine independent measurements and process-correlated findings."""

    def __init__(self, disk=None, directory=None, detector=None, correlator=None) -> None:
        self.disk = disk or DiskUsageCollector()
        self.directory = directory or DirectoryUsageCollector()
        self.detector = detector or DeletedFileDetector()
        self.correlator = correlator or ProcessCorrelator()

    def inspect(self, path: str | os.PathLike[str], include_open_files: bool = True) -> ReconciliationReport:
        target = str(path)
        errors: list[str] = []
        filesystem = self._collect(self.disk, target, errors)
        directory = self._collect(self.directory, target, errors)
        deleted: list[OpenFileRecord] = []
        if include_open_files:
            try:
                deleted = self.detector.detect(target)
            except ReconciliationError as exc:
                errors.append(str(exc))
        correlated = self.correlator.correlate(deleted)
        discrepancy = None
        discrepancy_percent = None
        if filesystem.used_bytes is not None and directory.used_bytes is not None:
            discrepancy = filesystem.used_bytes - directory.used_bytes
            if filesystem.used_bytes:
                discrepancy_percent = round(abs(discrepancy) / filesystem.used_bytes * 100, 2)
        warnings = ["df and du measure different scopes; the discrepancy is not proof of deleted-open files"]
        if deleted:
            bytes_held = sum(record.size_bytes or 0 for record in deleted)
            warnings.append(f"{len(deleted)} deleted-open file(s) may retain {_format_bytes(bytes_held)}")
        return ReconciliationReport(target, filesystem, directory, discrepancy, discrepancy_percent, deleted, correlated, warnings, errors)

    @staticmethod
    def _collect(collector, path: str, errors: list[str]) -> UsageMeasurement:
        try:
            return collector.collect(path)
        except ReconciliationError as exc:
            errors.append(str(exc))
            return UsageMeasurement(collector.__class__.__name__, path, None, None, None, str(exc))


def _format_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Reconcile df/du usage and inspect deleted-open files.")
    parser.add_argument("path", help="filesystem path to reconcile")
    parser.add_argument("--json", action="store_true", help="print a structured JSON report")
    parser.add_argument("--report", metavar="PATH", help="write the JSON report to PATH")
    parser.add_argument("--skip-open-files", action="store_true", help="skip lsof inspection")
    args = parser.parse_args(argv)
    report = ReconciliationEngine().inspect(args.path, include_open_files=not args.skip_open_files)
    payload = asdict(report)
    if args.report:
        try:
            Path(args.report).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error: cannot write report {args.report}: {exc}")
            return 1
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Path: {report.path}")
        print(f"Filesystem used: {_format_bytes(report.filesystem_usage.used_bytes or 0)}")
        print(f"Directory used: {_format_bytes(report.directory_usage.used_bytes or 0)}")
        if report.discrepancy_bytes is not None:
            print(f"Discrepancy: {_format_bytes(abs(report.discrepancy_bytes))} ({report.discrepancy_percent_of_filesystem or 0:.2f}%)")
        print(f"Deleted-open files: {len(report.deleted_open_files)}")
        for warning in report.warnings:
            print(f"Notice: {warning}")
        for error in report.errors:
            print(f"Error: {error}")
    return 0 if not report.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
