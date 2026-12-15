"""Filesystem metadata and health inspection for Linux and macOS."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import stat
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

LOGGER = logging.getLogger(__name__)


class FilesystemInspectorError(Exception):
    """A user-facing filesystem inspection error."""


@dataclass(frozen=True)
class DiskUsage:
    total_bytes: int
    used_bytes: int
    free_bytes: int
    usage_percent: float


@dataclass(frozen=True)
class InodeUsage:
    total: Optional[int]
    used: Optional[int]
    free: Optional[int]
    usage_percent: Optional[float]


@dataclass(frozen=True)
class MountInfo:
    device: Optional[str]
    mount_point: Optional[str]
    filesystem_type: Optional[str]
    read_only: Optional[bool]


@dataclass(frozen=True)
class FileMetadata:
    path: str
    kind: str
    inode: int
    device: int
    mode: str
    size_bytes: int
    hard_link_count: int
    symlink_target: Optional[str] = None
    symlink_broken: bool = False


@dataclass(frozen=True)
class FilesystemReport:
    path: str
    disk: DiskUsage
    inodes: InodeUsage
    mount: MountInfo
    files: list[FileMetadata]
    hard_link_groups: dict[str, list[str]]
    warnings: list[str]
    errors: list[str]


def _percent(used: int, total: int) -> float:
    return round((used / total) * 100, 2) if total else 0.0


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "regular"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symbolic_link"
    if stat.S_ISCHR(mode):
        return "character_device"
    if stat.S_ISBLK(mode):
        return "block_device"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    return "other"


class FilesystemInspector:
    """Inspect a directory without following symbolic links."""

    def __init__(self, warning_threshold: float = 80.0, critical_threshold: float = 95.0) -> None:
        if not 0 <= warning_threshold <= critical_threshold <= 100:
            raise FilesystemInspectorError("Thresholds must satisfy 0 <= warning <= critical <= 100.")
        self.warning_threshold = warning_threshold
        self.critical_threshold = critical_threshold

    def inspect(self, directory: str | os.PathLike[str], recursive: bool = True) -> FilesystemReport:
        root = Path(directory)
        if not root.exists():
            raise FilesystemInspectorError(f"Directory does not exist: {root}")
        if not root.is_dir():
            raise FilesystemInspectorError(f"Path is not a directory: {root}")

        errors: list[str] = []
        try:
            usage = shutil.disk_usage(root)
            disk = DiskUsage(usage.total, usage.used, usage.free, _percent(usage.used, usage.total))
        except OSError as exc:
            raise FilesystemInspectorError(f"Unable to retrieve disk usage for {root}: {exc}") from exc

        inodes = self._inode_usage(root, errors)
        mount = self._mount_info(root, errors)
        files = self._scan_files(root, recursive, errors)
        groups: dict[str, list[str]] = {}
        for item in files:
            if item.hard_link_count > 1 and item.kind == "regular":
                groups.setdefault(f"{item.device}:{item.inode}", []).append(item.path)
        self._last_files = files
        warnings = self._health_warnings(disk, inodes, mount)
        return FilesystemReport(str(root), disk, inodes, mount, files, groups, warnings, errors)

    @staticmethod
    def _inode_usage(root: Path, errors: list[str]) -> InodeUsage:
        try:
            values = os.statvfs(root)
            total = int(values.f_files)
            free = int(values.f_ffree)
            return InodeUsage(total, total - free, free, _percent(total - free, total))
        except (AttributeError, OSError) as exc:
            errors.append(f"inode information unavailable: {exc}")
            return InodeUsage(None, None, None, None)

    @staticmethod
    def _mount_info(root: Path, errors: list[str]) -> MountInfo:
        try:
            values = subprocess.run(["df", "-P", str(root)], check=True, capture_output=True, text=True).stdout.splitlines()
            fields = values[-1].split() if len(values) > 1 else []
            device, mount_point = (fields[0], fields[-1]) if len(fields) >= 6 else (None, None)
        except (FileNotFoundError, PermissionError, subprocess.CalledProcessError, OSError) as exc:
            errors.append(f"mount information unavailable: {exc}")
            device, mount_point = None, None
        try:
            read_only = bool(getattr(os.statvfs(root), "f_flag", 0) & getattr(os, "ST_RDONLY", 1))
        except OSError:
            read_only = None
        return MountInfo(device, mount_point, None, read_only)

    @staticmethod
    def _scan_files(root: Path, recursive: bool, errors: list[str]) -> list[FileMetadata]:
        found: list[FileMetadata] = []
        pending = [root]
        while pending:
            current = pending.pop()
            try:
                entries = list(os.scandir(current))
            except (FileNotFoundError, NotADirectoryError):
                LOGGER.debug("Path disappeared during scan: %s", current)
                continue
            except PermissionError as exc:
                errors.append(f"permission denied: {current}")
                LOGGER.debug("Permission denied for %s: %s", current, exc)
                continue
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                    is_link = stat.S_ISLNK(info.st_mode)
                    target = os.readlink(entry.path) if is_link else None
                    broken = is_link and not os.path.exists(entry.path)
                    found.append(FileMetadata(
                        path=entry.path, kind=_kind(info.st_mode), inode=info.st_ino,
                        device=info.st_dev, mode=stat.filemode(info.st_mode), size_bytes=info.st_size,
                        hard_link_count=info.st_nlink, symlink_target=target, symlink_broken=broken,
                    ))
                    if recursive and entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                except FileNotFoundError:
                    LOGGER.debug("File disappeared during scan: %s", entry.path)
                except PermissionError:
                    errors.append(f"permission denied: {entry.path}")
                except OSError as exc:
                    errors.append(f"unable to inspect {entry.path}: {exc}")
        return sorted(found, key=lambda item: item.path)

    def _health_warnings(self, disk: DiskUsage, inodes: InodeUsage, mount: MountInfo) -> list[str]:
        warnings: list[str] = []
        if disk.usage_percent >= self.critical_threshold:
            warnings.append(f"disk usage is critical: {disk.usage_percent:.2f}%")
        elif disk.usage_percent >= self.warning_threshold:
            warnings.append(f"disk usage is high: {disk.usage_percent:.2f}%")
        if inodes.usage_percent is not None:
            if inodes.usage_percent >= self.critical_threshold:
                warnings.append(f"inode usage is critical: {inodes.usage_percent:.2f}%")
            elif inodes.usage_percent >= self.warning_threshold:
                warnings.append(f"inode usage is high: {inodes.usage_percent:.2f}%")
        if mount.read_only:
            warnings.append("filesystem is mounted read-only")
        broken = sum(item.symlink_broken for item in getattr(self, "_last_files", []))
        if broken:
            warnings.append(f"{broken} broken symbolic link(s) found")
        return warnings


def _format_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect disk, inode, mount, link, and file metadata.")
    parser.add_argument("path", help="directory to inspect")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--report", metavar="PATH", help="write the JSON report to PATH")
    parser.add_argument("--non-recursive", action="store_true", help="inspect only direct children")
    parser.add_argument("--warning-threshold", type=float, default=80.0)
    parser.add_argument("--critical-threshold", type=float, default=95.0)
    args = parser.parse_args(argv)
    try:
        report = FilesystemInspector(args.warning_threshold, args.critical_threshold).inspect(args.path, not args.non_recursive)
    except FilesystemInspectorError as exc:
        print(f"Error: {exc}")
        return 1
    # Keep link warnings derived from the same snapshot as the returned files.
    payload = asdict(report)
    payload["disk"]["total"] = _format_bytes(report.disk.total_bytes)
    payload["disk"]["used"] = _format_bytes(report.disk.used_bytes)
    payload["disk"]["free"] = _format_bytes(report.disk.free_bytes)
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
        print(f"Disk: {_format_bytes(report.disk.used_bytes)} used / {_format_bytes(report.disk.total_bytes)} ({report.disk.usage_percent:.2f}%)")
        inode_text = "unavailable" if report.inodes.usage_percent is None else f"{report.inodes.used}/{report.inodes.total} ({report.inodes.usage_percent:.2f}%)"
        print(f"Inodes: {inode_text}")
        print(f"Mount: {report.mount.mount_point or 'unavailable'} ({'read-only' if report.mount.read_only else 'read-write/unknown'})")
        print(f"Entries: {len(report.files)} | Hard-link groups: {len(report.hard_link_groups)}")
        for warning in report.warnings:
            print(f"Warning: {warning}")
        for error in report.errors:
            print(f"Notice: {error}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
