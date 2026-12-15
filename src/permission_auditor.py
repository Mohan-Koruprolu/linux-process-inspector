"""Read-only permission and ownership auditing for Linux and macOS."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import grp
import shutil
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional


class PermissionAuditError(Exception):
    """A user-facing audit error."""


@dataclass(frozen=True)
class FileMetadata:
    path: str
    kind: str
    permissions: str
    mode: int
    uid: int
    owner: str
    gid: int
    group: str
    inode: int
    size_bytes: int
    symlink_target: Optional[str] = None
    symlink_broken: bool = False


@dataclass(frozen=True)
class SecurityFinding:
    severity: str
    category: str
    path: str
    message: str
    permissions: str
    owner: str
    group: str


@dataclass(frozen=True)
class AuditReport:
    path: str
    scanned_entries: int
    findings: list[SecurityFinding]
    inaccessible_paths: list[str]
    errors: list[str]
    acl_available: Optional[bool]


def _permission_string(mode: int) -> str:
    return format(stat.S_IMODE(mode), "04o")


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


class FilesystemScanner:
    """Traverse a tree without following links or changing filesystem state."""

    def scan(self, root: str | os.PathLike[str], recursive: bool = True) -> tuple[list[FileMetadata], list[str], list[str]]:
        path = Path(root)
        if not path.exists() and not path.is_symlink():
            raise PermissionAuditError(f"Directory does not exist: {path}")
        if not path.is_dir():
            raise PermissionAuditError(f"Path is not a directory: {path}")
        found: list[FileMetadata] = []
        inaccessible: list[str] = []
        errors: list[str] = []
        pending = [path]
        while pending:
            current = pending.pop()
            try:
                entries = list(os.scandir(current))
            except (FileNotFoundError, NotADirectoryError):
                errors.append(f"path disappeared during scan: {current}")
                continue
            except PermissionError:
                inaccessible.append(str(current))
                continue
            for entry in entries:
                try:
                    metadata = self._metadata(entry)
                    found.append(metadata)
                    if recursive and metadata.kind == "directory":
                        pending.append(Path(entry.path))
                except FileNotFoundError:
                    errors.append(f"path disappeared during scan: {entry.path}")
                except PermissionError:
                    inaccessible.append(entry.path)
                except OSError as exc:
                    errors.append(f"unable to inspect {entry.path}: {exc}")
        return sorted(found, key=lambda item: item.path), inaccessible, errors

    @staticmethod
    def _metadata(entry: os.DirEntry[str]) -> FileMetadata:
        info = entry.stat(follow_symlinks=False)
        mode = info.st_mode
        uid = int(info.st_uid)
        gid = int(info.st_gid)
        try:
            owner = pwd.getpwuid(uid).pw_name
        except KeyError:
            owner = str(uid)
        try:
            group = grp.getgrgid(gid).gr_name
        except KeyError:
            group = str(gid)
        is_link = stat.S_ISLNK(mode)
        target = os.readlink(entry.path) if is_link else None
        broken = is_link and not os.path.exists(entry.path)
        return FileMetadata(
            path=entry.path, kind=_kind(mode), permissions=_permission_string(mode), mode=stat.S_IMODE(mode),
            uid=uid, owner=owner, gid=gid, group=group, inode=int(info.st_ino), size_bytes=int(info.st_size),
            symlink_target=target, symlink_broken=broken,
        )


class PermissionAnalyzer:
    """Apply observations and configurable ownership rules to metadata."""

    def __init__(self, expected_uids: Optional[set[int]] = None, expected_gids: Optional[set[int]] = None) -> None:
        self.expected_uids = expected_uids
        self.expected_gids = expected_gids

    def analyze(self, metadata: FileMetadata) -> list[SecurityFinding]:
        if metadata.kind == "symbolic_link":
            return []
        findings: list[SecurityFinding] = []
        mode = metadata.mode
        if mode & stat.S_IWOTH:
            findings.append(self._finding("HIGH", "world-writable", metadata, "world-writable file or directory"))
        if mode & stat.S_ISUID:
            findings.append(self._finding("HIGH", "suid", metadata, "SUID permission bit is set"))
        if mode & stat.S_ISGID:
            findings.append(self._finding("MEDIUM", "sgid", metadata, "SGID permission bit is set"))
        if mode & stat.S_ISVTX:
            findings.append(self._finding("LOW", "sticky-bit", metadata, "sticky bit is set; review directory policy"))
        if metadata.kind == "regular" and mode & stat.S_IROTH:
            findings.append(self._finding("LOW", "world-readable", metadata, "regular file is readable by others; review sensitivity"))
        if self.expected_uids is not None and metadata.uid not in self.expected_uids:
            findings.append(self._finding("MEDIUM", "unexpected-owner", metadata, f"owner UID {metadata.uid} is outside the configured rule"))
        if self.expected_gids is not None and metadata.gid not in self.expected_gids:
            findings.append(self._finding("MEDIUM", "unexpected-group", metadata, f"group GID {metadata.gid} is outside the configured rule"))
        return findings

    @staticmethod
    def _finding(severity: str, category: str, metadata: FileMetadata, message: str) -> SecurityFinding:
        return SecurityFinding(severity, category, metadata.path, message, metadata.permissions, metadata.owner, metadata.group)


class PermissionAuditor:
    """Coordinate scanning, analysis, and structured report generation."""

    def __init__(self, expected_uids: Optional[set[int]] = None, expected_gids: Optional[set[int]] = None) -> None:
        self.scanner = FilesystemScanner()
        self.analyzer = PermissionAnalyzer(expected_uids, expected_gids)

    def audit(self, root: str | os.PathLike[str], recursive: bool = True) -> AuditReport:
        metadata, inaccessible, errors = self.scanner.scan(root, recursive)
        findings = [finding for item in metadata for finding in self.analyzer.analyze(item)]
        return AuditReport(
            path=str(root), scanned_entries=len(metadata), findings=findings,
            inaccessible_paths=inaccessible, errors=errors,
            acl_available=shutil.which("getfacl") is not None,
        )


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit permissions, ownership, and special bits without modifying files.")
    parser.add_argument("path", help="directory to scan")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--report", metavar="PATH", help="write the JSON report to PATH")
    parser.add_argument("--non-recursive", action="store_true")
    parser.add_argument("--expected-uid", action="append", type=int, default=None)
    parser.add_argument("--expected-gid", action="append", type=int, default=None)
    args = parser.parse_args(argv)
    try:
        report = PermissionAuditor(set(args.expected_uid) if args.expected_uid is not None else None, set(args.expected_gid) if args.expected_gid is not None else None).audit(args.path, not args.non_recursive)
    except PermissionAuditError as exc:
        print(f"Error: {exc}")
        return 1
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
        print(f"Path: {report.path}\nScanned entries: {report.scanned_entries}\nFindings: {len(report.findings)}")
        for finding in report.findings:
            print(f"[{finding.severity}] {finding.message}\nPath: {finding.path}\nPermissions: {finding.permissions}")
        for path in report.inaccessible_paths:
            print(f"Notice: inaccessible path: {path}")
        for error in report.errors:
            print(f"Notice: {error}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
