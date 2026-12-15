"""Read basic process information on Linux and macOS.

Linux reads the procfs status file directly. macOS has no procfs, so the
implementation uses the system ``ps`` command for the same fields.
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional


class ProcessInspectorError(Exception):
    """A user-facing process inspection error."""


class ProcessNotFoundError(ProcessInspectorError):
    """The requested process does not exist or exited during inspection."""


@dataclass(frozen=True)
class ProcessInfo:
    """The common process fields exposed by this milestone."""

    pid: int
    ppid: int
    name: str
    state: str


class ProcessInspector:
    """Discover and inspect processes using the host operating system."""

    def __init__(self, proc_root: Path | str = "/proc") -> None:
        self.proc_root = Path(proc_root)
        # A supplied proc_root is useful for tests and for Linux containers
        # whose procfs is mounted somewhere other than /proc.
        self._linux_proc = self.proc_root != Path("/proc") and self.proc_root.is_dir()
        self._linux_proc = self._linux_proc or (platform.system() == "Linux" and self.proc_root.is_dir())

    def list_processes(self) -> list[ProcessInfo]:
        """Return readable process records; skip processes that vanish mid-scan."""
        if self._linux_proc:
            records: list[ProcessInfo] = []
            try:
                entries = list(self.proc_root.iterdir())
            except OSError as exc:
                raise ProcessInspectorError(f"Cannot read {self.proc_root}: {exc}") from exc
            for entry in entries:
                if not entry.name.isdigit():
                    continue
                try:
                    records.append(self.inspect(int(entry.name)))
                except (ProcessNotFoundError, PermissionError, OSError):
                    continue
            return sorted(records, key=lambda item: item.pid)

        return self._ps_records()

    def inspect(self, pid: int | str) -> ProcessInfo:
        """Inspect one PID and raise a meaningful error when it cannot be read."""
        numeric_pid = self._validate_pid(pid)
        if self._linux_proc:
            return self._inspect_procfs(numeric_pid)
        return self._inspect_ps(numeric_pid)

    @staticmethod
    def _validate_pid(pid: int | str) -> int:
        try:
            numeric_pid = int(pid)
        except (TypeError, ValueError) as exc:
            raise ProcessInspectorError(f"Invalid PID: {pid!r}. PID must be a positive integer.") from exc
        if numeric_pid <= 0:
            raise ProcessInspectorError("Invalid PID: PID must be a positive integer.")
        return numeric_pid

    def _inspect_procfs(self, pid: int) -> ProcessInfo:
        status_path = self.proc_root / str(pid) / "status"
        try:
            values: dict[str, str] = {}
            with status_path.open(encoding="utf-8") as status_file:
                for line in status_file:
                    key, separator, value = line.partition(":")
                    if separator:
                        values[key] = value.strip()
        except FileNotFoundError as exc:
            raise ProcessNotFoundError(f"Process {pid} was not found (it may have exited).") from exc
        except PermissionError as exc:
            raise ProcessInspectorError(f"Permission denied while inspecting process {pid}.") from exc
        except OSError as exc:
            raise ProcessInspectorError(f"Unable to inspect process {pid}: {exc}") from exc

        try:
            state = values["State"]
            return ProcessInfo(
                pid=int(values.get("Pid", pid)),
                ppid=int(values["PPid"]),
                name=values["Name"],
                state=state,
            )
        except (KeyError, ValueError) as exc:
            raise ProcessInspectorError(f"Incomplete process information for PID {pid}.") from exc

    def _inspect_ps(self, pid: int) -> ProcessInfo:
        records = self._run_ps(pid)
        if not records:
            raise ProcessNotFoundError(f"Process {pid} was not found (it may have exited).")
        return records[0]

    def _ps_records(self) -> list[ProcessInfo]:
        return self._run_ps()

    @staticmethod
    def _run_ps(pid: Optional[int] = None) -> list[ProcessInfo]:
        command = ["ps", "-axo", "pid=,ppid=,state=,comm="]
        if pid is not None:
            command = ["ps", "-o", "pid=,ppid=,state=,comm=", "-p", str(pid)]
        try:
            result = subprocess.run(command, check=True, capture_output=True, text=True)
        except FileNotFoundError as exc:
            raise ProcessInspectorError("The ps command is unavailable on this system.") from exc
        except PermissionError as exc:
            raise ProcessInspectorError("Permission denied while querying processes with ps.") from exc
        except subprocess.CalledProcessError as exc:
            raise ProcessInspectorError(f"Unable to query processes: {exc}") from exc
        records: list[ProcessInfo] = []
        for line in result.stdout.splitlines():
            fields = line.strip().split(None, 3)
            if len(fields) != 4:
                continue
            try:
                records.append(ProcessInfo(int(fields[0]), int(fields[1]), fields[3], fields[2]))
            except ValueError:
                continue
        return records


def format_record(record: ProcessInfo) -> str:
    return f"{record.pid:<8} {record.ppid:<8} {record.name:<32} {record.state}"


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect running processes on Linux or macOS.")
    parser.add_argument("pid", nargs="?", help="PID to inspect; omit it to list processes")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    inspector = ProcessInspector()
    try:
        records = [inspector.inspect(args.pid)] if args.pid is not None else inspector.list_processes()
    except ProcessInspectorError as exc:
        print(f"Error: {exc}")
        return 1

    if args.json:
        import json
        print(json.dumps([asdict(record) for record in records], indent=2))
        return 0
    print(f"{'PID':<8} {'PPID':<8} {'NAME':<32} STATE")
    print("-" * 58)
    for record in records:
        print(format_record(record))
    print(f"\n{len(records)} process(es) found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
