"""Cross-platform process discovery, inspection, and diagnostics."""

from __future__ import annotations

import argparse
import json
import logging
import platform
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

LOGGER = logging.getLogger(__name__)


class ProcessInspectorError(Exception):
    """A user-facing process inspection error."""


class ProcessNotFoundError(ProcessInspectorError):
    """The requested process does not exist or exited during inspection."""


@dataclass(frozen=True)
class ProcessInfo:
    """Process metadata and optional resource values."""

    pid: int
    ppid: int
    name: str
    state: str
    rss_kb: Optional[int] = None
    virtual_memory_kb: Optional[int] = None
    cpu_percent: Optional[float] = None


@dataclass(frozen=True)
class DiagnosticSummary:
    """Derived findings for one process."""

    pid: int
    zombie: bool
    uninterruptible_sleep: bool
    parent_pid: int
    parent_available: Optional[bool]
    warnings: list[str]


class ProcessInspector:
    """Discover and inspect processes using the host operating system."""

    def __init__(self, proc_root: Path | str = "/proc") -> None:
        self.proc_root = Path(proc_root)
        self._linux_proc = self.proc_root != Path("/proc") and self.proc_root.is_dir()
        self._linux_proc = self._linux_proc or (platform.system() == "Linux" and self.proc_root.is_dir())

    def list_processes(self) -> list[ProcessInfo]:
        """Return readable records and skip processes that vanish mid-scan."""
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
                except ProcessInspectorError as exc:
                    LOGGER.debug("Skipping PID %s: %s", entry.name, exc)
            return sorted(records, key=lambda item: item.pid)
        return self._ps_records()

    def inspect(self, pid: int | str) -> ProcessInfo:
        """Inspect one PID and raise a meaningful error when it cannot be read."""
        numeric_pid = self._validate_pid(pid)
        return self._inspect_procfs(numeric_pid) if self._linux_proc else self._inspect_ps(numeric_pid)

    def diagnose(self, record: ProcessInfo) -> DiagnosticSummary:
        """Identify zombie, uninterruptible-sleep, and parent-process findings."""
        state_code = record.state[:1]
        zombie = state_code == "Z"
        uninterruptible = state_code == "D"
        warnings: list[str] = []
        if zombie:
            warnings.append("zombie process: waiting for its parent to reap it")
        if uninterruptible:
            warnings.append("uninterruptible sleep: commonly waiting on I/O")
        parent_available: Optional[bool] = None
        if record.ppid > 0:
            try:
                self.inspect(record.ppid)
                parent_available = True
            except ProcessNotFoundError:
                parent_available = False
                warnings.append("parent process is no longer available")
            except ProcessInspectorError:
                warnings.append("parent process could not be inspected")
        return DiagnosticSummary(record.pid, zombie, uninterruptible, record.ppid, parent_available, warnings)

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
            return ProcessInfo(
                pid=int(values.get("Pid", pid)), ppid=int(values["PPid"]), name=values["Name"],
                state=values["State"], rss_kb=self._memory_value(values.get("VmRSS")),
                virtual_memory_kb=self._memory_value(values.get("VmSize")),
            )
        except (KeyError, ValueError) as exc:
            raise ProcessInspectorError(f"Incomplete process information for PID {pid}.") from exc

    @staticmethod
    def _memory_value(value: Optional[str]) -> Optional[int]:
        if not value:
            return None
        try:
            return int(value.split()[0])
        except (IndexError, ValueError):
            return None

    def _inspect_ps(self, pid: int) -> ProcessInfo:
        records = self._run_ps(pid)
        if not records:
            raise ProcessNotFoundError(f"Process {pid} was not found (it may have exited).")
        return records[0]

    def _ps_records(self) -> list[ProcessInfo]:
        return self._run_ps()

    @staticmethod
    def _run_ps(pid: Optional[int] = None) -> list[ProcessInfo]:
        fields = "pid=,ppid=,state=,%cpu=,rss=,vsz=,comm="
        command = ["ps", "-axo", fields] if pid is None else ["ps", "-o", fields, "-p", str(pid)]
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
            values = line.strip().split(None, 6)
            if len(values) != 7:
                continue
            try:
                records.append(ProcessInfo(
                    pid=int(values[0]), ppid=int(values[1]), state=values[2], cpu_percent=float(values[3]),
                    rss_kb=int(values[4]), virtual_memory_kb=int(values[5]), name=values[6],
                ))
            except ValueError:
                continue
        return records


def format_record(record: ProcessInfo) -> str:
    rss = "-" if record.rss_kb is None else str(record.rss_kb)
    cpu = "-" if record.cpu_percent is None else f"{record.cpu_percent:.1f}"
    return f"{record.pid:<8} {record.ppid:<8} {record.name:<32} {record.state:<12} {rss:<10} {cpu}"


def _configure_logging(log_file: Optional[str]) -> None:
    if log_file:
        logging.basicConfig(filename=log_file, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect and diagnose processes on Linux or macOS.")
    parser.add_argument("pid", nargs="?", help="PID to inspect; omit it to list processes")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--report", metavar="PATH", help="write the JSON result to PATH")
    parser.add_argument("--diagnose", action="store_true", help="include diagnostic findings")
    parser.add_argument("--log-file", metavar="PATH", help="write application logs to PATH")
    args = parser.parse_args(argv)
    _configure_logging(args.log_file)
    inspector = ProcessInspector()
    try:
        records = [inspector.inspect(args.pid)] if args.pid is not None else inspector.list_processes()
        diagnostics = [inspector.diagnose(record) for record in records] if args.diagnose else []
    except ProcessInspectorError as exc:
        LOGGER.error("Inspection failed: %s", exc)
        print(f"Error: {exc}")
        return 1
    payload: object = [asdict(record) for record in records]
    if args.diagnose:
        payload = {"processes": payload, "diagnostics": [asdict(item) for item in diagnostics]}
    if args.report:
        try:
            Path(args.report).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error: cannot write report {args.report}: {exc}")
            return 1
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"{'PID':<8} {'PPID':<8} {'NAME':<32} {'STATE':<12} {'RSS_KB':<10} CPU_%")
    print("-" * 86)
    for record in records:
        print(format_record(record))
    for item in diagnostics:
        for warning in item.warnings:
            print(f"Warning PID {item.pid}: {warning}")
    print(f"\n{len(records)} process(es) found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
