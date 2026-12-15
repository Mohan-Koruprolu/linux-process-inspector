# Disk space reconciliation

`df` and `du` answer different questions:

- `df` reports blocks allocated on the entire mounted filesystem.
- `du` totals directory entries reachable under the selected directory.

Their difference can include other directories on the mount, filesystem
metadata, reserved blocks, sparse-file behavior, snapshots, allocation-unit
rounding, and files that have been unlinked but remain open. The tool reports
the discrepancy but does not claim that deleted-open files explain all of it.

On Linux, a process keeps a file alive through an open file descriptor even
after the directory entry is removed. `lsof +L1` exposes these records with a
`(deleted)` marker and, where available, a size. The tool parses those records,
then uses the existing `ProcessInspector` to retrieve PID, PPID, state, and
resource metadata. A process can exit between `lsof` and process inspection, so
the report preserves the file record and attaches a correlation error.

## Usage

```bash
python3 -m src.disk_reconciler /var/log
python3 -m src.disk_reconciler /var/log --json --report reconciliation.json
python3 -m src.disk_reconciler /var/log --skip-open-files
```

If `lsof` is unavailable or permission is insufficient, the report contains an
error and remains useful for the `df`/`du` measurements. macOS compatibility is
best effort: `df` and `du` are supported, while deleted-open-file visibility
depends on the installed `lsof` and permissions. The tool never terminates a
process or modifies a file.
