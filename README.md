# Linux Process Inspector

**[Engineering handbook: beginner to expert, architecture diagrams, runbooks and interview guide](docs/engineering-handbook.md)**

A small terminal application for discovering and inspecting processes. It is
Linux-first and also supports macOS through the native `ps` command.

## Project overview

The project demonstrates how Linux exposes process metadata through `/proc`.
Milestone 1 lists processes; milestone 2 inspects a PID and displays its parent
PID. Milestones 3–4 add diagnostics, resource values, JSON reports, logging,
and packaging.

The repository also includes a filesystem health inspector for disk capacity,
inode usage, file metadata, hard links, symbolic links, and mount status. See
[docs/filesystem-inspection.md](docs/filesystem-inspection.md).

The disk reconciliation tool compares `df` filesystem usage with `du`
directory usage, detects deleted-open files through `lsof`, and correlates
those files with the existing process inspector. See
[docs/disk-reconciliation.md](docs/disk-reconciliation.md).

The permission auditor scans a directory tree for risky permission bits,
unexpected ownership, special bits, broken links, and inaccessible paths. See
[docs/permission-auditing.md](docs/permission-auditing.md).

## Installation and usage

Python 3.10+ is required. From the repository root:

```bash
python3 -m src.process_inspector       # list processes
python3 -m src.process_inspector 1234  # inspect one PID
python3 -m src.process_inspector 1234 --json
python3 -m src.process_inspector 1234 --diagnose --report report.json --log-file inspector.log
```

Example output:

```text
PID      PPID     NAME                             STATE
----------------------------------------------------------
1234     1        sleep                            S (sleeping)  1200       0.0
```

On Linux, information is read from `/proc/PID/status`. On macOS, the fallback
uses `ps -axo pid=,ppid=,state=,comm=` because macOS has no Linux-style `/proc`.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the data flow and the
reason process disappearance is handled as a normal race.

## Diagnostics, reports, and packaging

The diagnostic mode identifies zombie (`Z`) and uninterruptible sleep (`D`)
states, checks whether the parent is still inspectable, and reports warnings.
Linux resource values include resident and virtual memory from `/proc`; macOS
uses the corresponding `ps` fields. `--json` prints a report, `--report PATH`
writes one to disk, and `--log-file PATH` enables application logging.

Install the reusable command with:

```bash
python3 -m pip install .
process-inspector 1234 --diagnose --json
python3 -m src.filesystem_inspector . --json --report filesystem.json
python3 -m src.disk_reconciler /var/log --json --report reconciliation.json
python3 -m src.permission_auditor ./app --json --report permissions.json
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

Manual test process:

```bash
sleep 300 &
echo $!
python3 -m src.process_inspector <PID>
ps -o pid,ppid,state,comm -p <PID>
kill <PID>
python3 -m src.process_inspector <PID>  # meaningful not-found error
```

The test suite covers normal status parsing, resource fields, invalid PIDs,
disappearing processes, permission errors, zombie diagnostics, and the macOS
fallback. Permission-restricted entries are skipped during discovery and
reported as errors during direct inspection.

## Known limitations and roadmap

`/proc` can be hidden or mounted with restrictions; in that case Linux
inspection may be unavailable. Resource values are snapshots and may change
during inspection. Process disappearance between reads is unavoidable and is
handled as a normal race.
