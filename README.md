# Linux Process Inspector

A small terminal application for discovering and inspecting processes. It is
Linux-first and also supports macOS through the native `ps` command.

## Project overview

The project demonstrates how Linux exposes process metadata through `/proc`.
Milestone 1 lists processes; milestone 2 inspects a PID and displays its parent
PID. Later milestones will add diagnostics, logging, and packaging.

## Installation and usage

Python 3.10+ is required. From the repository root:

```bash
python3 -m src.process_inspector       # list processes
python3 -m src.process_inspector 1234  # inspect one PID
python3 -m src.process_inspector 1234 --json
```

Example output:

```text
PID      PPID     NAME                             STATE
----------------------------------------------------------
1234     1        sleep                            S (sleeping)
```

On Linux, information is read from `/proc/PID/status`. On macOS, the fallback
uses `ps -axo pid=,ppid=,state=,comm=` because macOS has no Linux-style `/proc`.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the data flow and the
reason process disappearance is handled as a normal race.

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

The test suite covers normal status parsing, invalid PIDs, disappearing
processes, and the macOS fallback. Zombie state (`Z`) is displayed unchanged
when present. Permission-restricted entries are skipped during discovery and
reported as errors during direct inspection.

## Known limitations and roadmap

The current release reports only PID, PPID, name, and state. It does not yet
collect CPU/memory usage or produce logs. `/proc` can be hidden or mounted with
restrictions; in that case Linux inspection may be unavailable. Future work is
to add diagnostics, JSON reports, logging, packaging, and terminal screenshots.
