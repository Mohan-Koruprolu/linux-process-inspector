# Linux Process Inspector | Engineering handbook

[Repository](../README.md) · [Existing architecture](architecture.md) · [Filesystem guide](filesystem-inspection.md) · [Disk reconciliation](disk-reconciliation.md) · [Permission auditor](permission-auditing.md)

**Purpose:** inspect processes, filesystem health, discrepancies in disk usage and permission metadata without changing the inspected system. Linux-first with a macOS process fallback. This is a diagnostic toolkit, not a complete security scanner or automated remediation product.

## 1. Beginner: mental model

A process is a running program with a PID (process ID). PPID identifies its parent. The kernel records state, scheduling and resource information. Linux procfs is a virtual filesystem exposing kernel data; /proc/PID/status contains fields such as Name, State, VmRSS and VmSize. It is not a durable log. A process may disappear while you read it. macOS lacks Linux-style procfs, so the project uses the native ps command.

A filesystem maps names to metadata and blocks. A directory entry points to an inode; multiple hard links may name the same inode. A symbolic link stores a path, not another inode reference of the same kind. A file can be unlinked while a process keeps an open descriptor; its blocks may remain allocated until the last reference is closed. Capacity (bytes), inode availability and permissions are distinct reasons why writing a file may fail.

| Level | Goal |
|---|---|
| Beginner | Read PID, PPID, state, inode, link and permission bits |
| Intermediate | Use the four modules and interpret JSON reports |
| Advanced | Explain races, deleted-open file reconciliation and cross-platform differences |
| Expert | Reason about namespaces, sparse files, mount scope, ACLs, data exposure and false positives |

## 2. Component architecture

```mermaid
flowchart TB
    O["Operator / CLI"] --> P["src.process_inspector"]
    P --> PI["ProcessInspector"]
    PI --> PROC["Linux /proc/PID/status"]
    PI --> PS["macOS ps fallback"]
    PI --> PD["ProcessInfo + DiagnosticSummary"]
    O --> F["src.filesystem_inspector"]
    F --> FS["statvfs, disk_usage, stat, df"]
    FS --> FR["FilesystemReport"]
    O --> D["src.disk_reconciler"]
    D --> DC["df and du collectors"]
    D --> LF["lsof / deleted-file detector"]
    LF --> PC["ProcessCorrelator"]
    PC --> PI
    DC --> RR["ReconciliationReport"]
    PC --> RR
    O --> A["src.permission_auditor"]
    A --> SC["FilesystemScanner"]
    SC --> AN["PermissionAnalyzer"]
    AN --> AR["AuditReport"]
    PD --> J["Terminal / JSON reports"]
    FR --> J
    RR --> J
    AR --> J
```

| File | Main types and role |
|---|---|
| src/process_inspector.py | ProcessInspector, ProcessInfo, DiagnosticSummary; list, inspect, diagnose |
| src/filesystem_inspector.py | FilesystemInspector, DiskUsage, InodeUsage, MountInfo, FileMetadata, FilesystemReport |
| src/disk_reconciler.py | DiskUsageCollector, DirectoryUsageCollector, DeletedFileDetector, ProcessCorrelator, ReconciliationEngine |
| src/permission_auditor.py | FilesystemScanner, PermissionAnalyzer, SecurityFinding, AuditReport |
| pyproject.toml | Version 1.0.0, Python >=3.10, process-inspector/disk-reconciler/permission-auditor entry points |
| tests | Parsing, diagnostic behavior, race/permission cases and platform compatibility |

## 3. Intermediate: process inspection

```mermaid
sequenceDiagram
    actor U as Operator
    participant C as CLI
    participant I as ProcessInspector
    participant K as procfs or ps
    U->>C: List or inspect PID
    C->>I: Validate PID / enumerate processes
    I->>K: Read status or execute native ps
    alt Process remains inspectable
        K-->>I: Metadata and state
        I-->>C: ProcessInfo
        C->>I: Optional diagnose
        I-->>C: Findings and parent check
        C-->>U: Text / JSON / file
    else Process exits or access is denied
        K-->>I: Missing or restricted data
        I-->>C: Skip during listing or explicit error on direct inspect
    end
```

| State | Meaning |
|---|---|
| R | Running or runnable |
| S | Interruptible sleep |
| D | Uninterruptible sleep, often waiting in kernel |
| T | Stopped/traced (exact display can vary) |
| Z | Zombie; exited but parent has not reaped status |

D does not prove a disk failure; Z does not mean a still-executing process or explain large memory use. A zombie holds process-table information, not its original normal memory image. A parent can exit or change through reparenting. RSS is resident memory, virtual size includes address-space mappings, and shared memory means summing RSS may overcount physical usage.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install .
sleep 120 &
pid=$!
python3 -m src.process_inspector "$pid" --diagnose --json
ps -o pid,ppid,state,comm -p "$pid"
kill "$pid"
wait "$pid" 2>/dev/null || true
python3 -m src.process_inspector "$pid"
```

Expected: while the owned sleep process exists, the inspector reports metadata; after exit, direct inspection reports a not-found error. PID reuse can occur, so do not treat a later matching PID as proof of the same process. Compare with ps close in time, not as an atomic snapshot. The tool never sends signals; the example terminates only the sleep process created by the same shell.

Process CLI flags: optional PID (omit to list), --json, --report PATH, --diagnose and --log-file PATH. Reports/logs write to explicitly supplied paths, so choose a private directory and avoid overwriting valuable files.

## 4. Filesystem inspection

```mermaid
flowchart LR
    P["Selected directory"] --> D["shutil.disk_usage: capacity"]
    P --> V["statvfs: inode and mount flags"]
    P --> M["df -P: mount information"]
    P --> S["Directory traversal and stat without symlink following"]
    D --> F["FilesystemReport"]
    V --> F
    M --> F
    S --> F
    F --> H["Byte and inode thresholds; read-only warnings; errors"]
```

Disk usage describes the containing filesystem, not solely the selected directory. Inode exhaustion can prevent creation while bytes remain available. FilesystemInspector uses default warning/critical thresholds of 80% and 95%; those are heuristics. Metadata includes kind, mode, device, inode, size and link count. Traversal does not follow symbolic links; disappearing/inaccessible paths are recorded or skipped according to module behavior.

```bash
python3 -m src.filesystem_inspector . --non-recursive --json
python3 -m src.filesystem_inspector /tmp --warning-threshold 70 --critical-threshold 90
```

Use a small test tree; recursive traversal can be expensive. Mounted subtrees, permission boundaries, concurrent changes and filesystem-specific behavior affect completeness.

### Hard link vs symbolic link

```mermaid
flowchart LR
    A["Name original"] --> I["Inode 42: file metadata and blocks"]
    H["Name hardlink"] --> I
    S["Symlink inode: stores path"] -. "Resolves original path" .-> A
```

Removing one hard link leaves the data accessible through other links. Removing the original path can make a symlink dangling even if a hard link to the same inode remains.

## 5. Disk reconciliation: why df and du disagree

```mermaid
flowchart TB
    A["df -P -k: allocated filesystem blocks"] --> R["ReconciliationEngine"]
    B["du -sk: reachable directory usage"] --> R
    C["lsof +L1: open unlinked files"] --> D["DeletedFileDetector"]
    D --> P["ProcessCorrelator: inspect PID"]
    P --> R
    R --> E["Separate measurements + difference + errors"]
```

df measures an entire filesystem; du measures files reachable under a path. A difference is not automatically reclaimable space. Other directories on the mount, reserved blocks, snapshots, metadata, sparse/compressed files, hard-link accounting and open-unlinked files may contribute. The collector normalizes df/du KiB measurements into byte values for reports; compare equivalent mount scopes when investigating.

```mermaid
sequenceDiagram
    participant P as Process
    participant F as Open descriptor
    participant N as Directory name
    P->>F: Open file and write
    F->>N: File has directory entry
    Note over N: unlink removes name
    P->>F: Descriptor remains valid
    Note over F: Inode and blocks remain referenced
    P->>F: Close descriptor
    Note over F: Blocks can be released when last reference is gone
```

Controlled demo in a disposable directory:

```bash
tmp=$(mktemp -d)
python3 - "$tmp" <<'PY' &
import os, pathlib, sys, time
p = pathlib.Path(sys.argv[1]) / "demo.log"
with p.open("wb") as f:
    f.write(b"x" * (4 * 1024 * 1024))
    f.flush()
    os.unlink(p)
    print("owned demo PID:", os.getpid(), flush=True)
    time.sleep(30)
PY
demo=$!
python3 -m src.disk_reconciler "$tmp" --json
wait "$demo"
rmdir "$tmp"
```

Install lsof separately if absent. The demonstration is illustrative and depends on timing, filesystem and visibility; check lsof for the demo PID while it is alive. A path-restricted scan may not recover every open-unlinked record. --skip-open-files still permits df/du comparison. If lsof or process inspection fails, preserve errors instead of assuming no deleted files. Do not kill an arbitrary application to reclaim disk; coordinate log rotation or restart with the service owner.

## 6. Permission auditing

```mermaid
flowchart TD
    P["Selected root"] --> S["os.scandir / lstat metadata"]
    S --> L{"Symbolic link?"}
    L -->|Yes| B["Record link; do not recurse through target"]
    L -->|No| D["Inspect file or directory mode and UID/GID"]
    D --> A["PermissionAnalyzer: POSIX rules"]
    A --> F["SecurityFinding with category and severity"]
    B --> R["AuditReport including broken links and errors"]
    F --> R
```

POSIX mode has owner/group/other read (4), write (2) and execute (1) bits. 0644 is owner read/write and others read; 0755 allows execution/search for all and writes only to owner. Directories need execute permission to traverse; write and execute govern directory entry changes. Special bits include SUID (4000), SGID (2000) and sticky (1000). A sticky directory can be world writable for legitimate reasons, as /tmp commonly is; the audit finding still needs contextual review.

```bash
python3 -m src.permission_auditor . --non-recursive --json
python3 -m src.permission_auditor . --expected-uid "$(id -u)" --expected-gid "$(id -g)"
```

| Severity in implementation | Example |
|---|---|
| HIGH | World writable or SUID paths |
| MEDIUM | SGID or unexpected configured ownership |
| LOW | World-readable regular files or sticky bit observations |

These are review priorities, not exploitability verdicts. ACL availability detection is not full ACL evaluation; capabilities, SELinux/AppArmor, mount options, symlink race and service-specific access requirements are beyond the rule set. Never apply blanket chmod/chown based solely on findings.

## 7. Advanced troubleshooting and testing

| Symptom | Evidence and reasoning |
|---|---|
| PID disappears mid-read | Normal time-of-check/time-of-use race; preserve a useful error |
| Parent cannot be inspected | Exit, reparenting, access restrictions or namespace |
| df high but du low | Compare mount scope, then check open-unlinked files and filesystem overhead |
| Plenty of bytes but ENOSPC | Check free inodes and filesystem-specific constraints |
| Permission denied | Check path traversal, UID/GID, mode, ACLs and mandatory access controls |
| Linux result differs from macOS | Different sources, process states, units and available metadata |

Run python3 -m unittest discover -s tests -v. The existing docs describe coverage; this handbook does not claim a newly executed test run. Use the source and output on your own VM to confirm behavior. Test small temporary trees, link behavior, missing tools, invalid PIDs, inaccessible paths and process exit races. Preserve partial reports where supported.

## 8. Expert design review and interview preparation

- Why isolate platform-specific readers behind ProcessInspector? Consumers can use the same data model and diagnostics without assuming procfs on macOS. The abstraction cannot erase semantic differences.
- Why use lstat/no link following? Avoid traversing arbitrary symlink targets and loops. Metadata is still subject to races; stronger traversal could use directory file descriptors and explicit mount restrictions.
- Why is df-du not an equality? Measurements have different scope and semantics; allocation and directory reachability diverge.
- Why cannot a PID uniquely identify an enduring process? PIDs are reused; combine PID with start time and namespace when correlating long-lived observations.
- Why isn't high RSS a leak? Shared mappings, cache and allocator behavior may retain memory. LinuxRx adds interval system evidence but still cannot prove per-process leak ownership alone.
- How would you harden it? Add deadlines for external commands, structured schema/versioning, robust parsers, bounded traversal, explicit mount boundaries, cgroup/namespace-aware identity, permission-aware redaction and tests across target OS versions. These are proposed extensions.
- Privacy: file paths, process names, usernames and open-file records can expose operational details. Publish only sanitized synthetic examples.

### Interview demo

Inspect a live sleep process then its exit race, show a small filesystem report, explain a deleted-open file and compare permission bits against audit findings. Open the code and trace the metadata through each component. Explain why a diagnostic observation is not an instruction to change a system.

### References

- [proc filesystem](https://docs.kernel.org/filesystems/proc.html)
- [statvfs](https://man7.org/linux/man-pages/man3/statvfs.3.html)
- [inode semantics](https://man7.org/linux/man-pages/man7/inode.7.html)
- [unlink](https://man7.org/linux/man-pages/man2/unlink.2.html)
- [GNU df and du](https://www.gnu.org/software/coreutils/manual/html_node/Disk-usage.html)
