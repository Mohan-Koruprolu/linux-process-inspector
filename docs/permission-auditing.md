# Permission and security auditing

Linux permissions are represented as owner, group, and others read/write/execute
bits. The auditor reports the numeric mode (`0644`, `0755`, `4755`, and so on)
using `os.lstat()` so symbolic links are inspected without following them.

Findings are observations with review priorities, not automatic security
verdicts:

- `HIGH`: world-writable paths and SUID files require prompt review.
- `MEDIUM`: SGID paths or ownership outside configured UID/GID rules.
- `LOW`: world-readable regular files and sticky-bit observations.

The tool also reports numeric UIDs/GIDs when name resolution fails. Broken
links are recorded as metadata but are not followed or treated as permission
findings. Directory traversal avoids symlink loops and records inaccessible or
disappearing paths instead of stopping the audit.

ACL inspection is optional. If `getfacl` is installed, the report marks ACL
inspection as available; this version does not replace POSIX mode analysis with
ACL analysis, so ACL-specific grants remain a limitation.

## Usage

```bash
python3 -m src.permission_auditor /etc --json --report permission-report.json
python3 -m src.permission_auditor ./app --expected-uid 1000 --expected-gid 1000
permission-auditor ./app --non-recursive
```

The auditor is read-only and never changes permissions, ownership, ACLs, or
files.
