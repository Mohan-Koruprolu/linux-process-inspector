# Filesystem inspection

The filesystem inspector accepts a directory and combines four sources of
information:

1. `shutil.disk_usage()` reports total, used, and free disk capacity.
2. `os.statvfs()` reports filesystem-wide inode counts where the platform
   provides them.
3. `os.stat()` with `follow_symlinks=False` reports file type, mode, device,
   inode, size, and hard-link count.
4. `df -P` and `statvfs` flags provide mount location and read-only status.

An inode is the filesystem record that identifies a file and stores metadata.
The filename is a directory entry pointing to that inode. Hard links are
multiple directory entries for one inode; symbolic links are separate files
containing a path to another file. A symbolic link is broken when its target
cannot be resolved.

Disk exhaustion and inode exhaustion are different conditions. A filesystem may
have free bytes but no free inodes, preventing creation of even tiny files.
The report evaluates both percentages independently using warning and critical
thresholds (80% and 95% by default).

## Examples

```bash
python3 -m src.filesystem_inspector /var/log
python3 -m src.filesystem_inspector . --json --report filesystem.json
python3 -m src.filesystem_inspector /tmp --warning-threshold 70 --critical-threshold 90
```

The scanner does not follow symbolic links and safely skips entries that vanish
while being inspected. Permission failures and unsupported inode data are
reported in the `errors` field instead of terminating the whole report.

On Linux, mount details depend on procfs and `df` behavior available on the
host. macOS uses its native `df` and `statvfs` interfaces; inode fields can be
marked unavailable when a filesystem does not expose them.
