# Architecture

```text
CLI (python -m src.process_inspector)
             |
       ProcessInspector
        /              \
 Linux: /proc/PID/*       macOS: ps
        \              /
           ProcessInfo
                |
       DiagnosticSummary / JSON report
```

Linux exposes one directory per process under `/proc`. The status file contains
`Name`, `State`, `Pid`, `PPid`, `VmRSS`, and `VmSize`. A process can exit
between directory discovery and file reading, so listing treats that race as a
skipped record. State codes `Z` and `D` become diagnostic warnings. macOS does
not provide Linux procfs; it uses `ps` for the same metadata and resources.

## Disk reconciliation flow

```text
df  --> DiskUsageCollector -----\
                                  ReconciliationEngine --> terminal / JSON report
du  --> DirectoryUsageCollector -/
lsof --> DeletedFileDetector --> ProcessCorrelator --> ProcessInspector
```

The `df` and `du` measurements remain separate so a discrepancy is visible
without incorrectly attributing all unaccounted space to deleted-open files.

## Permission audit flow

```text
os.scandir + os.lstat --> FilesystemScanner --> FileMetadata
                                                |
                                  PermissionAnalyzer
                                                |
                                      AuditReport
```

The scanner does not follow symbolic links. The analyzer evaluates POSIX mode
bits and optional expected UID/GID sets, while preserving numeric ownership
when local name databases cannot resolve an ID.
